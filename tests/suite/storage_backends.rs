use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::{video_id_sha256_hex, NodeKeyPair};
use bsb_mesh::db::backend::{to_pg_sql, StorageBackendKind};
use bsb_mesh::db::traits::{
    CouncilStore, EventStore, GenesisStore, NodeCensusStore, SegmentViewStore, StatsStore,
};
use bsb_mesh::db::{DbHandle, IngestSource};
use bsb_mesh::protocol::{
    now_unix_ms, unix_ms_to_cst_date, DailySkipEntry, EventKind, EventOrigin, NodeCensusEntry,
    NodeReachability, SignedEvent, SignedNodeCensusRollup, SignedStatsRollup,
};
use bsb_mesh::state::AppState;
use serde_json::{json, Value};
use std::fs::File;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;

fn build_synthetic_genesis_zip(path: &Path) {
    let f = File::create(path).unwrap();
    let mut zw = zip::ZipWriter::new(f);

    zw.start_file("sponsorTimes.csv", SimpleFileOptions::default())
        .unwrap();
    // Mix ASCII, uppercase/lowercase IDs, and CJK descriptions to exercise `COLLATE "C"` ordering.
    zw.write_all(
        b"videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n\
          BV1ParityA001,12.5,45.0,8,1,gen-seg-B01,legacy_user_A,1700000001000,120,sponsor,skip,Bilibili,360.0,0,0,,10001,\"\xE5\xB9\xBF\xE5\x91\x8A\xE6\xA4\x8D\xE5\x85\xA5\"\n\
          BV1ParityA001,90.0,110.0,3,0,gen-seg-a02,legacy_user_a,1700000002000,45,intro,skip,Bilibili,360.0,0,0,,10001,\"OP \xE7\x89\x87\xE5\xA4\xB4\"\n\
          BV1LockTest01,10.0,20.0,2,0,gen-seg-003,legacy_user_VIP,1700000003000,10,outro,skip,Bilibili,240.0,0,0,,20002,\"\xE7\x89\x87\xE5\xB0\xBE\"\n",
    )
    .unwrap();

    zw.start_file("lockCategories.csv", SimpleFileOptions::default())
        .unwrap();
    zw.write_all(
        b"videoID,userID,actionType,category,reason,service\n\
          BV1LockTest01,legacy_user_VIP,skip,sponsor,\"\xE5\xAE\x98\xE6\x96\xB9\xE9\x94\x81\xE5\xAE\x9A\",Bilibili\n\
          BV1LockTest01,legacy_user_VIP,skip,selfpromo,\"\xE4\xBF\x9D\xE6\x8A\xA4\",Bilibili\n",
    )
    .unwrap();

    zw.start_file("vipUsers.csv", SimpleFileOptions::default())
        .unwrap();
    zw.write_all(b"userID\nlegacy_user_VIP\n").unwrap();

    zw.start_file("userNames.csv", SimpleFileOptions::default())
        .unwrap();
    zw.write_all(
        b"userID,userName\n\
          legacy_user_A,\"\xE8\xB4\xA1\xE7\x8C\xAE\xE8\x80\x85\xE7\x94\xB2\"\n\
          legacy_user_a,\"Contributor-a\"\n\
          legacy_user_VIP,\"\xE7\xAE\xA1\xE7\x90\x86\xE5\x91\x98VIP\"\n",
    )
    .unwrap();

    zw.finish().unwrap();
}

#[test]
fn storage_config_defaults_and_pg_sql_translation() {
    let mut cfg = Config::default();
    assert_eq!(cfg.storage_backend_kind().unwrap(), StorageBackendKind::Sqlite);
    assert_eq!(cfg.effective_max_connections(), cfg.node.read_pool_size.max(2));

    cfg.storage.max_connections = 12;
    assert_eq!(cfg.effective_max_connections(), 12);

    #[cfg(feature = "postgres")]
    {
        cfg.storage.backend = "postgres".into();
        assert_eq!(
            cfg.storage_backend_kind().unwrap(),
            StorageBackendKind::Postgres
        );
        cfg.storage.backend = "postgresql".into();
        assert_eq!(
            cfg.storage_backend_kind().unwrap(),
            StorageBackendKind::Postgres
        );
    }

    cfg.storage.backend = "mysql".into();
    let mysql_err = cfg.storage_backend_kind().unwrap_err().to_string();
    assert!(
        mysql_err.contains("mysql") && mysql_err.contains("postgres"),
        "unexpected mysql error: {mysql_err}"
    );

    cfg.storage.backend = "cockroach".into();
    let bad_err = cfg.storage_backend_kind().unwrap_err().to_string();
    assert!(bad_err.contains("unknown [storage] backend"));

    // Placeholder translation must rewrite ?N -> $N outside quotes while keeping literals intact.
    let sql = "SELECT * FROM events WHERE author = ?1 AND note = 'keep?2''lit?3' AND \"col?4\" = ?2 AND seq > ?10";
    let pg = to_pg_sql(sql);
    assert_eq!(
        pg,
        "SELECT * FROM events WHERE author = $1 AND note = 'keep?2''lit?3' AND \"col?4\" = $2 AND seq > $10"
    );
    assert_eq!(to_pg_sql("SELECT 1"), "SELECT 1");
}

#[test]
fn fresh_sqlite_import_is_atomic_leaves_no_wal_bloat_and_rolls_back_cleanly() {
    let tmp = crate::common::temp_dir("fresh_sqlite_import");
    let zip_path = tmp.as_path().join("database.zip");
    build_synthetic_genesis_zip(&zip_path);

    // 1. Fresh atomic staging import succeeds, leaves WAL mode enabled with zero WAL bloat
    //    and no leftover `.importing.*` files, and creates all expected secondary indexes.
    let mut cfg = Config::default();
    cfg.node.db_path = tmp.as_path().join("fresh.db");

    let report = DbHandle::import_genesis(&cfg, &zip_path, None).unwrap();
    assert_eq!(report.segments_imported, 3);
    assert_eq!(report.locks_imported, 2);
    assert_eq!(report.vips_imported, 1);
    assert_eq!(report.genesis_hash.len(), 64);
    assert!(cfg.node.db_path.exists());

    // No `.importing.*` staging files left behind.
    for entry in std::fs::read_dir(tmp.as_path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            !name.contains(".importing."),
            "leftover staging artifact found: {name}"
        );
    }

    // No WAL bloat (`-wal` absent or <= 64 KB).
    let mut wal_os = cfg.node.db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = PathBuf::from(wal_os);
    if wal_path.exists() {
        let wal_len = std::fs::metadata(&wal_path).unwrap().len();
        assert!(
            wal_len <= 65_536,
            "fresh import left unexpected WAL bloat: {wal_len} bytes"
        );
    }

    // Verify genesis report & journal_mode + secondary indexes.
    let verify = DbHandle::verify_genesis(&cfg).unwrap();
    assert_eq!(verify.actual, report.genesis_hash);
    assert_eq!(verify.stored, report.genesis_hash);
    assert!(verify.stored_is_current_format);

    let conn = rusqlite::Connection::open_with_flags(
        &cfg.node.db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode.to_ascii_lowercase(), "wal");

    let mut idx_stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")
        .unwrap();
    let indexes: Vec<String> = idx_stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    for expected_idx in [
        "idx_gen_vid",
        "idx_gen_legacy_user",
        "idx_lock_hash4",
        "idx_seg_hash4",
        "idx_seg_vid_cid",
        "idx_seg_contributor",
        "idx_ev_council",
        "idx_node_census_rollups_seq",
    ] {
        assert!(
            indexes.iter().any(|n| n == expected_idx),
            "missing expected secondary index {expected_idx} after fresh import"
        );
    }

    // 2. Mismatched `--expect` fails cleanly without creating target DB or leaving staging files.
    let mut bad_cfg = Config::default();
    bad_cfg.node.db_path = tmp.as_path().join("failed.db");
    let err = DbHandle::import_genesis(&bad_cfg, &zip_path, Some(&"0".repeat(64))).unwrap_err();
    assert!(
        err.to_string().contains("not the genesis data"),
        "unexpected mismatch error: {err}"
    );
    assert!(
        !bad_cfg.node.db_path.exists(),
        "failed fresh import must not leave partial target db file"
    );
    for entry in std::fs::read_dir(tmp.as_path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            !name.contains(".importing."),
            "failed fresh import left staging artifact: {name}"
        );
    }
}

struct BackendSnapshot {
    genesis_hash: String,
    events_root_xor: String,
    stats_root_hash: String,
    nodes_root_hash: String,
    skip_by_hash: Value,
    lock_by_hash: Value,
    lock_by_video: Value,
    overview: Value,
    leaderboard: Value,
    community_stats: Value,
    node_stats: Value,
    node_contribution: Value,
    local_monitor: Value,
}

fn strip_volatile_fields(v: &mut Value) {
    match v {
        Value::Object(map) => {
            map.remove("generated_at");
            map.remove("generatedAt");
            map.remove("now_ms");
            map.remove("nowMs");
            map.remove("uptime_secs");
            for child in map.values_mut() {
                strip_volatile_fields(child);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                strip_volatile_fields(item);
            }
        }
        _ => {}
    }
}

struct ParityFixture {
    anchor_kp: NodeKeyPair,
    bridge_kp: NodeKeyPair,
    user_kp: NodeKeyPair,
    events: Vec<(SignedEvent, u8, Vec<u8>)>,
    native_seg_id: String,
    peer_stats_rollup: (SignedStatsRollup, u8, Vec<u8>),
    census_rollup: (SignedNodeCensusRollup, u8, Vec<u8>),
    stat_date: String,
    fixed_now_ms: u64,
}

fn build_parity_fixture() -> ParityFixture {
    let fixed_now_ms = now_unix_ms();
    let stat_date = unix_ms_to_cst_date(fixed_now_ms);

    let anchor_kp = NodeKeyPair::generate();
    let bridge_kp = NodeKeyPair::generate();
    let user_kp = NodeKeyPair::generate();
    let voter_kp = NodeKeyPair::generate();

    // 1. Anchor vouches for bridge + trusts user_kp.
    let attest_bridge = SignedEvent::build_and_sign(
        &anchor_kp,
        EventOrigin::Native,
        EventKind::TrustAttest,
        json!({
            "subject_type": "pubkey",
            "subject_id": bridge_kp.pubkey_hex(),
            "action": "trust",
            "reason": "vouch own bridge"
        }),
        fixed_now_ms.saturating_sub(60_000),
        4,
    )
    .unwrap();

    let attest_user = SignedEvent::build_and_sign(
        &anchor_kp,
        EventOrigin::Native,
        EventKind::TrustAttest,
        json!({
            "subject_type": "pubkey",
            "subject_id": user_kp.pubkey_hex(),
            "action": "trust",
            "reason": "trusted contributor"
        }),
        fixed_now_ms.saturating_sub(55_000),
        4,
    )
    .unwrap();

    // 2. Native segment submit with CJK description.
    let native_submit = SignedEvent::build_and_sign(
        &user_kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        json!({
            "video_id": "BV1ParityA001",
            "cid": "10001",
            "start_ms": 150_000,
            "end_ms": 180_000,
            "video_duration_ms": 360_000,
            "category": "sponsor",
            "action_type": "skip",
            "description": "恰饭段落测试-原生",
            "service": "Bilibili"
        }),
        fixed_now_ms.saturating_sub(50_000),
        4,
    )
    .unwrap();
    let native_seg_id = native_submit.event_id.clone();

    // 3. Bridged segment submit.
    let legacy_hash = "a".repeat(64);
    let bridged_submit = SignedEvent::build_and_sign(
        &bridge_kp,
        EventOrigin::Bridge,
        EventKind::SegmentSubmit,
        json!({
            "video_id": "BV1ParityA001",
            "cid": "10001",
            "start_ms": 200_000,
            "end_ms": 225_000,
            "video_duration_ms": 360_000,
            "category": "selfpromo",
            "action_type": "skip",
            "description": "三连引导-桥接",
            "service": "Bilibili",
            "legacy_user_hash": legacy_hash
        }),
        fixed_now_ms.saturating_sub(45_000),
        4,
    )
    .unwrap();

    // 4. Native upvote on native_submit + bridged upvote on genesis segment.
    let native_vote = SignedEvent::build_and_sign(
        &voter_kp,
        EventOrigin::Native,
        EventKind::SegmentVote,
        json!({
            "target_uuid": native_seg_id,
            "rev": 1,
            "vote_type": "up"
        }),
        fixed_now_ms.saturating_sub(40_000),
        4,
    )
    .unwrap();

    let bridged_vote = SignedEvent::build_and_sign(
        &bridge_kp,
        EventOrigin::Bridge,
        EventKind::SegmentVote,
        json!({
            "target_uuid": "gen-seg-B01",
            "rev": 1,
            "vote_type": "up",
            "legacy_user_hash": "b".repeat(64)
        }),
        fixed_now_ms.saturating_sub(35_000),
        4,
    )
    .unwrap();

    let events = vec![
        (attest_bridge, anchor_kp.suite(), anchor_kp.public_key_bytes().to_vec()),
        (attest_user, anchor_kp.suite(), anchor_kp.public_key_bytes().to_vec()),
        (native_submit, user_kp.suite(), user_kp.public_key_bytes().to_vec()),
        (bridged_submit, bridge_kp.suite(), bridge_kp.public_key_bytes().to_vec()),
        (native_vote, voter_kp.suite(), voter_kp.public_key_bytes().to_vec()),
        (bridged_vote, bridge_kp.suite(), bridge_kp.public_key_bytes().to_vec()),
    ];

    // 5. Signed StatsRollup from anchor node.
    let stats_rollup = SignedStatsRollup::build_and_sign(
        &anchor_kp,
        stat_date.clone(),
        1,
        fixed_now_ms.saturating_sub(20_000),
        vec![
            DailySkipEntry {
                segment_id: "gen-seg-B01".into(),
                skips: 7,
            },
            DailySkipEntry {
                segment_id: native_seg_id.clone(),
                skips: 4,
            },
        ],
        0,
    )
    .unwrap();

    // 6. Signed NodeCensusRollup from anchor node.
    let census_rollup = SignedNodeCensusRollup::build_and_sign(
        &anchor_kp,
        stat_date.clone(),
        1,
        fixed_now_ms.saturating_sub(15_000),
        vec![NodeCensusEntry {
            node_pubkey: anchor_kp.pubkey_hex(),
            bridge_pubkey: bridge_kp.pubkey_hex(),
            suite: anchor_kp.suite(),
            version: env!("CARGO_PKG_VERSION").into(),
            reachability: NodeReachability::Public,
            public_url: "https://parity-anchor.example.test".into(),
            last_seen_ms: fixed_now_ms.saturating_sub(15_000),
        }],
        0,
    )
    .unwrap();

    let anchor_suite = anchor_kp.suite();
    let anchor_pk = anchor_kp.public_key_bytes().to_vec();
    ParityFixture {
        anchor_kp,
        bridge_kp,
        user_kp,
        events,
        native_seg_id,
        peer_stats_rollup: (stats_rollup, anchor_suite, anchor_pk.clone()),
        census_rollup: (census_rollup, anchor_suite, anchor_pk),
        stat_date,
        fixed_now_ms,
    }
}

async fn exercise_backend(
    mut cfg: Config,
    zip_path: &Path,
    fix: &ParityFixture,
) -> BackendSnapshot {
    let dir = cfg.node.db_path.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&dir).unwrap();
    fix.anchor_kp.save_to_file(&cfg.node.node_key_path).unwrap();
    fix.bridge_kp.save_to_file(&cfg.node.bridge_key_path).unwrap();

    // 1. GenesisStore trait: import, verify, read fingerprint.
    let import_rep = DbHandle::import_genesis(&cfg, zip_path, None).unwrap();
    let verify_rep = DbHandle::verify_genesis(&cfg).unwrap();
    assert_eq!(verify_rep.actual, import_rep.genesis_hash);
    assert_eq!(verify_rep.stored, import_rep.genesis_hash);
    assert!(verify_rep.stored_is_current_format);
    let read_fp = DbHandle::read_genesis_fingerprint(&cfg).unwrap();
    assert_eq!(read_fp.as_deref(), Some(import_rep.genesis_hash.as_str()));

    cfg.network.genesis_hash = import_rep.genesis_hash.clone();
    cfg.network.seed_keys = vec![fix.anchor_kp.pubkey_hex()];
    cfg.network.council_notice_secs = 0;
    cfg.network.submit_pow_bits = 4;
    cfg.network.vote_pow_bits = 4;
    cfg.federation.enabled = false;
    cfg.federation.reject_private_peers = false;
    cfg.stats.enabled = true;
    cfg.stats.collection_started_date = fix.stat_date.clone();
    cfg.stats.rollup_sign_interval_secs = 0;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.node.listen = addr.to_string();
    cfg.node.public_url = url.clone();

    let state = AppState::build(cfg).unwrap();
    let router = build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // 2. EventStore trait: ingest events, query by seq/ids/bucket/recent, update/load peer cursor.
    let ingest = state
        .db
        .store_ingest_events(fix.events.clone(), IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!(ingest.inserted, fix.events.len());
    let page = state.db.store_query_events_since_seq(0, 50).await.unwrap();
    assert_eq!(page.events.len(), fix.events.len());
    let by_ids = state
        .db
        .store_query_events_by_ids(vec![fix.native_seg_id.clone()])
        .await
        .unwrap();
    assert_eq!(by_ids.len(), 1);
    let recent = state.db.store_query_recent_events_monitor(10).await.unwrap();
    assert_eq!(recent.len(), fix.events.len());
    state
        .db
        .store_update_peer_cursor(
            "https://peer.example.test".into(),
            "c".repeat(64),
            6,
            0,
            0,
        )
        .await
        .unwrap();
    let (_, cursor_seq, _, _) = state
        .db
        .store_load_peer_cursor("https://peer.example.test".into())
        .await
        .unwrap();
    assert_eq!(cursor_seq, 6);

    // 3. StatsStore & NodeCensusStore traits: store signed rollups and verify root hashes.
    let stored_stats = state
        .db
        .store_local_stats_rollup(
            fix.peer_stats_rollup.0.clone(),
            fix.peer_stats_rollup.1,
            fix.peer_stats_rollup.2.clone(),
        )
        .await
        .unwrap();
    assert!(stored_stats);

    let stored_census = state
        .db
        .store_local_node_census_rollup(
            fix.census_rollup.0.clone(),
            fix.census_rollup.1,
            fix.census_rollup.2.clone(),
        )
        .await
        .unwrap();
    assert!(stored_census);

    // 4. SegmentViewStore & CouncilStore traits sanity checks.
    let brief = state
        .db
        .store_segment_brief(fix.native_seg_id.clone())
        .await
        .unwrap()
        .expect("native segment must exist in segments_view");
    assert_eq!(brief.video_id, "BV1ParityA001");

    let att = state
        .db
        .store_latest_pubkey_attestation(fix.anchor_kp.pubkey_hex(), fix.user_kp.pubkey_hex())
        .await
        .unwrap();
    assert!(att.is_some());

    // Read all 4 consensus roots.
    let policy = state.stats_policy();
    let genesis_hash = state.db.genesis_hash.as_ref().clone();
    let (_, _, events_root_xor) = state.db.reconcile_index.read().unwrap().summary();
    let stats_root_hash = state
        .db
        .store_query_stats_root_hash(policy.clone())
        .await
        .unwrap();
    let nodes_root_hash = state
        .db
        .store_query_nodes_root_hash(policy.clone())
        .await
        .unwrap();

    // 5. Query all public HTTP APIs + `/api/localMonitor`.
    let client = reqwest::Client::new();
    let vid_prefix = &video_id_sha256_hex("BV1ParityA001")[..4];
    let lock_prefix = &video_id_sha256_hex("BV1LockTest01")[..4];

    let skip_by_hash: Value = client
        .get(format!("{url}/api/skipSegments/{vid_prefix}"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let lock_by_hash: Value = client
        .get(format!("{url}/api/lockCategories/{lock_prefix}"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let lock_resp = client
        .get(format!("{url}/api/lockCategories?videoID=BV1LockTest01"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert!(
        lock_resp.headers().contains_key("cache-control"),
        "/api/lockCategories must include Cache-Control header for edge caching"
    );
    let lock_by_video: Value = lock_resp.json().await.unwrap();

    let mut overview: Value = client
        .get(format!("{url}/api/overview?days=7"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    strip_volatile_fields(&mut overview);

    let mut leaderboard: Value = client
        .get(format!("{url}/api/leaderboard?sort=skips&page=1&limit=20"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    strip_volatile_fields(&mut leaderboard);

    let mut community_stats: Value = client
        .get(format!("{url}/api/communityStats"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    strip_volatile_fields(&mut community_stats);

    let mut node_stats: Value = client
        .get(format!("{url}/api/nodeStats?days=7&sort=skips&page=1&limit=20"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    strip_volatile_fields(&mut node_stats);

    let mut node_contribution: Value = client
        .get(format!(
            "{url}/api/nodeContribution?nodePubkey={}&days=7",
            fix.anchor_kp.pubkey_hex()
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    strip_volatile_fields(&mut node_contribution);

    let local_monitor: Value = client
        .get(format!("{url}/api/localMonitor"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        local_monitor["resources"]["db_file_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "localMonitor must report positive db_file_bytes: {local_monitor}"
    );
    assert_eq!(
        local_monitor["recent_events"].as_array().map(|a| a.len()),
        Some(fix.events.len())
    );

    server.abort();
    let _ = server.await;
    drop(state);

    let _ = fix.fixed_now_ms;
    BackendSnapshot {
        genesis_hash,
        events_root_xor,
        stats_root_hash,
        nodes_root_hash,
        skip_by_hash,
        lock_by_hash,
        lock_by_video,
        overview,
        leaderboard,
        community_stats,
        node_stats,
        node_contribution,
        local_monitor,
    }
}

#[tokio::test]
async fn sqlite_and_postgres_cross_backend_parity() {
    let tmp = crate::common::temp_dir("cross_backend_parity");
    let zip_path = tmp.as_path().join("database.zip");
    build_synthetic_genesis_zip(&zip_path);
    let fix = build_parity_fixture();

    // Always run full SQLite verification through all 6 domain repository traits & HTTP APIs.
    let mut sqlite_cfg = Config::default();
    let sqlite_dir = tmp.as_path().join("sqlite_node");
    sqlite_cfg.node.db_path = sqlite_dir.join("bsb-mesh.db");
    sqlite_cfg.node.node_key_path = sqlite_dir.join("node.key");
    sqlite_cfg.node.bridge_key_path = sqlite_dir.join("bridge.key");
    sqlite_cfg.storage.backend = "sqlite".into();

    let sq = exercise_backend(sqlite_cfg, &zip_path, &fix).await;
    assert_eq!(sq.genesis_hash.len(), 64);
    assert_eq!(sq.events_root_xor.len(), 64);
    assert_eq!(sq.stats_root_hash.len(), 64);
    assert_eq!(sq.nodes_root_hash.len(), 64);

    // When `BSB_TEST_POSTGRES_URL` is configured, run the exact same scenario against PostgreSQL
    // and assert byte-for-byte parity on all 4 roots and all public API payloads.
    #[cfg(feature = "postgres")]
    if let Ok(pg_url) = std::env::var("BSB_TEST_POSTGRES_URL") {
        let pg_url = pg_url.trim().to_string();
        if !pg_url.is_empty() {
            use bsb_mesh::db::backend::{pg::PgConn, run_outside_tokio, DbConn};
            let admin_url = pg_url.clone();
            run_outside_tokio(move || {
                let conn = PgConn::connect(&admin_url).expect("connect BSB_TEST_POSTGRES_URL");
                conn.execute_batch(
                    "DROP TABLE IF EXISTS \
                     display_profiles, daily_node_census, node_census_rollups, local_node_witnesses, \
                     daily_skip_counters, stats_rollups, local_skip_counters, \
                     user_names, segments_view, events_set_aside, events, keys, \
                     genesis_vip_users, lock_category_hashes, genesis_lock_categories, \
                     genesis_segments, peer_cursors, meta CASCADE;",
                )
                .expect("clean postgres test database");
            });

            let mut pg_cfg = Config::default();
            let pg_dir = tmp.as_path().join("pg_node");
            pg_cfg.node.db_path = pg_dir.join("bsb-mesh.db");
            pg_cfg.node.node_key_path = pg_dir.join("node.key");
            pg_cfg.node.bridge_key_path = pg_dir.join("bridge.key");
            pg_cfg.storage.backend = "postgres".into();
            pg_cfg.storage.url = pg_url;
            pg_cfg.storage.max_connections = 4;

            let pg = exercise_backend(pg_cfg, &zip_path, &fix).await;

            assert_eq!(pg.genesis_hash, sq.genesis_hash, "genesis_hash diverged!");
            assert_eq!(pg.events_root_xor, sq.events_root_xor, "events_root_xor diverged!");
            assert_eq!(pg.stats_root_hash, sq.stats_root_hash, "stats_root_hash diverged!");
            assert_eq!(pg.nodes_root_hash, sq.nodes_root_hash, "nodes_root_hash diverged!");

            assert_eq!(pg.skip_by_hash, sq.skip_by_hash, "/api/skipSegments/{{prefix}} diverged!");
            assert_eq!(pg.lock_by_hash, sq.lock_by_hash, "/api/lockCategories/{{prefix}} diverged!");
            assert_eq!(pg.lock_by_video, sq.lock_by_video, "/api/lockCategories diverged!");
            assert_eq!(pg.overview, sq.overview, "/api/overview diverged!");
            assert_eq!(pg.leaderboard, sq.leaderboard, "/api/leaderboard diverged!");
            assert_eq!(pg.community_stats, sq.community_stats, "/api/communityStats diverged!");
            assert_eq!(pg.node_stats, sq.node_stats, "/api/nodeStats diverged!");
            assert_eq!(pg.node_contribution, sq.node_contribution, "/api/nodeContribution diverged!");
            assert!(
                pg.local_monitor["resources"]["wal_file_bytes"].is_null(),
                "postgres localMonitor wal_file_bytes should be null"
            );
            println!(
                "POSTGRES_PARITY_OK genesis={} events={} stats={} nodes={}",
                &pg.genesis_hash[..16],
                &pg.events_root_xor[..16],
                &pg.stats_root_hash[..16],
                &pg.nodes_root_hash[..16]
            );
        }
    }
}
