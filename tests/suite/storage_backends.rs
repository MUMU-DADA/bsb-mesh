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
        "idx_lock_hash4",
        "idx_seg_hash4",
        "idx_seg_vid_cid",
        "idx_seg_contributor_all",
        "idx_seg_author_all",
        "idx_seg_video_all",
        "idx_ev_council",
        "idx_node_census_rollups_seq",
    ] {
        assert!(
            indexes.iter().any(|n| n == expected_idx),
            "missing expected secondary index {expected_idx} after fresh import"
        );
    }
    for retired_idx in ["idx_gen_vid", "idx_gen_legacy_user", "idx_seg_contributor"] {
        assert!(
            !indexes.iter().any(|n| n == retired_idx),
            "retired L1/L2 index {retired_idx} must not exist after fresh import"
        );
    }
    let has_gen_table: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'genesis_segments'",
            [],
            |r| r.get(0),
        )
        .ok();
    assert!(
        has_gen_table.is_none(),
        "L2 single-table import must not create separate physical table genesis_segments"
    );
    let author_idx_sql: String = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_seg_author_all'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        author_idx_sql.contains("WHERE origin != 'genesis'"),
        "idx_seg_author_all must be partial (WHERE origin != 'genesis'), got: {author_idx_sql}"
    );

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
            bridge_pubkey_b64: String::new(),
            bridge_bind_sig: String::new(),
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
    // A vote names only its segment; the list carries the segment's video, on either backend (one
    // vote on a segment submitted on the network, one on a genesis segment).
    let votes: Vec<&Value> = local_monitor["recent_events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "segment.vote")
        .collect();
    assert_eq!(votes.len(), 2, "{local_monitor}");
    for v in votes {
        assert_eq!(v["video_id"], "BV1ParityA001", "{v}");
    }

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
                     display_profiles, statements, daily_node_census, node_census_rollups, local_node_witnesses, \
                     daily_skip_counters, stats_rollups, local_skip_counters, \
                     user_names, segments_view, events_set_aside, events, keys, \
                     genesis_vip_users, lock_category_hashes, genesis_lock_categories, \
                     genesis_segments, peer_cursors, event_sources, meta CASCADE;",
                )
                .expect("clean postgres test database");
            });

            let check_pg_url = pg_url.clone();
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
            run_outside_tokio(move || {
                use bsb_mesh::db::backend::DbConnExt;
                let conn = PgConn::connect(&check_pg_url).expect("reconnect for pg_indexes check");
                let pg_indexes: Vec<(String, String)> = conn
                    .query_collect(
                        "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = current_schema()",
                        &[],
                        |r| Ok((r.get::<String>(0)?, r.get::<String>(1)?)),
                    )
                    .expect("query pg_indexes");
                assert!(
                    !pg_indexes.iter().any(|(n, _)| n == "idx_gen_vid"),
                    "postgres must not keep retired idx_gen_vid"
                );
                assert!(
                    !pg_indexes.iter().any(|(n, _)| n == "idx_gen_legacy_user"),
                    "postgres must not keep retired idx_gen_legacy_user"
                );
                assert!(
                    !pg_indexes.iter().any(|(n, _)| n == "idx_seg_contributor"),
                    "postgres must not keep retired idx_seg_contributor"
                );
                let has_pg_gen_tbl: Option<i64> = conn
                    .query_opt(
                        "SELECT 1 FROM information_schema.tables
                         WHERE table_schema = current_schema() AND table_name = 'genesis_segments'",
                        &[],
                        |_| Ok(1),
                    )
                    .expect("query information_schema.tables");
                assert!(
                    has_pg_gen_tbl.is_none(),
                    "postgres L2 schema must not keep separate physical table genesis_segments"
                );
                let author_def = pg_indexes
                    .iter()
                    .find(|(n, _)| n == "idx_seg_author_all")
                    .map(|(_, d)| d.as_str())
                    .expect("postgres missing idx_seg_author_all");
                assert!(
                    author_def.contains(" WHERE "),
                    "postgres idx_seg_author_all must be partial, got: {author_def}"
                );
            });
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

#[tokio::test]
async fn l1_index_slimming_migration_query_plans_and_space_savings() {
    use bsb_mesh::db::repo::bridge_namespaced_id;
    use bsb_mesh::db::stats::{
        query_bsb_contribution_stats, query_bsb_user_info, query_bsb_user_stats,
        query_bsb_user_views_and_saved,
    };
    use bsb_mesh::protocol::{
        SegmentSubmitPayload, TrustAction, TrustAttestPayload, TrustSubjectType,
    };

    let tmp = crate::common::temp_dir("l1_index_slimming");

    // 1. Existing-DB upgrade migration + genesis_hash invariance + EXPLAIN QUERY PLAN checks.
    let u_gen = "1".repeat(64);
    let u_vouched = "2".repeat(64);
    let u_door = "3".repeat(64);
    let zip_small = tmp.as_path().join("small_genesis.zip");
    {
        let f = File::create(&zip_small).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default())
            .unwrap();
        let csv = format!(
            "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n\
             BV1L1Test0001,10.0,20.0,2,0,l1-gen-vis,{u_gen},1700000001000,5,sponsor,skip,Bilibili,120.0,0,0,,101,\"\"\n\
             BV1L1Test0001,30.0,40.0,-2,0,l1-gen-down,{u_gen},1700000002000,4,intro,skip,Bilibili,120.0,0,0,,101,\"\"\n\
             BV1L1Test0001,50.0,60.0,1,0,l1-gen-hid,{u_gen},1700000003000,3,outro,skip,Bilibili,120.0,1,0,,101,\"\"\n"
        );
        zw.write_all(csv.as_bytes()).unwrap();
        zw.finish().unwrap();
    }

    let mut cfg = Config::default();
    let node_dir = tmp.as_path().join("node");
    std::fs::create_dir_all(&node_dir).unwrap();
    cfg.node.db_path = node_dir.join("bsb-mesh.db");
    cfg.node.node_key_path = node_dir.join("node.key");
    cfg.node.bridge_key_path = node_dir.join("bridge.key");
    let imported = DbHandle::import_genesis(&cfg, &zip_small, None).unwrap();

    // Simulate pre-L1 indexes (`idx_seg_contributor` and non-partial `idx_seg_author_all`).
    {
        let conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
        conn.execute_batch(
            "CREATE INDEX idx_seg_contributor ON segments_view(contributor_id) WHERE hidden = 0 AND votes > -2;
             DROP INDEX idx_seg_author_all;
             CREATE INDEX idx_seg_author_all ON segments_view(author);",
        )
        .unwrap();
        bsb_mesh::db::init_schema(&conn).unwrap();

        let mut stmt = conn
            .prepare("SELECT name, COALESCE(sql, '') FROM sqlite_master WHERE type = 'index'")
            .unwrap();
        let idx_map: std::collections::HashMap<String, String> = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert!(
            !idx_map.contains_key("idx_gen_legacy_user"),
            "init_schema must drop legacy idx_gen_legacy_user"
        );
        assert!(
            !idx_map.contains_key("idx_seg_contributor"),
            "init_schema must drop legacy idx_seg_contributor"
        );
        let upgraded_author_sql = idx_map
            .get("idx_seg_author_all")
            .expect("init_schema must recreate idx_seg_author_all");
        assert!(
            upgraded_author_sql.contains("WHERE origin != 'genesis'"),
            "upgraded idx_seg_author_all must be partial, got: {upgraded_author_sql}"
        );

        let explain = |sql: &str| -> Vec<String> {
            let mut s = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            s.query_map([], |r| r.get::<_, String>(3))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };

        // Either index on the author fits: both hold only what is not genesis data. SQLite 3.55
        // takes the one that also holds `segment_id` (no read of the row), 3.46 the narrower one.
        let author_index = |l: &String| {
            l.contains("INDEX idx_seg_author_all") || l.contains("INDEX idx_seg_author_fed_time")
        };

        let p_gen = explain(
            "SELECT segment_id FROM segments_view WHERE contributor_id = 'u1' AND has_genesis_base = 1",
        );
        assert!(
            p_gen.iter().any(|l| l.contains("USING INDEX idx_seg_contributor_all"))
                && !p_gen.iter().any(|l| l.contains("SCAN segments_view")),
            "unexpected plan for genesis legacy lookup: {p_gen:?}"
        );

        let p_vis = explain(
            "SELECT 1 FROM segments_view WHERE contributor_id = 'u1' AND category = 'sponsor' AND hidden = 0 AND votes > -2 LIMIT 1",
        );
        assert!(
            p_vis.iter().any(|l| l.contains("USING INDEX idx_seg_contributor_all"))
                && !p_vis.iter().any(|l| l.contains("SCAN segments_view")),
            "unexpected plan for user_has_visible_submission: {p_vis:?}"
        );

        let p_census = explain(
            "SELECT segment_id FROM segments_view WHERE origin != 'genesis' AND author = 'a1'",
        );
        assert!(
            p_census.iter().any(author_index)
                && !p_census.iter().any(|l| l.contains("SCAN segments_view")),
            "unexpected plan for node_census author lookup: {p_census:?}"
        );

        let p_union = explain(
            "SELECT segment_id FROM (
                 SELECT segment_id FROM segments_view WHERE contributor_id = 'u1'
                 UNION
                 SELECT segment_id FROM segments_view WHERE author = 'u1' AND origin != 'genesis'
                 UNION
                 SELECT segment_id FROM segments_view WHERE contributor_id = 'u2'
             ) AS u",
        );
        assert!(
            p_union.iter().any(|l| l.contains("USING INDEX idx_seg_contributor_all"))
                && p_union.iter().any(author_index)
                && !p_union.iter().any(|l| l.contains("SCAN segments_view")),
            "unexpected plan for 3-branch per-user UNION: {p_union:?}"
        );
    }

    let verified = DbHandle::verify_genesis(&cfg).unwrap();
    assert_eq!(verified.actual, imported.genesis_hash);
    assert_eq!(verified.stored, imported.genesis_hash);

    // 2. Functional parity across all 5 identity classes + legacy-user ban rematerialization/delta.
    let anchor_kp = NodeKeyPair::generate();
    let own_bridge_kp = NodeKeyPair::generate(); // intentionally unvouched -> namespaced `door_alias`
    let vouched_bridge_kp = NodeKeyPair::generate();
    let native_kp = NodeKeyPair::generate();
    anchor_kp.save_to_file(&cfg.node.node_key_path).unwrap();
    own_bridge_kp.save_to_file(&cfg.node.bridge_key_path).unwrap();
    cfg.network.genesis_hash = imported.genesis_hash.clone();
    cfg.network.seed_keys = vec![anchor_kp.pubkey_hex()];
    cfg.network.submit_pow_bits = 0;
    cfg.network.vote_pow_bits = 0;
    cfg.network.council_notice_secs = 0;
    cfg.federation.enabled = false;
    cfg.node.read_pool_size = 2;

    let state = AppState::build(cfg).unwrap();
    let now = now_unix_ms();

    // Mutually vouch anchor <-> vouched_bridge_kp so `u_vouched` resolves to plain `contributor_id`.
    let mut events: Vec<(SignedEvent, u8, Vec<u8>)> = Vec::new();
    for (signer, subj) in [
        (&anchor_kp, vouched_bridge_kp.pubkey_hex()),
        (&vouched_bridge_kp, anchor_kp.pubkey_hex()),
    ] {
        let ev = SignedEvent::build_and_sign(
            signer,
            EventOrigin::Native,
            EventKind::TrustAttest,
            serde_json::to_value(TrustAttestPayload {
                subject_type: TrustSubjectType::Pubkey,
                subject_id: subj,
                action: TrustAction::Trust,
                category: None,
                service: None,
                reason: "vouch".into(),
                expires_at: None,
                subject_ids: Vec::new(),
            })
            .unwrap(),
            now.saturating_sub(5_000),
            0,
        )
        .unwrap();
        events.push((ev, signer.suite(), signer.public_key_bytes().to_vec()));
    }
    events.push((
        SignedEvent::build_and_sign(
            &vouched_bridge_kp,
            EventOrigin::Bridge,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                video_id: "BV1L1Fed0001".into(),
                cid: "201".into(),
                start_ms: 5_000,
                end_ms: 15_000,
                video_duration_ms: 100_000,
                category: "sponsor".into(),
                action_type: "skip".into(),
                description: String::new(),
                service: "Bilibili".into(),
                legacy_user_hash: Some(u_vouched.clone()),
            })
            .unwrap(),
            now.saturating_sub(4_000),
            0,
        )
        .unwrap(),
        vouched_bridge_kp.suite(),
        vouched_bridge_kp.public_key_bytes().to_vec(),
    ));
    events.push((
        SignedEvent::build_and_sign(
            &own_bridge_kp,
            EventOrigin::Bridge,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                video_id: "BV1L1Fed0002".into(),
                cid: "202".into(),
                start_ms: 10_000,
                end_ms: 25_000,
                video_duration_ms: 100_000,
                category: "intro".into(),
                action_type: "skip".into(),
                description: String::new(),
                service: "Bilibili".into(),
                legacy_user_hash: Some(u_door.clone()),
            })
            .unwrap(),
            now.saturating_sub(3_000),
            0,
        )
        .unwrap(),
        own_bridge_kp.suite(),
        own_bridge_kp.public_key_bytes().to_vec(),
    ));
    events.push((
        SignedEvent::build_and_sign(
            &native_kp,
            EventOrigin::Native,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                video_id: "BV1L1Fed0003".into(),
                cid: "203".into(),
                start_ms: 20_000,
                end_ms: 35_000,
                video_duration_ms: 100_000,
                category: "outro".into(),
                action_type: "skip".into(),
                description: String::new(),
                service: "Bilibili".into(),
                legacy_user_hash: None,
            })
            .unwrap(),
            now.saturating_sub(2_000),
            0,
        )
        .unwrap(),
        native_kp.suite(),
        native_kp.public_key_bytes().to_vec(),
    ));
    let rep = state
        .db
        .ingest_events(events, IngestSource::Local)
        .await
        .unwrap();
    assert_eq!(rep.inserted, 5);

    let policy = state.stats_policy();
    let own_bridge_pk = own_bridge_kp.pubkey_hex();
    let vouched_bridge_pk = vouched_bridge_kp.pubkey_hex();
    let native_pk = native_kp.pubkey_hex();

    {
        let p = policy.clone();
        let u_gen_c = u_gen.clone();
        let u_vouched_c = u_vouched.clone();
        let u_door_c = u_door.clone();
        let own_bpk = own_bridge_pk.clone();
        let vouched_bpk = vouched_bridge_pk.clone();
        let nat_pk = native_pk.clone();
        state
            .db
            .reader
            .with_db(move |conn| {
                // (a) Genesis legacy user: 1 visible (5 views), 1 downvoted (4 views), 1 hidden (3 views).
                let da_gen = bridge_namespaced_id(&own_bpk, &u_gen_c);
                let info_gen = query_bsb_user_info(conn, &p, &u_gen_c, &da_gen)?;
                assert_eq!(info_gen.segment_count, 1);
                assert_eq!(info_gen.ignored_segment_count, 2);
                assert_eq!(info_gen.view_count, 5);
                assert_eq!(info_gen.ignored_view_count, 7);
                let cs_gen = query_bsb_contribution_stats(conn, &p, &u_gen_c, &da_gen, now)?;
                assert_eq!(cs_gen.lifetime.submissions, 1);
                assert_eq!(cs_gen.lifetime.skips, 5);
                assert_eq!(cs_gen.recent_submissions.len(), 3);
                let us_gen = query_bsb_user_stats(conn, &p, &u_gen_c, &da_gen, false, false)?;
                assert_eq!(us_gen["overallStats"]["segmentCount"].as_u64(), Some(1));
                let vs_gen = query_bsb_user_views_and_saved(conn, &p, &u_gen_c, &da_gen)?;
                assert!(vs_gen.has_views_row && vs_gen.has_saved_row);
                assert_eq!(vs_gen.view_count, 12);

                // (b) Vouched bridge user, (c) Unvouched own-door bridge user, (d) Native author,
                // (e) Bridge operator's own `bridge_pubkey` (matched via partial `idx_seg_author_all`).
                for uid in [&u_vouched_c, &u_door_c, &nat_pk, &vouched_bpk] {
                    let da = bridge_namespaced_id(&own_bpk, uid);
                    let info = query_bsb_user_info(conn, &p, uid, &da)?;
                    assert_eq!(info.segment_count, 1, "userInfo failed for {uid}");
                    let cs = query_bsb_contribution_stats(conn, &p, uid, &da, now)?;
                    assert_eq!(cs.lifetime.submissions, 1, "contributionStats failed for {uid}");
                    let us = query_bsb_user_stats(conn, &p, uid, &da, false, false)?;
                    assert_eq!(
                        us["overallStats"]["segmentCount"].as_u64(),
                        Some(1),
                        "userStats failed for {uid}"
                    );
                    let vs = query_bsb_user_views_and_saved(conn, &p, uid, &da)?;
                    assert!(vs.has_views_row && vs.has_saved_row, "views/saved failed for {uid}");
                }
                Ok(())
            })
            .await
            .unwrap();
    }

    // Ban genesis legacy user -> exercises `rematerialize_dirty_from_trust_diff` and `collect_view_delta`
    // via `segments_view WHERE contributor_id = ?1 AND origin = 'genesis'`.
    let ban_ev = SignedEvent::build_and_sign(
        &anchor_kp,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::LegacyUser,
            subject_id: u_gen.clone(),
            action: TrustAction::Ban,
            category: None,
            service: None,
            reason: "l1-ban-check".into(),
            expires_at: None,
            subject_ids: Vec::new(),
        })
        .unwrap(),
        now.saturating_sub(1_000),
        0,
    )
    .unwrap();
    let ban_rep = state
        .db
        .ingest_events(
            vec![(ban_ev, anchor_kp.suite(), anchor_kp.public_key_bytes().to_vec())],
            IngestSource::Local,
        )
        .await
        .unwrap();
    assert_eq!(ban_rep.inserted, 1);

    let policy_after = state.stats_policy();
    let u_gen_c = u_gen.clone();
    let own_bpk = own_bridge_pk.clone();
    state
        .db
        .reader
        .with_db(move |conn| {
            let da = bridge_namespaced_id(&own_bpk, &u_gen_c);
            let info = query_bsb_user_info(conn, &policy_after, &u_gen_c, &da)?;
            assert_eq!(info.segment_count, 0, "banned genesis legacy user must have 0 visible segments");
            assert_eq!(info.ignored_segment_count, 3);
            Ok(())
        })
        .await
        .unwrap();
    let tot_after = state
        .db
        .store_query_total_stats(state.stats_policy())
        .await
        .unwrap();
    // 3 federated visible segments remain; the 1 visible genesis segment was hidden by the ban.
    assert_eq!(tot_after.segments, 3);
    drop(state);

    // 3. Space-savings check on a 5,000-row 64-hex `userID` synthetic genesis database
    //    (L1 redundant user index savings over L2 single-table base).
    let zip_5k = tmp.as_path().join("genesis_5k.zip");
    {
        let f = File::create(&zip_5k).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(
            b"videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n",
        )
        .unwrap();
        for i in 0..5_000u64 {
            let uuid = format!("{:064x}", i.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5);
            let uid = format!("{:064x}", (i % 1_000).wrapping_mul(0xBF58_476D_1CE4_E5B9));
            let vid = format!("BV1{:09}", i / 2);
            let line = format!(
                "{vid},10.0,25.0,1,0,{uuid},{uid},1700000000000,5,sponsor,skip,Bilibili,180.0,0,0,,1001,\n"
            );
            zw.write_all(line.as_bytes()).unwrap();
        }
        zw.finish().unwrap();
    }
    let mut bench_cfg = Config::default();
    bench_cfg.node.db_path = tmp.as_path().join("bench_5k.db");
    DbHandle::import_genesis(&bench_cfg, &zip_5k, None).unwrap();
    let l1_l2_bytes = std::fs::metadata(&bench_cfg.node.db_path).unwrap().len();
    {
        let conn = rusqlite::Connection::open(&bench_cfg.node.db_path).unwrap();
        conn.execute_batch(
            "UPDATE segments_view SET author = 'genesis:' || contributor_id WHERE has_genesis_base = 1;
             CREATE INDEX idx_seg_contributor ON segments_view(contributor_id) WHERE hidden = 0 AND votes > -2;
             DROP INDEX idx_seg_author_all;
             CREATE INDEX idx_seg_author_all ON segments_view(author);
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
    }
    let with_redundant_indexes_bytes = std::fs::metadata(&bench_cfg.node.db_path).unwrap().len();
    let saved_pct = ((with_redundant_indexes_bytes.saturating_sub(l1_l2_bytes)) as f64
        / with_redundant_indexes_bytes as f64)
        * 100.0;
    println!(
        "L1_SPACE_SAVINGS_5K l1_l2_bytes={l1_l2_bytes} with_redundant_indexes_bytes={with_redundant_indexes_bytes} saved_pct={saved_pct:.2}%"
    );
    assert!(
        l1_l2_bytes < with_redundant_indexes_bytes && saved_pct >= 12.0,
        "expected >=12% space savings from L1 index pruning, got {saved_pct:.2}% ({l1_l2_bytes} vs {with_redundant_indexes_bytes})"
    );
}

#[test]
fn l2_single_table_merge_migration_fingerprint_and_half_disk_size() {
    let tmp = crate::common::temp_dir("l2_single_table_merge");

    // 1. Construct a genuine pre-L2 two-table SQLite database (with separate `genesis_segments`
    //    and 21-column `segments_view` lacking `has_genesis_base`/`base_*`), including one genesis
    //    row whose live `votes`, `category`, and `cid` were already mutated by federated events.
    let legacy_db = tmp.as_path().join("pre_l2.db");
    let uid_a = "a".repeat(64);
    let uid_b = "b".repeat(64);
    let h1 = video_id_sha256_hex("BV1MigTest001");
    let h2 = video_id_sha256_hex("BV1MigTest002");
    {
        let conn = rusqlite::Connection::open(&legacy_db).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE genesis_segments (
                segment_id TEXT PRIMARY KEY,
                video_id TEXT NOT NULL,
                cid TEXT NOT NULL DEFAULT '',
                hash_full TEXT NOT NULL,
                hash_prefix4 TEXT NOT NULL,
                start_ms INTEGER NOT NULL,
                end_ms INTEGER NOT NULL,
                video_duration_ms INTEGER NOT NULL DEFAULT 0,
                category TEXT NOT NULL,
                action_type TEXT NOT NULL DEFAULT 'skip',
                description TEXT NOT NULL DEFAULT '',
                service TEXT NOT NULL DEFAULT 'Bilibili',
                legacy_user_id TEXT NOT NULL DEFAULT '',
                time_submitted_ms INTEGER NOT NULL DEFAULT 0,
                base_votes INTEGER NOT NULL DEFAULT 0,
                base_locked INTEGER NOT NULL DEFAULT 0,
                base_hidden INTEGER NOT NULL DEFAULT 0,
                base_shadow_hidden INTEGER NOT NULL DEFAULT 0,
                base_views INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX idx_gen_vid ON genesis_segments(video_id);
            CREATE INDEX idx_gen_legacy_user ON genesis_segments(legacy_user_id);
            CREATE TABLE genesis_lock_categories (
                video_id TEXT NOT NULL,
                category TEXT NOT NULL,
                action_type TEXT NOT NULL DEFAULT 'skip',
                reason TEXT NOT NULL DEFAULT '',
                service TEXT NOT NULL DEFAULT 'Bilibili',
                PRIMARY KEY (video_id, category, action_type, service)
            );
            CREATE TABLE genesis_vip_users (legacy_user_id TEXT PRIMARY KEY);
            CREATE TABLE user_names (public_user_id TEXT PRIMARY KEY, user_name TEXT NOT NULL);
            CREATE TABLE segments_view (
                segment_id TEXT PRIMARY KEY,
                video_id TEXT NOT NULL,
                cid TEXT NOT NULL DEFAULT '',
                hash_full TEXT NOT NULL,
                hash_prefix4 TEXT NOT NULL,
                start_ms INTEGER NOT NULL,
                end_ms INTEGER NOT NULL,
                video_duration_ms INTEGER NOT NULL DEFAULT 0,
                category TEXT NOT NULL,
                action_type TEXT NOT NULL DEFAULT 'skip',
                description TEXT NOT NULL DEFAULT '',
                service TEXT NOT NULL DEFAULT 'Bilibili',
                author TEXT NOT NULL DEFAULT '',
                contributor_id TEXT NOT NULL DEFAULT '',
                origin TEXT NOT NULL DEFAULT 'genesis',
                votes INTEGER NOT NULL DEFAULT 0,
                vote_score REAL NOT NULL DEFAULT 0.0,
                locked INTEGER NOT NULL DEFAULT 0,
                hidden INTEGER NOT NULL DEFAULT 0,
                views INTEGER NOT NULL DEFAULT 0,
                time_submitted_ms INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX idx_seg_contributor ON segments_view(contributor_id) WHERE hidden = 0 AND votes > -2;
            CREATE INDEX idx_seg_author_all ON segments_view(author);
            "#,
        )
        .unwrap();
        conn.execute(
            "INSERT INTO genesis_segments VALUES
             ('g-mig-1','BV1MigTest001','1001',?1,?2,10000,30000,120000,'sponsor','skip','desc1','YouTube',?3,1700000001000,2,0,0,0,15),
             ('g-mig-2','BV1MigTest002','2002',?4,?5,5000,15000,90000,'intro','skip','desc2','Bilibili',?6,1700000002000,0,1,0,1,7)",
            rusqlite::params![&h1, &h1[..4], &uid_a, &h2, &h2[..4], &uid_b],
        )
        .unwrap();
        // `g-mig-1` already has mutated live `cid='9999'`, `category='selfpromo'`, `votes=5`;
        // `g-mig-2` is intentionally omitted from `segments_view` to verify missing-row backfill too.
        conn.execute(
            "INSERT INTO segments_view VALUES
             ('g-mig-1','BV1MigTest001','9999',?1,?2,10000,30000,120000,'selfpromo','skip','desc1','YouTube',?3,?4,'genesis',5,5.0,0,0,15,1700000001000)",
            rusqlite::params![&h1, &h1[..4], format!("genesis:{uid_a}"), &uid_a],
        )
        .unwrap();
    }

    // Read-only CLI compatibility BEFORE migration: `compute_genesis_fingerprint` reads legacy table.
    let pre_fp = {
        let ro = rusqlite::Connection::open_with_flags(
            &legacy_db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        assert!(bsb_mesh::db::genesis::genesis_tables_have_any_rows(&ro).unwrap());
        bsb_mesh::db::genesis::compute_genesis_fingerprint(&ro)
            .unwrap()
            .expect("pre-L2 fingerprint must succeed read-only")
    };

    // Run `init_schema` -> triggers atomic L2 migration from `genesis_segments` into `segments_view`.
    {
        let conn = rusqlite::Connection::open(&legacy_db).unwrap();
        bsb_mesh::db::init_schema(&conn).unwrap();

        let legacy_tbl: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'genesis_segments'",
                [],
                |r| r.get(0),
            )
            .ok();
        assert!(legacy_tbl.is_none(), "L2 migration must drop genesis_segments");

        // Live mutated columns on `g-mig-1` preserved; `base_*` holds immutable genesis values; `author` cleared.
        let (cid, cat, votes, author, has_base, base_cid, base_cat, base_svc, base_votes): (
            String,
            String,
            i64,
            String,
            i64,
            String,
            String,
            String,
            i64,
        ) = conn
            .query_row(
                "SELECT cid, category, votes, author, has_genesis_base, base_cid, base_category, base_service, base_votes
                 FROM segments_view WHERE segment_id = 'g-mig-1'",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(cid, "9999");
        assert_eq!(cat, "selfpromo");
        assert_eq!(votes, 5);
        assert_eq!(author, "");
        assert_eq!(has_base, 1);
        assert_eq!(base_cid, "1001");
        assert_eq!(base_cat, "sponsor");
        assert_eq!(base_svc, "YouTube");
        assert_eq!(base_votes, 2);

        // Backfilled `g-mig-2` has `hidden = 1` (from `base_shadow_hidden = 1`) and `locked = 1`.
        let (hid2, shid2, lock2): (i64, i64, i64) = conn
            .query_row(
                "SELECT hidden, base_shadow_hidden, locked FROM segments_view WHERE segment_id = 'g-mig-2'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((hid2, shid2, lock2), (1, 1, 1));

        let post_fp = bsb_mesh::db::genesis::compute_genesis_fingerprint(&conn)
            .unwrap()
            .expect("post-L2 fingerprint");
        assert_eq!(
            post_fp, pre_fp,
            "L2 single-table merge must keep genesis_hash v2 byte-for-byte identical!"
        );
    }

    // 2. Measure total L1+L2 disk reduction vs pre-L1/L2 two-table layout on 5,000 realistic rows.
    let zip_5k = tmp.as_path().join("l2_5k.zip");
    {
        let f = File::create(&zip_5k).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(
            b"videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n",
        )
        .unwrap();
        for i in 0..5_000u64 {
            let uuid = format!("{:064x}", i.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x5A5A);
            let uid = format!("{:064x}", (i % 1_000).wrapping_mul(0xBF58_476D_1CE4_E5B9));
            let vid = format!("BV1{:09}", i / 2);
            let line = format!(
                "{vid},10.0,25.0,1,0,{uuid},{uid},1700000000000,5,sponsor,skip,Bilibili,180.0,0,0,,1001,sample description\n"
            );
            zw.write_all(line.as_bytes()).unwrap();
        }
        zw.finish().unwrap();
    }
    let mut l2_cfg = Config::default();
    l2_cfg.node.db_path = tmp.as_path().join("l2_5k.db");
    DbHandle::import_genesis(&l2_cfg, &zip_5k, None).unwrap();
    let l1_l2_bytes = std::fs::metadata(&l2_cfg.node.db_path).unwrap().len();

    // Reconstruct the full pre-L1+L2 two-table layout over the exact same 5,000 rows in a fresh DB.
    let pre_l1_l2_db = tmp.as_path().join("pre_l1_l2_5k.db");
    std::fs::copy(&l2_cfg.node.db_path, &pre_l1_l2_db).unwrap();
    {
        let conn = rusqlite::Connection::open(&pre_l1_l2_db).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE genesis_segments (
                segment_id TEXT PRIMARY KEY,
                video_id TEXT NOT NULL,
                cid TEXT NOT NULL DEFAULT '',
                hash_full TEXT NOT NULL,
                hash_prefix4 TEXT NOT NULL,
                start_ms INTEGER NOT NULL,
                end_ms INTEGER NOT NULL,
                video_duration_ms INTEGER NOT NULL DEFAULT 0,
                category TEXT NOT NULL,
                action_type TEXT NOT NULL DEFAULT 'skip',
                description TEXT NOT NULL DEFAULT '',
                service TEXT NOT NULL DEFAULT 'Bilibili',
                legacy_user_id TEXT NOT NULL DEFAULT '',
                time_submitted_ms INTEGER NOT NULL DEFAULT 0,
                base_votes INTEGER NOT NULL DEFAULT 0,
                base_locked INTEGER NOT NULL DEFAULT 0,
                base_hidden INTEGER NOT NULL DEFAULT 0,
                base_shadow_hidden INTEGER NOT NULL DEFAULT 0,
                base_views INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO genesis_segments
            SELECT segment_id, video_id, base_cid, hash_full, hash_prefix4,
                   start_ms, end_ms, video_duration_ms, base_category, action_type,
                   description, base_service, contributor_id, time_submitted_ms,
                   base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
            FROM segments_view WHERE has_genesis_base = 1;
            CREATE INDEX idx_gen_vid ON genesis_segments(video_id);
            CREATE INDEX idx_gen_legacy_user ON genesis_segments(legacy_user_id);
            UPDATE segments_view SET author = 'genesis:' || contributor_id WHERE has_genesis_base = 1;
            CREATE INDEX idx_seg_contributor ON segments_view(contributor_id) WHERE hidden = 0 AND votes > -2;
            DROP INDEX idx_seg_author_all;
            CREATE INDEX idx_seg_author_all ON segments_view(author);
            VACUUM;
            PRAGMA wal_checkpoint(TRUNCATE);
            "#,
        )
        .unwrap();
    }
    let pre_l1_l2_bytes = std::fs::metadata(&pre_l1_l2_db).unwrap().len();
    let total_saved_pct = ((pre_l1_l2_bytes.saturating_sub(l1_l2_bytes)) as f64
        / pre_l1_l2_bytes as f64)
        * 100.0;
    println!(
        "L1_L2_TOTAL_SPACE_SAVINGS_5K l1_l2_bytes={l1_l2_bytes} pre_l1_l2_bytes={pre_l1_l2_bytes} saved_pct={total_saved_pct:.2}%"
    );
    assert!(
        l1_l2_bytes < pre_l1_l2_bytes && total_saved_pct >= 45.0,
        "expected >=45% combined L1+L2 space reduction, got {total_saved_pct:.2}% ({l1_l2_bytes} vs {pre_l1_l2_bytes})"
    );
}

#[tokio::test]
async fn optional_hdd_covering_index_uses_index_only_scan_and_toggles_cleanly() {
    let tmp = crate::common::temp_dir("hdd_covering_idx");
    let zip_path = tmp.as_path().join("genesis.zip");
    build_synthetic_genesis_zip(&zip_path);

    let mut cfg = Config::default();
    cfg.node.db_path = tmp.as_path().join("bsb.db");
    cfg.node.node_key_path = tmp.as_path().join("node.key");
    cfg.node.bridge_key_path = tmp.as_path().join("bridge.key");
    DbHandle::import_genesis(&cfg, &zip_path, None).unwrap();

    let node_kp = NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap();
    let bridge_kp = NodeKeyPair::load_or_create(&cfg.node.bridge_key_path).unwrap();

    let explain = |conn: &rusqlite::Connection, sql: &str, params: &[&str]| -> Vec<String> {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        stmt.query_map(rusqlite::params_from_iter(params.iter()), |r| r.get::<_, String>(3))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };

    let check_state =
        |db_path: &Path| -> (bool, bool, bool, Vec<String>, Vec<String>, Vec<String>) {
            let conn = rusqlite::Connection::open(db_path).unwrap();
            let has_idx = |name: &str| -> bool {
                conn.query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?1",
                    [name],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap()
                    > 0
            };
            let p_skip = explain(
                &conn,
                bsb_mesh::db::repo::SQL_SKIP_SEGMENTS_PREFIX,
                &["abcd", "Bilibili"],
            );
            let p_bili_lbl = explain(
                &conn,
                bsb_mesh::db::repo::SQL_VIDEO_LABELS_PREFIX,
                &["abcd", "Bilibili"],
            );
            let p_yt_lbl = explain(
                &conn,
                bsb_mesh::db::repo::SQL_VIDEO_LABELS_PREFIX,
                &["abcd", "YouTube"],
            );
            (
                has_idx("idx_seg_hash4"),
                has_idx("idx_seg_full_labels"),
                has_idx("idx_seg_prefix_cover"),
                p_skip,
                p_bili_lbl,
                p_yt_lbl,
            )
        };

    // 1. Default (`hdd_covering_index = false`): composite `idx_seg_hash4(hash_prefix4, service, action_type)`
    //    (skipping 98% cross-site rows in the index key) + partial covering `idx_seg_full_labels`
    //    (100% COVERING INDEX for all-site `videoLabels` with near-zero disk footprint).
    assert!(!cfg.storage.hdd_covering_index);
    {
        let _db = DbHandle::open(&cfg, &node_kp, &bridge_kp).unwrap();
    }
    let (h4, fl, cov, p_skip, p_bili_lbl, p_yt_lbl) = check_state(&cfg.node.db_path);
    assert!(
        h4 && fl && !cov,
        "default SSD config must have composite idx_seg_hash4 + idx_seg_full_labels without idx_seg_prefix_cover"
    );
    assert!(
        p_skip
            .iter()
            .any(|p| p.contains("idx_seg_hash4 (hash_prefix4=? AND service=?)")),
        "SSD skipSegments must filter (hash_prefix4, service) in idx_seg_hash4, got {p_skip:?}"
    );
    assert!(
        p_bili_lbl
            .iter()
            .any(|p| p.contains("COVERING INDEX idx_seg_full_labels")),
        "SSD Bilibili videoLabels must use COVERING INDEX idx_seg_full_labels, got {p_bili_lbl:?}"
    );
    assert!(
        p_yt_lbl
            .iter()
            .any(|p| p.contains("COVERING INDEX idx_seg_full_labels")),
        "SSD YouTube videoLabels must use COVERING INDEX idx_seg_full_labels, got {p_yt_lbl:?}"
    );

    // 2. Opt-in (`hdd_covering_index = true`): drops `idx_seg_hash4` and uses `idx_seg_prefix_cover` as a
    //    100% COVERING INDEX for skipSegments. The small index of the labels stays.
    cfg.storage.hdd_covering_index = true;
    {
        let _db = DbHandle::open(&cfg, &node_kp, &bridge_kp).unwrap();
    }
    let (h4, fl, cov, p_skip, p_bili_lbl, p_yt_lbl) = check_state(&cfg.node.db_path);
    assert!(
        !h4 && fl && cov,
        "enabled hdd_covering_index must drop idx_seg_hash4, create idx_seg_prefix_cover and keep idx_seg_full_labels"
    );
    assert!(
        p_skip.iter().any(|p| p.contains("COVERING INDEX idx_seg_prefix_cover")),
        "HDD skipSegments must stay in the wide index, got {p_skip:?}"
    );
    for (label, plans) in [("Bilibili", &p_bili_lbl), ("YouTube", &p_yt_lbl)] {
        assert!(
            plans.iter().any(|p| p.contains("COVERING INDEX")),
            "HDD {label} videoLabels must not touch the table, got {plans:?}"
        );
    }
    // A run of buckets (a three-digit prefix) is one piece of the small index, in both layouts and
    // with or without statistics. Without that index SQLite would walk every segment of the site
    // for the same question, which is why the index is named in the query and only asked for when
    // it is there; until then the labels come from the wide index, bucket by bucket.
    {
        let conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
        let in_one_piece = bsb_mesh::db::repo::SQL_VIDEO_LABELS_IN_ONE_PIECE;
        let plan = explain(&conn, in_one_piece, &["Bilibili", "abc0", "abcf"]);
        assert!(
            plan.iter().any(|p| p.contains(
                "COVERING INDEX idx_seg_full_labels (action_type=? AND service=? AND hash_prefix4>? AND hash_prefix4<?)"
            )),
            "{plan:?}"
        );
        // Labels only (`?actionType=full`): their rows and no others are read from the table.
        for (sql, params) in [
            (bsb_mesh::db::repo::SQL_LABEL_SEGMENTS_PREFIX, &["abcd", "Bilibili"][..]),
            (bsb_mesh::db::repo::SQL_LABEL_SEGMENTS_LONG_PREFIX, &["abcd", "YouTube", "e", "eg"][..]),
        ] {
            let plan = explain(&conn, sql, params);
            assert!(
                plan.iter().any(|p| p.contains("INDEX idx_seg_full_labels (action_type=? AND service=? AND hash_prefix4=?)")),
                "{plan:?}"
            );
        }
        conn.execute("DROP INDEX idx_seg_full_labels", []).unwrap();
        let free = explain(&conn, &in_one_piece.replace("INDEXED BY idx_seg_full_labels", ""), &["Bilibili", "abc0", "abcf"]);
        assert!(!free.iter().any(|p| p.contains("COVERING INDEX")), "the trap is gone? {free:?}");
        assert!(conn.prepare(in_one_piece).is_err(), "an error, not a walk through the whole site");
        for site in ["Bilibili", "YouTube"] {
            let plan = explain(&conn, bsb_mesh::db::repo::SQL_VIDEO_LABELS_PREFIX, &["abcd", site]);
            assert!(plan.iter().any(|p| p.contains("COVERING INDEX idx_seg_prefix_cover")), "{site}: {plan:?}");
        }
    }
    // The node notices that it is missing, and adds it while it runs.
    {
        let db = DbHandle::open(&cfg, &node_kp, &bridge_kp).unwrap();
        assert!(db.missing_late_indexes().await.unwrap().contains(&"idx_seg_full_labels"));
        db.build_late_index(&cfg, "idx_seg_full_labels").await.unwrap();
        assert!(!db.missing_late_indexes().await.unwrap().contains(&"idx_seg_full_labels"));
    }

    // 3. Toggling back to `false` drops `idx_seg_prefix_cover` and restores SSD indexes.
    cfg.storage.hdd_covering_index = false;
    {
        let _db = DbHandle::open(&cfg, &node_kp, &bridge_kp).unwrap();
    }
    let (h4, fl, cov, _, _, _) = check_state(&cfg.node.db_path);
    assert!(
        h4 && fl && !cov,
        "disabling hdd_covering_index must drop idx_seg_prefix_cover and restore SSD indexes"
    );
}

#[tokio::test]
async fn optional_segment_response_cache_serves_gzip_and_raw_and_invalidates_per_prefix() {
    use std::io::Read;
    use std::sync::atomic::Ordering;

    // 1. Unit check: strict byte-bounded LRU eviction.
    let tiny = bsb_mesh::state::SegmentResponseCache::new(600);
    for i in 0..8usize {
        let body = format!("[{{\"idx\":{i},\"pad\":\"{}\"}}]", "x".repeat(120)).into_bytes();
        tiny.insert(
            format!("k{i}"),
            bsb_mesh::state::CachedSegmentResponse::from_json_bytes((1, 0), body),
        );
        assert!(tiny.used_bytes() <= 600, "cache exceeded byte cap: {}", tiny.used_bytes());
    }
    assert!(tiny.len() < 8, "oldest entries must have been evicted");

    // 2. End-to-end HTTP check with `segment_cache_mb = 4`.
    let tmp = crate::common::temp_dir("seg_cache_http");
    let zip_path = tmp.as_path().join("genesis.zip");
    build_synthetic_genesis_zip(&zip_path);

    let mut cfg = Config::default();
    cfg.node.db_path = tmp.as_path().join("bsb.db");
    cfg.node.node_key_path = tmp.as_path().join("node.key");
    cfg.node.bridge_key_path = tmp.as_path().join("bridge.key");
    cfg.bsb_api.segment_cache_mb = 4;
    cfg.bsb_api.empty_status = 404;
    cfg.network.submit_pow_bits = 0;
    cfg.network.vote_pow_bits = 0;
    cfg.network.council_notice_secs = 0;
    let kp = NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap();
    cfg.network.seed_keys = vec![kp.pubkey_hex()];
    DbHandle::import_genesis(&cfg, &zip_path, None).unwrap();

    let state = AppState::build(cfg).unwrap();
    assert!(state.segment_cache.is_enabled());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let base = format!("http://{addr}");

    // Disable reqwest auto-decompression so we verify exact Content-Encoding & single-pass gzip!
    let raw_client = reqwest::Client::builder().no_gzip().build().unwrap();
    let p_a = &video_id_sha256_hex("BV1ParityA001")[..4];
    let p_b = &video_id_sha256_hex("BV1LockTest01")[..4];
    assert_ne!(p_a, p_b);

    // First fetch of prefix A (miss -> populates cache with raw + pre-gzipped bytes).
    let r1 = raw_client
        .get(format!("{base}/api/skipSegments/{p_a}"))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert_eq!(
        r1.headers()
            .get(reqwest::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let etag_a = r1
        .headers()
        .get(reqwest::header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let gz_bytes = r1.bytes().await.unwrap();
    let mut dec = flate2::read::GzDecoder::new(&gz_bytes[..]);
    let mut plain_str = String::new();
    dec.read_to_string(&mut plain_str).unwrap();
    let v1: Value = serde_json::from_str(&plain_str).unwrap();
    assert_eq!(v1[0]["segments"].as_array().unwrap().len(), 2);
    assert_eq!(state.segment_cache.misses.load(Ordering::Relaxed), 1);

    // Second fetch of prefix A without Accept-Encoding -> cache HIT serving raw uncompressed JSON.
    let r2 = raw_client
        .get(format!("{base}/api/skipSegments/{p_a}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    assert!(r2.headers().get(reqwest::header::CONTENT_ENCODING).is_none());
    let v2: Value = r2.json().await.unwrap();
    assert_eq!(v1, v2);
    assert_eq!(state.segment_cache.hits.load(Ordering::Relaxed), 1);

    // Conditional If-None-Match -> 304 Not Modified from cache.
    let r304 = raw_client
        .get(format!("{base}/api/skipSegments/{p_a}"))
        .header("If-None-Match", &etag_a)
        .send()
        .await
        .unwrap();
    assert_eq!(r304.status(), 304);
    assert_eq!(state.segment_cache.hits.load(Ordering::Relaxed), 2);

    // Warm prefix B too (unrelated bucket).
    let rb1 = raw_client
        .get(format!("{base}/api/skipSegments/{p_b}"))
        .send()
        .await
        .unwrap();
    assert_eq!(rb1.status(), 200);

    // Negative lookup caches 404 without hitting DB twice.
    let r404_1 = raw_client
        .get(format!("{base}/api/skipSegments/ffff"))
        .send()
        .await
        .unwrap();
    assert_eq!(r404_1.status(), 404);
    let hits_before_404 = state.segment_cache.hits.load(Ordering::Relaxed);
    let r404_2 = raw_client
        .get(format!("{base}/api/skipSegments/ffff"))
        .send()
        .await
        .unwrap();
    assert_eq!(r404_2.status(), 404);
    assert_eq!(
        state.segment_cache.hits.load(Ordering::Relaxed),
        hits_before_404 + 1
    );

    // Ingest a new segment for BV1ParityA001 -> invalidates ONLY prefix A, leaving prefix B warm!
    let ev = SignedEvent::build_and_sign(
        &kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        json!({
            "video_id": "BV1ParityA001",
            "cid": "10001",
            "start_ms": 200_000,
            "end_ms": 215_000,
            "video_duration_ms": 360_000,
            "category": "outro",
            "action_type": "skip",
            "description": "new cached seg",
            "service": "Bilibili"
        }),
        now_unix_ms(),
        0,
    )
    .unwrap();
    let ing = state
        .verify_and_ingest_batch(vec![ev], IngestSource::Local)
        .await
        .unwrap();
    assert_eq!(ing.accepted, 1);

    // Prefix B must STILL be a cache HIT!
    let hits_before_b = state.segment_cache.hits.load(Ordering::Relaxed);
    let rb2 = raw_client
        .get(format!("{base}/api/skipSegments/{p_b}"))
        .send()
        .await
        .unwrap();
    assert_eq!(rb2.status(), 200);
    assert_eq!(
        state.segment_cache.hits.load(Ordering::Relaxed),
        hits_before_b + 1,
        "unrelated prefix4 must remain cached after write to another prefix4"
    );

    // Prefix A must immediately reflect the 3rd segment (0ms staleness)!
    let r_after = raw_client
        .get(format!("{base}/api/skipSegments/{p_a}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_after.status(), 200);
    let v_after: Value = r_after.json().await.unwrap();
    assert_eq!(
        v_after[0]["segments"].as_array().unwrap().len(),
        3,
        "prefix A cache entry must invalidate immediately after ingesting a segment for BV1ParityA001"
    );

    // 3. `/api/videoLabels/{prefix}` & `/api/videoLabels?videoID=...` share `SegmentResponseCache`
    //    (caching empty `200 []`, serving `304 Not Modified`, and invalidating per-prefix on `full` submit).
    let vl_empty1 = raw_client
        .get(format!("{base}/api/videoLabels/{p_a}"))
        .send()
        .await
        .unwrap();
    assert_eq!(vl_empty1.status(), 200);
    let vl_etag_empty = vl_empty1
        .headers()
        .get(reqwest::header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(vl_empty1.json::<Value>().await.unwrap(), json!([]));

    let hits_before_vl = state.segment_cache.hits.load(Ordering::Relaxed);
    let vl_304 = raw_client
        .get(format!("{base}/api/videoLabels/{p_a}"))
        .header("If-None-Match", &vl_etag_empty)
        .send()
        .await
        .unwrap();
    assert_eq!(vl_304.status(), 304);
    assert_eq!(
        state.segment_cache.hits.load(Ordering::Relaxed),
        hits_before_vl + 1,
        "videoLabels/{{prefix}} must hit SegmentResponseCache and short-circuit 304"
    );

    // Submit a `full` label on BV1ParityA001 -> invalidates cached `[]` immediately!
    let ev_full = SignedEvent::build_and_sign(
        &kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        json!({
            "video_id": "BV1ParityA001",
            "cid": "10001",
            "start_ms": 0,
            "end_ms": 0,
            "video_duration_ms": 360_000,
            "category": "sponsor",
            "action_type": "full",
            "description": "",
            "service": "Bilibili"
        }),
        now_unix_ms() + 10,
        0,
    )
    .unwrap();
    let ing_full = state
        .verify_and_ingest_batch(vec![ev_full], IngestSource::Local)
        .await
        .unwrap();
    assert_eq!(ing_full.accepted, 1);

    let vl_after = raw_client
        .get(format!("{base}/api/videoLabels/{p_a}"))
        .header("If-None-Match", &vl_etag_empty)
        .send()
        .await
        .unwrap();
    assert_eq!(vl_after.status(), 200, "stale ETag must not 304 after full label submit");
    let vl_json: Value = vl_after.json().await.unwrap();
    assert_eq!(vl_json[0]["videoID"], "BV1ParityA001");
    assert_eq!(vl_json[0]["segments"][0]["category"], "sponsor");

    // 4. Two-phase lazy tie-break hydration check: overlapping segments tied on `(locked, vote_tier)`
    //    must still prefer `has_genesis_base = 1` / earlier `time_submitted_ms` over a newer `0000...` ID.
    let ev_overlap_late = SignedEvent::build_and_sign(
        &kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        json!({
            "video_id": "BV1ParityA001",
            "cid": "10001",
            "start_ms": 10_000,
            "end_ms": 40_000,
            "video_duration_ms": 360_000,
            "category": "sponsor",
            "action_type": "skip",
            "description": "late challenger",
            "service": "Bilibili"
        }),
        now_unix_ms() + 50_000,
        0,
    )
    .unwrap();
    let challenger_id = ev_overlap_late.event_id.clone();
    state
        .verify_and_ingest_batch(vec![ev_overlap_late], IngestSource::Local)
        .await
        .unwrap();
    // Bump challenger votes in view to match genesis segment's vote tier (`votes = 5, vote_score = 5.0`)
    // and verify genesis row (`has_genesis_base = 1`) still wins via Phase-2 hydration!
    let genesis_uuid: String = state
        .db
        .reader
        .with_conn(|conn| {
            let guuid: String = conn.query_row(
                "SELECT segment_id FROM segments_view WHERE video_id = 'BV1ParityA001' AND has_genesis_base = 1 AND category = 'sponsor' LIMIT 1",
                [],
                |r| r.get(0),
            )?;
            let gvotes: i64 = conn.query_row(
                "SELECT votes FROM segments_view WHERE segment_id = ?1",
                [&guuid],
                |r| r.get(0),
            )?;
            Ok((guuid, gvotes))
        })
        .await
        .map(|(guuid, gvotes)| {
            let dbp = state.config.node.db_path.clone();
            let cid_cl = challenger_id.clone();
            let c = rusqlite::Connection::open(dbp).unwrap();
            c.execute(
                "UPDATE segments_view SET votes = ?1, vote_score = ?2 WHERE segment_id = ?3",
                rusqlite::params![gvotes, gvotes as f64, cid_cl],
            )
            .unwrap();
            guuid
        })
        .unwrap();
    state.db.segment_epochs.bump_all();
    let r_tie = raw_client
        .get(format!("{base}/api/skipSegments/{p_a}"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let returned_uuids: Vec<&str> = r_tie[0]["segments"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["UUID"].as_str())
        .collect();
    assert!(
        returned_uuids.contains(&genesis_uuid.as_str())
            && !returned_uuids.contains(&challenger_id.as_str()),
        "Phase-2 lazy hydration must preserve has_genesis_base tie-break winner; got {returned_uuids:?}"
    );
}

// ---------------------------------------------------------------------------
// Rule set 9 on both backends
// ---------------------------------------------------------------------------

/// What rule set 9 makes of one set of records, read through the storage abstraction only.
#[derive(Debug, PartialEq, Eq)]
struct Rules9Snapshot {
    regular: Vec<String>,
    /// `(segment, votes, category)` of the four genesis segments that are voted on.
    view: Vec<(String, i64, String)>,
    settlement: bsb_mesh::settlement::Plan,
    door_regular: (bool, bool),
    other_bridges: Vec<String>,
    /// The reads of a node's own door (`[risk]`): what the records say about the two legacy
    /// users,
    standing: (bsb_mesh::risk::Standing, bsb_mesh::risk::Standing),
    /// and of its operator's tools: who looks suspicious, what a list comes to (new, already
    /// said, unknown), and how many statements of the other anchor node wait to be seconded.
    operator: (Vec<String>, (usize, usize, usize), usize),
    /// This node's notes of what an unpinned peer brought: per peer `(records, authors)`, and
    /// the authors of one peer's records.
    sources: (Vec<(String, i64, i64)>, Vec<(String, i64)>),
}

/// The keys of the scenario, the same for both backends.
struct Rules9Keys {
    anchor: NodeKeyPair,
    bridge: NodeKeyPair,
    b: NodeKeyPair,
    bridge_b: NodeKeyPair,
    genesis: NodeKeyPair,
    regs: Vec<NodeKeyPair>,
    user: String,
    newcomer: String,
}

fn build_rules9_zip(path: &Path, user: &str, newcomer: &str) {
    let mut rows = String::from(
        "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n",
    );
    for i in 1..=4 {
        rows.push_str(&format!(
            "BVr9t{i},10.0,40.0,0,0,g-{i},{:064x},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n",
            1
        ));
    }
    for i in 0..5 {
        rows.push_str(&format!(
            "BVr9u{i},10.0,40.0,0,0,u-{i},{user},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n"
        ));
    }
    rows.push_str(&format!(
        "BVr9n0,10.0,40.0,0,0,n-0,{newcomer},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n"
    ));
    let f = File::create(path).unwrap();
    let mut zw = zip::ZipWriter::new(f);
    zw.start_file("sponsorTimes.csv", SimpleFileOptions::default()).unwrap();
    zw.write_all(rows.as_bytes()).unwrap();
    zw.finish().unwrap();
}

/// A node (anchor node A of two) on the backend `cfg` names.
fn rules9_node(mut cfg: Config, zip_path: &Path, keys: &Rules9Keys) -> AppState {
    let dir = cfg.node.db_path.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&dir).unwrap();
    keys.anchor.save_to_file(&cfg.node.node_key_path).unwrap();
    keys.bridge.save_to_file(&cfg.node.bridge_key_path).unwrap();
    let import_rep = DbHandle::import_genesis(&cfg, zip_path, None).unwrap();
    cfg.network.genesis_hash = import_rep.genesis_hash;
    cfg.network.seed_keys = vec![keys.anchor.pubkey_hex(), keys.b.pubkey_hex()];
    cfg.network.genesis_keys = vec![keys.genesis.pubkey_hex()];
    cfg.network.council_notice_secs = 0;
    cfg.network.submit_pow_bits = 4;
    cfg.network.vote_pow_bits = 4;
    cfg.federation.enabled = false;
    // (The segments of the regular keys arrive during the test.)
    cfg.settlement.min_age_days = 0;
    AppState::build(cfg).unwrap()
}

fn rules9_events(network: &str, keys: &Rules9Keys) -> Vec<SignedEvent> {
    use bsb_mesh::protocol::{
        CouncilAppointPayload, SegmentSubmitPayload, SegmentVotePayload, TrustAction,
        TrustAttestPayload, TrustSubjectType, VoteType,
    };
    let attest = |kp: &NodeKeyPair, st: TrustSubjectType, id: &str, more: &[String], action, cat: Option<&str>| {
        SignedEvent::build_and_sign(
            kp,
            EventOrigin::Native,
            EventKind::TrustAttest,
            serde_json::to_value(TrustAttestPayload {
                subject_type: st,
                subject_id: id.into(),
                action,
                category: cat.map(str::to_string),
                service: (st == TrustSubjectType::VideoCategory).then(|| "Bilibili".to_string()),
                reason: String::new(),
                expires_at: None,
                subject_ids: more.to_vec(),
            })
            .unwrap(),
            crate::common::monotonic_now_ms(),
            4,
        )
        .unwrap()
    };
    let vote = |kp: &NodeKeyPair, origin, target: &str, vt, cat: Option<&str>, legacy: Option<String>, at: u64| {
        SignedEvent::build_and_sign(
            kp,
            origin,
            EventKind::SegmentVote,
            serde_json::to_value(SegmentVotePayload {
                target_uuid: target.into(),
                service: "Bilibili".into(),
                rev: 1,
                vote_type: vt,
                category: cat.map(str::to_string),
                legacy_user_hash: legacy,
            })
            .unwrap(),
            at,
            4,
        )
        .unwrap()
    };
    let now = now_unix_ms();
    let (a, b) = (&keys.anchor, &keys.b);
    let mut events = vec![
        attest(a, TrustSubjectType::Pubkey, &keys.bridge.pubkey_hex(), &[], TrustAction::Trust, None),
        attest(&keys.bridge, TrustSubjectType::Pubkey, &a.pubkey_hex(), &[], TrustAction::Trust, None),
        attest(b, TrustSubjectType::Pubkey, &keys.bridge_b.pubkey_hex(), &[], TrustAction::Trust, None),
        attest(&keys.bridge_b, TrustSubjectType::Pubkey, &b.pubkey_hex(), &[], TrustAction::Trust, None),
    ];
    let mut list = vec![a.pubkey_hex(), b.pubkey_hex()];
    list.sort();
    events.push(
        SignedEvent::build_and_sign(
            &keys.genesis,
            EventOrigin::Native,
            EventKind::CouncilAppoint,
            serde_json::to_value(CouncilAppointPayload {
                network: network.to_string(),
                epoch: 1,
                sub_epoch: 0,
                seq: 0,
                anchors: list,
                rules_version: Some(bsb_mesh::network::RULES_V9),
                delegate_keys: vec![],
                delegates_required: 0,
            })
            .unwrap(),
            now,
            4,
        )
        .unwrap(),
    );
    // Three keys with five segments each, called regular by both anchor nodes, one record each.
    for (i, r) in keys.regs.iter().enumerate() {
        for j in 0..5 {
            events.push(
                SignedEvent::build_and_sign(
                    r,
                    EventOrigin::Native,
                    EventKind::SegmentSubmit,
                    serde_json::to_value(SegmentSubmitPayload {
                        video_id: format!("BVr9k{i}x{j}"),
                        cid: "100".into(),
                        start_ms: 10_000,
                        end_ms: 40_000,
                        video_duration_ms: 600_000,
                        category: "sponsor".into(),
                        action_type: "skip".into(),
                        description: "".into(),
                        service: "Bilibili".into(),
                        legacy_user_hash: None,
                    })
                    .unwrap(),
                    now,
                    4,
                )
                .unwrap(),
            );
        }
    }
    let mut regulars: Vec<String> = keys.regs.iter().map(|r| r.pubkey_hex()).collect();
    regulars.sort();
    for anchor in [a, b] {
        events.push(attest(anchor, TrustSubjectType::Pubkey, &regulars[0], &regulars[1..], TrustAction::Regular, None));
    }
    // The community takes g-1 out of service and moves g-2 to another category; the same votes
    // do not move g-3, whose target category the anchor nodes locked for that video.
    for anchor in [a, b] {
        events.push(attest(anchor, TrustSubjectType::VideoCategory, "BVr9t3", &[], TrustAction::Lock, Some("intro")));
    }
    for r in &keys.regs {
        events.push(vote(r, EventOrigin::Native, "g-1", VoteType::Down, None, None, now));
        events.push(vote(r, EventOrigin::Native, "g-2", VoteType::Category, Some("intro"), None, now));
        events.push(vote(r, EventOrigin::Native, "g-3", VoteType::Category, Some("intro"), None, now));
    }
    // One legacy user votes g-4 down at both anchor nodes: one vote, the newer.
    events.push(vote(&keys.bridge, EventOrigin::Bridge, "g-4", VoteType::Down, None, Some(keys.user.clone()), now - 2_000));
    events.push(vote(&keys.bridge_b, EventOrigin::Bridge, "g-4", VoteType::Down, None, Some(keys.user.clone()), now - 1_000));
    events
}

async fn rules9_snapshot(state: &AppState, events: &[SignedEvent], keys: &Rules9Keys) -> Rules9Snapshot {
    use bsb_mesh::db::backend::DbConnExt;
    let res = state
        .verify_and_ingest_batch(events.to_vec(), IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!((res.accepted, res.rejected), (events.len(), 0), "{:?}", res.errors.first());
    let trust = state.db.current_trust();
    assert!(trust.rules9());
    let mut regular: Vec<String> = trust.regular_pubkeys.iter().cloned().collect();
    regular.sort();
    let (user, newcomer) = (keys.user.clone(), keys.newcomer.clone());
    let own_bridge = keys.bridge.pubkey_hex();
    let now_ms = state.now_ms();
    let (trust_q, me) = (state.db.current_trust(), state.node_kp.pubkey_hex());
    // Two stored records and one this node does not have, as if an unpinned peer brought them.
    let brought = vec![events[0].event_id.clone(), events[1].event_id.clone(), "f".repeat(64)];
    state.db.note_event_sources("http://peer.example".into(), brought.clone(), now_ms).await.unwrap();
    // (A second peer that offers the same records is not the one they came from.)
    state.db.note_event_sources("http://later.example".into(), brought, now_ms).await.unwrap();
    let (view, door_regular, other_bridges, standing, operator, sources) = state
        .db
        .reader
        .with_db(move |conn| {
            let mut view = Vec::new();
            conn.query_each(
                "SELECT segment_id, votes, category FROM segments_view
                 WHERE segment_id IN ('g-1', 'g-2', 'g-3', 'g-4') ORDER BY segment_id",
                bsb_mesh::sql_params![],
                |r| {
                    view.push((r.get::<String>(0)?, r.get::<i64>(1)?, r.get::<String>(2)?));
                    Ok(())
                },
            )?;
            let door = (
                bsb_mesh::db::repo::legacy_user_is_regular(conn, &[user.as_str()], now_ms)?,
                bsb_mesh::db::repo::legacy_user_is_regular(conn, &[newcomer.as_str()], now_ms)?,
            );
            let others = bsb_mesh::db::repo::other_bridges_voted_through(conn, "g-4", &user, &own_bridge)?;
            let standing = (
                bsb_mesh::db::repo::contributor_standing(conn, &[user.as_str()], now_ms, 200)?,
                bsb_mesh::db::repo::contributor_standing(conn, &[newcomer.as_str()], now_ms, 200)?,
            );
            let suspects: Vec<String> = bsb_mesh::moderation::suspects(conn, &trust_q, now_ms)?
                .into_iter()
                .map(|s| s.subject_id)
                .collect();
            let (rows, invalid) = bsb_mesh::moderation::parse_list(
                &format!("subject_type,subject_id\nlegacy_user,{user}\npubkey,{}\n", "ab".repeat(32)),
                now_ms,
            );
            let plan = bsb_mesh::moderation::plan_list(conn, &trust_q, &me, rows, invalid, false, now_ms)?;
            let pending = bsb_mesh::moderation::pending_cosign(conn, &trust_q, &me, now_ms)?.len();
            let operator = (suspects, (plan.new, plan.already_said, plan.unknown.len()), pending);
            let sources = (
                bsb_mesh::db::repo::event_sources_by_peer(conn)?
                    .into_iter()
                    .map(|(peer, records, authors, _)| (peer, records, authors))
                    .collect::<Vec<_>>(),
                bsb_mesh::db::repo::event_source_authors(conn, "http://peer.example")?,
            );
            Ok((view, door, others, standing, operator, sources))
        })
        .await
        .unwrap();
    Rules9Snapshot {
        regular,
        view,
        settlement: bsb_mesh::settlement::run(state, true).await.unwrap(),
        door_regular,
        other_bridges,
        standing,
        operator,
        sources,
    }
}

/// Rule set 9 (regular keys in one record, community votes, the community's category and its
/// lock lookup, one legacy user one vote, the settlement's reads, the door's reads) gives the
/// same on SQLite and, when `BSB_TEST_POSTGRES_URL` is set, on PostgreSQL.
#[tokio::test]
async fn rule_set_9_gives_the_same_on_both_backends() {
    let tmp = crate::common::temp_dir("rules9_backends");
    let k = NodeKeyPair::generate;
    let keys = Rules9Keys {
        anchor: k(),
        bridge: k(),
        b: k(),
        bridge_b: k(),
        genesis: k(),
        regs: (0..3).map(|_| k()).collect(),
        user: format!("{:064x}", 0x5151),
        newcomer: format!("{:064x}", 0x5252),
    };
    let zip_path = tmp.as_path().join("database.zip");
    build_rules9_zip(&zip_path, &keys.user, &keys.newcomer);

    let mut sqlite_cfg = Config::default();
    let sqlite_dir = tmp.as_path().join("sqlite_node");
    sqlite_cfg.node.db_path = sqlite_dir.join("bsb-mesh.db");
    sqlite_cfg.node.node_key_path = sqlite_dir.join("node.key");
    sqlite_cfg.node.bridge_key_path = sqlite_dir.join("bridge.key");
    sqlite_cfg.storage.backend = "sqlite".into();
    let sqlite = rules9_node(sqlite_cfg, &zip_path, &keys);
    let events = rules9_events(&sqlite.db.network.network_id, &keys);
    let sq = rules9_snapshot(&sqlite, &events, &keys).await;

    let mut regulars: Vec<String> = keys.regs.iter().map(|r| r.pubkey_hex()).collect();
    regulars.sort();
    assert_eq!(sq.regular, regulars);
    assert_eq!(
        sq.view,
        vec![
            ("g-1".to_string(), -2, "sponsor".to_string()),
            ("g-2".to_string(), 0, "intro".to_string()),
            ("g-3".to_string(), 0, "sponsor".to_string()),
            ("g-4".to_string(), -1, "sponsor".to_string()),
        ]
    );
    // This node's own statements are in the records already: all three qualify, nothing to sign.
    assert_eq!((sq.settlement.qualify, sq.settlement.grant.len(), sq.settlement.revoke.len()), (3, 0, 0));
    assert_eq!(sq.door_regular, (true, false));
    assert!(sq.standing.0.regular() && !sq.standing.1.regular(), "{:?}", sq.standing);
    // The legacy user is known to this node, the key in the list is not.
    assert_eq!(sq.operator.1, (1, 0, 1));
    assert_eq!(sq.sources.0.len(), 1, "{:?}", sq.sources);
    assert_eq!((sq.sources.0[0].0.as_str(), sq.sources.0[0].1), ("http://peer.example", 2));
    assert_eq!(sq.other_bridges, vec![keys.bridge_b.pubkey_hex()]);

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
                     display_profiles, statements, daily_node_census, node_census_rollups, local_node_witnesses, \
                     daily_skip_counters, stats_rollups, local_skip_counters, \
                     user_names, segments_view, events_set_aside, events, keys, \
                     genesis_vip_users, lock_category_hashes, genesis_lock_categories, \
                     genesis_segments, peer_cursors, event_sources, meta CASCADE;",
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
            let postgres = rules9_node(pg_cfg, &zip_path, &keys);
            assert_eq!(postgres.db.network.network_id, sqlite.db.network.network_id);
            let pg = rules9_snapshot(&postgres, &events, &keys).await;
            assert_eq!(pg, sq, "rule set 9 diverged between SQLite and PostgreSQL");
        }
    }
}

/// Full-video labels by four and by three hex digits, of one video and in a batch, come out the
/// same on SQLite and, when `BSB_TEST_POSTGRES_URL` is set, on PostgreSQL.
#[tokio::test]
async fn video_label_answers_match_on_both_backends() {
    let tmp = crate::common::temp_dir("labels_backends");
    let ([a, b, d], c) = crate::client_compat::ids_sharing_three_digits();
    let zip_path = tmp.as_path().join("database.zip");
    {
        let mut zw = zip::ZipWriter::new(File::create(&zip_path).unwrap());
        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(
            format!(
                "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n\
                 {a},0,0,3,0,lb-a-11,u_lb,1700000001000,1,sponsor,full,Bilibili,300,0,0,,11,\n\
                 {a},0,0,9,0,lb-a-12s,u_lb,1700000002000,1,sponsor,full,Bilibili,300,0,0,,12,\n\
                 {a},0,0,0,1,lb-a-12p,u_lb,1700000003000,1,selfpromo,full,Bilibili,300,0,0,,12,\n\
                 {a},0,0,-2,0,lb-a-13,u_lb,1700000004000,1,sponsor,full,Bilibili,300,0,0,,13,\n\
                 {b},0,0,2,0,lb-b-21,u_lb,1700000006000,1,exclusive_access,full,Bilibili,300,0,0,,21,\n\
                 {c},0,0,2,0,lb-c-31,u_lb,1700000007000,1,sponsor,full,Bilibili,300,0,0,,31,\n\
                 {d},0,0,1,0,lb-d-41,u_lb,1700000008000,1,selfpromo,full,Bilibili,300,0,0,,41,\n"
            )
            .as_bytes(),
        )
        .unwrap();
        zw.finish().unwrap();
    }
    let batch = [b.as_str(), a.as_str(), "BV1NoLabel01", c.as_str(), d.as_str()];

    let mut sqlite_cfg = Config::default();
    let sqlite_dir = tmp.as_path().join("sqlite_node");
    sqlite_cfg.node.db_path = sqlite_dir.join("bsb-mesh.db");
    sqlite_cfg.node.node_key_path = sqlite_dir.join("node.key");
    sqlite_cfg.node.bridge_key_path = sqlite_dir.join("bridge.key");
    sqlite_cfg.storage.backend = "sqlite".into();
    let sq = label_answers(sqlite_cfg, &zip_path, &a, &batch).await;
    assert_eq!(sq[0].as_array().unwrap().len(), 1, "four digits: {}", sq[0]);
    assert_eq!(sq[1].as_array().unwrap().len(), 3, "three digits: a, b and d: {}", sq[1]);
    assert_eq!(sq[2].as_array().unwrap().len(), 2, "one video: {}", sq[2]);
    assert_eq!(sq[3].as_array().unwrap().len(), 5, "batch: {}", sq[3]);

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
                     display_profiles, statements, daily_node_census, node_census_rollups, local_node_witnesses, \
                     daily_skip_counters, stats_rollups, local_skip_counters, \
                     user_names, segments_view, events_set_aside, events, keys, \
                     genesis_vip_users, lock_category_hashes, genesis_lock_categories, \
                     genesis_segments, peer_cursors, event_sources, meta CASCADE;",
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
            let pg = label_answers(pg_cfg, &zip_path, &a, &batch).await;
            assert_eq!(pg, sq, "full-video labels diverged between SQLite and PostgreSQL");
        }
    }
}

/// A node on `cfg` with the labels of `zip`, and its answers: `a`'s four-digit bucket, its three
/// digits, `a` alone, and the batch.
async fn label_answers(mut cfg: Config, zip: &Path, a: &str, batch: &[&str]) -> Vec<Value> {
    std::fs::create_dir_all(cfg.node.db_path.parent().unwrap()).unwrap();
    let import = DbHandle::import_genesis(&cfg, zip, None).unwrap();
    cfg.network.genesis_hash = import.genesis_hash;
    let own = NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap();
    cfg.network.seed_keys = vec![own.pubkey_hex()];
    cfg.network.council_notice_secs = 0;
    cfg.federation.enabled = false;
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

    let http = reqwest::Client::new();
    let hash = video_id_sha256_hex(a);
    let mut answers = Vec::new();
    for path in [
        format!("/api/videoLabels/{}", &hash[..4]),
        format!("/api/videoLabels/{}", &hash[..3]),
        format!("/api/videoLabels?videoID={a}"),
    ] {
        let resp = http.get(format!("{url}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), 200, "{path}");
        answers.push(resp.json::<Value>().await.unwrap());
    }
    let resp = http
        .post(format!("{url}/api/videoLabels/batch"))
        .json(&json!({ "videoIDs": batch }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    answers.push(resp.json::<Value>().await.unwrap());
    server.abort();
    answers
}

/// The contribution page of the other network's extension (`/api/contributionStats` with `year`,
/// with and without `fields=calendar`) says the same on SQLite and, when `BSB_TEST_POSTGRES_URL`
/// is set, on PostgreSQL, with the index for contributors built on both.
#[tokio::test]
async fn contribution_page_matches_on_both_backends() {
    let tmp = crate::common::temp_dir("contrib_backends");
    let user = format!("{:064x}", 0xC0FFEE_u64);
    let other = format!("{:064x}", 0xBEEF_u64);
    let now_ms = bsb_mesh::protocol::now_unix_ms();
    let zip_path = tmp.as_path().join("database.zip");
    crate::client_compat::write_contribution_zip(&zip_path, [&user, &other], now_ms);

    let mut sqlite_cfg = Config::default();
    let sqlite_dir = tmp.as_path().join("sqlite_node");
    sqlite_cfg.node.db_path = sqlite_dir.join("bsb-mesh.db");
    sqlite_cfg.node.node_key_path = sqlite_dir.join("node.key");
    sqlite_cfg.node.bridge_key_path = sqlite_dir.join("bridge.key");
    sqlite_cfg.storage.backend = "sqlite".into();
    let sq = contribution_answers(sqlite_cfg, &zip_path, &user, now_ms, |cfg, sql| {
        rusqlite::Connection::open(&cfg.node.db_path).unwrap().execute_batch(sql).unwrap();
    })
    .await;
    let year = bsb_mesh::protocol::unix_ms_to_cst_date(now_ms)[..4].parse::<i64>().unwrap();
    crate::client_compat::their_extension_accepts(&sq[0], &user, year, false).unwrap();
    crate::client_compat::their_extension_accepts(&sq[1], &user, year, true).unwrap();
    assert_eq!(sq[0]["impact"].as_array().unwrap().iter().filter(|d| d["status"] != "unavailable").count(), 5);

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
                     display_profiles, statements, daily_node_census, node_census_rollups, local_node_witnesses, \
                     daily_skip_counters, stats_rollups, local_skip_counters, \
                     user_names, segments_view, events_set_aside, events, keys, \
                     genesis_vip_users, lock_category_hashes, genesis_lock_categories, \
                     genesis_segments, peer_cursors, event_sources, meta CASCADE;",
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
            let pg = contribution_answers(pg_cfg, &zip_path, &user, now_ms, |cfg, sql| {
                let url = cfg.storage.url.clone();
                let sql = sql.to_string();
                run_outside_tokio(move || {
                    PgConn::connect(&url).unwrap().execute_batch(&sql).unwrap();
                });
            })
            .await;
            // (`generatedAt` is the moment of answering.)
            let timeless = |mut v: Vec<Value>| {
                v[0].as_object_mut().unwrap().remove("generatedAt");
                v
            };
            assert_eq!(timeless(pg), timeless(sq), "the contribution page diverged between SQLite and PostgreSQL");
        }
    }
}

/// A node on `cfg` with `zip`, the counts of the contribution test put in by `put` (which gets the
/// SQL), and the index for contributors built: its page for `user` this year, then the calendar
/// alone.
async fn contribution_answers(
    mut cfg: Config,
    zip: &Path,
    user: &str,
    now_ms: u64,
    put: impl FnOnce(&Config, &str),
) -> Vec<Value> {
    std::fs::create_dir_all(cfg.node.db_path.parent().unwrap()).unwrap();
    let import = DbHandle::import_genesis(&cfg, zip, None).unwrap();
    cfg.network.genesis_hash = import.genesis_hash;
    let own = NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap();
    cfg.network.seed_keys = vec![own.pubkey_hex()];
    cfg.network.council_notice_secs = 0;
    cfg.federation.enabled = false;
    put(&cfg, &crate::client_compat::contribution_counts_sql(&own.pubkey_hex(), now_ms));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.node.listen = addr.to_string();
    cfg.node.public_url = url.clone();
    let state = AppState::build(cfg.clone()).unwrap();
    state.db.build_late_index(&cfg, "idx_seg_bili_contrib").await.unwrap();
    state.db.missing_late_indexes().await.unwrap();
    assert!(state.db.contributor_index_ready());
    let router = build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let http = reqwest::Client::new();
    let year = &bsb_mesh::protocol::unix_ms_to_cst_date(now_ms)[..4];
    let mut answers = Vec::new();
    for q in [
        format!("publicUserID={user}&year={year}"),
        format!("publicUserID={user}&year={year}&fields=calendar"),
    ] {
        let resp = http.get(format!("{url}/api/contributionStats?{q}")).send().await.unwrap();
        assert_eq!(resp.status(), 200, "{q}");
        answers.push(resp.json::<Value>().await.unwrap());
    }
    server.abort();
    answers
}
