use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::council::{ChainState, ChainStore};
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::traits::{EventStore, NodeCensusStore, StatsStore};
use bsb_mesh::federation::{
    run_node_presence_round, sync_one_peer_fast, sync_one_peer_node_census,
    sync_one_peer_stats_rollups, vouch_for_own_bridge,
};
use bsb_mesh::network::NetworkParams;
use bsb_mesh::protocol::{
    now_unix_ms, unix_ms_to_cst_date, DailySkipEntry, NodeCensusEntry, NodeReachability,
    SignedNodeCensusRollup, SignedStatsRollup,
};
use bsb_mesh::state::{
    bind_tcp_listener, is_private_ip, local_connect_url_for_listen, AppState,
};
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

#[test]
fn ipv6_ssrf_and_wildcard_listen_url_mapping() {
    // 1. Wildcard listen addresses map to loopback connect URLs for local CLI commands.
    assert_eq!(
        local_connect_url_for_listen("0.0.0.0:9876"),
        "http://127.0.0.1:9876"
    );
    assert_eq!(
        local_connect_url_for_listen("[::]:9876"),
        "http://[::1]:9876"
    );
    assert_eq!(
        local_connect_url_for_listen("[::1]:9876"),
        "http://[::1]:9876"
    );
    assert_eq!(
        local_connect_url_for_listen("127.0.0.1:8080"),
        "http://127.0.0.1:8080"
    );

    // 2. Private, loopback, link-local, ULA, and transition-embedded private IPv6 MUST be blocked.
    let blocked = [
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "fec0::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::127.0.0.1", // deprecated IPv4-compatible
        "64:ff9b::7f00:1", // NAT64 -> 127.0.0.1
        "64:ff9b:1::1", // RFC 8215 local-use NAT64
        "2002:7f00:0001::1", // 6to4 -> 127.0.0.1
        "2002:a9fe:a9fe::1", // 6to4 -> 169.254.169.254 (cloud metadata)
        "2002:0a00:0001::1", // 6to4 -> 10.0.0.1
        "2001:0000:4136:e378:8000:63bf:80ff:fffe", // Teredo -> obfuscated client 127.0.0.1
        "2001:0000:7f00:0001:8000:63bf:f7f7:f7f7", // Teredo -> server 127.0.0.1
        "2001:db8::1", // documentation
        "100::1", // discard-only
        "2001:2::1", // benchmarking
        "2001:20::1", // ORCHIDv2
    ];
    for raw in blocked {
        let ip: IpAddr = raw.parse().unwrap_or_else(|_| panic!("bad ip {raw}"));
        assert!(is_private_ip(ip), "expected {raw} to be blocked as private/reserved");
    }

    // 3. Global unicast IPv6 (including public 6to4 & public NAT64) MUST be allowed.
    let allowed = [
        "2606:4700:4700::1111",
        "2409:8a55:1234:5678::1",
        "2001:4860:4860::8888",
        "2002:0808:0808::1", // 6to4 embedding public 8.8.8.8
        "64:ff9b::0808:0808", // NAT64 embedding public 8.8.8.8
    ];
    for raw in allowed {
        let ip: IpAddr = raw.parse().unwrap_or_else(|_| panic!("bad ip {raw}"));
        assert!(!is_private_ip(ip), "expected global IPv6 {raw} to be allowed");
    }
}

fn make_cfg(dir: &Path, name: &str) -> Config {
    let mut cfg = Config::default();
    cfg.network.council_notice_secs = 0;
    cfg.network.submit_pow_bits = 4;
    cfg.network.vote_pow_bits = 4;
    let d = dir.join(name);
    std::fs::create_dir_all(&d).unwrap();
    cfg.node.db_path = d.join("bsb-mesh.db");
    cfg.node.node_key_path = d.join("node.key");
    cfg.node.bridge_key_path = d.join("bridge.key");
    cfg.node.read_pool_size = 4;
    cfg.node.trusted_proxies = vec!["::1/128".into(), "127.0.0.1/32".into()];
    cfg.federation.reject_private_peers = false;
    cfg.stats.enabled = true;
    cfg.stats.rollup_sign_interval_secs = 0;
    cfg
}

async fn spawn_on_addr(
    mut cfg: Config,
    bind_addr: SocketAddr,
    public_url_override: Option<String>,
) -> (AppState, SocketAddr, String, tokio::task::JoinHandle<()>) {
    let listener = bind_tcp_listener(bind_addr).unwrap();
    let local_addr = listener.local_addr().unwrap();
    let url = public_url_override.unwrap_or_else(|| format!("http://{local_addr}"));
    cfg.node.listen = local_addr.to_string();
    cfg.node.public_url = url.clone();
    let state = AppState::build(cfg).unwrap();
    let router = build_router(state.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (state, local_addr, url, handle)
}

#[tokio::test]
async fn pure_ipv6_federation_challenge_probe_and_dual_stack_listener() {
    let tmp = crate::common::temp_dir("ipv6_fed");
    let root = tmp.as_path();

    let mut cfg1 = make_cfg(root, "v6_anchor1");
    let mut cfg2 = make_cfg(root, "v6_anchor2");
    let mut cfg_dual = make_cfg(root, "dual_stack");

    let kp1 = NodeKeyPair::load_or_create(&cfg1.node.node_key_path).unwrap();
    let kp2 = NodeKeyPair::load_or_create(&cfg2.node.node_key_path).unwrap();
    let seeds = vec![kp1.pubkey_hex(), kp2.pubkey_hex()];
    for c in [&mut cfg1, &mut cfg2, &mut cfg_dual] {
        c.network.seed_keys = seeds.clone();
    }

    // 1. Bind two nodes strictly on IPv6 loopback `[::1]:0` and one node on dual-stack `[::]:0`.
    let (st1, _a1, url1, h1) = spawn_on_addr(cfg1, "[::1]:0".parse().unwrap(), None).await;
    let (st2, _a2, url2, h2) = spawn_on_addr(cfg2, "[::1]:0".parse().unwrap(), None).await;
    let (st_dual, dual_addr, _url_dual, h_dual) =
        spawn_on_addr(cfg_dual, "[::]:0".parse().unwrap(), Some(String::new())).await;

    assert!(url1.starts_with("http://[::1]:"), "unexpected IPv6 URL: {url1}");
    assert!(url2.starts_with("http://[::1]:"), "unexpected IPv6 URL: {url2}");

    // 2. Verify `[::]:port` dual-stack listener serves BOTH IPv6 `[::1]` and IPv4 `127.0.0.1`!
    let client = reqwest::Client::new();
    let dual_port = dual_addr.port();
    let r_v6 = client
        .get(format!("http://[::1]:{dual_port}/api/ready"))
        .send()
        .await
        .expect("IPv6 client must reach [::]:port dual-stack listener");
    assert_eq!(r_v6.status(), reqwest::StatusCode::OK);

    let r_v4 = client
        .get(format!("http://127.0.0.1:{dual_port}/api/ready"))
        .send()
        .await
        .expect("IPv4 client must reach [::]:port dual-stack listener");
    assert_eq!(r_v4.status(), reqwest::StatusCode::OK);

    // 3. Pure-IPv6 federation between `[::1]` anchor nodes + live challenge probe over IPv6!
    st1.peers.add_discovered(&url2);
    st2.peers.add_discovered(&url1);
    vouch_for_own_bridge(&st1).await.unwrap();
    vouch_for_own_bridge(&st2).await.unwrap();

    sync_one_peer_fast(&st1, &url2).await.unwrap();
    sync_one_peer_fast(&st2, &url1).await.unwrap();

    run_node_presence_round(&st1).await;
    run_node_presence_round(&st2).await;

    // Bridged submit & view via IPv6 X-Forwarded-For (`/64` bucketing) on node 1.
    let sub: Value = client
        .post(format!("{url1}/api/skipSegments"))
        .header("x-forwarded-for", "2409:8a55:1000:2000::1")
        .json(&json!({
            "videoID": "BV1IPv6Test01",
            "cid": "6001",
            "userID": "ipv6-user-alpha",
            "segments": [{
                "segment": [15.0, 40.0],
                "category": "sponsor",
                "actionType": "skip",
                "videoDuration": 300.0
            }]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let seg_id = sub[0]["UUID"].as_str().unwrap().to_string();

    // View ping from same `/64` (different host suffix) should work and flush into rollup.
    let view_resp = client
        .post(format!("{url1}/api/viewedVideoSponsorTime?UUID={seg_id}"))
        .header("x-forwarded-for", "2409:8a55:1000:2000::9999")
        .send()
        .await
        .unwrap();
    assert_eq!(view_resp.status(), reqwest::StatusCode::OK);
    st1.flush_view_buffer().await;

    // Sync events, skip rollups, and node census rollups over pure IPv6 `[::1]`.
    sync_one_peer_fast(&st2, &url1).await.unwrap();
    sync_one_peer_stats_rollups(&st2, &url1).await.unwrap();
    sync_one_peer_node_census(&st1, &url2).await.unwrap();
    sync_one_peer_node_census(&st2, &url1).await.unwrap();

    // Assert identical triple roots & that both IPv6 nodes were actively witnessed as `public`.
    let (_, _, ev1) = st1.db.reconcile_index.read().unwrap().summary();
    let (_, _, ev2) = st2.db.reconcile_index.read().unwrap().summary();
    assert_eq!(ev1, ev2);

    let sr1 = st1
        .db
        .store_query_stats_root_hash(st1.stats_policy())
        .await
        .unwrap();
    let sr2 = st2
        .db
        .store_query_stats_root_hash(st2.stats_policy())
        .await
        .unwrap();
    assert_eq!(sr1, sr2);

    let nr1 = st1
        .db
        .store_query_nodes_root_hash(st1.stats_policy())
        .await
        .unwrap();
    let nr2 = st2
        .db
        .store_query_nodes_root_hash(st2.stats_policy())
        .await
        .unwrap();
    assert_eq!(nr1, nr2);

    let ns: Value = client
        .get(format!("{url2}/api/nodeStats"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ns["totals"]["todayActiveNodes"].as_u64(), Some(2));
    assert_eq!(ns["totals"]["todayAnchorNodes"].as_u64(), Some(2));
    let nodes = ns["rows"].as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    assert!(
        nodes.iter().all(|n| n["reachability"] == "public"
            && n["witnessAnchorsToday"].as_u64() == Some(2)
            && n["publicUrl"].as_str().unwrap_or("").starts_with("http://[::1]:")),
        "both IPv6 anchors must be actively challenge-witnessed as public: {nodes:?}"
    );

    h1.abort();
    h2.abort();
    h_dual.abort();
    drop(st1);
    drop(st2);
    drop(st_dual);
}

#[tokio::test]
async fn council_chain_recovers_from_db_meta_mirror_and_draft_pruning_preserves_unsigned() {
    let tmp = crate::common::temp_dir("council_mirror_and_prune");
    let root = tmp.as_path();

    let mut cfg = make_cfg(root, "node");
    cfg.network.council_notice_secs = 60; // non-immediate network!
    let kp1 = NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap();
    let kp2 = NodeKeyPair::generate();
    cfg.network.seed_keys = vec![kp1.pubkey_hex(), kp2.pubkey_hex()];

    // Establish node as creator on first boot.
    let net = NetworkParams::resolve(&cfg.network, "none").unwrap();
    let chain_path = ChainStore::path_for(&cfg.node.db_path);
    ChainStore::write_file(&chain_path, &ChainState::of_a_creator(&net.definition_id)).unwrap();

    let state = AppState::build(cfg.clone()).unwrap();
    assert!(state.db.is_established(), "initial creator node must be established");
    let orig_chain = state.db.membership.chain.chain();
    assert!(orig_chain.established);

    // 1. Seed old signed + old unsigned + today drafts, then run maintenance.
    let today = unix_ms_to_cst_date(state.now_ms());
    let old_signed_date = "2020-01-01".to_string();
    let old_unsigned_date = "2020-01-02".to_string();

    // Flush view skips for all 3 dates.
    let drafts = state
        .db
        .flush_views(
            vec![
                (old_signed_date.clone(), "seg-old-signed".into(), 5),
                (old_unsigned_date.clone(), "seg-old-unsigned".into(), 3),
                (today.clone(), "seg-today".into(), 2),
            ],
            2_000,
        )
        .await
        .unwrap();
    assert_eq!(drafts.len(), 3);

    // Sign & store rollup ONLY for `old_signed_date` (leave `old_unsigned_date` unsigned!).
    let signed_skip_rollup = SignedStatsRollup::build_and_sign(
        &state.node_kp,
        old_signed_date.clone(),
        1,
        state.now_ms(),
        vec![DailySkipEntry {
            segment_id: "seg-old-signed".into(),
            skips: 5,
        }],
        0,
    )
    .unwrap();
    assert!(state
        .db
        .store_local_rollup(
            signed_skip_rollup,
            state.node_kp.suite(),
            state.node_kp.public_key_bytes().to_vec(),
        )
        .await
        .unwrap());

    // Witness entries for all 3 dates; sign & store census rollup ONLY for `old_signed_date`.
    let sample_entry = NodeCensusEntry {
        node_pubkey: state.node_kp.pubkey_hex(),
        bridge_pubkey: state.bridge_kp.pubkey_hex(),
        suite: state.node_kp.suite(),
        version: env!("CARGO_PKG_VERSION").into(),
        reachability: NodeReachability::Public,
        public_url: "https://node.example.test".into(),
        last_seen_ms: state.now_ms(),
        bridge_pubkey_b64: state.bridge_kp.public_key_b64().to_string(),
        bridge_bind_sig: state.own_bridge_bind_sig.clone(),
    };
    state
        .db
        .upsert_local_node_witnesses(
            vec![
                (old_signed_date.clone(), sample_entry.clone()),
                (old_unsigned_date.clone(), sample_entry.clone()),
                (today.clone(), sample_entry.clone()),
            ],
            false,
            1_000,
        )
        .await
        .unwrap();
    let signed_census = SignedNodeCensusRollup::build_and_sign(
        &state.node_kp,
        old_signed_date.clone(),
        1,
        state.now_ms(),
        vec![sample_entry],
        0,
    )
    .unwrap();
    assert!(state
        .db
        .store_local_node_census_rollup(
            signed_census,
            state.node_kp.suite(),
            state.node_kp.public_key_bytes().to_vec(),
        )
        .await
        .unwrap());

    let maint = state.db.run_maintenance().await.unwrap();
    assert_eq!(maint.pruned_skip_drafts, 1, "only old signed skip draft should be pruned");
    assert_eq!(maint.pruned_witness_drafts, 1, "only old signed witness draft should be pruned");

    // Verify old unsigned draft & today's draft survived, AND signed historical rollups survived!
    let (rem_skips, rem_witnesses, signed_rollups, signed_censuses): (i64, i64, i64, i64) = state
        .db
        .reader
        .with_db(|db| {
            use bsb_mesh::db::backend::DbConnExt;
            let a = db.query_row("SELECT COUNT(*) FROM local_skip_counters", bsb_mesh::sql_params![], |r| r.get(0))?;
            let b = db.query_row("SELECT COUNT(*) FROM local_node_witnesses", bsb_mesh::sql_params![], |r| r.get(0))?;
            let c = db.query_row("SELECT COUNT(*) FROM stats_rollups", bsb_mesh::sql_params![], |r| r.get(0))?;
            let d = db.query_row("SELECT COUNT(*) FROM node_census_rollups", bsb_mesh::sql_params![], |r| r.get(0))?;
            Ok((a, b, c, d))
        })
        .await
        .unwrap();
    assert_eq!(rem_skips, 2);
    assert_eq!(rem_witnesses, 2);
    assert_eq!(signed_rollups, 1);
    assert_eq!(signed_censuses, 1);

    // 2. Drop node, DELETE `<db_path>.council.json` from disk, and verify automatic recovery from `meta`!
    drop(state);
    assert!(chain_path.exists());
    std::fs::remove_file(&chain_path).unwrap();
    assert!(!chain_path.exists());

    let recovered = AppState::build(cfg).unwrap();
    assert!(
        chain_path.exists(),
        "missing council.json must be restored on disk from DB meta mirror"
    );
    assert!(
        recovered.db.is_established(),
        "recovered node must remain established instead of dropping to 503 NOT ESTABLISHED"
    );
    assert_eq!(
        recovered.db.membership.chain.chain().digest(),
        orig_chain.digest()
    );
}

async fn run_5000_row_batch_rollup_scenario(
    cfg: Config,
    node_kp: &NodeKeyPair,
    bridge_kp: &NodeKeyPair,
    stat_date: &str,
    now_ms: u64,
) -> (AppState, String, String) {
    let dir = cfg.node.db_path.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    node_kp.save_to_file(&cfg.node.node_key_path).unwrap();
    bridge_kp.save_to_file(&cfg.node.bridge_key_path).unwrap();

    let state = AppState::build(cfg).unwrap();

    // 1. Flush 1,000 view pings with duplicate segment IDs (tests aggregation + 400-row batch upsert).
    let view_items: Vec<(String, String, u64)> = (0..1_000usize)
        .map(|i| (stat_date.to_string(), format!("seg-{:05}", i % 450), 1))
        .collect();
    let drafts = state.db.flush_views(view_items, 5_000).await.unwrap();
    assert_eq!(drafts.len(), 1);
    assert_eq!(drafts[0].entries.len(), 450);

    // 2. Publish a full 5,000-entry SignedStatsRollup (chunks of 400 -> 13 batched SQL statements).
    let skip_entries: Vec<DailySkipEntry> = (0..5_000usize)
        .map(|i| DailySkipEntry {
            segment_id: format!("seg-{i:05}"),
            skips: ((i % 7) + 1) as u64,
        })
        .collect();
    let stats_rollup = SignedStatsRollup::build_and_sign(
        node_kp,
        stat_date.to_string(),
        2,
        now_ms,
        skip_entries,
        0,
    )
    .unwrap();
    assert!(state
        .db
        .store_local_stats_rollup(
            stats_rollup,
            node_kp.suite(),
            node_kp.public_key_bytes().to_vec(),
        )
        .await
        .unwrap());

    // 3. Publish a 500-entry SignedNodeCensusRollup (chunks of 300 -> 2 batched SQL statements).
    let census_entries: Vec<NodeCensusEntry> = (0..500usize)
        .map(|i| NodeCensusEntry {
            node_pubkey: format!("{i:064x}"),
            bridge_pubkey: format!("{:064x}", i + 10_000),
            suite: 1,
            version: "0.1.0".into(),
            reachability: if i % 2 == 0 {
                NodeReachability::Public
            } else {
                NodeReachability::Nat
            },
            public_url: if i % 2 == 0 {
                format!("https://n{i}.example.test")
            } else {
                String::new()
            },
            last_seen_ms: now_ms,
            bridge_pubkey_b64: String::new(),
            bridge_bind_sig: String::new(),
        })
        .collect();
    let census_rollup = SignedNodeCensusRollup::build_and_sign(
        node_kp,
        stat_date.to_string(),
        1,
        now_ms,
        census_entries,
        0,
    )
    .unwrap();
    assert!(state
        .db
        .store_local_node_census_rollup(
            census_rollup,
            node_kp.suite(),
            node_kp.public_key_bytes().to_vec(),
        )
        .await
        .unwrap());

    let (skip_cnt, census_cnt): (i64, i64) = state
        .db
        .reader
        .with_db(|db| {
            use bsb_mesh::db::backend::DbConnExt;
            let a = db.query_row("SELECT COUNT(*) FROM daily_skip_counters", bsb_mesh::sql_params![], |r| r.get(0))?;
            let b = db.query_row("SELECT COUNT(*) FROM daily_node_census", bsb_mesh::sql_params![], |r| r.get(0))?;
            Ok((a, b))
        })
        .await
        .unwrap();
    assert_eq!(skip_cnt, 5_000);
    assert_eq!(census_cnt, 500);

    let policy = state.stats_policy();
    let sr = state
        .db
        .store_query_stats_root_hash(policy.clone())
        .await
        .unwrap();
    let nr = state.db.store_query_nodes_root_hash(policy).await.unwrap();
    (state, sr, nr)
}

#[tokio::test]
async fn postgres_reconnect_statement_cache_and_5000_row_batch_rollup() {
    let tmp = crate::common::temp_dir("pg_reconnect_and_batch");
    let root = tmp.as_path();

    let node_kp = NodeKeyPair::generate();
    let bridge_kp = NodeKeyPair::generate();
    let now_ms = now_unix_ms();
    let stat_date = unix_ms_to_cst_date(now_ms);

    let mut sq_cfg = make_cfg(root, "sqlite_5k");
    sq_cfg.network.seed_keys = vec![node_kp.pubkey_hex()];
    let (sq_state, sq_sr, sq_nr) =
        run_5000_row_batch_rollup_scenario(sq_cfg, &node_kp, &bridge_kp, &stat_date, now_ms).await;
    drop(sq_state);

    #[cfg(feature = "postgres")]
    if let Ok(pg_url) = std::env::var("BSB_TEST_POSTGRES_URL") {
        let pg_url = pg_url.trim().to_string();
        if !pg_url.is_empty() {
            use bsb_mesh::db::backend::{pg::PgConn, run_outside_tokio, DbConn, DbConnExt};

            let clean_url = pg_url.clone();
            run_outside_tokio(move || {
                let conn = PgConn::connect(&clean_url).expect("connect BSB_TEST_POSTGRES_URL");
                conn.execute_batch(
                    "DROP TABLE IF EXISTS \
                     display_profiles, statements, daily_node_census, node_census_rollups, local_node_witnesses, \
                     daily_skip_counters, stats_rollups, local_skip_counters, \
                     user_names, segments_view, events_set_aside, events, keys, \
                     genesis_vip_users, lock_category_hashes, genesis_lock_categories, \
                     genesis_segments, peer_cursors, event_sources, meta CASCADE;",
                )
                .expect("clean postgres db");
            });

            let mut pg_cfg = make_cfg(root, "pg_5k");
            pg_cfg.network.council_notice_secs = 60;
            pg_cfg.network.seed_keys = vec![node_kp.pubkey_hex()];
            pg_cfg.storage.backend = "postgres".into();
            pg_cfg.storage.url = pg_url.clone();
            pg_cfg.storage.max_connections = 4;

            let net = NetworkParams::resolve(&pg_cfg.network, "none").unwrap();
            let pg_chain_path = ChainStore::path_for(&pg_cfg.node.db_path);
            ChainStore::write_file(&pg_chain_path, &ChainState::of_a_creator(&net.definition_id))
                .unwrap();

            let t0 = std::time::Instant::now();
            let (pg_state, pg_sr, pg_nr) = run_5000_row_batch_rollup_scenario(
                pg_cfg.clone(),
                &node_kp,
                &bridge_kp,
                &stat_date,
                now_ms,
            )
            .await;
            let batch_ms = t0.elapsed().as_millis();
            assert_eq!(pg_sr, sq_sr, "5000-row batched stats_root_hash must match SQLite");
            assert_eq!(pg_nr, sq_nr, "500-row batched nodes_root_hash must match SQLite");

            // Force-kill ALL other PostgreSQL backend connections (both read pool & writer!) via server SQL.
            let kill_url = pg_url.clone();
            let killed: i64 = run_outside_tokio(move || {
                let admin = PgConn::connect(&kill_url).expect("admin pg connect");
                admin
                    .query_row(
                        "SELECT COUNT(*) FROM (
                           SELECT pg_terminate_backend(pid)
                           FROM pg_stat_activity
                           WHERE datname = current_database() AND pid <> pg_backend_pid()
                         ) AS t",
                        bsb_mesh::sql_params![],
                        |r| r.get::<i64>(0),
                    )
                    .expect("terminate backends")
            });
            assert!(
                killed >= 2,
                "expected to terminate writer + read pool backends, killed={killed}"
            );

            // Immediately run BOTH reads (hitting terminated PostgresPool workers) and writes
            // (hitting terminated writer_loop PgConn) and verify 100% seamless auto-reconnect!
            for _ in 0..8 {
                let sr_after = pg_state
                    .db
                    .store_query_stats_root_hash(pg_state.stats_policy())
                    .await
                    .expect("PG read pool must auto-reconnect after pg_terminate_backend");
                assert_eq!(sr_after, pg_sr);
            }
            let ev_page = pg_state
                .db
                .store_query_events_since_seq(0, 10)
                .await
                .expect("PG event query must auto-reconnect");
            assert_eq!(ev_page.events.len(), 0);

            let flushed = pg_state
                .db
                .flush_views(vec![(stat_date.clone(), "seg-reconnect-1".into(), 4)], 5_000)
                .await
                .expect("PG writer_loop transaction must auto-reconnect after pg_terminate_backend");
            assert_eq!(flushed.len(), 1);

            pg_state
                .db
                .run_maintenance()
                .await
                .expect("PG maintenance must succeed after reconnect");

            // Also verify `council.json` recovery from PostgreSQL `meta` mirror when local file is lost!
            drop(pg_state);
            std::fs::remove_file(&pg_chain_path).unwrap();
            assert!(!pg_chain_path.exists());
            let reopened = AppState::build(pg_cfg).unwrap();
            assert!(pg_chain_path.exists());
            assert!(reopened.db.is_established());

            println!(
                "PG_HARDENING_OK batch_5000_ms={batch_ms} terminated_backends={killed} council_restored=true"
            );
        }
    }
}
