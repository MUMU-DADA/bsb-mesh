use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::federation::{
    run_node_presence_round, sync_one_peer_fast, sync_one_peer_node_census,
    sync_one_peer_stats_rollups, vouch_for_own_bridge, FedNodeChallengeResponse,
};
use bsb_mesh::protocol::NodeHeartbeatProof;
use bsb_mesh::state::AppState;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::net::TcpListener;

fn make_cfg(dir: &PathBuf, name: &str) -> Config {
    let mut cfg = Config::default();
    cfg.network.council_notice_secs = 0;
    cfg.network.submit_pow_bits = 6;
    cfg.network.vote_pow_bits = 4;
    let d = dir.join(name);
    std::fs::create_dir_all(&d).unwrap();
    cfg.node.db_path = d.join("bsb-mesh.db");
    cfg.node.node_key_path = d.join("node.key");
    cfg.node.bridge_key_path = d.join("bridge.key");
    cfg.node.read_pool_size = 4;
    cfg.federation.reject_private_peers = false;
    cfg.stats.enabled = true;
    cfg.stats.rollup_sign_interval_secs = 0;
    cfg
}

async fn spawn_node(
    mut cfg: Config,
    expose_public_url: bool,
) -> (AppState, String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.node.listen = addr.to_string();
    cfg.node.public_url = if expose_public_url {
        url.clone()
    } else {
        String::new()
    };
    cfg.federation.reject_private_peers = false;

    let state = AppState::build(cfg).unwrap();
    let router = build_router(state.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (state, url, handle)
}

#[tokio::test]
async fn e2e_node_census_witnessing_anti_sybil_attribution_and_local_monitor() {
    let tmp = crate::common::temp_dir("node_census");
    let root = tmp.as_path().to_path_buf();

    let mut cfg_a1 = make_cfg(&root, "anchor1");
    let mut cfg_a2 = make_cfg(&root, "anchor2");
    let mut cfg_pub = make_cfg(&root, "pub_comm");
    let mut cfg_nat = make_cfg(&root, "nat_comm");

    // Pre-generate anchor keys so all 4 nodes share the exact same network_id.
    let kp_a1 = NodeKeyPair::load_or_create(&cfg_a1.node.node_key_path).unwrap();
    let kp_a2 = NodeKeyPair::load_or_create(&cfg_a2.node.node_key_path).unwrap();
    let seeds = vec![kp_a1.pubkey_hex(), kp_a2.pubkey_hex()];
    for c in [&mut cfg_a1, &mut cfg_a2, &mut cfg_pub, &mut cfg_nat] {
        c.network.seed_keys = seeds.clone();
    }

    let (st_a1, url_a1, h_a1) = spawn_node(cfg_a1, true).await;
    let (st_a2, url_a2, h_a2) = spawn_node(cfg_a2, true).await;
    let (st_pub, url_pub, h_pub) = spawn_node(cfg_pub, true).await;
    let (st_nat, url_nat, h_nat) = spawn_node(cfg_nat, false).await;

    // Wire peers: anchors know each other + pub_comm; nat_comm knows both anchors.
    st_a1.peers.add_discovered(&url_a2);
    st_a1.peers.add_discovered(&url_pub);
    st_a2.peers.add_discovered(&url_a1);
    st_a2.peers.add_discovered(&url_pub);
    st_pub.peers.add_discovered(&url_a1);
    st_pub.peers.add_discovered(&url_a2);
    st_nat.peers.add_discovered(&url_a1);
    st_nat.peers.add_discovered(&url_a2);

    // Anchors vouch for their own bridges and all nodes handshake via fast sync.
    vouch_for_own_bridge(&st_a1).await.unwrap();
    vouch_for_own_bridge(&st_a2).await.unwrap();
    for (st, peers) in [
        (&st_a1, vec![&url_a2, &url_pub]),
        (&st_a2, vec![&url_a1, &url_pub]),
        (&st_pub, vec![&url_a1, &url_a2]),
        (&st_nat, vec![&url_a1, &url_a2]),
    ] {
        for p in peers {
            sync_one_peer_fast(st, p).await.unwrap();
        }
    }

    // 1. Anchors self-witness + actively challenge-probe each other & pub_comm (`public`).
    //    NAT community node fetches `/fed/v1/node-challenge` and posts `NodeHeartbeatProof` (`nat`).
    run_node_presence_round(&st_a1).await;
    run_node_presence_round(&st_a2).await;
    run_node_presence_round(&st_nat).await;

    // 2. Anti-Sybil per-IP daily admission cap: a 2nd distinct non-anchor NAT keypair from
    //    the same 127.0.0.1 IP on the same day MUST be rejected with 429 (`MAX_NAT_NODES_PER_IP_DAY = 1`),
    //    while anchor1 & anchor2 on 127.0.0.1 were exempt and witnessed cleanly!
    let client = reqwest::Client::new();
    let sybil_node = NodeKeyPair::generate();
    let sybil_bridge = NodeKeyPair::generate();
    let chal: FedNodeChallengeResponse = client
        .get(format!("{url_a1}/fed/v1/node-challenge"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(chal.is_anchor);
    let sybil_proof = NodeHeartbeatProof::build_and_sign(
        &sybil_node,
        &sybil_bridge,
        st_a1.db.network.network_id.clone(),
        st_a1.db.genesis_hash.as_ref().clone(),
        st_a1.now_ms(),
        "0.1.0".into(),
        String::new(),
        chal.challenge_token,
        chal.required_pow_bits,
    )
    .unwrap();
    let sybil_resp = client
        .post(format!("{url_a1}/fed/v1/node-heartbeat"))
        .json(&sybil_proof)
        .send()
        .await
        .unwrap();
    assert_eq!(
        sybil_resp.status(),
        reqwest::StatusCode::TOO_MANY_REQUESTS,
        "2nd non-anchor NAT node from same IP must hit daily admission cap"
    );

    // 3. Submit a segment and cast a vote through `pub_comm`'s legacy bridge API.
    let sub_resp: Value = client
        .post(format!("{url_pub}/api/skipSegments"))
        .json(&json!({
            "videoID": "BV1nodeCensus01",
            "cid": "1001",
            "userID": "legacy-user-pub-comm-001",
            "segments": [{
                "segment": [10.0, 25.0],
                "category": "sponsor",
                "actionType": "skip"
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
    let seg_uuid = sub_resp[0]["UUID"].as_str().unwrap().to_string();

    let vote_resp = client
        .post(format!(
            "{url_pub}/api/voteOnSponsorTime?UUID={seg_uuid}&userID=legacy-user-pub-comm-001&type=1"
        ))
        .send()
        .await
        .unwrap();
    assert!(vote_resp.status().is_success());

    // Sync events so anchor1 knows about `seg_uuid`, then record a skip view on anchor1 and flush.
    for (st, peers) in [
        (&st_a1, vec![&url_pub, &url_a2]),
        (&st_a2, vec![&url_a1, &url_pub]),
        (&st_pub, vec![&url_a1, &url_a2]),
        (&st_nat, vec![&url_a1, &url_a2]),
    ] {
        for p in peers {
            sync_one_peer_fast(st, p).await.unwrap();
        }
    }
    assert!(st_a1.record_view("203.0.113.42", &seg_uuid));
    st_a1.flush_view_buffer().await;

    // 4. Sync stats rollups & node census rollups across all 4 nodes (2 rounds for full convergence).
    for _ in 0..2 {
        for (st, peers) in [
            (&st_a1, vec![&url_a2, &url_pub]),
            (&st_a2, vec![&url_a1, &url_pub]),
            (&st_pub, vec![&url_a1, &url_a2]),
            (&st_nat, vec![&url_a1, &url_a2]),
        ] {
            for p in peers {
                sync_one_peer_fast(st, p).await.unwrap();
                sync_one_peer_stats_rollups(st, p).await.unwrap();
                sync_one_peer_node_census(st, p).await.unwrap();
            }
        }
    }

    // 5. Verify all 4 nodes converged on identical triple roots (`eventsRootXor`, `statsRootHash`, `nodesRootHash`)
    //    and identical `/api/nodeStats` scale & contribution attribution!
    let mut roots: Vec<(String, String, String)> = Vec::new();
    for url in [&url_a1, &url_a2, &url_pub, &url_nat] {
        let ns: Value = client
            .get(format!("{url}/api/nodeStats?days=14&sort=submissions&page=1&limit=20"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        assert_eq!(ns["totals"]["todayActiveNodes"], 4, "node {url}: {ns}");
        assert_eq!(ns["totals"]["todayAnchorNodes"], 2);
        assert_eq!(ns["totals"]["todayPublicCommunityNodes"], 1);
        assert_eq!(ns["totals"]["todayNatCommunityNodes"], 1);
        assert_eq!(ns["totals"]["lifetimeVerifiedNodes"], 4);
        assert_eq!(ns["totals"]["totalValidSubmissions"], 1, "node {url}: {ns}");
        assert_eq!(ns["totals"]["totalVotesRelayed"], 1, "node {url}: {ns}");
        assert_eq!(ns["totals"]["totalSkipsReported"], 1, "node {url}: {ns}");
        assert_eq!(ns["federation"]["reportingAnchors"], 2);

        let rows = ns["rows"].as_array().unwrap();
        let pub_row = rows
            .iter()
            .find(|r| r["nodePubkey"] == st_pub.node_kp.pubkey_hex())
            .expect("pub_comm must appear in node leaderboard");
        assert_eq!(pub_row["role"], "community");
        assert_eq!(pub_row["isSeed"], false);
        assert_eq!(pub_row["reachability"], "public");
        assert_eq!(pub_row["validSubmissions"], 1);
        assert_eq!(pub_row["bridgedSubmissions"], 1);
        assert_eq!(pub_row["votesRelayed"], 1);

        let a1_row = rows
            .iter()
            .find(|r| r["nodePubkey"] == st_a1.node_kp.pubkey_hex())
            .expect("anchor1 must appear in node leaderboard");
        assert_eq!(a1_row["role"], "anchor");
        assert_eq!(a1_row["isSeed"], true);
        assert_eq!(a1_row["reachability"], "public");
        assert_eq!(a1_row["skipsReported"], 1);
        assert_eq!(a1_row["savedMsReported"], 15_000);

        let nat_row = rows
            .iter()
            .find(|r| r["nodePubkey"] == st_nat.node_kp.pubkey_hex())
            .expect("nat_comm must appear in node leaderboard");
        assert_eq!(nat_row["role"], "community");
        assert_eq!(nat_row["isSeed"], false);
        assert_eq!(nat_row["reachability"], "nat");
        assert_eq!(nat_row["publicUrl"], "");

        roots.push((
            ns["federation"]["eventsRootXor"].as_str().unwrap().to_string(),
            ns["federation"]["statsRootHash"].as_str().unwrap().to_string(),
            ns["federation"]["nodesRootHash"].as_str().unwrap().to_string(),
        ));
    }
    assert!(
        roots.windows(2).all(|w| w[0] == w[1]),
        "all 4 nodes must converge on identical triple roots: {roots:?}"
    );
    assert!(!roots[0].2.is_empty());

    // 6. Verify `/api/nodeContribution`, `/api/localMonitor`, and new 6-tab HTML routes!
    let nc: Value = client
        .get(format!(
            "{url_a1}/api/nodeContribution?nodePubkey={}&days=30",
            st_pub.node_kp.pubkey_hex()
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(nc["node"]["role"], "community");
    assert_eq!(nc["node"]["isSeed"], false);
    assert_eq!(nc["node"]["validSubmissions"], 1);
    assert_eq!(nc["history"].as_array().unwrap().len(), 30);
    assert_eq!(nc["recentSegments"].as_array().unwrap().len(), 1);
    assert_eq!(nc["recentSegments"][0]["uuid"], seg_uuid);

    let mon: Value = client
        .get(format!("{url_a1}/api/localMonitor"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mon["scope"], "local_only");
    assert!(mon["traffic"]["total_requests"].as_u64().unwrap() > 0);
    assert_eq!(mon["traffic"]["minute_series"].as_array().unwrap().len(), 60);
    assert!(!mon["recent_events"].as_array().unwrap().is_empty());

    for path in ["/dashboard", "/stats/nodes", "/nodes", "/council", "/monitor"] {
        let resp = client.get(format!("{url_a1}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "path {path}");
        let html = resp.text().await.unwrap();
        assert!(html.contains("view-nodes"));
        assert!(html.contains("view-council"));
        assert!(html.contains("view-monitor"));
        assert!(
            !html.contains("tb-gov-stats"),
            "council voting-rate table must stay removed"
        );
        assert!(
            !html.contains("创世锚点"),
            "mixed term 创世锚点 must not appear"
        );
        assert!(
            !html.contains("议会锚点"),
            "mixed term 议会锚点 must not appear"
        );
        assert!(
            !html.contains("合规锚点"),
            "mixed term 合规锚点 must not appear"
        );
    }

    for h in [h_a1, h_a2, h_pub, h_nat] {
        h.abort();
    }
}

#[tokio::test]
async fn fast_sync_steps_over_trailing_autoincrement_seq_gap() {
    use std::sync::atomic::Ordering;

    let tmp = crate::common::temp_dir("tail_seq_gap");
    let root = tmp.as_path().to_path_buf();

    let mut cfg_a = make_cfg(&root, "node_a");
    let mut cfg_b = make_cfg(&root, "node_b");
    let kp_a = NodeKeyPair::load_or_create(&cfg_a.node.node_key_path).unwrap();
    let kp_b = NodeKeyPair::load_or_create(&cfg_b.node.node_key_path).unwrap();
    let seeds = vec![kp_a.pubkey_hex(), kp_b.pubkey_hex()];
    cfg_a.network.seed_keys = seeds.clone();
    cfg_b.network.seed_keys = seeds;

    let (st_a, url_a, h_a) = spawn_node(cfg_a, true).await;
    let (st_b, url_b, h_b) = spawn_node(cfg_b, true).await;
    st_a.peers.add_discovered(&url_b);
    st_b.peers.add_discovered(&url_a);

    // Produce real events on node B and sync once to establish baseline cursor.
    vouch_for_own_bridge(&st_b).await.unwrap();
    sync_one_peer_fast(&st_a, &url_b).await.unwrap();
    let seq_before = st_b.db.latest_seq.load(Ordering::Relaxed);
    assert!(seq_before >= 2);

    // Simulate a SQLite `INSERT OR IGNORE` AUTOINCREMENT hole at the tail:
    // `latest_seq` advances by 1 with no new row stored in `events`.
    st_b.db.latest_seq.store(seq_before + 1, Ordering::Relaxed);

    // First sync pulls the empty tail page and advances cursor past the dead gap.
    sync_one_peer_fast(&st_a, &url_b).await.unwrap();
    let peer = st_a
        .peers
        .list_all()
        .into_iter()
        .find(|p| p.url == url_b)
        .unwrap();
    assert_eq!(peer.remote_latest_seq, seq_before + 1);
    assert_eq!(peer.local_cursor_seq, seq_before + 1);

    // Second sync must short-circuit at `/fed/v1/info` without issuing another `/fed/v1/events` pull.
    let pulls_before = st_b.metrics.egress_pulls_served.load(Ordering::Relaxed);
    sync_one_peer_fast(&st_a, &url_b).await.unwrap();
    let pulls_after = st_b.metrics.egress_pulls_served.load(Ordering::Relaxed);
    assert_eq!(pulls_after, pulls_before, "caught-up peer must short-circuit /fed/v1/events");

    h_a.abort();
    h_b.abort();
}
