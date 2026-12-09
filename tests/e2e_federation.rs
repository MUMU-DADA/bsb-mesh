use bsb_mesh::api::build_router;
use bsb_mesh::config::{Config, TrustSourceConfig};
use bsb_mesh::crypto::{video_id_sha256_hex, NodeKeyPair};
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::federation::{
    poll_all_trust_sources, reconcile_with_peer, sync_one_peer_fast, FedIngestResponse,
};
use bsb_mesh::protocol::{
    now_unix_ms, EventKind, EventOrigin, SegmentSubmitPayload, SegmentVotePayload, SignedEvent,
    SignedTrustList, TrustAction, TrustAttestPayload, TrustSubjectType, VoteType,
};
use bsb_mesh::state::{is_allowed_peer_url, AppState};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bsb_mesh_e2e_{}_{}_{}",
        tag,
        std::process::id(),
        now_unix_ms()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn spawn_test_node(mut cfg: Config) -> (AppState, String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.node.listen = addr.to_string();
    cfg.node.public_url = url.clone();
    cfg.federation.reject_private_peers = false;
    cfg.pow.submit_bits = 8; // fast deterministic PoW in tests
    cfg.pow.vote_bits = 6;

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

fn make_node_cfg(dir: &PathBuf, name: &str) -> Config {
    let mut cfg = Config::default();
    let d = dir.join(name);
    std::fs::create_dir_all(&d).unwrap();
    cfg.node.db_path = d.join("bsb-mesh.db");
    cfg.node.node_key_path = d.join("node.key");
    cfg.node.bridge_key_path = d.join("bridge.key");
    cfg.node.read_pool_size = 4;
    cfg.federation.reject_private_peers = false;
    cfg
}

#[tokio::test]
async fn e2e_two_node_federation_reconcile_trust_and_bsb_compat() {
    let root = temp_dir("full");

    // 0. Create a mock genesis database.zip and import into BOTH Node A and Node B
    let genesis_zip = root.join("database.zip");
    {
        let f = File::create(&genesis_zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(
            b"videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n\
              BV14741127BN,10.0,40.0,3,0,legacy-genesis-uuid-01,legacy_author_1,1700000000000,100,intro,skip,Bilibili,600.0,0,0,,168885122,\n",
        )
        .unwrap();
        zw.finish().unwrap();
    }

    let cfg_a = make_node_cfg(&root, "node_a");
    let cfg_b = make_node_cfg(&root, "node_b");
    let rep_a = import_database_zip(&cfg_a.node.db_path, &genesis_zip).unwrap();
    let rep_b = import_database_zip(&cfg_b.node.db_path, &genesis_zip).unwrap();
    assert_eq!(rep_a.genesis_hash, rep_b.genesis_hash);

    // Prepare moderator key & empty initial trust list file
    let mod_kp = NodeKeyPair::generate();
    let trust_file = root.join("trust-list.json");
    let initial_tl = SignedTrustList::build_and_sign(&mod_kp, now_unix_ms(), vec![]).unwrap();
    std::fs::write(&trust_file, serde_json::to_string(&initial_tl).unwrap()).unwrap();

    let mut cfg_a = cfg_a;
    let mut cfg_b = cfg_b;
    let trust_src = TrustSourceConfig {
        name: "community-mod".into(),
        url: format!("file://{}", trust_file.display()),
        pubkey: mod_kp.pubkey_hex(),
        weight: 2.0,
        poll_interval_secs: 60,
    };
    cfg_a.trust_sources.push(trust_src.clone());
    cfg_b.trust_sources.push(trust_src);

    let (state_a, url_a, h_a) = spawn_test_node(cfg_a).await;
    let (state_b, url_b, h_b) = spawn_test_node(cfg_b).await;
    let http = reqwest::Client::new();

    // 1. Check /api/ready & genesis segment readable via BSB k-anonymity 4-hex prefix
    assert_eq!(
        http.get(format!("{url_a}/api/ready"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "OK"
    );
    let h4_gen = &video_id_sha256_hex("BV14741127BN")[..4];
    let gen_resp: Value = http
        .get(format!("{url_a}/api/skipSegments/{h4_gen}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gen_resp[0]["videoID"], "BV14741127BN");
    assert_eq!(gen_resp[0]["segments"][0]["UUID"], "legacy-genesis-uuid-01");

    // 2. Submit via Drop-in BSB Legacy Bridge on Node A (JSON segments[] batch)
    let bridge_res: Value = http
        .post(format!("{url_a}/api/skipSegments"))
        .json(&json!({
            "videoID": "BV1TestMesh01",
            "cid": "999001",
            "userID": "legacy-firefox-user-12345678",
            "videoDuration": 952.8,
            "segments": [{
                "segment": [177.0, 226.0],
                "category": "sponsor",
                "actionType": "skip",
                "description": "milk ad"
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bridge_uuid = bridge_res[0]["UUID"].as_str().unwrap().to_string();
    assert_eq!(bridge_uuid.len(), 64);

    // Read-your-own-writes immediately on Node A (both ?categories=[...] and ?category=...)
    let q1: Value = http
        .get(format!(
            "{url_a}/api/skipSegments?videoID=BV1TestMesh01&cid=999001&categories=[\"sponsor\"]"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q1.as_array().unwrap().len(), 1);
    assert_eq!(q1[0]["UUID"], bridge_uuid);

    let q2: Value = http
        .get(format!(
            "{url_a}/api/skipSegments?videoID=BV1TestMesh01&category=sponsor"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q2.as_array().unwrap().len(), 1);

    // 3. Submit a native Ed25519 SignedEvent directly to Node B
    let alice = NodeKeyPair::generate();
    let alice_ev = SignedEvent::build_and_sign(
        &alice,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: "BV1TestMesh02".into(),
            cid: "888002".into(),
            start_ms: 30_000,
            end_ms: 65_000,
            video_duration_ms: 500_000,
            category: "interaction".into(),
            action_type: "skip".into(),
            description: "".into(),
            service: "Bilibili".into(),
            legacy_user_hash: None,
        })
        .unwrap(),
        now_unix_ms(),
        8,
    )
    .unwrap();
    let ingest_b: FedIngestResponse = http
        .post(format!("{url_b}/fed/v1/events"))
        .json(&alice_ev)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ingest_b.accepted, 1);

    // Replay same event 2 more times -> strictly idempotent
    let replay_b: FedIngestResponse = http
        .post(format!("{url_b}/fed/v1/events"))
        .json(&alice_ev)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(replay_b.accepted, 0);
    assert_eq!(replay_b.duplicates, 1);

    // 4. Bidirectional Federation Sync:
    //    Node B pulls Node A via fast cursor; Node A reconciles Node B via 65,536-bucket prefix split!
    let pulled_b = sync_one_peer_fast(&state_b, &url_a).await.unwrap();
    assert_eq!(pulled_b, 1, "Node B should pull Node A's bridge event");

    let healed_a = reconcile_with_peer(&state_a, &url_b).await.unwrap();
    assert_eq!(
        healed_a, 1,
        "Node A should heal Node B's native event via prefix-split reconcile"
    );

    // Both nodes must now serve both BV1TestMesh01 and BV1TestMesh02 identically
    let check_b: Value = http
        .get(format!("{url_b}/api/skipSegments?videoID=BV1TestMesh01"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(check_b[0]["UUID"], bridge_uuid);

    let check_a: Value = http
        .get(format!("{url_a}/api/skipSegments?videoID=BV1TestMesh02"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(check_a[0]["UUID"], alice_ev.event_id);

    // 5. Out-of-order LWW-CRDT Vote test on genesis UUID (send rev=2 Down BEFORE late rev=1 Up!)
    let bob = NodeKeyPair::generate();
    let now = now_unix_ms();
    let v_rev2_down = SignedEvent::build_and_sign(
        &bob,
        EventOrigin::Native,
        EventKind::SegmentVote,
        serde_json::to_value(SegmentVotePayload {
            target_uuid: "legacy-genesis-uuid-01".into(),
            rev: 2,
            vote_type: VoteType::Down,
            category: None,
            legacy_user_hash: None,
        })
        .unwrap(),
        now,
        6,
    )
    .unwrap();
    let v_rev1_up = SignedEvent::build_and_sign(
        &bob,
        EventOrigin::Native,
        EventKind::SegmentVote,
        serde_json::to_value(SegmentVotePayload {
            target_uuid: "legacy-genesis-uuid-01".into(),
            rev: 1,
            vote_type: VoteType::Up,
            category: None,
            legacy_user_hash: None,
        })
        .unwrap(),
        now + 1000, // even with slightly higher timestamp, rev=2 MUST win!
        6,
    )
    .unwrap();

    // Ingest rev=2 first, then late rev=1
    state_a
        .verify_and_ingest_batch(vec![v_rev2_down], true)
        .await
        .unwrap();
    state_a
        .verify_and_ingest_batch(vec![v_rev1_up], true)
        .await
        .unwrap();

    let gen_after: Value = http
        .get(format!("{url_a}/api/skipSegments?videoID=BV14741127BN"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // Base genesis votes = 3; Bob's rev=2 Down (-1) must win over rev=1 Up -> 2
    assert_eq!(gen_after[0]["votes"], 2);

    // 6. Malicious Input Defense tests: tampered sig, insufficient PoW, future clock skew, SSRF private IP
    let mut bad_sig = alice_ev.clone();
    bad_sig.event_id = "0".repeat(64);
    let r_bad = state_a
        .verify_and_ingest_batch(vec![bad_sig], true)
        .await
        .unwrap();
    assert_eq!(r_bad.rejected, 1);

    let low_pow = SignedEvent::build_and_sign(
        &bob,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: "BV1LowPowTest".into(),
            cid: "".into(),
            start_ms: 1000,
            end_ms: 5000,
            video_duration_ms: 10000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            description: "".into(),
            service: "Bilibili".into(),
            legacy_user_hash: None,
        })
        .unwrap(),
        now_unix_ms(),
        0, // zero PoW bits (with overwhelming probability < 8 bits)
    )
    .unwrap();
    // Force test against strict 24-bit check directly
    let (h_lp, _) = low_pow.verify_hash_and_payload().unwrap();
    assert!(low_pow.check_pow(&h_lp, 24).is_err());

    let future_ev = SignedEvent::build_and_sign(
        &bob,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: "BV1FutureTest".into(),
            cid: "".into(),
            start_ms: 1000,
            end_ms: 5000,
            video_duration_ms: 10000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            description: "".into(),
            service: "Bilibili".into(),
            legacy_user_hash: None,
        })
        .unwrap(),
        now_unix_ms() + 600_000, // +10 minutes in future (> 5m max skew)
        8,
    )
    .unwrap();
    let r_fut = state_a
        .verify_and_ingest_batch(vec![future_ev], true)
        .await
        .unwrap();
    assert_eq!(r_fut.rejected, 1);

    // SSRF checks
    assert!(!is_allowed_peer_url("http://127.0.0.1:9876", true));
    assert!(!is_allowed_peer_url("https://169.254.169.254/latest", true));
    assert!(!is_allowed_peer_url("https://10.0.0.5", true));
    assert!(!is_allowed_peer_url("https://localhost", true));
    assert!(is_allowed_peer_url("https://bsb-peer.example.org", true));

    // 7. Subscribed Signed TrustList hides Alice's segment across BOTH nodes, then removing source reverts it!
    let hide_tl = SignedTrustList::build_and_sign(
        &mod_kp,
        now_unix_ms() + 10,
        vec![TrustAttestPayload {
            subject_type: TrustSubjectType::Segment,
            subject_id: alice_ev.event_id.clone(),
            action: TrustAction::Hide,
            category: None,
            reason: "false positive".into(),
            expires_at: None,
        }],
    )
    .unwrap();
    std::fs::write(&trust_file, serde_json::to_string(&hide_tl).unwrap()).unwrap();

    poll_all_trust_sources(&state_a).await;
    poll_all_trust_sources(&state_b).await;

    let hidden_a: Value = http
        .get(format!("{url_a}/api/skipSegments?videoID=BV1TestMesh02"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let hidden_b: Value = http
        .get(format!("{url_b}/api/skipSegments?videoID=BV1TestMesh02"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hidden_a.as_array().unwrap().len(), 0);
    assert_eq!(hidden_b.as_array().unwrap().len(), 0);

    // Unsubscribe trust source on Node A -> immutable event log intact, segment immediately restored!
    let remat = state_a
        .db
        .sync_configured_trust_sources(HashSet::new())
        .await
        .unwrap();
    assert!(remat >= 1);
    let restored_a: Value = http
        .get(format!("{url_a}/api/skipSegments?videoID=BV1TestMesh02"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(restored_a.as_array().unwrap().len(), 1);
    assert_eq!(restored_a[0]["UUID"], alice_ev.event_id);

    // 8. Async view counting + flush
    http.post(format!(
        "{url_a}/api/viewedVideoSponsorTime?UUID={}",
        alice_ev.event_id
    ))
    .send()
    .await
    .unwrap();
    state_a.flush_view_buffer().await;
    let stats_a: Value = http
        .get(format!("{url_a}/api/getTotalStats"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(stats_a["viewCount"].as_u64().unwrap() >= 101);

    // 9. Distributed network observability: sync Node B with Node A's new votes, verify identical root_xor_hash,
    //    security funnel counters, Prometheus /metrics, and built-in /dashboard HTML!
    state_b.peers.add_discovered(&url_a);
    let _ = sync_one_peer_fast(&state_b, &url_a).await.unwrap();
    let _ = reconcile_with_peer(&state_a, &url_b).await.unwrap();

    let net_a: Value = http
        .get(format!("{url_a}/fed/v1/network"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let net_b: Value = http
        .get(format!("{url_b}/fed/v1/network"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Mathematical proof of full event-set convergence across federated peers:
    assert_eq!(
        net_a["reconcile"]["root_xor_hash"],
        net_b["reconcile"]["root_xor_hash"],
        "Both nodes must have identical root_xor_hash after federation convergence"
    );
    assert!(net_a["security"]["rejected_future_skew"].as_u64().unwrap() >= 1);
    assert!(net_a["security"]["rejected_bad_payload_or_hash"].as_u64().unwrap() >= 1);
    assert!(net_b["security"]["ingress_duplicates"].as_u64().unwrap() >= 1);
    assert_eq!(net_b["peers"]["healthy"].as_u64().unwrap(), 1);
    assert_eq!(net_b["peers"]["list"][0]["genesis_match"], true);
    assert_eq!(net_b["peers"]["list"][0]["lag_events"], 0);

    let prom = http
        .get(format!("{url_a}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(prom.contains("bsb_mesh_events_total"));
    assert!(prom.contains("bsb_mesh_ingress_rejected_by_reason"));

    let dash = http
        .get(format!("{url_a}/dashboard"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(dash.contains("BSB-Mesh"));
    assert!(dash.contains("/fed/v1/network"));

    h_a.abort();
    h_b.abort();
    let _ = std::fs::remove_dir_all(&root);
}
