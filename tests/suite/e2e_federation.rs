use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::{bsb_public_user_id, video_id_sha256_hex, NodeKeyPair};
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::{
    reconcile_with_peer, sync_one_peer_fast, sync_one_peer_stats_rollups, vouch_for_own_bridge,
    FedIngestResponse, FedRollupIngestResponse,
};
use bsb_mesh::protocol::{
    now_unix_ms, unix_ms_to_cst_date, DailySkipEntry, EventKind, EventOrigin, SegmentSubmitPayload,
    SegmentVotePayload, SignedEvent, SignedStatsRollup, TrustAction, TrustAttestPayload,
    TrustSubjectType, VoteType,
};
use bsb_mesh::state::{is_allowed_peer_url, normalize_peer_url, AppState, SurgeMonitor};
use serde_json::{json, Value};
use std::fs::File;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;


fn temp_dir(tag: &str) -> crate::common::TempDir {
    crate::common::temp_dir(&format!("e2e_{tag}"))
}

async fn spawn_test_node(mut cfg: Config) -> (AppState, String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.node.listen = addr.to_string();
    cfg.node.public_url = url.clone();
    if cfg.node.trusted_proxies.is_empty() {
        cfg.node.trusted_proxies = vec!["127.0.0.1".into()];
    }
    cfg.federation.reject_private_peers = false;
    cfg.network.submit_pow_bits = 8; // fast deterministic PoW in tests
    cfg.network.vote_pow_bits = 6;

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
    // (No notice period: the anchor list follows from the records alone, as these tests assume.)
    cfg.network.council_notice_secs = 0;
    let d = dir.join(name);
    std::fs::create_dir_all(&d).unwrap();
    cfg.node.db_path = d.join("bsb-mesh.db");
    cfg.node.node_key_path = d.join("node.key");
    cfg.node.bridge_key_path = d.join("bridge.key");
    cfg.node.read_pool_size = 4;
    cfg.federation.reject_private_peers = false;
    // A small test network: one voucher is enough to make a key a member.
    cfg
}

/// Put keys on the starting member list of the test network.
fn seed(cfg: &mut Config, keys: &[&NodeKeyPair]) {
    for k in keys {
        cfg.network.seed_keys.push(k.pubkey_hex());
    }
}

/// The key a node started from `cfg` will sign with (created now if it does not exist yet).
fn node_key_of(cfg: &Config) -> NodeKeyPair {
    NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap()
}

/// A signed `trust.attest` event: what members publish instead of the old subscribed trust lists.
fn attest(
    kp: &NodeKeyPair,
    subject_type: TrustSubjectType,
    subject_id: &str,
    action: TrustAction,
    reason: &str,
) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type,
            subject_id: subject_id.into(),
            action,
            category: None,
            service: (subject_type == TrustSubjectType::VideoCategory).then(|| "Bilibili".to_string()),
            reason: reason.into(),
            expires_at: None,
            subject_ids: Vec::new(),
        })
        .unwrap(),
        crate::common::monotonic_now_ms(),
        8,
    )
    .unwrap()
}

/// Hand an event to each of the given nodes, as a client posting it would.
async fn publish(nodes: &[&AppState], ev: &SignedEvent) {
    for n in nodes {
        let res = n
            .verify_and_ingest_batch(vec![ev.clone()], IngestSource::DirectPost)
            .await
            .unwrap();
        assert_eq!(res.accepted + res.duplicates, 1, "{:?}", res.errors);
    }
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
    let rep_a = import_database_zip(&cfg_a.node.db_path, &genesis_zip, None).unwrap();
    let rep_b = import_database_zip(&cfg_b.node.db_path, &genesis_zip, None).unwrap();
    assert_eq!(rep_a.genesis_hash, rep_b.genesis_hash);

    // The network has one anchor node, Node A, whose operator moderates with the node's key.
    // Node B is an ordinary node of the same network. The anchor node is part of the network
    // definition, so it is the same in both configs.
    let mut cfg_a = cfg_a;
    let mut cfg_b = cfg_b;
    let key_a = node_key_of(&cfg_a);
    let mod_kp = key_a.clone();
    for cfg in [&mut cfg_a, &mut cfg_b] {
        seed(cfg, &[&key_a]);
    }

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
            service: "Bilibili".into(),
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
            service: "Bilibili".into(),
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
        .verify_and_ingest_batch(vec![v_rev2_down], IngestSource::DirectPost)
        .await
        .unwrap();
    state_a
        .verify_and_ingest_batch(vec![v_rev1_up], IngestSource::DirectPost)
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
        .verify_and_ingest_batch(vec![bad_sig], IngestSource::DirectPost)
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
        .verify_and_ingest_batch(vec![future_ev], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(r_fut.rejected, 1);

    // SSRF checks
    assert!(!is_allowed_peer_url("http://127.0.0.1:9876", true));
    assert!(!is_allowed_peer_url("https://169.254.169.254/latest", true));
    assert!(!is_allowed_peer_url("https://10.0.0.5", true));
    assert!(!is_allowed_peer_url("https://localhost", true));
    assert!(is_allowed_peer_url("https://bsb-peer.example.org", true));

    // 7. A member's signed attestation hides Alice's segment on BOTH nodes (it travels with the
    //    ordinary event sync, no node has to subscribe to anything), and taking it back restores it.
    let hide = attest(
        &mod_kp,
        TrustSubjectType::Segment,
        &alice_ev.event_id,
        TrustAction::Hide,
        "false positive",
    );
    publish(&[&state_a], &hide).await;
    let pulled = sync_one_peer_fast(&state_b, &url_a).await.unwrap();
    assert!(pulled >= 1, "the attestation reaches Node B like any other event");
    // Both consoles name the video the attestation is about, the one where it came in and the one
    // that pulled it (the attestation itself names only the segment).
    for u in [&url_a, &url_b] {
        let mon: Value = http.get(format!("{u}/api/localMonitor")).send().await.unwrap().json().await.unwrap();
        let listed = mon["recent_events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["event_id"] == hide.event_id.as_str())
            .unwrap_or_else(|| panic!("{u}: the attestation is listed: {mon}"))
            .clone();
        assert_eq!(listed["video_id"], "BV1TestMesh02", "{u}: {listed}");
    }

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

    // The same attestation signed by somebody who is not a member changes nothing anywhere.
    let nobody = NodeKeyPair::generate();
    let fake_hide = attest(
        &nobody,
        TrustSubjectType::Segment,
        &bridge_uuid,
        TrustAction::Hide,
        "not a member",
    );
    publish(&[&state_a, &state_b], &fake_hide).await;
    let still_there: Value = http
        .get(format!("{url_b}/api/skipSegments?videoID=BV1TestMesh01"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(still_there.as_array().unwrap().len(), 1);

    // The moderator takes the hide back -> the event log is intact, the segment is restored.
    tokio::time::sleep(std::time::Duration::from_millis(3)).await;
    let unhide = attest(
        &mod_kp,
        TrustSubjectType::Segment,
        &alice_ev.event_id,
        TrustAction::Revoke,
        "",
    );
    publish(&[&state_a, &state_b], &unhide).await;
    for url in [&url_a, &url_b] {
        let restored: Value = http
            .get(format!("{url}/api/skipSegments?videoID=BV1TestMesh02"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(restored.as_array().unwrap().len(), 1);
        assert_eq!(restored[0]["UUID"], alice_ev.event_id);
    }

    // 8. Async view counting + local anti-spam dedup + flush
    // Same IP pinging the same UUID twice within cooldown window must only count ONCE!
    http.post(format!(
        "{url_a}/api/viewedVideoSponsorTime?UUID={}",
        alice_ev.event_id
    ))
    .header("X-Forwarded-For", "203.0.113.10")
    .send()
    .await
    .unwrap();
    http.post(format!(
        "{url_a}/api/viewedVideoSponsorTime?UUID={}",
        alice_ev.event_id
    ))
    .header("X-Forwarded-For", "203.0.113.10")
    .send()
    .await
    .unwrap();
    // Second distinct client IP -> counted (+1, so Node A has 2 skips on Alice's 35s segment)
    http.post(format!(
        "{url_a}/api/viewedVideoSponsorTime?UUID={}",
        alice_ev.event_id
    ))
    .header("X-Forwarded-For", "203.0.113.11")
    .send()
    .await
    .unwrap();
    // Node A also records 1 skip on genesis 30s segment
    http.post(format!(
        "{url_a}/api/viewedVideoSponsorTime?UUID=legacy-genesis-uuid-01"
    ))
    .header("X-Forwarded-For", "203.0.113.12")
    .send()
    .await
    .unwrap();
    state_a.flush_view_buffer().await;

    // Node B independently records 1 skip on Alice's 35s segment and 1 skip on Bridge's 49s segment
    http.post(format!(
        "{url_b}/api/viewedVideoSponsorTime?UUID={}",
        alice_ev.event_id
    ))
    .header("X-Forwarded-For", "198.51.100.20")
    .send()
    .await
    .unwrap();
    http.post(format!(
        "{url_b}/api/viewedVideoSponsorTime?UUID={bridge_uuid}"
    ))
    .header("X-Forwarded-For", "198.51.100.21")
    .send()
    .await
    .unwrap();
    state_b.flush_view_buffer().await;

    let stats_a: Value = http
        .get(format!("{url_a}/api/getTotalStats"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // Genesis base_views=100 + Node A local (2 + 1) = 103 before syncing with Node B
    assert_eq!(stats_a["viewCount"].as_u64().unwrap(), 103);
    assert!(stats_a["minutesSaved"].as_f64().unwrap() > 0.0);

    // 9. Distributed network observability & CRDT Stats Convergence:
    //    Sync events AND signed daily stats rollups bidirectionally between Node A and Node B
    state_b.peers.add_discovered(&url_a);
    let _ = sync_one_peer_fast(&state_b, &url_a).await.unwrap();
    let _ = reconcile_with_peer(&state_a, &url_b).await.unwrap();

    let synced_ab = sync_one_peer_stats_rollups(&state_a, &url_b).await.unwrap();
    let synced_ba = sync_one_peer_stats_rollups(&state_b, &url_a).await.unwrap();
    assert_eq!(synced_ab, 0, "Node B is not an anchor node: its report is taken by nobody");
    assert_eq!(synced_ba, 1, "Node B should pull Node A's signed stats rollup");

    // Strict idempotency: syncing again MUST accept 0 new rollups and NEVER double-count!
    let replay_ab = sync_one_peer_stats_rollups(&state_a, &url_b).await.unwrap();
    assert_eq!(replay_ab, 0);

    // Verify 100% convergence on /api/overview, /api/communityStats, /api/leaderboard, /api/contributionStats!
    let ov_a: Value = http
        .get(format!("{url_a}/api/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ov_b: Value = http
        .get(format!("{url_b}/api/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // Expected totals:
    //   genesis base_views=100 (30s = 30_000ms -> 3_000_000ms)
    //   + Node A: 2*35_000ms (Alice) + 1*30_000ms (genesis) = 100_000ms (3 skips)
    //   (what Node B's viewers reported counts nowhere: Node B is not an anchor node)
    //   Total skips = 103, Total savedMs = 3_100_000, Today skips = 3, Today savedMs = 100_000
    assert_eq!(ov_a["totals"], ov_b["totals"]);
    assert_eq!(ov_a["totals"]["skips"], 103);
    assert_eq!(ov_a["totals"]["savedMs"], 3_100_000);
    assert_eq!(ov_a["totals"]["segments"], 3);
    assert_eq!(ov_a["totals"]["videos"], 3);
    assert_eq!(ov_a["totals"]["contributors"], 3);
    assert_eq!(ov_a["categories"], ov_b["categories"]);
    assert_eq!(ov_a["history"], ov_b["history"]);
    assert_eq!(
        ov_a["federation"]["statsRootHash"],
        ov_b["federation"]["statsRootHash"],
        "Both nodes must converge to the exact same statsRootHash"
    );
    assert_eq!(ov_a["federation"]["reportingNodes"], 1);

    let cs_a: Value = http
        .get(format!("{url_a}/api/communityStats"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cs_b: Value = http
        .get(format!("{url_b}/api/communityStats"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cs_a["totals"], cs_b["totals"]);
    assert_eq!(cs_a["totals"]["skips"], 3);
    assert_eq!(cs_a["totals"]["savedMs"], 100_000);
    // Whose work counted today: Alice (skipped, and submitted today), the genesis author
    // (skipped) and the bridge user (submitted today). Two of the three submitted today.
    assert_eq!(cs_a["totals"]["contributors"], 3, "{}", cs_a["totals"]);
    assert_eq!(cs_a["totals"]["submittersToday"], 2, "{}", cs_a["totals"]);
    assert_eq!(cs_a["topSegments"], cs_b["topSegments"]);
    // Alice's segment got 2 skips on Node A today -> must be #1 topSegment!
    assert_eq!(cs_a["topSegments"][0]["uuid"], alice_ev.event_id);
    assert_eq!(cs_a["topSegments"][0]["skips"], 2);
    assert_eq!(cs_a["topSegments"][0]["savedMs"], 70_000);

    // Nobody vouches for Node A's bridge yet, so its legacy users are namespaced under
    // `bridge:<short_author>:<lh>` (they cannot pass for genesis users) - and that on EVERY node,
    // Node A itself included: a node gives its own bridge no special treatment.
    for url in [&url_a, &url_b] {
        let lb: Value = http
            .get(format!("{url}/api/leaderboard?sort=submissions&page=1&limit=10"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            lb["rows"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["publicUserID"].as_str().unwrap_or("").starts_with("bridge:")),
            "a bridge nobody vouches for must be namespaced on {url}"
        );
    }

    // Node A is a member, so it vouches for its own bridge; in this test network one voucher is
    // enough. From then on both nodes show the plain legacy user ID.
    assert!(vouch_for_own_bridge(&state_a).await.unwrap());
    assert!(!vouch_for_own_bridge(&state_a).await.unwrap(), "only once");
    let _ = sync_one_peer_fast(&state_b, &url_a).await.unwrap();

    for sort in ["submissions", "saved", "skips"] {
        let lb_a: Value = http
            .get(format!("{url_a}/api/leaderboard?sort={sort}&page=1&limit=10"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let lb_b: Value = http
            .get(format!("{url_b}/api/leaderboard?sort={sort}&page=1&limit=10"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(lb_a["rows"], lb_b["rows"], "leaderboard sort={sort} must match identically");
        assert_eq!(lb_a["pagination"]["total"], 3);
        assert!(
            !lb_a["rows"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["publicUserID"].as_str().unwrap_or("").starts_with("bridge:")),
            "a vouched bridge's users appear under their own ID"
        );
    }

    let cstats_a: Value = http
        .get(format!(
            "{url_a}/api/contributionStats?publicUserID={}",
            alice.pubkey_hex()
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cstats_a["lifetime"]["submissions"], 1);
    assert_eq!(cstats_a["lifetime"]["skips"], 2);
    assert_eq!(cstats_a["lifetime"]["savedMs"], 70_000);

    // 10. A reporting node that misbehaves:
    let today = unix_ms_to_cst_date(now_unix_ms());
    let evil_node = NodeKeyPair::generate();

    // A report signed by a key that is not an anchor node of this network is not kept at all.
    let outsider_report = SignedStatsRollup::build_and_sign(
        &evil_node,
        today.clone(),
        1,
        now_unix_ms(),
        vec![DailySkipEntry {
            segment_id: alice_ev.event_id.clone(),
            skips: 10,
        }],
        0,
    )
    .unwrap();
    let r_out = state_a
        .verify_and_merge_rollups(vec![outsider_report])
        .await
        .unwrap();
    assert_eq!((r_out.accepted, r_out.rejected, r_out.invalid), (0, 1, 0));

    // The same key is the anchor node of another network (Node X). There its reports are read,
    // and the limits on what an anchor node can report apply.
    let mut cfg_x = make_node_cfg(&root, "node_x");
    seed(&mut cfg_x, &[&evil_node]);
    let (state_x, url_x, h_x) = spawn_test_node(cfg_x).await;
    assert_ne!(state_x.db.network.network_id, state_a.db.network.network_id);
    let r = state_x
        .verify_and_ingest_batch(vec![alice_ev.clone()], IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!(r.accepted, 1);

    // (a) Inflation attack exceeding the per-segment daily cap (50,000) -> rejected!
    let inflated = SignedStatsRollup::build_and_sign(
        &evil_node,
        today.clone(),
        1,
        now_unix_ms(),
        vec![DailySkipEntry {
            segment_id: alice_ev.event_id.clone(),
            skips: 999_999,
        }],
        6,
    )
    .unwrap();
    let r_inf = http
        .post(format!("{url_x}/fed/v1/stats/rollups"))
        .json(&inflated)
        .send()
        .await
        .unwrap();
    assert_eq!(r_inf.status(), reqwest::StatusCode::BAD_REQUEST);
    let r_inf_body: FedRollupIngestResponse = r_inf.json().await.unwrap();
    assert_eq!(r_inf_body.rejected, 1);

    // (b) Tampered signature -> rejected!
    let mut bad_sig_rollup = SignedStatsRollup::build_and_sign(
        &evil_node,
        today.clone(),
        1,
        now_unix_ms(),
        vec![DailySkipEntry {
            segment_id: alice_ev.event_id.clone(),
            skips: 50,
        }],
        6,
    )
    .unwrap();
    bad_sig_rollup.sig = "0".repeat(128);
    let r_bsig = state_x
        .verify_and_merge_rollups(vec![bad_sig_rollup])
        .await
        .unwrap();
    assert_eq!(r_bsig.rejected, 1);

    // (c) Future-dated rollup -> rejected!
    let future_rollup = SignedStatsRollup::build_and_sign(
        &evil_node,
        "2099-01-01".into(),
        1,
        now_unix_ms(),
        vec![DailySkipEntry {
            segment_id: alice_ev.event_id.clone(),
            skips: 10,
        }],
        6,
    )
    .unwrap();
    let r_fdat = state_x
        .verify_and_merge_rollups(vec![future_rollup])
        .await
        .unwrap();
    assert_eq!(r_fdat.rejected, 1);

    // (d) On the network where that key is the anchor node: a valid under-cap rollup is
    //     accepted, a replay is idempotent, a stale rev=1 after rev=2 is ignored, and shrinkage
    //     is counted as equivocation. (What happens to a reporter's numbers when it stops being
    //     an anchor node is checked in tests/network_rules.rs, test 7.)
    let evil_rev2 = SignedStatsRollup::build_and_sign(
        &evil_node,
        today.clone(),
        2,
        now_unix_ms(),
        vec![DailySkipEntry {
            segment_id: alice_ev.event_id.clone(),
            skips: 100,
        }],
        6,
    )
    .unwrap();
    let r_ok = state_x
        .verify_and_merge_rollups(vec![evil_rev2.clone()])
        .await
        .unwrap();
    assert_eq!(r_ok.accepted, 1);

    // Replay exact same rev=2 -> strict duplicate (idempotent)
    let r_dup = state_x
        .verify_and_merge_rollups(vec![evil_rev2])
        .await
        .unwrap();
    assert_eq!(r_dup.accepted, 0);
    assert_eq!(r_dup.duplicates, 1);

    // Out-of-order stale rev=1 -> ignored!
    let evil_rev1 = SignedStatsRollup::build_and_sign(
        &evil_node,
        today.clone(),
        1,
        now_unix_ms() + 1000,
        vec![DailySkipEntry {
            segment_id: alice_ev.event_id.clone(),
            skips: 50,
        }],
        6,
    )
    .unwrap();
    let r_old = state_x
        .verify_and_merge_rollups(vec![evil_rev1])
        .await
        .unwrap();
    assert_eq!(r_old.accepted, 0);
    assert_eq!(r_old.duplicates, 1);

    // Equivocation / shrinkage (rev=3 lowers 100 -> 40) -> detected and counted!
    let evil_rev3_shrink = SignedStatsRollup::build_and_sign(
        &evil_node,
        today.clone(),
        3,
        now_unix_ms() + 2000,
        vec![DailySkipEntry {
            segment_id: alice_ev.event_id.clone(),
            skips: 40,
        }],
        6,
    )
    .unwrap();
    let r_eq = state_x
        .verify_and_merge_rollups(vec![evil_rev3_shrink])
        .await
        .unwrap();
    assert_eq!(r_eq.accepted, 1);
    assert_eq!(r_eq.equivocations, 1);

    // The 40 skips count on Node X ...
    let ov_x: Value = http
        .get(format!("{url_x}/api/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ov_x["totals"]["skips"], 40);
    let net_x: Value = http
        .get(format!("{url_x}/fed/v1/network"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    h_x.abort();

    // ... and nothing of it reached Node A's network, where that key is no anchor node.
    let ov_after: Value = http
        .get(format!("{url_a}/api/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ov_after["totals"]["skips"], 103);
    assert_eq!(ov_after["totals"]["savedMs"], 3_100_000);
    assert_eq!(
        ov_after["federation"]["statsRootHash"],
        ov_b["federation"]["statsRootHash"],
        "Node A's statsRootHash still matches Node B's"
    );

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

    // Mathematical proof of full event-set & stats-set convergence across federated peers:
    assert_eq!(
        net_a["reconcile"]["root_xor_hash"],
        net_b["reconcile"]["root_xor_hash"],
        "Both nodes must have identical root_xor_hash after federation convergence"
    );
    assert_eq!(
        net_a["stats_federation"]["stats_root_hash"],
        net_b["stats_federation"]["stats_root_hash"],
        "Both nodes must have identical stats_root_hash after convergence"
    );
    assert!(net_a["security"]["rejected_future_skew"].as_u64().unwrap() >= 1);
    assert!(net_a["security"]["rejected_bad_payload_or_hash"].as_u64().unwrap() >= 1);
    assert!(net_a["stats_federation"]["views_deduped_or_limited"].as_u64().unwrap() >= 1);
    assert!(net_x["stats_federation"]["rollups_rejected_cap_exceeded"].as_u64().unwrap() >= 1);
    assert!(net_x["stats_federation"]["rollups_rejected_bad_sig"].as_u64().unwrap() >= 1);
    assert!(net_x["stats_federation"]["rollups_rejected_date_or_skew"].as_u64().unwrap() >= 1);
    assert!(net_x["stats_federation"]["rollups_equivocations_detected"].as_u64().unwrap() >= 1);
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
    assert!(prom.contains("bsb_mesh_stats_skips_total"));
    assert!(prom.contains("bsb_mesh_stats_rollups_total"));
    assert!(prom.contains("bsb_mesh_nodes_active_today"));
    assert!(prom.contains("bsb_mesh_display_profiles_total"));
    assert!(prom.contains("bsb_mesh_established 1"));
    assert!(prom.contains("bsb_mesh_council_alarms 0"));
    assert!(prom.contains("bsb_mesh_http_responses_total"));

    for path in ["/dashboard", "/stats", "/stats/overview"] {
        let html = http
            .get(format!("{url_a}{path}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(html.contains("BSB-Mesh"));
        assert!(html.contains("/api/overview"));
        assert!(html.contains("/api/communityStats"));
    }

    h_a.abort();
    h_b.abort();
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn e2e_stats_multihop_gossip_and_members_only_reports() {
    let root = temp_dir("stats_sec");
    let mut cfg_a = make_node_cfg(&root, "node_a");
    let mut cfg_b = make_node_cfg(&root, "node_b");
    let mut cfg_c = make_node_cfg(&root, "node_c");
    // One network: Node A is its anchor node; Node B and Node C are ordinary nodes.
    let key_a = node_key_of(&cfg_a);
    for cfg in [&mut cfg_a, &mut cfg_b, &mut cfg_c] {
        seed(cfg, &[&key_a]);
    }

    let (state_a, url_a, h_a) = spawn_test_node(cfg_a).await;
    let (state_b, url_b, h_b) = spawn_test_node(cfg_b).await;
    let (state_c, url_c, h_c) = spawn_test_node(cfg_c).await;
    let http = reqwest::Client::new();
    let overview = |url: String| {
        let http = http.clone();
        async move {
            let v: Value = http.get(format!("{url}/api/overview")).send().await.unwrap().json().await.unwrap();
            v
        }
    };

    // 1. Create a 20s segment on Node A and propagate A -> B -> C
    let author = NodeKeyPair::generate();
    let seg_ev = SignedEvent::build_and_sign(
        &author,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: "BV1MultiHop01".into(),
            cid: "1001".into(),
            start_ms: 10_000,
            end_ms: 30_000,
            video_duration_ms: 120_000,
            category: "sponsor".into(),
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
    state_a
        .verify_and_ingest_batch(vec![seg_ev.clone()], IngestSource::Local)
        .await
        .unwrap();
    let _ = sync_one_peer_fast(&state_b, &url_a).await.unwrap();
    let _ = sync_one_peer_fast(&state_c, &url_b).await.unwrap();

    // 2. Node B is not an anchor node: the skips its viewers report count nowhere - not even on
    //    Node B itself - and are not handed to peers.
    http.post(format!("{url_b}/api/viewedVideoSponsorTime?UUID={}", seg_ev.event_id))
        .header("X-Forwarded-For", "198.51.100.7")
        .send()
        .await
        .unwrap();
    state_b.flush_view_buffer().await;
    assert_eq!(overview(url_b.clone()).await["totals"]["skips"], 0);
    let served: Value = http
        .get(format!("{url_b}/fed/v1/stats/rollups"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(served["rollups"].as_array().unwrap().len(), 0, "Node B hands out no report of its own: {served}");
    assert_eq!(sync_one_peer_stats_rollups(&state_c, &url_b).await.unwrap(), 0);

    // 3. A report somebody hands to Node B directly under a key that is not an anchor node's is
    //    refused too.
    let sybil = NodeKeyPair::generate();
    let sybil_report = SignedStatsRollup::build_and_sign(
        &sybil,
        unix_ms_to_cst_date(now_unix_ms()),
        1,
        now_unix_ms(),
        vec![DailySkipEntry {
            segment_id: seg_ev.event_id.clone(),
            skips: 10,
        }],
        0,
    )
    .unwrap();
    let r = state_b.verify_and_merge_rollups(vec![sybil_report]).await.unwrap();
    assert_eq!((r.accepted, r.rejected), (0, 1));

    // 4. Node A, the anchor node, records 2 skips (distinct IPs) and flushes -> signs its report.
    for ip in ["203.0.113.1", "203.0.113.2"] {
        http.post(format!(
            "{url_a}/api/viewedVideoSponsorTime?UUID={}",
            seg_ev.event_id
        ))
        .header("X-Forwarded-For", ip)
        .send()
        .await
        .unwrap();
    }
    state_a.flush_view_buffer().await;

    // 5. Node B pulls it from Node A; Node C, which only ever talks to Node B, receives Node A's
    //    original Ed25519-signed report intact (transitive multi-hop gossip A -> B -> C).
    assert_eq!(sync_one_peer_stats_rollups(&state_b, &url_a).await.unwrap(), 1);
    assert_eq!(sync_one_peer_stats_rollups(&state_c, &url_b).await.unwrap(), 1);

    let ov_a = overview(url_a.clone()).await;
    let ov_c = overview(url_c.clone()).await;
    assert_eq!(ov_c["federation"]["trustedNodesOnly"], true);
    assert_eq!(ov_c["totals"]["skips"], 2);
    assert_eq!(ov_c["totals"]["savedMs"], 40_000);
    assert_eq!(ov_a["totals"], ov_c["totals"], "the same totals on every node");
    assert_eq!(
        ov_c["federation"]["statsRootHash"],
        ov_a["federation"]["statsRootHash"],
        "Multi-hop transitive gossip A -> B -> C must yield identical statsRootHash!"
    );

    h_a.abort();
    h_b.abort();
    h_c.abort();
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn e2e_carbon_audit_security_and_compat_regressions() {
    let root = temp_dir("audit_reg");
    let http = reqwest::Client::new();

    // 1. SSRF IPv4-mapped IPv6 & URL path stripping & SurgeMonitor sticky cooldown
    assert!(!is_allowed_peer_url("https://[::ffff:127.0.0.1]:9876", true));
    assert!(!is_allowed_peer_url("https://[::ffff:169.254.169.254]", true));
    assert_eq!(
        normalize_peer_url("https://Evil.Example:8443/path/1?x=2#frag").as_deref(),
        Some("https://evil.example:8443")
    );
    assert!(normalize_peer_url("https://user:pass@evil.example").is_none());

    let sm = SurgeMonitor::new();
    for _ in 0..5 {
        assert!(!sm.record_and_check_surge(5));
    }
    assert!(sm.record_and_check_surge(5)); // 6th triggers surge + 30s sticky cooldown
    assert!(sm.is_currently_surging(5));

    // 2. Genesis zip with real 5,000-round BSB publicUserID, userNames.csv, lockCategories.csv,
    //    and service="YouTube" (matching real mainline BilibiliSponsorBlock database.zip!)
    let priv_uid = "my-private-firefox-secret-user-id-123456";
    let expected_pub_uid = bsb_public_user_id(priv_uid);
    let genesis_zip = root.join("database.zip");
    {
        let f = File::create(&genesis_zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(
            format!(
                "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n\
                 BV1YTCompat01,5.0,25.0,2,0,gen-yt-uuid-01,{expected_pub_uid},1700000000000,10,intro,skip,YouTube,300.0,0,0,,555001,\n"
            )
            .as_bytes(),
        )
        .unwrap();
        zw.start_file("userNames.csv", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(format!("userID,userName\n{expected_pub_uid},OldMaster\n").as_bytes())
            .unwrap();
        zw.start_file("lockCategories.csv", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"videoID,category,actionType,reason,service\nBV1YTCompat01,sponsor,skip,verified clean,YouTube\n")
            .unwrap();
        zw.finish().unwrap();
    }

    let mut cfg = make_node_cfg(&root, "audit_node");
    import_database_zip(&cfg.node.db_path, &genesis_zip, None).unwrap();

    // Keep `trusted_proxies` EMPTY (strict default!) by spawning directly without the test helper override
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.node.listen = addr.to_string();
    cfg.node.public_url = url.clone();
    cfg.network.submit_pow_bits = 6;
    cfg.network.vote_pow_bits = 4;
    cfg.pow.max_daily_submits_per_untrusted = 2; // small quota to verify backdated & bridge enforcement!
    cfg.pow.max_daily_votes_per_untrusted = 3;

    // This one-node network has one anchor node: the node itself. Its operator moderates with
    // the node's key.
    let own_key = node_key_of(&cfg);
    let mod_kp = own_key.clone();
    seed(&mut cfg, &[&own_key]);

    let state = AppState::build(cfg.clone()).unwrap();
    let router = build_router(state.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // The node is a member, so it vouches for its own bridge: the bridge's word on who its legacy
    // users are counts, and they appear under their genesis identity.
    assert!(vouch_for_own_bridge(&state).await.unwrap());

    // 3. Service="YouTube" genesis row is served to Bilibili client queries!
    let segs: Value = http
        .get(format!("{url}/api/skipSegments?videoID=BV1YTCompat01&service=Bilibili"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(segs.as_array().unwrap().len(), 1);
    assert_eq!(segs[0]["UUID"], "gen-yt-uuid-01");

    // 4a. `sponsor` is locked for this video in lockCategories.csv: like mainline, a new
    //     submission into a locked category is refused with 403.
    let locked_res = http
        .post(format!("{url}/api/skipSegments"))
        .json(&json!({
            "videoID": "BV1YTCompat01",
            "cid": "555001",
            "userID": priv_uid,
            "segments": [{
                "segment": [60.0, 90.0],
                "category": "sponsor",
                "actionType": "skip",
                "description": ""
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(locked_res.status(), reqwest::StatusCode::FORBIDDEN);

    // 4. Legacy user submits new segment via bridge -> aligns 1:1 with genesis `expected_pub_uid`!
    let sub_res: Value = http
        .post(format!("{url}/api/skipSegments"))
        .json(&json!({
            "videoID": "BV1YTCompat01",
            "cid": "555001",
            "userID": priv_uid,
            "segments": [{
                "segment": [60.0, 90.0],
                "category": "selfpromo",
                "actionType": "skip",
                "description": ""
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let new_uuid = sub_res[0]["UUID"].as_str().unwrap().to_string();

    // Check /api/userInfo, /api/getUsername, /api/contributionStats, and /api/lockCategories!
    let uinfo: Value = http
        .get(format!("{url}/api/userInfo?userID={priv_uid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(uinfo["userID"], expected_pub_uid);
    assert_eq!(uinfo["userName"], "OldMaster");
    assert_eq!(
        uinfo["segmentCount"], 2,
        "Legacy genesis segment + new bridge segment must merge under the same 5000-round publicUserID!"
    );

    let uname: Value = http
        .get(format!("{url}/api/getUsername?userID={priv_uid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(uname["userName"], "OldMaster");

    let locks: Value = http
        .get(format!("{url}/api/lockCategories?videoID=BV1YTCompat01"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(locks["categories"][0], "sponsor");

    // GET compatibility for /api/voteOnSponsorTime (with empty category="") and /api/viewedVideoSponsorTime
    let vote_get = http
        .get(format!(
            "{url}/api/voteOnSponsorTime?UUID={new_uuid}&userID={priv_uid}&type=1&category="
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(vote_get.status(), reqwest::StatusCode::OK);

    // 5. Proxy header spoofing blocked when trusted_proxies is empty + garbage UUID rejected!
    assert!(!state.record_view("127.0.0.1", "nonexistent-garbage-uuid"));
    let v1 = http
        .get(format!("{url}/api/viewedVideoSponsorTime?UUID={new_uuid}"))
        .header("X-Forwarded-For", "1.1.1.1")
        .send()
        .await
        .unwrap();
    assert_eq!(v1.status(), reqwest::StatusCode::OK);
    // Second ping with spoofed different X-Forwarded-For MUST STILL be deduplicated because trusted_proxies is empty!
    let v2 = http
        .get(format!("{url}/api/viewedVideoSponsorTime?UUID={new_uuid}"))
        .header("X-Forwarded-For", "8.8.8.8")
        .send()
        .await
        .unwrap();
    assert_eq!(v2.status(), reqwest::StatusCode::OK);
    state.flush_view_buffer().await;
    let ov: Value = http
        .get(format!("{url}/api/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // genesis base_views = 10 + exactly 1 deduplicated view = 11 (NOT 12!)
    assert_eq!(ov["totals"]["skips"], 11);

    // 6. Drive-by Localhost CSRF protection on write routes
    let csrf_res = http
        .post(format!("{url}/api/skipSegments"))
        .header("Origin", "https://evil-phishing.example")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(csrf_res.status(), reqwest::StatusCode::FORBIDDEN);

    // 7. Backdated `created_at = 0` AND spoofed `origin="bridge"` CANNOT bypass daily quota (limit=2)!
    let attacker = NodeKeyPair::generate();
    let mut attack_submits = Vec::new();
    for i in 0..3u64 {
        attack_submits.push(
            SignedEvent::build_and_sign(
                &attacker,
                EventOrigin::Bridge,
                EventKind::SegmentSubmit,
                serde_json::to_value(SegmentSubmitPayload {
                    video_id: format!("BV1Spam{i}"),
                    cid: "".into(),
                    start_ms: 1000,
                    end_ms: 5000,
                    video_duration_ms: 10000,
                    category: "sponsor".into(),
                    action_type: "skip".into(),
                    description: "".into(),
                    service: "Bilibili".into(),
                    legacy_user_hash: Some(format!("{:064x}", 0xfa4e_0000u64 + i as u64)),
                })
                .unwrap(),
                i, // backdated created_at near epoch 0!
                6,
            )
            .unwrap(),
        );
    }
    let att_res = state
        .verify_and_ingest_batch(attack_submits, IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(att_res.accepted, 2, "Only 2 submits allowed by daily quota");
    assert_eq!(
        att_res.rejected, 1,
        "3rd backdated bridge submit must be rejected by received_at quota"
    );

    // 8. Remote untrusted bridge single-key vote stuffing is capped at +1.0 even with multiple legacy_user_hash!
    let mut stuffed_votes = Vec::new();
    for i in 0..8u64 {
        stuffed_votes.push(
            SignedEvent::build_and_sign(
                &attacker,
                EventOrigin::Bridge,
                EventKind::SegmentVote,
                serde_json::to_value(SegmentVotePayload {
                    target_uuid: "gen-yt-uuid-01".into(),
                    service: "Bilibili".into(),
                    rev: 1,
                    vote_type: VoteType::Up,
                    category: None,
                    legacy_user_hash: Some(format!("{:064x}", 0x50c4_0000u64 + i as u64)),
                })
                .unwrap(),
                now_unix_ms(),
                4,
            )
            .unwrap(),
        );
    }
    // (Pulled from a peer, where no door quota applies: all eight are stored.)
    let stuffed = state
        .verify_and_ingest_batch(stuffed_votes, IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!(stuffed.accepted, 8);
    // Base votes=2; 8 votes through a bridge no anchor node answers for would be 8 * 0.3 = 2.4,
    // but one such bridge moves a segment by one vote at most: 3, not 4.
    let after_stuff: Value = http
        .get(format!("{url}/api/skipSegments?videoID=BV1YTCompat01"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let gen_row = after_stuff
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["UUID"] == "gen-yt-uuid-01")
        .unwrap();
    assert_eq!(gen_row["votes"], 3);

    // 9. Attestation ordering + a changed starting list is applied at startup.
    let hide_at = now_unix_ms();
    let mk = |action: TrustAction, at: u64| {
        SignedEvent::build_and_sign(
            &mod_kp,
            EventOrigin::Native,
            EventKind::TrustAttest,
            serde_json::to_value(TrustAttestPayload {
                subject_type: TrustSubjectType::Segment,
                subject_id: "gen-yt-uuid-01".into(),
                action,
                category: None,
                service: None,
                reason: "temp hide".into(),
                expires_at: None,
                subject_ids: Vec::new(),
            })
            .unwrap(),
            at,
            6,
        )
        .unwrap()
    };
    state
        .verify_and_ingest_batch(vec![mk(TrustAction::Hide, hide_at)], IngestSource::PeerPull)
        .await
        .unwrap();
    let is_served = |url: String| {
        let http = http.clone();
        async move {
            let v: Value = http
                .get(format!("{url}/api/skipSegments?videoID=BV1YTCompat01"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            v.as_array().unwrap().iter().any(|s| s["UUID"] == "gen-yt-uuid-01")
        }
    };
    assert!(!is_served(url.clone()).await, "gen-yt-uuid-01 must be hidden by the moderator");

    // An OLDER revoke that arrives later does not win: what counts is the member's newest
    // attestation by its own date, not the order in which a node happened to receive them.
    let res = state
        .verify_and_ingest_batch(
            vec![mk(TrustAction::Revoke, hide_at.saturating_sub(60_000))],
            IngestSource::PeerPull,
        )
        .await
        .unwrap();
    assert_eq!(res.accepted, 1);
    assert!(!is_served(url.clone()).await, "an older attestation must not override a newer one");

    // Restart under a network definition in which this key is not an anchor node ->
    // startup MUST synchronously rematerialize & restore `gen-yt-uuid-01`!
    handle.abort();
    let _ = handle.await;
    drop(state);
    let mut cfg_restarted = cfg;
    cfg_restarted.network.seed_keys = vec![NodeKeyPair::generate().pubkey_hex()];
    let state2 = AppState::build(cfg_restarted).unwrap();
    let restored = state2
        .db
        .reader
        .with_conn(|conn| {
            bsb_mesh::db::repo::query_by_video_id(conn, "BV1YTCompat01", None, &[], &[], "Bilibili")
        })
        .await
        .unwrap();
    assert!(
        restored.iter().any(|s| s.uuid == "gen-yt-uuid-01"),
        "a key that is no longer an anchor node must lose its effect at the next start"
    );

    drop(state2);
    let _ = std::fs::remove_dir_all(&root);
}

/// A small genesis that both nodes of a test network import.
fn announce_test_genesis(root: &PathBuf) -> PathBuf {
    let zip_path = root.join("database.zip");
    let f = File::create(&zip_path).unwrap();
    let mut zw = zip::ZipWriter::new(f);
    zw.start_file("sponsorTimes.csv", SimpleFileOptions::default()).unwrap();
    zw.write_all(
        b"videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n\
          BV14741127BN,10.0,40.0,3,0,announce-genesis-uuid-01,legacy_author_1,1700000000000,100,intro,skip,Bilibili,600.0,0,0,,168885122,\n",
    )
    .unwrap();
    zw.finish().unwrap();
    zip_path
}

/// A node's announces to its peers: the first new events go out at once, those that follow in
/// quick succession go out together, one announce at most every `ANNOUNCE_EVERY_MS`, with at most
/// `ANNOUNCE_MAX_IDS` ids. (2026-12-20: during a bulk sync, peers answered 429 to thousands.)
#[tokio::test]
async fn announces_in_quick_succession_go_out_together() {
    use bsb_mesh::federation::{broadcast_announce, ANNOUNCE_EVERY_MS, ANNOUNCE_MAX_IDS};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    // A stand-in peer that writes down every announce it gets, and when.
    let got: Arc<Mutex<Vec<(Instant, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = got.clone();
    let app = axum::Router::new().route(
        "/fed/v1/announce",
        axum::routing::post(move |axum::Json(v): axum::Json<Value>| {
            let sink = sink.clone();
            async move {
                sink.lock().unwrap().push((Instant::now(), v));
                axum::http::StatusCode::ACCEPTED
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_url = format!("http://{}", listener.local_addr().unwrap());
    let peer = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let root = temp_dir("announce_merge");
    let cfg = make_node_cfg(&root, "node");
    import_database_zip(&cfg.node.db_path, &announce_test_genesis(&root), None).unwrap();
    let (state, _url, node) = spawn_test_node(cfg).await;
    assert!(state.peers.add_discovered(&peer_url));
    state
        .peers
        .record_handshake_telemetry(&peer_url, "ab".repeat(32), String::new(), 0, 0, 0, 1);

    let id = |n: usize| format!("{n:064x}");
    let announce = |seq: u64, ids: Vec<String>| {
        let st = state.clone();
        tokio::spawn(async move { broadcast_announce(&st, seq, ids).await })
    };
    let count = || got.lock().unwrap().len();

    // 1. The first new events go out at once.
    let started = Instant::now();
    announce(1, vec![id(1), id(2)]);
    while count() < 1 && started.elapsed() < Duration::from_secs(2) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(count(), 1, "the first announce went out");
    assert!(started.elapsed() < Duration::from_millis(1_000), "and at once");

    // 2. Thirty more batches of five, 100 ms apart (150 ids in 3 s), the first one twice over.
    for k in 0..30usize {
        let ids: Vec<String> = (0..5).map(|j| id(100 + k * 5 + j)).collect();
        announce(2 + k as u64, ids.clone());
        if k == 0 {
            announce(2, ids);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Long enough for whatever is still waiting to go out.
    tokio::time::sleep(Duration::from_millis(ANNOUNCE_EVERY_MS * 2 + 500)).await;

    let got = got.lock().unwrap().clone();
    let window = started.elapsed().as_millis() as u64;
    assert!(
        got.len() as u64 <= window / ANNOUNCE_EVERY_MS + 1,
        "{} announces in {window} ms",
        got.len()
    );
    assert_eq!(got.len(), 3, "at once, then two that each carry what waited");
    for pair in got.windows(2) {
        let gap = pair[1].0.duration_since(pair[0].0);
        assert!(gap >= Duration::from_millis(ANNOUNCE_EVERY_MS - 200), "{gap:?} between two");
    }
    let ids_of = |v: &Value| -> Vec<String> {
        v["event_ids"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect()
    };
    let mut all = Vec::new();
    for (_, v) in &got {
        let ids = ids_of(v);
        assert!(!ids.is_empty() && ids.len() <= ANNOUNCE_MAX_IDS, "{} ids in one", ids.len());
        all.extend(ids);
    }
    let unique: std::collections::HashSet<&String> = all.iter().collect();
    assert_eq!(unique.len(), all.len(), "no id is named twice");
    assert_eq!(ids_of(&got[0].1), vec![id(1), id(2)]);
    assert_eq!(ids_of(&got[1].1).len(), ANNOUNCE_MAX_IDS, "the second is full");
    assert!(ids_of(&got[2].1).contains(&id(100 + 29 * 5 + 4)), "the last batch went out too");
    assert_eq!(got[2].1["latest_seq"], 31, "with the newest sequence number");

    node.abort();
    peer.abort();
}

/// Two nodes: a burst of submissions on one is announced to the other without a single `429`.
#[tokio::test]
async fn a_burst_of_submissions_is_announced_without_being_refused() {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let root = temp_dir("announce_burst");
    let genesis = announce_test_genesis(&root);
    let mut cfg_a = make_node_cfg(&root, "node_a");
    let mut cfg_b = make_node_cfg(&root, "node_b");
    import_database_zip(&cfg_a.node.db_path, &genesis, None).unwrap();
    import_database_zip(&cfg_b.node.db_path, &genesis, None).unwrap();
    let key_a = node_key_of(&cfg_a);
    let key_b = node_key_of(&cfg_b);
    for cfg in [&mut cfg_a, &mut cfg_b] {
        seed(cfg, &[&key_a]);
    }
    let token = "announce_burst_local_token_7788";
    cfg_a.node.local_api_token = token.to_string();
    let (state_a, _url_a, h_a) = spawn_test_node(cfg_a).await;
    let (state_b, url_b, h_b) = spawn_test_node(cfg_b).await;
    assert!(state_a.peers.add_discovered(&url_b));
    state_a.peers.record_handshake_telemetry(&url_b, key_b.pubkey_hex(), String::new(), 0, 0, 0, 1);

    // Forty submissions on node A, one after the other (each one new events, each one an
    // announce before announces were sent together).
    let http = reqwest::Client::new();
    let mut accepted = 0;
    for n in 0..40 {
        let resp = http
            .post(format!("{}/api/node/submitSegments", state_a.config.node.public_url))
            .header("Authorization", format!("Bearer {token}"))
            .json(&json!({
                "videoID": format!("BV1Burst{n:04}x"),
                "segments": [{ "segment": [15.0, 35.0], "category": "sponsor", "actionType": "skip" }]
            }))
            .send()
            .await
            .unwrap();
        if resp.status().is_success() {
            accepted += 1;
        }
    }
    assert!(accepted >= 35, "{accepted} of 40 submissions taken");
    tokio::time::sleep(Duration::from_millis(bsb_mesh::federation::ANNOUNCE_EVERY_MS * 2 + 500)).await;

    let received = state_b.metrics.announces_received.load(Ordering::Relaxed);
    let refused = state_b.metrics.fed_ingress_rate_limited.load(Ordering::Relaxed);
    assert!(received >= 2, "node B heard of them ({received} announces)");
    assert!(received <= 4, "in a few announces, not one per submission ({received})");
    assert_eq!(refused, 0, "and none was refused");

    h_a.abort();
    h_b.abort();
}

/// A send that waits holds no database: a node stopped right after new events lets go of its
/// database at once and can be started again on it (three restart tests failed while a waiting
/// send still held the node's state).
#[tokio::test]
async fn a_waiting_announce_does_not_keep_the_database_open() {
    use bsb_mesh::federation::broadcast_announce;

    let root = temp_dir("announce_release");
    let cfg = make_node_cfg(&root, "node");
    import_database_zip(&cfg.node.db_path, &announce_test_genesis(&root), None).unwrap();
    let again = cfg.clone();
    let (state, _url, node) = spawn_test_node(cfg).await;
    let peer = "http://127.0.0.1:9".to_string();
    assert!(state.peers.add_discovered(&peer));
    state.peers.record_handshake_telemetry(&peer, "ab".repeat(32), String::new(), 0, 0, 0, 1);

    // The first goes out at once, the second waits for its turn.
    broadcast_announce(&state, 1, vec![format!("{:064x}", 1)]).await;
    broadcast_announce(&state, 2, vec![format!("{:064x}", 2)]).await;

    node.abort();
    let _ = node.await;
    drop(state);
    let restarted = AppState::build(again);
    assert!(restarted.is_ok(), "the database was let go: {:?}", restarted.err());
}
