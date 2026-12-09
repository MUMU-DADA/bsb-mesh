use bsb_mesh::api::build_router;
use bsb_mesh::config::{Config, TrustSourceConfig};
use bsb_mesh::crypto::{bsb_public_user_id, video_id_sha256_hex, NodeKeyPair};
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::{
    poll_all_trust_sources, reconcile_with_peer, sync_one_peer_fast, sync_one_peer_stats_rollups,
    FedIngestResponse, FedRollupIngestResponse,
};
use bsb_mesh::protocol::{
    now_unix_ms, unix_ms_to_cst_date, DailySkipEntry, EventKind, EventOrigin, SegmentSubmitPayload,
    SegmentVotePayload, SignedEvent, SignedStatsRollup, SignedTrustList, TrustAction,
    TrustAttestPayload, TrustSubjectType, VoteType,
};
use bsb_mesh::state::{is_allowed_peer_url, normalize_peer_url, AppState, SurgeMonitor};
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
    if cfg.node.trusted_proxies.is_empty() {
        cfg.node.trusted_proxies = vec!["127.0.0.1".into()];
    }
    cfg.federation.reject_private_peers = false;
    cfg.pow.submit_bits = 8; // fast deterministic PoW in tests
    cfg.pow.vote_bits = 6;
    cfg.stats.untrusted_rollup_pow_bits = 6; // fast deterministic rollup PoW in tests
    cfg.stats.max_untrusted_skips_per_segment_per_day = 500;
    cfg.stats.max_untrusted_total_skips_per_day = 5_000;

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
    // These tests exercise the open statistics mode; the shipped default is now trusted-only.
    cfg.stats.trusted_nodes_only = false;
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

    // Make sure Node B has Alice's segment visible too (re-sync trust source back to empty on Node B)
    let empty_tl = SignedTrustList::build_and_sign(&mod_kp, now_unix_ms() + 20, vec![]).unwrap();
    std::fs::write(&trust_file, serde_json::to_string(&empty_tl).unwrap()).unwrap();
    poll_all_trust_sources(&state_b).await;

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
    assert_eq!(synced_ab, 1, "Node A should pull Node B's signed stats rollup");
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
    //   + Node B: 1*35_000ms (Alice) + 1*49_000ms (bridge)  =  84_000ms (2 skips)
    //   Total skips = 105, Total savedMs = 3_184_000, Today skips = 5, Today savedMs = 184_000
    assert_eq!(ov_a["totals"], ov_b["totals"]);
    assert_eq!(ov_a["totals"]["skips"], 105);
    assert_eq!(ov_a["totals"]["savedMs"], 3_184_000);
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
    assert_eq!(ov_a["federation"]["reportingNodes"], 2);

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
    assert_eq!(cs_a["totals"]["skips"], 5);
    assert_eq!(cs_a["totals"]["savedMs"], 184_000);
    assert_eq!(cs_a["topSegments"], cs_b["topSegments"]);
    // Alice's segment got 2 (Node A) + 1 (Node B) = 3 skips today -> must be #1 topSegment!
    assert_eq!(cs_a["topSegments"][0]["uuid"], alice_ev.event_id);
    assert_eq!(cs_a["topSegments"][0]["skips"], 3);
    assert_eq!(cs_a["topSegments"][0]["savedMs"], 105_000);

    // Before trusting Node A's bridge_pubkey on Node B, Node B sandboxes untrusted remote bridge
    // contributors under `bridge:<short_author>:<lh>` to prevent genesis VIP impersonation!
    let lb_b_untrusted: Value = http
        .get(format!("{url_b}/api/leaderboard?sort=submissions&page=1&limit=10"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        lb_b_untrusted["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["publicUserID"].as_str().unwrap_or("").starts_with("bridge:")),
        "Untrusted remote bridge contributor must be namespaced on Node B"
    );

    // Once the shared TrustList trusts Node A's bridge_pubkey (standard community relay setup),
    // both nodes converge to 100% identical leaderboard rows across all 3 sort orders!
    let trust_bridge_tl = SignedTrustList::build_and_sign(
        &mod_kp,
        now_unix_ms() + 30,
        vec![TrustAttestPayload {
            subject_type: TrustSubjectType::Pubkey,
            subject_id: state_a.bridge_kp.pubkey_hex(),
            action: TrustAction::Trust,
            category: None,
            reason: "verified community bridge".into(),
            expires_at: None,
        }],
    )
    .unwrap();
    std::fs::write(&trust_file, serde_json::to_string(&trust_bridge_tl).unwrap()).unwrap();
    poll_all_trust_sources(&state_a).await;
    poll_all_trust_sources(&state_b).await;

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
    assert_eq!(cstats_a["lifetime"]["skips"], 3);
    assert_eq!(cstats_a["lifetime"]["savedMs"], 105_000);

    // 10. Malicious Stats Node Defense & Retroactive Web-of-Trust Purge:
    let today = unix_ms_to_cst_date(now_unix_ms());
    let evil_node = NodeKeyPair::generate();

    // (a) Inflation attack exceeding per-segment untrusted daily cap (500) -> rejected!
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
        .post(format!("{url_a}/fed/v1/stats/rollups"))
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
    let r_bsig = state_a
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
    let r_fdat = state_a
        .verify_and_merge_rollups(vec![future_rollup])
        .await
        .unwrap();
    assert_eq!(r_fdat.rejected, 1);

    // (d) Valid under-cap rollup from evil_node accepted initially, replay is idempotent,
    //     stale rev=1 after rev=2 is ignored, shrinkage triggers equivocation counter,
    //     and banning evil_node via TrustList RETROACTIVELY purges all its skips!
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
    let r_ok = state_a
        .verify_and_merge_rollups(vec![evil_rev2.clone()])
        .await
        .unwrap();
    assert_eq!(r_ok.accepted, 1);

    // Replay exact same rev=2 -> strict duplicate (idempotent)
    let r_dup = state_a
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
    let r_old = state_a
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
    let r_eq = state_a
        .verify_and_merge_rollups(vec![evil_rev3_shrink])
        .await
        .unwrap();
    assert_eq!(r_eq.accepted, 1);
    assert_eq!(r_eq.equivocations, 1);

    // Confirm evil_node's 40 skips are counted BEFORE ban (105 + 40 = 145)
    let ov_before_ban: Value = http
        .get(format!("{url_a}/api/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ov_before_ban["totals"]["skips"], 145);

    // Now ban evil_node via subscribed TrustList on Node B (and re-attach on Node A) ->
    // evil_node's 40 skips MUST instantaneously vanish retroactively back to 105!
    let ban_evil_tl = SignedTrustList::build_and_sign(
        &mod_kp,
        now_unix_ms() + 3000,
        vec![TrustAttestPayload {
            subject_type: TrustSubjectType::Pubkey,
            subject_id: evil_node.pubkey_hex(),
            action: TrustAction::Ban,
            category: None,
            reason: "stats inflation & equivocation".into(),
            expires_at: None,
        }],
    )
    .unwrap();
    std::fs::write(&trust_file, serde_json::to_string(&ban_evil_tl).unwrap()).unwrap();
    poll_all_trust_sources(&state_a).await;
    poll_all_trust_sources(&state_b).await;

    let ov_after_ban: Value = http
        .get(format!("{url_a}/api/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        ov_after_ban["totals"]["skips"], 105,
        "Banning evil_node must retroactively purge all its skip counts"
    );
    assert_eq!(ov_after_ban["totals"]["savedMs"], 3_184_000);
    assert_eq!(
        ov_after_ban["federation"]["statsRootHash"],
        ov_b["federation"]["statsRootHash"],
        "After banning evil_node, Node A's statsRootHash must match clean Node B again!"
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
        "Both nodes must have identical stats_root_hash after convergence & ban purge"
    );
    assert!(net_a["security"]["rejected_future_skew"].as_u64().unwrap() >= 1);
    assert!(net_a["security"]["rejected_bad_payload_or_hash"].as_u64().unwrap() >= 1);
    assert!(net_a["stats_federation"]["views_deduped_or_limited"].as_u64().unwrap() >= 1);
    assert!(net_a["stats_federation"]["rollups_rejected_cap_exceeded"].as_u64().unwrap() >= 1);
    assert!(net_a["stats_federation"]["rollups_rejected_bad_sig"].as_u64().unwrap() >= 1);
    assert!(net_a["stats_federation"]["rollups_rejected_date_or_skew"].as_u64().unwrap() >= 1);
    assert!(net_a["stats_federation"]["rollups_equivocations_detected"].as_u64().unwrap() >= 1);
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
async fn e2e_stats_multihop_gossip_low_pow_and_trusted_only_sybil_defense() {
    let root = temp_dir("stats_sec");
    let cfg_a = make_node_cfg(&root, "node_a");
    let cfg_b = make_node_cfg(&root, "node_b");
    let mut cfg_c = make_node_cfg(&root, "node_c");
    // Node C enforces strict `trusted_nodes_only = true` (100% Sybil-proof stats mode)
    cfg_c.stats.trusted_nodes_only = true;

    let mod_kp = NodeKeyPair::generate();
    let trust_file = root.join("trust-c.json");
    std::fs::write(
        &trust_file,
        serde_json::to_string(
            &SignedTrustList::build_and_sign(&mod_kp, now_unix_ms(), vec![]).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    cfg_c.trust_sources.push(TrustSourceConfig {
        name: "mod-c".into(),
        url: format!("file://{}", trust_file.display()),
        pubkey: mod_kp.pubkey_hex(),
        weight: 2.0,
        poll_interval_secs: 60,
    });

    let (state_a, url_a, h_a) = spawn_test_node(cfg_a).await;
    let (state_b, url_b, h_b) = spawn_test_node(cfg_b).await;
    let (state_c, url_c, h_c) = spawn_test_node(cfg_c).await;
    let http = reqwest::Client::new();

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

    // 2. Node A records 2 skips (distinct IPs) and flushes -> signs rollup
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

    // 3. Test low-PoW Sybil rejection on Node B (enforce 24-bit PoW check on a 0-bit rollup)
    let sybil = NodeKeyPair::generate();
    let low_pow_rollup = SignedStatsRollup::build_and_sign(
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
    let h = low_pow_rollup.verify_hash_and_structure(100).unwrap();
    assert!(low_pow_rollup.check_pow(&h, 24).is_err());

    // 4. Transitive multi-hop gossip A -> B (B has A's signed rollup now)
    assert_eq!(sync_one_peer_stats_rollups(&state_b, &url_a).await.unwrap(), 1);

    // 5. Node C (`trusted_nodes_only = true`) pulls from Node B BEFORE trusting Node A ->
    //    Node A's untrusted rollup MUST be rejected by `trusted_nodes_only` policy!
    assert_eq!(sync_one_peer_stats_rollups(&state_c, &url_b).await.unwrap(), 0);
    let ov_c_before: Value = http
        .get(format!("{url_c}/api/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ov_c_before["totals"]["skips"], 0);
    assert_eq!(ov_c_before["federation"]["trustedNodesOnly"], true);

    // 6. Moderator adds Node A's pubkey as Trusted on Node C ->
    //    Now Node C pulls ONLY from Node B (never talks directly to Node A!) and receives
    //    Node A's original Ed25519-signed rollup intact via transitive gossip!
    let trust_a_tl = SignedTrustList::build_and_sign(
        &mod_kp,
        now_unix_ms() + 100,
        vec![TrustAttestPayload {
            subject_type: TrustSubjectType::Pubkey,
            subject_id: state_a.node_kp.pubkey_hex(),
            action: TrustAction::Trust,
            category: None,
            reason: "verified community relay".into(),
            expires_at: None,
        }],
    )
    .unwrap();
    std::fs::write(&trust_file, serde_json::to_string(&trust_a_tl).unwrap()).unwrap();
    poll_all_trust_sources(&state_c).await;

    assert_eq!(sync_one_peer_stats_rollups(&state_c, &url_b).await.unwrap(), 1);

    let ov_a: Value = http
        .get(format!("{url_a}/api/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ov_c: Value = http
        .get(format!("{url_c}/api/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ov_c["totals"]["skips"], 2);
    assert_eq!(ov_c["totals"]["savedMs"], 40_000);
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
    import_database_zip(&cfg.node.db_path, &genesis_zip).unwrap();

    // Keep `trusted_proxies` EMPTY (strict default!) by spawning directly without the test helper override
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.node.listen = addr.to_string();
    cfg.node.public_url = url.clone();
    cfg.pow.submit_bits = 6;
    cfg.pow.vote_bits = 4;
    cfg.pow.max_daily_submits_per_untrusted = 2; // small quota to verify backdated & bridge enforcement!
    cfg.pow.max_daily_votes_per_untrusted = 3;

    let mod_kp = NodeKeyPair::generate();
    let trust_file = root.join("trust.json");
    let tl_now = now_unix_ms();
    let tl_v2 = SignedTrustList::build_and_sign(
        &mod_kp,
        tl_now,
        vec![TrustAttestPayload {
            subject_type: TrustSubjectType::Segment,
            subject_id: "gen-yt-uuid-01".into(),
            action: TrustAction::Hide,
            category: None,
            reason: "temp hide".into(),
            expires_at: None,
        }],
    )
    .unwrap();
    std::fs::write(&trust_file, serde_json::to_string(&tl_v2).unwrap()).unwrap();
    cfg.trust_sources.push(TrustSourceConfig {
        name: "mod".into(),
        url: format!("file://{}", trust_file.display()),
        pubkey: mod_kp.pubkey_hex(),
        weight: 2.0,
        poll_interval_secs: 60,
    });

    let state = AppState::build(cfg.clone()).unwrap();
    let router = build_router(state.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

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
    for i in 0..3u64 {
        stuffed_votes.push(
            SignedEvent::build_and_sign(
                &attacker,
                EventOrigin::Bridge,
                EventKind::SegmentVote,
                serde_json::to_value(SegmentVotePayload {
                    target_uuid: "gen-yt-uuid-01".into(),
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
    state
        .verify_and_ingest_batch(stuffed_votes, IngestSource::DirectPost)
        .await
        .unwrap();
    // Base votes=2; 3 untrusted bridge votes (3 * 0.3 = 0.9 <= 1.0 -> rounds to 3, never exceeds +1)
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
    assert!(gen_row["votes"].as_i64().unwrap() <= 3);

    // 9. TrustList rollback protection + startup trust_sources removal rematerialization!
    poll_all_trust_sources(&state).await;
    // Segment is now hidden by tl_v2
    let hidden_check: Value = http
        .get(format!("{url}/api/skipSegments?videoID=BV1YTCompat01"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !hidden_check
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["UUID"] == "gen-yt-uuid-01"),
        "gen-yt-uuid-01 must be hidden by tl_v2"
    );

    // Attempt rollback with an older `updated_at` -> MUST be rejected!
    let tl_old_rollback = SignedTrustList::build_and_sign(&mod_kp, tl_now.saturating_sub(60_000), vec![]).unwrap();
    assert!(
        state
            .db
            .update_trust_source("mod".into(), 2.0, tl_old_rollback)
            .await
            .is_err(),
        "Older SignedTrustList updated_at must be rejected as rollback attack"
    );

    // Drop server, remove `trust_sources` from config, and reopen DbHandle ->
    // startup prune MUST synchronously rematerialize & restore `gen-yt-uuid-01`!
    handle.abort();
    drop(state);
    let mut cfg_restarted = cfg;
    cfg_restarted.trust_sources.clear();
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
        "Removing trust_sources and restarting MUST immediately rematerialize and restore hidden segments"
    );

    drop(state2);
    let _ = std::fs::remove_dir_all(&root);
}
