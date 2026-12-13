//! Regression tests for the defects found in the 2026-12-09 independent review of 8554532.
//! Each test reproduces the original attack or failure and asserts that it no longer works.
//! Proof-of-work difficulty is lowered for speed; everything else uses the shipped defaults
//! unless a test says otherwise.

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::{
    sync_one_peer_fast, sync_one_peer_stats_rollups, FedIngestResponse, FedRollupIngestResponse,
};
use bsb_mesh::protocol::{
    now_unix_ms, unix_ms_to_cst_date, DailySkipEntry, EventKind, EventOrigin, SegmentSubmitPayload,
    SegmentVotePayload, SignedEvent, SignedStatsRollup, VoteType,
};
use bsb_mesh::state::AppState;
use serde_json::{json, Value};
use std::fs::File;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;

fn temp_dir(tag: &str) -> crate::common::TempDir {
    crate::common::temp_dir(&format!("reg_{tag}"))
}


fn node_cfg(dir: &PathBuf, name: &str) -> Config {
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
    // Everything else stays at the shipped defaults unless a test says otherwise;
    // only PoW difficulty is lowered so the tests run fast.
    cfg.network.submit_pow_bits = SUBMIT_BITS;
    cfg.network.vote_pow_bits = VOTE_BITS;
    cfg
}

/// Put keys on the starting member list of the test network.
fn seed(cfg: &mut Config, keys: &[&NodeKeyPair]) {
    for k in keys {
        cfg.network.seed_keys.push(k.pubkey_hex());
    }
}

/// An appointment of anchor nodes, signed by a genesis key of the given network.
fn appoint_event(genesis: &NodeKeyPair, network_id: &str, seq: u64, anchors: &[&NodeKeyPair]) -> SignedEvent {
    let mut list: Vec<String> = anchors.iter().map(|k| k.pubkey_hex()).collect();
    list.sort();
    SignedEvent::build_and_sign(
        genesis,
        EventOrigin::Native,
        EventKind::CouncilAppoint,
        serde_json::to_value(bsb_mesh::protocol::CouncilAppointPayload { network: network_id.to_string(), epoch: seq, sub_epoch: 0, seq: 0, anchors: list, rules_version: None, delegate_keys: vec![], delegates_required: 0 })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap()
}

/// The key a node started from `cfg` will sign with (created now if it does not exist yet).
fn node_key_of(cfg: &Config) -> NodeKeyPair {
    NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap()
}

async fn spawn(mut cfg: Config) -> (AppState, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.node.listen = addr.to_string();
    cfg.node.public_url = url.clone();
    let state = AppState::build(cfg).unwrap();
    let router = build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (state, url)
}

fn submit_event(kp: &NodeKeyPair, video: &str, start_ms: u64, service: &str) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: video.into(),
            cid: "1".into(),
            start_ms,
            end_ms: start_ms + 5_000,
            video_duration_ms: 600_000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            description: "".into(),
            service: service.into(),
            legacy_user_hash: None,
        })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap()
}

fn event_count(state: &AppState) -> u64 {
    state.db.reconcile_index.read().unwrap().total_count()
}

fn is_active_peer(state: &AppState, url: &str) -> bool {
    state
        .peers
        .list_active_due(now_unix_ms() + 3_600_000 * 24)
        .iter()
        .any(|p| p.url == url)
}

fn bridge_user(i: u32) -> String {
    format!("regression-bridge-user-{i:06}")
}

async fn get_segments(http: &reqwest::Client, url: &str, video: &str) -> Vec<Value> {
    http.get(format!("{url}/api/skipSegments?videoID={video}"))
        .send()
        .await
        .unwrap()
        .json::<Vec<Value>>()
        .await
        .unwrap()
}

/// 1. A catch-up sync of honest history completes in one go and the serving peer is not blamed.
///    (Before: the receiver's own surge defence rejected most of the page and quarantined the peer.)
#[tokio::test]
async fn bulk_sync_of_honest_history_completes() {
    let root = temp_dir("surge");
    let mut cfg_a = node_cfg(&root, "a");
    cfg_a.pow.adaptive_surge_per_sec = 0;
    let cfg_b = node_cfg(&root, "b"); // B: shipped default surge threshold (50/sec)
    let (state_a, url_a) = spawn(cfg_a).await;
    let (state_b, _url_b) = spawn(cfg_b).await;

    let mut events = Vec::new();
    for a in 0..3 {
        let kp = NodeKeyPair::generate();
        for i in 0..40u64 {
            events.push(submit_event(&kp, &format!("BVsurge{a}"), i * 10_000, "Bilibili"));
        }
    }
    let res = state_a
        .verify_and_ingest_batch(events, IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!(res.accepted, 120);

    state_b.peers.add_discovered(&url_a);
    let got = sync_one_peer_fast(&state_b, &url_a).await.unwrap();
    assert_eq!(got, 120);
    assert_eq!(event_count(&state_b), 120);
    assert_eq!(state_b.peers.current_bad_score(&url_a), 0);
    assert!(is_active_peer(&state_b, &url_a));
    let low_pow = state_b
        .metrics
        .rejected_low_pow
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(low_pow, 0);
}

/// 2. An author who hands two nodes different halves of more events than the daily quota can no
///    longer make them punish each other: the quota is local admission policy for direct posts,
///    pulled events are stored, and nobody is penalized.
#[tokio::test]
async fn quota_split_does_not_turn_honest_nodes_against_each_other() {
    let root = temp_dir("quota");
    let mut cfg_a = node_cfg(&root, "a");
    let mut cfg_b = node_cfg(&root, "b");
    cfg_a.pow.adaptive_surge_per_sec = 0;
    cfg_b.pow.adaptive_surge_per_sec = 0;
    let (state_a, url_a) = spawn(cfg_a).await;
    let (state_b, url_b) = spawn(cfg_b).await;
    let http = reqwest::Client::new();

    let author = NodeKeyPair::generate();
    let half_a: Vec<SignedEvent> = (0..50u64)
        .map(|i| submit_event(&author, "BVquotaA", i * 10_000, "Bilibili"))
        .collect();
    let half_b: Vec<SignedEvent> = (0..50u64)
        .map(|i| submit_event(&author, "BVquotaB", i * 10_000, "Bilibili"))
        .collect();
    let mut ra_accepted = 0usize;
    for chunk in half_a.chunks(25) {
        let ra: FedIngestResponse = http
            .post(format!("{url_a}/fed/v1/events"))
            .json(&chunk)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        ra_accepted += ra.accepted;
    }
    let mut rb_accepted = 0usize;
    for chunk in half_b.chunks(25) {
        let rb: FedIngestResponse = http
            .post(format!("{url_b}/fed/v1/events"))
            .json(&chunk)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        rb_accepted += rb.accepted;
    }
    assert_eq!((ra_accepted, rb_accepted), (50, 50));

    // The quota still limits what one author can push DIRECTLY at a node.
    let extra = submit_event(&author, "BVquotaA", 999_000, "Bilibili");
    let over = http
        .post(format!("{url_a}/fed/v1/events"))
        .json(&extra)
        .send()
        .await
        .unwrap();
    assert_eq!(over.status(), 400);

    state_b.peers.add_discovered(&url_a);
    state_a.peers.add_discovered(&url_b);
    for _ in 0..3 {
        sync_one_peer_fast(&state_b, &url_a).await.unwrap();
        sync_one_peer_fast(&state_a, &url_b).await.unwrap();
    }
    assert_eq!(event_count(&state_a), 100);
    assert_eq!(event_count(&state_b), 100);
    assert_eq!(state_b.peers.current_bad_score(&url_a), 0);
    assert_eq!(state_a.peers.current_bad_score(&url_b), 0);
    assert!(is_active_peer(&state_b, &url_a) && is_active_peer(&state_a, &url_b));
}

/// 3. Two different rollups with the same revision are the authoring node's doing. The honest peer
///    that relays one of them is not penalized.
#[tokio::test]
async fn rollup_equivocation_does_not_penalize_the_relay() {
    let root = temp_dir("equiv");
    let mut cfg_a = node_cfg(&root, "a");
    let mut cfg_b = node_cfg(&root, "b");
    // Only members' reports are kept at all, so the equivocating node is a member here.
    let mallory = NodeKeyPair::generate();
    seed(&mut cfg_a, &[&mallory]);
    seed(&mut cfg_b, &[&mallory]);
    let (state_a, url_a) = spawn(cfg_a).await;
    let (_state_b, url_b) = spawn(cfg_b).await;
    let http = reqwest::Client::new();
    let today = unix_ms_to_cst_date(now_unix_ms());
    state_a.peers.add_discovered(&url_b);

    let mut seen_equivocations = 0u64;
    for rev in 1..=5u64 {
        let mk = |seg: &str| {
            SignedStatsRollup::build_and_sign(
                &mallory,
                today.clone(),
                rev,
                now_unix_ms(),
                vec![DailySkipEntry {
                    segment_id: format!("{seg}-{rev}"),
                    skips: 1,
                }],
                6,
            )
            .unwrap()
        };
        let to_a: FedRollupIngestResponse = http
            .post(format!("{url_a}/fed/v1/stats/rollups"))
            .json(&mk("seg-for-a"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        let to_b: FedRollupIngestResponse = http
            .post(format!("{url_b}/fed/v1/stats/rollups"))
            .json(&mk("seg-for-b"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!((to_a.accepted, to_b.accepted), (1, 1));
        sync_one_peer_stats_rollups(&state_a, &url_b).await.unwrap();
        seen_equivocations = state_a
            .metrics
            .rollups_equivocations_detected
            .load(std::sync::atomic::Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(seen_equivocations >= 1, "the equivocation is still noticed and counted");
    assert_eq!(state_a.peers.current_bad_score(&url_b), 0);
    assert!(is_active_peer(&state_a, &url_b));
}

/// 4. Oversized events are refused at the door (protocol size cap, bounded `service`), so they can
///    no longer be parked in a node to make every peer's page exceed its response cap.
#[tokio::test]
async fn oversized_events_are_refused() {
    let root = temp_dir("pill");
    let mut cfg_a = node_cfg(&root, "a");
    cfg_a.pow.adaptive_surge_per_sec = 0;
    let (state_a, url_a) = spawn(cfg_a).await;
    let (state_b, _) = spawn(node_cfg(&root, "b")).await;
    let http = reqwest::Client::new();

    // The library refuses to build one...
    let attacker = NodeKeyPair::generate();
    let big_service = "x".repeat(240 * 1024);
    let built = SignedEvent::build_and_sign(
        &attacker,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: "BVpill".into(),
            cid: "1".into(),
            start_ms: 0,
            end_ms: 5_000,
            video_duration_ms: 600_000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            description: "".into(),
            service: big_service.clone(),
            legacy_user_hash: None,
        })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    );
    assert!(built.is_err());

    // ...and a node refuses one crafted by hand (same envelope, oversized field patched in).
    let mut forged = submit_event(&attacker, "BVpill", 0, "Bilibili");
    forged.payload["service"] = json!(big_service);
    let r = http
        .post(format!("{url_a}/fed/v1/events"))
        .json(&forged)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert_eq!(event_count(&state_a), 0);

    // The legacy bridge refuses a free-text `service` as well, before mining anything.
    let bridge = http
        .post(format!("{url_a}/api/skipSegments"))
        .json(&json!({
            "videoID": "BVpill00001", "cid": "1", "userID": bridge_user(1),
            "service": "y".repeat(100_000),
            "segments": [{"segment": [1.0, 9.0], "category": "sponsor"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bridge.status(), 400);

    // Normal traffic still syncs.
    let honest = NodeKeyPair::generate();
    let later = submit_event(&honest, "BVhonest", 1_000, "Bilibili");
    state_a
        .verify_and_ingest_batch(vec![later.clone()], IngestSource::DirectPost)
        .await
        .unwrap();
    state_b.peers.add_discovered(&url_a);
    assert_eq!(sync_one_peer_fast(&state_b, &url_a).await.unwrap(), 1);
    assert!(state_b.db.has_event(&later.event_id));
}

/// 5. A read whose caller goes away mid-query no longer loses its pooled connection.
#[tokio::test]
async fn cancelled_reads_do_not_leak_connections() {
    let root = temp_dir("pool");
    let (state, url) = spawn(node_cfg(&root, "a")).await; // read_pool_size = 4
    for _ in 0..12 {
        let fut = state.db.reader.with_conn(|_conn| {
            std::thread::sleep(Duration::from_millis(60));
            Ok(())
        });
        let _ = tokio::time::timeout(Duration::from_millis(5), fut).await;
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while state.db.reader.idle_count() < 4 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // A panic inside a query must not take the pool down either.
    let boom = state
        .db
        .reader
        .with_conn(|_c| -> anyhow::Result<()> { panic!("query blew up") })
        .await;
    assert!(boom.is_err());

    for _ in 0..8 {
        assert_eq!(state.db.reader.with_conn(|_c| Ok(1u32)).await.unwrap(), 1);
    }
    let http = reqwest::Client::new();
    let r = http
        .get(format!("{url}/api/skipSegments?videoID=BVx"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
}

fn genesis_zip_with_lock(root: &PathBuf) -> PathBuf {
    let p = root.join("database.zip");
    let f = File::create(&p).unwrap();
    let mut zw = zip::ZipWriter::new(f);
    zw.start_file("sponsorTimes.csv", SimpleFileOptions::default())
        .unwrap();
    zw.write_all(
        b"videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n\
          BVgen00001,10.0,40.0,0,0,legacy-genesis-uuid-01,legacy_author_1,1700000000000,100,intro,skip,Bilibili,600.0,0,0,,168885122,\n",
    )
    .unwrap();
    zw.start_file("lockCategories.csv", SimpleFileOptions::default())
        .unwrap();
    zw.write_all(b"videoID,category,actionType,reason,service\nBVlocked001,sponsor,skip,verified clean,Bilibili\n")
        .unwrap();
    zw.finish().unwrap();
    p
}

/// 6. A locked category refuses new submissions (403 through the bridge), and a submission that
///    arrives as a signed event from an untrusted key is stored but not served.
#[tokio::test]
async fn locked_category_blocks_new_submissions() {
    let root = temp_dir("lock");
    let cfg = node_cfg(&root, "a");
    import_database_zip(&cfg.node.db_path, &genesis_zip_with_lock(&root), None).unwrap();
    let (state, url) = spawn(cfg).await;
    let http = reqwest::Client::new();

    let post = http
        .post(format!("{url}/api/skipSegments"))
        .json(&json!({
            "videoID": "BVlocked001", "cid": "1", "userID": bridge_user(2),
            "videoDuration": 600.0,
            "segments": [{"segment": [100.0, 130.0], "category": "sponsor", "actionType": "skip"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(post.status(), 403);

    let anon = NodeKeyPair::generate();
    let ev = submit_event(&anon, "BVlocked001", 100_000, "Bilibili"); // category sponsor
    let res = state
        .verify_and_ingest_batch(vec![ev], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(res.accepted, 1);
    assert!(get_segments(&http, &url, "BVlocked001").await.is_empty());

    // Another category of the same video is not affected.
    let ok = http
        .post(format!("{url}/api/skipSegments"))
        .json(&json!({
            "videoID": "BVlocked001", "cid": "1", "userID": bridge_user(2),
            "videoDuration": 600.0,
            "segments": [{"segment": [200.0, 230.0], "category": "intro", "actionType": "skip"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    let served = get_segments(&http, &url, "BVlocked001").await;
    assert_eq!(served.len(), 1);
    assert_eq!(served[0]["locked"], 0);
}

fn native_vote(kp: &NodeKeyPair, target: &str, vote_type: VoteType) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::SegmentVote,
        serde_json::to_value(SegmentVotePayload {
            target_uuid: target.into(),
            service: "Bilibili".into(),
            rev: 1,
            vote_type,
            category: None,
            legacy_user_hash: None,
        })
        .unwrap(),
        now_unix_ms(),
        VOTE_BITS,
    )
    .unwrap()
}

/// 7. Any number of throw-away keys cannot hide a segment or change its category; one vote from a
///    member still can.
#[tokio::test]
async fn anonymous_keys_cannot_hide_a_segment() {
    let root = temp_dir("sybil");
    let mut cfg = node_cfg(&root, "a");
    let own = node_key_of(&cfg);
    seed(&mut cfg, &[&own]);
    import_database_zip(&cfg.node.db_path, &genesis_zip_with_lock(&root), None).unwrap();
    let (state, url) = spawn(cfg).await;
    let http = reqwest::Client::new();
    assert_eq!(get_segments(&http, &url, "BVgen00001").await.len(), 1);

    let mut votes = Vec::new();
    for _ in 0..25 {
        votes.push(native_vote(&NodeKeyPair::generate(), "legacy-genesis-uuid-01", VoteType::Down));
    }
    for _ in 0..25 {
        let kp = NodeKeyPair::generate();
        votes.push(
            SignedEvent::build_and_sign(
                &kp,
                EventOrigin::Native,
                EventKind::SegmentVote,
                serde_json::to_value(SegmentVotePayload {
                    target_uuid: "legacy-genesis-uuid-01".into(),
                    service: "Bilibili".into(),
                    rev: 1,
                    vote_type: VoteType::Category,
                    category: Some("sponsor".into()),
                    legacy_user_hash: None,
                })
                .unwrap(),
                now_unix_ms(),
                VOTE_BITS,
            )
            .unwrap(),
        );
    }
    let res = state
        .verify_and_ingest_batch(votes, IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!(res.accepted, 50);
    let after = get_segments(&http, &url, "BVgen00001").await;
    assert_eq!(after.len(), 1, "still served after 25 anonymous downvotes");
    assert_eq!(after[0]["votes"], -1, "the anonymous crowd moves the score by one vote at most");
    assert_eq!(after[0]["category"], "intro", "and cannot change the category");

    // Moderation still works: one downvote from a member (here the node's own key) removes it.
    let trusted = native_vote(&state.node_kp, "legacy-genesis-uuid-01", VoteType::Down);
    state
        .verify_and_ingest_batch(vec![trusted], IngestSource::Local)
        .await
        .unwrap();
    assert!(get_segments(&http, &url, "BVgen00001").await.is_empty());
}

/// 8. A legacy user ID that is not a 64-character hex hash is refused by the protocol, so
///    attacker-chosen text can no longer reach leaderboards or the dashboard.
#[tokio::test]
async fn non_hex_legacy_user_id_is_refused() {
    let root = temp_dir("xss");
    let (_state, url) = spawn(node_cfg(&root, "a")).await;
    let http = reqwest::Client::new();
    let attacker = NodeKeyPair::generate();
    let payload = |lh: &str| {
        serde_json::to_value(SegmentSubmitPayload {
            video_id: "BVxss000001".into(),
            cid: "1".into(),
            start_ms: 1_000,
            end_ms: 9_000,
            video_duration_ms: 600_000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            description: "".into(),
            service: "Bilibili".into(),
            legacy_user_hash: Some(lh.into()),
        })
        .unwrap()
    };
    assert!(SignedEvent::build_and_sign(
        &attacker,
        EventOrigin::Bridge,
        EventKind::SegmentSubmit,
        payload("');alert(document.domain);//"),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .is_err());

    // Hand-crafted: build a valid one, then swap the field (hash no longer matters, it is refused first).
    let mut ev = SignedEvent::build_and_sign(
        &attacker,
        EventOrigin::Bridge,
        EventKind::SegmentSubmit,
        payload(&"ab".repeat(32)),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    ev.payload["legacy_user_hash"] = json!("');alert(document.domain);//");
    let r = http
        .post(format!("{url}/fed/v1/events"))
        .json(&ev)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    // The dashboard no longer builds script from user IDs at all.
    let page = http.get(format!("{url}/dashboard")).send().await.unwrap();
    assert!(page.headers().contains_key("content-security-policy"));
    let html = page.text().await.unwrap();
    assert!(!html.contains("onclick=\"inspectUser("));
}

/// 9. The cross-origin write check compares the parsed host exactly.
#[tokio::test]
async fn origin_check_is_exact() {
    let root = temp_dir("origin");
    let (_state, url) = spawn(node_cfg(&root, "a")).await;
    let http = reqwest::Client::new();
    let status = |origin: &'static str| {
        let http = http.clone();
        let url = url.clone();
        async move {
            http.post(format!("{url}/api/viewedVideoSponsorTime?UUID=x"))
                .header("Origin", origin)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    assert_eq!(status("http://localhost.evil.example").await, 403);
    assert_eq!(status("http://127.0.0.1.evil.example").await, 403);
    assert_eq!(status("https://evilbilibili.com").await, 403);
    assert_eq!(status("https://evil.example").await, 403);
    assert_eq!(status("http://localhost:3000").await, 200);
    assert_eq!(status("https://www.bilibili.com").await, 200);
    assert_eq!(status("chrome-extension://abcdefghijklmnop").await, 200);
}

/// 10. Behind a trusted proxy the client-chosen first `X-Forwarded-For` entry no longer selects
///     the rate-limit bucket, and a vote for a segment that does not exist is answered 404 without
///     mining or storing anything.
#[tokio::test]
async fn forwarded_for_spoofing_does_not_skip_the_rate_limit() {
    let root = temp_dir("xff");
    let mut cfg = node_cfg(&root, "a");
    cfg.node.trusted_proxies = vec!["127.0.0.1".into()];
    let (state, url) = spawn(cfg).await;
    let http = reqwest::Client::new();
    let (mut not_found, mut limited, mut ok) = (0, 0, 0);
    for i in 0..130 {
        let st = http
            .post(format!(
                "{url}/api/voteOnSponsorTime?UUID=no-such-segment-{i}&userID=throwaway-user-{i:04}&type=0"
            ))
            // what a reverse proxy forwards when the client itself sent "X-Forwarded-For: 10.9.8.<i>"
            .header("X-Forwarded-For", format!("10.9.8.{}, 203.0.113.7", i % 250))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16();
        match st {
            404 => not_found += 1,
            429 => limited += 1,
            200 => ok += 1,
            other => panic!("unexpected status {other}"),
        }
    }
    assert_eq!(ok, 0);
    assert_eq!(not_found, 120, "the shipped limit is 120 votes per minute per client");
    assert_eq!(limited, 10);
    assert_eq!(event_count(&state), 0);
}

/// 11. Stats sync pages through any amount of rollups instead of failing once a peer holds more
///     than fits in one response.
#[tokio::test]
async fn stats_sync_pages_through_large_windows() {
    let root = temp_dir("statscap");
    let mut cfg_a = node_cfg(&root, "a");
    let mut cfg_b = node_cfg(&root, "b");
    let reporters: Vec<NodeKeyPair> = (0..20).map(|_| NodeKeyPair::generate()).collect();
    let refs: Vec<&NodeKeyPair> = reporters.iter().collect();
    seed(&mut cfg_a, &refs);
    seed(&mut cfg_b, &refs);
    let (_state_a, url_a) = spawn(cfg_a).await;
    let (state_b, _) = spawn(cfg_b).await;
    let http = reqwest::Client::new();
    let today = unix_ms_to_cst_date(now_unix_ms());
    let mut total_bytes = 0usize;
    for n in 0..20u64 {
        let kp = &reporters[n as usize];
        let entries: Vec<DailySkipEntry> = (0..1500u64)
            .map(|i| DailySkipEntry {
                segment_id: format!("{:064x}", n * 10_000 + i),
                skips: 1,
            })
            .collect();
        let rollup =
            SignedStatsRollup::build_and_sign(kp, today.clone(), 1, now_unix_ms(), entries, 0)
                .unwrap();
        total_bytes += serde_json::to_vec(&rollup).unwrap().len();
        let r: FedRollupIngestResponse = http
            .post(format!("{url_a}/fed/v1/stats/rollups"))
            .json(&rollup)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r.accepted, 1);
    }
    assert!(total_bytes > 2 * 1024 * 1024, "more than one response can carry");

    state_b.peers.add_discovered(&url_a);
    let first = sync_one_peer_stats_rollups(&state_b, &url_a).await.unwrap();
    assert_eq!(first, 20);
    // Nothing new: the cursor is caught up, so the next round transfers nothing.
    assert_eq!(sync_one_peer_stats_rollups(&state_b, &url_a).await.unwrap(), 0);
}

/// 12. Signing a rollup no longer costs more the more entries it has: 2000 entries at 12 bits
///     (about 4000 attempts) finish in well under a minute even in an unoptimised build.
#[test]
fn rollup_signing_cost_does_not_grow_with_entries() {
    let kp = NodeKeyPair::generate();
    let entries: Vec<DailySkipEntry> = (0..2000u64)
        .map(|i| DailySkipEntry {
            segment_id: format!("{:064x}", i),
            skips: 3,
        })
        .collect();
    let t0 = std::time::Instant::now();
    let mut nonces = 0u64;
    for round in 0..4u64 {
        let r = SignedStatsRollup::build_and_sign(
            &kp,
            "2026-12-09".into(),
            round + 1,
            1_796_839_501_107 + round,
            entries.clone(),
            12,
        )
        .unwrap();
        r.verify_signature(&r.verify_hash_and_structure(2000).unwrap()).unwrap();
        nonces += r.pow_nonce + 1;
    }
    let per_nonce_us = t0.elapsed().as_secs_f64() * 1e6 / nonces as f64;
    println!(
        "rollup PoW: 2000 entries, {nonces} nonces, {per_nonce_us:.1} us per nonce ({} build); 18 bits ~ {:.1} s",
        if cfg!(debug_assertions) { "debug" } else { "release" },
        per_nonce_us * 262_144.0 / 1e6
    );
    assert!(per_nonce_us < 2_000.0, "one attempt must not re-serialise the whole entry list");
}

/// 13. Visitors who abandon a slow statistics request no longer take the node's reads down.
#[tokio::test]
async fn abandoned_http_requests_do_not_break_reads() {
    let root = temp_dir("pool_http");
    let cfg = node_cfg(&root, "a"); // read_pool_size = 4
    {
        let mut conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
        bsb_mesh::db::init_schema(&conn).unwrap();
        let tx = conn.transaction().unwrap();
        {
            let mut ins = tx
                .prepare(
                    "INSERT INTO segments_view (segment_id, video_id, hash_full, hash_prefix4, start_ms, end_ms,
                        category, author, contributor_id, origin, votes, views, time_submitted_ms)
                     VALUES (?1, ?2, ?3, ?4, 1000, 9000, 'sponsor', ?5, ?6, 'genesis', 1, 3, 1700000000000)",
                )
                .unwrap();
            for i in 0..300_000u64 {
                let h = format!("{:064x}", i.wrapping_mul(0x9E37_79B9_7F4A_7C15));
                ins.execute(rusqlite::params![
                    format!("seg-{i}"),
                    format!("BV{:08}", i / 3),
                    h,
                    &h[..4],
                    format!("genesis:user{}", i % 5000),
                    format!("user{}", i % 5000),
                ])
                .unwrap();
            }
        }
        tx.commit().unwrap();
    }
    let (state, url) = spawn(cfg).await;
    let ok_client = reqwest::Client::new();
    let addr = url.strip_prefix("http://").unwrap().to_string();
    // Send 8 heavy leaderboard requests over raw TCP and drop each connection mid-flight as soon
    // as the server enters the heavy query (works deterministically at any CPU speed / opt-level).
    {
        use tokio::io::AsyncWriteExt;
        for _ in 0..8 {
            let mut stream = tokio::net::TcpStream::connect(&addr).await.unwrap();
            stream
                .write_all(
                    b"GET /api/leaderboard?page=11 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let wait_start = std::time::Instant::now();
            while state.heavy_read_sem.available_permits() == 2
                && wait_start.elapsed() < Duration::from_millis(50)
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            drop(stream);
        }
    }
    // While those queries are still grinding, the segment lookup keeps answering.
    let during = ok_client
        .get(format!("{url}/api/skipSegments?videoID=BV00000001"))
        .send()
        .await
        .unwrap();
    assert_eq!(during.status(), 200);
    let drain_deadline = std::time::Instant::now() + Duration::from_secs(8);
    while (state.heavy_read_sem.available_permits() < 2 || state.db.reader.idle_count() < 4)
        && std::time::Instant::now() < drain_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(state.heavy_read_sem.available_permits(), 2);
    assert_eq!(state.db.reader.idle_count(), 4);
    let after = ok_client
        .get(format!("{url}/api/skipSegments?videoID=BV00000001"))
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), 200);
    // The per-user page is an index lookup now, not three scans of 300k rows.
    let t0 = std::time::Instant::now();
    let info = ok_client
        .get(format!("{url}/api/userInfo?publicUserID=user42"))
        .send()
        .await
        .unwrap();
    assert_eq!(info.status(), 200);
    println!("userInfo on 300k rows: {:?}", t0.elapsed());
}

/// 14. Unsigned junk without proof-of-work can no longer switch the surge defence on, and events
///     this node pulls from a peer are never held to the surge level.
#[tokio::test]
async fn junk_cannot_switch_surge_on() {
    let root = temp_dir("junk");
    let (state, url) = spawn(node_cfg(&root, "a")).await; // default surge threshold 50/sec
    let http = reqwest::Client::new();

    let junk_kp = NodeKeyPair::generate();
    let mut junk = Vec::new();
    for i in 0..100u64 {
        let mut ev = SignedEvent::build_and_sign(
            &junk_kp,
            EventOrigin::Native,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                video_id: "BVjunk".into(),
                cid: "1".into(),
                start_ms: i * 1000,
                end_ms: i * 1000 + 500,
                video_duration_ms: 0,
                category: "sponsor".into(),
                action_type: "skip".into(),
                description: "".into(),
                service: "Bilibili".into(),
                legacy_user_hash: None,
            })
            .unwrap(),
            now_unix_ms(),
            0,
        )
        .unwrap();
        ev.sig = "A".repeat(bsb_mesh::crypto::SIG_B64_LEN_S1);
        junk.push(ev);
    }
    for chunk in junk.chunks(25) {
        let r = http
            .post(format!("{url}/fed/v1/events"))
            .json(&chunk)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400);
    }

    let honest = NodeKeyPair::generate();
    let ev = loop {
        let e = submit_event(&honest, "BVhonest2", now_unix_ms() % 100_000, "Bilibili");
        let id = hex::decode(&e.event_id).unwrap();
        let bits = id[0].leading_zeros() + if id[0] == 0 { id[1].leading_zeros() } else { 0 };
        if bits < 12 {
            break e;
        }
    };
    let res = state
        .verify_and_ingest_batch(vec![ev], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!((res.accepted, res.rejected), (1, 0));
}

/// 15. Only a bad hash or signature counts as "invalid"; everything else is merely declined.
#[tokio::test]
async fn invalid_and_declined_are_told_apart() {
    let root = temp_dir("classify");
    let (state, _url) = spawn(node_cfg(&root, "a")).await;
    let kp = NodeKeyPair::generate();

    let mut bad_sig = submit_event(&kp, "BVclass1", 1_000, "Bilibili");
    bad_sig.sig = "11".repeat(64);
    let mut bad_hash = submit_event(&kp, "BVclass2", 1_000, "Bilibili");
    bad_hash.created_at += 1; // envelope no longer matches event_id
    let future = SignedEvent::build_and_sign(
        &kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: "BVclass3".into(),
            cid: "1".into(),
            start_ms: 0,
            end_ms: 5_000,
            video_duration_ms: 0,
            category: "sponsor".into(),
            action_type: "skip".into(),
            description: "".into(),
            service: "Bilibili".into(),
            legacy_user_hash: None,
        })
        .unwrap(),
        now_unix_ms() + 3_600_000,
        SUBMIT_BITS,
    )
    .unwrap();

    let res = state
        .verify_and_ingest_batch(vec![bad_sig, bad_hash, future], IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!(res.invalid, 2);
    assert_eq!(res.declined, 1);
    assert_eq!(res.rejected, 3);
}

/// 16. Legacy-bridge voting follows mainline: a user without a visible submission in the category
///     has no effect, the submitter's own downvote withdraws the segment, an identical submission
///     is answered 409, and repeating a vote stores nothing new.
#[tokio::test]
async fn bridge_follows_mainline_vote_and_duplicate_rules() {
    let root = temp_dir("bridge_rules");
    let cfg = node_cfg(&root, "a");
    import_database_zip(&cfg.node.db_path, &genesis_zip_with_lock(&root), None).unwrap();
    let (state, url) = spawn(cfg).await;
    let http = reqwest::Client::new();
    let submit = |user: String, video: &'static str, start: f64, category: &'static str| {
        let http = http.clone();
        let url = url.clone();
        async move {
            http.post(format!("{url}/api/skipSegments"))
                .json(&json!({
                    "videoID": video, "cid": "1", "userID": user, "videoDuration": 600.0,
                    "segments": [{"segment": [start, start + 20.0], "category": category, "actionType": "skip"}]
                }))
                .send()
                .await
                .unwrap()
        }
    };
    let vote = |user: String, uuid: String, kind: &'static str| {
        let http = http.clone();
        let url = url.clone();
        async move {
            http.post(format!("{url}/api/voteOnSponsorTime?UUID={uuid}&userID={user}&{kind}"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };

    // A brand-new user ID: answered 200, but nothing is stored and nothing changes.
    let before = event_count(&state);
    assert_eq!(vote(bridge_user(10), "legacy-genesis-uuid-01".into(), "type=0").await, 200);
    assert_eq!(event_count(&state), before);

    // A user with a visible `intro` submission may vote on an `intro` segment.
    let r = submit(bridge_user(11), "BVrules0001", 30.0, "intro").await;
    assert_eq!(r.status(), 200);
    let before = event_count(&state);
    assert_eq!(vote(bridge_user(11), "legacy-genesis-uuid-01".into(), "type=0").await, 200);
    assert_eq!(event_count(&state), before + 1);
    // Repeating the same vote stores nothing.
    assert_eq!(vote(bridge_user(11), "legacy-genesis-uuid-01".into(), "type=0").await, 200);
    assert_eq!(event_count(&state), before + 1);
    assert_eq!(get_segments(&http, &url, "BVgen00001").await.len(), 1);

    // Identical submission: 409, and still exactly one segment.
    let dup = submit(bridge_user(12), "BVrules0001", 30.0, "intro").await;
    assert_eq!(dup.status(), 409);
    assert_eq!(get_segments(&http, &url, "BVrules0001").await.len(), 1);

    // The submitter withdraws their own segment with a downvote.
    let own: Value = submit(bridge_user(13), "BVrules0002", 50.0, "sponsor").await.json().await.unwrap();
    let own_uuid = own[0]["UUID"].as_str().unwrap().to_string();
    assert_eq!(get_segments(&http, &url, "BVrules0002").await.len(), 1);
    assert_eq!(vote(bridge_user(13), own_uuid.clone(), "type=0").await, 200);
    assert!(get_segments(&http, &url, "BVrules0002").await.is_empty());
    // ...and can bring it back by undoing the vote.
    assert_eq!(vote(bridge_user(13), own_uuid, "type=20").await, 200);
    assert_eq!(get_segments(&http, &url, "BVrules0002").await.len(), 1);
}

/// 17. Catch-up continues across pages within one round (more than one page of 500 events).
#[tokio::test]
async fn fast_sync_follows_pages() {
    let root = temp_dir("pages");
    let mut cfg_a = node_cfg(&root, "a");
    cfg_a.pow.adaptive_surge_per_sec = 0;
    let (state_a, url_a) = spawn(cfg_a).await;
    let (state_b, _) = spawn(node_cfg(&root, "b")).await;
    let mut events = Vec::new();
    for a in 0..16 {
        let kp = NodeKeyPair::generate();
        for i in 0..40u64 {
            events.push(submit_event(&kp, &format!("BVpage{a:02}"), i * 10_000, "Bilibili"));
        }
    }
    for chunk in events.chunks(100) {
        state_a
            .verify_and_ingest_batch(chunk.to_vec(), IngestSource::PeerPull)
            .await
            .unwrap();
    }
    assert_eq!(event_count(&state_a), 640);
    state_b.peers.add_discovered(&url_a);
    assert_eq!(sync_one_peer_fast(&state_b, &url_a).await.unwrap(), 640);
    assert_eq!(event_count(&state_b), 640);
}

/// 18. Nodes that imported different genesis data are on different networks and do not exchange
///     data (they would silently show different results for the same segment IDs).
#[tokio::test]
async fn genesis_mismatch_is_not_synced() {
    let root = temp_dir("genesis");
    let cfg_a = node_cfg(&root, "a");
    import_database_zip(&cfg_a.node.db_path, &genesis_zip_with_lock(&root), None).unwrap();
    let cfg_b = node_cfg(&root, "b"); // no genesis at all
    let (state_a, url_a) = spawn(cfg_a).await;
    let (state_b, _) = spawn(cfg_b).await;
    let ev = submit_event(&NodeKeyPair::generate(), "BVgenesisX", 1_000, "Bilibili");
    state_a
        .verify_and_ingest_batch(vec![ev], IngestSource::DirectPost)
        .await
        .unwrap();
    state_b.peers.add_discovered(&url_a);
    assert_eq!(sync_one_peer_fast(&state_b, &url_a).await.unwrap(), 0);
    assert_eq!(event_count(&state_b), 0);
    let peer = state_b.peers.list_all().into_iter().find(|p| p.url == url_a).unwrap();
    assert!(peer.network_mismatch);
    assert_eq!(peer.health_state(state_b.now_ms()), "network_mismatch");
}

/// 19. An announce must carry a valid fresh signature AND the announced address has to answer
///     the node handshake under the announced key before it becomes a peer.
#[tokio::test]
async fn announce_requires_a_node_handshake() {
    let root = temp_dir("announce");
    let (state_a, url_a) = spawn(node_cfg(&root, "a")).await;
    let (state_b, url_b) = spawn(node_cfg(&root, "b")).await;
    let http = reqwest::Client::new();
    let fake_id = "ab".repeat(32);

    // Unsigned announce is rejected outright.
    let r = http
        .post(format!("{url_a}/fed/v1/announce"))
        .json(&json!({"node_pubkey": "cd".repeat(32), "public_url": "http://127.0.0.1:9",
                      "latest_seq": 1, "event_ids": [fake_id]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    // Signed announce pointing at a non-node address fails handshake.
    let other_kp = NodeKeyPair::generate();
    let bad_url_req = bsb_mesh::federation::FedAnnounceRequest::build_and_sign(
        &other_kp,
        "http://127.0.0.1:9".into(),
        1,
        vec![fake_id.clone()],
        now_unix_ms(),
    )
    .unwrap();
    let r = http
        .post(format!("{url_a}/fed/v1/announce"))
        .json(&bad_url_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 202);

    // A real node, but announced & signed under somebody else's key fails handshake.
    let wrong_key_req = bsb_mesh::federation::FedAnnounceRequest::build_and_sign(
        &other_kp,
        url_b.clone(),
        1,
        vec![fake_id.clone()],
        now_unix_ms(),
    )
    .unwrap();
    let r = http
        .post(format!("{url_a}/fed/v1/announce"))
        .json(&wrong_key_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 202);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(state_a.peers.list_all().is_empty());

    // The real node signed under its real key is accepted and added after handshake.
    let real_req = bsb_mesh::federation::FedAnnounceRequest::build_and_sign(
        &state_b.node_kp,
        url_b.clone(),
        1,
        vec![fake_id],
        now_unix_ms(),
    )
    .unwrap();
    let r = http
        .post(format!("{url_a}/fed/v1/announce"))
        .json(&real_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 202);
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while state_a.peers.list_all().is_empty() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let peers = state_a.peers.list_all();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].url, url_b);
}

/// 20. A forged event cannot pass as merely "declined" by also carrying a date in the future.
#[tokio::test]
async fn forged_event_with_future_date_is_still_invalid() {
    let root = temp_dir("forged_future");
    let (state, _url) = spawn(node_cfg(&root, "a")).await;
    let kp = NodeKeyPair::generate();
    let mut forged = submit_event(&kp, "BVforged01", 1_000, "Bilibili");
    forged.created_at = now_unix_ms() + 86_400_000; // envelope no longer matches event_id
    let res = state
        .verify_and_ingest_batch(vec![forged], IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!((res.invalid, res.declined), (1, 0));
}

/// 21. A locked (moderator-confirmed) segment cannot be withdrawn by its own submitter, and the
///     crowd cannot pull it down; a vote that counts in full still applies. (An unlocked twin
///     shows that each of these votes does take effect where no lock stands in the way.)
#[tokio::test]
async fn locked_segment_only_moves_on_trusted_votes() {
    use bsb_mesh::crypto::bsb_public_user_id;
    let root = temp_dir("locked_seg");
    let mut cfg = node_cfg(&root, "a");
    let own = node_key_of(&cfg);
    seed(&mut cfg, &[&own]);
    let owner_private = "locked-segment-owner-private-id";
    let owner_public = bsb_public_user_id(owner_private);
    {
        let p = root.join("database.zip");
        let f = File::create(&p).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(
            format!(
                "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n\
                 BVlockseg01,10.0,40.0,1,1,locked-genesis-uuid-01,{owner_public},1700000000000,5,sponsor,skip,Bilibili,600.0,0,0,,1,\n\
                 BVlockseg03,10.0,40.0,1,0,unlocked-genesis-uuid-1,{owner_public},1700000000000,5,sponsor,skip,Bilibili,600.0,0,0,,1,\n\
                 BVlockseg04,10.0,40.0,1,0,unlocked-genesis-uuid-2,{owner_public},1700000000000,5,sponsor,skip,Bilibili,600.0,0,0,,1,\n"
            )
            .as_bytes(),
        )
        .unwrap();
        zw.finish().unwrap();
        import_database_zip(&cfg.node.db_path, &p, None).unwrap();
    }
    let (state, url) = spawn(cfg).await;
    // The node is the network's single anchor node and answers for its bridge: a legacy user who
    // comes through that bridge is taken for who they say they are, also for genesis segments.
    assert!(bsb_mesh::federation::vouch_for_own_bridge(&state).await.unwrap());
    let http = reqwest::Client::new();
    let vote = |uuid: &'static str, user: String, kind: &'static str| {
        let http = http.clone();
        let url = url.clone();
        async move {
            http.post(format!("{url}/api/voteOnSponsorTime?UUID={uuid}&userID={user}&{kind}"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    let crowd_down = |uuid: &'static str| {
        let state = state.clone();
        async move {
            let ev = native_vote(&NodeKeyPair::generate(), uuid, VoteType::Down);
            let out = state.verify_and_ingest_batch(vec![ev], IngestSource::DirectPost).await.unwrap();
            assert_eq!(out.accepted, 1);
        }
    };

    // The submitter's own category vote and own downvote: nothing happens to the locked segment...
    assert_eq!(vote("locked-genesis-uuid-01", owner_private.to_string(), "category=intro").await, 200);
    assert_eq!(get_segments(&http, &url, "BVlockseg01").await[0]["category"], "sponsor");
    assert_eq!(vote("locked-genesis-uuid-01", owner_private.to_string(), "type=0").await, 200);
    let segs = get_segments(&http, &url, "BVlockseg01").await;
    assert_eq!(segs.len(), 1, "a locked segment is not withdrawn by its submitter");
    assert_eq!((&segs[0]["locked"], &segs[0]["votes"]), (&json!(1), &json!(1)));
    // ... while the same votes re-categorise and withdraw their unlocked segments.
    assert_eq!(vote("unlocked-genesis-uuid-1", owner_private.to_string(), "category=intro").await, 200);
    assert_eq!(get_segments(&http, &url, "BVlockseg03").await[0]["category"], "intro");
    assert_eq!(vote("unlocked-genesis-uuid-1", owner_private.to_string(), "type=0").await, 200);
    assert!(get_segments(&http, &url, "BVlockseg03").await.is_empty(), "the control: withdrawn");

    // A stranger's key (the crowd) votes both down: the locked one does not move, the other does.
    crowd_down("locked-genesis-uuid-01").await;
    crowd_down("unlocked-genesis-uuid-2").await;
    assert_eq!(get_segments(&http, &url, "BVlockseg01").await[0]["votes"], 1);
    assert_eq!(get_segments(&http, &url, "BVlockseg04").await[0]["votes"], 0, "the control: one vote down");

    // A vote that counts in full (here the anchor node's own key) still applies.
    let trusted = native_vote(&state.node_kp, "locked-genesis-uuid-01", VoteType::Down);
    state
        .verify_and_ingest_batch(vec![trusted], IngestSource::Local)
        .await
        .unwrap();
    assert_eq!(get_segments(&http, &url, "BVlockseg01").await[0]["votes"], -1);
}

/// 22. Once a member's vote has taken a segment out of service, anonymous upvotes cannot bring it back.
#[tokio::test]
async fn anonymous_upvotes_cannot_revive_a_moderated_segment() {
    let root = temp_dir("revive");
    let mut cfg = node_cfg(&root, "a");
    let own = node_key_of(&cfg);
    seed(&mut cfg, &[&own]);
    import_database_zip(&cfg.node.db_path, &genesis_zip_with_lock(&root), None).unwrap();
    let (state, url) = spawn(cfg).await;
    let http = reqwest::Client::new();
    let trusted = native_vote(&state.node_kp, "legacy-genesis-uuid-01", VoteType::Down);
    state
        .verify_and_ingest_batch(vec![trusted], IngestSource::Local)
        .await
        .unwrap();
    assert!(get_segments(&http, &url, "BVgen00001").await.is_empty());

    let ups: Vec<SignedEvent> = (0..10)
        .map(|_| native_vote(&NodeKeyPair::generate(), "legacy-genesis-uuid-01", VoteType::Up))
        .collect();
    let res = state
        .verify_and_ingest_batch(ups, IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!(res.accepted, 10);
    assert!(get_segments(&http, &url, "BVgen00001").await.is_empty());
}

/// 23. A rollup in an older format is "unsupported", not "forged": it is refused without blaming
///     whoever relayed it.
#[tokio::test]
async fn old_format_rollup_is_declined_not_invalid() {
    let root = temp_dir("rollup_v1");
    let mut cfg = node_cfg(&root, "a");
    let kp = NodeKeyPair::generate();
    seed(&mut cfg, &[&kp]);
    let (state, _url) = spawn(cfg).await;
    let mut old = SignedStatsRollup::build_and_sign(
        &kp,
        unix_ms_to_cst_date(now_unix_ms()),
        1,
        now_unix_ms(),
        vec![DailySkipEntry {
            segment_id: "seg".into(),
            skips: 1,
        }],
        6,
    )
    .unwrap();
    old.v = 1;
    let res = state.verify_and_merge_rollups(vec![old]).await.unwrap();
    assert_eq!((res.accepted, res.rejected, res.invalid), (0, 1, 0));
}

/// 24. Reports this node declined at the time (here: it had not yet seen the attestations that make
///     their authors members) are not lost for good: once the member set has changed, the peer's
///     reports are read again from the start. Without such a change nothing is re-read, however
///     long the two sides' roots differ.
/// 24. Reports a node declined because it did not know their signers to be anchor nodes at the
///     time (here: it had not yet seen the appointment that names them) are not lost for good:
///     once the list of anchor nodes has changed, the peer's reports are read again from the
///     start. Without such a change nothing is re-read, however long the two sides' roots differ.
#[tokio::test]
async fn rollups_are_read_again_once_the_anchor_nodes_changed() {
    let root = temp_dir("rollup_rewind");
    let mut cfg_a = node_cfg(&root, "a");
    let mut cfg_b = node_cfg(&root, "b");
    let genesis = NodeKeyPair::generate();
    let founder = NodeKeyPair::generate();
    let reporters: Vec<NodeKeyPair> = (0..3).map(|_| NodeKeyPair::generate()).collect();
    for cfg in [&mut cfg_a, &mut cfg_b] {
        cfg.network.genesis_keys = vec![genesis.pubkey_hex()];
        cfg.network.seed_keys = vec![founder.pubkey_hex()];
    }
    let (state_a, url_a) = spawn(cfg_a).await;
    let (state_b, _) = spawn(cfg_b).await;
    let http = reqwest::Client::new();
    let today = unix_ms_to_cst_date(now_unix_ms());

    // The genesis key appoints the founder and three reporting nodes; so far only node A has
    // heard of it.
    let mut all: Vec<&NodeKeyPair> = reporters.iter().collect();
    all.push(&founder);
    let appointment = appoint_event(&genesis, &state_a.db.network.network_id, 1, &all);
    let res = state_a
        .verify_and_ingest_batch(vec![appointment.clone()], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(res.accepted, 1, "{:?}", res.errors);
    assert_eq!(state_a.db.current_trust().anchors.len(), 4);
    assert_eq!(state_b.db.current_trust().anchors.len(), 1);

    for (i, reporter) in reporters.iter().enumerate() {
        let rollup = SignedStatsRollup::build_and_sign(
            reporter,
            today.clone(),
            1,
            now_unix_ms(),
            vec![DailySkipEntry {
                segment_id: format!("seg-{i}"),
                skips: 1,
            }],
            0,
        )
        .unwrap();
        let r: FedRollupIngestResponse = http
            .post(format!("{url_a}/fed/v1/stats/rollups"))
            .json(&rollup)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r.accepted, 1);
    }
    state_b.peers.add_discovered(&url_a);
    // Everything is declined (not anchor nodes as far as B knows) and the cursor reaches the end.
    // The roots differ, but B's list of anchor nodes is the one it read under: nothing is
    // re-read, now or later.
    for _ in 0..2 {
        assert_eq!(sync_one_peer_stats_rollups(&state_b, &url_a).await.unwrap(), 0);
        assert_eq!(state_b.peers.rollup_cursor(&url_a), 3);
    }
    assert_eq!(state_b.peers.current_bad_score(&url_a), 0);
    // B learns of the appointment: the anchor nodes changed, so the same call reads A's reports
    // again from the start and keeps them.
    let res = state_b
        .verify_and_ingest_batch(vec![appointment], IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!(res.accepted, 1);
    assert_eq!(state_b.db.current_trust().anchors, state_a.db.current_trust().anchors);
    assert_eq!(sync_one_peer_stats_rollups(&state_b, &url_a).await.unwrap(), 3);
    assert_eq!(sync_one_peer_stats_rollups(&state_b, &url_a).await.unwrap(), 0);
}
