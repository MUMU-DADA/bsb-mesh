//! What the browser extension sees. Each test makes the requests the current extension makes
//! (paths and parameters taken from its source) against a real node over HTTP.
//!
//! The same walk is done twice: on a node nobody vouches for yet, and on a node that is a member
//! of its network. An extension user must be able to submit, see the segment, vote, report a skip
//! and find their own submission in their own numbers on both.

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::{video_id_sha256_hex, NodeKeyPair};
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::vouch_for_own_bridge;
use bsb_mesh::protocol::{
    now_unix_ms, EventKind, EventOrigin, SignedEvent, TrustAction, TrustAttestPayload,
    TrustSubjectType,
};
use bsb_mesh::state::AppState;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tokio::net::TcpListener;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bsb_mesh_compat_{}_{}_{}",
        tag,
        std::process::id(),
        now_unix_ms()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}


fn node_cfg(dir: &Path, name: &str) -> Config {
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
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg.network.submit_pow_bits = SUBMIT_BITS;
    cfg.network.vote_pow_bits = VOTE_BITS;
    cfg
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

async fn get_json(http: &reqwest::Client, url: String) -> Value {
    let r = http.get(&url).send().await.unwrap();
    assert_eq!(r.status(), 200, "{url}");
    r.json().await.unwrap()
}

/// The requests of one extension user, in the order a user makes them.
/// Returns the UUID of the segment the user submitted.
async fn walk_through(state: &AppState, url: &str, video: &str, tag: &str) -> String {
    let http = reqwest::Client::new();
    let private_id = format!("compat-private-id-{tag}-0123456789abcdef");
    let public_id = state.cached_public_user_id(&private_id);
    let other_private = format!("compat-other-user-{tag}-0123456789abcdef");

    // Health check the extension does before it trusts a server.
    assert_eq!(http.get(format!("{url}/api/ready")).send().await.unwrap().status(), 200);

    // Submit (src/content/segmentSubmission.ts).
    let res = http
        .post(format!("{url}/api/skipSegments"))
        .json(&json!({
            "videoID": video,
            "cid": "4242",
            "userID": private_id,
            "userAgent": "BilibiliSponsorBlock/test",
            "videoDuration": 600.0,
            "segments": [{
                "segment": [30.0, 55.5],
                "category": "sponsor",
                "actionType": "skip",
                "description": ""
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200, "{tag}: submit");
    let body: Value = res.json().await.unwrap();
    let uuid = body[0]["UUID"].as_str().unwrap().to_string();

    // Fetch by hash prefix (src/requests/background/segmentRequest.ts).
    let prefix = &video_id_sha256_hex(video)[..4];
    let listed = get_json(
        &http,
        format!("{url}/api/skipSegments/{prefix}?categories=[\"sponsor\"]&actionTypes=[\"skip\"]"),
    )
    .await;
    let mine = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["videoID"] == video)
        .unwrap_or_else(|| panic!("{tag}: the video is listed"));
    assert_eq!(mine["segments"][0]["UUID"], uuid.as_str());
    assert_eq!(mine["segments"][0]["segment"], json!([30.0, 55.5]));

    // The user's own numbers (src/requests/user.ts asks by the public ID).
    let info = get_json(
        &http,
        format!(
            "{url}/api/userInfo?publicUserID={public_id}&values=[\"userName\",\"viewCount\",\"minutesSaved\",\"vip\",\"permissions\",\"segmentCount\"]"
        ),
    )
    .await;
    assert_eq!(info["segmentCount"], 1, "{tag}: the user finds their own submission: {info}");
    let info = get_json(&http, format!("{url}/api/userInfo?userID={private_id}")).await;
    assert_eq!(info["userID"], public_id.as_str(), "{tag}");
    assert_eq!(info["segmentCount"], 1, "{tag}: by private ID too: {info}");
    assert_eq!(info["lastSegmentID"], uuid.as_str(), "{tag}");

    // The contribution page (src/contributions/serverAdapter.ts).
    let contrib = get_json(
        &http,
        format!("{url}/api/contributionStats?publicUserID={public_id}&year=2026"),
    )
    .await;
    assert_eq!(contrib["lifetime"]["submissions"], 1, "{tag}: {contrib}");
    assert_eq!(contrib["todaySubmissions"], 1, "{tag}");

    // Name lookup and lock lookup answer.
    let name = get_json(&http, format!("{url}/api/getUsername?userID={private_id}")).await;
    assert!(name["userName"].is_string(), "{tag}");
    let lock = http
        .get(format!("{url}/api/lockCategories?videoID={video}"))
        .send()
        .await
        .unwrap();
    assert!(lock.status() == 200 || lock.status() == 404, "{tag}: {}", lock.status());

    // Report a skip (src/content/skipScheduler.ts).
    let viewed = http
        .post(format!("{url}/api/viewedVideoSponsorTime?UUID={uuid}"))
        .send()
        .await
        .unwrap();
    assert_eq!(viewed.status(), 200, "{tag}: skip report");

    // Another user votes (src/requests/background/voteRequest.ts).
    let vote = http
        .post(format!("{url}/api/voteOnSponsorTime?UUID={uuid}&userID={other_private}&type=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(vote.status(), 200, "{tag}: vote");

    // The submitter takes the segment back with a downvote; the extension stops getting it.
    let undo = http
        .post(format!("{url}/api/voteOnSponsorTime?UUID={uuid}&userID={private_id}&type=0"))
        .send()
        .await
        .unwrap();
    assert_eq!(undo.status(), 200, "{tag}: own downvote");
    let after = http
        .get(format!("{url}/api/skipSegments/{prefix}?categories=[\"sponsor\"]"))
        .send()
        .await
        .unwrap();
    let still_listed = if after.status() == 200 {
        let v: Value = after.json().await.unwrap();
        v.as_array()
            .unwrap()
            .iter()
            .any(|x| x["videoID"] == video && !x["segments"].as_array().unwrap().is_empty())
    } else {
        false
    };
    assert!(!still_listed, "{tag}: a withdrawn segment is no longer served");
    uuid
}

/// A node that joined a network but that nobody vouches for (yet).
#[tokio::test]
async fn extension_works_on_a_node_nobody_vouches_for() {
    let root = temp_dir("plain");
    let founder = NodeKeyPair::generate();
    let mut cfg = node_cfg(&root, "a");
    cfg.network.seed_keys = vec![founder.pubkey_hex()];
    let (state, url) = spawn(cfg).await;
    assert!(!vouch_for_own_bridge(&state).await.unwrap(), "not an anchor node");
    walk_through(&state, &url, "BV1CompatPlain1", "plain").await;
}

/// The default single node: `init` puts the node's own key on the starting list.
#[tokio::test]
async fn extension_works_on_a_member_node() {
    let root = temp_dir("member");
    let mut cfg = node_cfg(&root, "a");
    let own = NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap();
    cfg.network.seed_keys = vec![own.pubkey_hex()];
    let (state, url) = spawn(cfg).await;
    assert!(vouch_for_own_bridge(&state).await.unwrap(), "anchor node, signed for its bridge");
    walk_through(&state, &url, "BV1CompatMember", "member").await;
}

/// A user's numbers stay the same when an anchor node starts to answer for the bridge they use.
#[tokio::test]
async fn own_numbers_survive_the_bridge_gaining_standing() {
    let root = temp_dir("later");
    let founder = NodeKeyPair::generate();
    let mut cfg = node_cfg(&root, "a");
    cfg.network.seed_keys = vec![founder.pubkey_hex()];
    let (state, url) = spawn(cfg).await;
    let http = reqwest::Client::new();
    let private_id = "compat-private-id-later-0123456789abcdef";
    let public_id = state.cached_public_user_id(private_id);

    let res = http
        .post(format!("{url}/api/skipSegments"))
        .json(&json!({
            "videoID": "BV1CompatLater1",
            "cid": "77",
            "userID": private_id,
            "videoDuration": 300.0,
            "segments": [{ "segment": [5.0, 15.0], "category": "sponsor", "actionType": "skip", "description": "" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let before = get_json(&http, format!("{url}/api/userInfo?publicUserID={public_id}")).await;
    assert_eq!(before["segmentCount"], 1, "{before}");
    // Network-wide the submission is filed under the bridge's own name for that user...
    let filed_under = |state: AppState| async move {
        state
            .db
            .reader
            .with_conn(|conn| {
                Ok(conn.query_row(
                    "SELECT contributor_id FROM segments_view WHERE video_id = 'BV1CompatLater1'",
                    [],
                    |r| r.get::<_, String>(0),
                )?)
            })
            .await
            .unwrap()
    };
    assert!(filed_under(state.clone()).await.starts_with("bridge:"));

    let vouch = SignedEvent::build_and_sign(
        &founder,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::Pubkey,
            // The network's anchor node answers for this node's bridge from now on.
            subject_id: state.bridge_kp.pubkey_hex(),
            action: TrustAction::Trust,
            category: None,
            reason: String::new(),
            expires_at: None,
        })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    let out = state
        .verify_and_ingest_batch(vec![vouch], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(out.accepted, 1);
    // ... and the bridge names that anchor node as the one it belongs to.
    let back = SignedEvent::build_and_sign(
        &state.bridge_kp,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::Pubkey,
            subject_id: founder.pubkey_hex(),
            action: TrustAction::Trust,
            category: None,
            reason: String::new(),
            expires_at: None,
        })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    let out = state
        .verify_and_ingest_batch(vec![back], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(out.accepted, 1);
    assert!(state.db.current_trust().is_trusted(&state.bridge_kp.pubkey_hex()));

    // ... and under the user's own ID once an anchor node answers for the bridge.
    assert_eq!(filed_under(state.clone()).await, public_id);
    let after = get_json(&http, format!("{url}/api/userInfo?publicUserID={public_id}")).await;
    assert_eq!(after["segmentCount"], 1, "counted once, not twice: {after}");
}
