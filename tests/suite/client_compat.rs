//! What the browser extension sees. Each test makes the requests the current extension makes
//! (paths and parameters taken from its source) against a real node over HTTP.
//!
//! The same walk is done twice: on a node nobody vouches for yet, and on a node that is a member
//! of its network. An extension user must be able to submit, see the segment, vote, report a skip
//! and find their own submission in their own numbers on both.

use axum::{routing::get, Json, Router};
use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::{video_id_sha256_hex, NodeKeyPair};
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::{sync_one_peer_fast, vouch_for_own_bridge, FedInfoResponse};
use bsb_mesh::protocol::{
    now_unix_ms, EventKind, EventOrigin, SegmentSubmitPayload, SignedEvent, TrustAction,
    TrustAttestPayload, TrustSubjectType,
};
use bsb_mesh::state::AppState;
use serde_json::{json, Value};
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;

fn temp_dir(tag: &str) -> crate::common::TempDir {
    crate::common::temp_dir(&format!("compat_{tag}"))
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

    // Name lookup, lock lookup (direct & hash-prefix), segmentInfo, and userStats answer.
    let name = get_json(&http, format!("{url}/api/getUsername?userID={private_id}")).await;
    assert!(name["userName"].is_string(), "{tag}");
    let lock = http
        .get(format!("{url}/api/lockCategories?videoID={video}"))
        .send()
        .await
        .unwrap();
    assert!(lock.status() == 200 || lock.status() == 404, "{tag}: {}", lock.status());
    let lock_hash = get_json(&http, format!("{url}/api/lockCategories/{prefix}")).await;
    assert_eq!(lock_hash, json!([]), "{tag}: unlocked video returns empty array");

    // `/api/segmentInfo` by single UUID and JSON `UUIDs` array.
    let seg_info = get_json(&http, format!("{url}/api/segmentInfo?UUID={uuid}")).await;
    let seg_arr = seg_info.as_array().unwrap();
    assert_eq!(seg_arr.len(), 1, "{tag}: {seg_info}");
    assert_eq!(seg_arr[0]["UUID"], uuid.as_str());
    assert_eq!(seg_arr[0]["videoID"], video);
    assert_eq!(seg_arr[0]["cid"], "4242");
    assert_eq!(seg_arr[0]["startTime"], 30.0);
    assert_eq!(seg_arr[0]["endTime"], 55.5);
    assert_eq!(seg_arr[0]["category"], "sponsor");
    assert_eq!(seg_arr[0]["actionType"], "skip");
    assert_eq!(seg_arr[0]["userID"], public_id.as_str(), "{tag}: door unwraps own bridge user");
    assert_eq!(seg_arr[0]["hashedVideoID"], video_id_sha256_hex(video));
    assert_eq!(seg_arr[0]["hidden"], 0);
    assert_eq!(seg_arr[0]["shadowHidden"], 0);

    let seg_info_batch = get_json(&http, format!("{url}/api/segmentInfo?UUIDs=[\"{uuid}\"]")).await;
    assert_eq!(seg_info_batch.as_array().unwrap().len(), 1, "{tag}");

    // `/api/userStats` with and without category/action breakdown flags.
    let ustats_basic = get_json(&http, format!("{url}/api/userStats?publicUserID={public_id}")).await;
    assert_eq!(ustats_basic["userID"], public_id.as_str());
    assert_eq!(ustats_basic["overallStats"]["segmentCount"], 1, "{tag}: {ustats_basic}");
    assert!(ustats_basic.get("categoryCount").is_none());
    assert!(ustats_basic.get("actionTypeCount").is_none());

    let ustats_full = get_json(
        &http,
        format!(
            "{url}/api/userStats?userID={private_id}&fetchCategoryStats=true&fetchActionTypeStats=true"
        ),
    )
    .await;
    assert_eq!(ustats_full["overallStats"]["segmentCount"], 1, "{tag}: {ustats_full}");
    assert_eq!(ustats_full["categoryCount"]["sponsor"], 1);
    assert_eq!(ustats_full["categoryCount"]["intro"], 0);
    assert_eq!(ustats_full["actionTypeCount"]["skip"], 1);
    assert_eq!(ustats_full["actionTypeCount"]["mute"], 0);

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

/// Tests `/api/lockCategories/{prefix}` (genesis + anchor `trust.attest` locks, actionTypes filter,
/// 400 validation), `/api/segmentInfo` (400/404 validation + genesis UUID), and forward-compatible
/// federation sync skipping unknown future event kinds / v3 records while salvaging author pubkeys.
#[tokio::test]
async fn hash_prefix_lock_categories_segment_info_and_forward_compat_sync() {
    let root = temp_dir("locks_info_fwd");
    let mut cfg = node_cfg(&root, "a");
    let own = NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap();
    cfg.network.seed_keys = vec![own.pubkey_hex()];

    // Import a synthetic genesis zip containing one segment and two locked categories on BV1GenLock01.
    let zip_path = root.join("database.zip");
    {
        let f = std::fs::File::create(&zip_path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("lockCategories.csv", SimpleFileOptions::default()).unwrap();
        zw.write_all(
            b"videoID,category,actionType,reason,service\n\
              BV1GenLock01,sponsor,skip,genesis moderator lock,Bilibili\n\
              BV1GenLock01,intro,mute,short,Bilibili\n\
              BV1GenLock01,exclusive_access,full,full video lock,Bilibili\n",
        )
        .unwrap();
        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default()).unwrap();
        zw.write_all(
            b"videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n\
              BV1GenLock01,10.0,25.0,3,1,legacy-uuid-gen-001,legacy_u_abc,1700000000000,12,sponsor,skip,Bilibili,120.0,0,0,,999,genesis seg\n",
        )
        .unwrap();
        zw.finish().unwrap();
    }
    import_database_zip(&cfg.node.db_path, &zip_path, None).unwrap();

    let (state, url) = spawn(cfg).await;
    let http = reqwest::Client::new();

    // 1. `/api/lockCategories/{prefix}` returns genesis locks filtered by actionTypes (default skip+mute).
    let gen_hash = video_id_sha256_hex("BV1GenLock01");
    let gen_prefix = &gen_hash[..4];
    let bad_prefix = http
        .get(format!("{url}/api/lockCategories/zz"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_prefix.status(), 400);

    let default_locks = get_json(&http, format!("{url}/api/lockCategories/{gen_prefix}")).await;
    let arr = default_locks.as_array().unwrap();
    assert_eq!(arr.len(), 1, "{default_locks}");
    assert_eq!(arr[0]["videoID"], "BV1GenLock01");
    assert_eq!(arr[0]["hash"], gen_hash);
    assert_eq!(arr[0]["reason"], "genesis moderator lock");
    assert_eq!(arr[0]["categories"], json!(["intro", "sponsor"]));

    let full_locks = get_json(
        &http,
        format!("{url}/api/lockCategories/{gen_prefix}?actionTypes=[\"full\"]"),
    )
    .await;
    assert_eq!(full_locks[0]["categories"], json!(["exclusive_access"]));
    assert_eq!(full_locks[0]["reason"], "full video lock");

    // 2. Anchor `trust.attest` video_category lock appears in `/api/lockCategories/{prefix}` too.
    let dyn_vid = "BV1AnchorLock99";
    let dyn_hash = video_id_sha256_hex(dyn_vid);
    let dyn_prefix = &dyn_hash[..6];
    let lock_ev = SignedEvent::build_and_sign(
        &own,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::VideoCategory,
            subject_id: dyn_vid.to_string(),
            action: TrustAction::Lock,
            category: Some("outro".to_string()),
            reason: "anchor locked outro".to_string(),
            expires_at: None,
        })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    let r = state
        .verify_and_ingest_batch(vec![lock_ev], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(r.accepted, 1);

    let dyn_locks = get_json(&http, format!("{url}/api/lockCategories/{dyn_prefix}")).await;
    let darr = dyn_locks.as_array().unwrap();
    assert_eq!(darr.len(), 1, "{dyn_locks}");
    assert_eq!(darr[0]["videoID"], dyn_vid);
    assert_eq!(darr[0]["hash"], dyn_hash);
    assert_eq!(darr[0]["categories"], json!(["outro"]));

    // 3. `/api/segmentInfo` handles historical non-64-hex genesis UUIDs, 400 bad query, and 404 unknown.
    let gen_info = get_json(&http, format!("{url}/api/segmentInfo?UUID=legacy-uuid-gen-001")).await;
    assert_eq!(gen_info[0]["videoID"], "BV1GenLock01");
    assert_eq!(gen_info[0]["views"], 12);
    assert_eq!(gen_info[0]["locked"], 1);
    assert_eq!(gen_info[0]["description"], "genesis seg");
    assert_eq!(
        http.get(format!("{url}/api/segmentInfo")).send().await.unwrap().status(),
        400
    );
    assert_eq!(
        http.get(format!("{url}/api/segmentInfo?UUIDs=not-json")).send().await.unwrap().status(),
        400
    );
    assert_eq!(
        http.get(format!("{url}/api/segmentInfo?UUID=nonexistent-uuid-999")).send().await.unwrap().status(),
        404
    );

    // 4. Forward-compatible sync: mock peer serves a future unknown-kind record carrying the
    //    author's pubkey, a v3 future record, and a valid v2 segment.submit by that same author
    //    with `pubkey` omitted. Pulling must ingest the v2 event, salvage the pubkey, advance
    //    cursor to `last_seq`, and incur zero peer penalty.
    let remote_author = NodeKeyPair::generate();
    let remote_pk_b64 = remote_author.public_key_b64();
    let remote_author_id = remote_author.pubkey_hex();
    let mut valid_v2 = SignedEvent::build_and_sign(
        &remote_author,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: "BV1FwdCompat1".to_string(),
            cid: "12345".to_string(),
            start_ms: 5_000,
            end_ms: 15_000,
            video_duration_ms: 120_000,
            category: "sponsor".to_string(),
            action_type: "skip".to_string(),
            description: "survived future page".to_string(),
            service: "Bilibili".to_string(),
            legacy_user_hash: None,
        })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    let valid_v2_id = valid_v2.event_id.clone();
    valid_v2.pubkey = None;

    let peer_kp = NodeKeyPair::generate();
    let peer_info = FedInfoResponse {
        protocol: "bsb-mesh/v1".to_string(),
        node_pubkey: peer_kp.pubkey_hex(),
        bridge_pubkey: peer_kp.pubkey_hex(),
        genesis_hash: state.db.genesis_hash.as_ref().clone(),
        network_id: state.db.network.network_id.clone(),
        event_count: 3,
        latest_seq: 10,
        known_peers: vec![],
    };
    let page_json = json!({
        "events": [
            {
                "v": 2,
                "kind": "future.brand_new_event",
                "origin": "native",
                "author": remote_author_id,
                "pubkey": remote_pk_b64,
                "created_at": now_unix_ms(),
                "payload": { "hello": "world" },
                "pow_nonce": 0,
                "event_id": "1".repeat(64),
                "sig": "AAAA"
            },
            {
                "v": 3,
                "kind": "segment.submit",
                "origin": "native",
                "author": remote_author_id,
                "created_at": now_unix_ms(),
                "payload": { "next_gen": true },
                "event_id": "2".repeat(64),
                "sig": "BBBB"
            },
            serde_json::to_value(&valid_v2).unwrap()
        ],
        "last_seq": 10,
        "has_more": false
    });
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_listener.local_addr().unwrap());
    let mock_router = Router::new()
        .route("/fed/v1/info", get(move || async move { Json(peer_info.clone()) }))
        .route("/fed/v1/events", get(move || async move { Json(page_json.clone()) }));
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });

    state.peers.add_discovered(&mock_url);
    let pulled = sync_one_peer_fast(&state, &mock_url).await.unwrap();
    assert_eq!(pulled, 1, "valid v2 event ingested despite future sibling records");
    assert_eq!(state.peers.current_bad_score(&mock_url), 0, "no false peer penalty");
    assert!(state.db.has_event(&valid_v2_id));
    let seg_check = get_json(&http, format!("{url}/api/segmentInfo?UUID={valid_v2_id}")).await;
    assert_eq!(seg_check[0]["description"], "survived future page");
}
