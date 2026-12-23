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
use bsb_mesh::db::backend::DbConnExt;
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::{sync_one_peer_fast, vouch_for_own_bridge, FedInfoResponse};
use bsb_mesh::protocol::{
    now_unix_ms, EventKind, EventOrigin, SegmentSubmitPayload, SignedEvent, TrustAction,
    TrustAttestPayload, TrustSubjectType,
};
use bsb_mesh::state::AppState;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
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
            service: None,
            reason: String::new(),
            expires_at: None,
            subject_ids: Vec::new(),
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
            service: None,
            reason: String::new(),
            expires_at: None,
            subject_ids: Vec::new(),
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
            service: Some("Bilibili".to_string()),
            reason: "anchor locked outro".to_string(),
            expires_at: None,
            subject_ids: Vec::new(),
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
        supported_services: bsb_mesh::sites::supported_service_names(),
        enabled_services: vec!["Bilibili".to_string()],
        global_root_xor: String::new(),
        site_roots_xor: Default::default(),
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

/// Comprehensive verification of the remaining mainline BSB edge compatibility endpoints:
/// `/api/capabilities`, `/api/ota`, `/api/videoLabels`, `/api/videoLabels/{prefix}`,
/// `/api/isUserVIP`, `/api/getViewsForUser`, `/api/getSavedTimeForUser`, `/api/userID`,
/// `/api/lockReason`, `/api/searchSegments`, `/api/status/{value}`, and explicit contracts
/// for centralized-scraper endpoints (`/api/cidReplacement`, `/api/portVideo*`, `/api/votePort`,
/// `/api/updatePortedSegments`).
#[tokio::test]
async fn mainline_edge_compat_endpoints_behave_as_specified() {
    let root = temp_dir("edge_compat");
    let mut cfg = node_cfg(&root, "main");
    let own = NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap();
    cfg.network.seed_keys = vec![own.pubkey_hex()];

    let vip_priv = "edge-compat-vip-private-user-0123456789";
    let vip_pub = bsb_mesh::crypto::bsb_public_user_id(vip_priv);
    let hidden_only_priv = "edge-compat-hidden-only-user-0123456789";
    let hidden_only_pub = bsb_mesh::crypto::bsb_public_user_id(hidden_only_priv);
    let short_name_pub = "short_name_legacy_uid_0001";

    let zip_path = root.join("database.zip");
    {
        let f = std::fs::File::create(&zip_path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("vipUsers.csv", SimpleFileOptions::default()).unwrap();
        zw.write_all(format!("userID\n{vip_pub}\n").as_bytes())
            .unwrap();

        zw.start_file("userNames.csv", SimpleFileOptions::default()).unwrap();
        zw.write_all(
            format!(
                "userID,userName\n\
                 {vip_pub},Alice_100%_Original\n\
                 {short_name_pub},Li\n"
            )
            .as_bytes(),
        )
        .unwrap();

        zw.start_file("lockCategories.csv", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(
            b"videoID,category,actionType,reason,service\n\
              BV1LblTest01,sponsor,skip,ads locked,Bilibili\n\
              BV1LblTest01,exclusive_access,full,full locked,Bilibili\n",
        )
        .unwrap();

        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(
            format!(
                "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n\
                 BV1LblTest01,0,0,5,0,lbl-aigc-101,u_lbl,1700000001000,1,aigc_overall,full,Bilibili,300,0,0,,101,\n\
                 BV1LblTest01,0,0,3,0,lbl-self-101,u_lbl,1700000002000,1,selfpromo,full,Bilibili,300,0,0,,101,\n\
                 BV1LblTest01,0,0,2,0,lbl-excl-101,u_lbl,1700000003000,1,exclusive_access,full,Bilibili,300,0,0,,101,\n\
                 BV1LblTest01,0,0,1,0,lbl-spon-101,u_lbl,1700000004000,1,sponsor,full,Bilibili,300,0,0,,101,\n\
                 BV1LblTest01,0,0,10,0,lbl-spon-102,u_lbl,1700000005000,1,sponsor,full,Bilibili,300,0,0,,102,\n\
                 BV1LblTest01,0,0,0,1,lbl-self-102,u_lbl,1700000006000,1,selfpromo,full,Bilibili,300,0,0,,102,\n\
                 BV1LblTest01,0,0,-2,0,lbl-down-103,u_lbl,1700000007000,1,sponsor,full,Bilibili,300,0,0,,103,\n\
                 BV1StatsUsr1,10.0,70.0,3,0,stats-vis-1,{vip_pub},1700000010000,5,sponsor,skip,Bilibili,200,0,0,,201,\n\
                 BV1StatsUsr1,80.0,100.0,1,0,stats-hid-1,{vip_pub},1700000011000,3,intro,skip,Bilibili,200,1,0,,201,\n\
                 BV1StatsUsr1,110.0,130.0,1,0,stats-shd-1,{vip_pub},1700000012000,99,outro,skip,Bilibili,200,0,1,,201,\n\
                 BV1StatsUsr1,140.0,160.0,1,0,stats-honly-1,{hidden_only_pub},1700000013000,7,intro,skip,Bilibili,200,1,0,,201,\n\
                 BV1Search01,10.0,20.0,5,1,srch-1,u_s,1700000020000,50,sponsor,skip,YouTube,300,0,0,,301,locked sponsor\n\
                 BV1Search01,40.0,55.0,2,0,srch-2,u_s,1700000021000,20,sponsor,skip,Bilibili,300,0,0,,301,unlocked sponsor\n\
                 BV1Search01,70.0,80.0,1,0,srch-3,u_s,1700000022000,10,intro,skip,Bilibili,300,1,0,,301,hidden intro\n\
                 BV1Search01,90.0,100.0,-3,0,srch-4,u_s,1700000023000,2,sponsor,skip,Bilibili,300,0,0,,301,ignored sponsor\n"
            )
            .as_bytes(),
        )
        .unwrap();
        zw.finish().unwrap();
    }
    import_database_zip(&cfg.node.db_path, &zip_path, None).unwrap();

    let (state, url) = spawn(cfg).await;
    assert!(vouch_for_own_bridge(&state).await.unwrap());
    let http = reqwest::Client::new();

    // 1. `/api/capabilities` (writable node) & `/api/ota` (disabled by default)
    let cap_resp = http.get(format!("{url}/api/capabilities")).send().await.unwrap();
    assert_eq!(cap_resp.status(), 200);
    assert_eq!(
        cap_resp.headers().get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let cap: Value = cap_resp.json().await.unwrap();
    assert_eq!(cap["apiVersion"], 1);
    assert_eq!(cap["role"], "primary");
    assert_eq!(cap["readOnly"], false);
    assert_eq!(cap["writePolicy"], "local");
    assert_eq!(cap["dataSource"], "authoritative");
    assert_eq!(cap["cidReplacement"]["reporting"], false);
    assert_eq!(cap["cidReplacement"]["endpoint"], "/api/cidReplacement");

    let ota_disabled = http.get(format!("{url}/api/ota")).send().await.unwrap();
    assert_eq!(ota_disabled.status(), 503);
    assert_eq!(
        ota_disabled.headers().get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(ota_disabled.json::<Value>().await.unwrap(), json!({ "error": "ota_disabled" }));

    // Second node: read-only (`legacy_bridge.enabled = false`) + valid `ota_file`
    let ota_path = root.join("ota.json");
    std::fs::write(&ota_path, r#"{"latest":"1.9.0","minSupported":"1.0.0"}"#).unwrap();
    let mut ro_cfg = node_cfg(&root, "readonly_ota");
    let ro_own = NodeKeyPair::load_or_create(&ro_cfg.node.node_key_path).unwrap();
    ro_cfg.network.seed_keys = vec![ro_own.pubkey_hex()];
    ro_cfg.legacy_bridge.enabled = false;
    ro_cfg.bsb_api.ota_file = ota_path.to_string_lossy().to_string();
    let (_ro_state, ro_url) = spawn(ro_cfg).await;

    let ro_cap = get_json(&http, format!("{ro_url}/api/capabilities")).await;
    assert_eq!(ro_cap["readOnly"], true);
    assert_eq!(ro_cap["writePolicy"], "disabled");

    let ota_ok = http.get(format!("{ro_url}/api/ota")).send().await.unwrap();
    assert_eq!(ota_ok.status(), 200);
    assert_eq!(
        ota_ok.headers().get("cache-control").and_then(|v| v.to_str().ok()),
        Some("public, max-age=300")
    );
    assert_eq!(
        ota_ok.json::<Value>().await.unwrap(),
        json!({ "latest": "1.9.0", "minSupported": "1.0.0" })
    );

    // Invalid/missing `ota_file` -> 503 `ota_unavailable`
    std::fs::remove_file(&ota_path).unwrap();
    let ota_missing = http.get(format!("{ro_url}/api/ota")).send().await.unwrap();
    assert_eq!(ota_missing.status(), 503);
    assert_eq!(
        ota_missing.json::<Value>().await.unwrap(),
        json!({ "error": "ota_unavailable" })
    );

    // 2. `/api/videoLabels` & `/api/videoLabels/{prefix}`
    assert_eq!(http.get(format!("{url}/api/videoLabels")).send().await.unwrap().status(), 400);
    assert_eq!(http.get(format!("{url}/api/videoLabels/zz")).send().await.unwrap().status(), 400);

    // Submit a live `full` label on cid=104 (using category `selfpromo` which is unlocked on BV1LblTest01)
    let sub_full = http
        .post(format!("{url}/api/skipSegments"))
        .json(&json!({
            "videoID": "BV1LblTest01",
            "cid": "104",
            "userID": vip_priv,
            "videoDuration": 300.0,
            "segments": [{
                "segment": [0.0, 0.0],
                "category": "selfpromo",
                "actionType": "full",
                "description": ""
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sub_full.status(), 200);

    let lbl_resp = http
        .get(format!("{url}/api/videoLabels?videoID=BV1LblTest01"))
        .send()
        .await
        .unwrap();
    assert_eq!(lbl_resp.status(), 200);
    assert!(lbl_resp.headers().contains_key("etag"));
    assert!(lbl_resp.headers().contains_key("cache-control"));
    let labels: Value = lbl_resp.json().await.unwrap();
    let larr = labels.as_array().unwrap();
    assert_eq!(larr.len(), 3, "cid 103 downvoted label excluded: {labels}");
    assert_eq!(larr[0]["cid"], "101");
    assert_eq!(larr[0]["category"], "sponsor", "sponsor outranks higher-vote lower-priority labels");
    assert_eq!(larr[0]["UUID"], "lbl-spon-101");
    assert_eq!(larr[1]["cid"], "102");
    assert_eq!(larr[1]["category"], "selfpromo", "locked selfpromo beats unlocked sponsor");
    assert_eq!(larr[1]["locked"], 1);
    assert_eq!(larr[2]["cid"], "104");
    assert_eq!(larr[2]["category"], "selfpromo");

    let lbl_prefix = &video_id_sha256_hex("BV1LblTest01")[..4];
    let lbl_hash = get_json(&http, format!("{url}/api/videoLabels/{lbl_prefix}")).await;
    let harr = lbl_hash.as_array().unwrap();
    assert_eq!(harr.len(), 1, "{lbl_hash}");
    assert_eq!(harr[0]["videoID"], "BV1LblTest01");
    assert_eq!(
        harr[0]["segments"],
        json!([
            { "cid": "101", "category": "sponsor" },
            { "cid": "102", "category": "selfpromo" },
            { "cid": "104", "category": "selfpromo" }
        ])
    );

    // 3. `/api/isUserVIP`
    assert_eq!(http.get(format!("{url}/api/isUserVIP")).send().await.unwrap().status(), 400);
    let vip_res = get_json(&http, format!("{url}/api/isUserVIP?userID={vip_priv}")).await;
    assert_eq!(vip_res["hashedUserID"], vip_pub);
    assert_eq!(vip_res["vip"], true);
    let non_vip = get_json(&http, format!("{url}/api/isUserVIP?publicUserID=nobody_here")).await;
    assert_eq!(non_vip["vip"], false);
    let anchor_vip = get_json(
        &http,
        format!("{url}/api/isUserVIP?publicUserID={}", own.pubkey_hex()),
    )
    .await;
    assert_eq!(anchor_vip["vip"], true);

    // 4. `/api/getViewsForUser` & `/api/getSavedTimeForUser`
    assert_eq!(http.get(format!("{url}/api/getViewsForUser")).send().await.unwrap().status(), 400);
    assert_eq!(
        http.get(format!("{url}/api/getViewsForUser?publicUserID=unknown_usr"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        http.get(format!("{url}/api/getSavedTimeForUser?publicUserID=unknown_usr"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let views_res = get_json(&http, format!("{url}/api/getViewsForUser?userID={vip_priv}")).await;
    assert_eq!(views_res["viewCount"], 8, "5 visible + 3 hidden, excluding 99 shadowHidden");
    let saved_res =
        get_json(&http, format!("{url}/api/getSavedTimeForUser?userID={vip_priv}")).await;
    assert!((saved_res["timeSaved"].as_f64().unwrap() - 5.0).abs() < 1e-6, "{saved_res}");

    let honly_views = get_json(
        &http,
        format!("{url}/api/getViewsForUser?publicUserID={hidden_only_pub}"),
    )
    .await;
    assert_eq!(honly_views["viewCount"], 7);
    assert_eq!(
        http.get(format!("{url}/api/getSavedTimeForUser?publicUserID={hidden_only_pub}"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    // 5. `/api/userID` (genesis fallback, LIKE escaping, exact short name, dynamic rename & clear)
    assert_eq!(http.get(format!("{url}/api/userID")).send().await.unwrap().status(), 400);
    assert_eq!(
        http.get(format!("{url}/api/userID?username=ab")).send().await.unwrap().status(),
        400,
        "fuzzy search requires >= 3 chars"
    );
    let exact_short =
        get_json(&http, format!("{url}/api/userID?username=Li&exact=true")).await;
    assert_eq!(
        exact_short,
        json!([{ "userName": "Li", "userID": short_name_pub }])
    );
    let fuzzy_pct = get_json(
        &http,
        format!("{url}/api/userID?username=alice_100%25"),
    )
    .await;
    assert_eq!(
        fuzzy_pct,
        json!([{ "userName": "Alice_100%_Original", "userID": vip_pub }])
    );
    assert_eq!(
        http.get(format!("{url}/api/userID?username=___")).send().await.unwrap().status(),
        404,
        "LIKE wildcards must be escaped"
    );

    // Rename `vip_priv` via `POST /api/setUsername` -> old genesis name disappears, new name resolves
    let rename_res = http
        .post(format!("{url}/api/setUsername"))
        .json(&json!({ "userID": vip_priv, "username": "AliceRenamed" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rename_res.status(), 200);
    assert_eq!(
        http.get(format!("{url}/api/userID?username=Alice_100%25"))
            .send()
            .await
            .unwrap()
            .status(),
        404,
        "stale genesis name must not match after rename"
    );
    let found_renamed =
        get_json(&http, format!("{url}/api/userID?username=alicerenamed")).await;
    assert_eq!(
        found_renamed,
        json!([{ "userName": "AliceRenamed", "userID": vip_pub }])
    );

    // Explicitly clear `vip_priv` display name -> neither old nor new name matches
    let clear_res = http
        .post(format!("{url}/api/setUsername"))
        .json(&json!({ "userID": vip_priv, "username": "" }))
        .send()
        .await
        .unwrap();
    assert_eq!(clear_res.status(), 200);
    assert_eq!(
        http.get(format!("{url}/api/userID?username=AliceRenamed&exact=true"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        http.get(format!("{url}/api/userID?username=Alice_100%25"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    // 6. `/api/lockReason`
    assert_eq!(http.get(format!("{url}/api/lockReason")).send().await.unwrap().status(), 400);
    let lr_all = get_json(&http, format!("{url}/api/lockReason?videoID=BV1LblTest01")).await;
    assert_eq!(
        lr_all,
        json!([{ "category": "sponsor", "locked": 1, "reason": "ads locked", "userID": "", "userName": "" }])
    );
    let lr_pair = get_json(
        &http,
        format!("{url}/api/lockReason?videoID=BV1LblTest01&categories=[\"sponsor\",\"intro\"]"),
    )
    .await;
    assert_eq!(lr_pair[0]["category"], "sponsor");
    assert_eq!(lr_pair[0]["locked"], 1);
    assert_eq!(lr_pair[0]["reason"], "ads locked");
    assert_eq!(lr_pair[1]["category"], "intro");
    assert_eq!(lr_pair[1]["locked"], 0);
    assert_eq!(lr_pair[1]["reason"], "");
    // Explicit category incompatible with default skip/mute actionTypes returns `[]` (not all locks).
    let lr_mismatch = get_json(
        &http,
        format!("{url}/api/lockReason?videoID=BV1LblTest01&categories=[\"poi_highlight\"]"),
    )
    .await;
    assert_eq!(lr_mismatch, json!([]));
    let lr_full = get_json(
        &http,
        format!(
            "{url}/api/lockReason?videoID=BV1LblTest01&categories=[\"exclusive_access\"]&actionTypes=[\"full\"]"
        ),
    )
    .await;
    assert_eq!(lr_full[0]["locked"], 1);
    assert_eq!(lr_full[0]["reason"], "full locked");

    // 7. `/api/searchSegments`
    assert_eq!(
        http.get(format!("{url}/api/searchSegments?videoID=BV1Search01&bogus=1"))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        http.get(format!(
            "{url}/api/searchSegments?videoID=BV1Search01&category=sponsor&categories=[\"sponsor\"]"
        ))
        .send()
        .await
        .unwrap()
        .status(),
        400
    );
    assert_eq!(
        http.get(format!(
            "{url}/api/searchSegments?videoID=BV1Search01&actionType=skip&actionTypes=[\"skip\"]"
        ))
        .send()
        .await
        .unwrap()
        .status(),
        400
    );
    assert_eq!(
        http.get(format!("{url}/api/searchSegments?videoID=BV1DoesNotExist"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    let srch_all = get_json(&http, format!("{url}/api/searchSegments?videoID=BV1Search01")).await;
    assert_eq!(srch_all["segmentCount"], 4);
    assert_eq!(srch_all["page"], 0);
    assert_eq!(srch_all["segments"].as_array().unwrap().len(), 4);

    let srch_filtered = get_json(
        &http,
        format!(
            "{url}/api/searchSegments?videoID=BV1Search01&categories=[\"sponsor\"]&ignored=false&sortBy=startTime&sortDir=desc&limit=1&page=0"
        ),
    )
    .await;
    assert_eq!(srch_filtered["segmentCount"], 2, "srch-1 and srch-2 survive; srch-4 ignored");
    assert_eq!(srch_filtered["segments"][0]["UUID"], "srch-2", "startTime 40 > 10 when desc");

    let srch_page1 = get_json(
        &http,
        format!(
            "{url}/api/searchSegments?videoID=BV1Search01&categories=[\"sponsor\"]&ignored=false&sortBy=startTime&sortDir=desc&limit=1&page=1"
        ),
    )
    .await;
    assert_eq!(srch_page1["segmentCount"], 2);
    assert_eq!(srch_page1["page"], 1);
    assert_eq!(srch_page1["segments"][0]["UUID"], "srch-1");

    let srch_unlocked = get_json(
        &http,
        format!("{url}/api/searchSegments?videoID=BV1Search01&locked=false&hidden=false&minVotes=0"),
    )
    .await;
    assert_eq!(srch_unlocked["segmentCount"], 1);
    assert_eq!(srch_unlocked["segments"][0]["UUID"], "srch-2");

    // 8. `/api/status/{value}`
    assert_eq!(
        get_json(&http, format!("{url}/api/status/protocol")).await,
        json!("bsb-mesh/v1")
    );
    assert_eq!(get_json(&http, format!("{url}/api/status/db")).await, json!(47));
    assert_eq!(
        http.get(format!("{url}/api/status/nonexistentField"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    // 9. Explicit contracts for centralized-scraper endpoints
    for resp in [
        http.get(format!("{url}/api/cidReplacement")).send().await.unwrap(),
        http.post(format!("{url}/api/cidReplacement")).send().await.unwrap(),
    ] {
        assert_eq!(resp.status(), 501);
        assert_eq!(
            resp.headers().get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(resp.json::<Value>().await.unwrap()["error"], "cid_replacement_unsupported");
    }

    // Older extensions ask this for every video: nothing there, and that may be kept for a while.
    for path in ["/api/portVideo?videoID=BV1LblTest01", "/api/portVideo/abcd"] {
        let resp = http.get(format!("{url}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), 404, "{path}");
        assert_eq!(resp.headers()["cache-control"], "public, max-age=300", "{path}");
    }
    for path in ["/api/portVideo", "/api/votePort", "/api/updatePortedSegments"] {
        let resp = http.post(format!("{url}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), 501, "{path}");
        assert_eq!(
            resp.headers().get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(resp.json::<Value>().await.unwrap()["error"], "port_video_unsupported");
    }
}

/// End-to-end compatibility regression for 3rd-party Bilibili & YouTube community clients
/// (`PiliPlus`, `BiliPai`, `BiliSB`, `MPV`, `Electron/Tauri/Capacitor`, `ajayyy/SponsorBlock`,
/// `ReVanced`, `FreeTube`, `PipePipe/NewPipe`, `LibreTube`, `iSponsorBlock`) while keeping
/// `/fed/v1/*`, `/api/node/*`, and browser Drive-by CSRF protections strictly intact.
#[tokio::test]
async fn community_ecosystem_clients_compat_end_to_end() {
    let root = temp_dir("ecosystem_clients");
    let mut cfg = node_cfg(&root, "anchor");
    let own = NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap();
    // Make this node an anchor so both `Bilibili` and `YouTube` are hosted simultaneously.
    cfg.network.seed_keys = vec![own.pubkey_hex()];
    let (state, url) = spawn(cfg).await;
    let http = reqwest::Client::new();

    // 1. PiliPlus server health check: `GET /api/status/uptime` must return text/plain numeric string,
    //    and `/api/status` must expose `commit`, `startTime`, `processTime`.
    let up_resp = http
        .get(format!("{url}/api/status/uptime"))
        .header("User-Agent", "Dart/3.6 (dart:io)")
        .header("origin", "PiliPlus")
        .send()
        .await
        .unwrap();
    assert_eq!(up_resp.status(), 200);
    let ct = up_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.starts_with("text/plain"),
        "PiliPlus Dio requires non-JSON text Content-Type so res.data stays String, got {ct}"
    );
    let up_text = up_resp.text().await.unwrap();
    assert!(
        up_text.parse::<f64>().is_ok(),
        "uptime text must be numeric: {up_text}"
    );
    let full_status = get_json(&http, format!("{url}/api/status")).await;
    assert!(full_status["commit"].as_str().unwrap_or("").starts_with("bsb-mesh/"));
    assert!(full_status["startTime"].as_u64().is_some());
    assert!(full_status["processTime"].as_u64().is_some());

    // 2. PiliPlus write flow (`origin: PiliPlus` + trailing-slash `//api/...` tolerance):
    let pili_user = "piliplus-user-secret-0123456789abcdef";
    let pili_sub = http
        .post(format!("{url}//api/skipSegments"))
        .header("User-Agent", "Dart/3.6 (dart:io)")
        .header("origin", "PiliPlus")
        .header("x-ext-version", "1.1.5")
        .json(&json!({
            "videoID": "BV1PiliPlus01",
            "cid": "99887766",
            "userID": pili_user,
            "videoDuration": 320.0,
            "segments": [{
                "segment": [15.0, 45.0],
                "category": "sponsor",
                "actionType": "skip"
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(pili_sub.status(), 200);
    let pili_dtos: Value = pili_sub.json().await.unwrap();
    let pili_uuid = pili_dtos[0]["UUID"].as_str().unwrap().to_string();
    assert_eq!(pili_dtos[0]["category"], "sponsor");

    // PiliPlus double-slash read `//api/skipSegments?videoID=...`
    let pili_read = get_json(
        &http,
        format!("{url}//api/skipSegments?videoID=BV1PiliPlus01&cid=99887766"),
    )
    .await;
    assert_eq!(pili_read[0]["UUID"], pili_uuid);

    // PiliPlus skip report & vote with `origin: PiliPlus`
    let pili_view = http
        .post(format!("{url}/api/viewedVideoSponsorTime"))
        .header("User-Agent", "Dart/3.6 (dart:io)")
        .header("origin", "PiliPlus")
        .json(&json!({ "UUID": pili_uuid }))
        .send()
        .await
        .unwrap();
    assert_eq!(pili_view.status(), 200);

    let pili_vote = http
        .post(format!(
            "{url}/api/voteOnSponsorTime?UUID={pili_uuid}&type=1&userID={pili_user}"
        ))
        .header("User-Agent", "Dart/3.6 (dart:io)")
        .header("origin", "PiliPlus")
        .send()
        .await
        .unwrap();
    assert_eq!(pili_vote.status(), 200);

    // 3. Origin matrix: native/hybrid clients pass, browser cross-site CSRF stays 403.
    for allowed_origin in [
        "BiliSB",
        "mpv-script/sponsorblock_minimal",
        "https://github.com/jay3-yy/BiliPai",
        "file://",
        "app://.",
        "tauri://localhost",
        "http://tauri.localhost",
        "capacitor://localhost",
        "null",
    ] {
        let st = http
            .post(format!("{url}/api/viewedVideoSponsorTime?UUID={pili_uuid}"))
            .header("Origin", allowed_origin)
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(st, 200, "expected 200 for native/hybrid Origin={allowed_origin}");
    }

    for (bad_origin, sec_fetch) in [
        ("https://evil.example", None),
        ("http://localhost.evil.example", None),
        ("https://evilbilibili.com", None),
        ("null", Some("cross-site")),
        ("PiliPlus", Some("cross-site")),
        ("https://github.com/jay3-yy/BiliPai", Some("cross-site")),
    ] {
        let mut req = http
            .post(format!("{url}/api/viewedVideoSponsorTime?UUID={pili_uuid}"))
            .header("Origin", bad_origin);
        if let Some(sfs) = sec_fetch {
            req = req.header("Sec-Fetch-Site", sfs);
        }
        let st = req.send().await.unwrap().status();
        assert_eq!(
            st, 403,
            "expected 403 for browser CSRF Origin={bad_origin} sfs={sec_fetch:?}"
        );
    }

    // Ensure `/api/node/*` and `/fed/v1/*` are NEVER aliased by legacy path normalization.
    assert_eq!(
        http.post(format!("{url}/node/profile"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        http.get(format!("{url}//fed/v1/info"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    // 4. YouTube ecosystem clients omitting `service=YouTube` + LibreTube `duration` alias:
    let yt_vid = "dQw4w9WgXcQ";
    let yt_user = "youtube-client-user-0123456789abcdef";
    let yt_sub = http
        .post(format!(
            "{url}/api/skipSegments?videoID={yt_vid}&userID={yt_user}&startTime=12.5&endTime=32.0&category=sponsor&duration=212.0"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(yt_sub.status(), 200);
    let yt_dtos: Value = yt_sub.json().await.unwrap();
    let yt_uuid = yt_dtos[0]["UUID"].as_str().unwrap().to_string();
    assert_eq!(yt_dtos[0]["videoDuration"], json!(212.0));

    // Must be stored strictly in `YouTube` scope (not `Bilibili`).
    assert_eq!(
        get_json(
            &http,
            format!("{url}/api/skipSegments?videoID={yt_vid}&service=Bilibili")
        )
        .await,
        json!([])
    );

    // ReVanced / iSponsorBlock / SmartTube direct query without `service`
    let rv_segs = get_json(
        &http,
        format!("{url}/api/skipSegments?videoID={yt_vid}&categories=%5B%22sponsor%22%5D"),
    )
    .await;
    assert_eq!(rv_segs[0]["UUID"], yt_uuid);

    // Official `ajayyy/SponsorBlock` 5-hex prefix query without `service`
    let yt_hash = video_id_sha256_hex(yt_vid);
    let yt_prefix5 = &yt_hash[..5];
    let sb_resp = http
        .get(format!(
            "{url}/api/skipSegments/{yt_prefix5}?categories=%5B%22sponsor%22%2C%22hook%22%5D&actionTypes=%5B%22skip%22%2C%22poi%22%5D&trimUUIDs=5"
        ))
        .header("X-CLIENT-NAME", "SponsorBlock/5.10")
        .send()
        .await
        .unwrap();
    assert_eq!(sb_resp.status(), 200);
    let sb_groups: Value = sb_resp.json().await.unwrap();
    assert_eq!(sb_groups[0]["videoID"], yt_vid);
    assert_eq!(sb_groups[0]["segments"][0]["UUID"], yt_uuid);

    // FreeTube / PipePipe / BilibiliSponsorBlock 4-hex prefix queries without `service` or headers
    let yt_prefix4 = &yt_hash[..4];
    let ft_groups = get_json(
        &http,
        format!("{url}/api/skipSegments/{yt_prefix4}?categories=%5B%22sponsor%22%5D"),
    )
    .await;
    assert!(ft_groups
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["videoID"] == yt_vid));

    let bili_hash = video_id_sha256_hex("BV1PiliPlus01");
    let bili_prefix4 = &bili_hash[..4];
    let bsb_groups = get_json(&http, format!("{url}/api/skipSegments/{bili_prefix4}")).await;
    assert!(bsb_groups
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["videoID"] == "BV1PiliPlus01"));

    // 5. URL base variants (`/skipSegments/...` without `/api`, `/api/api/...`, form-urlencoded lowercase `uuid`)
    let no_api = get_json(
        &http,
        format!("{url}/skipSegments/{yt_prefix4}?categories=%5B%22sponsor%22%5D"),
    )
    .await;
    assert!(no_api
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["videoID"] == yt_vid));

    // Without any parameter only the Bilibili extension asks: no YouTube segments for it. An
    // explicit `service=all` or a YouTube client's header still gets them.
    let has_yt = |v: &Value| v.as_array().unwrap().iter().any(|g| g["videoID"] == yt_vid);
    let bare = format!("{url}/api/skipSegments/{yt_prefix4}");
    assert!(!has_yt(&get_json(&http, bare.clone()).await));
    assert!(!has_yt(&get_json(&http, format!("{bare}?")).await));
    assert!(has_yt(&get_json(&http, format!("{bare}?service=all")).await));
    let by_header = http.get(&bare).header("X-CLIENT-NAME", "SponsorBlock/5").send().await.unwrap();
    assert!(by_header.headers()["cache-control"].to_str().unwrap().starts_with("private"));
    assert!(has_yt(&by_header.json().await.unwrap()));

    // The same for labels; SponsorBlock for YouTube asks with `hasStartSegment`.
    let yt_label = http
        .post(format!("{url}/api/skipSegments"))
        .json(&json!({
            "videoID": yt_vid, "userID": "yt-label-user-secret-0123456789abcdef", "service": "YouTube",
            "videoDuration": 212.0,
            "segments": [{ "segment": [0.0, 0.0], "category": "exclusive_access", "actionType": "full" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(yt_label.status(), 200);
    let labels = format!("{url}/api/videoLabels/{yt_prefix4}");
    assert!(!has_yt(&get_json(&http, labels.clone()).await));
    assert!(has_yt(&get_json(&http, format!("{labels}?hasStartSegment=true")).await));

    // How the site was found is counted, and nothing else about the request.
    let metrics = http.get(format!("{url}/metrics")).send().await.unwrap().text().await.unwrap();
    let counted = |e: &str, by: &str| -> u64 {
        let line = format!("bsb_mesh_prefix_requests_total{{endpoint=\"{e}\",site_by=\"{by}\"}} ");
        metrics.lines().find_map(|l| l.strip_prefix(&line)).unwrap().parse().unwrap()
    };
    assert!(counted("skip_segments", "bare_address") >= 3);
    assert!(counted("skip_segments", "header") >= 1);
    assert!(counted("skip_segments", "categories") >= 1);
    assert_eq!((counted("video_labels", "bare_address"), counted("video_labels", "nothing")), (1, 1));

    let dup_api = get_json(
        &http,
        format!("{url}/api/api/skipSegments/?videoID=BV1PiliPlus01"),
    )
    .await;
    assert_eq!(dup_api[0]["UUID"], pili_uuid);

    let form_view = http
        .post(format!("{url}/viewedVideoSponsorTime"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(format!("uuid={yt_uuid}"))
        .send()
        .await
        .unwrap();
    assert_eq!(form_view.status(), 200);

    // 6. DeArrow companion probes (`FreeTube` / `LibreTube`)
    let dearrow_get = http
        .get(format!("{url}/api/branding/{yt_prefix4}"))
        .send()
        .await
        .unwrap();
    assert_eq!(dearrow_get.status(), 404);
    assert_eq!(dearrow_get.json::<Value>().await.unwrap(), json!({}));
    assert_eq!(
        http.post(format!("{url}/api/branding"))
            .send()
            .await
            .unwrap()
            .status(),
        501
    );

    // Sanity check: node ingested exactly 1 self-bridge trust.attest + 2 segments (1 Bilibili + 1 YouTube) + 1 vote?
    let fed_info = get_json(&http, format!("{url}/fed/v1/info")).await;
    assert!(fed_info["event_count"].as_u64().unwrap_or(0) >= 3);
    let _ = state;
}

#[tokio::test]
async fn prefix_bitmaps_cache_privacy_and_startup_warmup_regression() {
    let root = temp_dir("bitmaps_privacy_warmup");
    let mut cfg = node_cfg(&root, "anchor");
    let own = NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap();
    cfg.network.seed_keys = vec![own.pubkey_hex()];
    let (state, url) = spawn(cfg).await;
    let http = reqwest::Client::new();

    // 1. Startup async stats warmup populates global + per-site summary caches cleanly.
    bsb_mesh::api::bsb::warm_total_stats_summary_caches(&state).await;
    let st_json = get_json(&http, format!("{url}/api/status")).await;
    assert!(st_json["commit"].as_str().unwrap_or("").starts_with("bsb-mesh/"));

    // 2. Prefix bitmaps start ready on non-HDD node and short-circuit empty buckets, then update
    //    atomically when a `full` segment or runtime `trust.attest` lock is ingested.
    assert!(state.db.prefix_bitmaps.is_all_ready());
    let full_vid = "BV1FullLabel99";
    let full_hash = video_id_sha256_hex(full_vid);
    let p4_str = &full_hash[..4];
    let p4_u16 = u16::from_str_radix(p4_str, 16).unwrap();

    assert!(!state.db.prefix_bitmaps.full_label_may_contain("Bilibili", p4_u16));
    assert!(!state.db.prefix_bitmaps.genesis_lock_may_contain("Bilibili", p4_u16));

    assert_eq!(
        get_json(&http, format!("{url}/api/videoLabels/{p4_str}?service=Bilibili")).await,
        json!([])
    );
    assert_eq!(
        get_json(&http, format!("{url}/api/videoLabels?videoID={full_vid}&service=Bilibili")).await,
        json!([])
    );
    assert_eq!(
        get_json(&http, format!("{url}/api/lockCategories/{p4_str}?service=Bilibili")).await,
        json!([])
    );

    // Submit a `full` label segment -> bitmap bit flips immediately and endpoints serve it.
    let sub_resp = http
        .post(format!("{url}/api/skipSegments"))
        .json(&json!({
            "videoID": full_vid,
            "cid": "12345",
            "userID": "full-label-tester-0123456789abcdef",
            "videoDuration": 180.0,
            "service": "Bilibili",
            "segments": [{
                "segment": [0.0, 0.0],
                "category": "exclusive_access",
                "actionType": "full"
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sub_resp.status(), 200);
    assert!(state.db.prefix_bitmaps.full_label_may_contain("Bilibili", p4_u16));

    let lbl_by_hash =
        get_json(&http, format!("{url}/api/videoLabels/{p4_str}?service=Bilibili")).await;
    assert_eq!(lbl_by_hash[0]["videoID"], full_vid);
    assert_eq!(lbl_by_hash[0]["segments"][0]["category"], "exclusive_access");

    let lbl_by_vid =
        get_json(&http, format!("{url}/api/videoLabels?videoID={full_vid}&service=Bilibili")).await;
    assert_eq!(lbl_by_vid[0]["category"], "exclusive_access");

    // Runtime `trust.attest` video-category lock still surfaces even when `genesis_lock_may_contain` is false.
    let lock_ev = bsb_mesh::protocol::SignedEvent::build_and_sign(
        &own,
        bsb_mesh::protocol::EventOrigin::Native,
        bsb_mesh::protocol::EventKind::TrustAttest,
        serde_json::to_value(bsb_mesh::protocol::TrustAttestPayload {
            subject_type: bsb_mesh::protocol::TrustSubjectType::VideoCategory,
            subject_id: full_vid.to_string(),
            service: Some("Bilibili".to_string()),
            category: Some("sponsor".to_string()),
            action: bsb_mesh::protocol::TrustAction::Lock,
            reason: "locked in test".to_string(),
            expires_at: None,
            subject_ids: Vec::new(),
        })
        .unwrap(),
        crate::common::monotonic_now_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    let lock_ing = state
        .verify_and_ingest_batch(vec![lock_ev], bsb_mesh::db::IngestSource::Local)
        .await
        .unwrap();
    assert_eq!(lock_ing.accepted, 1);
    assert!(!state.db.prefix_bitmaps.genesis_lock_may_contain("Bilibili", p4_u16));
    let locks_by_hash =
        get_json(&http, format!("{url}/api/lockCategories/{p4_str}?service=Bilibili")).await;
    assert_eq!(locks_by_hash[0]["videoID"], full_vid);
    assert_eq!(locks_by_hash[0]["categories"], json!(["sponsor"]));

    // 3. Cache-Control privacy anti-cross-site CDN poisoning on multi-site node:
    // 3a. Header-narrowed without `?service=` -> `Cache-Control: private` (both 200 and 404).
    let empty_p4 = if p4_str == "ffff" { "fffe" } else { "ffff" };
    for path in [
        format!("{url}/api/videoLabels/{p4_str}?hasStartSegment=true"),
        format!("{url}/api/lockCategories/{p4_str}"),
        format!("{url}/api/skipSegments/{p4_str}?actionTypes=%5B%22full%22%5D"),
        format!("{url}/api/skipSegments/{empty_p4}?actionTypes=%5B%22full%22%5D"),
    ] {
        let resp = http
            .get(&path)
            .header("Origin", "https://www.bilibili.com")
            .send()
            .await
            .unwrap();
        let cc = resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            cc.starts_with("private"),
            "header-narrowed multi-site response for {path} must be private, got '{cc}'"
        );
        let vary = resp
            .headers()
            .get("vary")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            vary.contains("Origin"),
            "header-narrowed response for {path} must Vary on Origin, got '{vary}'"
        );
    }

    // (The bare address means Bilibili whoever asks, so the header adds nothing: `public`.)
    for path in [
        format!("skipSegments/{p4_str}"),
        format!("skipSegments/{empty_p4}"),
        format!("videoLabels/{p4_str}"),
        format!("videoLabels/{empty_p4}"),
    ] {
        let resp = http
            .get(format!("{url}/api/{path}"))
            .header("Origin", "https://www.bilibili.com")
            .send()
            .await
            .unwrap();
        assert!(resp.headers()["cache-control"].to_str().unwrap().starts_with("public"));
    }

    // 3b. Explicit `?service=Bilibili` (even with Origin header) -> `Cache-Control: public`.
    let explicit_resp = http
        .get(format!("{url}/api/videoLabels/{p4_str}?service=Bilibili"))
        .header("Origin", "https://www.bilibili.com")
        .send()
        .await
        .unwrap();
    let explicit_cc = explicit_resp
        .headers()
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        explicit_cc.starts_with("public"),
        "explicit ?service= response must remain public, got '{explicit_cc}'"
    );

    // 3c. No `?service=` and no site headers (deterministic multi-site union) -> `public`.
    let union_resp = http
        .get(format!("{url}/api/videoLabels/{p4_str}"))
        .send()
        .await
        .unwrap();
    let union_cc = union_resp
        .headers()
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        union_cc.starts_with("public"),
        "un-narrowed union response must remain public, got '{union_cc}'"
    );

    // 3d. Narrowed solely by URL query `?categories=["aigc_overall"]` (Bilibili-only category) -> `public`.
    let cat_url_resp = http
        .get(format!(
            "{url}/api/skipSegments/{p4_str}?categories=%5B%22aigc_overall%22%5D&actionTypes=%5B%22full%22%5D"
        ))
        .header("Origin", "https://www.bilibili.com")
        .send()
        .await
        .unwrap();
    if cat_url_resp.status() == 200 {
        let cat_cc = cat_url_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            cat_cc.starts_with("public"),
            "URL-category-determined response must remain public, got '{cat_cc}'"
        );
    }

    // 3e. Single-site community node (`enabled_services = ["Bilibili"]`): even with Origin header
    //     and no `?service=`, node only hosts 1 site so response stays `public`.
    let single_cfg = node_cfg(&root, "single_bili");
    let (_single_state, single_url) = spawn(single_cfg).await;
    let single_resp = http
        .get(format!("{single_url}/api/videoLabels/{p4_str}"))
        .header("Origin", "https://www.bilibili.com")
        .send()
        .await
        .unwrap();
    let single_cc = single_resp
        .headers()
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        single_cc.starts_with("public"),
        "single-site node response must remain public, got '{single_cc}'"
    );
}

/// Viewers of the site with few segments per prefix do not wait behind the other one: neither
/// for a connection nor for the one wide lookup a slow disk gets at a time.
#[tokio::test]
async fn quick_lookups_do_not_wait_behind_wide_ones() {
    let root = temp_dir("quick_lane");
    let mut cfg = node_cfg(&root, "anchor");
    cfg.storage.hdd_covering_index = true;
    cfg.node.read_pool_size = 2;
    let own = NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap();
    cfg.network.seed_keys = vec![own.pubkey_hex()];
    let (state, url) = spawn(cfg).await;
    let http = reqwest::Client::builder().timeout(Duration::from_secs(2)).build().unwrap();

    // Both shared connections and the slot for wide lookups are taken.
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let gate = std::sync::Arc::new(std::sync::Mutex::new(gate));
    let block = |st: bsb_mesh::state::AppState, wide: bool| {
        let gate = gate.clone();
        tokio::spawn(async move {
            let wait = move |_: &dyn bsb_mesh::db::backend::DbConn| {
                let _ = gate.lock().unwrap().recv();
                Ok(())
            };
            if wide {
                st.db.read_by_prefix(&["YouTube"], 4, wait).await.unwrap();
            } else {
                st.db.reader.with_db(wait).await.unwrap();
            }
        })
    };
    let (a, b) = (block(state.clone(), true), block(state.clone(), false));
    tokio::time::sleep(Duration::from_millis(200)).await;

    for path in [
        "/api/skipSegments/abcd",
        "/api/skipSegments/abcd?service=Bilibili",
        "/api/skipSegments?videoID=BV1Quick0001",
        "/api/videoLabels/abcd",
        "/mesh/v1/segments/Bilibili/abcd",
        "/mesh/v1/segments/YouTube/abcde",
    ] {
        let resp = http.get(format!("{url}{path}")).send().await;
        assert!(resp.is_ok_and(|r| r.status() == 200), "{path} had to wait");
    }
    let wide = http.get(format!("{url}/mesh/v1/segments/YouTube/abcd")).send().await;
    assert!(wide.is_err_and(|e| e.is_timeout()), "a second wide lookup waits for its turn");

    drop(release);
    a.await.unwrap();
    b.await.unwrap();
    let wide = http.get(format!("{url}/mesh/v1/segments/YouTube/abcd")).send().await.unwrap();
    assert_eq!(wide.status(), 200);
}

/// Three BV ids whose SHA-256 begins with the same three hex digits, each with another fourth
/// digit, the third not `0` (so it lies in neither the first of the sixteen buckets nor in those
/// of the other two), and one id whose hash begins otherwise.
pub(crate) fn ids_sharing_three_digits() -> ([String; 3], String) {
    let id = |i: usize| format!("BV1Tri{i:06}");
    let first = id(0);
    let first_hash = video_id_sha256_hex(&first);
    let mut same = vec![first];
    let mut fourths = vec![first_hash.as_bytes()[3]];
    let mut other = None;
    for i in 1..1_000_000 {
        let candidate = id(i);
        let hash = video_id_sha256_hex(&candidate);
        if hash[..3] != first_hash[..3] {
            other.get_or_insert(candidate);
            continue;
        }
        let fourth = hash.as_bytes()[3];
        if fourths.contains(&fourth) || (same.len() == 2 && fourth == b'0') {
            continue;
        }
        same.push(candidate);
        fourths.push(fourth);
        if same.len() == 3 {
            break;
        }
    }
    assert_eq!(same.len(), 3, "ids found: {same:?}");
    let [a, b, c]: [String; 3] = same.try_into().unwrap();
    ([a, b, c], other.unwrap())
}

/// `GET /api/videoLabels/{prefix}` takes three hex digits (SponsorBlock up to 5.11.1 and the
/// Bilibili extension up to 0.9.4 ask so) and `POST /api/videoLabels/batch` answers as the other
/// Bilibili network's server does (their extension asks only so after 0.25.2). Both index layouts,
/// with the answer cache on.
#[tokio::test]
async fn video_labels_take_three_digit_prefixes_and_batches() {
    let ([a, b, d], c) = ids_sharing_three_digits();
    let hash_of = |id: &str| video_id_sha256_hex(id);
    let prefix3 = hash_of(&a)[..3].to_string();

    for hdd in [false, true] {
        let root = temp_dir(if hdd { "labels3_hdd" } else { "labels3_ssd" });
        let mut cfg = node_cfg(&root, "main");
        cfg.storage.hdd_covering_index = hdd;
        cfg.bsb_api.segment_cache_mb = 4;
        let own = NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap();
        cfg.network.seed_keys = vec![own.pubkey_hex()];
        let vip_priv = "labels3-vip-private-user-0123456789";
        let vip_pub = bsb_mesh::crypto::bsb_public_user_id(vip_priv);

        let zip_path = root.join("database.zip");
        {
            let f = std::fs::File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("vipUsers.csv", SimpleFileOptions::default()).unwrap();
            zw.write_all(format!("userID\n{vip_pub}\n").as_bytes()).unwrap();
            zw.start_file("sponsorTimes.csv", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(
                format!(
                    "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n\
                     {a},0,0,3,0,l3-a-11,u_l3,1700000001000,1,sponsor,full,Bilibili,300,0,0,,11,\n\
                     {a},0,0,9,0,l3-a-12s,u_l3,1700000002000,1,sponsor,full,Bilibili,300,0,0,,12,\n\
                     {a},0,0,0,1,l3-a-12p,u_l3,1700000003000,1,selfpromo,full,Bilibili,300,0,0,,12,\n\
                     {a},0,0,-2,0,l3-a-13,u_l3,1700000004000,1,sponsor,full,Bilibili,300,0,0,,13,\n\
                     {a},10.0,20.0,5,0,l3-a-skip,u_l3,1700000005000,1,sponsor,skip,Bilibili,300,0,0,,11,\n\
                     {b},0,0,2,0,l3-b-21,u_l3,1700000006000,1,exclusive_access,full,Bilibili,300,0,0,,21,\n\
                     {c},0,0,2,0,l3-c-31,u_l3,1700000007000,1,sponsor,full,Bilibili,300,0,0,,31,\n"
                )
                .as_bytes(),
            )
            .unwrap();
            zw.finish().unwrap();
        }
        import_database_zip(&cfg.node.db_path, &zip_path, None).unwrap();
        let (state, url) = spawn(cfg).await;
        assert!(vouch_for_own_bridge(&state).await.unwrap());
        let http = reqwest::Client::new();
        let status = |path: String| {
            let http = http.clone();
            async move { http.get(path).send().await.unwrap().status().as_u16() }
        };

        // 1. Three digits: the same as the four-digit buckets of `a` and `b` put together.
        let by_four = |id: &str| format!("{url}/api/videoLabels/{}", &hash_of(id)[..4]);
        let of_a = get_json(&http, by_four(&a)).await;
        let of_b = get_json(&http, by_four(&b)).await;
        assert_eq!(of_a.as_array().unwrap().len(), 1, "hdd={hdd}: {of_a}");
        assert_eq!(of_b.as_array().unwrap().len(), 1, "hdd={hdd}: {of_b}");
        let three = get_json(&http, format!("{url}/api/videoLabels/{prefix3}")).await;
        assert_eq!(three, json!([of_a[0], of_b[0]]), "hdd={hdd}");
        assert_eq!(
            of_a[0]["segments"],
            json!([
                { "cid": "11", "category": "sponsor" },
                { "cid": "12", "category": "selfpromo" }
            ]),
            "hdd={hdd}: locked selfpromo wins cid 12, the downvoted cid 13 and the skip are out"
        );
        let upper = get_json(
            &http,
            format!("{url}/api/videoLabels/{}", prefix3.to_ascii_uppercase()),
        )
        .await;
        assert_eq!(upper, three, "hdd={hdd}");
        // Two digits are still too few, and segments still need four.
        assert_eq!(status(format!("{url}/api/videoLabels/{}", &prefix3[..2])).await, 400);
        assert_eq!(status(format!("{url}/api/skipSegments/{prefix3}")).await, 400);

        // 2. A label added in a third bucket of the sixteen shows at once, though the answer
        //    for the three digits was kept: it was kept for all sixteen buckets.
        let again = http
            .get(format!("{url}/api/videoLabels/{prefix3}"))
            .send()
            .await
            .unwrap();
        assert_eq!(again.status(), 200);
        let etag = again.headers().get("etag").unwrap().clone();
        let unchanged = http
            .get(format!("{url}/api/videoLabels/{prefix3}"))
            .header("if-none-match", etag)
            .send()
            .await
            .unwrap();
        assert_eq!(unchanged.status(), 304, "hdd={hdd}");
        let sub = http
            .post(format!("{url}/api/skipSegments"))
            .json(&json!({
                "videoID": d,
                "cid": "41",
                "userID": vip_priv,
                "videoDuration": 300.0,
                "segments": [{
                    "segment": [0.0, 0.0],
                    "category": "sponsor",
                    "actionType": "full",
                    "description": ""
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(sub.status(), 200, "hdd={hdd}");
        let three_after = get_json(&http, format!("{url}/api/videoLabels/{prefix3}")).await;
        let listed: Vec<&str> = three_after
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["videoID"].as_str().unwrap())
            .collect();
        let mut expected = vec![a.as_str(), b.as_str(), d.as_str()];
        expected.sort();
        assert_eq!(listed, expected, "hdd={hdd}: {three_after}");

        // 3. The batch: one entry per distinct id in the order asked, each with the labels of
        //    `GET /api/videoLabels?videoID=`, an empty list where there are none.
        let batch = |body: Value| {
            let http = http.clone();
            let url = url.clone();
            async move {
                http.post(format!("{url}/api/videoLabels/batch"))
                    .json(&body)
                    .send()
                    .await
                    .unwrap()
            }
        };
        let resp = batch(json!({ "videoIDs": [b, a, "BV1NoLabel01", a, c, d] })).await;
        assert_eq!(resp.status(), 200, "hdd={hdd}");
        assert_eq!(resp.headers()["cache-control"], "no-store");
        assert!(resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/json"));
        let answer: Value = resp.json().await.unwrap();
        let entries = answer.as_array().unwrap();
        let order: Vec<&str> = entries.iter().map(|e| e["videoID"].as_str().unwrap()).collect();
        assert_eq!(order, [b.as_str(), a.as_str(), "BV1NoLabel01", c.as_str(), d.as_str()]);
        for entry in entries {
            let id = entry["videoID"].as_str().unwrap();
            let single = get_json(&http, format!("{url}/api/videoLabels?videoID={id}")).await;
            assert_eq!(entry["segments"], single, "hdd={hdd}: {id}");
        }
        assert_eq!(entries[2]["segments"], json!([]));
        assert_eq!(entries[1]["segments"][1]["UUID"], "l3-a-12p", "hdd={hdd}: {answer}");
        assert_eq!(entries[1]["segments"][1]["locked"], 1);
        assert_eq!(entries[0]["segments"][0]["category"], "exclusive_access");

        // Exactly a hundred ids are fine, one more is not.
        let hundred: Vec<String> = (0..100).map(|i| format!("BV1Max{i:06}")).collect();
        let resp = batch(json!({ "videoIDs": hundred })).await;
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.json::<Value>().await.unwrap().as_array().unwrap().len(), 100);
        let mut too_many = hundred.clone();
        too_many.push("BV1Max000100".to_string());

        // What their server refuses is refused here too.
        let shape = "Expected a JSON object with 1 to 100 videoIDs.";
        for (body, message) in [
            (json!({ "videoIDs": too_many }), shape),
            (json!({}), shape),
            (json!({ "videoIDs": [] }), shape),
            (json!({ "videoIDs": a }), shape),
            (json!([a]), shape),
            (json!({ "videoIDs": [a], "service": "YouTube" }), shape),
            (json!({ "videoIDs": ["dQw4w9WgXcQ"] }), "Invalid videoID."),
            (json!({ "videoIDs": [a, "BV1Short"] }), "Invalid videoID."),
            (json!({ "videoIDs": [42] }), "Invalid videoID."),
        ] {
            let resp = batch(body.clone()).await;
            assert_eq!(resp.status(), 400, "{body}");
            assert_eq!(resp.text().await.unwrap(), message, "{body}");
        }
        let with_query = http
            .post(format!("{url}/api/videoLabels/batch?service=Bilibili"))
            .json(&json!({ "videoIDs": [a] }))
            .send()
            .await
            .unwrap();
        assert_eq!(with_query.status(), 400);
        let not_json = http
            .post(format!("{url}/api/videoLabels/batch"))
            .header("content-type", "application/json")
            .body("videoIDs=BV1Tri000000")
            .send()
            .await
            .unwrap();
        assert_eq!(not_json.status(), 400);
        let huge = http
            .post(format!("{url}/api/videoLabels/batch"))
            .json(&json!({ "videoIDs": [a], "pad": "x".repeat(20_000) }))
            .send()
            .await
            .unwrap();
        assert_eq!(huge.status(), 413);
        // Asked the wrong way, or through an address that already ends in `/api`.
        assert_eq!(status(format!("{url}/api/videoLabels/batch")).await, 405);
        let doubled = http
            .post(format!("{url}/api/api/videoLabels/batch"))
            .json(&json!({ "videoIDs": [a] }))
            .send()
            .await
            .unwrap();
        assert_eq!(doubled.status(), 200);
        assert_eq!(doubled.json::<Value>().await.unwrap()[0]["segments"], of_single(&http, &url, &a).await);
    }
}

async fn of_single(http: &reqwest::Client, url: &str, id: &str) -> Value {
    get_json(http, format!("{url}/api/videoLabels?videoID={id}")).await
}

/// A moment on the `Asia/Shanghai` day `days_ago` days before `now_ms` (noon; today: a minute ago)
/// and that day.
fn cst_moment(now_ms: u64, days_ago: i64) -> (String, i64) {
    if days_ago == 0 {
        let today = bsb_mesh::protocol::unix_ms_to_cst_date(now_ms);
        let (start, _) = bsb_mesh::protocol::cst_date_bounds_ms(&today).unwrap();
        return (today, (now_ms as i64 - 60_000).max(start));
    }
    let day = bsb_mesh::protocol::unix_ms_to_cst_date((now_ms as i64 - days_ago * 86_400_000) as u64);
    let (start, _) = bsb_mesh::protocol::cst_date_bounds_ms(&day).unwrap();
    (day, start + 12 * 3_600_000)
}

/// The Bilibili segments of the contribution page test: `(uuid, user, action, category, start,
/// end, votes, hidden, when)`. `user` 0 is the person, 1 somebody else.
pub(crate) fn contribution_rows(now_ms: u64) -> Vec<(&'static str, usize, &'static str, &'static str, f64, f64, i64, i64, i64)> {
    let at = |days_ago| cst_moment(now_ms, days_ago).1;
    let this_year = &bsb_mesh::protocol::unix_ms_to_cst_date(now_ms)[..4];
    let last_year: i32 = this_year.parse::<i32>().unwrap() - 1;
    let (jan, _) = bsb_mesh::protocol::cst_date_bounds_ms(&format!("{last_year}-01-15")).unwrap();
    vec![
        ("cs-s1", 0, "skip", "sponsor", 10.0, 40.0, 3, 0, at(3)),
        ("cs-s2", 0, "skip", "selfpromo", 5.0, 6.0, 0, 0, at(3) + 3_600_000),
        ("cs-s3", 0, "skip", "sponsor", 20.0, 25.0, 0, 1, at(3)),
        ("cs-s4", 0, "skip", "sponsor", 30.0, 35.0, -2, 0, at(3)),
        ("cs-s5", 0, "full", "exclusive_access", 0.0, 0.0, 1, 0, at(40)),
        ("cs-s7", 0, "skip", "sponsor", 50.0, 60.0, 0, 0, jan + 12 * 3_600_000),
        ("cs-s9", 0, "skip", "intro", 1.0, 3.0, 0, 0, at(0)),
        ("cs-v1", 1, "skip", "sponsor", 0.0, 10.0, 0, 0, at(3)),
    ]
}

/// `database.zip` with [`contribution_rows`] for `users`.
pub(crate) fn write_contribution_zip(path: &Path, users: [&str; 2], now_ms: u64) {
    let mut csv = String::from(
        "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n",
    );
    for (uuid, who, action, category, start, end, votes, hidden, when) in contribution_rows(now_ms) {
        csv.push_str(&format!(
            "BV1Cs{:07},{start},{end},{votes},0,{uuid},{},{when},0,{category},{action},Bilibili,300,{hidden},0,,1,\n",
            uuid.len() * 1000 + uuid.as_bytes()[4] as usize,
            users[who]
        ));
    }
    let mut zw = zip::ZipWriter::new(std::fs::File::create(path).unwrap());
    zw.start_file("sponsorTimes.csv", SimpleFileOptions::default()).unwrap();
    zw.write_all(csv.as_bytes()).unwrap();
    zw.finish().unwrap();
}

/// What the anchor `node` counted: `(days ago, segment, skips)`. The day 100 days back is outside
/// the 90 the page shows; the label `cs-s5` saves no time; `cs-v1` is somebody else's.
pub(crate) const CONTRIBUTION_COUNTS: [(i64, &str, i64); 8] = [
    (1, "cs-s1", 5),
    (1, "cs-v1", 7),
    (1, "cs-s3", 6),
    (1, "cs-s5", 3),
    (2, "cs-s2", 4),
    (0, "cs-s1", 2),
    (10, "cs-s1", 3),
    (100, "cs-s1", 9),
];

/// SQL putting [`CONTRIBUTION_COUNTS`] (and one count of somebody else's segment five days back,
/// which makes that day a counted one) into `daily_skip_counters` as reported by `node`. (It marks
/// the one-time move of a node's own raw counters as done: otherwise the first start would take
/// these rows for raw counters of the node itself.)
pub(crate) fn contribution_counts_sql(node: &str, now_ms: u64) -> String {
    let mut sql = String::from(
        "INSERT INTO meta (key, value) VALUES ('local_skip_counters_v', '1') ON CONFLICT(key) DO NOTHING;\n",
    );
    for (days_ago, segment, skips) in CONTRIBUTION_COUNTS.iter().copied().chain([(5, "cs-v1", 1)]) {
        let day = cst_moment(now_ms, days_ago).0;
        sql.push_str(&format!(
            "INSERT INTO daily_skip_counters (service, stat_date, node_pubkey, segment_id, skip_count, updated_at) \
             VALUES ('Bilibili', '{day}', '{node}', '{segment}', {skips}, {now_ms});\n"
        ));
    }
    sql
}

/// What the other network's extension checks before it shows the page (BilibiliSponsorBlock/plugin
/// `src/contributions/model.ts` at 47c1c711: `isContributionCalendar`, `isContributionStats`,
/// `isTopSegment`), rule by rule. `Err` names the first rule broken.
pub(crate) fn their_extension_accepts(v: &Value, user: &str, year: i64, calendar_only: bool) -> Result<(), String> {
    let is_date = |s: &Value| s.as_str().and_then(bsb_mesh::protocol::parse_cst_date).is_some();
    let day_of = |s: &Value| bsb_mesh::protocol::parse_cst_date(s.as_str().unwrap()).unwrap();
    let count = |x: &Value| x.as_u64().is_some_and(|n| n < (1 << 53));
    let text = |x: &Value, max: usize| x.as_str().is_some_and(|s| s.encode_utf16().count() <= max);
    let timestamp = |x: &Value| x.as_str().is_some_and(|s| s.len() >= 11 && is_date(&json!(&s[..10])) && &s[10..11] == "T");
    let top = |s: &Value| {
        text(&s["uuid"], 128) && text(&s["videoID"], 128) && text(&s["cid"], 100)
            && (s["part"].is_null() || s["part"].as_u64().is_some_and(|p| p > 0))
            && (s["title"].is_null() || text(&s["title"], 300))
            && s["startTime"].as_f64().is_some_and(|t| t >= 0.0)
            && s["endTime"].as_f64().is_some_and(|t| t >= s["startTime"].as_f64().unwrap_or(f64::MAX))
            && text(&s["category"], 100) && count(&s["skips"]) && count(&s["savedMs"])
    };
    let check = |ok: bool, rule: &str| if ok { Ok(()) } else { Err(rule.to_string()) };
    check(v.is_object() && v["apiVersion"] == 1 && v["publicUserID"] == user && v["year"] == year, "calendar head")?;
    check(is_date(&v["today"]), "today")?;
    let today = v["today"].as_str().unwrap().to_string();
    let days = v["submissions"].as_array().ok_or("submissions")?;
    check(days.len() <= 366, "366 days")?;
    for d in days {
        check(is_date(&d["date"]) && d["date"].as_str().unwrap().starts_with(&format!("{year}-")), "day in year")?;
        check(d["date"].as_str().unwrap() <= today.as_str() && count(&d["count"]), "day count")?;
    }
    let distinct: HashSet<&str> = days.iter().map(|d| d["date"].as_str().unwrap()).collect();
    check(distinct.len() == days.len(), "days distinct")?;
    if calendar_only {
        return Ok(());
    }
    check(text(&v["userName"], 512) && count(&v["todaySubmissions"]), "name, today")?;
    check(v["timezone"] == "Asia/Shanghai" && is_date(&v["detailStart"]), "timezone, detailStart")?;
    check(timestamp(&v["generatedAt"]) && timestamp(&v["collectionStartedAt"]), "timestamps")?;
    check(v["submissionBasis"] == "existing_segments", "submissionBasis")?;
    if let Some(l) = v.get("lifetime") {
        let keys = ["submissions", "skipSegments", "usedSegments", "skips", "savedMs", "positiveSegments"];
        check(keys.iter().all(|k| count(&l[*k])), "lifetime counts")?;
        check(l["usedSegments"].as_u64() <= l["skipSegments"].as_u64(), "used <= skip")?;
        check(l["skipSegments"].as_u64() <= l["submissions"].as_u64(), "skip <= submissions")?;
    }
    if let Some(r) = v.get("recentSubmissions") {
        let rows = r.as_array().ok_or("recent array")?;
        check(rows.len() <= 10, "recent <= 10")?;
        for row in rows {
            let mut s = row.clone();
            if s["skips"].is_null() {
                s["skips"] = json!(0);
            }
            s["savedMs"] = json!(0);
            check(top(&s) && count(&row["timeSubmitted"]) && text(&row["actionType"], 30), "recent row")?;
            check((row["status"] == "visible" || row["status"] == "hidden") && row["positive"].is_boolean(), "recent status")?;
        }
    }
    check(day_of(&v["detailStart"]) == day_of(&json!(today)) - 6, "detailStart = today - 6")?;
    let impact = v["impact"].as_array().ok_or("impact")?;
    check(impact.len() == 90, "90 days")?;
    for (i, d) in impact.iter().enumerate() {
        check(is_date(&d["date"]) && day_of(&d["date"]) == day_of(&json!(today)) - (89 - i as i64), "impact days")?;
        let fine = if d["status"] == "unavailable" {
            d["skips"].is_null() && d["savedMs"].is_null()
        } else {
            (d["status"] == "complete" || d["status"] == "partial") && count(&d["skips"]) && count(&d["savedMs"])
        };
        check(fine, "impact day")?;
    }
    let cats = v["categories"].as_array().ok_or("categories")?;
    check(cats.len() <= 700, "700 categories")?;
    let detail = v["detailStart"].as_str().unwrap();
    for c in cats {
        let d = c["date"].as_str().unwrap_or("");
        check(is_date(&c["date"]) && d >= detail && d <= today.as_str(), "category day")?;
        check(text(&c["category"], 100) && count(&c["skips"]) && count(&c["savedMs"]), "category figures")?;
    }
    for key in ["bySkips", "bySavedMs"] {
        let list = v["topSegments"][key].as_array().ok_or("topSegments")?;
        check(list.len() <= 10 && list.iter().all(top), "top segments")?;
    }
    Ok(())
}

/// `/api/contributionStats` with `year` answers in the shape the other network's extension checks
/// for its "我的贡献" page, with the figures this node holds; without `year` nothing changes.
#[tokio::test]
async fn their_extension_gets_its_contribution_page() {
    let root = temp_dir("contrib_compat");
    let mut cfg = node_cfg(&root, "main");
    let own = NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap();
    cfg.network.seed_keys = vec![own.pubkey_hex()];
    let user = format!("{:064x}", 0xC0FFEE_u64);
    let other = format!("{:064x}", 0xBEEF_u64);
    let now_ms = bsb_mesh::protocol::now_unix_ms();
    let zip_path = root.join("database.zip");
    write_contribution_zip(&zip_path, [&user, &other], now_ms);
    import_database_zip(&cfg.node.db_path, &zip_path, None).unwrap();
    rusqlite::Connection::open(&cfg.node.db_path)
        .unwrap()
        .execute_batch(&contribution_counts_sql(&own.pubkey_hex(), now_ms))
        .unwrap();
    let (state, url) = spawn(cfg.clone()).await;
    let http = reqwest::Client::new();
    let today = bsb_mesh::protocol::unix_ms_to_cst_date(now_ms);
    let this_year: i64 = today[..4].parse().unwrap();
    let page = |q: String| get_json(&http, format!("{url}/api/contributionStats?{q}"));

    // The calendar: visible submissions per day of the year asked, nothing of other years.
    let expected = |year: i64| -> Vec<Value> {
        let mut days: BTreeMap<String, u64> = BTreeMap::new();
        for (_, who, _, _, _, _, votes, hidden, when) in contribution_rows(now_ms) {
            let day = bsb_mesh::protocol::unix_ms_to_cst_date(when as u64);
            if who == 0 && hidden == 0 && votes > -2 && day.starts_with(&format!("{year}-")) {
                *days.entry(day).or_default() += 1;
            }
        }
        days.into_iter().map(|(date, count)| json!({ "date": date, "count": count })).collect()
    };
    for year in [this_year, this_year - 1] {
        let cal = page(format!("publicUserID={user}&year={year}&fields=calendar")).await;
        their_extension_accepts(&cal, &user, year, true).unwrap();
        assert_eq!(cal["submissions"], json!(expected(year)), "{year}: {cal}");
        assert!(cal.get("impact").is_none(), "fields=calendar is the calendar only: {cal}");
    }

    // The whole page.
    let v = page(format!("publicUserID={user}&year={this_year}")).await;
    their_extension_accepts(&v, &user, this_year, false).unwrap_or_else(|rule| panic!("{rule}: {v}"));
    assert_eq!(v["submissions"], json!(expected(this_year)));
    let submitted_today = contribution_rows(now_ms)
        .iter()
        .filter(|r| r.1 == 0 && r.7 == 0 && r.6 > -2 && bsb_mesh::protocol::unix_ms_to_cst_date(r.8 as u64) == today)
        .count();
    assert_eq!(v["todaySubmissions"], submitted_today, "cs-s9, a minute ago");
    let impact = v["impact"].as_array().unwrap();
    let on = |days_ago: i64| impact[89 - days_ago as usize].clone();
    assert_eq!(on(0), json!({ "date": today, "skips": 2, "savedMs": 60_000, "status": "partial" }));
    // cs-s1 5 x 30 s, cs-s3 (hidden since, its skips still happened) 6 x 5 s; cs-s5 saves nothing.
    assert_eq!(on(1)["skips"], 11);
    assert_eq!(on(1)["savedMs"], 180_000);
    assert_eq!((on(2)["skips"].clone(), on(2)["savedMs"].clone()), (json!(4), json!(4_000)));
    assert_eq!((on(5)["skips"].clone(), on(5)["status"].clone()), (json!(0), json!("complete")), "a counted day without the person's segments");
    assert_eq!(on(10)["skips"], 3);
    assert_eq!(on(3)["status"], "unavailable");
    assert_eq!(impact.iter().filter(|d| d["status"] != "unavailable").count(), 5);
    let (d1, d2) = (cst_moment(now_ms, 1).0, cst_moment(now_ms, 2).0);
    assert_eq!(
        v["categories"],
        json!([
            { "date": d2, "category": "selfpromo", "skips": 4, "savedMs": 4_000 },
            { "date": d1, "category": "sponsor", "skips": 11, "savedMs": 180_000 },
            { "date": today, "category": "sponsor", "skips": 2, "savedMs": 60_000 },
        ])
    );
    // The last seven days; the hidden cs-s3 is not listed.
    let ids = |key: &str| -> Vec<String> {
        v["topSegments"][key].as_array().unwrap().iter().map(|s| s["uuid"].as_str().unwrap().to_string()).collect()
    };
    assert_eq!(ids("bySkips"), ["cs-s1", "cs-s2"]);
    assert_eq!(ids("bySavedMs"), ["cs-s1", "cs-s2"]);
    assert_eq!((v["topSegments"]["bySkips"][0]["skips"].clone(), v["topSegments"]["bySkips"][0]["savedMs"].clone()), (json!(7), json!(210_000)));
    // Lifetime and the newest submissions are what this node shows the person anyway.
    let ours = page(format!("publicUserID={user}&limit=10")).await;
    assert_eq!(v["lifetime"]["submissions"], ours["lifetime"]["submissions"]);
    assert_eq!(v["lifetime"]["skips"], ours["lifetime"]["skips"]);
    assert_eq!(v["recentSubmissions"].as_array().unwrap().len(), ours["recentSubmissions"].as_array().unwrap().len());
    assert!(v["recentSubmissions"].as_array().unwrap().iter().any(|s| s["uuid"] == "cs-s4" && s["status"] == "hidden"), "downvoted shows as hidden");

    // Without `year` the answer is this node's own, as before.
    assert!(ours.get("hasMore").is_some() && ours.get("year").is_none() && ours.get("impact").is_none());

    // Refused as their server refuses it.
    let next_year = this_year + 1;
    for q in [
        format!("publicUserID={user}&year=2019"),
        format!("publicUserID={user}&year={next_year}"),
        format!("publicUserID={user}&year=26"),
        format!("publicUserID={user}&year={this_year}&fields=all"),
        format!("publicUserID=abc&year={this_year}"),
        format!("publicUserID={}&year={this_year}", user.to_uppercase()),
        format!("year={this_year}"),
    ] {
        let resp = http.get(format!("{url}/api/contributionStats?{q}")).send().await.unwrap();
        assert_eq!(resp.status(), 400, "{q}");
        assert_eq!(resp.json::<Value>().await.unwrap(), json!({ "error": "invalid_contribution_query" }), "{q}");
    }

    // For the out-of-band check against their extension's own code.
    if let Ok(dir) = std::env::var("BSB_COMPAT_DUMP") {
        let cal = page(format!("publicUserID={user}&year={this_year}&fields=calendar")).await;
        std::fs::write(Path::new(&dir).join("contribution.json"), serde_json::to_vec_pretty(&v).unwrap()).unwrap();
        std::fs::write(Path::new(&dir).join("calendar.json"), serde_json::to_vec_pretty(&cal).unwrap()).unwrap();
        std::fs::write(Path::new(&dir).join("user.txt"), &user).unwrap();
    }
    drop(state);
}

/// Somebody with more genesis segments than a hard-disk node reads one by one: before the index is
/// there only what was submitted on the main network counts, afterwards all of it, read from the
/// index alone.
#[tokio::test]
async fn big_contributors_get_their_whole_calendar_once_the_index_is_there() {
    let root = temp_dir("contrib_compat_big");
    let mut cfg = node_cfg(&root, "main");
    cfg.storage.hdd_covering_index = true;
    let own = NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap();
    cfg.network.seed_keys = vec![own.pubkey_hex()];
    let user = format!("{:064x}", 0xB16_u64);
    let now_ms = bsb_mesh::protocol::now_unix_ms();
    let (day3, at3) = cst_moment(now_ms, 3);
    let (day4, at4) = cst_moment(now_ms, 4);
    let mut csv = String::from(
        "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n",
    );
    for i in 0..301 {
        let when = if i < 150 { at3 } else { at4 };
        csv.push_str(&format!("BV1Big{i:06},1,11,0,0,big-{i},{user},{when},0,sponsor,skip,Bilibili,300,0,0,,1,\n"));
    }
    let zip_path = root.join("database.zip");
    {
        let mut zw = zip::ZipWriter::new(std::fs::File::create(&zip_path).unwrap());
        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default()).unwrap();
        zw.write_all(csv.as_bytes()).unwrap();
        zw.finish().unwrap();
    }
    import_database_zip(&cfg.node.db_path, &zip_path, None).unwrap();
    let day1 = cst_moment(now_ms, 1).0;
    rusqlite::Connection::open(&cfg.node.db_path)
        .unwrap()
        .execute_batch(&format!(
            "INSERT INTO daily_skip_counters (service, stat_date, node_pubkey, segment_id, skip_count, updated_at) \
             VALUES ('Bilibili', '{day1}', '{}', 'big-7', 4, {now_ms});
             INSERT INTO meta (key, value) VALUES ('local_skip_counters_v', '1') ON CONFLICT(key) DO NOTHING;",
            own.pubkey_hex()
        ))
        .unwrap();
    let (state, url) = spawn(cfg.clone()).await;
    let this_year: i32 = bsb_mesh::protocol::unix_ms_to_cst_date(now_ms)[..4].parse().unwrap();
    let ask = |index: bool| {
        let st = state.clone();
        let user = user.clone();
        async move {
            let policy = st.stats_policy();
            let door = bsb_mesh::db::repo::bridge_namespaced_id(&st.bridge_kp.pubkey_hex(), &user);
            st.db
                .reader
                .with_db(move |conn| {
                    bsb_mesh::db::stats::query_bsb_contribution_compat(
                        conn, &policy, &user, &door, now_ms, this_year, false, None, 300, index,
                    )
                })
                .await
                .unwrap()
        }
    };

    // Not there yet: the 301 genesis segments are more than a hard disk reads one by one.
    assert!(!state.db.contributor_index_ready());
    let before = serde_json::to_value(ask(false).await).unwrap();
    their_extension_accepts(&before, &user, this_year as i64, false).unwrap();
    assert_eq!(before["submissions"], json!([]));
    assert_eq!(before["impact"][88]["skips"], 0);

    // The node builds it after an update; here by hand.
    state.db.build_late_index(&cfg, "idx_seg_bili_contrib").await.unwrap();
    assert!(state.db.missing_late_indexes().await.unwrap().iter().all(|i| *i != "idx_seg_bili_contrib"));
    assert!(state.db.contributor_index_ready());
    let plan: Vec<String> = state
        .db
        .reader
        .with_db(|conn| {
            let mut rows = Vec::new();
            conn.query_each(
                "EXPLAIN QUERY PLAN SELECT time_submitted_ms, hidden, votes FROM segments_view
                 WHERE contributor_id = ?1 AND service = 'Bilibili'
                   AND time_submitted_ms >= ?2 AND time_submitted_ms < ?3",
                bsb_mesh::sql_params!["x", 0i64, 1i64],
                |r| {
                    rows.push(r.get::<String>(3)?);
                    Ok(())
                },
            )?;
            Ok(rows)
        })
        .await
        .unwrap();
    assert!(plan.iter().any(|p| p.contains("COVERING INDEX idx_seg_bili_contrib")), "{plan:?}");

    let v = get_json(
        &reqwest::Client::new(),
        format!("{url}/api/contributionStats?publicUserID={user}&year={this_year}"),
    )
    .await;
    their_extension_accepts(&v, &user, this_year as i64, false).unwrap();
    let mut days = vec![json!({ "date": day4, "count": 151 }), json!({ "date": day3, "count": 150 })];
    days.sort_by(|a, b| a["date"].as_str().cmp(&b["date"].as_str()));
    if day3.starts_with(&this_year.to_string()) && day4.starts_with(&this_year.to_string()) {
        assert_eq!(v["submissions"], json!(days));
    }
    assert_eq!(v["impact"][88]["skips"], 4);
    assert_eq!(v["impact"][88]["savedMs"], 40_000);
    assert_eq!(v["topSegments"]["bySkips"][0]["uuid"], "big-7");
}

/// The console's list of recent events (`/api/localMonitor`) names the video a vote is about (the
/// vote itself names only the segment): for a segment of the genesis data and for one submitted on
/// the network.
#[tokio::test(flavor = "multi_thread")]
async fn the_console_names_the_video_of_a_vote() {
    let root = temp_dir("vote_video");
    let cfg = node_cfg(&root, "main");
    let now_ms = bsb_mesh::protocol::now_unix_ms();
    let zip_path = root.join("database.zip");
    let (a, b) = (format!("{:064x}", 0xA11CE_u64), format!("{:064x}", 0xB0B_u64));
    write_contribution_zip(&zip_path, [&a, &b], now_ms);
    import_database_zip(&cfg.node.db_path, &zip_path, None).unwrap();
    let (_state, url) = spawn(cfg).await;
    let http = reqwest::Client::new();

    // `write_contribution_zip` names the video of a genesis segment after its UUID.
    let genesis_video = format!("BV1Cs{:07}", "cs-s1".len() * 1000 + b'1' as usize);
    let voter = "vote-video-voter-0123456789abcdef";
    let submit = |video: &'static str, user: &'static str| {
        let http = http.clone();
        let url = url.clone();
        async move {
            let res = http
                .post(format!("{url}/api/skipSegments"))
                .json(&json!({
                    "videoID": video,
                    "cid": "1",
                    "userID": user,
                    "userAgent": "BilibiliSponsorBlock/test",
                    "videoDuration": 600.0,
                    "segments": [{ "segment": [10.0, 20.0], "category": "sponsor", "actionType": "skip", "description": "" }]
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), 200, "submit {video}");
            let body: Value = res.json().await.unwrap();
            body[0]["UUID"].as_str().unwrap().to_string()
        }
    };
    let mesh_uuid = submit("BV1VoteVid01", "vote-video-submitter-0123456789abcdef").await;
    // (Like mainline, a vote counts only from somebody who has submitted in the category.)
    submit("BV1VoteVid02", voter).await;

    for uuid in ["cs-s1", mesh_uuid.as_str()] {
        let vote = http
            .post(format!("{url}/api/voteOnSponsorTime?UUID={uuid}&userID={voter}&type=1"))
            .send()
            .await
            .unwrap();
        assert_eq!(vote.status(), 200, "vote on {uuid}");
    }
    let mon = get_json(&http, format!("{url}/api/localMonitor")).await;
    let video_of = |uuid: &str| {
        mon["recent_events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["kind"] == "segment.vote" && e["target_uuid"] == uuid)
            .unwrap_or_else(|| panic!("the vote on {uuid} is listed: {mon}"))["video_id"]
            .clone()
    };
    assert_eq!(video_of("cs-s1"), json!(genesis_video), "a segment of the genesis data");
    assert_eq!(video_of(&mesh_uuid), json!("BV1VoteVid01"), "a segment submitted on the network");
}
