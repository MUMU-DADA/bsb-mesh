//! Batch 7 (`RULES_VERSION = 8`) end-to-end tests for single-DB logical multi-site scoping,
//! built-in site registry (`Bilibili` & `YouTube`), role service boundaries, smooth anchor
//! promotion backfill during the council notice window, unknown-site forward compatibility,
//! and pre-v8 SQLite database upgrade migration.

use axum::{routing::get, Json, Router};
use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::council::{ChainState, ChainStore};
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::{
    probe_peer_live_witness, reconcile_with_peer, run_node_presence_round, sync_one_peer_fast,
    sync_one_peer_stats_rollups, FedEventsPage, FedInfoResponse, FedStatsRollupsPage,
    ProbeWitnessOutcome,
};
use bsb_mesh::network::NetworkConfig;
use bsb_mesh::protocol::{
    now_unix_ms, unix_ms_to_cst_date, CidMigratePayload, CouncilProposePayload, CouncilVoteChoice,
    CouncilVotePayload, DailySkipEntry, EventKind, EventOrigin, SegmentSubmitPayload,
    SegmentVotePayload, SignedEvent, SignedStatsRollup, TrustAction, TrustAttestPayload,
    TrustSubjectType, VoteType,
};
use bsb_mesh::state::AppState;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;
const SPONSOR_TIMES_HEADER: &str = "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n";

fn temp_dir(tag: &str) -> crate::common::TempDir {
    crate::common::temp_dir(&format!("multisite_{tag}"))
}

fn write_zip(path: &Path, entries: &[(&str, &str)]) {
    let f = File::create(path).unwrap();
    let mut zw = zip::ZipWriter::new(f);
    for (name, body) in entries {
        zw.start_file(*name, SimpleFileOptions::default()).unwrap();
        zw.write_all(body.as_bytes()).unwrap();
    }
    zw.finish().unwrap();
}

fn make_net(genesis: Option<&NodeKeyPair>, seeds: &[&NodeKeyPair], notice_secs: u64) -> NetworkConfig {
    NetworkConfig {
        genesis_keys: genesis.map(|k| vec![k.pubkey_hex()]).unwrap_or_default(),
        seed_keys: seeds.iter().map(|k| k.pubkey_hex()).collect(),
        submit_pow_bits: SUBMIT_BITS,
        vote_pow_bits: VOTE_BITS,
        council_notice_secs: notice_secs,
        ..NetworkConfig::default()
    }
}

fn make_node_cfg(root: &Path, name: &str, net: &NetworkConfig, enabled_services: &[&str]) -> Config {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = Config::default();
    cfg.node.db_path = dir.join("bsb-mesh.db");
    cfg.node.node_key_path = dir.join("node.key");
    cfg.node.bridge_key_path = dir.join("bridge.key");
    cfg.node.read_pool_size = 4;
    cfg.node.enabled_services = enabled_services.iter().map(|s| s.to_string()).collect();
    cfg.federation.reject_private_peers = false;
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg.stats.rollup_sign_interval_secs = 0;
    cfg.stats.view_dedup_window_secs = 0;
    cfg.network = net.clone();
    cfg
}

fn precreate_key(cfg: &Config) -> NodeKeyPair {
    NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap()
}

fn as_creator(cfg: &Config) {
    let definition = bsb_mesh::network::NetworkParams::definition_id_of(&cfg.network).unwrap();
    ChainStore::write_file(
        &ChainStore::path_for(&cfg.node.db_path),
        &ChainState::of_a_creator(&definition),
    )
    .unwrap();
}

async fn spawn_with_handle(
    mut cfg: Config,
) -> (AppState, String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.node.listen = addr.to_string();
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
    (state, url, handle)
}

async fn spawn(cfg: Config) -> (AppState, String) {
    let (state, url, _handle) = spawn_with_handle(cfg).await;
    (state, url)
}

fn make_submit(
    kp: &NodeKeyPair,
    service: &str,
    video_id: &str,
    cid: &str,
    category: &str,
    action_type: &str,
    start_ms: u64,
    end_ms: u64,
) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: video_id.to_string(),
            cid: cid.to_string(),
            start_ms,
            end_ms,
            video_duration_ms: 300_000,
            category: category.to_string(),
            action_type: action_type.to_string(),
            description: String::new(),
            service: service.to_string(),
            legacy_user_hash: None,
        })
        .unwrap(),
        crate::common::monotonic_now_ms(),
        SUBMIT_BITS,
    )
    .unwrap()
}

fn make_vote(
    kp: &NodeKeyPair,
    service: &str,
    target_uuid: &str,
    vote_type: VoteType,
) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::SegmentVote,
        serde_json::to_value(SegmentVotePayload {
            target_uuid: target_uuid.to_string(),
            service: service.to_string(),
            rev: 1,
            vote_type,
            category: None,
            legacy_user_hash: None,
        })
        .unwrap(),
        crate::common::monotonic_now_ms(),
        VOTE_BITS,
    )
    .unwrap()
}

fn sign_raw_event_unchecked(
    kp: &NodeKeyPair,
    origin: EventOrigin,
    kind: EventKind,
    payload: Value,
    created_at: u64,
    pow_bits: u32,
) -> SignedEvent {
    let author = kp.pubkey_hex();
    let mut nonce = 0u64;
    let (hash_bytes, event_id) = loop {
        let unsigned = json!({
            "v": bsb_mesh::protocol::PROTOCOL_VERSION,
            "kind": kind,
            "origin": origin,
            "author": author,
            "created_at": created_at,
            "payload": payload,
            "pow_nonce": nonce,
        });
        let canon = bsb_mesh::crypto::canonical_json(&unsigned).unwrap();
        let h = bsb_mesh::crypto::sha256_bytes(canon.as_bytes());
        if pow_bits == 0 || bsb_mesh::crypto::leading_zero_bits(&h) >= pow_bits {
            break (h, hex::encode(h));
        }
        nonce = nonce.wrapping_add(1);
    };
    let sig = kp
        .sign_domain(bsb_mesh::crypto::DOMAIN_EVENT_V2, &hash_bytes)
        .unwrap();
    SignedEvent {
        v: bsb_mesh::protocol::PROTOCOL_VERSION,
        kind,
        origin,
        author,
        created_at,
        payload,
        pow_nonce: nonce,
        event_id,
        sig,
        pubkey: Some(kp.public_key_b64().to_string()),
    }
}

/// Scenario 1: Bilibili genesis `service="YouTube"` legacy alias rows & locks remain strictly
/// isolated inside the `Bilibili` scope while keeping `base_service` and `genesis_hash` v2
/// byte-for-byte invariant across recomputation.
#[tokio::test]
async fn scenario1_bilibili_genesis_youtube_isolation_and_hash_invariance() {
    let root = temp_dir("s1_genesis");
    let zip = root.join("bilibili_genesis.zip");
    write_zip(
        &zip,
        &[
            (
                "sponsorTimes.csv",
                &format!(
                    "{SPONSOR_TIMES_HEADER}\
                     BV1GenBili001,10.0,25.0,2,0,gen-bili-1,user_bili_01,1700000000000,15,sponsor,skip,Bilibili,180.0,0,0,,1001,bili native\n\
                     BV1GenAlias02,30.0,55.0,3,0,gen-yt-alias-2,user_bili_02,1700000001000,20,intro,skip,YouTube,240.0,0,0,,1002,legacy yt csv alias\n"
                ),
            ),
            (
                "lockCategories.csv",
                "videoID,category,actionType,reason,service\n\
                 BV1GenAlias02,sponsor,skip,legacy alias lock,YouTube\n\
                 dQw4w9WgXcQ,sponsor,skip,legacy lock on yt video id,YouTube\n",
            ),
        ],
    );

    let mut cfg = make_node_cfg(&root, "anchor", &NetworkConfig::default(), &["Bilibili"]);
    let anchor_kp = precreate_key(&cfg);
    cfg.network = make_net(None, &[&anchor_kp], 0);
    let rep = import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
    assert_eq!(rep.segments_imported, 2);
    assert_eq!(rep.locks_imported, 2);

    let (state, url, handle) = spawn_with_handle(cfg.clone()).await;
    assert_eq!(state.db.genesis_hash.as_str(), rep.genesis_hash);
    assert_eq!(
        state.effective_enabled_services(),
        vec!["Bilibili".to_string(), "YouTube".to_string()],
        "anchor must automatically host all built-in sites"
    );

    let http = reqwest::Client::new();

    // Legacy `service="YouTube"` row in Bilibili genesis is served under `Bilibili` and NEVER leaks to `YouTube`.
    let bili_rows: Value = http
        .get(format!("{url}/api/skipSegments?videoID=BV1GenAlias02&service=Bilibili"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bili_rows.as_array().unwrap().len(), 1);
    assert_eq!(bili_rows[0]["UUID"], "gen-yt-alias-2");

    let yt_rows_resp = http
        .get(format!("{url}/api/skipSegments?videoID=BV1GenAlias02&service=YouTube"))
        .send()
        .await
        .unwrap();
    assert!(
        yt_rows_resp.status() == 404
            || yt_rows_resp.json::<Value>().await.unwrap().as_array().unwrap().is_empty(),
        "Bilibili genesis YouTube-alias row must not leak into YouTube queries"
    );

    // Raw DB inspection: live `service` is 'Bilibili', immutable `base_service` remains 'YouTube'.
    let (live_svc, base_svc): (String, String) = state
        .db
        .reader
        .with_conn(|conn| {
            Ok(conn.query_row(
                "SELECT service, base_service FROM segments_view WHERE segment_id = 'gen-yt-alias-2'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(live_svc, "Bilibili");
    assert_eq!(base_svc, "YouTube");

    // Trigger full rematerialization via an anchor attestation + restart and verify invariance.
    let hide_ev = SignedEvent::build_and_sign(
        &anchor_kp,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::Segment,
            subject_id: "gen-bili-1".into(),
            action: TrustAction::Hide,
            category: None,
            service: None,
            reason: "trigger recompute".into(),
            expires_at: None,
            subject_ids: Vec::new(),
        })
        .unwrap(),
        crate::common::monotonic_now_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    let res = state
        .verify_and_ingest_batch(vec![hide_ev], IngestSource::Local)
        .await
        .unwrap();
    assert_eq!(res.accepted, 1);

    // Lock isolation: legacy `lockCategories.csv` row with `service="YouTube"` locks Bilibili only, NOT YouTube!
    let bili_lock = http
        .get(format!("{url}/api/lockCategories?videoID=dQw4w9WgXcQ&service=Bilibili"))
        .send()
        .await
        .unwrap();
    assert_eq!(bili_lock.status(), 200);
    let bili_lock_json: Value = bili_lock.json().await.unwrap();
    assert_eq!(bili_lock_json["categories"], json!(["sponsor"]));

    let yt_lock = http
        .get(format!("{url}/api/lockCategories?videoID=dQw4w9WgXcQ&service=YouTube"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        yt_lock.status(),
        404,
        "Bilibili genesis lockCategories row must never lock real YouTube videos"
    );

    // Submitting a real YouTube `sponsor` segment on `dQw4w9WgXcQ` succeeds despite Bilibili genesis lock.
    let yt_submit = http
        .post(format!("{url}/api/skipSegments"))
        .header("origin", "https://www.youtube.com")
        .json(&json!({
            "videoID": "dQw4w9WgXcQ",
            "userID": "yt-test-user-12345678",
            "service": "YouTube",
            "videoDuration": 212.0,
            "segments": [{
                "segment": [10.0, 20.0],
                "category": "sponsor",
                "actionType": "skip"
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(yt_submit.status(), 200, "YouTube sponsor submit must not be blocked by Bilibili genesis lock");

    // Reopen database and confirm `genesis_hash` v2 and `base_service` are untouched.
    handle.abort();
    let _ = handle.await;
    drop(state);
    let reopened = AppState::build(cfg).unwrap();
    assert_eq!(reopened.db.genesis_hash.as_str(), rep.genesis_hash);
    let (live2, base2): (String, String) = reopened
        .db
        .reader
        .with_conn(|conn| {
            Ok(conn.query_row(
                "SELECT service, base_service FROM segments_view WHERE segment_id = 'gen-yt-alias-2'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(live2, "Bilibili");
    assert_eq!(base2, "YouTube");
}

/// Scenario 2: Built-in site registry enforces site-specific `video_id`, `(category, action_type)`,
/// `cid`, `Origin` CSRF checks, `segment.cid_migrate` guard, and cross-site vote isolation.
#[tokio::test]
async fn scenario2_builtin_site_registry_and_youtube_protocol_rules() {
    let root = temp_dir("s2_registry");
    let mut anchor_cfg = make_node_cfg(&root, "anchor", &NetworkConfig::default(), &["Bilibili"]);
    let anchor_kp = precreate_key(&anchor_cfg);
    let net = make_net(None, &[&anchor_kp], 0);
    anchor_cfg.network = net.clone();

    let bili_only_cfg = make_node_cfg(&root, "bili_only", &net, &["Bilibili"]);
    let (anchor, anchor_url) = spawn(anchor_cfg).await;
    let (_bili_only, bili_only_url) = spawn(bili_only_cfg).await;
    let http = reqwest::Client::new();

    // 1. YouTube `hook` (`skip` via bridge with YouTube Origin, `mute` via `/api/node/submitSegments`).
    let r_yt_skip = http
        .post(format!("{anchor_url}/api/skipSegments"))
        .header("origin", "https://www.youtube.com")
        .json(&json!({
            "videoID": "dQw4w9WgXcQ",
            "userID": "yt-bridge-user-123456",
            "service": "YouTube",
            "videoDuration": 212.0,
            "segments": [{
                "segment": [5.0, 14.5],
                "category": "hook",
                "actionType": "skip",
                "description": "opening hook"
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_yt_skip.status(), 200);

    let r_yt_mute = http
        .post(format!("{anchor_url}/api/node/submitSegments"))
        .bearer_auth(anchor.effective_local_api_token())
        .json(&json!({
            "videoID": "dQw4w9WgXcQ",
            "service": "YouTube",
            "videoDuration": 212.0,
            "segments": [{
                "segment": [20.0, 28.0],
                "category": "hook",
                "actionType": "mute"
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_yt_mute.status(), 200);

    let fetched: Value = http
        .get(format!(
            "{anchor_url}/api/skipSegments?videoID=dQw4w9WgXcQ&service=YouTube&categories=[\"hook\"]&actionTypes=[\"skip\",\"mute\"]"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fetched.as_array().unwrap().len(), 2);

    // 2. Reject YouTube non-empty `cid`, `aigc_video`, invalid videoID; reject Bilibili `hook`.
    let r_yt_cid = http
        .post(format!("{anchor_url}/api/skipSegments"))
        .json(&json!({
            "videoID": "dQw4w9WgXcQ",
            "cid": "12345",
            "userID": "yt-bridge-user-123456",
            "service": "YouTube",
            "segments": [{ "segment": [1.0, 4.0], "category": "sponsor", "actionType": "skip" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_yt_cid.status(), 400);

    let r_yt_aigc = http
        .post(format!("{anchor_url}/api/node/submitSegments"))
        .bearer_auth(anchor.effective_local_api_token())
        .json(&json!({
            "videoID": "dQw4w9WgXcQ",
            "service": "YouTube",
            "segments": [{ "segment": [0.0, 0.0], "category": "aigc_video", "actionType": "full" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_yt_aigc.status(), 400);

    let r_yt_bad_id = http
        .post(format!("{anchor_url}/api/node/submitSegments"))
        .bearer_auth(anchor.effective_local_api_token())
        .json(&json!({
            "videoID": "BV1TooLongForYouTube",
            "service": "YouTube",
            "segments": [{ "segment": [1.0, 5.0], "category": "sponsor", "actionType": "skip" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_yt_bad_id.status(), 400);

    let r_bili_hook = http
        .post(format!("{anchor_url}/api/skipSegments"))
        .json(&json!({
            "videoID": "BV1BiliHook01",
            "cid": "101",
            "userID": "bili-bridge-user-123456",
            "service": "Bilibili",
            "segments": [{ "segment": [1.0, 5.0], "category": "hook", "actionType": "skip" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bili_hook.status(), 400);

    // 3. `Origin: https://www.youtube.com` is forbidden on a Bilibili-only community node!
    let r_csrf = http
        .post(format!("{bili_only_url}/api/skipSegments"))
        .header("origin", "https://www.youtube.com")
        .json(&json!({
            "videoID": "BV1CsrfTest01",
            "cid": "101",
            "userID": "bili-bridge-user-123456",
            "service": "Bilibili",
            "segments": [{ "segment": [1.0, 5.0], "category": "sponsor", "actionType": "skip" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_csrf.status(), 403);

    // 4. `segment.cid_migrate` with `service = "YouTube"` is rejected at BOTH signing and inbound validation.
    let bad_mig_payload = serde_json::to_value(CidMigratePayload {
        video_id: "dQw4w9WgXcQ".into(),
        old_cid: "1".into(),
        new_cid: "2".into(),
        service: "YouTube".into(),
        reason: "invalid on yt".into(),
    })
    .unwrap();
    assert!(
        SignedEvent::build_and_sign(
            &anchor_kp,
            EventOrigin::Native,
            EventKind::SegmentCidMigrate,
            bad_mig_payload.clone(),
            crate::common::monotonic_now_ms(),
            SUBMIT_BITS,
        )
        .is_err(),
        "build_and_sign must refuse cid_migrate for YouTube"
    );
    let bad_mig = sign_raw_event_unchecked(
        &anchor_kp,
        EventOrigin::Native,
        EventKind::SegmentCidMigrate,
        bad_mig_payload,
        crate::common::monotonic_now_ms(),
        SUBMIT_BITS,
    );
    let mig_res = anchor
        .verify_and_ingest_batch(vec![bad_mig], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(mig_res.accepted, 0);
    assert_eq!(mig_res.rejected, 1);

    // 5. Cross-site-labeled vote (`service="YouTube"`) targeting a Bilibili segment has zero effect!
    let bili_seg = make_submit(
        &anchor_kp,
        "Bilibili",
        "BV1CrossSite1",
        "555",
        "sponsor",
        "skip",
        10_000,
        25_000,
    );
    let bili_uuid = bili_seg.event_id.clone();
    let cross_vote = make_vote(&anchor_kp, "YouTube", &bili_uuid, VoteType::Down);
    let ingest = anchor
        .verify_and_ingest_batch(vec![bili_seg, cross_vote], IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!(ingest.accepted, 2);

    let (votes, hidden): (i64, i64) = anchor
        .db
        .reader
        .with_conn(move |conn| {
            Ok(conn.query_row(
                "SELECT votes, hidden FROM segments_view WHERE segment_id = ?1",
                [bili_uuid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(votes, 0, "cross-site YouTube vote must not change Bilibili segment votes");
    assert_eq!(hidden, 0);
}

/// Scenario 3: 3-node mixed-site federation (Anchor hosting all sites + Bilibili-only Node A +
/// YouTube-only Node B): identical `global_root_xor`, exact per-site `site_roots_xor` and
/// `site_stats_roots`, zero cross-site storage, `bad_score == 0`, explicit `400` JSON errors,
/// and per-site `/api/overview?service=...` isolation.
#[tokio::test]
async fn scenario3_three_node_mixed_site_federation_and_selective_hosting() {
    let root = temp_dir("s3_mixed");
    let mut anchor_cfg = make_node_cfg(&root, "anchor", &NetworkConfig::default(), &["Bilibili"]);
    let anchor_kp = precreate_key(&anchor_cfg);
    let net = make_net(None, &[&anchor_kp], 0);
    anchor_cfg.network = net.clone();

    let bili_cfg = make_node_cfg(&root, "node_bili", &net, &["Bilibili"]);
    let yt_cfg = make_node_cfg(&root, "node_yt", &net, &["YouTube"]);

    let (anchor, url_anchor) = spawn(anchor_cfg).await;
    let (node_bili, url_bili) = spawn(bili_cfg).await;
    let (node_yt, url_yt) = spawn(yt_cfg).await;

    assert_eq!(
        anchor.effective_enabled_services(),
        vec!["Bilibili".to_string(), "YouTube".to_string()]
    );
    assert_eq!(node_bili.effective_enabled_services(), vec!["Bilibili".to_string()]);
    assert_eq!(node_yt.effective_enabled_services(), vec!["YouTube".to_string()]);

    // Populate Anchor with global + Bilibili + YouTube events and both per-site skip rollups.
    let helper_kp = NodeKeyPair::generate();
    let global_attest = SignedEvent::build_and_sign(
        &anchor_kp,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::Pubkey,
            subject_id: helper_kp.pubkey_hex(),
            action: TrustAction::Trust,
            category: None,
            service: None,
            reason: "global trust".into(),
            expires_at: None,
            subject_ids: Vec::new(),
        })
        .unwrap(),
        crate::common::monotonic_now_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    let bili_seg = make_submit(&anchor_kp, "Bilibili", "BV1MixBili001", "101", "sponsor", "skip", 10_000, 30_000);
    let bili_vote = make_vote(&helper_kp, "Bilibili", &bili_seg.event_id, VoteType::Up);
    let yt_seg = make_submit(&anchor_kp, "YouTube", "dQw4w9WgXcQ", "", "hook", "skip", 5_000, 15_000);
    let yt_vote = make_vote(&helper_kp, "YouTube", &yt_seg.event_id, VoteType::Up);

    let res = anchor
        .verify_and_ingest_batch(
            vec![
                global_attest,
                bili_seg.clone(),
                bili_vote,
                yt_seg.clone(),
                yt_vote,
            ],
            IngestSource::Local,
        )
        .await
        .unwrap();
    assert_eq!(res.accepted, 5);

    for _ in 0..3 {
        assert!(anchor.record_view("198.51.100.1", &bili_seg.event_id));
    }
    for _ in 0..5 {
        assert!(anchor.record_view("198.51.100.2", &yt_seg.event_id));
    }
    anchor.flush_view_buffer().await;

    // Sync both community nodes against Anchor via fast cursor, reconcile, and stats rollups.
    node_bili.peers.add_discovered(&url_anchor);
    node_yt.peers.add_discovered(&url_anchor);

    let pulled_bili = sync_one_peer_fast(&node_bili, &url_anchor).await.unwrap();
    assert_eq!(pulled_bili, 3, "Bilibili-only node must pull 1 global + 2 Bilibili events");
    assert_eq!(reconcile_with_peer(&node_bili, &url_anchor).await.unwrap(), 0);
    let rollups_bili = sync_one_peer_stats_rollups(&node_bili, &url_anchor).await.unwrap();
    assert_eq!(rollups_bili, 1, "Bilibili-only node must pull only Bilibili rollup");

    let pulled_yt = sync_one_peer_fast(&node_yt, &url_anchor).await.unwrap();
    assert_eq!(pulled_yt, 3, "YouTube-only node must pull 1 global + 2 YouTube events");
    assert_eq!(reconcile_with_peer(&node_yt, &url_anchor).await.unwrap(), 0);
    let rollups_yt = sync_one_peer_stats_rollups(&node_yt, &url_anchor).await.unwrap();
    assert_eq!(rollups_yt, 1, "YouTube-only node must pull only YouTube rollup");

    // Zero peer penalties across selective-site sync.
    assert_eq!(node_bili.peers.current_bad_score(&url_anchor), 0);
    assert_eq!(node_yt.peers.current_bad_score(&url_anchor), 0);

    // Direct push of an unenabled YouTube event to `node_bili` is cleanly policy-declined (0 invalid / 0 bad_sigs).
    let extra_yt = make_submit(&anchor_kp, "YouTube", "abcDEF12345", "", "sponsor", "skip", 2_000, 8_000);
    let dec = node_bili
        .verify_and_ingest_batch(vec![extra_yt], IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!(dec.accepted, 0);
    assert_eq!(dec.declined, 1);
    assert_eq!(dec.invalid, 0);
    assert_eq!(dec.bad_sigs, 0);

    // Verify exact cross-node root parity via `/fed/v1/info` and `/fed/v1/network`.
    let http = reqwest::Client::new();
    let info_anc: FedInfoResponse = http.get(format!("{url_anchor}/fed/v1/info")).send().await.unwrap().json().await.unwrap();
    let info_bili: FedInfoResponse = http.get(format!("{url_bili}/fed/v1/info")).send().await.unwrap().json().await.unwrap();
    let info_yt: FedInfoResponse = http.get(format!("{url_yt}/fed/v1/info")).send().await.unwrap().json().await.unwrap();

    assert_eq!(info_anc.global_root_xor, info_bili.global_root_xor);
    assert_eq!(info_anc.global_root_xor, info_yt.global_root_xor);
    assert_eq!(info_anc.site_roots_xor.get("Bilibili"), info_bili.site_roots_xor.get("Bilibili"));
    assert_eq!(info_anc.site_roots_xor.get("YouTube"), info_yt.site_roots_xor.get("YouTube"));
    assert!(!info_bili.site_roots_xor.contains_key("YouTube"));
    assert!(!info_yt.site_roots_xor.contains_key("Bilibili"));

    let net_anc: Value = http.get(format!("{url_anchor}/fed/v1/network")).send().await.unwrap().json().await.unwrap();
    let net_bili: Value = http.get(format!("{url_bili}/fed/v1/network")).send().await.unwrap().json().await.unwrap();
    let net_yt: Value = http.get(format!("{url_yt}/fed/v1/network")).send().await.unwrap().json().await.unwrap();
    assert_eq!(
        net_anc["stats_federation"]["site_stats_roots"]["Bilibili"],
        net_bili["stats_federation"]["site_stats_roots"]["Bilibili"]
    );
    assert_eq!(
        net_anc["stats_federation"]["site_stats_roots"]["YouTube"],
        net_yt["stats_federation"]["site_stats_roots"]["YouTube"]
    );

    // Verify zero cross-site rows persisted in SQLite on both selective community nodes.
    let bili_yt_counts: (i64, i64) = node_bili
        .db
        .reader
        .with_conn(|conn| {
            let ev: i64 = conn.query_row("SELECT COUNT(*) FROM events WHERE scope = 'YouTube'", [], |r| r.get(0))?;
            let rl: i64 = conn.query_row("SELECT COUNT(*) FROM stats_rollups WHERE service = 'YouTube'", [], |r| r.get(0))?;
            Ok((ev, rl))
        })
        .await
        .unwrap();
    assert_eq!(bili_yt_counts, (0, 0));

    let yt_bili_counts: (i64, i64) = node_yt
        .db
        .reader
        .with_conn(|conn| {
            let ev: i64 = conn.query_row("SELECT COUNT(*) FROM events WHERE scope = 'Bilibili'", [], |r| r.get(0))?;
            let rl: i64 = conn.query_row("SELECT COUNT(*) FROM stats_rollups WHERE service = 'Bilibili'", [], |r| r.get(0))?;
            Ok((ev, rl))
        })
        .await
        .unwrap();
    assert_eq!(yt_bili_counts, (0, 0));

    // Verify structured 400 + Cache-Control: no-store errors on unenabled & unsupported sites.
    let err_yt_on_bili = http
        .get(format!("{url_bili}/api/skipSegments?videoID=dQw4w9WgXcQ&service=YouTube"))
        .send()
        .await
        .unwrap();
    assert_eq!(err_yt_on_bili.status(), 400);
    assert_eq!(
        err_yt_on_bili.headers().get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let err_body: Value = err_yt_on_bili.json().await.unwrap();
    assert_eq!(err_body["error"], "service_not_enabled");
    assert_eq!(err_body["enabledServices"], json!(["Bilibili"]));
    assert_eq!(err_body["supportedServices"], json!(["Bilibili", "YouTube"]));

    let err_default_on_yt = http
        .get(format!("{url_yt}/api/skipSegments?videoID=BV1MixBili001"))
        .send()
        .await
        .unwrap();
    assert_eq!(err_default_on_yt.status(), 400);
    assert_eq!(
        err_default_on_yt.json::<Value>().await.unwrap()["error"],
        "service_not_enabled"
    );

    let err_unknown = http
        .get(format!("{url_anchor}/api/skipSegments?videoID=sm9&service=NicoNico"))
        .send()
        .await
        .unwrap();
    assert_eq!(err_unknown.status(), 400);
    assert_eq!(
        err_unknown.headers().get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        err_unknown.json::<Value>().await.unwrap()["error"],
        "unsupported_service"
    );

    // `/api/capabilities` & `/api/overview?service=Bilibili|YouTube|all` isolation check.
    let cap_yt: Value = http.get(format!("{url_yt}/api/capabilities")).send().await.unwrap().json().await.unwrap();
    assert_eq!(cap_yt["isAnchor"], false);
    assert_eq!(cap_yt["enabledServices"], json!(["YouTube"]));
    assert_eq!(cap_yt["supportedServices"], json!(["Bilibili", "YouTube"]));

    let ov_bili: Value = http.get(format!("{url_anchor}/api/overview?service=Bilibili")).send().await.unwrap().json().await.unwrap();
    let ov_yt: Value = http.get(format!("{url_anchor}/api/overview?service=YouTube")).send().await.unwrap().json().await.unwrap();
    let ov_all: Value = http.get(format!("{url_anchor}/api/overview?service=all")).send().await.unwrap().json().await.unwrap();
    assert_eq!(ov_bili["totals"]["segments"], 1);
    assert_eq!(ov_bili["totals"]["skips"], 3);
    assert_eq!(ov_yt["totals"]["segments"], 1);
    assert_eq!(ov_yt["totals"]["skips"], 5);
    assert_eq!(ov_all["totals"]["segments"], 2);
    assert_eq!(ov_all["totals"]["skips"], 8);
}

/// Scenario 4: Smooth community-to-anchor promotion during the council notice window automatically
/// emits `promotion_notice`, widens `effective_enabled_services` to all built-in sites, rewinds
/// peer sync cursors, and backfills previously skipped historical YouTube events & rollups BEFORE
/// the notice window expires.
#[tokio::test]
async fn scenario4_smooth_promotion_backfills_missing_sites_during_notice_window() {
    let root = temp_dir("s4_promote");
    let genesis = NodeKeyPair::generate();
    let a2 = NodeKeyPair::generate();
    let a3 = NodeKeyPair::generate();

    let mut a1_cfg = make_node_cfg(&root, "a1", &NetworkConfig::default(), &["Bilibili"]);
    let a1_kp = precreate_key(&a1_cfg);
    let net = make_net(Some(&genesis), &[&a1_kp, &a2, &a3], 120);
    a1_cfg.network = net.clone();
    a1_cfg.federation.enabled = false;
    as_creator(&a1_cfg);

    let (a1, url_a1) = spawn(a1_cfg).await;

    let mut cand_cfg = make_node_cfg(&root, "cand", &net, &["Bilibili"]);
    cand_cfg.federation.pinned_peers = vec![url_a1.clone()];
    as_creator(&cand_cfg);
    let cand_kp = precreate_key(&cand_cfg);
    let (cand, url_cand) = spawn(cand_cfg).await;

    // 1. Seed Anchor A1 with historical Bilibili + YouTube segments & rollups.
    let bili_seg = make_submit(&a1_kp, "Bilibili", "BV1PromoBili1", "101", "sponsor", "skip", 10_000, 20_000);
    let yt_seg = make_submit(&a1_kp, "YouTube", "dQw4w9WgXcQ", "", "hook", "skip", 5_000, 15_000);
    let ingest = a1
        .verify_and_ingest_batch(vec![bili_seg.clone(), yt_seg.clone()], IngestSource::Local)
        .await
        .unwrap();
    assert_eq!(ingest.accepted, 2);
    assert!(a1.record_view("198.51.100.10", &bili_seg.event_id));
    assert!(a1.record_view("198.51.100.11", &yt_seg.event_id));
    assert!(a1.record_view("198.51.100.12", &yt_seg.event_id));
    a1.flush_view_buffer().await;

    // 2. Candidate syncs as a Bilibili-only community node; its cursor moves PAST the historical YouTube items!
    let pulled_init = sync_one_peer_fast(&cand, &url_a1).await.unwrap();
    assert_eq!(pulled_init, 1, "only Bilibili segment should be synced initially");
    let rollups_init = sync_one_peer_stats_rollups(&cand, &url_a1).await.unwrap();
    assert_eq!(rollups_init, 1, "only Bilibili rollup should be synced initially");
    assert_eq!(cand.effective_enabled_services(), vec!["Bilibili".to_string()]);
    assert!(cand.db.current_promotion_notice().is_none());
    assert!(!cand.db.has_segment(&yt_seg.event_id));

    // 3. All 3 anchors (`> 2/3` of 3 == 3) approve adding Candidate -> resolution enters `Notice` (120s).
    let net_id = a1.db.network.network_id.clone();
    let t_prop = crate::common::monotonic_now_ms();
    let prop = SignedEvent::build_and_sign(
        &a1_kp,
        EventOrigin::Native,
        EventKind::CouncilPropose,
        serde_json::to_value(CouncilProposePayload {
            network: net_id.clone(),
            epoch: 0,
            sub_epoch: 0,
            add: vec![cand_kp.pubkey_hex()],
            remove: vec![],
            rules_version: None,
            reason: "promote community node to anchor".into(),
            voting_secs: 600,
        })
        .unwrap(),
        t_prop,
        SUBMIT_BITS,
    )
    .unwrap();
    let vote_a2 = SignedEvent::build_and_sign(
        &a2,
        EventOrigin::Native,
        EventKind::CouncilVote,
        serde_json::to_value(CouncilVotePayload {
            network: net_id.clone(),
            resolution_id: prop.event_id.clone(),
            choice: CouncilVoteChoice::Approve,
            rev: 1,
            reason: "LGTM".into(),
        })
        .unwrap(),
        t_prop + 1,
        VOTE_BITS,
    )
    .unwrap();
    let vote_a3 = SignedEvent::build_and_sign(
        &a3,
        EventOrigin::Native,
        EventKind::CouncilVote,
        serde_json::to_value(CouncilVotePayload {
            network: net_id.clone(),
            resolution_id: prop.event_id.clone(),
            choice: CouncilVoteChoice::Approve,
            rev: 1,
            reason: "approved".into(),
        })
        .unwrap(),
        t_prop + 2,
        VOTE_BITS,
    )
    .unwrap();
    let c_res = a1
        .verify_and_ingest_batch(vec![prop, vote_a2, vote_a3], IngestSource::Local)
        .await
        .unwrap();
    assert_eq!(c_res.accepted, 3);

    // 4. Candidate syncs -> learns of promotion resolution in `Notice` window -> immediately widens
    //    effective hosted sites, rewinds peer cursors, and backfills historical YouTube events & rollups
    //    BEFORE the notice window even expires!
    let _ = sync_one_peer_fast(&cand, &url_a1).await.unwrap();
    // Second fast-sync pass (if rewind happened at end of page) + stats rollup sync:
    let _ = sync_one_peer_fast(&cand, &url_a1).await.unwrap();
    let backfilled_rollups = sync_one_peer_stats_rollups(&cand, &url_a1).await.unwrap();

    assert!(!cand.db.is_anchor(), "still inside the 120s notice window");
    let notice = cand
        .db
        .current_promotion_notice()
        .expect("promotion_notice must be active during notice window");
    assert_eq!(notice.status, "notice");
    assert_eq!(notice.missing_services, vec!["YouTube".to_string()]);
    assert_eq!(
        cand.effective_enabled_services(),
        vec!["Bilibili".to_string(), "YouTube".to_string()]
    );
    assert!(
        cand.db.has_segment(&yt_seg.event_id),
        "historical YouTube segment must be automatically backfilled during notice window"
    );
    assert!(backfilled_rollups >= 1, "historical YouTube rollup must be automatically backfilled");

    let http = reqwest::Client::new();
    let cand_net: Value = http
        .get(format!("{url_cand}/fed/v1/network"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cand_net["trust"]["promotion_notice"]["status"], "notice");
    assert_eq!(
        cand_net["trust"]["promotion_notice"]["backfilling_services"],
        json!(["YouTube"])
    );
    let cand_cap: Value = http
        .get(format!("{url_cand}/api/capabilities"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cand_cap["promotionNotice"]["status"], "notice");
    assert_eq!(cand_cap["enabledServices"], json!(["Bilibili", "YouTube"]));
    assert_eq!(cand_cap["configuredServices"], json!(["Bilibili"]));

    // Exact per-site root parity ALREADY achieved before promotion takes effect!
    let info_a1: FedInfoResponse = http.get(format!("{url_a1}/fed/v1/info")).send().await.unwrap().json().await.unwrap();
    let info_cand: FedInfoResponse = http.get(format!("{url_cand}/fed/v1/info")).send().await.unwrap().json().await.unwrap();
    assert_eq!(info_a1.site_roots_xor.get("YouTube"), info_cand.site_roots_xor.get("YouTube"));
    assert_eq!(info_a1.site_roots_xor.get("Bilibili"), info_cand.site_roots_xor.get("Bilibili"));

    // 5. Advance past notice window (120s) + settling grace (~120s) so Anchor A1 finalizes
    //    `Notice -> Settling -> Passed`, then Candidate syncs council report from pinned peer A1
    //    and seamlessly assumes anchor role!
    a1.db.advance_clock_ms(130_000);
    cand.db.advance_clock_ms(130_000);
    a1.db.refresh_trust_expiry().await.unwrap();
    cand.db.refresh_trust_expiry().await.unwrap();
    let _ = sync_one_peer_fast(&cand, &url_a1).await.unwrap();

    a1.db.advance_clock_ms(130_000);
    cand.db.advance_clock_ms(130_000);
    a1.db.refresh_trust_expiry().await.unwrap();
    let _ = sync_one_peer_fast(&cand, &url_a1).await.unwrap();
    cand.db.refresh_trust_expiry().await.unwrap();

    assert!(cand.db.is_anchor(), "candidate must now be an active anchor");
    assert!(cand.db.current_promotion_notice().is_none(), "promotion_notice clears once anchor");
    assert_eq!(
        cand.effective_enabled_services(),
        vec!["Bilibili".to_string(), "YouTube".to_string()]
    );
    assert_eq!(cand.peers.current_bad_score(&url_a1), 0);
}

/// Scenario 5: Forward compatibility with an unknown future site (`service = "Twitch"`):
/// declined cleanly with `bad_score == 0`, while its attached `pubkey` is salvaged so a subsequent
/// Bilibili event from the same author (with `pubkey: None`) verifies and ingests cleanly.
#[tokio::test]
async fn scenario5_forward_compat_unknown_future_site_salvages_pubkey() {
    let root = temp_dir("s5_fwd_site");
    let net = make_net(None, &[], 0);
    let cfg = make_node_cfg(&root, "node", &net, &["Bilibili"]);
    let (state, _url) = spawn(cfg).await;

    let author = NodeKeyPair::generate();
    let future_twitch_ev = sign_raw_event_unchecked(
        &author,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        json!({
            "video_id": "twitch_vod_999888",
            "cid": "",
            "start_ms": 1000,
            "end_ms": 5000,
            "video_duration_ms": 60000,
            "category": "sponsor",
            "action_type": "skip",
            "description": "future site event",
            "service": "Twitch"
        }),
        crate::common::monotonic_now_ms(),
        SUBMIT_BITS,
    );
    assert!(future_twitch_ev.pubkey.is_some());

    let mut bili_followup = make_submit(
        &author,
        "Bilibili",
        "BV1AfterTwitch",
        "42",
        "sponsor",
        "skip",
        2_000,
        9_000,
    );
    let bili_id = bili_followup.event_id.clone();
    bili_followup.pubkey = None; // relies on pubkey carried by the earlier Twitch event!

    let mock_peer_kp = NodeKeyPair::generate();
    let mock_info = FedInfoResponse {
        protocol: "bsb-mesh/v1".into(),
        node_pubkey: mock_peer_kp.pubkey_hex(),
        bridge_pubkey: mock_peer_kp.pubkey_hex(),
        genesis_hash: state.db.genesis_hash.as_ref().clone(),
        network_id: state.db.network.network_id.clone(),
        event_count: 2,
        latest_seq: 2,
        known_peers: vec![],
        supported_services: vec!["Bilibili".into(), "YouTube".into(), "Twitch".into()],
        enabled_services: vec!["Bilibili".into(), "YouTube".into(), "Twitch".into()],
        global_root_xor: "0".repeat(64),
        site_roots_xor: BTreeMap::new(),
    };
    let mock_page = FedEventsPage {
        events: vec![future_twitch_ev.clone(), bili_followup],
        last_seq: 2,
        has_more: false,
        next_after_id: None,
    };

    let router = Router::new()
        .route("/fed/v1/info", get(move || async move { Json(mock_info.clone()) }))
        .route("/fed/v1/events", get(move || async move { Json(mock_page.clone()) }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    state.peers.add_discovered(&mock_url);
    let accepted = sync_one_peer_fast(&state, &mock_url).await.unwrap();
    assert_eq!(accepted, 1, "Bilibili followup must be accepted via salvaged pubkey");
    assert!(state.db.has_event(&bili_id));
    assert!(!state.db.has_event(&future_twitch_ev.event_id));
    assert_eq!(
        state.peers.current_bad_score(&mock_url),
        0,
        "declining an unknown future site must never penalize the peer"
    );
}

/// Scenario 6: Upgrading a pre-v8 SQLite database preserves `genesis_hash` v2 byte-for-byte,
/// backfills `events.scope`, normalizes genesis live `segments_view.service` to `'Bilibili'` while
/// preserving `base_service = 'YouTube'`, migrates `stats_rollups` / `local_skip_counters` /
/// `daily_skip_counters` to leading `service = 'Bilibili'` PKs, and keeps migrated v3 rollups valid.
#[tokio::test]
async fn scenario6_pre_v8_sqlite_upgrade_migration_preserves_genesis_hash_and_rollups() {
    let root = temp_dir("s6_upgrade");
    let zip = root.join("pre_v8_genesis.zip");
    write_zip(
        &zip,
        &[(
            "sponsorTimes.csv",
            &format!(
                "{SPONSOR_TIMES_HEADER}\
                 BV1PreV8Row01,10.0,30.0,1,0,gen-prev8-1,legacy_user_prev8,1700000000000,9,sponsor,skip,YouTube,120.0,0,0,,777,pre-v8 row\n"
            ),
        )],
    );

    let mut cfg = make_node_cfg(&root, "upgrade", &NetworkConfig::default(), &["Bilibili"]);
    let anchor_kp = precreate_key(&cfg);
    cfg.network = make_net(None, &[&anchor_kp], 0);
    let rep = import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
    let pre_hash = rep.genesis_hash.clone();

    let today = unix_ms_to_cst_date(now_unix_ms());
    let pre_v8_rollup = SignedStatsRollup::build_and_sign(
        &anchor_kp,
        today.clone(),
        1,
        now_unix_ms(),
        vec![DailySkipEntry {
            segment_id: "gen-prev8-1".into(),
            skips: 7,
        }],
        0,
    )
    .unwrap();
    let pre_v8_rollup_hash = pre_v8_rollup.rollup_hash.clone();

    let seg_ev_id;
    {
        let state = AppState::build(cfg.clone()).unwrap();
        let ev = make_submit(&anchor_kp, "Bilibili", "BV1PreV8Fed01", "888", "intro", "skip", 5_000, 15_000);
        seg_ev_id = ev.event_id.clone();
        let r = state
            .verify_and_ingest_batch(vec![ev], IngestSource::Local)
            .await
            .unwrap();
        assert_eq!(r.accepted, 1);
        let rm = state
            .verify_and_merge_rollups(vec![pre_v8_rollup.clone()])
            .await
            .unwrap();
        assert_eq!(rm.accepted, 1);
        assert!(state.record_view("198.51.100.77", "gen-prev8-1"));
        state.flush_view_buffer().await;
    }

    // Downgrade the SQLite file to exact pre-v8 schema & state.
    {
        let conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
        conn.execute_batch(
            "DELETE FROM meta WHERE key IN ('multisite_genesis_service_v1', 'multisite_events_scope_v1', 'genesis_primary_service');
             UPDATE events SET scope = '';
             UPDATE segments_view SET service = 'YouTube' WHERE segment_id = 'gen-prev8-1';

             CREATE TABLE stats_rollups_old (
                 stat_date TEXT NOT NULL,
                 node_pubkey TEXT NOT NULL,
                 rev INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL,
                 rollup_hash TEXT NOT NULL,
                 raw_json TEXT NOT NULL,
                 recv_seq INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (stat_date, node_pubkey)
             );
             INSERT INTO stats_rollups_old
                 SELECT stat_date, node_pubkey, rev, updated_at, rollup_hash, raw_json, recv_seq
                 FROM stats_rollups;
             DROP TABLE stats_rollups;
             ALTER TABLE stats_rollups_old RENAME TO stats_rollups;

             CREATE TABLE local_skip_counters_old (
                 stat_date TEXT NOT NULL,
                 segment_id TEXT NOT NULL,
                 skip_count INTEGER NOT NULL DEFAULT 0,
                 updated_at INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (stat_date, segment_id)
             );
             INSERT INTO local_skip_counters_old
                 SELECT stat_date, segment_id, skip_count, updated_at FROM local_skip_counters;
             DROP TABLE local_skip_counters;
             ALTER TABLE local_skip_counters_old RENAME TO local_skip_counters;

             CREATE TABLE daily_skip_counters_old (
                 stat_date TEXT NOT NULL,
                 node_pubkey TEXT NOT NULL,
                 segment_id TEXT NOT NULL,
                 skip_count INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY (stat_date, node_pubkey, segment_id)
             );
             INSERT INTO daily_skip_counters_old
                 SELECT stat_date, node_pubkey, segment_id, skip_count, updated_at FROM daily_skip_counters;
             DROP TABLE daily_skip_counters;
             ALTER TABLE daily_skip_counters_old RENAME TO daily_skip_counters;",
        )
        .unwrap();
    }

    // Reopen under v8 -> automatic migration runs transparently.
    let (upgraded, url) = spawn(cfg).await;
    assert_eq!(
        upgraded.db.genesis_hash.as_str(),
        pre_hash,
        "genesis_hash v2 must be 100% invariant across pre-v8 upgrade"
    );

    let (ev_scope, live_svc, base_svc, rollup_svc, local_svc, daily_svc): (
        String,
        String,
        String,
        String,
        String,
        String,
    ) = upgraded
        .db
        .reader
        .with_conn(move |conn| {
            let ev_scope: String = conn.query_row(
                "SELECT scope FROM events WHERE event_id = ?1",
                [&seg_ev_id],
                |r| r.get(0),
            )?;
            let (live_svc, base_svc): (String, String) = conn.query_row(
                "SELECT service, base_service FROM segments_view WHERE segment_id = 'gen-prev8-1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let rollup_svc: String = conn.query_row(
                "SELECT service FROM stats_rollups LIMIT 1",
                [],
                |r| r.get(0),
            )?;
            let local_svc: String = conn.query_row(
                "SELECT service FROM local_skip_counters WHERE segment_id = 'gen-prev8-1' LIMIT 1",
                [],
                |r| r.get(0),
            )?;
            let daily_svc: String = conn.query_row(
                "SELECT service FROM daily_skip_counters WHERE segment_id = 'gen-prev8-1' LIMIT 1",
                [],
                |r| r.get(0),
            )?;
            Ok((ev_scope, live_svc, base_svc, rollup_svc, local_svc, daily_svc))
        })
        .await
        .unwrap();
    assert_eq!(ev_scope, "Bilibili");
    assert_eq!(live_svc, "Bilibili");
    assert_eq!(base_svc, "YouTube");
    assert_eq!(rollup_svc, "Bilibili");
    assert_eq!(local_svc, "Bilibili");
    assert_eq!(daily_svc, "Bilibili");

    // Migrated v3 Bilibili rollup served over `/fed/v1/stats/rollups` still passes hash & signature verification!
    let http = reqwest::Client::new();
    let page: FedStatsRollupsPage = http
        .get(format!("{url}/fed/v1/stats/rollups?services=Bilibili"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let migrated_r = page
        .rollups
        .iter()
        .find(|r| r.stat_date == today && r.service == "Bilibili")
        .expect("migrated Bilibili rollup must be exported");
    let h = migrated_r.verify_hash_and_structure(1000).unwrap();
    migrated_r.verify_signature(&h).unwrap();
    // Pre-v8 rollup hash check (if rev=1 was not superseded, or confirm pre_v8_rollup itself still verifies).
    let pre_h = pre_v8_rollup.verify_hash_and_structure(1000).unwrap();
    pre_v8_rollup.verify_signature(&pre_h).unwrap();
    assert_eq!(hex::encode(pre_h), pre_v8_rollup_hash);
}

/// Scenario 7: Additive dual-site genesis import (`Bilibili` .zip + `YouTube` unpacked CSV dir)
/// with per-site `[network.genesis_hashes]` pinning:
/// - Both Bilibili and YouTube `lockCategories.csv` carry raw `service="YouTube"`, yet `scope`
///   isolates Bilibili locks strictly to Bilibili and YouTube locks strictly to YouTube.
/// - Per-site v2 fingerprint for `Bilibili` is identical before & after adding `YouTube` genesis.
/// - Full dual-genesis Anchor and Bilibili-only Community Node share the exact same `network_id`
///   and sync cleanly with zero peer penalties.
#[tokio::test]
async fn scenario7_additive_dual_genesis_and_selective_community_network_id_parity() {
    let root = temp_dir("s7_dual_genesis");
    let bili_zip = root.join("bili.zip");
    let yt_dir = root.join("yt_csv");
    std::fs::create_dir_all(&yt_dir).unwrap();

    // Bilibili snapshot (raw CSV carries historical service="YouTube" on both segments & locks).
    let bili_segments = "\
videoID,cid,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,description\n\
BV1DualGenB01,1001,10,25,3,0,bili-dual-1,legacy_b1,1700000000000,10,sponsor,skip,YouTube,300,0,0,,\n";
    let bili_locks = "\
videoID,userID,actionType,category,reason,service\n\
BV1DualGenB01,mod_b,skip,sponsor,bili locked,YouTube\n";
    write_zip(
        &bili_zip,
        &[
            ("sponsorTimes.csv", bili_segments),
            ("lockCategories.csv", bili_locks),
        ],
    );

    // YouTube unpacked CSV directory (raw CSV also carries service="YouTube").
    std::fs::write(
        yt_dir.join("sponsorTimes.csv"),
        "\
videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,description\n\
dQw4w9WgXcQ,5,15,4,0,yt-dual-1,legacy_y1,1700000001000,22,hook,skip,YouTube,213,0,0,,\n",
    )
    .unwrap();
    std::fs::write(
        yt_dir.join("lockCategories.csv"),
        "\
videoID,userID,actionType,category,reason,service\n\
dQw4w9WgXcQ,mod_y,skip,intro,yt locked,YouTube\n",
    )
    .unwrap();
    std::fs::write(yt_dir.join("vipUsers.csv"), "userID\nlegacy_y1\n").unwrap();
    std::fs::write(yt_dir.join("userNames.csv"), "userID,userName\nlegacy_y1,YtContrib\n").unwrap();

    let mut anc_cfg = make_node_cfg(&root, "anchor", &NetworkConfig::default(), &["Bilibili"]);
    let anc_kp = precreate_key(&anc_cfg);
    let mut comm_cfg = make_node_cfg(&root, "comm", &NetworkConfig::default(), &["Bilibili"]);
    let comm_kp = precreate_key(&comm_cfg);

    // Anchor imports Bilibili .zip then additively imports YouTube CSV directory.
    let rep_anc_b = bsb_mesh::db::genesis::import_database_zip_for_service(
        &anc_cfg.node.db_path,
        &bili_zip,
        None,
        "Bilibili",
    )
    .unwrap();
    let rep_anc_y = bsb_mesh::db::genesis::import_database_zip_for_service(
        &anc_cfg.node.db_path,
        &yt_dir,
        None,
        "YouTube",
    )
    .unwrap();

    // Community node imports ONLY Bilibili .zip.
    let rep_comm_b = bsb_mesh::db::genesis::import_database_zip_for_service(
        &comm_cfg.node.db_path,
        &bili_zip,
        Some(&rep_anc_b.genesis_hash),
        "Bilibili",
    )
    .unwrap();
    assert_eq!(rep_anc_b.genesis_hash, rep_comm_b.genesis_hash);

    // Both nodes share identical [network] with empty genesis_hash and pinned [network.genesis_hashes].
    let mut net = make_net(None, &[&anc_kp], 0);
    net.genesis_hash = String::new();
    net.genesis_hashes
        .insert("Bilibili".into(), rep_anc_b.genesis_hash.clone());
    net.genesis_hashes
        .insert("YouTube".into(), rep_anc_y.genesis_hash.clone());
    anc_cfg.network = net.clone();
    comm_cfg.network = net;

    // Verify per-site verify-genesis passes on both dual-site anchor and Bilibili-only community node.
    let anc_verify = bsb_mesh::db::genesis::verify_all_sites_genesis_for_config(&anc_cfg).unwrap();
    assert_eq!(anc_verify.len(), 2);
    assert_eq!(anc_verify[0].0, "Bilibili");
    assert_eq!(anc_verify[0].1.actual, rep_anc_b.genesis_hash);
    assert_eq!(anc_verify[1].0, "YouTube");
    assert_eq!(anc_verify[1].1.actual, rep_anc_y.genesis_hash);

    let comm_verify =
        bsb_mesh::db::genesis::verify_all_sites_genesis_for_config(&comm_cfg).unwrap();
    assert_eq!(comm_verify.len(), 1);
    assert_eq!(comm_verify[0].0, "Bilibili");
    assert_eq!(comm_verify[0].1.actual, rep_comm_b.genesis_hash);

    as_creator(&anc_cfg);
    let (anc, url_anc) = spawn(anc_cfg).await;
    comm_cfg.federation.pinned_peers = vec![url_anc.clone()];
    let (comm, url_comm) = spawn(comm_cfg).await;

    // Exact network_id parity between full dual-genesis anchor and Bilibili-only community node!
    assert_eq!(anc.db.network.network_id, comm.db.network.network_id);

    // Publish one Bilibili and one YouTube live event on anchor, sync community node.
    let live_b = make_submit(&anc_kp, "Bilibili", "BV1LiveDual01", "77", "sponsor", "skip", 1_000, 9_000);
    let live_y = make_submit(&anc_kp, "YouTube", "jNQXAC9IVRw", "", "hook", "skip", 2_000, 7_000);
    assert_eq!(
        anc.verify_and_ingest_batch(vec![live_b, live_y], IngestSource::Local)
            .await
            .unwrap()
            .accepted,
        2
    );
    comm.peers.add_discovered(&url_anc);
    let pulled = sync_one_peer_fast(&comm, &url_anc).await.unwrap();
    assert_eq!(pulled, 1, "Bilibili-only community node must pull only Bilibili live event");
    assert_eq!(comm.peers.current_bad_score(&url_anc), 0);

    // Verify Bilibili vs YouTube genesis lock isolation on the dual-site anchor!
    let http = reqwest::Client::new();
    let bili_lock_on_bili: Value = http
        .get(format!("{url_anc}/api/lockCategories?videoID=BV1DualGenB01&service=Bilibili"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bili_lock_on_bili["categories"], json!(["sponsor"]));

    let bili_lock_on_yt = http
        .get(format!("{url_anc}/api/lockCategories?videoID=BV1DualGenB01&service=YouTube"))
        .send()
        .await
        .unwrap();
    assert_eq!(bili_lock_on_yt.status(), 404, "Bilibili lock must not leak into YouTube");

    let yt_lock_on_yt: Value = http
        .get(format!("{url_anc}/api/lockCategories?videoID=dQw4w9WgXcQ&service=YouTube"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(yt_lock_on_yt["categories"], json!(["intro"]));

    let yt_lock_on_bili = http
        .get(format!("{url_anc}/api/lockCategories?videoID=dQw4w9WgXcQ&service=Bilibili"))
        .send()
        .await
        .unwrap();
    assert_eq!(yt_lock_on_bili.status(), 404, "YouTube lock must not leak into Bilibili");

    // Verify YouTube genesis segment served on anchor and rejected with 400 service_not_enabled on community node.
    let yt_seg_anc: Value = http
        .get(format!("{url_anc}/api/skipSegments?videoID=dQw4w9WgXcQ&service=YouTube&category=hook"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(yt_seg_anc.as_array().unwrap().len(), 1);
    assert_eq!(yt_seg_anc[0]["UUID"], "yt-dual-1");

    let yt_seg_comm = http
        .get(format!("{url_comm}/api/skipSegments?videoID=dQw4w9WgXcQ&service=YouTube"))
        .send()
        .await
        .unwrap();
    assert_eq!(yt_seg_comm.status(), 400);

    // Verify selective community node census witnessing, heartbeat acceptance, /api/nodeStats,
    // and /fed/v1/network genesis_match parity under `[network.genesis_hashes]`.
    assert!(anc
        .db
        .network
        .accepts_peer_genesis_hash(&anc.db.genesis_hash, &comm.db.genesis_hash));
    assert!(comm
        .db
        .network
        .accepts_peer_genesis_hash(&comm.db.genesis_hash, &anc.db.genesis_hash));
    assert!(!anc
        .db
        .network
        .accepts_peer_genesis_hash(&anc.db.genesis_hash, &"ff".repeat(32)));

    match probe_peer_live_witness(&anc, &url_comm).await {
        ProbeWitnessOutcome::Witnessed(_, entry) => {
            assert_eq!(entry.node_pubkey, comm_kp.pubkey_hex());
        }
        other => panic!("expected selective community node to pass live witness probe, got {other:?}"),
    }

    run_node_presence_round(&comm).await;
    run_node_presence_round(&anc).await;

    let node_stats_resp = http
        .get(format!("{url_anc}/api/nodeStats"))
        .send()
        .await
        .unwrap();
    assert_eq!(node_stats_resp.status(), 200);
    let node_stats: Value = node_stats_resp.json().await.unwrap();
    assert_eq!(node_stats["totals"]["todayActiveNodes"], json!(2));

    let comm_net: Value = http
        .get(format!("{url_comm}/fed/v1/network"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(comm_net["peers"]["list"][0]["genesis_match"], json!(true));
}

/// Scenario 8: Zero-touch P2P genesis bootstrap from an existing node over `/fed/v1/genesis/*`.
/// Proves:
/// 1. Multi-page cursor pagination (`chunk_limit = 2`) across all 4 tables (`vips`, `locks`,
///    `usernames`, `segments`), preserving custom `hashedVideoID` values.
/// 2. Selective Bilibili-only community node starts from a non-existent `db_path` with ONLY
///    `pinned_peers` + `[network.genesis_hashes]`, auto-bootstraps ONLY Bilibili genesis,
///    matches `network_id`, and syncs live Bilibili events cleanly (`bad_score == 0`).
/// 3. Full dual-site node starts from a non-existent `db_path` with `hdd_covering_index = true`
///    and `segment_cache_mb = 4`, auto-bootstraps BOTH Bilibili + YouTube genesis, builds
///    `idx_seg_prefix_cover` in one pass, and serves both sites immediately.
/// 4. Tampered/mismatched pinned genesis hash fails cleanly without committing corrupted data.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scenario8_zero_touch_empty_node_p2p_genesis_bootstrap_selective_and_dual() {
    let root = temp_dir("s8_p2p_genesis_bootstrap");
    let bili_zip = root.join("bili_s8.zip");
    let yt_dir = root.join("yt_s8");
    std::fs::create_dir_all(&yt_dir).unwrap();

    // Custom 64-hex hashedVideoID distinct from sha256("BV1S8CustomH03") to verify wire preservation.
    let custom_hash = "ab12cd34ef567890ab12cd34ef567890ab12cd34ef567890ab12cd34ef567890";
    let bili_segments = format!(
        "videoID,cid,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,description\n\
         BV1S8Bili0001,1001,10,25,3,0,s8-bili-1,b_user_1,1700000000000,10,sponsor,skip,YouTube,300,0,0,,\n\
         BV1S8Bili0002,1002,30,45,5,1,s8-bili-2,b_user_2,1700000001000,20,intro,skip,YouTube,400,0,0,,intro note\n\
         BV1S8CustomH03,1003,5,12,2,0,s8-bili-3,b_user_3,1700000002000,7,outro,skip,YouTube,120,0,0,{custom_hash},custom hash row\n"
    );
    let bili_locks = "\
videoID,userID,actionType,category,reason,service\n\
BV1S8Bili0001,mod_b,skip,sponsor,lock 1,YouTube\n\
BV1S8Bili0002,mod_b,skip,intro,lock 2,YouTube\n\
BV1S8CustomH03,mod_b,skip,outro,lock 3,YouTube\n";
    let bili_vips = "userID\nb_user_1\nb_user_2\nb_user_3\n";
    let bili_unames = "userID,userName\nb_user_1,BiliOne\nb_user_2,BiliTwo\nb_user_3,BiliThree\n";
    write_zip(
        &bili_zip,
        &[
            ("sponsorTimes.csv", &bili_segments),
            ("lockCategories.csv", bili_locks),
            ("vipUsers.csv", bili_vips),
            ("userNames.csv", bili_unames),
        ],
    );

    std::fs::write(
        yt_dir.join("sponsorTimes.csv"),
        "\
videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,description\n\
dQw4w9WgXcQ,5,15,4,0,s8-yt-1,y_user_1,1700000010000,22,hook,skip,YouTube,213,0,0,,\n\
jNQXAC9IVRw,1,9,6,1,s8-yt-2,y_user_2,1700000011000,35,sponsor,skip,YouTube,19,0,0,,\n\
9bZkp7q19f0,12,28,1,0,s8-yt-3,y_user_3,1700000012000,8,music_offtopic,skip,YouTube,252,0,0,,\n",
    )
    .unwrap();
    std::fs::write(
        yt_dir.join("lockCategories.csv"),
        "\
videoID,userID,actionType,category,reason,service\n\
dQw4w9WgXcQ,mod_y,skip,hook,yt lock 1,YouTube\n\
jNQXAC9IVRw,mod_y,skip,sponsor,yt lock 2,YouTube\n\
9bZkp7q19f0,mod_y,skip,intro,yt lock 3,YouTube\n",
    )
    .unwrap();
    std::fs::write(yt_dir.join("vipUsers.csv"), "userID\ny_user_1\ny_user_2\ny_user_3\n").unwrap();
    std::fs::write(
        yt_dir.join("userNames.csv"),
        "userID,userName\ny_user_1,YtOne\ny_user_2,YtTwo\ny_user_3,YtThree\n",
    )
    .unwrap();

    // 1. Provision dual-site anchor with both Bilibili and YouTube genesis snapshots.
    let mut anc_cfg = make_node_cfg(&root, "anchor", &NetworkConfig::default(), &["Bilibili", "YouTube"]);
    let anc_kp = precreate_key(&anc_cfg);
    let rep_b = bsb_mesh::db::genesis::import_database_zip_for_service(
        &anc_cfg.node.db_path,
        &bili_zip,
        None,
        "Bilibili",
    )
    .unwrap();
    let rep_y = bsb_mesh::db::genesis::import_database_zip_for_service(
        &anc_cfg.node.db_path,
        &yt_dir,
        None,
        "YouTube",
    )
    .unwrap();

    let mut net = make_net(None, &[&anc_kp], 0);
    net.genesis_hash = String::new();
    net.genesis_hashes
        .insert("Bilibili".into(), rep_b.genesis_hash.clone());
    net.genesis_hashes
        .insert("YouTube".into(), rep_y.genesis_hash.clone());
    anc_cfg.network = net.clone();
    as_creator(&anc_cfg);
    let (anc, url_anc) = spawn(anc_cfg).await;

    // Seed one live Bilibili event and one live YouTube event on anchor (must NOT leak into genesis chunks).
    let live_b = make_submit(&anc_kp, "Bilibili", "BV1S8LiveB001", "88", "sponsor", "skip", 1_000, 8_000);
    let live_y = make_submit(&anc_kp, "YouTube", "kJQP7kiw5Fk", "", "hook", "skip", 3_000, 11_000);
    assert_eq!(
        anc.verify_and_ingest_batch(vec![live_b.clone(), live_y], IngestSource::Local)
            .await
            .unwrap()
            .accepted,
        2
    );

    // Confirm `/fed/v1/genesis/manifest` advertises both site fingerprints.
    let http = reqwest::Client::new();
    let manifest: Value = http
        .get(format!("{url_anc}/fed/v1/genesis/manifest"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(manifest["site_hashes"]["Bilibili"], json!(rep_b.genesis_hash));
    assert_eq!(manifest["site_hashes"]["YouTube"], json!(rep_y.genesis_hash));

    // 2. Test explicit multi-page pagination (`chunk_limit = 2`) across all 4 tables (3 rows each -> 2 pages!).
    let mut paged_cfg = make_node_cfg(&root, "paged_dual", &net, &["Bilibili", "YouTube"]);
    paged_cfg.federation.pinned_peers = vec![url_anc.clone()];
    let paged_res = bsb_mesh::db::genesis::bootstrap_genesis_from_peers_sqlite_with_chunk_limit(
        &paged_cfg,
        &[
            ("Bilibili".into(), rep_b.genesis_hash.clone()),
            ("YouTube".into(), rep_y.genesis_hash.clone()),
        ],
        2,
    )
    .unwrap();
    assert_eq!(paged_res.len(), 2);
    assert_eq!(paged_res[0], ("Bilibili".into(), rep_b.genesis_hash.clone()));
    assert_eq!(paged_res[1], ("YouTube".into(), rep_y.genesis_hash.clone()));
    let paged_v = bsb_mesh::db::genesis::verify_all_sites_genesis_for_config(&paged_cfg).unwrap();
    assert_eq!(paged_v.len(), 2);
    assert_eq!(paged_v[0].1.actual, rep_b.genesis_hash);
    assert_eq!(paged_v[1].1.actual, rep_y.genesis_hash);

    // 3. Zero-touch Bilibili-only community node starts from a non-existent `db_path`.
    let mut comm_cfg = make_node_cfg(&root, "zero_comm_bili", &net, &["Bilibili"]);
    comm_cfg.federation.pinned_peers = vec![url_anc.clone()];
    assert!(!comm_cfg.node.db_path.exists());
    let (comm, url_comm) = spawn(comm_cfg.clone()).await;
    assert_eq!(comm.db.network.network_id, anc.db.network.network_id);

    let comm_v = bsb_mesh::db::genesis::verify_all_sites_genesis_for_config(&comm_cfg).unwrap();
    assert_eq!(comm_v.len(), 1, "Bilibili-only node must only bootstrap Bilibili genesis");
    assert_eq!(comm_v[0].0, "Bilibili");
    assert_eq!(comm_v[0].1.actual, rep_b.genesis_hash);

    // Custom hashedVideoID row must be queryable by its custom 4-hex prefix `ab12`!
    let custom_resp: Value = http
        .get(format!("{url_comm}/api/skipSegments/ab12?service=Bilibili&category=outro"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(custom_resp.as_array().unwrap().len(), 1);
    assert_eq!(custom_resp[0]["videoID"], json!("BV1S8CustomH03"));
    assert_eq!(custom_resp[0]["hash"], json!(custom_hash));

    // Live Bilibili event syncs cleanly with 0 peer penalties.
    comm.peers.add_discovered(&url_anc);
    let pulled = sync_one_peer_fast(&comm, &url_anc).await.unwrap();
    assert_eq!(pulled, 1);
    assert!(comm.db.has_segment(&live_b.event_id));
    assert_eq!(comm.peers.current_bad_score(&url_anc), 0);

    // 4. Zero-touch full dual-site node with `hdd_covering_index = true` + `segment_cache_mb = 4`.
    let mut full_cfg = make_node_cfg(&root, "zero_full_hdd", &net, &["Bilibili", "YouTube"]);
    full_cfg.federation.pinned_peers = vec![url_anc.clone()];
    full_cfg.storage.hdd_covering_index = true;
    full_cfg.bsb_api.segment_cache_mb = 4;
    assert!(!full_cfg.node.db_path.exists());
    let (full, url_full) = spawn(full_cfg.clone()).await;
    assert_eq!(full.db.network.network_id, anc.db.network.network_id);

    let full_v = bsb_mesh::db::genesis::verify_all_sites_genesis_for_config(&full_cfg).unwrap();
    assert_eq!(full_v.len(), 2);
    assert_eq!(full_v[0].1.actual, rep_b.genesis_hash);
    assert_eq!(full_v[1].1.actual, rep_y.genesis_hash);

    let has_cover: bool = full
        .db
        .reader
        .with_conn(|conn| {
            Ok(conn
                .query_row(
                    "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_seg_prefix_cover'",
                    [],
                    |_| Ok(true),
                )
                .ok()
                .unwrap_or(false))
        })
        .await
        .unwrap();
    assert!(has_cover, "hdd_covering_index must be built directly during P2P bootstrap");

    let yt_resp: Value = http
        .get(format!("{url_full}/api/skipSegments?videoID=dQw4w9WgXcQ&service=YouTube&category=hook"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(yt_resp.as_array().unwrap().len(), 1);
    assert_eq!(yt_resp[0]["UUID"], json!("s8-yt-1"));

    // 5. Tampered / mismatched pinned genesis hash fails cleanly without committing genesis rows.
    let mut bad_net = net.clone();
    bad_net.genesis_hashes.insert("Bilibili".into(), "00".repeat(32));
    let mut bad_cfg = make_node_cfg(&root, "bad_hash", &bad_net, &["Bilibili"]);
    bad_cfg.federation.pinned_peers = vec![url_anc.clone()];
    let bad_err = AppState::build(bad_cfg.clone());
    assert!(bad_err.is_err(), "wrong pinned genesis hash must reject P2P bootstrap");
    if bad_cfg.node.db_path.exists() {
        let conn = rusqlite::Connection::open(&bad_cfg.node.db_path).unwrap();
        let segs: i64 = conn
            .query_row("SELECT COUNT(*) FROM segments_view", [], |r| r.get(0))
            .unwrap_or(0);
        assert_eq!(segs, 0, "failed bootstrap must leave 0 committed genesis rows");
    }
}
