//! Targeted regression and reproducer suite for the 2026-12-12 pre-mainnet audit
//! (`REVIEW_2026-12-12.md`), covering all P0 blockers (#1–#10), Section 2 hardening items,
//! and Section 3 design decisions.

use bsb_mesh::api::bsb::{census_subnet_key_for_ip, registrable_domain_bucket_for_url};
use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::council::{
    need, ChainState, ChainStore, CouncilEvent, CouncilRules, DecidedStep, PeerReport, PeerView,
    StepReport,
};
use bsb_mesh::crypto::{bsb_public_user_id, NodeKeyPair};
use bsb_mesh::db::backend::{DbConnExt, SqlParam};
use bsb_mesh::db::genesis::{acquire_sqlite_active_lock, import_database_zip_for_service};
use bsb_mesh::db::node_census::{query_node_stats, NodeLeaderboardSort};
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::{
    handshake_and_add_peer, sync_one_peer_fast, vouch_for_own_bridge, FedAnnounceRequest,
};
use bsb_mesh::network::{NetworkConfig, NetworkParams, RULES_VERSION};
use bsb_mesh::protocol::{
    day_index_to_cst_date, normalize_display_name, now_unix_ms, sign_node_bridge_bind,
    unix_ms_to_cst_date, unix_ms_to_cst_day_index, CouncilAppointPayload, CouncilProposePayload,
    CouncilVoteChoice, CouncilVotePayload, DailySkipEntry, EventKind, EventOrigin,
    NodeCensusEntry, NodeReachability, SegmentSubmitPayload, SegmentVotePayload,
    SignedDisplayProfile, SignedEvent, SignedNodeCensusRollup, SignedStatsRollup, TrustAction,
    TrustAttestPayload, TrustSubjectType, VoteType, DEFAULT_RESOLUTION_VOTING_SECS,
    MAX_FUTURE_SKEW_MS,
};
use bsb_mesh::state::AppState;
use reqwest::StatusCode;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::Command;
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;

const SUBMIT_BITS: u32 = 4;
const VOTE_BITS: u32 = 4;
const SPONSOR_TIMES_HEADER: &str = "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n";

fn temp_dir(tag: &str) -> crate::common::TempDir {
    crate::common::temp_dir(&format!("audit261212_{tag}"))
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

fn make_node_cfg(root: &Path, name: &str, net: &NetworkConfig) -> Config {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = Config::default();
    cfg.node.db_path = dir.join("bsb-mesh.db");
    cfg.node.node_key_path = dir.join("node.key");
    cfg.node.bridge_key_path = dir.join("bridge.key");
    cfg.node.read_pool_size = 4;
    cfg.federation.reject_private_peers = false;
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg.stats.rollup_sign_interval_secs = 0;
    cfg.stats.view_dedup_window_secs = 0;
    cfg.stats.max_views_per_ip_per_min = 600;
    cfg.legacy_bridge.max_submits_per_ip_per_min = 600;
    cfg.legacy_bridge.max_votes_per_ip_per_min = 600;
    cfg.network = net.clone();
    cfg
}

fn as_creator(cfg: &Config) {
    let def = NetworkParams::definition_id_of(&cfg.network).unwrap();
    ChainStore::write_file(
        &ChainStore::path_for(&cfg.node.db_path),
        &ChainState::of_a_creator(&def),
    )
    .unwrap();
}

async fn spawn_http(mut cfg: Config) -> (AppState, String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.node.listen = addr.to_string();
    cfg.node.public_url = url.clone();
    let state = AppState::build(cfg).unwrap();
    let app = build_router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (state, url, handle)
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

fn sorted_keys(keys: &[&NodeKeyPair]) -> Vec<String> {
    let mut v: Vec<String> = keys.iter().map(|k| k.pubkey_hex()).collect();
    v.sort();
    v
}

// ---------------------------------------------------------------------------
// 1. P0 #1 & Section 3.1/3.2: Quorum, Post-Notice Retraction Lockout & History
// ---------------------------------------------------------------------------

#[test]
fn p0_1_council_quorum_retraction_lockout_and_historical_quorum() {
    // Section 3.1: need(2)==2, need(3)==2, need(n)==2n/3+1 for n>=4.
    assert_eq!(need(1), 1);
    assert_eq!(need(2), 2);
    assert_eq!(need(3), 2);
    assert_eq!(need(4), 3);
    assert_eq!(need(5), 4);
    assert_eq!(need(6), 5);

    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let c = "c".repeat(64);
    let d = "d".repeat(64);
    let net_id = "1".repeat(64);

    let rules = CouncilRules {
        network_id: net_id.clone(),
        genesis_keys: vec![],
        required: 1,
        seeds: vec![a.clone(), b.clone(), c.clone()],
        notice_secs: 60,
    };

    let t0 = 1_750_000_000_000u64;
    let res_id = "f".repeat(64);

    // 1a. Mid-notice retraction cancels before the 60s notice completes.
    let prop = CouncilEvent::Propose {
        resolution_id: res_id.clone(),
        proposer: a.clone(),
        created_at: t0,
        network: net_id.clone(),
        epoch: 0,
        sub_epoch: 0,
        add: vec![d.clone()],
        remove: vec![],
        rules_version: None,
        reason: "add d".into(),
        voting_secs: 3600,
    };
    let vote_b = CouncilEvent::Vote {
        event_id: "2".repeat(64),
        voter: b.clone(),
        created_at: t0 + 1_000,
        network: net_id.clone(),
        resolution_id: res_id.clone(),
        choice: CouncilVoteChoice::Approve,
        rev: 1,
        reason: String::new(),
    };
    let mut chain = ChainState::new(&rules, true, t0);
    let events_quorum = vec![prop.clone(), vote_b.clone()];
    let _ = chain.advance(&rules, &events_quorum, t0 + 2_000, &PeerView::alone(t0 + 2_000));
    assert_eq!(chain.pending.len(), 1, "2-of-3 quorum should start notice");
    assert!(chain.decided.is_empty());

    // Retract during notice -> cancels.
    let retract_b_mid = CouncilEvent::Vote {
        event_id: "3".repeat(64),
        voter: b.clone(),
        created_at: t0 + 10_000,
        network: net_id.clone(),
        resolution_id: res_id.clone(),
        choice: CouncilVoteChoice::Reject,
        rev: 2,
        reason: "changed mind during notice".into(),
    };
    let events_mid_retract = vec![prop.clone(), vote_b.clone(), retract_b_mid];
    let _ = chain.advance(
        &rules,
        &events_mid_retract,
        t0 + 15_000,
        &PeerView::alone(t0 + 15_000),
    );
    assert!(
        chain.pending.is_empty(),
        "mid-notice retraction must cancel pending resolution"
    );

    // 1b. Post-notice decision lockout: once notice completes and peers back the step,
    // a late Reject ballot cannot cancel or revert the decided step.
    let mut chain_decided = ChainState::new(&rules, true, t0);
    let _ = chain_decided.advance(
        &rules,
        &events_quorum,
        t0 + 2_000,
        &PeerView::alone(t0 + 2_000),
    );
    let t_done = t0 + 65_000;
    let ripe_report = PeerReport {
        network_id: net_id.clone(),
        established: true,
        epoch: 0,
        sub_epoch: 0,
        epoch_start: "definition".into(),
        decided: vec![],
        ripe: BTreeSet::from([res_id.clone()]),
        counts: BTreeMap::new(),
    };
    let ripe_view = PeerView {
        pinned_total: 2,
        reports: vec![ripe_report.clone(), ripe_report],
        caught_up_at_ms: t_done,
        solo: false,
        own_key: a.clone(),
    };
    let _ = chain_decided.advance(&rules, &events_quorum, t_done, &ripe_view);
    assert_eq!(chain_decided.decided.len(), 1);
    assert_eq!(chain_decided.tip_list(), vec![a.clone(), b.clone(), c.clone(), d.clone()]);

    // Provide peer backing matching chain_decided's step 1, then inject a late Reject.
    let backing_report = PeerReport {
        network_id: net_id.clone(),
        established: true,
        epoch: 0,
        sub_epoch: 0,
        epoch_start: "definition".into(),
        decided: vec![StepReport {
            seq: 1,
            resolution_id: res_id.clone(),
            is_final: false,
        }],
        ripe: BTreeSet::new(),
        counts: BTreeMap::new(),
    };
    let peer_view = PeerView {
        pinned_total: 2,
        reports: vec![backing_report.clone(), backing_report],
        caught_up_at_ms: t_done + 1_000,
        solo: false,
        own_key: a.clone(),
    };
    let late_reject_b = CouncilEvent::Vote {
        event_id: "4".repeat(64),
        voter: b.clone(),
        created_at: t_done + 500,
        network: net_id.clone(),
        resolution_id: res_id.clone(),
        choice: CouncilVoteChoice::Reject,
        rev: 2,
        reason: "too late".into(),
    };
    let events_late_reject = vec![prop.clone(), vote_b.clone(), late_reject_b];
    let _ = chain_decided.advance(&rules, &events_late_reject, t_done + 1_000, &peer_view);
    assert_eq!(
        chain_decided.decided.len(),
        1,
        "post-notice late retraction must NOT revert a decided step backed by peers"
    );
    assert!(
        chain_decided.verify_mirrored_chain(&rules, &events_late_reject),
        "valid historical chain where quorum existed simultaneously before late reject must verify"
    );

    // 1c. A proposes (rev=0), A immediately retracts (rev=1) BEFORE B ever votes Approve:
    // the two approvals never stood at the same time.
    let a_retract_early = CouncilEvent::Vote {
        event_id: "5".repeat(64),
        voter: a.clone(),
        created_at: t0 + 1_000,
        network: net_id.clone(),
        resolution_id: res_id.clone(),
        choice: CouncilVoteChoice::Reject,
        rev: 1,
        reason: "retracted before B voted".into(),
    };
    let b_approve_after = CouncilEvent::Vote {
        event_id: "6".repeat(64),
        voter: b.clone(),
        created_at: t0 + 2_000,
        network: net_id.clone(),
        resolution_id: res_id.clone(),
        choice: CouncilVoteChoice::Approve,
        rev: 1,
        reason: String::new(),
    };
    let non_simultaneous_events = vec![prop.clone(), a_retract_early.clone(), b_approve_after];
    // No node that follows the rules decides it: the resolution never has its quorum.
    let mut live = ChainState::new(&rules, true, t0);
    let _ = live.advance(
        &rules,
        &non_simultaneous_events,
        t0 + 3_000,
        &PeerView::alone(t0 + 3_000),
    );
    assert!(
        live.pending.is_empty() && live.decided.is_empty(),
        "sequential non-overlapping approvals never start a notice period"
    );
    // The test of a step that somebody else reports (pinned peers, the chain kept in the
    // database) no longer replays the ballots. A replay could be defeated after the fact: one
    // member signing one more ballot dated back, after a step was final, kept every later node
    // out for good, and the records of a step that passed plus such a ballot are exactly the
    // records below (formal/BsbMeshRules/Council.lean, `no_check_keeps_both_promises`). The test
    // now asks what the records can still tell: did enough members of the list sign an approval
    // of this resolution in time (the proposer by proposing). Both did here.
    assert!(
        chain_decided.verify_mirrored_chain(&rules, &non_simultaneous_events),
        "enough members backed the resolution in time: the records do not refuse the step"
    );
    // With one backer too few they do refuse it.
    assert!(
        !chain_decided.verify_mirrored_chain(&rules, &[prop.clone(), a_retract_early]),
        "a step fewer members backed than the quorum is never borne out"
    );

    // 1d. Tampered mirrored ChainState (forged anchor list in decided step) must be rejected.
    let mut tampered = chain_decided.clone();
    tampered.decided[0] = DecidedStep {
        seq: 1,
        resolution_id: res_id,
        add: vec![d.clone()],
        remove: vec![],
        anchors: vec![d], // forged anchor list!
        rules_version: None,
        decided_at_ms: t_done,
        is_final: true,
    };
    assert!(
        !tampered.verify_mirrored_chain(&rules, &events_quorum),
        "tampered meta.council_chain_json mirror must be rejected"
    );
}

// ---------------------------------------------------------------------------
// 2. Section 3.3: In-Network Rules Upgrade (Propose & Appoint) + Fail-Closed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p0_1_and_sec3_3_in_network_rules_upgrade_propose_and_appoint_fail_closed() {
    let tmp = temp_dir("rules_upgrade");
    let root = tmp.as_path();

    let gen_kp = NodeKeyPair::generate_genesis();
    let a1 = NodeKeyPair::generate();
    let a2 = NodeKeyPair::generate();
    let a3 = NodeKeyPair::generate();
    let net = make_net(Some(&gen_kp), &[&a1, &a2, &a3], 0);

    // --- Path A: Council resolution upgrades active_rules_version to RULES_VERSION + 1 ---
    let cfg_a = make_node_cfg(root, "node_propose", &net);
    a1.save_to_file(&cfg_a.node.node_key_path).unwrap();
    as_creator(&cfg_a);
    let (st_a, url_a, h_a) = spawn_http(cfg_a).await;
    let expected_net_id = st_a.db.network.network_id.clone();

    assert_eq!(st_a.db.active_rules_version(), RULES_VERSION);
    assert!(st_a.db.is_rules_version_supported());

    let now = st_a.now_ms();
    let target_rv = bsb_mesh::network::MAX_SUPPORTED_RULES_VERSION + 1;
    let prop_ev = SignedEvent::build_and_sign(
        &a1,
        EventOrigin::Native,
        EventKind::CouncilPropose,
        serde_json::to_value(CouncilProposePayload {
            network: expected_net_id.clone(),
            epoch: 0,
            sub_epoch: 0,
            add: vec![],
            remove: vec![],
            rules_version: Some(target_rv),
            reason: "upgrade mainnet rules".into(),
            voting_secs: DEFAULT_RESOLUTION_VOTING_SECS,
        })
        .unwrap(),
        now,
        SUBMIT_BITS,
    )
    .unwrap();
    let vote_ev = SignedEvent::build_and_sign(
        &a2,
        EventOrigin::Native,
        EventKind::CouncilVote,
        serde_json::to_value(CouncilVotePayload {
            network: expected_net_id.clone(),
            resolution_id: prop_ev.event_id.clone(),
            choice: CouncilVoteChoice::Approve,
            rev: 1,
            reason: "approved".into(),
        })
        .unwrap(),
        now + 1,
        SUBMIT_BITS,
    )
    .unwrap();
    let stats_a = st_a
        .verify_and_ingest_batch(vec![prop_ev, vote_ev], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(stats_a.accepted, 2);

    // Network ID unchanged; active_rules_version upgraded; unsupported alarm raised; HTTP 503 fail-closed.
    assert_eq!(st_a.db.network.network_id, expected_net_id);
    assert_eq!(st_a.db.active_rules_version(), target_rv);
    assert!(!st_a.db.is_rules_version_supported());

    let chain_a = ChainStore::read_file(&ChainStore::path_for(&st_a.config.node.db_path))
        .unwrap()
        .unwrap();
    assert!(
        chain_a
            .alarms
            .iter()
            .any(|al| al.kind == "unsupported_rules_upgrade"),
        "expected unsupported_rules_upgrade alarm, got {:?}",
        chain_a.alarms
    );

    let http = reqwest::Client::new();
    let ready_resp = http.get(format!("{url_a}/api/ready")).send().await.unwrap();
    assert_eq!(ready_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let ready_body = ready_resp.text().await.unwrap();
    assert!(
        ready_body.contains("outdated"),
        "unexpected /api/ready body: {ready_body}"
    );

    let skip_resp = http
        .get(format!("{url_a}/api/skipSegments?videoID=BV1UpgradeTest1"))
        .send()
        .await
        .unwrap();
    assert_eq!(skip_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // --- Path B: Genesis key appointment activates target_rv directly ---
    let cfg_b = make_node_cfg(root, "node_appoint", &net);
    a1.save_to_file(&cfg_b.node.node_key_path).unwrap();
    as_creator(&cfg_b);
    let (st_b, url_b, h_b) = spawn_http(cfg_b).await;

    let appoint_ev = SignedEvent::build_and_sign(
        &gen_kp,
        EventOrigin::Native,
        EventKind::CouncilAppoint,
        serde_json::to_value(CouncilAppointPayload {
            network: expected_net_id.clone(),
            epoch: 1,
            sub_epoch: 0,
            seq: 0,
            anchors: sorted_keys(&[&a1, &a2, &a3]),
            rules_version: Some(target_rv),
            delegate_keys: vec![],
            delegates_required: 0,
        })
        .unwrap(),
        st_b.now_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    let stats_b = st_b
        .verify_and_ingest_batch(vec![appoint_ev], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(stats_b.accepted, 1);
    assert_eq!(st_b.db.network.network_id, expected_net_id);
    assert_eq!(st_b.db.active_rules_version(), target_rv);
    assert!(!st_b.db.is_rules_version_supported());

    let ready_b = http.get(format!("{url_b}/api/ready")).send().await.unwrap();
    assert_eq!(ready_b.status(), StatusCode::SERVICE_UNAVAILABLE);
    let skip_b = http
        .get(format!("{url_b}/api/skipSegments?videoID=BV1UpgradeTest2"))
        .send()
        .await
        .unwrap();
    assert_eq!(skip_b.status(), StatusCode::SERVICE_UNAVAILABLE);

    h_a.abort();
    let _ = h_a.await;
    h_b.abort();
    let _ = h_b.await;
}

// ---------------------------------------------------------------------------
// 3. P0 #2: `/api/node/*` Mandatory Bearer Auth & CORS Isolation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p0_2_node_api_auth_and_cors_isolation() {
    let tmp = temp_dir("node_api_auth");
    let root = tmp.as_path();

    let a1 = NodeKeyPair::generate();
    let net = make_net(None, &[&a1], 0);
    let cfg = make_node_cfg(root, "n1", &net);
    a1.save_to_file(&cfg.node.node_key_path).unwrap();
    as_creator(&cfg);

    let (state, url, handle) = spawn_http(cfg).await;
    let token = state.effective_local_api_token().to_string();
    assert!(token.len() >= 32, "auto-generated local_api.token should be >= 32 chars");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tok_path = state.config.node.db_path.parent().unwrap().join("local_api.token");
        let mode = std::fs::metadata(&tok_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "auto-generated local_api.token must be 0600");
    }

    let http = reqwest::Client::new();

    // 1. Unauthenticated loopback requests to all 3 /api/node/* endpoints MUST return 401.
    for (ep, body) in [
        ("/api/node/profile", json!({ "name": "MyNode" })),
        (
            "/api/node/submitSegments",
            json!({
                "videoID": "BV1AuthTest001",
                "segments": [{
                    "segment": [10.0, 20.0],
                    "category": "sponsor",
                    "actionType": "skip"
                }]
            }),
        ),
        ("/api/node/vote", json!({ "UUID": "seg-missing", "type": 1 })),
    ] {
        let resp = http
            .post(format!("{url}{ep}"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated {ep} must return 401"
        );
        assert!(
            resp.headers().get("access-control-allow-origin").is_none(),
            "{ep} must NOT emit Access-Control-Allow-Origin"
        );
    }

    // 2. Browser Origin or Sec-Fetch-Site headers MUST return 403 even with a valid Bearer token,
    // and emit NO Access-Control-Allow-Origin header.
    let origin_resp = http
        .post(format!("{url}/api/node/profile"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Origin", "https://evil.example")
        .json(&json!({ "name": "BrowserEvil" }))
        .send()
        .await
        .unwrap();
    assert_eq!(origin_resp.status(), StatusCode::FORBIDDEN);
    assert!(origin_resp.headers().get("access-control-allow-origin").is_none());

    let sfs_resp = http
        .post(format!("{url}/api/node/profile"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Sec-Fetch-Site", "cross-site")
        .json(&json!({ "name": "CrossSiteEvil" }))
        .send()
        .await
        .unwrap();
    assert_eq!(sfs_resp.status(), StatusCode::FORBIDDEN);
    assert!(sfs_resp.headers().get("access-control-allow-origin").is_none());

    // 3. Valid Bearer token without browser headers succeeds.
    let ok_prof = http
        .post(format!("{url}/api/node/profile"))
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "name": "AuthorizedNode" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_prof.status(), StatusCode::OK);

    let ok_sub = http
        .post(format!("{url}/api/node/submitSegments"))
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({
            "videoID": "BV1AuthTest002",
            "segments": [{
                "segment": [15.0, 35.0],
                "category": "sponsor",
                "actionType": "skip"
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_sub.status(), StatusCode::OK);
    let sub_arr: Value = ok_sub.json().await.unwrap();
    let seg_uuid = sub_arr[0]["UUID"].as_str().unwrap().to_string();

    let ok_vote = http
        .post(format!("{url}/api/node/vote"))
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "UUID": seg_uuid, "type": 1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_vote.status(), StatusCode::OK);

    handle.abort();
    let _ = handle.await;
}

// ---------------------------------------------------------------------------
// 4. P0 #3, #4, #5, #6: Multi-Site Segment Hide, Partial Pinning, Control Chars,
//    Orphan DirectPost Votes & Overlap Ranking Hardening
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p0_3_4_5_6_multisite_pinning_control_chars_orphan_votes_and_overlap_ranking() {
    let tmp = temp_dir("p0_3456");
    let root = tmp.as_path();
    let a1 = NodeKeyPair::generate();
    let now = now_unix_ms();

    // --- P0 #3a: TrustAttestPayload Segment hide MUST NOT carry service ---
    let bad_seg_hide = SignedEvent::build_and_sign(
        &a1,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::Segment,
            subject_id: "seg-uuid-123".into(),
            action: TrustAction::Hide,
            category: None,
            service: Some("YouTube".into()),
            reason: "must fail".into(),
            expires_at: None,
            subject_ids: Vec::new(),
        })
        .unwrap(),
        now,
        SUBMIT_BITS,
    );
    assert!(
        bad_seg_hide.is_err(),
        "Segment TrustAttest with service=Some(..) must fail validation"
    );

    // --- P0 #3b: Partial [network.genesis_hashes] rejects unpinned extra genesis sites ---
    let net_pin = make_net(None, &[&a1], 0);
    let mut cfg_pin = make_node_cfg(root, "partial_pin", &net_pin);
    a1.save_to_file(&cfg_pin.node.node_key_path).unwrap();
    as_creator(&cfg_pin);
    let bili_zip = root.join("bili.zip");
    let yt_zip = root.join("yt.zip");
    write_zip(
        &bili_zip,
        &[(
            "sponsorTimes.csv",
            &format!(
                "{SPONSOR_TIMES_HEADER}BV1PinTest001,5.0,15.0,2,0,bili-pin-seg-1,user1,1700000000000,1,sponsor,skip,Bilibili,120,0,0,,101,\n"
            ),
        )],
    );
    write_zip(
        &yt_zip,
        &[(
            "sponsorTimes.csv",
            &format!(
                "{SPONSOR_TIMES_HEADER}dQw4w9WgXcQ,5.0,15.0,2,0,yt-pin-seg-1,user1,1700000000000,1,sponsor,skip,YouTube,120,0,0,,,\n"
            ),
        )],
    );
    let rep_bili = import_database_zip_for_service(
        &cfg_pin.node.db_path,
        &bili_zip,
        None,
        "Bilibili",
    )
    .unwrap();
    let _rep_yt = import_database_zip_for_service(
        &cfg_pin.node.db_path,
        &yt_zip,
        None,
        "YouTube",
    )
    .unwrap();
    // Pin ONLY Bilibili while DB also contains YouTube -> AppState::build must reject!
    cfg_pin
        .network
        .genesis_hashes
        .insert("Bilibili".into(), rep_bili.genesis_hash);
    assert!(
        AppState::build(cfg_pin).is_err(),
        "partial genesis_hashes pinning must reject unpinned YouTube genesis rows in DB"
    );

    // --- P0 #6: Control characters rejected across payloads, profiles, and rollups ---
    assert!(
        SignedEvent::build_and_sign(
            &a1,
            EventOrigin::Native,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                service: "Bilibili".into(),
                video_id: "BV1GoodVideo01".into(),
                cid: String::new(),
                start_ms: 1_000,
                end_ms: 5_000,
                category: "sponsor".into(),
                action_type: "skip".into(),
                video_duration_ms: 60_000,
                description: "bad\0null".into(),
                legacy_user_hash: None,
            })
            .unwrap(),
            now,
            SUBMIT_BITS,
        )
        .is_err(),
        "NUL control character in description must be rejected"
    );
    assert!(
        SignedEvent::build_and_sign(
            &a1,
            EventOrigin::Native,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                service: "Bilibili".into(),
                video_id: "BV1Bad\x07Vid".into(),
                cid: String::new(),
                start_ms: 1_000,
                end_ms: 5_000,
                category: "sponsor".into(),
                action_type: "skip".into(),
                video_duration_ms: 60_000,
                description: String::new(),
                legacy_user_hash: None,
            })
            .unwrap(),
            now,
            SUBMIT_BITS,
        )
        .is_err(),
        "BEL control character in video_id must be rejected"
    );
    assert!(
        SignedEvent::build_and_sign(
            &a1,
            EventOrigin::Native,
            EventKind::CouncilPropose,
            serde_json::to_value(CouncilProposePayload {
                network: "1".repeat(64),
                epoch: 0,
                sub_epoch: 0,
                add: vec!["2".repeat(64)],
                remove: vec![],
                rules_version: None,
                reason: "bad\x07reason".into(),
                voting_secs: DEFAULT_RESOLUTION_VOTING_SECS,
            })
            .unwrap(),
            now,
            SUBMIT_BITS,
        )
        .is_err(),
        "control char in council reason must be rejected"
    );
    assert!(
        normalize_display_name("hello\x07world").is_err(),
        "control char in display name must be rejected"
    );
    let today = unix_ms_to_cst_date(now);
    let bad_rollup = SignedStatsRollup::build_and_sign(
        &a1,
        today,
        1,
        now,
        vec![DailySkipEntry {
            segment_id: "seg\x07bad".into(),
            skips: 1,
        }],
        0,
    );
    assert!(
        bad_rollup.is_err()
            || bad_rollup
                .unwrap()
                .verify_hash_and_structure(100)
                .is_err(),
        "control char in rollup segment_id must be rejected"
    );

    // --- P0 #4 & #5: Orphan DirectPost vote rejection & overlap ranking Sybil immunity ---
    // Multi-anchor network so anonymous crowd votes are capped at +/-0.5 (same as mainnet).
    let a2 = NodeKeyPair::generate();
    let net_live = make_net(None, &[&a1, &a2], 0);
    let cfg_live = make_node_cfg(root, "live_node", &net_live);
    a1.save_to_file(&cfg_live.node.node_key_path).unwrap();
    as_creator(&cfg_live);
    let (state, url, handle) = spawn_http(cfg_live).await;

    // P0 #4: Untrusted DirectPost SegmentVote targeting non-existent segment is declined.
    let rand_voter = NodeKeyPair::generate();
    let orphan_vote = SignedEvent::build_and_sign(
        &rand_voter,
        EventOrigin::Native,
        EventKind::SegmentVote,
        serde_json::to_value(SegmentVotePayload {
            service: "Bilibili".into(),
            target_uuid: "non-existent-segment-uuid-0001".into(),
            rev: 1,
            vote_type: VoteType::Up,
            category: None,
            legacy_user_hash: None,
        })
        .unwrap(),
        state.now_ms(),
        VOTE_BITS,
    )
    .unwrap();
    let orphan_res = state
        .verify_and_ingest_batch(vec![orphan_vote.clone()], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(orphan_res.accepted, 0, "orphan DirectPost SegmentVote must be declined");
    assert!(!state.db.has_event(&orphan_vote.event_id));

    // P0 #5: Sybil crowd votes + lexicographically smaller segment event_id cannot displace
    // an earlier trusted/honest overlapping segment.
    let honest_seg = SignedEvent::build_and_sign(
        &a1,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            service: "Bilibili".into(),
            video_id: "BV1OverlapRank1".into(),
            cid: String::new(),
            start_ms: 10_000,
            end_ms: 30_000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            video_duration_ms: 120_000,
            description: String::new(),
            legacy_user_hash: None,
        })
        .unwrap(),
        state.now_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    let honest_id = honest_seg.event_id.clone();

    let sybil_author = NodeKeyPair::generate();
    // Pick a Sybil event with a lexicographically smaller event_id than honest_seg.
    let mut sybil_seg = None;
    for offset in 1u64..128 {
        let cand = SignedEvent::build_and_sign(
            &sybil_author,
            EventOrigin::Native,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                service: "Bilibili".into(),
                video_id: "BV1OverlapRank1".into(),
                cid: String::new(),
                start_ms: 10_000,
                end_ms: 30_000,
                category: "sponsor".into(),
                action_type: "skip".into(),
                video_duration_ms: 120_000,
                description: format!("try-{offset}"),
                legacy_user_hash: None,
            })
            .unwrap(),
            state.now_ms() + 1_000 + offset,
            SUBMIT_BITS,
        )
        .unwrap();
        if cand.event_id < honest_id {
            sybil_seg = Some(cand);
            break;
        }
    }
    let sybil_seg = sybil_seg.expect("should find a lex-smaller sybil event_id within 128 tries");
    let sybil_id = sybil_seg.event_id.clone();
    assert!(sybil_id < honest_id);

    let mut batch = vec![honest_seg, sybil_seg];
    // 5 anonymous Sybil upvotes on sybil_seg + 5 anonymous downvotes on honest_seg
    for i in 0..5u64 {
        let s = NodeKeyPair::generate();
        batch.push(
            SignedEvent::build_and_sign(
                &s,
                EventOrigin::Native,
                EventKind::SegmentVote,
                serde_json::to_value(SegmentVotePayload {
                    service: "Bilibili".into(),
                    target_uuid: sybil_id.clone(),
                    rev: 1,
                    vote_type: VoteType::Up,
                    category: None,
                    legacy_user_hash: None,
                })
                .unwrap(),
                state.now_ms() + 2_000 + i,
                VOTE_BITS,
            )
            .unwrap(),
        );
        batch.push(
            SignedEvent::build_and_sign(
                &s,
                EventOrigin::Native,
                EventKind::SegmentVote,
                serde_json::to_value(SegmentVotePayload {
                    service: "Bilibili".into(),
                    target_uuid: honest_id.clone(),
                    rev: 1,
                    vote_type: VoteType::Down,
                    category: None,
                    legacy_user_hash: None,
                })
                .unwrap(),
                state.now_ms() + 3_000 + i,
                VOTE_BITS,
            )
            .unwrap(),
        );
    }
    let ingest_res = state
        .verify_and_ingest_batch(batch, IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(ingest_res.accepted, 12);

    let http = reqwest::Client::new();
    let skip_resp = http
        .get(format!("{url}/api/skipSegments?videoID=BV1OverlapRank1"))
        .send()
        .await
        .unwrap();
    assert_eq!(skip_resp.status(), StatusCode::OK);
    let segs: Value = skip_resp.json().await.unwrap();
    let arr = segs.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(
        arr[0]["UUID"].as_str().unwrap(),
        honest_id,
        "Sybil anonymous votes + lex-smaller UUID must NOT displace earlier trusted overlapping segment"
    );

    handle.abort();
    let _ = handle.await;
}

// ---------------------------------------------------------------------------
// 5. P0 #7: Stats/Census `stat_date` Bounds & Demoted Anchor Physical Purge
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p0_7_stats_date_bounds_and_demoted_anchor_physical_purge() {
    let tmp = temp_dir("p0_7_stats");
    let root = tmp.as_path();

    let gen_kp = NodeKeyPair::generate_genesis();
    let a1 = NodeKeyPair::generate();
    let a2 = NodeKeyPair::generate();
    let a2_bridge = NodeKeyPair::generate();
    let net = make_net(Some(&gen_kp), &[&a1, &a2], 0);

    let cfg = make_node_cfg(root, "n1", &net);
    a1.save_to_file(&cfg.node.node_key_path).unwrap();
    as_creator(&cfg);
    let state = AppState::build(cfg).unwrap();
    let now = state.now_ms();
    let today = unix_ms_to_cst_date(now);
    let too_old_date = day_index_to_cst_date(unix_ms_to_cst_day_index(now) - 10);

    // 1. Rollups with stat_date < "2025-01-01" or < cst_day(updated_at) - 7 MUST be rejected.
    let pre_2025_stats = SignedStatsRollup::build_and_sign(
        &a2,
        "2024-12-31".into(),
        1,
        now,
        vec![DailySkipEntry {
            segment_id: "seg-old-1".into(),
            skips: 5,
        }],
        0,
    )
    .unwrap();
    assert!(pre_2025_stats.verify_hash_and_structure(100).is_err());

    let drifted_stats = SignedStatsRollup::build_and_sign(
        &a2,
        too_old_date.clone(),
        1,
        now,
        vec![DailySkipEntry {
            segment_id: "seg-old-2".into(),
            skips: 5,
        }],
        0,
    )
    .unwrap();
    assert!(drifted_stats.verify_hash_and_structure(100).is_err());

    let merge_bad = state
        .verify_and_merge_rollups(vec![pre_2025_stats, drifted_stats])
        .await
        .unwrap();
    assert_eq!(merge_bad.accepted, 0);
    assert_eq!(merge_bad.rejected, 2);

    let pre_2025_census = SignedNodeCensusRollup::build_and_sign(
        &a2,
        "2024-12-31".into(),
        1,
        now,
        vec![NodeCensusEntry {
            node_pubkey: a2.pubkey_hex(),
            bridge_pubkey: a2_bridge.pubkey_hex(),
            suite: a2.suite(),
            version: "0.2.0".into(),
            reachability: NodeReachability::Public,
            public_url: "https://old.example.com".into(),
            last_seen_ms: now,
            bridge_pubkey_b64: String::new(),
            bridge_bind_sig: String::new(),
        }],
        0,
    )
    .unwrap();
    assert!(pre_2025_census.validate_structure_and_hash(100).is_err());

    // 2. Valid stats & census rollups from both a1 and a2 are ingested.
    let r_a1 = SignedStatsRollup::build_and_sign(
        &a1,
        today.clone(),
        1,
        now,
        vec![DailySkipEntry {
            segment_id: "seg-keep-a1".into(),
            skips: 10,
        }],
        0,
    )
    .unwrap();
    let r_a2 = SignedStatsRollup::build_and_sign(
        &a2,
        today.clone(),
        1,
        now,
        vec![DailySkipEntry {
            segment_id: "seg-purge-a2".into(),
            skips: 20,
        }],
        0,
    )
    .unwrap();
    let m_stats = state
        .verify_and_merge_rollups(vec![r_a1, r_a2])
        .await
        .unwrap();
    assert_eq!(m_stats.accepted, 2);

    let net_id = state.db.network.network_id.clone();
    let bind_sig = sign_node_bridge_bind(&a2_bridge, &net_id, &a2.pubkey_hex()).unwrap();
    let c_a1 = SignedNodeCensusRollup::build_and_sign(
        &a1,
        today.clone(),
        1,
        now,
        vec![NodeCensusEntry {
            node_pubkey: a1.pubkey_hex(),
            bridge_pubkey: state.bridge_kp.pubkey_hex(),
            suite: a1.suite(),
            version: "0.2.0".into(),
            reachability: NodeReachability::Public,
            public_url: "https://a1.example.com".into(),
            last_seen_ms: now,
            bridge_pubkey_b64: String::new(),
            bridge_bind_sig: String::new(),
        }],
        0,
    )
    .unwrap();
    let c_a2 = SignedNodeCensusRollup::build_and_sign(
        &a2,
        today,
        1,
        now,
        vec![NodeCensusEntry {
            node_pubkey: a2.pubkey_hex(),
            bridge_pubkey: a2_bridge.pubkey_hex(),
            suite: a2.suite(),
            version: "0.2.0".into(),
            reachability: NodeReachability::Public,
            public_url: "https://a2.example.com".into(),
            last_seen_ms: now,
            bridge_pubkey_b64: a2_bridge.public_key_b64().to_string(),
            bridge_bind_sig: bind_sig,
        }],
        0,
    )
    .unwrap();
    let m_census = state
        .verify_and_merge_node_census_rollups(vec![c_a1, c_a2])
        .await
        .unwrap();
    assert_eq!(m_census.accepted, 2);

    // Confirm a2 rows exist in all 4 tables before demotion.
    let count_for = |pk: String| {
        let db = state.db.reader.clone();
        async move {
            db.with_db(move |conn| {
                let s1: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM stats_rollups WHERE node_pubkey = ?1",
                    &[SqlParam::Text(&pk)],
                    |r| r.get(0),
                )?;
                let s2: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM daily_skip_counters WHERE node_pubkey = ?1",
                    &[SqlParam::Text(&pk)],
                    |r| r.get(0),
                )?;
                let c1: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM node_census_rollups WHERE anchor_pubkey = ?1",
                    &[SqlParam::Text(&pk)],
                    |r| r.get(0),
                )?;
                let c2: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM daily_node_census WHERE anchor_pubkey = ?1",
                    &[SqlParam::Text(&pk)],
                    |r| r.get(0),
                )?;
                Ok((s1, s2, c1, c2))
            })
            .await
            .unwrap()
        }
    };
    assert_eq!(count_for(a2.pubkey_hex()).await, (1, 1, 1, 1));

    // 3. Demote a2 via genesis council.appoint -> read-time policy excludes a2 immediately,
    // and periodic run_maintenance() physically purges a2 rows across all 4 tables!
    let demote_ev = SignedEvent::build_and_sign(
        &gen_kp,
        EventOrigin::Native,
        EventKind::CouncilAppoint,
        serde_json::to_value(CouncilAppointPayload {
            network: net_id,
            epoch: 1,
            sub_epoch: 0,
            seq: 0,
            anchors: vec![a1.pubkey_hex()],
            rules_version: None,
            delegate_keys: vec![],
            delegates_required: 0,
        })
        .unwrap(),
        now + 10,
        SUBMIT_BITS,
    )
    .unwrap();
    let d_res = state
        .verify_and_ingest_batch(vec![demote_ev], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(d_res.accepted, 1);

    let policy_after = state.stats_policy();
    assert!(
        !policy_after.is_node_eligible(&a2.pubkey_hex()),
        "read-time policy MUST immediately exclude demoted anchor"
    );
    assert!(policy_after.is_node_eligible(&a1.pubkey_hex()));

    let maint = state.db.run_maintenance().await.unwrap();
    assert_eq!(
        maint.pruned_non_anchor_rollups, 4,
        "run_maintenance must physically prune demoted anchor rows across all 4 stats/census tables"
    );

    assert_eq!(
        count_for(a2.pubkey_hex()).await,
        (0, 0, 0, 0),
        "demoted anchor rows MUST be physically purged from all 4 stats/census tables"
    );
    assert_eq!(
        count_for(a1.pubkey_hex()).await,
        (1, 1, 1, 1),
        "remaining anchor rows MUST stay intact"
    );
}

// ---------------------------------------------------------------------------
// 6. P0 #8 & #9: Reconcile Resume Cursor, Deferred Future Retry & Signed Announce
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p0_8_9_federation_reconcile_cursor_deferred_future_and_signed_announce() {
    let tmp = temp_dir("p0_89_fed");
    let root = tmp.as_path();

    let a1 = NodeKeyPair::generate();
    let a2 = NodeKeyPair::generate();
    let a3 = NodeKeyPair::generate();
    let net = make_net(None, &[&a1, &a2, &a3], 0);

    let cfg1 = make_node_cfg(root, "n1", &net);
    a1.save_to_file(&cfg1.node.node_key_path).unwrap();
    as_creator(&cfg1);
    let (st1, url1, h1) = spawn_http(cfg1).await;

    let cfg2 = make_node_cfg(root, "n2", &net);
    a2.save_to_file(&cfg2.node.node_key_path).unwrap();
    as_creator(&cfg2);
    let (st2, url2, h2) = spawn_http(cfg2).await;

    // 1. P0 #8a: PeerPull event slightly past MAX_FUTURE_SKEW_MS is stashed and later retried.
    let future_ts = st1.now_ms() + MAX_FUTURE_SKEW_MS + 100_000; // +400s (>300s skew, <24h)
    let future_ev = SignedEvent::build_and_sign(
        &a2,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            service: "Bilibili".into(),
            video_id: "BV1FutureRetry1".into(),
            cid: String::new(),
            start_ms: 5_000,
            end_ms: 15_000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            video_duration_ms: 60_000,
            description: String::new(),
            legacy_user_hash: None,
        })
        .unwrap(),
        future_ts,
        SUBMIT_BITS,
    )
    .unwrap();
    let future_id = future_ev.event_id.clone();

    let r_future = st1
        .verify_and_ingest_batch(vec![future_ev], IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!(r_future.accepted, 0);
    assert!(!st1.db.has_event(&future_id));
    assert_eq!(
        st1.deferred_future_events.lock().unwrap().len(),
        1,
        "PeerPull future event must be stashed in deferred_future_events"
    );

    // Advance local clock past future skew boundary -> retry_due_deferred_future_events ingests it!
    st1.db.advance_clock_ms(150_000);
    let retried = st1.retry_due_deferred_future_events().await;
    assert_eq!(retried, 1);
    assert!(st1.db.has_event(&future_id));
    assert!(st1.deferred_future_events.lock().unwrap().is_empty());

    // 2. P0 #8b: Persistent lexicographic reconcile resume prefix advances & resets cleanly.
    assert_eq!(st1.peers.reconcile_resume_prefix(&url2, "Bilibili"), "");
    st1.peers
        .set_reconcile_resume_prefix(&url2, "Bilibili", "3a".into());
    assert_eq!(st1.peers.reconcile_resume_prefix(&url2, "Bilibili"), "3a");
    st1.peers
        .set_reconcile_resume_prefix(&url2, "Bilibili", String::new());
    assert_eq!(st1.peers.reconcile_resume_prefix(&url2, "Bilibili"), "");

    // 3. P0 #9: Signed & debounced POST /fed/v1/announce.
    let http = reqwest::Client::new();

    // Register n2 as a verified known peer on n1 first (handshake adds peer; fast sync sets node_pubkey).
    assert!(handshake_and_add_peer(&st1, &url2, &a2.pubkey_hex()).await);
    sync_one_peer_fast(&st1, &url2).await.unwrap();

    // Unsigned announce -> 400 BAD_REQUEST.
    let unsigned_resp = http
        .post(format!("{url1}/fed/v1/announce"))
        .json(&json!({
            "node_pubkey": a2.pubkey_hex(),
            "public_url": url2,
            "latest_seq": 1,
            "event_ids": [],
            "timestamp_ms": st1.now_ms(),
            "node_pubkey_b64": "",
            "sig": ""
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unsigned_resp.status(), StatusCode::BAD_REQUEST);

    // Stale (>5 min old) signed announce -> 400 BAD_REQUEST.
    let stale_req = FedAnnounceRequest::build_and_sign(
        &a2,
        url2.clone(),
        1,
        vec![],
        st1.now_ms().saturating_sub(400_000),
    )
    .unwrap();
    let stale_resp = http
        .post(format!("{url1}/fed/v1/announce"))
        .json(&stale_req)
        .send()
        .await
        .unwrap();
    assert_eq!(stale_resp.status(), StatusCode::BAD_REQUEST);

    // Publish an event on n2, then send a fresh signed announce from n2 to n1.
    let ann_ev = SignedEvent::build_and_sign(
        &a2,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            service: "Bilibili".into(),
            video_id: "BV1AnnouncePull1".into(),
            cid: String::new(),
            start_ms: 1_000,
            end_ms: 9_000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            video_duration_ms: 60_000,
            description: String::new(),
            legacy_user_hash: None,
        })
        .unwrap(),
        st2.now_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    let ann_id = ann_ev.event_id.clone();
    st2.verify_and_ingest_batch(vec![ann_ev], IngestSource::DirectPost)
        .await
        .unwrap();

    let fresh_req = FedAnnounceRequest::build_and_sign(
        &a2,
        url2.clone(),
        1,
        vec![ann_id.clone()],
        st1.now_ms(),
    )
    .unwrap();
    let ok_resp = http
        .post(format!("{url1}/fed/v1/announce"))
        .json(&fresh_req)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::ACCEPTED);

    // Wait briefly for the spawned pull task to fetch ann_id from n2.
    for _ in 0..40 {
        if st1.db.has_event(&ann_id) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        st1.db.has_event(&ann_id),
        "valid signed announce from known peer should trigger targeted pull"
    );

    // Immediate repeat announce within 5s debounce window must be throttled by allow_announce_pull.
    assert!(
        !st1.peers.allow_announce_pull(&url2, st1.now_ms(), 5_000),
        "second announce within 5s must be debounced"
    );

    h1.abort();
    let _ = h1.await;
    h2.abort();
    let _ = h2.await;
}

// ---------------------------------------------------------------------------
// 7. P0 #10: Exclusive SQLite `<db_path>.active.lock`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p0_10_sqlite_active_lock_prevents_concurrent_offline_mutator() {
    let tmp = temp_dir("p0_10_lock");
    let root = tmp.as_path();

    let a1 = NodeKeyPair::generate();
    let net = make_net(None, &[&a1], 0);
    let cfg = make_node_cfg(root, "n1", &net);
    let db_path = cfg.node.db_path.clone();
    a1.save_to_file(&cfg.node.node_key_path).unwrap();
    as_creator(&cfg);

    let (state, _url, handle) = spawn_http(cfg).await;

    // While live node holds SQLite open, offline exclusive lock MUST fail with "currently in use".
    let err = acquire_sqlite_active_lock(&db_path)
        .expect_err("active lock must fail while live AppState holds DB open");
    assert!(
        err.to_string().contains("currently in use"),
        "unexpected lock error: {err}"
    );

    // Properly shut down HTTP task (which owns an AppState clone) and drop state.
    handle.abort();
    let _ = handle.await;
    drop(state);

    // After AppState and writer thread shut down cleanly, lock acquisition succeeds.
    let guard = acquire_sqlite_active_lock(&db_path)
        .expect("active lock should succeed once live AppState is dropped");
    drop(guard);
}

// ---------------------------------------------------------------------------
// 8. Section 2 & 3.5: Display Profiles 3-Col PK, Remote Trust Gate & Ban Uncovering
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sec2_profiles_3col_pk_remote_trust_gate_and_ban_uncovering() {
    let tmp = temp_dir("profiles_3col");
    let root = tmp.as_path();

    let a1 = NodeKeyPair::generate();
    let a2 = NodeKeyPair::generate();
    let a3 = NodeKeyPair::generate();
    let net = make_net(None, &[&a1, &a2, &a3], 0);

    let cfg1 = make_node_cfg(root, "n1", &net);
    a1.save_to_file(&cfg1.node.node_key_path).unwrap();
    as_creator(&cfg1);
    let (st1, url1, h1) = spawn_http(cfg1).await;

    let cfg2 = make_node_cfg(root, "n2", &net);
    a2.save_to_file(&cfg2.node.node_key_path).unwrap();
    as_creator(&cfg2);
    let (st2, url2, h2) = spawn_http(cfg2).await;

    // Both anchors vouch for their own bridge keys and sync trust.
    vouch_for_own_bridge(&st1).await.unwrap();
    vouch_for_own_bridge(&st2).await.unwrap();
    sync_one_peer_fast(&st1, &url2).await.unwrap();
    sync_one_peer_fast(&st2, &url1).await.unwrap();

    let priv_uid = "legacy-secret-user-for-3col-pk-test";
    let pub_uid = bsb_public_user_id(priv_uid);
    let http = reqwest::Client::new();

    let pow_bits = st1.profile_pow_bits();

    // 1. Untrusted third-party signer pushing a LegacyUser profile to POST /fed/v1/profiles
    // MUST be rejected even with a valid Lamport proof!
    let rogue_untrusted = NodeKeyPair::generate();
    let untrusted_prof = SignedDisplayProfile::build_and_sign_legacy_user(
        &rogue_untrusted,
        priv_uid,
        "UntrustedHijack",
        10,
        st1.now_ms(),
        pow_bits,
    )
    .unwrap();
    let resp_untrusted = http
        .post(format!("{url1}/fed/v1/profiles"))
        .json(&untrusted_prof)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_untrusted.status(), StatusCode::BAD_REQUEST);
    let body_untrusted: Value = resp_untrusted.json().await.unwrap();
    assert_eq!(body_untrusted["accepted"], 0);

    // 2. Trusted bridge 1 signs rev=1 ("HonestName"); trusted bridge 2 signs rev=256 ("RogueName").
    let honest_prof = SignedDisplayProfile::build_and_sign_legacy_user(
        &st1.bridge_kp,
        priv_uid,
        "HonestName",
        1,
        st1.now_ms(),
        pow_bits,
    )
    .unwrap();
    let rogue_prof = SignedDisplayProfile::build_and_sign_legacy_user(
        &st2.bridge_kp,
        priv_uid,
        "RogueName",
        256,
        st1.now_ms() + 100,
        pow_bits,
    )
    .unwrap();

    let r_push = http
        .post(format!("{url1}/fed/v1/profiles"))
        .json(&json!({ "profiles": [honest_prof, rogue_prof] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_push.status(), StatusCode::OK);
    let push_json: Value = r_push.json().await.unwrap();
    assert_eq!(push_json["accepted"], 2);

    // While both bridges are trusted, rev=256 ("RogueName") wins.
    let before: Value = http
        .get(format!("{url1}/api/getUsername?publicUserID={pub_uid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(before["userName"], "RogueName");

    // 3. 2-of-3 anchors (a1 + a3) ban bridge 2 -> without any re-sync, bridge 1's "HonestName" immediately uncovers!
    let ban_b2_a1 = SignedEvent::build_and_sign(
        &a1,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::Pubkey,
            subject_id: st2.bridge_kp.pubkey_hex(),
            action: TrustAction::Ban,
            category: None,
            service: None,
            reason: "rogue bridge".into(),
            expires_at: None,
            subject_ids: Vec::new(),
        })
        .unwrap(),
        st1.now_ms() + 200,
        SUBMIT_BITS,
    )
    .unwrap();
    let ban_b2_a3 = SignedEvent::build_and_sign(
        &a3,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::Pubkey,
            subject_id: st2.bridge_kp.pubkey_hex(),
            action: TrustAction::Ban,
            category: None,
            service: None,
            reason: "rogue bridge".into(),
            expires_at: None,
            subject_ids: Vec::new(),
        })
        .unwrap(),
        st1.now_ms() + 201,
        SUBMIT_BITS,
    )
    .unwrap();
    let ban_res = st1
        .verify_and_ingest_batch(vec![ban_b2_a1, ban_b2_a3], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(ban_res.accepted, 2);

    let after: Value = http
        .get(format!("{url1}/api/getUsername?publicUserID={pub_uid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        after["userName"], "HonestName",
        "banning rogue bridge must immediately uncover honest bridge's coexisting row"
    );

    h1.abort();
    let _ = h1.await;
    h2.abort();
    let _ = h2.await;
}

// ---------------------------------------------------------------------------
// 9. Section 2 & 3.4: Node Census target_url, bridge_bind_sig, Subnet Caps & Debounce
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sec2_node_census_target_url_bridge_bind_subnet_caps_and_version_debounce() {
    let tmp = temp_dir("census_hardening");
    let root = tmp.as_path();

    let a1 = NodeKeyPair::generate();
    let a2 = NodeKeyPair::generate();
    let victim_node = NodeKeyPair::generate();
    let victim_bridge = NodeKeyPair::generate();
    let attacker_node = NodeKeyPair::generate();
    let net = make_net(None, &[&a1, &a2], 0);

    let cfg = make_node_cfg(root, "n1", &net);
    a1.save_to_file(&cfg.node.node_key_path).unwrap();
    as_creator(&cfg);
    let (state, url, handle) = spawn_http(cfg).await;
    let http = reqwest::Client::new();

    // 1. /fed/v1/info target_url binding rejects mismatched target_url and accepts matching public_url.
    let chal = "0123456789abcdef0123456789abcdef";
    let bad_target = http
        .get(format!(
            "{url}/fed/v1/info?challenge={chal}&target_url=https://evil-proxy.example"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_target.status(), StatusCode::BAD_REQUEST);

    let ok_target = http
        .get(format!("{url}/fed/v1/info"))
        .query(&[("challenge", chal), ("target_url", url.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_target.status(), StatusCode::OK);

    // 2. Forged bridge_bind_sig fails rollup validation; missing bridge_bind_sig cannot steal attribution.
    let now = state.now_ms();
    let today = unix_ms_to_cst_date(now);
    let net_id = state.db.network.network_id.clone();

    let wrong_bind_sig =
        sign_node_bridge_bind(&victim_bridge, &net_id, &victim_node.pubkey_hex()).unwrap();
    // Claim victim_bridge on attacker_node with victim_node's bind sig -> cryptographically invalid!
    let forged_census = SignedNodeCensusRollup::build_and_sign(
        &a2,
        today.clone(),
        1,
        now,
        vec![NodeCensusEntry {
            node_pubkey: attacker_node.pubkey_hex(),
            bridge_pubkey: victim_bridge.pubkey_hex(),
            suite: attacker_node.suite(),
            version: "0.2.0".into(),
            reachability: NodeReachability::Public,
            public_url: "https://attacker.example.com".into(),
            last_seen_ms: now,
            bridge_pubkey_b64: victim_bridge.public_key_b64().to_string(),
            bridge_bind_sig: wrong_bind_sig.clone(),
        }],
        0,
    )
    .unwrap();
    let m_forged = state
        .verify_and_merge_node_census_rollups(vec![forged_census])
        .await
        .unwrap();
    assert_eq!(m_forged.accepted, 0);
    assert_eq!(m_forged.rejected, 1);

    // Validly verified entry for victim_node + unsigned (empty bridge_bind_sig) hijack entry by a2
    // for attacker_node claiming victim_bridge -> query_node_stats must attribute bridge ONLY to victim_node.
    let honest_census = SignedNodeCensusRollup::build_and_sign(
        &a1,
        today.clone(),
        1,
        now,
        vec![NodeCensusEntry {
            node_pubkey: victim_node.pubkey_hex(),
            bridge_pubkey: victim_bridge.pubkey_hex(),
            suite: victim_node.suite(),
            version: "0.2.0".into(),
            reachability: NodeReachability::Public,
            public_url: "https://victim.example.com".into(),
            last_seen_ms: now,
            bridge_pubkey_b64: victim_bridge.public_key_b64().to_string(),
            bridge_bind_sig: wrong_bind_sig,
        }],
        0,
    )
    .unwrap();
    let unsigned_claim_census = SignedNodeCensusRollup::build_and_sign(
        &a2,
        today.clone(),
        2,
        now + 1_000,
        vec![NodeCensusEntry {
            node_pubkey: attacker_node.pubkey_hex(),
            bridge_pubkey: victim_bridge.pubkey_hex(),
            suite: attacker_node.suite(),
            version: "0.2.0".into(),
            reachability: NodeReachability::Public,
            public_url: "https://attacker.example.com".into(),
            last_seen_ms: now + 1_000,
            bridge_pubkey_b64: String::new(),
            bridge_bind_sig: String::new(),
        }],
        0,
    )
    .unwrap();
    let m_ok = state
        .verify_and_merge_node_census_rollups(vec![honest_census, unsigned_claim_census])
        .await
        .unwrap();
    assert_eq!(m_ok.accepted, 2);

    let policy = state.stats_policy();
    let node_stats = state
        .db
        .reader
        .with_db(move |conn| {
            query_node_stats(
                conn,
                &policy,
                now + 2_000,
                7,
                NodeLeaderboardSort::Skips,
                1,
                50,
                String::new(),
                String::new(),
            )
        })
        .await
        .unwrap();
    let attacker_row = node_stats
        .rows
        .iter()
        .find(|r| r.node_pubkey == attacker_node.pubkey_hex())
        .expect("attacker_node row present");
    let victim_row = node_stats
        .rows
        .iter()
        .find(|r| r.node_pubkey == victim_node.pubkey_hex())
        .expect("victim_node row present");
    assert_eq!(
        victim_row.bound_bridges,
        vec![victim_bridge.pubkey_hex()],
        "verified bridge_bind_sig must preserve victim_node's bridge attribution"
    );
    assert!(
        attacker_row.bound_bridges.is_empty(),
        "unverified empty bridge_bind_sig must NOT steal bridge attribution, got {:?}",
        attacker_row.bound_bridges
    );

    // 3. Direct helper assertions: IPv4 /24, IPv6 /48, and registrable domain buckets.
    assert_eq!(
        census_subnet_key_for_ip("203.0.113.1".parse::<IpAddr>().unwrap()),
        "203.0.113.0/24"
    );
    assert_eq!(
        census_subnet_key_for_ip("203.0.113.254".parse::<IpAddr>().unwrap()),
        "203.0.113.0/24"
    );
    assert_eq!(
        census_subnet_key_for_ip("2001:db8:abcd:0001::1".parse::<IpAddr>().unwrap()),
        "2001:db8:abcd::/48"
    );
    assert_eq!(
        census_subnet_key_for_ip("2001:db8:abcd:ffff::9".parse::<IpAddr>().unwrap()),
        "2001:db8:abcd::/48"
    );
    assert_eq!(
        registrable_domain_bucket_for_url("https://a.example.com"),
        Some("dom:example.com".into())
    );
    assert_eq!(
        registrable_domain_bucket_for_url("https://b.other.co.uk"),
        Some("dom:other.co.uk".into())
    );
    assert_eq!(
        registrable_domain_bucket_for_url("http://127.0.0.1:8080"),
        None
    );

    // 4. record_view enforces MAX_VIEWS_PER_SUBNET_PER_DAY = 2_000 across distinct IPs in same /24.
    let view_seg = SignedEvent::build_and_sign(
        &a1,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            service: "Bilibili".into(),
            video_id: "BV1ViewCapTest1".into(),
            cid: String::new(),
            start_ms: 1_000,
            end_ms: 10_000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            video_duration_ms: 120_000,
            description: String::new(),
            legacy_user_hash: None,
        })
        .unwrap(),
        state.now_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    let view_seg_id = view_seg.event_id.clone();
    assert_eq!(
        state
            .verify_and_ingest_batch(vec![view_seg], IngestSource::DirectPost)
            .await
            .unwrap()
            .accepted,
        1
    );

    let mut admitted = 0usize;
    for i in 0..2_000usize {
        let host = (i % 200) + 1;
        let ip = format!("203.0.113.{host}");
        if state.record_view(&ip, &view_seg_id) {
            admitted += 1;
        }
    }
    assert_eq!(admitted, 2_000);
    assert!(
        !state.record_view("203.0.113.250", &view_seg_id),
        "2001st view in same /24 subnet must be rejected"
    );
    assert!(
        state.record_view("198.51.100.1", &view_seg_id),
        "distinct /24 subnet must still be admitted"
    );

    // 5. Metadata-only version flip of an already-witnessed node is debounced (no immediate draft).
    let w_kp = NodeKeyPair::generate();
    let entry_v1 = NodeCensusEntry {
        node_pubkey: w_kp.pubkey_hex(),
        bridge_pubkey: String::new(),
        suite: w_kp.suite(),
        version: "0.2.0".into(),
        reachability: NodeReachability::Public,
        public_url: "https://debounce.example.com".into(),
        last_seen_ms: now,
        bridge_pubkey_b64: String::new(),
        bridge_bind_sig: String::new(),
    };
    let d1 = state
        .db
        .upsert_local_node_witnesses(vec![(today.clone(), entry_v1.clone())], true, 100)
        .await
        .unwrap();
    assert_eq!(d1.len(), 1, "first witness of a node must emit a draft");

    // Flip only version -> should NOT emit a new immediate draft!
    let mut entry_v2 = entry_v1;
    entry_v2.version = "0.2.1-flipped".into();
    entry_v2.last_seen_ms = now + 500;
    let d2 = state
        .db
        .upsert_local_node_witnesses(vec![(today, entry_v2)], true, 100)
        .await
        .unwrap();
    assert!(
        d2.is_empty(),
        "metadata-only version flip must be debounced and not emit an immediate draft"
    );

    handle.abort();
    let _ = handle.await;
}

// ---------------------------------------------------------------------------
// 10. Section 2: CLI Safety Guards (`keygen --force` & `serve` missing key)
// ---------------------------------------------------------------------------

#[test]
fn sec2_cli_guards_keygen_force_and_serve_missing_key() {
    let tmp = temp_dir("cli_guards");
    let root = tmp.as_path();
    let bin = env!("CARGO_BIN_EXE_bsb-mesh");

    // 1. `keygen --out <existing>` refuses overwrite without `--force`, succeeds with `--force`.
    let key_path = root.join("test.key");
    let out1 = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&key_path)
        .output()
        .unwrap();
    assert!(out1.status.success(), "initial keygen failed: {:?}", out1);
    let original_bytes = std::fs::read(&key_path).unwrap();

    let out2 = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&key_path)
        .output()
        .unwrap();
    assert!(
        !out2.status.success(),
        "keygen without --force must refuse overwriting existing key"
    );
    assert_eq!(
        std::fs::read(&key_path).unwrap(),
        original_bytes,
        "failed keygen must leave original key file untouched"
    );

    let out3 = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&key_path)
        .arg("--force")
        .output()
        .unwrap();
    assert!(out3.status.success(), "keygen --force must succeed: {:?}", out3);
    assert_ne!(
        std::fs::read(&key_path).unwrap(),
        original_bytes,
        "keygen --force should write a newly generated key"
    );

    // 2. `serve --config <existing_cfg>` with missing `node.key` MUST exit non-zero WITHOUT
    // silently generating a fresh `node.key`.
    let serve_dir = root.join("serve_guard");
    std::fs::create_dir_all(&serve_dir).unwrap();
    let missing_node_key = serve_dir.join("node.key");
    let missing_bridge_key = serve_dir.join("bridge.key");
    let cfg_path = serve_dir.join("config.toml");

    let mut cfg = Config::default();
    cfg.node.db_path = serve_dir.join("bsb-mesh.db");
    cfg.node.node_key_path = missing_node_key.clone();
    cfg.node.bridge_key_path = missing_bridge_key;
    cfg.network.seed_keys = vec![NodeKeyPair::generate().pubkey_hex()];
    let mut cfg_toml = toml::to_string_pretty(&cfg).unwrap();
    // Ensure plain config file exists on disk.
    if !cfg_toml.ends_with('\n') {
        cfg_toml.push('\n');
    }
    std::fs::write(&cfg_path, cfg_toml).unwrap();

    let serve_out = Command::new(bin)
        .args(["serve", "--config"])
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(
        !serve_out.status.success(),
        "serve with existing config and missing node.key must fail closed"
    );
    assert!(
        !missing_node_key.exists(),
        "serve must NOT auto-generate node.key when config already exists"
    );
}
