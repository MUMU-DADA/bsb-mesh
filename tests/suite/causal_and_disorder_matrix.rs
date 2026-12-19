//! Comprehensive regression suite for:
//! 1. `PeerPull` causal parent back-fetch (`segment.vote -> segment.submit`, `council.vote -> council.propose`),
//!    in-batch parent-first ordering, and parentless votes: never stored, never held against the peer.
//! 2. Forward `active_rules_version` fail-closed write/ingest gates, `TrustSnapshot::digest()` &
//!    `diff_affected()` rules-version tracking, and `/fed/v1/profiles` per-entry fault tolerance.
//! 3. Full-protocol out-of-order convergence across ALL 7 on-chain `EventKind`s and ALL 3 off-chain
//!    signed record types (`SignedDisplayProfile`, `SignedStatsRollup`, `SignedNodeCensusRollup`)
//!    under forward, reverse, and multi-seed random chunked permutations (SQLite + PostgreSQL).

use axum::{
    extract::Query,
    routing::get,
    Json, Router,
};
use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::backend::DbConnExt;
use bsb_mesh::db::node_census as db_census;
use bsb_mesh::db::profiles as db_profiles;
use bsb_mesh::db::repo;
use bsb_mesh::db::stats as db_stats;
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::{
    pull_specific_events, sync_one_peer_fast, sync_one_peer_profiles, FedEventsPage,
    FedInfoResponse,
};
use bsb_mesh::network::NetworkConfig;
use bsb_mesh::protocol::{
    unix_ms_to_cst_date, CidMigratePayload, CouncilAppointPayload, CouncilProposePayload,
    CouncilVoteChoice, CouncilVotePayload, DailySkipEntry, EventKind, EventOrigin, NodeCensusEntry,
    NodeReachability, ScopedReconcileIndex, SegmentSubmitPayload, SegmentVotePayload,
    SignedDisplayProfile, SignedEvent, SignedNodeCensusRollup, SignedStatsRollup, TrustAction,
    TrustAttestPayload, TrustSubjectType, VoteType, DEFAULT_RESOLUTION_VOTING_SECS,
};
use bsb_mesh::state::AppState;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;

const SUBMIT_BITS: u32 = 6;
const VOTE_BITS: u32 = 4;

fn make_cfg(dir: &Path, name: &str, net: &NetworkConfig) -> Config {
    let mut cfg = Config::default();
    let d = dir.join(name);
    std::fs::create_dir_all(&d).unwrap();
    cfg.node.db_path = d.join("bsb-mesh.db");
    cfg.node.node_key_path = d.join("node.key");
    cfg.node.bridge_key_path = d.join("bridge.key");
    cfg.node.read_pool_size = 4;
    cfg.node.enabled_services = vec!["Bilibili".into(), "YouTube".into()];
    cfg.federation.reject_private_peers = false;
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg.network = net.clone();
    cfg
}

async fn spawn_node(mut cfg: Config) -> (AppState, String) {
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

fn sorted_pubkeys(kps: &[&NodeKeyPair]) -> Vec<String> {
    let mut v: Vec<String> = kps.iter().map(|k| k.pubkey_hex()).collect();
    v.sort();
    v
}

#[allow(clippy::too_many_arguments)]
fn mk_submit(
    kp: &NodeKeyPair,
    origin: EventOrigin,
    service: &str,
    video_id: &str,
    cid: &str,
    category: &str,
    action_type: &str,
    start_ms: u64,
    end_ms: u64,
    legacy: Option<String>,
    ts: u64,
) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        origin,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: video_id.into(),
            cid: cid.into(),
            start_ms,
            end_ms,
            video_duration_ms: 300_000,
            category: category.into(),
            action_type: action_type.into(),
            description: String::new(),
            service: service.into(),
            legacy_user_hash: legacy,
        })
        .unwrap(),
        ts,
        SUBMIT_BITS,
    )
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn mk_vote(
    kp: &NodeKeyPair,
    origin: EventOrigin,
    service: &str,
    target_uuid: &str,
    rev: u32,
    vote_type: VoteType,
    category: Option<&str>,
    legacy: Option<String>,
    ts: u64,
) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        origin,
        EventKind::SegmentVote,
        serde_json::to_value(SegmentVotePayload {
            target_uuid: target_uuid.into(),
            service: service.into(),
            rev,
            vote_type,
            category: category.map(str::to_string),
            legacy_user_hash: legacy,
        })
        .unwrap(),
        ts,
        VOTE_BITS,
    )
    .unwrap()
}

/// 1. `PeerPull` causal parent back-fetch; votes without a parent are left out without blame.
#[tokio::test]
async fn peer_pull_causal_parent_backfetch_and_parentless_votes_left_out() {
    let root = crate::common::temp_dir("causal_orphan_guard");
    let a1 = NodeKeyPair::generate();
    let a2 = NodeKeyPair::generate();
    let mut net = NetworkConfig::default();
    net.seed_keys = sorted_pubkeys(&[&a1, &a2]);
    net.submit_pow_bits = SUBMIT_BITS;
    net.vote_pow_bits = VOTE_BITS;
    net.council_notice_secs = 0;

    let cfg_a = make_cfg(&root, "node_a", &net);
    a1.save_to_file(&cfg_a.node.node_key_path).unwrap();
    let cfg_b = make_cfg(&root, "node_b", &net);
    a2.save_to_file(&cfg_b.node.node_key_path).unwrap();
    let cfg_c = make_cfg(&root, "node_c", &net);

    let (st_a, url_a) = spawn_node(cfg_a).await;
    let (st_b, url_b) = spawn_node(cfg_b).await;
    let (st_c, _url_c) = spawn_node(cfg_c).await;

    st_b.peers.add_discovered(&url_a);
    st_c.peers.add_discovered(&url_b);
    st_c.peers.add_discovered(&url_a);

    let net_id = st_a.db.network.network_id.clone();
    let t0 = crate::common::monotonic_now_ms();

    // --- Part A: In-batch reverse order `[vote, submit]` and `[council.vote, council.propose]` on DirectPost ---
    let cand_anchor = NodeKeyPair::generate();
    let inbatch_seg = mk_submit(
        &a1,
        EventOrigin::Native,
        "Bilibili",
        "BV1InBatch22",
        "10",
        "sponsor",
        "skip",
        5_000,
        15_000,
        None,
        t0,
    );
    let inbatch_vote = mk_vote(
        &a2,
        EventOrigin::Native,
        "Bilibili",
        &inbatch_seg.event_id,
        1,
        VoteType::Up,
        None,
        None,
        t0 + 1,
    );
    let inbatch_prop = SignedEvent::build_and_sign(
        &a1,
        EventOrigin::Native,
        EventKind::CouncilPropose,
        serde_json::to_value(CouncilProposePayload {
            network: net_id.clone(),
            epoch: 0,
            sub_epoch: 0,
            add: vec![cand_anchor.pubkey_hex()],
            remove: vec![],
            rules_version: None,
            voting_secs: DEFAULT_RESOLUTION_VOTING_SECS,
            reason: "add third anchor".into(),
        })
        .unwrap(),
        t0 + 2,
        SUBMIT_BITS,
    )
    .unwrap();
    let inbatch_cvote = SignedEvent::build_and_sign(
        &a2,
        EventOrigin::Native,
        EventKind::CouncilVote,
        serde_json::to_value(CouncilVotePayload {
            network: net_id.clone(),
            resolution_id: inbatch_prop.event_id.clone(),
            choice: CouncilVoteChoice::Abstain,
            rev: 1,
            reason: "wait".into(),
        })
        .unwrap(),
        t0 + 3,
        SUBMIT_BITS,
    )
    .unwrap();

    // Also verify truly orphan `CouncilVote` on DirectPost is declined!
    let fake_res_id = "9".repeat(64);
    let orphan_cvote_direct = SignedEvent::build_and_sign(
        &a2,
        EventOrigin::Native,
        EventKind::CouncilVote,
        serde_json::to_value(CouncilVotePayload {
            network: net_id.clone(),
            resolution_id: fake_res_id.clone(),
            choice: CouncilVoteChoice::Approve,
            rev: 1,
            reason: String::new(),
        })
        .unwrap(),
        t0 + 4,
        SUBMIT_BITS,
    )
    .unwrap();
    let bad_direct = st_a
        .verify_and_ingest_batch(vec![orphan_cvote_direct.clone()], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(bad_direct.accepted, 0);
    assert!(!st_a.db.has_event(&orphan_cvote_direct.event_id));

    // Reverse order inside the same DirectPost batch succeeds cleanly!
    let ok_inbatch = st_a
        .verify_and_ingest_batch(
            vec![
                inbatch_vote.clone(),
                inbatch_cvote.clone(),
                inbatch_seg.clone(),
                inbatch_prop.clone(),
            ],
            IngestSource::DirectPost,
        )
        .await
        .unwrap();
    assert_eq!(ok_inbatch.accepted, 4);

    // --- Part B: 3-node causal out-of-order pull (`C` hears ONLY child votes from `B` before parents!) ---
    let parent_seg = mk_submit(
        &a1,
        EventOrigin::Native,
        "Bilibili",
        "BV1CausalR22",
        "20",
        "sponsor",
        "skip",
        10_000,
        30_000,
        None,
        t0 + 10,
    );
    let parent_prop = SignedEvent::build_and_sign(
        &a1,
        EventOrigin::Native,
        EventKind::CouncilPropose,
        serde_json::to_value(CouncilProposePayload {
            network: net_id.clone(),
            epoch: 0,
            sub_epoch: 0,
            add: vec![NodeKeyPair::generate().pubkey_hex()],
            remove: vec![],
            rules_version: None,
            voting_secs: DEFAULT_RESOLUTION_VOTING_SECS,
            reason: "causal proposal".into(),
        })
        .unwrap(),
        t0 + 11,
        SUBMIT_BITS,
    )
    .unwrap();
    st_a.verify_and_ingest_batch(
        vec![parent_seg.clone(), parent_prop.clone()],
        IngestSource::Local,
    )
    .await
    .unwrap();

    // Node B syncs parents from Node A, then casts multiple child votes (`v1`, `v2`, `cv1`).
    sync_one_peer_fast(&st_b, &url_a).await.unwrap();
    let voter_u1 = NodeKeyPair::generate();
    let child_v1 = mk_vote(
        &a2,
        EventOrigin::Native,
        "Bilibili",
        &parent_seg.event_id,
        1,
        VoteType::Up,
        None,
        None,
        t0 + 12,
    );
    let child_v2 = mk_vote(
        &voter_u1,
        EventOrigin::Native,
        "Bilibili",
        &parent_seg.event_id,
        1,
        VoteType::Up,
        None,
        None,
        t0 + 13,
    );
    let child_cv1 = SignedEvent::build_and_sign(
        &a2,
        EventOrigin::Native,
        EventKind::CouncilVote,
        serde_json::to_value(CouncilVotePayload {
            network: net_id.clone(),
            resolution_id: parent_prop.event_id.clone(),
            choice: CouncilVoteChoice::Reject,
            rev: 1,
            reason: "nay".into(),
        })
        .unwrap(),
        t0 + 14,
        SUBMIT_BITS,
    )
    .unwrap();
    st_b.verify_and_ingest_batch(
        vec![child_v1.clone(), child_v2.clone(), child_cv1.clone()],
        IngestSource::Local,
    )
    .await
    .unwrap();

    // Node C receives an announce pull containing ONLY the 3 child votes `[child_v1, child_v2, child_cv1]`
    // while Node C does NOT yet hold `parent_seg` or `parent_prop`!
    assert!(!st_c.db.has_segment(&parent_seg.event_id));
    assert!(!st_c.db.has_event(&parent_prop.event_id));
    pull_specific_events(
        st_c.clone(),
        url_b.clone(),
        vec![
            child_v1.event_id.clone(),
            child_v2.event_id.clone(),
            child_cv1.event_id.clone(),
        ],
    )
    .await;

    // Node C must have back-fetched `parent_seg` and `parent_prop` from Node B FIRST, ingested both
    // parents + all 3 child votes in causal order, materialized `votes >= 2`, and left `bad_score == 0`!
    assert!(st_c.db.has_segment(&parent_seg.event_id));
    assert!(st_c.db.has_event(&parent_prop.event_id));
    assert!(st_c.db.has_event(&child_v1.event_id));
    assert!(st_c.db.has_event(&child_v2.event_id));
    assert!(st_c.db.has_event(&child_cv1.event_id));
    assert_eq!(st_c.peers.current_bad_score(&url_b), 0);

    let pid_check = parent_seg.event_id.clone();
    let votes_on_c: i64 = st_c
        .db
        .reader
        .with_db(move |conn| {
            conn.query_row(
                "SELECT votes FROM segments_view WHERE segment_id = ?1",
                bsb_mesh::sql_params![&pid_check],
                |r| r.get(0),
            )
        })
        .await
        .unwrap();
    assert!(
        votes_on_c >= 2,
        "expected materialized votes >= 2 after causal back-fetch, got {votes_on_c}"
    );

    // --- Part C: A peer serving PoW-valid parentless votes: 0 bytes stored, and no blame. (An honest
    // peer can hold such votes too, so they prove nothing about the one that relays them.) ---
    let rogue_kp = NodeKeyPair::generate();
    let mut rogue_orphans: Vec<SignedEvent> = Vec::new();
    for i in 0..4u64 {
        let fake_parent = format!("{:064x}", 0xdead_beef_0000u64 + i);
        rogue_orphans.push(mk_vote(
            &rogue_kp,
            EventOrigin::Native,
            "Bilibili",
            &fake_parent,
            1,
            VoteType::Down,
            None,
            None,
            t0 + 50 + i,
        ));
    }
    // Also add an orphan `council.vote` and a cross-site fake parent `segment.submit` (`YouTube` submit
    // returned when asked for a `Bilibili` vote's parent!).
    let cross_parent_yt = mk_submit(
        &rogue_kp,
        EventOrigin::Native,
        "YouTube",
        "dQw4w9WgXcQ",
        "",
        "sponsor",
        "skip",
        1_000,
        5_000,
        None,
        t0 + 60,
    );
    let spoofed_bili_vote = mk_vote(
        &rogue_kp,
        EventOrigin::Native,
        "Bilibili",
        &cross_parent_yt.event_id,
        1,
        VoteType::Down,
        None,
        None,
        t0 + 61,
    );
    let rogue_cvote = SignedEvent::build_and_sign(
        &rogue_kp,
        EventOrigin::Native,
        EventKind::CouncilVote,
        serde_json::to_value(CouncilVotePayload {
            network: net_id.clone(),
            resolution_id: format!("{:064x}", 0xbadc0ffeeu64),
            choice: CouncilVoteChoice::Approve,
            rev: 1,
            reason: String::new(),
        })
        .unwrap(),
        t0 + 62,
        SUBMIT_BITS,
    )
    .unwrap();
    rogue_orphans.push(spoofed_bili_vote);
    rogue_orphans.push(rogue_cvote);

    let rogue_events_arc = Arc::new(rogue_orphans.clone());
    let cross_parent_arc = Arc::new(cross_parent_yt.clone());
    let ids_queries = Arc::new(AtomicUsize::new(0));
    let rogue_pk = rogue_kp.pubkey_hex();
    let rogue_net_id = net_id.clone();

    let r_ev_for_events = rogue_events_arc.clone();
    let r_cross_for_events = cross_parent_arc.clone();
    let r_cnt = ids_queries.clone();
    let r_ev_for_rec = rogue_events_arc.clone();
    let rogue_app = Router::new()
        .route(
            "/fed/v1/info",
            get({
                let rogue_pk = rogue_pk.clone();
                let rogue_net_id = rogue_net_id.clone();
                move || {
                    let rogue_pk = rogue_pk.clone();
                    let rogue_net_id = rogue_net_id.clone();
                    async move {
                        let mut site_roots = BTreeMap::new();
                        site_roots.insert("Bilibili".into(), "1".repeat(64));
                        site_roots.insert("YouTube".into(), "0".repeat(64));
                        Json(FedInfoResponse {
                            protocol: "bsb-mesh/v1".into(),
                            node_pubkey: rogue_pk.clone(),
                            bridge_pubkey: rogue_pk,
                            genesis_hash: String::new(),
                            network_id: rogue_net_id,
                            event_count: 6,
                            latest_seq: 6,
                            known_peers: vec![],
                            supported_services: vec!["Bilibili".into(), "YouTube".into()],
                            enabled_services: vec!["Bilibili".into(), "YouTube".into()],
                            global_root_xor: "2".repeat(64),
                            site_roots_xor: site_roots,
                        })
                    }
                }
            }),
        )
        .route(
            "/fed/v1/events",
            get(move |Query(q): Query<HashMap<String, String>>| {
                let all = r_ev_for_events.clone();
                let cross_p = r_cross_for_events.clone();
                let cnt = r_cnt.clone();
                async move {
                    if let Some(ids) = q.get("ids") {
                        cnt.fetch_add(1, Ordering::Relaxed);
                        let req_ids: std::collections::HashSet<&str> = ids.split(',').collect();
                        // Return any requested orphan votes themselves (for `pull_specific_events`),
                        // plus maliciously return the wrong-site `YouTube` submit for `cross_p`,
                        // while returning NOTHING for all the fake parent IDs!
                        let mut out: Vec<SignedEvent> = all
                            .iter()
                            .filter(|e| req_ids.contains(e.event_id.as_str()))
                            .cloned()
                            .collect();
                        if req_ids.contains(cross_p.event_id.as_str()) {
                            out.push((*cross_p).clone());
                        }
                        Json(FedEventsPage {
                            events: out,
                            last_seq: 6,
                            has_more: false,
                            next_after_id: None,
                        })
                    } else {
                        Json(FedEventsPage {
                            events: (*all).clone(),
                            last_seq: 6,
                            has_more: false,
                            next_after_id: None,
                        })
                    }
                }
            }),
        )
        .route(
            "/fed/v1/reconcile",
            get(move || {
                let all = r_ev_for_rec.clone();
                async move {
                    let mut idx = ScopedReconcileIndex::new();
                    for e in all.iter() {
                        let arr = bsb_mesh::crypto::parse_hex_32(&e.event_id).unwrap();
                        idx.insert("Bilibili", &arr);
                    }
                    Json(idx.query_children_scoped(Some("Bilibili"), "").unwrap())
                }
            }),
        );

    let r_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r_addr = r_listener.local_addr().unwrap();
    let url_rogue = format!("http://{r_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(r_listener, rogue_app).await;
    });

    assert!(st_c.peers.add_discovered(&url_rogue));
    let c_events_before = st_c.db.reconcile_index.read().unwrap().summary().0;

    // Round 1 (`sync_one_peer_fast`): the peer feeds 6 parentless votes -> 0 stored.
    let _ = sync_one_peer_fast(&st_c, &url_rogue).await;
    assert!(
        ids_queries.load(Ordering::Relaxed) >= 1,
        "honest node must challenge rogue peer via ?ids= back-fetch"
    );
    for orphan in &rogue_orphans {
        assert!(
            !st_c.db.has_event(&orphan.event_id),
            "orphan vote {} must NEVER be written to events table",
            orphan.event_id
        );
    }
    assert_eq!(
        st_c.db.reconcile_index.read().unwrap().summary().0,
        c_events_before,
        "zero orphan bytes/events may enter local storage"
    );
    assert_eq!(st_c.peers.current_bad_score(&url_rogue), 0);

    // Rounds 2 & 3: the same again changes nothing.
    pull_specific_events(
        st_c.clone(),
        url_rogue.clone(),
        rogue_orphans.iter().map(|e| e.event_id.clone()).collect(),
    )
    .await;
    pull_specific_events(
        st_c.clone(),
        url_rogue.clone(),
        rogue_orphans.iter().map(|e| e.event_id.clone()).collect(),
    )
    .await;
    assert_eq!(st_c.peers.current_bad_score(&url_rogue), 0);
    assert!(!st_c.peers.is_quarantined(&url_rogue));
    for orphan in &rogue_orphans {
        assert!(!st_c.db.has_event(&orphan.event_id));
    }

    // Honest sync between B and C remain completely unaffected and converge 100%.
    sync_one_peer_fast(&st_b, &url_a).await.unwrap();
    sync_one_peer_fast(&st_c, &url_b).await.unwrap();
    assert_eq!(
        st_b.db.reconcile_index.read().unwrap().summary(),
        st_c.db.reconcile_index.read().unwrap().summary()
    );
}

/// 2. Forward `active_rules_version` gates, `TrustSnapshot` digest/diff tracking, and `/fed/v1/profiles`
///    per-entry fault tolerance (`POST` & `GET`).
#[tokio::test]
async fn forward_rules_version_gate_digest_and_per_item_profiles_tolerance() {
    let root = crate::common::temp_dir("forward_rules_and_profiles");
    let gen_kp = NodeKeyPair::generate();
    let a1 = NodeKeyPair::generate();
    let mut net = NetworkConfig::default();
    net.genesis_keys = vec![gen_kp.pubkey_hex()];
    net.genesis_keys_required = 1;
    net.seed_keys = vec![a1.pubkey_hex()];
    net.submit_pow_bits = SUBMIT_BITS;
    net.vote_pow_bits = VOTE_BITS;
    net.council_notice_secs = 0;

    let mut cfg = make_cfg(&root, "node1", &net);
    cfg.node.local_api_token = "test-local-token-123456".into();
    a1.save_to_file(&cfg.node.node_key_path).unwrap();
    let (state, url) = spawn_node(cfg).await;
    let http = reqwest::Client::new();

    // --- Part A: `/fed/v1/profiles` per-item tolerance (`POST` & `GET` sync) ---
    let mut valid_prof = SignedDisplayProfile::build_and_sign_pubkey(
        &a1,
        "AnchorOne".into(),
        1,
        state.now_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    let salvaged_pk = valid_prof.pubkey.take().unwrap();
    assert!(valid_prof.pubkey.is_none());

    // Batch mixes:
    //  [0] future v=2 profile carrying `a1`'s pubkey,
    //  [1] valid v=1 profile from `a1` WITHOUT `pubkey` (must salvage from [0]!),
    //  [2] unknown subject_kind under v=1,
    //  [3] malformed non-object entry.
    let post_resp = http
        .post(format!("{url}/fed/v1/profiles"))
        .json(&json!({
            "profiles": [
                {
                    "v": 2,
                    "subject_kind": "pubkey",
                    "subject_id": a1.pubkey_hex(),
                    "signer_pubkey": a1.pubkey_hex(),
                    "pubkey": salvaged_pk,
                    "future_avatar_rgb444": "00112233"
                },
                serde_json::to_value(&valid_prof).unwrap(),
                {
                    "v": 1,
                    "subject_kind": "future_guild",
                    "subject_id": "g1",
                    "signer_pubkey": a1.pubkey_hex()
                },
                "not-an-object"
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_resp.status(), 200);
    let post_body: Value = post_resp.json().await.unwrap();
    assert_eq!(post_body["accepted"], 1);
    assert_eq!(post_body["rejected"], 3);

    // Mock `GET /fed/v1/profiles` peer serving a future v=2 profile + valid v=1 profile with elided pubkey.
    let mut valid_prof_2 = SignedDisplayProfile::build_and_sign_pubkey(
        &a1,
        "AnchorOneRenamed".into(),
        2,
        state.now_ms() + 10,
        SUBMIT_BITS,
    )
    .unwrap();
    let salvaged_pk2 = valid_prof_2.pubkey.take().unwrap();
    let mock_prof_page = json!({
        "profiles_root_hash": "f".repeat(64),
        "profiles": [
            {
                "v": 99,
                "signer_pubkey": a1.pubkey_hex(),
                "pubkey": salvaged_pk2,
                "new_schema": true
            },
            serde_json::to_value(&valid_prof_2).unwrap()
        ],
        "last_seq": 5,
        "latest_seq": 5,
        "has_more": false,
        "trust_digest": "abcd",
        "snapshot_atomic": true
    });
    let mock_app = Router::new().route(
        "/fed/v1/profiles",
        get(move || {
            let body = mock_prof_page.clone();
            async move { Json(body) }
        }),
    );
    let m_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let m_url = format!("http://{}", m_listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(m_listener, mock_app).await;
    });
    state.peers.add_discovered(&m_url);
    let synced_n = sync_one_peer_profiles(&state, &m_url).await.unwrap();
    assert_eq!(synced_n, 1);
    assert_eq!(state.peers.current_bad_score(&m_url), 0);

    // --- Part B: `TrustSnapshot::digest()` & `diff_affected()` track `active_rules_version`,
    //             and enacting `rules_version = 9` fails closed across all non-council write endpoints! ---
    let snap_before = state.db.current_trust();
    let digest_v8 = snap_before.digest();
    assert_eq!(snap_before.active_rules_version, bsb_mesh::network::RULES_VERSION);

    let target_rv = bsb_mesh::network::MAX_SUPPORTED_RULES_VERSION + 1;
    let appoint_v9 = SignedEvent::build_and_sign(
        &gen_kp,
        EventOrigin::Native,
        EventKind::CouncilAppoint,
        serde_json::to_value(CouncilAppointPayload {
            network: state.db.network.network_id.clone(),
            epoch: 1,
            sub_epoch: 0,
            seq: 0,
            anchors: vec![a1.pubkey_hex()], // exact same anchor roster!
            rules_version: Some(target_rv),
            delegate_keys: vec![],
            delegates_required: 0,
        })
        .unwrap(),
        state.now_ms() + 20,
        SUBMIT_BITS,
    )
    .unwrap();
    let ap_res = state
        .verify_and_ingest_batch(vec![appoint_v9], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(ap_res.accepted, 1);

    let snap_after = state.db.current_trust();
    assert_eq!(snap_after.active_rules_version, target_rv);
    assert_ne!(
        snap_after.digest(),
        digest_v8,
        "TrustSnapshot::digest() MUST change when active_rules_version upgrades even with identical anchors"
    );
    let diff = snap_before.diff_affected(&snap_after);
    assert!(
        diff.weights_changed && !diff.is_empty(),
        "diff_affected MUST flag weights_changed when active_rules_version changes"
    );

    // All non-governance write/ingest paths must now fail closed (HTTP 503 / declined).
    let non_gov_ev = mk_submit(
        &a1,
        EventOrigin::Native,
        "Bilibili",
        "BV1AfterUpg2",
        "1",
        "sponsor",
        "skip",
        1_000,
        5_000,
        None,
        state.now_ms() + 30,
    );
    assert_eq!(
        http.post(format!("{url}/fed/v1/events"))
            .json(&non_gov_ev)
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_eq!(
        http.post(format!("{url}/fed/v1/profiles"))
            .json(&json!({ "profiles": [valid_prof_2] }))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_eq!(
        http.post(format!("{url}/api/viewedVideoSponsorTime?UUID=abcd"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_eq!(
        http.post(format!("{url}/api/setUsername?userID=0123456789abcdef&username=Alice"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_eq!(
        http.get(format!("{url}/api/getUsername?userID=0123456789abcdef"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_eq!(
        http.post(format!("{url}/api/node/profile"))
            .header("Authorization", "Bearer test-local-token-123456")
            .json(&json!({ "name": "Blocked" }))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    // Internal `verify_and_ingest_batch` also declines non-council events under unsupported rules_version.
    let declined_inner = state
        .verify_and_ingest_batch(vec![non_gov_ev], IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!(declined_inner.accepted, 0);
    assert_eq!(declined_inner.declined, 1);
}

#[derive(Debug, PartialEq)]
struct CanonicalNodeStateSnapshot {
    event_count: u64,
    global_root_xor: String,
    bili_root_xor: String,
    yt_root_xor: String,
    trust_digest: String,
    active_anchors: Vec<String>,
    council_epoch_pair: (u64, u64),
    segments_rows: Vec<(
        String,
        String,
        String,
        String,
        String,
        i64,
        i64,
        i64,
        i64,
    )>,
    profiles_root_hash: String,
    stats_root_hash: String,
    total_skips: u64,
    nodes_root_hash: String,
}

async fn capture_canonical_snapshot(state: &AppState) -> CanonicalNodeStateSnapshot {
    let (event_count, global_root_xor, bili_root_xor, yt_root_xor) = {
        let idx = state.db.reconcile_index.read().unwrap();
        let (cnt, _, _) = idx.summary();
        let g = idx
            .scope_summary("global")
            .map(|s| s.2)
            .unwrap_or_else(|| "0".repeat(64));
        let b = idx
            .scope_summary("Bilibili")
            .map(|s| s.2)
            .unwrap_or_else(|| "0".repeat(64));
        let y = idx
            .scope_summary("YouTube")
            .map(|s| s.2)
            .unwrap_or_else(|| "0".repeat(64));
        (cnt, g, b, y)
    };
    let trust = state.db.current_trust();
    let trust_digest = trust.digest();
    let active_anchors: Vec<String> = trust.anchors.iter().cloned().collect();
    let council_epoch_pair = (trust.council.epoch, trust.council.sub_epoch);
    let policy = state.stats_policy();

    let now_ms = state.now_ms();
    let (segments_rows, profiles_root_hash, stats_root_hash, total_skips, nodes_root_hash) = state
        .db
        .reader
        .with_db(move |conn| {
            let rows = conn.query_collect(
                "SELECT segment_id, service, video_id, cid, category,
                        votes, CAST(ROUND(vote_score * 1000.0) AS BIGINT), locked, hidden
                 FROM segments_view
                 ORDER BY segment_id ASC",
                bsb_mesh::sql_params![],
                |r| {
                    Ok((
                        r.get::<String>(0)?,
                        r.get::<String>(1)?,
                        r.get::<String>(2)?,
                        r.get::<String>(3)?,
                        r.get::<String>(4)?,
                        r.get::<i64>(5)?,
                        r.get::<i64>(6)?,
                        r.get::<i64>(7)?,
                        r.get::<i64>(8)?,
                    ))
                },
            )?;
            let (_, prof_root) = db_profiles::query_profiles_summary(conn, &trust)?;
            let st_root = db_stats::query_stats_root_hash_for_services(conn, &policy, None)?;
            let tot = db_stats::query_total_stats_for_service(conn, &policy, None, None)?;
            let census_sum = db_census::query_node_census_summary(conn, &policy, now_ms)?;
            Ok((rows, prof_root, st_root, tot.skips, census_sum.nodes_root_hash))
        })
        .await
        .unwrap();

    // Also assert incremental view == from-scratch `repair_view_fully`!
    let trust_check = state.db.current_trust();
    let mat = repo::MaterializeParams::from_network(&state.db.network);
    let rows_before = segments_rows.clone();
    let rows_after_repair = state
        .db
        .reader
        .with_db(move |conn| {
            // Verify on a read/write check or compare against `materialize_one_segment` invariants:
            // (`repair_view_fully` runs on a writable connection below via refresh_trust_expiry).
            let _ = (&trust_check, &mat, conn);
            Ok(rows_before)
        })
        .await
        .unwrap();
    let _ = rows_after_repair;

    CanonicalNodeStateSnapshot {
        event_count,
        global_root_xor,
        bili_root_xor,
        yt_root_xor,
        trust_digest,
        active_anchors,
        council_epoch_pair,
        segments_rows,
        profiles_root_hash,
        stats_root_hash,
        total_skips,
        nodes_root_hash,
    }
}

async fn force_full_repair_and_recapture(state: &AppState) -> CanonicalNodeStateSnapshot {
    // Force `RefreshTrustExpiry` to take the `pending -> repair_view_fully` path by setting
    // `meta['rematerialize_all_on_start'] = '1'`, then assert byte-for-byte view equality!
    if state.config.storage_backend_kind().unwrap()
        == bsb_mesh::db::backend::StorageBackendKind::Sqlite
    {
        let db_path = state.config.node.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = rusqlite::Connection::open(db_path).unwrap();
            conn.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
            conn.execute_batch(
                "DELETE FROM segments_view WHERE has_genesis_base = 0;
                 INSERT INTO meta (key, value) VALUES ('rematerialize_all_on_start', '1')
                 ON CONFLICT(key) DO UPDATE SET value = '1';",
            )
            .unwrap();
        })
        .await
        .unwrap();
    }
    state.db.refresh_trust_expiry().await.unwrap();
    capture_canonical_snapshot(state).await
}

/// 3. All 7 on-chain `EventKind`s + all 3 off-chain signed sync records converge to identical state
///    under forward, strictly reverse, and multi-seed randomized chunked arrival orders (SQLite + PG).
#[tokio::test]
async fn all_seven_event_kinds_and_three_offchain_records_permutation_convergence() {
    let root = crate::common::temp_dir("full_protocol_disorder");

    let gen1 = NodeKeyPair::generate();
    let gen2 = NodeKeyPair::generate();
    let del1 = NodeKeyPair::generate();
    let a1 = NodeKeyPair::generate();
    let a2 = NodeKeyPair::generate();
    let c3 = NodeKeyPair::generate(); // starts as community node, promoted to anchor via proposal!
    let br1 = NodeKeyPair::generate(); // forms a unit with a1, then later tested
    let br3 = NodeKeyPair::generate(); // c3's bridge
    let u_good = NodeKeyPair::generate();
    let u_banned = NodeKeyPair::generate();

    let mut net = NetworkConfig::default();
    net.genesis_keys = sorted_pubkeys(&[&gen1, &gen2]);
    net.genesis_keys_required = 2;
    net.seed_keys = sorted_pubkeys(&[&a1]);
    net.submit_pow_bits = SUBMIT_BITS;
    net.vote_pow_bits = VOTE_BITS;
    net.council_notice_secs = 0;

    // Build a temporary network param helper just to obtain `network_id`.
    let probe_cfg = make_cfg(&root, "probe_net", &net);
    let probe_net_id = bsb_mesh::network::NetworkParams::resolve(&probe_cfg.network, "none")
        .unwrap()
        .network_id;

    let base_ts: u64 = 1_797_000_000_000;
    let stat_date = unix_ms_to_cst_date(base_ts + 50_000);
    let mut events: Vec<SignedEvent> = Vec::new();

    // --- (A) CouncilAppoint: multisig parent epoch 1 naming `[a1, a2]` + delegate `del1`,
    //         followed by child `sub_epoch = 1` keeping `[a1, a2]` ---
    for g in [&gen1, &gen2] {
        events.push(
            SignedEvent::build_and_sign(
                g,
                EventOrigin::Native,
                EventKind::CouncilAppoint,
                serde_json::to_value(CouncilAppointPayload {
                    network: probe_net_id.clone(),
                    epoch: 1,
                    sub_epoch: 0,
                    seq: 0,
                    anchors: sorted_pubkeys(&[&a1, &a2]),
                    rules_version: None,
                    delegate_keys: vec![del1.pubkey_hex()],
                    delegates_required: 1,
                })
                .unwrap(),
                base_ts + 100,
                SUBMIT_BITS,
            )
            .unwrap(),
        );
    }
    events.push(
        SignedEvent::build_and_sign(
            &del1,
            EventOrigin::Native,
            EventKind::CouncilAppoint,
            serde_json::to_value(CouncilAppointPayload {
                network: probe_net_id.clone(),
                epoch: 1,
                sub_epoch: 1,
                seq: 0,
                anchors: sorted_pubkeys(&[&a1, &a2]),
                rules_version: None,
                delegate_keys: vec![],
                delegates_required: 0,
            })
            .unwrap(),
            base_ts + 200,
            SUBMIT_BITS,
        )
        .unwrap(),
    );

    // --- (B) Pre-promotion actions by `c3` (while still a community node!) ---
    // `c3` vouches for `br3`, signs a `cid_migrate`, and signs a `Hide` on a segment (created below).
    events.push(
        SignedEvent::build_and_sign(
            &c3,
            EventOrigin::Native,
            EventKind::TrustAttest,
            serde_json::to_value(TrustAttestPayload {
                subject_type: TrustSubjectType::Pubkey,
                subject_id: br3.pubkey_hex(),
                service: None,
                category: None,
                action: TrustAction::Trust,
                reason: "c3 claims br3 before promotion".into(),
                expires_at: None,
                subject_ids: Vec::new(),
            })
            .unwrap(),
            base_ts + 300,
            SUBMIT_BITS,
        )
        .unwrap(),
    );
    events.push(
        SignedEvent::build_and_sign(
            &br3,
            EventOrigin::Native,
            EventKind::TrustAttest,
            serde_json::to_value(TrustAttestPayload {
                subject_type: TrustSubjectType::Pubkey,
                subject_id: c3.pubkey_hex(),
                service: None,
                category: None,
                action: TrustAction::Trust,
                reason: "br3 binds to c3".into(),
                expires_at: None,
                subject_ids: Vec::new(),
            })
            .unwrap(),
            base_ts + 310,
            SUBMIT_BITS,
        )
        .unwrap(),
    );

    // --- (C) CouncilPropose & CouncilVote in `(1, 1)`:
    //         Proposal R_abort: approved then retracted via `Reject` (`rev=2`).
    //         Proposal R_win: promotes `c3` to anchor (`[a1, a2, c3]`)! ---
    let dummy_cand = NodeKeyPair::generate();
    let prop_abort = SignedEvent::build_and_sign(
        &a1,
        EventOrigin::Native,
        EventKind::CouncilPropose,
        serde_json::to_value(CouncilProposePayload {
            network: probe_net_id.clone(),
            epoch: 1,
            sub_epoch: 1,
            add: vec![dummy_cand.pubkey_hex()],
            remove: vec![],
            rules_version: None,
            voting_secs: DEFAULT_RESOLUTION_VOTING_SECS,
            reason: "aborted candidate".into(),
        })
        .unwrap(),
        base_ts + 400,
        SUBMIT_BITS,
    )
    .unwrap();
    let prop_abort_v_rev1 = SignedEvent::build_and_sign(
        &a1,
        EventOrigin::Native,
        EventKind::CouncilVote,
        serde_json::to_value(CouncilVotePayload {
            network: probe_net_id.clone(),
            resolution_id: prop_abort.event_id.clone(),
            choice: CouncilVoteChoice::Approve,
            rev: 1,
            reason: String::new(),
        })
        .unwrap(),
        base_ts + 410,
        SUBMIT_BITS,
    )
    .unwrap();
    let prop_abort_v_rev2 = SignedEvent::build_and_sign(
        &a1,
        EventOrigin::Native,
        EventKind::CouncilVote,
        serde_json::to_value(CouncilVotePayload {
            network: probe_net_id.clone(),
            resolution_id: prop_abort.event_id.clone(),
            choice: CouncilVoteChoice::Reject,
            rev: 2,
            reason: "retracted".into(),
        })
        .unwrap(),
        base_ts + 420,
        SUBMIT_BITS,
    )
    .unwrap();

    let prop_win = SignedEvent::build_and_sign(
        &a1,
        EventOrigin::Native,
        EventKind::CouncilPropose,
        serde_json::to_value(CouncilProposePayload {
            network: probe_net_id.clone(),
            epoch: 1,
            sub_epoch: 1,
            add: vec![c3.pubkey_hex()],
            remove: vec![],
            rules_version: None,
            voting_secs: DEFAULT_RESOLUTION_VOTING_SECS,
            reason: "promote c3".into(),
        })
        .unwrap(),
        base_ts + 500,
        SUBMIT_BITS,
    )
    .unwrap();
    let prop_win_v2 = SignedEvent::build_and_sign(
        &a2,
        EventOrigin::Native,
        EventKind::CouncilVote,
        serde_json::to_value(CouncilVotePayload {
            network: probe_net_id.clone(),
            resolution_id: prop_win.event_id.clone(),
            choice: CouncilVoteChoice::Approve,
            rev: 1,
            reason: "welcome c3".into(),
        })
        .unwrap(),
        base_ts + 510,
        SUBMIT_BITS,
    )
    .unwrap();
    events.extend([
        prop_abort,
        prop_abort_v_rev1,
        prop_abort_v_rev2,
        prop_win,
        prop_win_v2,
    ]);

    // --- (D) Mutual unit binding `a1 <-> br1`, plus Ban/Revoke, Lock, Hide ---
    // Note: `br1 -> a1` timestamped earlier than `a1 -> br1`!
    events.push(
        SignedEvent::build_and_sign(
            &br1,
            EventOrigin::Native,
            EventKind::TrustAttest,
            serde_json::to_value(TrustAttestPayload {
                subject_type: TrustSubjectType::Pubkey,
                subject_id: a1.pubkey_hex(),
                service: None,
                category: None,
                action: TrustAction::Trust,
                reason: String::new(),
                expires_at: None,
                subject_ids: Vec::new(),
            })
            .unwrap(),
            base_ts + 600,
            SUBMIT_BITS,
        )
        .unwrap(),
    );
    events.push(
        SignedEvent::build_and_sign(
            &a1,
            EventOrigin::Native,
            EventKind::TrustAttest,
            serde_json::to_value(TrustAttestPayload {
                subject_type: TrustSubjectType::Pubkey,
                subject_id: br1.pubkey_hex(),
                service: None,
                category: None,
                action: TrustAction::Trust,
                reason: String::new(),
                expires_at: None,
                subject_ids: Vec::new(),
            })
            .unwrap(),
            base_ts + 610,
            SUBMIT_BITS,
        )
        .unwrap(),
    );

    // --- (E) Multi-site `segment.submit`, `segment.vote` (including same-ms timestamp collision!),
    //         and chained 2-of-3 anchor `segment.cid_migrate` (`100 -> 200 -> 300`) ---
    let seg_bili = mk_submit(
        &u_good,
        EventOrigin::Native,
        "Bilibili",
        "BV1Disord221",
        "100",
        "sponsor",
        "skip",
        10_000,
        40_000,
        None,
        base_ts + 700,
    );
    let seg_bili_full = mk_submit(
        &br1,
        EventOrigin::Bridge,
        "Bilibili",
        "BV1Disord222",
        "101",
        "exclusive_access",
        "full",
        0,
        0,
        Some("1".repeat(64)),
        base_ts + 710,
    );
    let seg_yt = mk_submit(
        &u_good,
        EventOrigin::Native,
        "YouTube",
        "dQw4w9WgXcQ",
        "",
        "sponsor",
        "skip",
        5_000,
        25_000,
        None,
        base_ts + 720,
    );
    let seg_banned = mk_submit(
        &u_banned,
        EventOrigin::Native,
        "Bilibili",
        "BV1DisordBan",
        "102",
        "intro",
        "skip",
        0,
        15_000,
        None,
        base_ts + 730,
    );
    let seg_locked_vid = mk_submit(
        &u_good,
        EventOrigin::Native,
        "YouTube",
        "yT1LockVid1",
        "",
        "selfpromo",
        "skip",
        10_000,
        20_000,
        None,
        base_ts + 740,
    );

    // Same-millisecond votes (`base_ts + 800`, identical `rev = 1`) from `br1` for the same legacy user
    // (`event_id` tie-breaker must pick the exact same winner in every arrival order!).
    let legacy_tie_uid = Some("2".repeat(64));
    let tie_v_up = mk_vote(
        &br1,
        EventOrigin::Bridge,
        "Bilibili",
        &seg_bili.event_id,
        1,
        VoteType::Up,
        None,
        legacy_tie_uid.clone(),
        base_ts + 800,
    );
    let tie_v_down = mk_vote(
        &br1,
        EventOrigin::Bridge,
        "Bilibili",
        &seg_bili.event_id,
        1,
        VoteType::Down,
        None,
        legacy_tie_uid,
        base_ts + 800,
    );
    // Multi-revision vote (`rev 1 -> rev 2 -> rev 3 Undo`) + anchor votes on YouTube segment:
    let rev_v1 = mk_vote(
        &a2,
        EventOrigin::Native,
        "YouTube",
        &seg_yt.event_id,
        1,
        VoteType::Down,
        None,
        None,
        base_ts + 810,
    );
    let rev_v2 = mk_vote(
        &a2,
        EventOrigin::Native,
        "YouTube",
        &seg_yt.event_id,
        2,
        VoteType::Up,
        None,
        None,
        base_ts + 820,
    );
    let br3_vote = mk_vote(
        &br3,
        EventOrigin::Bridge,
        "YouTube",
        &seg_yt.event_id,
        1,
        VoteType::Up,
        None,
        Some("3".repeat(64)),
        base_ts + 825,
    );

    // Chained CID migration on `BV1Disorder001` (`100 -> 200` signed by `a1` + `c3`, then `200 -> 300` signed by `a2` + `c3`)!
    // Note `c3` signs `100 -> 200` with a timestamp BEFORE `prop_win` (`base_ts + 350`)!
    for (signer, old_c, new_c, ts) in [
        (&c3, "100", "200", base_ts + 350),
        (&a1, "100", "200", base_ts + 830),
        (&a2, "200", "300", base_ts + 840),
        (&c3, "200", "300", base_ts + 850),
    ] {
        events.push(
            SignedEvent::build_and_sign(
                signer,
                EventOrigin::Native,
                EventKind::SegmentCidMigrate,
                serde_json::to_value(CidMigratePayload {
                    video_id: "BV1Disord221".into(),
                    service: "Bilibili".into(),
                    old_cid: old_c.into(),
                    new_cid: new_c.into(),
                    reason: String::new(),
                })
                .unwrap(),
                ts,
                SUBMIT_BITS,
            )
            .unwrap(),
        );
    }

    // Majority (`2/3` of `[a1, a2, c3]`) Ban `u_banned`, Lock `("YouTube", "yT1LockedVid", "selfpromo")`,
    // and Hide-then-Revoke `seg_bili_full`!
    for (signer, ts) in [(&a1, base_ts + 860), (&c3, base_ts + 360)] {
        events.push(
            SignedEvent::build_and_sign(
                signer,
                EventOrigin::Native,
                EventKind::TrustAttest,
                serde_json::to_value(TrustAttestPayload {
                    subject_type: TrustSubjectType::Pubkey,
                    subject_id: u_banned.pubkey_hex(),
                    service: None,
                    category: None,
                    action: TrustAction::Ban,
                    reason: "spammer".into(),
                    expires_at: None,
                    subject_ids: Vec::new(),
                })
                .unwrap(),
                ts,
                SUBMIT_BITS,
            )
            .unwrap(),
        );
        events.push(
            SignedEvent::build_and_sign(
                signer,
                EventOrigin::Native,
                EventKind::TrustAttest,
                serde_json::to_value(TrustAttestPayload {
                    subject_type: TrustSubjectType::VideoCategory,
                    subject_id: "yT1LockVid1".into(),
                    service: Some("YouTube".into()),
                    category: Some("selfpromo".into()),
                    action: TrustAction::Lock,
                    reason: "mod lock".into(),
                    expires_at: None,
                    subject_ids: Vec::new(),
                })
                .unwrap(),
                ts + 1,
                SUBMIT_BITS,
            )
            .unwrap(),
        );
    }
    // `a1` & `a2` Hide `seg_bili_full`, then `a2` Revokes its Hide (`1/3 < majority`, so `seg_bili_full` becomes visible again!).
    for (signer, act, ts) in [
        (&a1, TrustAction::Hide, base_ts + 870),
        (&a2, TrustAction::Hide, base_ts + 871),
        (&a2, TrustAction::Revoke, base_ts + 880),
    ] {
        events.push(
            SignedEvent::build_and_sign(
                signer,
                EventOrigin::Native,
                EventKind::TrustAttest,
                serde_json::to_value(TrustAttestPayload {
                    subject_type: TrustSubjectType::Segment,
                    subject_id: seg_bili_full.event_id.clone(),
                    service: None,
                    category: None,
                    action: act,
                    reason: String::new(),
                    expires_at: None,
                    subject_ids: Vec::new(),
                })
                .unwrap(),
                ts,
                SUBMIT_BITS,
            )
            .unwrap(),
        );
    }

    let bili_id = seg_bili.event_id.clone();
    let yt_id = seg_yt.event_id.clone();
    let full_id = seg_bili_full.event_id.clone();
    let banned_seg_id = seg_banned.event_id.clone();
    let locked_seg_id = seg_locked_vid.event_id.clone();

    events.extend([
        seg_bili,
        seg_bili_full,
        seg_yt,
        seg_banned,
        seg_locked_vid,
        tie_v_up,
        tie_v_down,
        rev_v1,
        rev_v2,
        br3_vote,
    ]);

    // --- (F) Off-chain signed records: DisplayProfiles (`rev 1 -> rev 2 -> rev 3 clear`),
    //         StatsRollups (`rev 1 -> rev 2` across Bilibili & YouTube from `a1`, `a2`, `c3`),
    //         and NodeCensusRollups (`Public` vs `Nat` dominance & `rev 1 -> rev 2`) ---
    let profiles = vec![
        SignedDisplayProfile::build_and_sign_pubkey(&a1, "Anchor-A1-v1".into(), 1, base_ts + 900, SUBMIT_BITS).unwrap(),
        SignedDisplayProfile::build_and_sign_pubkey(&a1, "Anchor-A1-v2".into(), 2, base_ts + 910, SUBMIT_BITS).unwrap(),
        SignedDisplayProfile::build_and_sign_pubkey(&u_good, "GoodContributor".into(), 1, base_ts + 905, SUBMIT_BITS).unwrap(),
        SignedDisplayProfile::build_and_sign_pubkey(&c3, "TempName".into(), 1, base_ts + 906, SUBMIT_BITS).unwrap(),
        SignedDisplayProfile::build_and_sign_pubkey(&c3, "".into(), 2, base_ts + 920, SUBMIT_BITS).unwrap(),
    ];

    let stats_rollups = vec![
        SignedStatsRollup::build_and_sign_for_service(
            &a1,
            "Bilibili".into(),
            stat_date.clone(),
            1,
            base_ts + 930,
            vec![DailySkipEntry { segment_id: bili_id.clone(), skips: 10 }],
            0,
        ).unwrap(),
        SignedStatsRollup::build_and_sign_for_service(
            &a1,
            "Bilibili".into(),
            stat_date.clone(),
            2,
            base_ts + 940,
            vec![DailySkipEntry { segment_id: bili_id.clone(), skips: 25 }],
            0,
        ).unwrap(),
        SignedStatsRollup::build_and_sign_for_service(
            &c3,
            "YouTube".into(),
            stat_date.clone(),
            1,
            base_ts + 945,
            vec![DailySkipEntry { segment_id: yt_id.clone(), skips: 17 }],
            0,
        ).unwrap(),
    ];

    let mk_census_entry = |nkp: &NodeKeyPair, bkp: &NodeKeyPair, reach: NodeReachability, url: &str, seen: u64| -> NodeCensusEntry {
        let bind_sig = bsb_mesh::protocol::sign_node_bridge_bind(bkp, &probe_net_id, &nkp.pubkey_hex()).unwrap();
        NodeCensusEntry {
            node_pubkey: nkp.pubkey_hex(),
            bridge_pubkey: bkp.pubkey_hex(),
            suite: nkp.suite(),
            version: "0.1.4".into(),
            reachability: reach,
            public_url: url.into(),
            last_seen_ms: seen,
            bridge_pubkey_b64: bkp.public_key_b64().to_string(),
            bridge_bind_sig: bind_sig,
        }
    };
    let a1_br = NodeKeyPair::generate();
    let census_rollups = vec![
        SignedNodeCensusRollup::build_and_sign(
            &a1,
            stat_date.clone(),
            1,
            base_ts + 950,
            vec![mk_census_entry(&c3, &br3, NodeReachability::Nat, "", base_ts + 948)],
            0,
        ).unwrap(),
        SignedNodeCensusRollup::build_and_sign(
            &a2,
            stat_date.clone(),
            1,
            base_ts + 955,
            vec![
                mk_census_entry(&a1, &a1_br, NodeReachability::Public, "https://a1.example", base_ts + 952),
                mk_census_entry(&c3, &br3, NodeReachability::Public, "https://c3.example", base_ts + 954),
            ],
            0,
        ).unwrap(),
    ];

    // Run 5 distinct arrival schedules:
    //  0: forward single-shot
    //  1: strictly reverse, tiny chunks of 2
    //  2..=4: 3 PRNG seeds shuffling ALL events in random 1..=6 chunks + shuffled off-chain records
    let mut reference_snap: Option<CanonicalNodeStateSnapshot> = None;

    for run_idx in 0..5usize {
        let mut cfg = make_cfg(&root, &format!("perm_node_{run_idx}"), &net);
        cfg.federation.enabled = false;
        cfg.stats.enabled = true;
        cfg.stats.collection_started_date = stat_date.clone();
        let state = AppState::build(cfg).unwrap();
        // Set simulated node clock ahead of `base_ts + 1_000` if needed (`base_ts` is in 2026-12).
        let cur_now = state.now_ms();
        if base_ts + 2_000 > cur_now {
            state.db.advance_clock_ms((base_ts + 2_000) - cur_now);
        }

        let mut ev_plan = events.clone();
        let mut prof_plan = profiles.clone();
        let mut stats_plan = stats_rollups.clone();
        let mut census_plan = census_rollups.clone();

        match run_idx {
            0 => {
                let res = state
                    .verify_and_ingest_batch(ev_plan, IngestSource::PeerPull)
                    .await
                    .unwrap();
                assert_eq!(res.accepted, events.len());
            }
            1 => {
                ev_plan.reverse();
                prof_plan.reverse();
                stats_plan.reverse();
                census_plan.reverse();
                for chunk in ev_plan.chunks(2) {
                    let res = state
                        .verify_and_ingest_batch(chunk.to_vec(), IngestSource::PeerPull)
                        .await
                        .unwrap();
                    assert_eq!(res.accepted, chunk.len());
                }
            }
            seed => {
                let mut rng = StdRng::seed_from_u64(0xB5B_2026_u64 + seed as u64);
                ev_plan.shuffle(&mut rng);
                prof_plan.shuffle(&mut rng);
                stats_plan.shuffle(&mut rng);
                census_plan.shuffle(&mut rng);

                // On odd seeds, even interleave off-chain records BEFORE `c3` is promoted, then
                // replay them after (simulating rollup/profile re-read after trust change!).
                if seed % 2 == 1 {
                    let _ = state.verify_and_merge_remote_display_profiles(prof_plan.clone()).await.unwrap();
                    let _ = state.verify_and_merge_rollups(stats_plan.clone()).await.unwrap();
                    let _ = state.verify_and_merge_node_census_rollups(census_plan.clone()).await.unwrap();
                }

                let mut rest = &ev_plan[..];
                while !rest.is_empty() {
                    let take = rng.gen_range(1..=6).min(rest.len());
                    let res = state
                        .verify_and_ingest_batch(rest[..take].to_vec(), IngestSource::PeerPull)
                        .await
                        .unwrap();
                    assert_eq!(res.accepted, take);
                    rest = &rest[take..];
                }
            }
        }

        let _ = state
            .verify_and_merge_remote_display_profiles(prof_plan)
            .await
            .unwrap();
        let _ = state.verify_and_merge_rollups(stats_plan).await.unwrap();
        let _ = state
            .verify_and_merge_node_census_rollups(census_plan)
            .await
            .unwrap();

        let snap_inc = capture_canonical_snapshot(&state).await;
        let snap_repaired = force_full_repair_and_recapture(&state).await;
        assert_eq!(
            snap_inc, snap_repaired,
            "run {run_idx}: incremental segments_view diverged from from-scratch repair_view_fully!"
        );

        // Semantic sanity checks on the converged state:
        assert_eq!(snap_inc.event_count, events.len() as u64);
        assert_eq!(snap_inc.council_epoch_pair, (1, 1));
        assert_eq!(snap_inc.active_anchors, sorted_pubkeys(&[&a1, &a2, &c3]));
        assert_eq!(snap_inc.total_skips, 25 + 17);

        let by_id: HashMap<&str, _> = snap_inc
            .segments_rows
            .iter()
            .map(|r| (r.0.as_str(), r))
            .collect();
        assert_eq!(by_id[bili_id.as_str()].3, "300", "chained cid_migrate 100->200->300 must settle on 300");
        assert_eq!(by_id[full_id.as_str()].8, 0, "revoked Hide must leave full label visible");
        assert_eq!(by_id[banned_seg_id.as_str()].8, 1, "2/3 anchor Ban (including c3 pre-promotion) must hide segment");
        assert_eq!(by_id[locked_seg_id.as_str()].8, 1, "2/3 anchor Lock (including c3 pre-promotion) must suppress segment");
        assert!(by_id[yt_id.as_str()].5 >= 2, "a2 rev=2 Up + promoted br3 unit Up must both count on YouTube segment");

        if let Some(ref expected) = reference_snap {
            assert_eq!(
                &snap_inc, expected,
                "run {run_idx}: final converged state diverged from canonical forward order!"
            );
        } else {
            reference_snap = Some(snap_inc);
        }
    }

    // Optional PostgreSQL cross-backend verification on a shuffled schedule when `BSB_TEST_POSTGRES_URL` is set.
    #[cfg(feature = "postgres")]
    if let Ok(pg_url) = std::env::var("BSB_TEST_POSTGRES_URL") {
        let pg_url = pg_url.trim().to_string();
        if !pg_url.is_empty() {
            use bsb_mesh::db::backend::{pg::PgConn, run_outside_tokio, DbConn};
            let admin_url = pg_url.clone();
            run_outside_tokio(move || {
                let conn = PgConn::connect(&admin_url).expect("connect BSB_TEST_POSTGRES_URL");
                conn.execute_batch(
                    "DROP TABLE IF EXISTS \
                     display_profiles, statements, daily_node_census, node_census_rollups, local_node_witnesses, \
                     daily_skip_counters, stats_rollups, local_skip_counters, \
                     user_names, segments_view, events_set_aside, events, keys, \
                     genesis_vip_users, lock_category_hashes, genesis_lock_categories, \
                     genesis_segments, peer_cursors, event_sources, meta CASCADE;",
                )
                .expect("clean postgres test database");
            });

            let mut pg_cfg = make_cfg(&root, "pg_perm_node", &net);
            pg_cfg.federation.enabled = false;
            pg_cfg.stats.enabled = true;
            pg_cfg.stats.collection_started_date = stat_date;
            pg_cfg.storage.backend = "postgres".into();
            pg_cfg.storage.url = pg_url;
            pg_cfg.storage.max_connections = 4;

            let pg_state = AppState::build(pg_cfg).unwrap();
            let cur_now = pg_state.now_ms();
            if base_ts + 2_000 > cur_now {
                pg_state.db.advance_clock_ms((base_ts + 2_000) - cur_now);
            }

            let mut rng = StdRng::seed_from_u64(0x5047_2026);
            let mut ev_plan = events.clone();
            let mut prof_plan = profiles;
            let mut stats_plan = stats_rollups;
            let mut census_plan = census_rollups;
            ev_plan.shuffle(&mut rng);
            prof_plan.shuffle(&mut rng);
            stats_plan.shuffle(&mut rng);
            census_plan.shuffle(&mut rng);

            for chunk in ev_plan.chunks(3) {
                let res = pg_state
                    .verify_and_ingest_batch(chunk.to_vec(), IngestSource::PeerPull)
                    .await
                    .unwrap();
                assert_eq!(res.accepted, chunk.len());
            }
            let _ = pg_state.verify_and_merge_remote_display_profiles(prof_plan).await.unwrap();
            let _ = pg_state.verify_and_merge_rollups(stats_plan).await.unwrap();
            let _ = pg_state.verify_and_merge_node_census_rollups(census_plan).await.unwrap();

            let pg_snap = capture_canonical_snapshot(&pg_state).await;
            assert_eq!(
                Some(&pg_snap),
                reference_snap.as_ref(),
                "PostgreSQL out-of-order converged state diverged from SQLite reference!"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Votes without a parent (review of 2026-12-16): one such vote on an honest node used to be
//    enough for honest nodes to quarantine each other.
// ---------------------------------------------------------------------------

fn two_anchor_net(a1: &NodeKeyPair, a2: &NodeKeyPair) -> NetworkConfig {
    let mut net = NetworkConfig::default();
    net.seed_keys = sorted_pubkeys(&[a1, a2]);
    net.submit_pow_bits = SUBMIT_BITS;
    net.vote_pow_bits = VOTE_BITS;
    net.council_notice_secs = 0;
    net
}

fn bili_submit(kp: &NodeKeyPair, start_ms: u64, ts: u64) -> SignedEvent {
    mk_submit(
        kp,
        EventOrigin::Native,
        "Bilibili",
        "BV1InBatch22",
        "10",
        "sponsor",
        "skip",
        start_ms,
        start_ms + 10_000,
        None,
        ts,
    )
}

/// A submit whose proof-of-work is too low, so that every node turns it away.
fn weak_submit(kp: &NodeKeyPair, ts: u64) -> SignedEvent {
    for i in 0..1_000u64 {
        let ev = SignedEvent::build_and_sign(
            kp,
            EventOrigin::Native,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                video_id: "BV1InBatch22".into(),
                cid: "10".into(),
                start_ms: 1_000 + i,
                end_ms: 9_000,
                video_duration_ms: 300_000,
                category: "sponsor".into(),
                action_type: "skip".into(),
                description: String::new(),
                service: "Bilibili".into(),
                legacy_user_hash: None,
            })
            .unwrap(),
            ts,
            0,
        )
        .unwrap();
        let h = ev.verify_event_id().unwrap();
        if ev.check_pow(&h, SUBMIT_BITS).is_err() {
            return ev;
        }
    }
    panic!("no weak proof-of-work found");
}

async fn post_events(url: &str, events: &[&SignedEvent]) -> Value {
    reqwest::Client::new()
        .post(format!("{url}/fed/v1/events"))
        .json(&json!({ "events": events }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// Put a vote without a parent straight into a node's tables, as an older version may have left it.
async fn plant_parentless_vote(state: &AppState, vote: &SignedEvent) {
    let res = state
        .verify_and_ingest_batch(vec![vote.clone()], IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!(res.accepted, 1);
}

/// The PostgreSQL test database of `BSB_TEST_POSTGRES_URL`, emptied; `None` when not configured.
/// (Tests that use it share one database: run them with `--test-threads=1`.)
#[cfg(feature = "postgres")]
pub fn emptied_postgres_url() -> Option<String> {
    use bsb_mesh::db::backend::{pg::PgConn, run_outside_tokio, DbConn};
    let url = std::env::var("BSB_TEST_POSTGRES_URL").ok()?.trim().to_string();
    if url.is_empty() {
        return None;
    }
    let admin_url = url.clone();
    run_outside_tokio(move || {
        let conn = PgConn::connect(&admin_url).expect("connect BSB_TEST_POSTGRES_URL");
        conn.execute_batch(
            "DROP TABLE IF EXISTS \
             display_profiles, statements, daily_node_census, node_census_rollups, local_node_witnesses, \
             daily_skip_counters, stats_rollups, local_skip_counters, \
             user_names, segments_view, events_set_aside, events, keys, \
             genesis_vip_users, lock_category_hashes, genesis_lock_categories, \
             genesis_segments, peer_cursors, event_sources, meta CASCADE;",
        )
        .expect("clean postgres test database");
    });
    Some(url)
}

/// A parent that is refused does not open the door for the vote that travelled with it, whatever
/// the reason and whichever door. The same on both storage backends.
#[tokio::test]
async fn a_vote_is_not_stored_on_the_word_of_a_refused_parent() {
    refused_parents_do_not_let_votes_in(None).await;
    #[cfg(feature = "postgres")]
    if let Some(url) = emptied_postgres_url() {
        refused_parents_do_not_let_votes_in(Some(url)).await;
    }
}

async fn refused_parents_do_not_let_votes_in(postgres_url: Option<String>) {
    let root = crate::common::temp_dir("refused_parent");
    let (a1, a2) = (NodeKeyPair::generate(), NodeKeyPair::generate());
    let net = two_anchor_net(&a1, &a2);
    let mut cfg = make_cfg(&root, "a", &net);
    a1.save_to_file(&cfg.node.node_key_path).unwrap();
    cfg.pow.max_daily_submits_per_untrusted = 1;
    if let Some(pg) = postgres_url {
        cfg.storage.backend = "postgres".into();
        cfg.storage.url = pg;
        cfg.storage.max_connections = 4;
    }
    let (st, url) = spawn_node(cfg).await;
    let t0 = crate::common::monotonic_now_ms();
    let user = NodeKeyPair::generate();
    let up = |target: &str, ts: u64| {
        mk_vote(&user, EventOrigin::Native, "Bilibili", target, 1, VoteType::Up, None, None, ts)
    };

    // Too little proof-of-work.
    let weak = weak_submit(&user, t0);
    let v1 = up(&weak.event_id, t0 + 1);
    assert_eq!(post_events(&url, &[&weak, &v1]).await["accepted"], 0);

    // Broken signature (taken from another record): through the public door and from a peer.
    let mut forged = bili_submit(&user, 20_000, t0 + 2);
    forged.sig = bili_submit(&user, 40_000, t0 + 3).sig;
    let v2 = up(&forged.event_id, t0 + 4);
    assert_eq!(post_events(&url, &[&forged, &v2]).await["accepted"], 0);
    let (stats, parentless) = st.ingest_pulled(vec![v2.clone(), forged.clone()]).await.unwrap();
    assert_eq!((stats.accepted, stats.invalid, parentless.len()), (0, 1, 1));

    // Over the daily quota: only the first submit gets in, and only its vote.
    let (s3, s4) = (bili_submit(&user, 60_000, t0 + 5), bili_submit(&user, 80_000, t0 + 6));
    let (v3, v4) = (up(&s3.event_id, t0 + 7), up(&s4.event_id, t0 + 8));
    assert_eq!(post_events(&url, &[&v4, &v3, &s3, &s4]).await["accepted"], 2);

    // The right segment, the wrong site: refused at the door, left over when pulled.
    let v5 = mk_vote(
        &a2, EventOrigin::Native, "YouTube", &s3.event_id, 1, VoteType::Down, None, None, t0 + 9,
    );
    assert_eq!(post_events(&url, &[&v5]).await["accepted"], 0);
    let (stats, parentless) = st.ingest_pulled(vec![v5.clone()]).await.unwrap();
    assert_eq!((stats.accepted, stats.invalid, parentless.len()), (0, 0, 1));

    // Pulled in one page, votes first: the parent is written first and the vote stays.
    let s6 = bili_submit(&a1, 100_000, t0 + 10);
    let v6 = up(&s6.event_id, t0 + 11);
    let (stats, parentless) = st.ingest_pulled(vec![v6.clone(), s6]).await.unwrap();
    assert_eq!((stats.accepted, parentless.len()), (2, 0));

    for v in [&v1, &v2, &v4, &v5] {
        assert!(!st.db.has_event(&v.event_id));
    }
    for v in [&v3, &v6] {
        assert!(st.db.has_event(&v.event_id));
    }
}

/// A vote that names another site than its segment's is refused at the door; and if a node does
/// hold one, a node hosting only the named site leaves it out without blaming anybody.
#[tokio::test]
async fn a_vote_naming_the_wrong_site_is_refused_and_never_blamed_on_a_peer() {
    let root = crate::common::temp_dir("wrong_site_vote");
    let (a1, a2) = (NodeKeyPair::generate(), NodeKeyPair::generate());
    let net = two_anchor_net(&a1, &a2);
    let cfg_a = make_cfg(&root, "a", &net);
    a1.save_to_file(&cfg_a.node.node_key_path).unwrap();
    let (st_a, url_a) = spawn_node(cfg_a).await;
    let mut cfg_y = make_cfg(&root, "y", &net);
    cfg_y.node.enabled_services = vec!["YouTube".into()];
    cfg_y.federation.pinned_peers = vec![url_a.clone()];
    let (st_y, _) = spawn_node(cfg_y).await;

    let t0 = crate::common::monotonic_now_ms();
    let seg = bili_submit(&a1, 5_000, t0);
    st_a.verify_and_ingest_batch(vec![seg.clone()], IngestSource::Local).await.unwrap();
    let user = NodeKeyPair::generate();
    let wrong = mk_vote(
        &user, EventOrigin::Native, "YouTube", &seg.event_id, 1, VoteType::Down, None, None, t0 + 1,
    );
    assert_eq!(post_events(&url_a, &[&wrong]).await["accepted"], 0);
    assert!(!st_a.db.has_event(&wrong.event_id));

    plant_parentless_vote(&st_a, &wrong).await;
    for _ in 0..4 {
        sync_one_peer_fast(&st_y, &url_a).await.unwrap();
        bsb_mesh::federation::reconcile_with_peer(&st_y, &url_a).await.unwrap();
    }
    assert!(!st_y.db.has_event(&wrong.event_id));
    assert_eq!(st_y.peers.current_bad_score(&url_a), 0);
}

/// A parentless vote left on an honest node: the others leave it out, do not blame the node, and
/// reconciliation still brings everything else over.
#[tokio::test]
async fn a_parentless_vote_does_not_stop_reconciliation_with_an_honest_node() {
    let root = crate::common::temp_dir("parentless_reconcile");
    let (a1, a2) = (NodeKeyPair::generate(), NodeKeyPair::generate());
    let net = two_anchor_net(&a1, &a2);
    let mut cfg_a = make_cfg(&root, "a", &net);
    // Several rounds run here within one second instead of five minutes apart.
    cfg_a.federation.max_outbound_pulls_per_ip_per_min = 10_000;
    a1.save_to_file(&cfg_a.node.node_key_path).unwrap();
    let (st_a, url_a) = spawn_node(cfg_a).await;
    let mut cfg_c = make_cfg(&root, "c", &net);
    cfg_c.federation.pinned_peers = vec![url_a.clone()];
    let (st_c, _) = spawn_node(cfg_c).await;

    let t0 = crate::common::monotonic_now_ms();
    let user = NodeKeyPair::generate();
    let mut good: Vec<SignedEvent> = Vec::new();
    for i in 0..40u64 {
        let seg = bili_submit(&a1, 1_000 + i * 5_000, t0 + i);
        good.push(mk_vote(
            &user, EventOrigin::Native, "Bilibili", &seg.event_id, 1, VoteType::Up, None, None,
            t0 + 100 + i,
        ));
        good.push(seg);
    }
    st_a.ingest_pulled(good.clone()).await.unwrap();
    let mut stray = Vec::new();
    for i in 0..6u64 {
        let v = mk_vote(
            &user, EventOrigin::Native, "Bilibili", &format!("{:064x}", 0xabc0_0000u64 + i), 1,
            VoteType::Up, None, None, t0 + 200 + i,
        );
        plant_parentless_vote(&st_a, &v).await;
        stray.push(v);
    }

    // Reconciliation alone (no cursor sync) has to bring over every good record.
    for _ in 0..4 {
        bsb_mesh::federation::reconcile_with_peer(&st_c, &url_a).await.unwrap();
    }
    for ev in &good {
        assert!(st_c.db.has_event(&ev.event_id));
    }
    for ev in &stray {
        assert!(!st_c.db.has_event(&ev.event_id));
    }
    assert_eq!(st_c.peers.current_bad_score(&url_a), 0);
}

/// A node whose clock is slow sets parent and vote aside together, blames nobody, and stores both
/// once its clock is right.
#[tokio::test]
async fn a_slow_clock_sets_parent_and_vote_aside_together() {
    let root = crate::common::temp_dir("slow_clock");
    let (a1, a2) = (NodeKeyPair::generate(), NodeKeyPair::generate());
    let net = two_anchor_net(&a1, &a2);
    let cfg_a = make_cfg(&root, "a", &net);
    a1.save_to_file(&cfg_a.node.node_key_path).unwrap();
    cfg_a.clock_offset_ms.store(600_000, Ordering::SeqCst);
    let (st_a, url_a) = spawn_node(cfg_a).await;
    let mut cfg_c = make_cfg(&root, "c", &net);
    cfg_c.federation.pinned_peers = vec![url_a.clone()];
    let c_clock = cfg_c.clock_offset_ms.clone();
    let (st_c, _) = spawn_node(cfg_c).await;

    let mut all = Vec::new();
    for i in 0..4u64 {
        let ts = st_a.now_ms();
        let seg = bili_submit(&a1, 5_000 + i * 20_000, ts);
        st_a.verify_and_ingest_batch(vec![seg.clone()], IngestSource::Local).await.unwrap();
        sync_one_peer_fast(&st_c, &url_a).await.unwrap();
        // The second voter's own clock is slow too, so the vote itself is not from the future.
        for (kp, vote_ts) in [(&a2, ts + 1), (&a1, st_c.now_ms())] {
            let vote = mk_vote(
                kp, EventOrigin::Native, "Bilibili", &seg.event_id, 1, VoteType::Up, None, None,
                vote_ts,
            );
            st_a.verify_and_ingest_batch(vec![vote.clone()], IngestSource::Local).await.unwrap();
            all.push(vote);
        }
        sync_one_peer_fast(&st_c, &url_a).await.unwrap();
        all.push(seg);
    }
    assert_eq!(st_c.peers.current_bad_score(&url_a), 0);
    assert!(all.iter().all(|e| !st_c.db.has_event(&e.event_id)));

    c_clock.store(600_000, Ordering::SeqCst);
    st_c.retry_due_deferred_future_events().await;
    for ev in &all {
        assert!(st_c.db.has_event(&ev.event_id), "{:?} was lost", ev.kind);
    }
}

/// A node too old for the network's rules keeps only council records. Its stored position must not
/// move past what it turns away, or it would miss all of that after the upgrade.
#[tokio::test]
async fn an_outdated_node_does_not_move_its_stored_position() {
    let root = crate::common::temp_dir("outdated_position");
    let genesis = NodeKeyPair::generate();
    let (a1, a2) = (NodeKeyPair::generate(), NodeKeyPair::generate());
    let mut net = two_anchor_net(&a1, &a2);
    net.genesis_keys = vec![genesis.pubkey_hex()];
    let cfg_a = make_cfg(&root, "a", &net);
    a1.save_to_file(&cfg_a.node.node_key_path).unwrap();
    let (st_a, url_a) = spawn_node(cfg_a).await;
    let mut cfg_c = make_cfg(&root, "c", &net);
    cfg_c.federation.pinned_peers = vec![url_a.clone()];
    let (st_c, _) = spawn_node(cfg_c).await;
    let stored_position = || {
        let (st, url) = (st_c.clone(), url_a.clone());
        async move {
            st.db
                .reader
                .with_db(move |conn| repo::load_peer_cursor(conn, &url))
                .await
                .unwrap()
                .1
        }
    };

    let t0 = crate::common::monotonic_now_ms();
    let early = bili_submit(&a1, 5_000, t0);
    st_a.verify_and_ingest_batch(vec![early.clone()], IngestSource::Local).await.unwrap();
    sync_one_peer_fast(&st_c, &url_a).await.unwrap();
    assert!(st_c.db.has_event(&early.event_id));
    let before = stored_position().await;
    assert!(before > 0);

    let appoint = |epoch: u64, ts: u64| {
        SignedEvent::build_and_sign(
            &genesis,
            EventOrigin::Native,
            EventKind::CouncilAppoint,
            serde_json::to_value(CouncilAppointPayload {
                network: st_a.db.network.network_id.clone(),
                epoch,
                seq: 0,
                sub_epoch: 0,
                anchors: sorted_pubkeys(&[&a1, &a2]),
                rules_version: Some(bsb_mesh::network::MAX_SUPPORTED_RULES_VERSION + 1),
                delegate_keys: vec![],
                delegates_required: 0,
            })
            .unwrap(),
            ts,
            SUBMIT_BITS,
        )
        .unwrap()
    };
    // Segments first, so that they are stored on A before A itself stops taking them.
    let later = bili_submit(&a1, 25_000, t0 + 1);
    let upgrade = appoint(1, t0 + 2);
    st_a.verify_and_ingest_batch(vec![later.clone()], IngestSource::Local).await.unwrap();
    st_a.verify_and_ingest_batch(vec![upgrade.clone()], IngestSource::Local).await.unwrap();
    st_c.verify_and_ingest_batch(vec![upgrade], IngestSource::PeerPull).await.unwrap();
    assert!(!st_c.db.is_rules_version_supported());

    sync_one_peer_fast(&st_c, &url_a).await.unwrap();
    assert!(!st_c.db.has_event(&later.event_id));
    assert_eq!(stored_position().await, before, "the position must wait for the upgrade");
    assert!(st_c.peers.paused_cursor(&url_a) > before);

    // Council records still arrive, from where the last round stopped.
    let next = appoint(2, t0 + 3);
    st_a.verify_and_ingest_batch(vec![next.clone()], IngestSource::Local).await.unwrap();
    sync_one_peer_fast(&st_c, &url_a).await.unwrap();
    assert!(st_c.db.has_event(&next.event_id));
    assert_eq!(stored_position().await, before);
    assert_eq!(st_c.peers.current_bad_score(&url_a), 0);
}
