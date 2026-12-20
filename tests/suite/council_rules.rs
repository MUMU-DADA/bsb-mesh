//! Rule set 7 end-to-end tests: independent council resolutions (`council.propose` +
//! `council.vote`), custom voting windows & expiration (`missed` vs `reject` vs `abstain`
//! participation statistics), mid-notice retraction, post-finalization vote-flip resilience,
//! pinned-peer catch-up, and real CLI `bsb-mesh council` commands.

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::council::{ChainState, ChainStore, PeerReport};
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::sync_one_peer_fast;
use bsb_mesh::network::NetworkConfig;
use bsb_mesh::protocol::{
    now_unix_ms, CouncilAppointPayload, CouncilProposePayload, CouncilVoteChoice,
    CouncilVotePayload, EventKind, EventOrigin, SegmentSubmitPayload, SignedEvent, TrustAction,
    TrustAttestPayload, TrustSubjectType, DEFAULT_RESOLUTION_VOTING_SECS,
};
use bsb_mesh::state::AppState;
use serde_json::Value;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;

fn temp_dir(tag: &str) -> crate::common::TempDir {
    crate::common::temp_dir(&format!("council_{tag}"))
}

fn clock_now(clock: &AtomicU64) -> u64 {
    now_unix_ms().saturating_add(clock.load(Ordering::Relaxed))
}

async fn advance_clock(clock: &AtomicU64, ms: u64) {
    clock.fetch_add(ms, Ordering::SeqCst);
    tokio::task::yield_now().await;
}

fn network(genesis: &NodeKeyPair, seeds: &[&NodeKeyPair], notice_secs: u64) -> NetworkConfig {
    NetworkConfig {
        genesis_keys: vec![genesis.pubkey_hex()],
        seed_keys: seeds.iter().map(|k| k.pubkey_hex()).collect(),
        submit_pow_bits: SUBMIT_BITS,
        vote_pow_bits: VOTE_BITS,
        council_notice_secs: notice_secs,
        ..NetworkConfig::default()
    }
}

fn node_cfg(dir: &Path, name: &str, net: &NetworkConfig) -> Config {
    let mut cfg = Config::default();
    let d = dir.join(name);
    std::fs::create_dir_all(&d).unwrap();
    cfg.node.db_path = d.join("bsb-mesh.db");
    cfg.node.node_key_path = d.join("node.key");
    cfg.node.bridge_key_path = d.join("bridge.key");
    cfg.node.read_pool_size = 4;
    cfg.federation.reject_private_peers = false;
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg.network = net.clone();
    cfg
}

fn as_creator(cfg: &Config) {
    let definition = bsb_mesh::network::NetworkParams::definition_id_of(&cfg.network).unwrap();
    ChainStore::write_file(&ChainStore::path_for(&cfg.node.db_path), &ChainState::of_a_creator(&definition)).unwrap();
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
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    (state, url)
}

fn keys_of(list: &[&NodeKeyPair]) -> Vec<String> {
    let mut v: Vec<String> = list.iter().map(|k| k.pubkey_hex()).collect();
    v.sort();
    v
}

fn propose_at(
    kp: &NodeKeyPair,
    network: &str,
    epoch: u64,
    add: &[&NodeKeyPair],
    remove: &[&NodeKeyPair],
    reason: &str,
    voting_secs: u64,
    created_at: u64,
) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::CouncilPropose,
        serde_json::to_value(CouncilProposePayload {
            network: network.into(),
            epoch,
            sub_epoch: 0,
            add: keys_of(add),
            remove: keys_of(remove),
            rules_version: None,
            reason: reason.into(),
            voting_secs,
        })
        .unwrap(),
        created_at,
        SUBMIT_BITS,
    )
    .unwrap()
}

fn vote_at(
    kp: &NodeKeyPair,
    network: &str,
    resolution_id: &str,
    choice: CouncilVoteChoice,
    rev: u32,
    reason: &str,
    created_at: u64,
) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::CouncilVote,
        serde_json::to_value(CouncilVotePayload {
            network: network.into(),
            resolution_id: resolution_id.into(),
            choice,
            rev,
            reason: reason.into(),
        })
        .unwrap(),
        created_at,
        VOTE_BITS,
    )
    .unwrap()
}

fn appoint_at(
    genesis: &NodeKeyPair,
    network: &str,
    epoch: u64,
    anchors: &[&NodeKeyPair],
    created_at: u64,
) -> SignedEvent {
    SignedEvent::build_and_sign(
        genesis,
        EventOrigin::Native,
        EventKind::CouncilAppoint,
        serde_json::to_value(CouncilAppointPayload {
            network: network.into(),
            epoch,
            sub_epoch: 0,
            seq: 0,
            anchors: keys_of(anchors),
            rules_version: None,
            delegate_keys: vec![],
            delegates_required: 0,
        })
        .unwrap(),
        created_at,
        SUBMIT_BITS,
    )
    .unwrap()
}

fn submit(kp: &NodeKeyPair, video: &str) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: video.into(),
            cid: "1".into(),
            start_ms: 1000,
            end_ms: 5000,
            video_duration_ms: 60_000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            description: String::new(),
            service: "Bilibili".into(),
            legacy_user_hash: None,
        })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap()
}

fn hide(kp: &NodeKeyPair, segment: &str) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::Segment,
            subject_id: segment.into(),
            action: TrustAction::Hide,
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
    .unwrap()
}

async fn ingest(state: &AppState, events: Vec<SignedEvent>) {
    let out = state.verify_and_ingest_batch(events, IngestSource::PeerPull).await.unwrap();
    assert_eq!(out.rejected, 0, "unexpected rejections: {:?}", out.errors);
}

async fn tick(state: &AppState) {
    state.db.refresh_trust_expiry().await.unwrap();
}

fn anchors(state: &AppState) -> Vec<String> {
    let mut v: Vec<String> = state.db.current_trust().anchors.iter().cloned().collect();
    v.sort();
    v
}

fn chain(state: &AppState) -> ChainState {
    state.db.membership.chain.chain()
}

async fn get(url: &str) -> (u16, String) {
    let resp = reqwest::get(url).await.unwrap();
    (resp.status().as_u16(), resp.text().await.unwrap())
}

async fn get_json(url: &str) -> Value {
    reqwest::get(url).await.unwrap().json().await.unwrap()
}

async fn served(url: &str, video: &str) -> usize {
    let (status, body) = get(&format!("{url}/api/skipSegments?videoID={video}")).await;
    if status == 404 {
        return 0;
    }
    assert_eq!(status, 200, "unexpected {status}: {body}");
    serde_json::from_str::<Vec<Value>>(&body).unwrap().len()
}

/// 1. Without a notice period, independent resolutions converge identically in any arrival order.
#[tokio::test]
async fn without_a_notice_period_independent_resolutions_converge_in_any_order() {
    let root = temp_dir("immediate");
    let g = NodeKeyPair::generate_genesis();
    let (m1, m2, m3, m4) = (
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
    );
    let net = network(&g, &[&m1, &m2, &m3], 0);
    let (a, url_a) = spawn(node_cfg(&root, "a", &net)).await;
    let (b, url_b) = spawn(node_cfg(&root, "b", &net)).await;
    let net_id = a.db.network.network_id.clone();

    let seg = submit(&m4, "BVcouncil1");
    let hide_by_m4 = hide(&m4, &seg.event_id);
    let hide_by_m1 = hide(&m1, &seg.event_id);
    let hide_by_m2 = hide(&m2, &seg.event_id);

    let now = now_unix_ms();
    // Resolution 1: add m4 (approved by m1, m2, m3 -> 3/3 > 2/3)
    let r1 = propose_at(&m1, &net_id, 0, &[&m4], &[], "admit m4", DEFAULT_RESOLUTION_VOTING_SECS, now - 10_000);
    let r1_v2 = vote_at(&m2, &net_id, &r1.event_id, CouncilVoteChoice::Approve, 1, "ok", now - 9_000);
    let r1_v3 = vote_at(&m3, &net_id, &r1.event_id, CouncilVoteChoice::Approve, 1, "ok", now - 8_000);
    // Resolution 2: remove m3 (approved by m1, m2, m4 -> 3/4 > 2/3 once m4 joins!)
    let r2 = propose_at(&m1, &net_id, 0, &[], &[&m3], "remove m3", DEFAULT_RESOLUTION_VOTING_SECS, now - 5_000);
    let r2_v2 = vote_at(&m2, &net_id, &r2.event_id, CouncilVoteChoice::Approve, 1, "ok", now - 4_000);
    let r2_v4 = vote_at(&m4, &net_id, &r2.event_id, CouncilVoteChoice::Approve, 1, "ok", now - 3_000);

    let forward = vec![
        seg.clone(),
        hide_by_m4.clone(),
        hide_by_m1.clone(),
        hide_by_m2.clone(),
        r1.clone(),
        r1_v2.clone(),
        r1_v3.clone(),
        r2.clone(),
        r2_v2.clone(),
        r2_v4.clone(),
    ];
    let mut reverse = forward.clone();
    reverse.reverse();

    ingest(&a, forward).await;
    ingest(&b, reverse).await;

    assert_eq!(anchors(&a), keys_of(&[&m1, &m2, &m4]));
    assert_eq!(anchors(&b), keys_of(&[&m1, &m2, &m4]));
    assert_eq!(served(&url_a, "BVcouncil1").await, 0, "m1+m2+m4 hide it");
    assert_eq!(served(&url_b, "BVcouncil1").await, 0);

    // Emergency genesis appointment overrides everything to [m3].
    let ap = appoint_at(&g, &net_id, 1, &[&m3], now);
    ingest(&a, vec![ap.clone()]).await;
    ingest(&b, vec![ap]).await;
    assert_eq!(anchors(&a), keys_of(&[&m3]));
    assert_eq!(anchors(&b), keys_of(&[&m3]));
    assert_eq!(served(&url_a, "BVcouncil1").await, 1, "m3 never hid it");
}

/// 2. Parallel independent resolutions, custom voting durations, expiration `missed` stats,
///    and mid-notice vote retraction.
#[tokio::test]
async fn parallel_resolutions_custom_voting_window_expiration_stats_and_retraction() {
    let root = temp_dir("parallel_stats");
    let g = NodeKeyPair::generate_genesis();
    let (m1, m2, m3, m4, m5, m6) = (
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
    );
    // 2s notice period -> min_voting_secs = 2s, max = 30d.
    let net = network(&g, &[&m1, &m2, &m3, &m4], 2);
    let clock = Arc::new(AtomicU64::new(0));
    let mut cfg = node_cfg(&root, "a", &net);
    cfg.federation.enabled = false;
    cfg.clock_offset_ms = clock.clone();
    as_creator(&cfg);
    let (a, url_a) = spawn(cfg).await;
    let net_id = a.db.network.network_id.clone();

    let t0 = clock_now(&clock);
    // R1: add m5 (custom 60s voting window, 3/4 approve -> enters 2s notice immediately!)
    let r1 = propose_at(&m1, &net_id, 0, &[&m5], &[], "admit active volunteer m5", 60, t0);
    let r1_v2 = vote_at(&m2, &net_id, &r1.event_id, CouncilVoteChoice::Approve, 1, "verified", t0);
    let r1_v3 = vote_at(&m3, &net_id, &r1.event_id, CouncilVoteChoice::Approve, 1, "verified", t0);

    // R2: add m6 (custom 60s window, 3/4 approve -> enters notice, then m3 retracts to Reject!)
    let r2 = propose_at(&m1, &net_id, 0, &[&m6], &[], "tentative m6", 60, t0 + 1);
    let r2_v2 = vote_at(&m2, &net_id, &r2.event_id, CouncilVoteChoice::Approve, 1, "", t0 + 1);
    let r2_v3 = vote_at(&m3, &net_id, &r2.event_id, CouncilVoteChoice::Approve, 1, "", t0 + 1);

    // R3: remove m4 (short custom 2s voting window -> m2 rejects, m3 abstains, m4 misses -> expires!)
    let r3 = propose_at(&m1, &net_id, 0, &[], &[&m4], "inactive check", 2, t0 + 2);
    let r3_v2 = vote_at(&m2, &net_id, &r3.event_id, CouncilVoteChoice::Reject, 1, "still needed", t0 + 2);
    let r3_v3 = vote_at(&m3, &net_id, &r3.event_id, CouncilVoteChoice::Abstain, 1, "no opinion", t0 + 2);

    // R_too_short: 1s < min_voting_secs (2s) -> ignored by council engine!
    let r_short = propose_at(&m1, &net_id, 0, &[&m6], &[], "too short", 1, t0 + 3);

    ingest(&a, vec![r1.clone(), r1_v2, r1_v3, r2.clone(), r2_v2, r2_v3, r3.clone(), r3_v2, r3_v3, r_short]).await;
    assert_eq!(chain(&a).pending.len(), 2, "R1 and R2 both pending in parallel");

    // Retract R2 mid-notice via m3 rev=2 Reject!
    advance_clock(&clock, 1_000).await;
    let r2_retract = vote_at(&m3, &net_id, &r2.event_id, CouncilVoteChoice::Reject, 2, "changed mind", clock_now(&clock));
    ingest(&a, vec![r2_retract]).await;
    assert_eq!(chain(&a).pending.len(), 1, "only R1 stays pending after R2 retraction");
    assert!(chain(&a).pending.contains_key(&r1.event_id));

    // Advance past 2s notice + 2s grace -> R1 settles & finalizes! R3 has expired!
    advance_clock(&clock, 2_000).await;
    tick(&a).await;
    advance_clock(&clock, 2_500).await;
    tick(&a).await;
    assert_eq!(anchors(&a), keys_of(&[&m1, &m2, &m3, &m4, &m5]));

    // Inspect /fed/v1/council?detail=1&include_closed=1
    let body = get_json(&format!("{url_a}/fed/v1/council?detail=1&include_closed=1")).await;
    assert_eq!(body["totals"]["passed"], 1);
    assert_eq!(body["totals"]["expired"], 1);
    assert_eq!(body["totals"]["voting"], 1); // R2 still before its 60s deadline
    let res_arr = body["resolutions"].as_array().unwrap();
    let r3_view = res_arr.iter().find(|r| r["resolution_id"] == r3.event_id).unwrap();
    assert_eq!(r3_view["status"], "expired");
    assert_eq!(r3_view["approves_count"], 1);
    assert_eq!(r3_view["rejects_count"], 1);
    assert_eq!(r3_view["abstains_count"], 1);
    assert_eq!(r3_view["missed_count"], 2); // m4 and newly admitted m5 did not vote on R3
    let stats_arr = body["member_stats"].as_array().unwrap();
    let m4_stat = stats_arr.iter().find(|s| s["member"] == m4.pubkey_hex()).unwrap();
    assert_eq!(m4_stat["missed"], 2, "m4 missed both R1 and R3");
    assert_eq!(m4_stat["participation_rate_milli"], 0);
    let m2_stat = stats_arr.iter().find(|s| s["member"] == m2.pubkey_hex()).unwrap();
    assert_eq!(m2_stat["approved"], 1);
    assert_eq!(m2_stat["rejected"], 1);
    assert_eq!(m2_stat["missed"], 0);
    assert_eq!(m2_stat["participation_rate_milli"], 1000);
}

/// 3. New node catches up from pinned peers even if a rogue anchor flips to Reject after finalization.
#[tokio::test]
async fn joining_node_catches_up_and_resists_post_finalization_reject() {
    let root = temp_dir("joining_resilient");
    let g = NodeKeyPair::generate_genesis();
    let (m1, m2, m3, m4) = (
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
    );
    let net = network(&g, &[&m1, &m2, &m3], 2);
    let clock = Arc::new(AtomicU64::new(0));
    let mut cfg_a = node_cfg(&root, "a", &net);
    cfg_a.federation.enabled = false;
    cfg_a.clock_offset_ms = clock.clone();
    as_creator(&cfg_a);
    let (a, url_a) = spawn(cfg_a).await;
    let net_id = a.db.network.network_id.clone();

    let t0 = clock_now(&clock);
    let r1 = propose_at(&m1, &net_id, 0, &[&m4], &[], "admit m4", 60, t0);
    let v2 = vote_at(&m2, &net_id, &r1.event_id, CouncilVoteChoice::Approve, 1, "", t0);
    let v3 = vote_at(&m3, &net_id, &r1.event_id, CouncilVoteChoice::Approve, 1, "", t0);
    ingest(&a, vec![r1.clone(), v2, v3]).await;
    advance_clock(&clock, 2_500).await;
    tick(&a).await;
    advance_clock(&clock, 2_500).await;
    tick(&a).await;
    assert_eq!(anchors(&a), keys_of(&[&m1, &m2, &m3, &m4]));

    // Post-finalization: compromised m3 casts rev=2 Reject on already-finalized r1!
    let late_reject = vote_at(&m3, &net_id, &r1.event_id, CouncilVoteChoice::Reject, 2, "sabotage", clock_now(&clock));
    ingest(&a, vec![late_reject]).await;
    tick(&a).await;
    assert_eq!(anchors(&a), keys_of(&[&m1, &m2, &m3, &m4]), "finalized step is immutable");

    // Brand-new node B pins A, starts unestablished (503), syncs from A, and establishes cleanly!
    let mut cfg_b = node_cfg(&root, "b", &net);
    cfg_b.federation.pinned_peers = vec![url_a.clone()];
    cfg_b.clock_offset_ms = clock.clone();
    let (b, url_b) = spawn(cfg_b).await;
    let (st_before, _) = get(&format!("{url_b}/api/ready")).await;
    assert_eq!(st_before, 503);

    sync_one_peer_fast(&b, &url_a).await.unwrap();
    tick(&b).await;
    assert!(b.db.is_established());
    assert_eq!(anchors(&b), keys_of(&[&m1, &m2, &m3, &m4]));
    assert_eq!(chain(&b).digest(), chain(&a).digest());
    let (st_after, _) = get(&format!("{url_b}/api/ready")).await;
    assert_eq!(st_after, 200);

    // PeerReport JSON round-trip check
    let report: PeerReport = serde_json::from_value(get_json(&format!("{url_a}/fed/v1/council")).await).unwrap();
    assert!(report.is_well_formed());
}

/// 4. Real CLI E2E: `bsb-mesh council propose / vote / list / show / stats / status`.
#[tokio::test]
async fn cli_council_propose_vote_list_show_and_stats_e2e() {
    let root = temp_dir("cli_e2e");
    let bin = env!("CARGO_BIN_EXE_bsb-mesh");
    let g = NodeKeyPair::generate_genesis();
    let dir_a = root.join("node_a");
    let dir_b = root.join("node_b");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    let kp_a = NodeKeyPair::load_or_create(&dir_a.join("node.key")).unwrap();
    let kp_b = NodeKeyPair::load_or_create(&dir_b.join("node.key")).unwrap();
    let kp_c = NodeKeyPair::generate();

    let net = network(&g, &[&kp_a, &kp_b], 0);
    let mut cfg_a = node_cfg(&root, "node_a", &net);
    cfg_a.federation.enabled = false;
    as_creator(&cfg_a);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url_a = format!("http://{addr}");
    cfg_a.node.listen = addr.to_string();
    cfg_a.node.public_url = url_a.clone();
    let cfg_a_path = dir_a.join("config.toml");
    cfg_a.save(&cfg_a_path).unwrap();

    // Save node_b config too (pointing its own key at node_a with --force for voting CLI check).
    let mut cfg_b = node_cfg(&root, "node_b", &net);
    cfg_b.node.listen = addr.to_string();
    cfg_b.federation.enabled = false;
    let cfg_b_path = dir_b.join("config.toml");
    cfg_b.save(&cfg_b_path).unwrap();

    let state_a = AppState::build(cfg_a).unwrap();
    let router = build_router(state_a.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    // Also initialize node_b's empty DB so `local(cfg_b)` can read its network_id.
    let _state_b = AppState::build(cfg_b).unwrap();

    async fn run_cli(bin: &str, args: &[&str]) -> Output {
        let bin = bin.to_string();
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        tokio::task::spawn_blocking(move || {
            Command::new(bin)
                .env("BSB_LANG", "en")
                .args(args)
                .output()
                .unwrap()
        })
        .await
        .unwrap()
    }

    // 1. node_a runs `bsb-mesh council propose --add <kp_c> --voting-days 5 --reason "add c"`
    let out_prop = run_cli(
        bin,
        &[
            "council",
            "propose",
            "--config",
            cfg_a_path.to_str().unwrap(),
            "--add",
            &kp_c.pubkey_hex(),
            "--voting-days",
            "5",
            "--reason",
            "add community anchor c",
        ],
    )
    .await;
    assert!(
        out_prop.status.success(),
        "propose failed: {}",
        String::from_utf8_lossy(&out_prop.stderr)
    );
    let stdout = String::from_utf8_lossy(&out_prop.stdout);
    let res_id = stdout
        .lines()
        .find_map(|l| l.strip_prefix("  Resolution ID : "))
        .expect("Resolution ID line in stdout")
        .trim()
        .to_string();
    assert_eq!(res_id.len(), 64);

    // 2. `council list`, `council show`, `council stats`, `council status` all work cleanly!
    for args in [
        vec!["council", "status", "--config", cfg_a_path.to_str().unwrap()],
        vec!["council", "list", "--all", "--config", cfg_a_path.to_str().unwrap()],
        vec!["council", "show", &res_id[..12], "--config", cfg_a_path.to_str().unwrap()],
        vec!["council", "stats", "--config", cfg_a_path.to_str().unwrap()],
    ] {
        let o = run_cli(bin, &args).await;
        assert!(o.status.success(), "{args:?} failed: {}", String::from_utf8_lossy(&o.stderr));
    }

    // 3. node_b votes `approve` via `bsb-mesh council vote --resolution <prefix> --choice approve`
    let out_vote = run_cli(
        bin,
        &[
            "council",
            "vote",
            "--config",
            cfg_b_path.to_str().unwrap(),
            "--url",
            &url_a,
            "--force",
            "--resolution",
            &res_id[..12],
            "--choice",
            "approve",
            "--reason",
            "lgtm",
        ],
    )
    .await;
    assert!(
        out_vote.status.success(),
        "vote failed: {}",
        String::from_utf8_lossy(&out_vote.stderr)
    );

    // Immediate network (notice=0) -> c is now on the anchor list!
    assert_eq!(anchors(&state_a), keys_of(&[&kp_a, &kp_b, &kp_c]));

    // 4. `council stats --json` reports 100% participation (1000 milli) for both a and b!
    let out_stats = run_cli(
        bin,
        &["council", "stats", "--config", cfg_a_path.to_str().unwrap(), "--json"],
    )
    .await;
    assert!(out_stats.status.success());
    let stats_json: Value = serde_json::from_slice(&out_stats.stdout).unwrap();
    let arr = stats_json.as_array().unwrap();
    assert_eq!(arr.len(), 3);
    for k in [kp_a.pubkey_hex(), kp_b.pubkey_hex()] {
        let st = arr.iter().find(|x| x["member"] == k).unwrap();
        assert_eq!(st["approved"], 1);
        assert_eq!(st["missed"], 0);
        assert_eq!(st["participation_rate_milli"], 1000);
    }
}

/// 5. End-to-end CLI + HTTP test of unilateral anchor self-resignation (`council resign`),
///    notice-period cancellation (`council veto`), non-proposer vote rejection, and last-anchor floor.
#[tokio::test]
async fn unilateral_self_resignation_cli_and_notice_lifecycle() {
    let bin = env!("CARGO_BIN_EXE_bsb-mesh");
    let root = temp_dir("cli_self_resign");
    let g = NodeKeyPair::generate_genesis();
    let dir_a = root.join("a");
    let dir_b = root.join("b");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    let key_a_path = dir_a.join("node.key");
    let key_b_path = dir_b.join("node.key");
    let kp_a = NodeKeyPair::load_or_create(&key_a_path).unwrap();
    let kp_b = NodeKeyPair::load_or_create(&key_b_path).unwrap();
    let net = network(&g, &[&kp_a, &kp_b], 2);
    let clock = Arc::new(AtomicU64::new(0));

    let mut cfg_a = Config::default();
    cfg_a.node.db_path = dir_a.join("bsb-mesh.db");
    cfg_a.node.node_key_path = key_a_path.clone();
    cfg_a.node.listen = "127.0.0.1:0".into();
    cfg_a.federation.enabled = false;
    cfg_a.network = net.clone();
    cfg_a.clock_offset_ms = clock.clone();
    as_creator(&cfg_a);
    let (state_a, url_a) = spawn(cfg_a.clone()).await;
    let listen_a = url_a.strip_prefix("http://").unwrap().to_string();
    cfg_a.node.listen = listen_a;
    let cfg_a_path = dir_a.join("config.toml");
    cfg_a.save(&cfg_a_path).unwrap();

    let mut cfg_b = Config::default();
    cfg_b.node.db_path = dir_b.join("bsb-mesh.db");
    cfg_b.node.node_key_path = key_b_path.clone();
    cfg_b.node.listen = "127.0.0.1:0".into();
    cfg_b.federation.enabled = false;
    cfg_b.network = net.clone();
    let cfg_b_path = dir_b.join("config.toml");
    cfg_b.save(&cfg_b_path).unwrap();
    let _state_b = AppState::build(cfg_b).unwrap();

    async fn run_cli(bin: &str, args: &[&str]) -> Output {
        let bin = bin.to_string();
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        tokio::task::spawn_blocking(move || {
            Command::new(bin)
                .env("BSB_LANG", "en")
                .args(args)
                .output()
                .unwrap()
        })
        .await
        .unwrap()
    }

    // 1. `council resign` without `--yes` aborts with a preview/warning.
    let out_dry = run_cli(
        bin,
        &["council", "resign", "--config", cfg_a_path.to_str().unwrap(), "--reason", "retiring"],
    )
    .await;
    assert!(!out_dry.status.success(), "resign without --yes must abort");
    assert!(
        String::from_utf8_lossy(&out_dry.stderr).contains("--yes"),
        "stderr should ask for --yes: {}",
        String::from_utf8_lossy(&out_dry.stderr)
    );

    // 2. `council resign --yes` publishes unilateral self-resignation and enters notice immediately!
    let out_resign1 = run_cli(
        bin,
        &[
            "council",
            "resign",
            "--config",
            cfg_a_path.to_str().unwrap(),
            "--reason",
            "retiring server",
            "--yes",
        ],
    )
    .await;
    assert!(
        out_resign1.status.success(),
        "resign --yes failed: {}",
        String::from_utf8_lossy(&out_resign1.stderr)
    );
    let rid1 = String::from_utf8_lossy(&out_resign1.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("  Resolution ID : "))
        .expect("Resolution ID in stdout")
        .trim()
        .to_string();
    assert!(chain(&state_a).pending.contains_key(&rid1));

    // Verify /fed/v1/council?detail=1 exposes is_self_resignation=true, needed=1, status=notice.
    let body = get_json(&format!("{url_a}/fed/v1/council?detail=1")).await;
    let r1 = body["resolutions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["resolution_id"] == rid1)
        .unwrap();
    assert_eq!(r1["is_self_resignation"], true);
    assert_eq!(r1["status"], "notice");
    assert_eq!(r1["needed"], 1);
    assert_eq!(r1["approves_count"], 1);
    assert_eq!(r1["ballots"].as_array().unwrap().len(), 1);

    // 3. Other anchor `kp_b` cannot vote on `kp_a`'s unilateral self-resignation via CLI.
    let out_other_vote = run_cli(
        bin,
        &[
            "council",
            "vote",
            "--config",
            cfg_b_path.to_str().unwrap(),
            "--url",
            &url_a,
            "--force",
            "--resolution",
            &rid1[..12],
            "--choice",
            "reject",
        ],
    )
    .await;
    assert!(!out_other_vote.status.success(), "non-proposer vote on self-resignation must be refused");

    // 4. `kp_a` cancels its own resignation mid-notice via `council veto`.
    let out_cancel = run_cli(
        bin,
        &[
            "council",
            "veto",
            "--config",
            cfg_a_path.to_str().unwrap(),
            "--proposal",
            &rid1[..12],
            "--reason",
            "staying online",
        ],
    )
    .await;
    assert!(
        out_cancel.status.success(),
        "cancel via veto failed: {}",
        String::from_utf8_lossy(&out_cancel.stderr)
    );
    assert!(!chain(&state_a).pending.contains_key(&rid1), "cancelled self-resignation dropped from notice");
    assert_eq!(anchors(&state_a), keys_of(&[&kp_a, &kp_b]));

    // 5. `kp_a` resigns again and lets notice + grace complete -> roster becomes [kp_b]!
    let out_resign2 = run_cli(
        bin,
        &[
            "council",
            "resign",
            "--config",
            cfg_a_path.to_str().unwrap(),
            "--reason",
            "confirmed retirement",
            "--yes",
        ],
    )
    .await;
    assert!(out_resign2.status.success());
    let rid2 = String::from_utf8_lossy(&out_resign2.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("  Resolution ID : "))
        .unwrap()
        .trim()
        .to_string();
    assert!(chain(&state_a).pending.contains_key(&rid2));

    advance_clock(&clock, 2_500).await;
    tick(&state_a).await;
    advance_clock(&clock, 2_500).await;
    tick(&state_a).await;
    assert_eq!(anchors(&state_a), keys_of(&[&kp_b]));

    // 6. Now `kp_b` is the last remaining anchor -> `council resign --yes` MUST be refused!
    let out_last = run_cli(
        bin,
        &[
            "council",
            "resign",
            "--config",
            cfg_b_path.to_str().unwrap(),
            "--url",
            &url_a,
            "--force",
            "--yes",
        ],
    )
    .await;
    assert!(!out_last.status.success(), "last remaining anchor must not be allowed to resign");
    assert!(
        String::from_utf8_lossy(&out_last.stderr).contains("last remaining anchor"),
        "expected last-anchor error, got: {}",
        String::from_utf8_lossy(&out_last.stderr)
    );

    // 6. `council export` writes node A's chain file out; `council import` takes it in at node B,
    //    which ends with the same steps (the same fingerprint).
    let file = root.join("chain.json");
    let out_export = run_cli(
        bin,
        &["council", "export", "--config", cfg_a_path.to_str().unwrap(), "--out", file.to_str().unwrap()],
    )
    .await;
    let said = String::from_utf8_lossy(&out_export.stdout).to_string();
    assert!(out_export.status.success() && said.starts_with("Exported chain to "), "{said} {}", String::from_utf8_lossy(&out_export.stderr));
    let exported: bsb_mesh::council::ChainState = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert!(said.contains(&bsb_mesh::council::short(&exported.digest())), "{said}");
    assert!(exported.final_steps() > 0, "the resignation and its veto left decided steps");
    let out_import = run_cli(
        bin,
        &["council", "import", "--config", cfg_b_path.to_str().unwrap(), file.to_str().unwrap()],
    )
    .await;
    let said = String::from_utf8_lossy(&out_import.stdout).to_string();
    assert!(out_import.status.success(), "{said} {}", String::from_utf8_lossy(&out_import.stderr));
    assert!(said.contains(&format!("({} finalized step(s); digest {})", exported.final_steps(), bsb_mesh::council::short(&exported.digest()))), "{said}");
    // A file that is no chain file, and a chain of another network, are refused.
    for (text, why) in [("not json", "not a valid chain file"), ("{}", "another network")] {
        std::fs::write(&file, text).unwrap();
        let out_bad = run_cli(
            bin,
            &["council", "import", "--config", cfg_b_path.to_str().unwrap(), file.to_str().unwrap()],
        )
        .await;
        let err = String::from_utf8_lossy(&out_bad.stderr).to_string();
        assert!(!out_bad.status.success() && err.contains(why), "{text}: {err}");
    }
}

#[tokio::test]
async fn parent_child_certificates_e2e_cli_out_of_order_sync_and_revocation() {
    let bin = env!("CARGO_BIN_EXE_bsb-mesh");
    let root = temp_dir("parent_child_certs");
    let clock = Arc::new(AtomicU64::new(0));

    // 2-of-2 cold parent root certificates + 3 warm child delegate certificates + 3 anchor nodes.
    let gen1 = NodeKeyPair::generate_genesis();
    let gen2 = NodeKeyPair::generate_genesis();
    let child1 = NodeKeyPair::generate_genesis();
    let child2 = NodeKeyPair::generate_genesis();
    let child3 = NodeKeyPair::generate_genesis();
    let kp_a = NodeKeyPair::generate();
    let kp_b = NodeKeyPair::generate();
    let kp_c = NodeKeyPair::generate();

    let gen1_path = root.as_path().join("gen1.key");
    let gen2_path = root.as_path().join("gen2.key");
    let child1_path = root.as_path().join("child1.key");
    let child2_path = root.as_path().join("child2.key");
    let child3_path = root.as_path().join("child3.key");
    gen1.save_to_file(&gen1_path).unwrap();
    gen2.save_to_file(&gen2_path).unwrap();
    child1.save_to_file(&child1_path).unwrap();
    child2.save_to_file(&child2_path).unwrap();
    child3.save_to_file(&child3_path).unwrap();

    let net = NetworkConfig {
        genesis_keys: keys_of(&[&gen1, &gen2]),
        genesis_keys_required: 2,
        seed_keys: keys_of(&[&kp_a]),
        submit_pow_bits: SUBMIT_BITS,
        vote_pow_bits: VOTE_BITS,
        council_notice_secs: 2,
        ..NetworkConfig::default()
    };

    let mut cfg_a = node_cfg(root.as_path(), "node_a", &net);
    let mut cfg_b = node_cfg(root.as_path(), "node_b", &net);
    cfg_a.federation.enabled = false;
    cfg_b.federation.enabled = false;
    kp_a.save_to_file(&cfg_a.node.node_key_path).unwrap();
    kp_b.save_to_file(&cfg_b.node.node_key_path).unwrap();
    cfg_a.clock_offset_ms = clock.clone();
    cfg_b.clock_offset_ms = clock.clone();
    as_creator(&cfg_a);
    as_creator(&cfg_b);

    let (state_a, url_a) = spawn(cfg_a.clone()).await;
    let (state_b, url_b) = spawn(cfg_b.clone()).await;
    // Pin each other so 2-anchor council steps can finalize.
    state_a.db.membership.chain.configure_peers(&[url_b.clone()], false);
    state_b.db.membership.chain.configure_peers(&[url_a.clone()], false);

    cfg_a.node.listen = url_a.strip_prefix("http://").unwrap().to_string();
    cfg_b.node.listen = url_b.strip_prefix("http://").unwrap().to_string();
    cfg_a.federation.pinned_peers = vec![url_b.clone()];
    cfg_b.federation.pinned_peers = vec![url_a.clone()];
    let cfg_a_path = root.as_path().join("node_a").join("config.toml");
    let cfg_b_path = root.as_path().join("node_b").join("config.toml");
    cfg_a.save(&cfg_a_path).unwrap();
    cfg_b.save(&cfg_b_path).unwrap();

    let net_id = state_a.db.network.network_id.clone();

    async fn run_cli(bin: &str, args: &[&str]) -> Output {
        let bin = bin.to_string();
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        tokio::task::spawn_blocking(move || {
            Command::new(bin)
                .env("BSB_LANG", "en")
                .args(args)
                .output()
                .unwrap()
        })
        .await
        .unwrap()
    }
    fn parse_signed(out: &Output) -> SignedEvent {
        assert!(
            out.status.success(),
            "CLI failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    // 1. CLI guard: child certificate attempting to sub-delegate (`--sub-number 1 --delegate-keys ...`) is rejected!
    let bad_sub = run_cli(
        bin,
        &[
            "appoint",
            "--network-id",
            &net_id,
            "--key",
            child1_path.to_str().unwrap(),
            "--number",
            "1",
            "--sub-number",
            "1",
            "--anchors",
            &kp_a.pubkey_hex(),
            "--delegate-keys",
            &child3.pubkey_hex(),
            "--pow-bits",
            "8",
        ],
    )
    .await;
    assert!(!bad_sub.status.success(), "child sub-delegation must fail");
    assert!(String::from_utf8_lossy(&bad_sub.stderr).contains("cannot sub-delegate"));

    // 2. Parent 2-of-2 signs epoch (1, 0) appointing [a, b, c] and authorizing 2-of-3 child keys [child1, child2, child3].
    let anchors_1_0 = format!("{},{},{}", kp_a.pubkey_hex(), kp_b.pubkey_hex(), kp_c.pubkey_hex());
    let delegates_arg = format!(
        "{},{},{}",
        child1.pubkey_hex(),
        child2.pubkey_hex(),
        child3.pubkey_hex()
    );
    let p1_g1 = parse_signed(
        &run_cli(
            bin,
            &[
                "appoint",
                "--config",
                cfg_a_path.to_str().unwrap(),
                "--key",
                gen1_path.to_str().unwrap(),
                "--number",
                "1",
                "--anchors",
                &anchors_1_0,
                "--delegate-keys",
                &delegates_arg,
                "--delegates-required",
                "2",
            ],
        )
        .await,
    );
    let p1_g2 = parse_signed(
        &run_cli(
            bin,
            &[
                "appoint",
                "--config",
                cfg_a_path.to_str().unwrap(),
                "--key",
                gen2_path.to_str().unwrap(),
                "--number",
                "1",
                "--anchors",
                &anchors_1_0,
                "--delegate-keys",
                &delegates_arg,
                "--delegates-required",
                "2",
            ],
        )
        .await,
    );

    // 3. Offline child 2-of-3 signs (1, 1) resetting anchors to [a, b].
    let anchors_1_1 = format!("{},{}", kp_a.pubkey_hex(), kp_b.pubkey_hex());
    let c11_s1 = parse_signed(
        &run_cli(
            bin,
            &[
                "appoint",
                "--network-id",
                &net_id,
                "--key",
                child1_path.to_str().unwrap(),
                "--number",
                "1",
                "--sub-number",
                "1",
                "--anchors",
                &anchors_1_1,
                "--pow-bits",
                "8",
            ],
        )
        .await,
    );
    let c11_s2 = parse_signed(
        &run_cli(
            bin,
            &[
                "appoint",
                "--network-id",
                &net_id,
                "--key",
                child2_path.to_str().unwrap(),
                "--number",
                "1",
                "--sub-number",
                "1",
                "--anchors",
                &anchors_1_1,
                "--pow-bits",
                "8",
            ],
        )
        .await,
    );

    // 4. OUT-OF-ORDER INGESTION:
    //    - Node A receives Child(1, 1) BEFORE Parent(1, 0)!
    //    - Node B receives Parent(1, 0) BEFORE Child(1, 1)!
    state_a
        .verify_and_ingest_batch(vec![c11_s1.clone()], IngestSource::DirectPost)
        .await
        .unwrap();
    state_a
        .verify_and_ingest_batch(vec![c11_s2.clone()], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(chain(&state_a).epoch_pair(), (0, 0), "child without active parent has zero effect");
    assert_eq!(anchors(&state_a), keys_of(&[&kp_a]));

    // Only 1 of 2 parent signatures arrives on Node A -> still (0, 0).
    state_a
        .verify_and_ingest_batch(vec![p1_g1.clone()], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(chain(&state_a).epoch_pair(), (0, 0));

    // Second parent signature arrives on Node A -> Phase 1a + Phase 1b immediately resolves straight to (1, 1)!
    state_a
        .verify_and_ingest_batch(vec![p1_g2.clone()], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(chain(&state_a).epoch_pair(), (1, 1));
    assert_eq!(anchors(&state_a), keys_of(&[&kp_a, &kp_b]));

    // Node B receives Parent(1, 0) first -> (1, 0) [a, b, c], then Child(1, 1) -> (1, 1) [a, b].
    state_b
        .verify_and_ingest_batch(vec![p1_g1, p1_g2], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(chain(&state_b).epoch_pair(), (1, 0));
    assert_eq!(anchors(&state_b), keys_of(&[&kp_a, &kp_b, &kp_c]));

    // Also verify `--config` child validation against Node B's live DB: unauthorized key `kp_c` is refused!
    let bad_signer = run_cli(
        bin,
        &[
            "appoint",
            "--config",
            cfg_b_path.to_str().unwrap(),
            "--key",
            cfg_a.node.node_key_path.to_str().unwrap(),
            "--number",
            "1",
            "--sub-number",
            "1",
            "--anchors",
            &anchors_1_1,
        ],
    )
    .await;
    assert!(!bad_signer.status.success());
    assert!(String::from_utf8_lossy(&bad_signer.stderr).contains("not an authorized child delegate key"));

    state_b
        .verify_and_ingest_batch(vec![c11_s1, c11_s2], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(chain(&state_b).epoch_pair(), (1, 1));
    assert_eq!(anchors(&state_b), keys_of(&[&kp_a, &kp_b]));
    assert_eq!(
        chain(&state_a).digest(),
        chain(&state_b).digest(),
        "both arrival orders must produce byte-identical chain_digest"
    );

    // Check `/fed/v1/network-definition` & `/fed/v1/council` expose sub-epoch & active delegate keys.
    let net_def = get_json(&format!("{url_a}/fed/v1/network-definition")).await;
    assert_eq!(net_def["appointment_seq"], 1);
    assert_eq!(net_def["appointment_sub_seq"], 1);
    assert_eq!(net_def["delegates_required"], 2);
    assert_eq!(net_def["delegate_keys"].as_array().unwrap().len(), 3);

    // 5. Inside child sub-epoch (1, 1): old (1, 0) proposal by a+b cannot replay, while a real CLI
    //    `council propose` binds `sub_epoch = 1` and passes cleanly across Node A & Node B!
    let t_now = clock_now(&clock);
    let stale_1_0_prop = propose_at(&kp_a, &net_id, 1, &[&kp_c], &[], "stale 1.0", 3600, t_now);
    let stale_1_0_vote = vote_at(
        &kp_b,
        &net_id,
        &stale_1_0_prop.event_id,
        CouncilVoteChoice::Approve,
        1,
        "stale approve",
        t_now + 10,
    );
    state_a
        .verify_and_ingest_batch(vec![stale_1_0_prop, stale_1_0_vote], IngestSource::DirectPost)
        .await
        .unwrap();
    assert!(chain(&state_a).pending.is_empty(), "epoch (1, 0) proposal must not enter pending in (1, 1)");

    let out_prop = run_cli(
        bin,
        &[
            "council",
            "propose",
            "--config",
            cfg_a_path.to_str().unwrap(),
            "--add",
            &kp_c.pubkey_hex(),
            "--reason",
            "re-admit c in 1.1",
        ],
    )
    .await;
    assert!(
        out_prop.status.success(),
        "council propose in 1.1 failed: {}",
        String::from_utf8_lossy(&out_prop.stderr)
    );
    assert!(String::from_utf8_lossy(&out_prop.stdout).contains("Epoch         : 1.1"));
    let rid_11 = String::from_utf8_lossy(&out_prop.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("  Resolution ID : "))
        .unwrap()
        .trim()
        .to_string();
    let _ = sync_one_peer_fast(&state_b, &url_a).await;
    let out_vote = run_cli(
        bin,
        &[
            "council",
            "sign",
            "--config",
            cfg_b_path.to_str().unwrap(),
            "--proposal",
            &rid_11[..12],
        ],
    )
    .await;
    assert!(
        out_vote.status.success(),
        "council sign in 1.1 failed: {}",
        String::from_utf8_lossy(&out_vote.stderr)
    );

    let _ = sync_one_peer_fast(&state_a, &url_b).await;
    let _ = sync_one_peer_fast(&state_b, &url_a).await;
    assert!(chain(&state_a).pending.contains_key(&rid_11));
    assert!(chain(&state_b).pending.contains_key(&rid_11));

    // Advance past 2s notice + FINAL_COUNT (8) backing rounds -> both finalize [a, b, c] at (1, 1) step 1!
    advance_clock(&clock, 2_500).await;
    for _ in 0..12 {
        advance_clock(&clock, 1_500).await;
        let _ = sync_one_peer_fast(&state_a, &url_b).await;
        let _ = sync_one_peer_fast(&state_b, &url_a).await;
        tick(&state_a).await;
        tick(&state_b).await;
    }
    assert_eq!(anchors(&state_a), keys_of(&[&kp_a, &kp_b, &kp_c]));
    assert_eq!(anchors(&state_b), keys_of(&[&kp_a, &kp_b, &kp_c]));

    // 6. COMPROMISED CHILD KEYS & COLD PARENT REVOCATION:
    //    Suppose child2 + child3 are compromised and sign (1, 999) hijacking anchors to [kp_c] only!
    let hijack_s2 = parse_signed(
        &run_cli(
            bin,
            &[
                "appoint",
                "--config",
                cfg_a_path.to_str().unwrap(),
                "--key",
                child2_path.to_str().unwrap(),
                "--number",
                "1",
                "--sub-number",
                "999",
                "--anchors",
                &kp_c.pubkey_hex(),
            ],
        )
        .await,
    );
    let hijack_s3 = parse_signed(
        &run_cli(
            bin,
            &[
                "appoint",
                "--config",
                cfg_a_path.to_str().unwrap(),
                "--key",
                child3_path.to_str().unwrap(),
                "--number",
                "1",
                "--sub-number",
                "999",
                "--anchors",
                &kp_c.pubkey_hex(),
            ],
        )
        .await,
    );
    state_a
        .verify_and_ingest_batch(vec![hijack_s2, hijack_s3], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(chain(&state_a).epoch_pair(), (1, 999));
    assert_eq!(anchors(&state_a), keys_of(&[&kp_c]));

    // Offline cold parent keys gen1 + gen2 sign parent epoch 2 (`--number 2 --revoke-delegates`)!
    let revoke_g1 = parse_signed(
        &run_cli(
            bin,
            &[
                "appoint",
                "--config",
                cfg_a_path.to_str().unwrap(),
                "--key",
                gen1_path.to_str().unwrap(),
                "--number",
                "2",
                "--anchors",
                &anchors_1_1,
                "--revoke-delegates",
            ],
        )
        .await,
    );
    let revoke_g2 = parse_signed(
        &run_cli(
            bin,
            &[
                "appoint",
                "--config",
                cfg_a_path.to_str().unwrap(),
                "--key",
                gen2_path.to_str().unwrap(),
                "--number",
                "2",
                "--anchors",
                &anchors_1_1,
                "--revoke-delegates",
            ],
        )
        .await,
    );
    state_a
        .verify_and_ingest_batch(vec![revoke_g1, revoke_g2], IngestSource::DirectPost)
        .await
        .unwrap();
    let _ = sync_one_peer_fast(&state_b, &url_a).await;

    // Both nodes immediately override (1, 999) -> (2, 0), restore [a, b], and revoke ALL child certificates!
    for st in [&state_a, &state_b] {
        assert_eq!(chain(st).epoch_pair(), (2, 0));
        assert!(chain(st).delegate_keys.is_empty());
        assert_eq!(chain(st).delegates_required, 0);
        assert_eq!(anchors(st), keys_of(&[&kp_a, &kp_b]));
    }

    // Revoked child keys signing (2, 1) offline are completely powerless!
    let dead_s2 = parse_signed(
        &run_cli(
            bin,
            &[
                "appoint",
                "--network-id",
                &net_id,
                "--key",
                child2_path.to_str().unwrap(),
                "--number",
                "2",
                "--sub-number",
                "1",
                "--anchors",
                &kp_c.pubkey_hex(),
                "--pow-bits",
                "8",
            ],
        )
        .await,
    );
    let dead_s3 = parse_signed(
        &run_cli(
            bin,
            &[
                "appoint",
                "--network-id",
                &net_id,
                "--key",
                child3_path.to_str().unwrap(),
                "--number",
                "2",
                "--sub-number",
                "1",
                "--anchors",
                &kp_c.pubkey_hex(),
                "--pow-bits",
                "8",
            ],
        )
        .await,
    );
    state_a
        .verify_and_ingest_batch(vec![dead_s2, dead_s3], IngestSource::DirectPost)
        .await
        .unwrap();
    assert_eq!(chain(&state_a).epoch_pair(), (2, 0));
    assert_eq!(anchors(&state_a), keys_of(&[&kp_a, &kp_b]));
}
