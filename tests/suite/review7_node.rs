//! Review 7: the reworked rule set 5 on real nodes (database, writer, federation round, HTTP).
//! Companion of tests/review7_rule.rs; REVIEW_7.md says which tests fail and why.
//! The helpers are copied from tests/review6_node.rs.
//!
//! Run: cargo test review7_node -- --nocapture
//!
//! ADAPTED for draft 4 of the rule (SPEC_RULESET5_v4.md) by the author of the code, after this
//! review (each place is marked ADAPTED). In draft 4 a node without pinned peers decides by
//! itself only when it does not federate or is the only anchor node. Where a test used "a creator
//! without pinned peers" merely as a node that decides, that node now does not federate
//! (`federation.enabled = false`; it still answers pulls). The creator's file names its definition.
//!   - r7n_01: C (under test) unchanged; S, "the node that stayed up", does not federate.
//!   - r7n_02: A, the node that was there, does not federate.
//!   - r7n_03: the node does not federate.
//!   - r7n_05: the statements are taken from the code (`repo::council_statements`), not copied.
//!   - r7n_04, r7n_06, r7n_07: unchanged.

#![allow(dead_code, unused_imports)]

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::council::{proposal_id, ChainState, ChainStore};
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::{sync_all_peers_fast, sync_one_peer_fast};
use bsb_mesh::network::NetworkConfig;
use bsb_mesh::protocol::{
    now_unix_ms, CouncilAppointPayload, EventKind, EventOrigin, SegmentSubmitPayload, SignedEvent, TrustAction,
    TrustAttestPayload, TrustSubjectType,
};
use bsb_mesh::state::AppState;
use serde_json::Value;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;

const SUBMIT_BITS: u32 = 8;

fn temp_dir(tag: &str) -> crate::common::TempDir {
    crate::common::temp_dir(&format!("r7n_{tag}"))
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
        vote_pow_bits: 6,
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

/// What `bsb-mesh init --new-network` leaves behind: a node that counts as having been there.
fn as_creator(cfg: &Config) {
    // ADAPTED: the file names the definition it was made for.
    let definition = bsb_mesh::network::NetworkParams::definition_id_of(&cfg.network).unwrap();
    ChainStore::write_file(&ChainStore::path_for(&cfg.node.db_path), &ChainState::of_a_creator(&definition)).unwrap();
}

async fn bind() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

fn serve(listener: TcpListener, mut cfg: Config, url: &str) -> AppState {
    cfg.node.listen = listener.local_addr().unwrap().to_string();
    cfg.node.public_url = url.to_string();
    let state = AppState::build(cfg).unwrap();
    let router = build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    state
}

fn keys_of(list: &[&NodeKeyPair]) -> Vec<String> {
    let mut v: Vec<String> = list.iter().map(|k| k.pubkey_hex()).collect();
    v.sort();
    v
}

fn council_record_for_at(kp: &NodeKeyPair, network: &str, epoch: u64, seq: u64, anchors: Vec<String>, created_at: u64) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::CouncilAppoint,
        serde_json::to_value(CouncilAppointPayload { network: network.into(), epoch, seq, anchors }).unwrap(),
        created_at,
        SUBMIT_BITS,
    )
    .unwrap()
}

fn council_record_for(kp: &NodeKeyPair, network: &str, epoch: u64, seq: u64, anchors: Vec<String>) -> SignedEvent {
    council_record_for_at(kp, network, epoch, seq, anchors, now_unix_ms())
}

/// An anchor node's signature under "after step `seq` of `epoch` the list is `anchors`".
fn step(kp: &NodeKeyPair, network: &str, epoch: u64, seq: u64, anchors: &[&NodeKeyPair]) -> SignedEvent {
    council_record_for(kp, network, epoch, seq, keys_of(anchors))
}

fn step_at(kp: &NodeKeyPair, network: &str, epoch: u64, seq: u64, anchors: &[&NodeKeyPair], clock: &AtomicU64) -> SignedEvent {
    council_record_for_at(kp, network, epoch, seq, keys_of(anchors), clock_now(clock))
}

/// A genesis appointment.
fn appoint(genesis: &NodeKeyPair, network: &str, number: u64, anchors: &[&NodeKeyPair]) -> SignedEvent {
    council_record_for(genesis, network, number, 0, keys_of(anchors))
}

fn submit(kp: &NodeKeyPair, video: &str) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: video.into(),
            cid: "100".into(),
            start_ms: 10_000,
            end_ms: 30_000,
            video_duration_ms: 600_000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            description: "".into(),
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
            reason: String::new(),
            expires_at: None,
        })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap()
}

/// As records arrive from a peer (no local door policy: quotas and the like).
async fn pull_in(state: &AppState, events: Vec<SignedEvent>) {
    let n = events.len();
    let res = state.verify_and_ingest_batch(events, IngestSource::PeerPull).await.unwrap();
    assert_eq!(res.accepted + res.duplicates, n, "{:?}", res.errors);
}

/// What the node's sweep on the clock does.
async fn tick(state: &AppState) {
    state.db.refresh_trust_expiry().await.unwrap();
}

fn anchors(state: &AppState) -> Vec<String> {
    state.db.current_trust().anchors.iter().cloned().collect()
}

fn chain(state: &AppState) -> ChainState {
    state.db.membership.chain.chain()
}

async fn get(url: &str) -> (u16, String) {
    let resp = reqwest::Client::new().get(url).send().await.unwrap();
    (resp.status().as_u16(), resp.text().await.unwrap())
}

async fn get_json(url: &str) -> Value {
    serde_json::from_str(&get(url).await.1).unwrap()
}

/// How many segments the node serves for a video.
async fn served(url: &str, video: &str) -> usize {
    let (_, body) = get(&format!("{url}/api/skipSegments?videoID={video}")).await;
    serde_json::from_str::<Value>(&body).ok().and_then(|v| v.as_array().map(|a| a.len())).unwrap_or(0)
}

struct Lcg(u64);
impl Lcg {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((self.0 >> 33) as usize) % n
    }
}


// ---------------------------------------------------------------------------------------------
// 1. F2 on the reworked tree. ANCHORS.md 3.4 c (2): "a node that has just started has not pulled
//    yet"; 3.4 c: two complete proposals: void. Section 6: `council veto`.
// ---------------------------------------------------------------------------------------------

/// A creator without pinned peers; the nodes it pulls from had announced themselves. It sees a
/// change become complete, goes down, and comes back after the end of the notice period. While
/// it was down the members completed a veto. A restarted node's peer registry holds its pinned
/// peers and nothing else (state.rs:321-337), so the federation loop finds no peer and, after
/// min(120 s, notice period), calls the node alone (federation.rs:325-335).
#[tokio::test]
async fn r7n_01_a_restarted_creator_without_pinned_peers_settles_before_it_has_pulled() {
    let root = temp_dir("restart");
    let g = NodeKeyPair::generate();
    let (m1, m2, m3, m4, user) = (
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
    );
    let net_cfg = network(&g, &[&m1, &m2, &m3], 6);
    // C: the creator. S: a second node without pinned peers that stays up (what a node that was
    // there ends with). X: a node that announced itself to C; C pulls from it.
    let clock = Arc::new(AtomicU64::new(0));
    let mut cfg_c = node_cfg(&root, "c", &net_cfg);
    cfg_c.clock_offset_ms = clock.clone();
    as_creator(&cfg_c);
    let (lc, url_c) = bind().await;
    let c = serve(lc, cfg_c.clone(), &url_c);
    let mut cfg_s = node_cfg(&root, "s", &net_cfg);
    cfg_s.clock_offset_ms = clock.clone();
    cfg_s.federation.enabled = false; // ADAPTED: S stands for a node that decides
    as_creator(&cfg_s);
    let (ls, url_s) = bind().await;
    let s = serve(ls, cfg_s, &url_s);
    let mut cfg_x = node_cfg(&root, "x", &net_cfg);
    cfg_x.clock_offset_ms = clock.clone();
    cfg_x.federation.pinned_peers = vec![url_c.clone()];
    let (lx, url_x) = bind().await;
    let x = serve(lx, cfg_x, &url_x);
    let net = c.db.network.network_id.clone();

    // C has pulled from X before (so it has a cursor for X, like any node that ever had a peer).
    pull_in(&x, vec![submit(&user, "BV1r7a")]).await;
    assert!(c.peers.add_discovered(&url_x));
    sync_all_peers_fast(&c).await;
    tick(&c).await;
    assert!(c.db.is_established() && anchors(&c) == keys_of(&[&m1, &m2, &m3]));

    // The three members sign "admit m4". Everybody sees it become complete.
    let p: Vec<SignedEvent> = [&m1, &m2, &m3].map(|k| step(k, &net, 0, 1, &[&m1, &m2, &m3, &m4])).to_vec();
    for n in [&c, &s, &x] {
        pull_in(n, p.clone()).await;
    }
    let noted = chain(&c);
    assert!(noted.pending.len() == 1, "C saw it become complete: {noted:?}");
    assert_eq!(chain(&s).pending.len(), 1);
    // C goes down (nothing touches `c` from here on). Two seconds later the members complete a
    // veto ("the list stays as it is"); it reaches the nodes that are up.
    drop(c);
    advance_clock(&clock, 2_000).await;
    let veto: Vec<SignedEvent> = [&m1, &m2, &m3].map(|k| step_at(k, &net, 0, 1, &[&m1, &m2, &m3], &clock)).to_vec();
    pull_in(&s, veto.clone()).await;
    pull_in(&x, veto.clone()).await;
    assert_eq!(chain(&s).decided.len(), 1, "the node that stayed up voids the step at once");

    // The notice period (6 s) is over. C starts again: same database, same chain file.
    advance_clock(&clock, 4_500).await;
    let (lc2, url_c2) = bind().await;
    let c2 = serve(lc2, cfg_c, &url_c2);
    let at_start = (chain(&c2).decided.len(), c2.db.membership.chain.waiting());
    // The federation loop and the sweep, once a second, for nine seconds. Nobody announces
    // anything to C in that time.
    let mut before_any_pull = Vec::new();
    for _ in 0..9 {
        advance_clock(&clock, 1_000).await;
        sync_all_peers_fast(&c2).await;
        tick(&c2).await;
        before_any_pull = chain(&c2).decided.iter().map(|d| (d.seq, d.outcome.key().len() == 64, d.is_final)).collect();
    }
    let peers_known = c2.peers.list_all().len();
    // Now X announces itself again (it has new records). C pulls: the veto arrives.
    c2.peers.add_discovered(&url_x);
    sync_all_peers_fast(&c2).await;
    tick(&c2).await;
    let veto_held = veto.iter().all(|e| c2.db.has_event(&e.event_id));
    // The grace period (6 s).
    for _ in 0..8 {
        advance_clock(&clock, 1_000).await;
        sync_all_peers_fast(&c2).await;
        tick(&c2).await;
        tick(&s).await;
    }
    let (end_c, end_s) = (chain(&c2), chain(&s));
    let report = format!(
        "at its restart C had decided {} step(s) (waiting: {:?}); nine seconds later, with {peers_known} peer(s) known and no pull done: {before_any_pull:?} (step, settled, final); \
         then it pulled the veto (held: {veto_held}). At the end C applies {} anchor node(s), step 1 {:?}, alarms {}; the node that stayed up applies {}, step 1 {:?}",
        at_start.0,
        at_start.1,
        anchors(&c2).len(),
        end_c.decided.first().map(|d| (d.outcome.key() == "void", d.is_final)),
        end_c.alarms.len(),
        anchors(&s).len(),
        end_s.decided.first().map(|d| (d.outcome.key() == "void", d.is_final)),
    );
    let same = anchors(&c2) == anchors(&s);
    let _ = std::fs::remove_dir_all(&root);
    assert!(before_any_pull.is_empty() && same, "{report}");
}

// ---------------------------------------------------------------------------------------------
// 2. Rule 5. ANCHORS.md 3.5: "(A node that finds the appointment among the records of its first
//    pull was not [there].)" and "It is not established: it applies no list".
// ---------------------------------------------------------------------------------------------

/// A node that starts with no chain file and no pinned peers (a creator that lost its disk and
/// kept keys and config; any node whose operator pinned nobody). Its first pull from the first
/// peer it gets brings a genesis appointment made earlier and what the anchor nodes did since.
#[tokio::test]
async fn r7n_02_a_node_is_not_established_by_an_old_appointment_in_its_first_pull() {
    let root = temp_dir("oldappointment");
    let g = NodeKeyPair::generate();
    let (b_key, c_key, thief) = (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let dir = root.join("a");
    std::fs::create_dir_all(&dir).unwrap();
    let a_key = NodeKeyPair::load_or_create(&dir.join("node.key")).unwrap();
    let net_cfg = network(&g, &[&a_key], 4);
    let clock = Arc::new(AtomicU64::new(0));
    let mut cfg_a = node_cfg(&root, "a", &net_cfg);
    cfg_a.clock_offset_ms = clock.clone();
    cfg_a.federation.enabled = false; // ADAPTED: A stands for a node that decided
    as_creator(&cfg_a);
    let (la, url_a) = bind().await;
    let a = serve(la, cfg_a, &url_a);
    let net = a.db.network.network_id.clone();
    tick(&a).await;
    // Long ago: the genesis key names [a, b]. Then a and b admit c (step 1 of epoch 1).
    pull_in(&a, vec![appoint(&g, &net, 1, &[&a_key, &b_key])]).await;
    assert_eq!(anchors(&a), keys_of(&[&a_key, &b_key]));
    tick(&a).await;
    pull_in(&a, [&a_key, &b_key].map(|k| step_at(k, &net, 1, 1, &[&a_key, &b_key, &c_key], &clock)).to_vec()).await;
    for _ in 0..10 {
        advance_clock(&clock, 1_000).await;
        tick(&a).await;
    }
    assert_eq!(anchors(&a), keys_of(&[&a_key, &b_key, &c_key]), "the node that was there");
    // Later the old keys of a and b sign another list for that step: an alarm on A, nothing else.
    pull_in(&a, [&a_key, &b_key].map(|k| step_at(k, &net, 1, 1, &[&thief], &clock)).to_vec()).await;
    tick(&a).await;
    tick(&a).await;
    assert_eq!((anchors(&a), chain(&a).alarms.len()), (keys_of(&[&a_key, &b_key, &c_key]), 1));

    // N starts: no chain file, no pinned peers.
    let mut cfg_n = node_cfg(&root, "n", &net_cfg);
    cfg_n.clock_offset_ms = clock.clone();
    let (ln, url_n) = bind().await;
    let n = serve(ln, cfg_n, &url_n);
    assert!(!n.db.is_established() && anchors(&n).is_empty());
    assert_eq!(get(&format!("{url_n}/api/ready")).await.0, 503);
    // Its first peer (A announced itself, or was found through another peer), its first pull.
    n.peers.add_discovered(&url_a);
    sync_all_peers_fast(&n).await;
    let after_first_pull = (n.db.is_established(), anchors(&n), get(&format!("{url_n}/api/ready")).await.0);
    for _ in 0..7 {
        advance_clock(&clock, 1_000).await;
        sync_all_peers_fast(&n).await;
        tick(&n).await;
    }
    let end = chain(&n);
    let report = format!(
        "after its first pull N is established: {}, applies {} anchor node(s) (A: 3), /api/ready {}; seven seconds later it has decided {:?} (step, void, final) and applies {} anchor node(s); waiting: {:?}",
        after_first_pull.0,
        after_first_pull.1.len(),
        after_first_pull.2,
        end.decided.iter().map(|d| (d.seq, d.outcome.key() == "void", d.is_final)).collect::<Vec<_>>(),
        anchors(&n).len(),
        n.db.membership.chain.waiting(),
    );
    let _ = std::fs::remove_dir_all(&root);
    assert!(!after_first_pull.0, "{report}");
}

// ---------------------------------------------------------------------------------------------
// 3. The alarm check reads at most 256 records per key and decided step (db/repo.rs:180-190,
//    council.rs:60). ANCHORS.md 3.4 f: "A complete proposal for a final settled step other than
//    the one it settled with is ignored and raises an alarm".
// ---------------------------------------------------------------------------------------------

/// The keys of an old step sign a second complete list for it: an alarm (control). Then each of
/// them signs 254 other lists for that step first and only then a third complete list.
#[tokio::test]
async fn r7n_03_a_second_complete_list_for_a_decided_step_raises_an_alarm_whatever_else_its_signers_stored() {
    let root = temp_dir("limit");
    let g = NodeKeyPair::generate();
    let (m1, m2, m3, x1, x2) = (
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
    );
    let clock = Arc::new(AtomicU64::new(0));
    let mut cfg = node_cfg(&root, "a", &network(&g, &[&m1, &m2, &m3], 2));
    cfg.clock_offset_ms = clock.clone();
    cfg.federation.enabled = false; // ADAPTED: a node that decides
    as_creator(&cfg);
    let (listener, url) = bind().await;
    let a = serve(listener, cfg, &url);
    let net = a.db.network.network_id.clone();
    tick(&a).await;
    // Step 1: the three leave m1 as the only anchor node. Final after notice and grace period.
    pull_in(&a, [&m1, &m2, &m3].map(|k| step_at(k, &net, 0, 1, &[&m1], &clock)).to_vec()).await;
    for _ in 0..6 {
        advance_clock(&clock, 1_000).await;
        tick(&a).await;
    }
    assert_eq!(anchors(&a), keys_of(&[&m1]));
    // Control: the three old keys sign [x1] for step 1.
    pull_in(&a, [&m1, &m2, &m3].map(|k| step_at(k, &net, 0, 1, &[&x1], &clock)).to_vec()).await;
    tick(&a).await;
    let control = chain(&a).alarms.len();
    // Each of them stores 254 one-key lists for step 1 (with the two records above: 256).
    let started = Instant::now();
    let created = clock_now(&clock);
    for (n, k) in [&m1, &m2, &m3].into_iter().enumerate() {
        let mut batch = Vec::new();
        for i in 0..254u64 {
            // (A list of its own per key: none of these is complete.)
            batch.push(council_record_for_at(k, &net, 0, 1, vec![format!("{:062x}{:02x}", i + 1, n)], created));
        }
        pull_in(&a, batch).await;
    }
    tick(&a).await;
    // And then [x2].
    pull_in(&a, [&m1, &m2, &m3].map(|k| step_at(k, &net, 0, 1, &[&x2], &clock)).to_vec()).await;
    tick(&a).await;
    tick(&a).await;
    let after = chain(&a).alarms.len();
    println!("control: {control} alarm(s); after 3 x 254 other records and a third complete list: {after} (made in {:?})", started.elapsed());
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(control, 1, "control");
    assert_eq!(after, 2, "the third complete list for step 1 (signed by all three keys of that step) raised no alarm");
}

// ---------------------------------------------------------------------------------------------
// 4. ANCHORS.md 3.6 (no notice period): "The list is a function of the records alone". The
//    reload loop of `ChainStore::advance_locked` runs at most 64 times (council.rs:1428).
// ---------------------------------------------------------------------------------------------

/// A list that is handed on 70 times, each time by its one member to the next. One node gets
/// the records in order, one in reverse order, one in a single batch. No sweep in between.
#[tokio::test]
async fn r7n_04_without_notice_period_a_long_chain_of_handovers_in_any_order() {
    let root = temp_dir("handovers");
    let g = NodeKeyPair::generate();
    let k: Vec<NodeKeyPair> = (0..=70).map(|_| NodeKeyPair::generate()).collect();
    let net_cfg = network(&g, &[&k[0]], 0);
    let mut nodes = Vec::new();
    for name in ["forward", "reverse", "batch"] {
        let (listener, url) = bind().await;
        nodes.push(serve(listener, node_cfg(&root, name, &net_cfg), &url));
    }
    let net = nodes[0].db.network.network_id.clone();
    let events: Vec<SignedEvent> = (1..=70).map(|i| step(&k[i - 1], &net, 0, i as u64, &[&k[i]])).collect();
    for ev in &events {
        pull_in(&nodes[0], vec![ev.clone()]).await;
    }
    for ev in events.iter().rev() {
        pull_in(&nodes[1], vec![ev.clone()]).await;
    }
    pull_in(&nodes[2], events.clone()).await;
    let steps: Vec<u64> = nodes.iter().map(|n| n.db.current_trust().council.steps).collect();
    let lists: Vec<Vec<String>> = nodes.iter().map(anchors).collect();
    // What the next sweep makes of it.
    for n in &nodes {
        tick(n).await;
    }
    let after_sweep: Vec<u64> = nodes.iter().map(|n| n.db.current_trust().council.steps).collect();
    println!("steps decided from the ingest alone (in order, reversed, one batch): {steps:?}; after one sweep: {after_sweep:?}");
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        lists[1] == lists[0] && lists[2] == lists[0] && steps[0] == 70,
        "steps decided from the ingest alone (in order, reversed, one batch): {steps:?}; after one sweep: {after_sweep:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// 5. The expression index `idx_ev_council` (db/mod.rs:320) and the three statements of
//    `load_council_wanted` (db/repo.rs:167-184).
// ---------------------------------------------------------------------------------------------
#[tokio::test]
async fn r7n_05_the_council_queries_use_the_council_index() {
    let root = temp_dir("plan");
    let g = NodeKeyPair::generate();
    let (m1, m2, m3) = (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let cfg = node_cfg(&root, "a", &network(&g, &[&m1, &m2, &m3], 600));
    as_creator(&cfg);
    let (listener, url) = bind().await;
    let a = serve(listener, cfg, &url);
    let net = a.db.network.network_id.clone();
    pull_in(&a, [&m1, &m2].map(|k| step(k, &net, 0, 1, &[&m1, &m2])).to_vec()).await;
    let author = m1.pubkey_hex();
    let plans: Vec<(String, Vec<String>)> = a
        .db
        .reader
        .with_conn(move |conn| {
            // ADAPTED: the statements the code runs (db/repo.rs), with their parameter counts.
            let statements: Vec<(&str, String, usize)> = bsb_mesh::db::repo::council_statements()
                .into_iter()
                .zip([1usize, 3, 4])
                .map(|((what, sql), params)| (what, sql, params))
                .collect();
            let mut out = Vec::new();
            for (what, sql, params) in statements {
                let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                let details: Vec<String> = match params {
                    1 => stmt.query_map(rusqlite::params![author], |r| r.get::<_, String>(3))?.collect::<Result<_, _>>()?,
                    3 => stmt
                        .query_map(rusqlite::params![author, 0i64, 1i64], |r| r.get::<_, String>(3))?
                        .collect::<Result<_, _>>()?,
                    _ => stmt
                        .query_map(rusqlite::params![author, 0i64, 1i64, "[]"], |r| r.get::<_, String>(3))?
                        .collect::<Result<_, _>>()?,
                };
                out.push((what.to_string(), details));
            }
            Ok(out)
        })
        .await
        .unwrap();
    for (what, details) in &plans {
        println!("{what}: {details:?}");
    }
    let _ = std::fs::remove_dir_all(&root);
    for (what, details) in &plans {
        assert!(details.iter().any(|d| d.contains("idx_ev_council")), "{what}: {details:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// 6. F7 again: `/fed/v1/council?detail=1` lists 64 proposals, "the pending ones first, then by
//    number of signatures" (api/fed.rs:459-476). `council sign --proposal` finds only listed
//    ones (council_cli.rs:425-432); `council status` shows only listed ones.
// ---------------------------------------------------------------------------------------------

/// One member proposes to admit m4. The two others each sign 64 other lists for the step.
#[tokio::test]
async fn r7n_06_a_proposal_that_waits_for_signatures_is_listed_whatever_else_two_members_sign() {
    let root = temp_dir("listed");
    let g = NodeKeyPair::generate();
    let (m1, m2, m3, m4) =
        (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let cfg = node_cfg(&root, "a", &network(&g, &[&m1, &m2, &m3], 600));
    as_creator(&cfg);
    let (listener, url) = bind().await;
    let a = serve(listener, cfg, &url);
    let net = a.db.network.network_id.clone();
    tick(&a).await;
    let honest_id = proposal_id(&net, 0, 1, &keys_of(&[&m1, &m2, &m3, &m4]));
    pull_in(&a, vec![step(&m1, &net, 0, 1, &[&m1, &m2, &m3, &m4])]).await;
    let mut junk = Vec::new();
    for i in 0..64u64 {
        let list = vec![format!("{:064x}", i + 1)];
        junk.push(council_record_for(&m2, &net, 0, 1, list.clone()));
        junk.push(council_record_for(&m3, &net, 0, 1, list));
    }
    pull_in(&a, junk).await;
    let st = get_json(&format!("{url}/fed/v1/council?detail=1&signer={}", m1.pubkey_hex())).await;
    let listed = st["proposals"].as_array().unwrap();
    let shown = listed.iter().any(|p| p["id"] == honest_id.as_str());
    let own = st["signed_by_signer"].as_array().map(|v| v.len()).unwrap_or(0);
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        shown,
        "{} of {} proposals listed; the one m1 made is not among them (`council status` does not show it, `council sign --proposal {}` finds nothing); signed_by_signer for m1 has {own} entry",
        listed.len(),
        st["proposals_total"],
        &honest_id[..10],
    );
}

// ---------------------------------------------------------------------------------------------
// 7. Cost (measurement): what one CURRENT member can make every node load on every pass. The
//    pass reads every record of every current member for every step from the one in progress
//    on (db/repo.rs:173-179: `seq >= ?3`, no limit).
// ---------------------------------------------------------------------------------------------
#[tokio::test]
async fn r7n_07_cost_of_a_current_members_records_per_sweep() {
    let root = temp_dir("cost");
    let g = NodeKeyPair::generate();
    let (m1, m2, m3) = (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let cfg = node_cfg(&root, "a", &network(&g, &[&m1, &m2, &m3], 600));
    as_creator(&cfg);
    let (listener, url) = bind().await;
    let a = serve(listener, cfg, &url);
    let net = a.db.network.network_id.clone();
    tick(&a).await;
    async fn sweep_ms(a: &AppState) -> f64 {
        let started = Instant::now();
        for _ in 0..5 {
            tick(a).await;
        }
        started.elapsed().as_secs_f64() * 1000.0 / 5.0
    }
    let before = sweep_ms(&a).await;
    // m3 signs N lists of 32 keys each, for steps far ahead.
    let n = 1_000u64;
    let started = Instant::now();
    let all_events: Vec<SignedEvent> = std::thread::scope(|scope| {
        let chunks = 4u64;
        let per = n.div_ceil(chunks);
        let handles: Vec<_> = (0..chunks)
            .map(|c| {
                let start = c * per;
                let end = ((c + 1) * per).min(n);
                let m3_ref = &m3;
                let net_ref = &net;
                scope.spawn(move || {
                    let mut v = Vec::with_capacity((end - start) as usize);
                    for i in start..end {
                        let list: Vec<String> = (0..32u64).map(|k| format!("{:060x}{:04x}", i, k)).collect();
                        v.push(council_record_for(m3_ref, net_ref, 0, 1_000 + i, list));
                    }
                    v
                })
            })
            .collect();
        let mut merged = Vec::with_capacity(n as usize);
        for h in handles {
            merged.extend(h.join().unwrap());
        }
        merged
    });
    for chunk in all_events.chunks(500) {
        pull_in(&a, chunk.to_vec()).await;
    }
    let made = started.elapsed();
    let after = sweep_ms(&a).await;
    let started = Instant::now();
    let _ = get(&format!("{url}/fed/v1/council?detail=1")).await;
    let detail = started.elapsed();
    println!(
        "sweep: {before:.2} ms before, {after:.2} ms after {n} records of a CURRENT member for later steps (made and stored in {made:?}): {:.1} microseconds per record and sweep; GET /fed/v1/council?detail=1 {detail:?}",
        (after - before) * 1000.0 / n as f64
    );
    assert_eq!(anchors(&a), keys_of(&[&m1, &m2, &m3]));
    let _ = std::fs::remove_dir_all(&root);
}
