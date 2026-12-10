//! Rule set 5: the anchor nodes change their own list (docs/ANCHORS.md section 3).
//!
//! - Without a notice period the list follows from the records alone, in any order.
//! - With one, a complete change waits out the period on each node's own clock, takes effect
//!   after the grace period, and a second complete list that turns up later is an alarm and
//!   nothing else.
//! - A node that joins takes the list's history from its pinned peers, serves nothing before
//!   it has it, and follows them through a change.
//!
//! The notice period of these test networks is a few seconds; that is part of their definition.

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::council::{ChainState, ChainStore, PeerReport};
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::sync_one_peer_fast;
use bsb_mesh::network::NetworkConfig;
use bsb_mesh::protocol::{
    now_unix_ms, CouncilAppointPayload, EventKind, EventOrigin, SegmentSubmitPayload, SignedEvent,
    TrustAction, TrustAttestPayload, TrustSubjectType,
};
use bsb_mesh::state::AppState;
use serde_json::Value;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;

const SUBMIT_BITS: u32 = 8;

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

/// One network definition for every node of a test.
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

/// What `bsb-mesh init --new-network` leaves behind for the node that creates a network.
fn as_creator(cfg: &Config) {
    // (ADAPTED for draft 4: the file names the definition it was made for.)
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

fn council_record_at(kp: &NodeKeyPair, network: &str, epoch: u64, seq: u64, anchors: &[&NodeKeyPair], created_at: u64) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::CouncilAppoint,
        serde_json::to_value(CouncilAppointPayload { network: network.into(), epoch, seq, anchors: keys_of(anchors) })
            .unwrap(),
        created_at,
        SUBMIT_BITS,
    )
    .unwrap()
}

fn council_record(kp: &NodeKeyPair, network: &str, epoch: u64, seq: u64, anchors: &[&NodeKeyPair]) -> SignedEvent {
    council_record_at(kp, network, epoch, seq, anchors, now_unix_ms())
}

/// An anchor node's signature under "after step `seq` of `epoch` the list is `anchors`".
fn step(kp: &NodeKeyPair, network: &str, epoch: u64, seq: u64, anchors: &[&NodeKeyPair]) -> SignedEvent {
    council_record(kp, network, epoch, seq, anchors)
}

fn step_at(kp: &NodeKeyPair, network: &str, epoch: u64, seq: u64, anchors: &[&NodeKeyPair], clock: &AtomicU64) -> SignedEvent {
    council_record_at(kp, network, epoch, seq, anchors, clock_now(clock))
}

/// A genesis appointment.
fn appoint(genesis: &NodeKeyPair, network: &str, number: u64, anchors: &[&NodeKeyPair]) -> SignedEvent {
    council_record(genesis, network, number, 0, anchors)
}

fn appoint_at(genesis: &NodeKeyPair, network: &str, number: u64, anchors: &[&NodeKeyPair], clock: &AtomicU64) -> SignedEvent {
    council_record_at(genesis, network, number, 0, anchors, clock_now(clock))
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

async fn ingest(state: &AppState, events: Vec<SignedEvent>) {
    let n = events.len();
    let res = state.verify_and_ingest_batch(events, IngestSource::DirectPost).await.unwrap();
    assert_eq!(res.accepted + res.duplicates, n, "{:?}", res.errors);
}

/// What the node's once-a-minute sweep does.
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

/// How many segments the node serves for a video (0 also when it serves none at all).
async fn served(url: &str, video: &str) -> usize {
    let (_, body) = get(&format!("{url}/api/skipSegments?videoID={video}")).await;
    serde_json::from_str::<Value>(&body).ok().and_then(|v| v.as_array().map(|a| a.len())).unwrap_or(0)
}

/// 1. No notice period: more than two thirds of the current list change it, step by step; the
///    same records in another order give the same list; the genesis key overrides everything.
#[tokio::test]
async fn without_a_notice_period_the_anchor_nodes_change_their_list_in_any_order() {
    let root = temp_dir("immediate");
    let g = NodeKeyPair::generate();
    let (m1, m2, m3, m4, stranger) = (
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
    );
    let net_cfg = network(&g, &[&m1, &m2, &m3], 0);
    let x = AppState::build(node_cfg(&root, "x", &net_cfg)).unwrap();
    let y = AppState::build(node_cfg(&root, "y", &net_cfg)).unwrap();
    let net = x.db.network.network_id.clone();
    assert_eq!(net, y.db.network.network_id);
    assert_eq!(anchors(&x), keys_of(&[&m1, &m2, &m3]));

    // Step 1: all three (it takes three of three) admit m4.
    let admit = [&m1, &m2, &m3].map(|k| step(k, &net, 0, 1, &[&m1, &m2, &m3, &m4]));
    ingest(&x, admit[..2].to_vec()).await;
    assert_eq!(anchors(&x), keys_of(&[&m1, &m2, &m3]), "two of three is not more than two thirds");
    ingest(&x, admit[2..].to_vec()).await;
    assert_eq!(anchors(&x), keys_of(&[&m1, &m2, &m3, &m4]));
    // Step 2: three of the four (the new member among them) drop m3.
    let drop_m3 = [&m1, &m2, &m4].map(|k| step(k, &net, 0, 2, &[&m1, &m2, &m4]));
    ingest(&x, drop_m3.to_vec()).await;
    assert_eq!(anchors(&x), keys_of(&[&m1, &m2, &m4]));
    // Nobody else moves the list: a stranger, the member that was dropped, and members signing
    // for a step that is not the next one.
    let noise = vec![
        step(&stranger, &net, 0, 3, &[&stranger]),
        step(&m3, &net, 0, 3, &[&m3]),
        step(&m1, &net, 0, 5, &[&m1]),
        step(&m2, &net, 0, 5, &[&m1]),
        step(&m4, &net, 0, 5, &[&m1]),
        appoint(&m1, &net, 1, &[&m1]),
    ];
    ingest(&x, noise.clone()).await;
    assert_eq!(anchors(&x), keys_of(&[&m1, &m2, &m4]));

    // The same records the other way round, one at a time.
    let mut all: Vec<SignedEvent> = [admit.to_vec(), drop_m3.to_vec(), noise].concat();
    all.reverse();
    for ev in all {
        ingest(&y, vec![ev]).await;
    }
    assert_eq!(anchors(&y), anchors(&x));
    assert_eq!(chain(&y).digest(), chain(&x).digest());
    assert_eq!(x.db.current_trust().council.steps, 2);

    // The genesis key names another list: the steps before it are history, and the anchor nodes
    // go on from the new list.
    let fire = appoint(&g, &net, 1, &[&m3]);
    let next = step(&m3, &net, 1, 1, &[&m1, &m3]);
    ingest(&x, vec![fire.clone()]).await;
    assert_eq!(anchors(&x), keys_of(&[&m3]));
    ingest(&x, vec![next.clone()]).await;
    ingest(&y, vec![next, fire]).await;
    for n in [&x, &y] {
        assert_eq!(anchors(n), keys_of(&[&m1, &m3]));
        let council = n.db.current_trust().council.clone();
        assert_eq!((council.epoch, council.steps), (1, 1));
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// 2. With a notice period: a complete change is pending for the period, then settled, then in
///    force one grace period later; what the new list changes about hidden segments follows on
///    the clock, without any new record; a second complete list for that step arriving later
///    raises an alarm and changes nothing.
#[tokio::test]
async fn a_change_waits_out_the_notice_period_and_a_late_second_list_is_only_an_alarm() {
    let root = temp_dir("notice");
    let g = NodeKeyPair::generate();
    let (m2, m3, user) = (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let dir = root.join("a");
    std::fs::create_dir_all(&dir).unwrap();
    let m1 = NodeKeyPair::load_or_create(&dir.join("node.key")).unwrap();
    let clock = Arc::new(AtomicU64::new(0));
    let mut cfg = node_cfg(&root, "a", &network(&g, &[&m1, &m2, &m3], 2));
    cfg.clock_offset_ms = clock.clone();
    as_creator(&cfg);
    let (a, url) = spawn(cfg).await;
    let net = a.db.network.network_id.clone();
    assert_eq!(anchors(&a), keys_of(&[&m1, &m2, &m3]));
    // (What the federation loop finds out after a moment: this node knows no peer at all, so it
    // has nobody to hear from before it decides.)
    a.db.membership.chain.set_alone(true);
    tick(&a).await;

    // A segment m1 wants hidden: one of three anchor nodes does not decide that.
    let seg = submit(&user, "BV1council");
    ingest(&a, vec![seg.clone(), hide(&m1, &seg.event_id)]).await;
    assert_eq!(served(&url, "BV1council").await, 1);

    // The three agree to leave m1 as the only anchor node. Two signatures: a proposal, no more.
    let alone = [&m1, &m2, &m3].map(|k| step(k, &net, 0, 1, &[&m1]));
    ingest(&a, alone[..2].to_vec()).await;
    let st = get_json(&format!("{url}/fed/v1/council?detail=1")).await;
    assert_eq!(st["proposals"][0]["signers"].as_array().unwrap().len(), 2);
    assert_eq!(st["proposals"][0]["complete"], false);
    assert_eq!(st["pending"].as_array().unwrap().len(), 0);
    assert_eq!((st["needed"].as_u64(), st["step_in_progress"].as_u64()), (Some(3), Some(1)));

    // The third signature completes it: pending, nothing changes yet.
    ingest(&a, alone[2..].to_vec()).await;
    let st = get_json(&format!("{url}/fed/v1/council")).await;
    assert_eq!(st["pending"].as_array().unwrap().len(), 1);
    assert_eq!(st["ripe"], Value::Null);
    assert_eq!(anchors(&a), keys_of(&[&m1, &m2, &m3]));
    let def = get_json(&format!("{url}/fed/v1/network-definition")).await;
    assert_eq!(def["council"]["pending"].as_array().unwrap().len(), 1);
    assert_eq!(def["council_notice_secs"], 2);

    // The notice period passes: settled, and still not in force.
    advance_clock(&clock, 2_200).await;
    tick(&a).await;
    assert_eq!(chain(&a).decided.len(), 1);
    assert_eq!(anchors(&a), keys_of(&[&m1, &m2, &m3]), "a settled list waits out the grace period");
    assert_eq!(served(&url, "BV1council").await, 1);
    // The grace period passes: in force, and with it what m1 said about the segment.
    advance_clock(&clock, 2_200).await;
    tick(&a).await;
    assert_eq!(anchors(&a), keys_of(&[&m1]));
    assert_eq!(served(&url, "BV1council").await, 0, "the lone anchor node's hide decides now");
    assert_eq!(a.db.current_trust().council.steps, 1);

    // Much later the three keys sign another outcome for step 1 (stolen keys, or members who
    // want the old days back): ignored, and one alarm.
    ingest(&a, [&m1, &m2, &m3].map(|k| step_at(k, &net, 0, 1, &[&m2, &m3], &clock)).to_vec()).await;
    tick(&a).await;
    tick(&a).await;
    assert_eq!(anchors(&a), keys_of(&[&m1]));
    let st = get_json(&format!("{url}/fed/v1/council")).await;
    assert_eq!(st["alarms"].as_array().unwrap().len(), 1);
    assert_eq!(st["alarms"][0]["seq"], 1);
    assert_eq!(st["decided"].as_array().unwrap().len(), 1);

    // The genesis key still overrides, at once.
    ingest(&a, vec![appoint_at(&g, &net, 1, &[&m2, &m3], &clock)]).await;
    assert_eq!(anchors(&a), keys_of(&[&m2, &m3]));
    assert_eq!(served(&url, "BV1council").await, 1);
    let _ = std::fs::remove_dir_all(&root);
}

/// 3. A node that joins a network with a notice period was not there for the list's history.
///    It applies no list and serves nothing until more than half of its pinned peers tell it
///    (and the records bear them out); a forged second list for an old step does not reach it
///    that way. Without pinned peers it waits for its operator. Then it follows a live change
///    together with its pinned peer.
#[tokio::test]
async fn a_node_that_joins_takes_the_list_from_its_pinned_peers() {
    let root = temp_dir("join");
    let g = NodeKeyPair::generate();
    let (b_key, c_key, thief_list) = (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let dir = root.join("a");
    std::fs::create_dir_all(&dir).unwrap();
    let a_key = NodeKeyPair::load_or_create(&dir.join("node.key")).unwrap();
    let net_cfg = network(&g, &[&a_key], 3);
    let clock = Arc::new(AtomicU64::new(0));
    let mut cfg_a = node_cfg(&root, "a", &net_cfg);
    cfg_a.clock_offset_ms = clock.clone();
    as_creator(&cfg_a);
    let (a, url_a) = spawn(cfg_a).await;
    let net = a.db.network.network_id.clone();
    // (At first the creator knows no peer at all.)
    a.db.membership.chain.set_alone(true);
    tick(&a).await;

    // The network grows from its one seed: a admits b.
    ingest(&a, vec![step_at(&a_key, &net, 0, 1, &[&a_key, &b_key], &clock)]).await;
    advance_clock(&clock, 3_200).await;
    tick(&a).await;
    advance_clock(&clock, 3_200).await;
    tick(&a).await;
    assert_eq!(anchors(&a), keys_of(&[&a_key, &b_key]));
    // Later the seed's key is stolen and signs another outcome for step 1. One key was the whole
    // list then, so the forgery is complete; the node that was there ignores it.
    ingest(&a, vec![step_at(&a_key, &net, 0, 1, &[&thief_list], &clock)]).await;
    tick(&a).await;
    assert_eq!(anchors(&a), keys_of(&[&a_key, &b_key]));
    assert_eq!(chain(&a).alarms.len(), 1);

    // B joins with A as its pinned peer. Before it has heard from A it applies no list.
    let mut cfg_b = node_cfg(&root, "b", &net_cfg);
    cfg_b.clock_offset_ms = clock.clone();
    cfg_b.federation.pinned_peers = vec![url_a.clone()];
    let (b, url_b) = spawn(cfg_b).await;
    assert!(anchors(&b).is_empty() && !b.db.is_established());
    assert_eq!(get(&format!("{url_b}/api/ready")).await.0, 503);
    assert_eq!(get(&format!("{url_b}/api/skipSegments?videoID=BV1x")).await.0, 503);
    let report: PeerReport = serde_json::from_value(get_json(&format!("{url_b}/fed/v1/council")).await).unwrap();
    assert!(!report.established && report.decided.is_empty());
    // One round with A: the records (both lists for step 1), then A's word for which one it was.
    sync_one_peer_fast(&b, &url_a).await.unwrap();
    assert!(b.db.is_established());
    assert_eq!(anchors(&b), keys_of(&[&a_key, &b_key]));
    assert_eq!(chain(&b).digest(), chain(&a).digest());
    assert_eq!(get(&format!("{url_b}/api/ready")).await.0, 200);
    let st = get_json(&format!("{url_b}/fed/v1/council")).await;
    assert_eq!(
        st["pinned_peers"],
        serde_json::json!({"pinned": 1, "answered": 1, "agree": 1, "differ": 0, "elsewhere": 0})
    );

    // C has the same records and nobody to ask: it decides nothing, whatever the records say,
    // until its operator takes the history from a node by name (`bsb-mesh council adopt`).
    let mut cfg_c = node_cfg(&root, "c", &net_cfg);
    cfg_c.clock_offset_ms = clock.clone();
    let (c, url_c) = spawn(cfg_c).await;
    sync_one_peer_fast(&c, &url_a).await.unwrap();
    tick(&c).await;
    assert!(anchors(&c).is_empty() && !c.db.is_established());
    assert!(c.db.membership.chain.waiting().unwrap().starts_with("not established"));
    assert_eq!(get(&format!("{url_c}/api/ready")).await.0, 503);
    {
        let path = ChainStore::path_for(&root.join("c").join("bsb-mesh.db"));
        let records =
            c.db.reader.with_conn(|conn| bsb_mesh::db::repo::load_all_council_records(conn)).await.unwrap();
        let report: PeerReport = serde_json::from_value(get_json(&format!("{url_a}/fed/v1/council")).await).unwrap();
        let rules = c.db.membership.council.clone();
        let adopt_now = c.now_ms();
        let taken = ChainStore::update_file(&path, |on_disk| {
            let mut chain = on_disk.unwrap();
            let taken = chain.adopt(&rules, &records, &report, adopt_now)?;
            Ok((chain, taken))
        })
        .unwrap();
        assert_eq!(taken, 1);
    }
    tick(&c).await;
    assert_eq!(anchors(&c), keys_of(&[&a_key, &b_key]));
    assert_eq!(chain(&c).digest(), chain(&a).digest());

    // A live change: a and b (two of two) admit c_key. B hears of it from A.
    ingest(
        &a,
        vec![
            step_at(&a_key, &net, 0, 2, &[&a_key, &b_key, &c_key], &clock),
            step_at(&b_key, &net, 0, 2, &[&a_key, &b_key, &c_key], &clock),
        ],
    )
    .await;
    sync_one_peer_fast(&b, &url_a).await.unwrap();
    assert_eq!((chain(&a).pending.len(), chain(&b).pending.len()), (1, 1));
    advance_clock(&clock, 3_300).await;
    // B's own period is over, but it has not heard from its pinned peer since: it waits.
    tick(&b).await;
    assert!(chain(&b).decided.len() == 1 && b.db.membership.chain.waiting().is_some());
    // A (which by now pulls from B like from any peer it knows) settles; B hears and goes with
    // it; neither applies the list before the grace period.
    sync_one_peer_fast(&a, &url_b).await.unwrap();
    tick(&a).await;
    sync_one_peer_fast(&b, &url_a).await.unwrap();
    tick(&b).await;
    assert_eq!((chain(&a).decided.len(), chain(&b).decided.len()), (2, 2));
    assert_eq!(anchors(&b), keys_of(&[&a_key, &b_key]));
    assert!(chain(&b).decided[1].is_final == false && chain(&a).decided[1].is_final == false);
    advance_clock(&clock, 3_300).await;
    tick(&a).await;
    // B's decision is final once it has stood AND its pinned peer says the same.
    tick(&b).await;
    sync_one_peer_fast(&b, &url_a).await.unwrap();
    tick(&b).await;
    for n in [&a, &b] {
        assert_eq!(anchors(n), keys_of(&[&a_key, &b_key, &c_key]));
    }
    assert_eq!(chain(&b).digest(), chain(&a).digest());
    let _ = std::fs::remove_dir_all(&root);
}
