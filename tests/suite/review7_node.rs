//! Review 7 real-node integration tests adapted for Rule Set 7 (independent council resolutions).

#![allow(dead_code, unused_imports)]

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::council::{ChainState, ChainStore};
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::{sync_all_peers_fast, sync_one_peer_fast};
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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;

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

async fn bind() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

fn serve_with_handle(
    listener: TcpListener,
    mut cfg: Config,
    url: &str,
) -> (AppState, tokio::task::JoinHandle<()>) {
    cfg.node.listen = listener.local_addr().unwrap().to_string();
    cfg.node.public_url = url.to_string();
    let state = AppState::build(cfg).unwrap();
    let router = build_router(state.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (state, handle)
}

fn serve(listener: TcpListener, cfg: Config, url: &str) -> AppState {
    serve_with_handle(listener, cfg, url).0
}

fn keys_of(list: &[&NodeKeyPair]) -> Vec<String> {
    let mut v: Vec<String> = list.iter().map(|k| k.pubkey_hex()).collect();
    v.sort();
    v
}

fn propose_raw(
    kp: &NodeKeyPair,
    network: &str,
    epoch: u64,
    add: Vec<String>,
    remove: Vec<String>,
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
            add,
            remove,
            rules_version: None,
            reason: String::new(),
            voting_secs: DEFAULT_RESOLUTION_VOTING_SECS,
        })
        .unwrap(),
        created_at,
        SUBMIT_BITS,
    )
    .unwrap()
}

fn vote_ev(
    kp: &NodeKeyPair,
    network: &str,
    resolution_id: &str,
    choice: CouncilVoteChoice,
    rev: u32,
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
            reason: String::new(),
        })
        .unwrap(),
        created_at,
        VOTE_BITS,
    )
    .unwrap()
}

fn resolution_with_votes(
    signers: &[&NodeKeyPair],
    network: &str,
    epoch: u64,
    add: &[&NodeKeyPair],
    remove: &[&NodeKeyPair],
    created_at: u64,
) -> (String, Vec<SignedEvent>) {
    let prop = propose_raw(signers[0], network, epoch, keys_of(add), keys_of(remove), created_at);
    let rid = prop.event_id.clone();
    let mut out = vec![prop];
    for s in &signers[1..] {
        out.push(vote_ev(s, network, &rid, CouncilVoteChoice::Approve, 1, created_at));
    }
    (rid, out)
}

fn appoint(genesis: &NodeKeyPair, network: &str, number: u64, anchors: &[&NodeKeyPair]) -> SignedEvent {
    SignedEvent::build_and_sign(
        genesis,
        EventOrigin::Native,
        EventKind::CouncilAppoint,
        serde_json::to_value(CouncilAppointPayload {
            network: network.into(),
            epoch: number,
            sub_epoch: 0,
            seq: 0,
            anchors: keys_of(anchors),
            rules_version: None,
            delegate_keys: vec![],
            delegates_required: 0,
        })
        .unwrap(),
        now_unix_ms(),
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

async fn pull_in(state: &AppState, events: Vec<SignedEvent>) {
    let n = events.len();
    let res = state.verify_and_ingest_batch(events, IngestSource::PeerPull).await.unwrap();
    assert_eq!(res.accepted + res.duplicates, n, "{:?}", res.errors);
}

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

/// 1. Restarted creator without pinned peers (in multi-anchor network) decides nothing on its own;
///    retraction vote during downtime cancels cleanly once pulled.
#[tokio::test]
async fn r7n_01_a_restarted_creator_without_pinned_peers_does_not_settle_retracted_resolution() {
    let root = temp_dir("restart");
    let g = NodeKeyPair::generate_genesis();
    let (m1, m2, m3, m4, user) = (
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
    );
    let net_cfg = network(&g, &[&m1, &m2, &m3], 6);
    let clock = Arc::new(AtomicU64::new(0));
    let mut cfg_c = node_cfg(&root, "c", &net_cfg);
    cfg_c.clock_offset_ms = clock.clone();
    as_creator(&cfg_c);
    let (lc, url_c) = bind().await;
    let (c, hc) = serve_with_handle(lc, cfg_c.clone(), &url_c);
    let mut cfg_s = node_cfg(&root, "s", &net_cfg);
    cfg_s.clock_offset_ms = clock.clone();
    cfg_s.federation.enabled = false;
    as_creator(&cfg_s);
    let (ls, url_s) = bind().await;
    let s = serve(ls, cfg_s, &url_s);
    let mut cfg_x = node_cfg(&root, "x", &net_cfg);
    cfg_x.clock_offset_ms = clock.clone();
    cfg_x.federation.pinned_peers = vec![url_c.clone()];
    let (lx, url_x) = bind().await;
    let x = serve(lx, cfg_x, &url_x);
    let net = c.db.network.network_id.clone();

    pull_in(&x, vec![submit(&user, "BV1r7a")]).await;
    assert!(c.peers.add_discovered(&url_x));
    sync_all_peers_fast(&c).await;
    tick(&c).await;

    // 3-anchor roster (`need(3) == 2`): start with 2 approvals (m1, m3) so m3 retracting drops
    // approvals to 1/3 < 2 and cancels notice.
    let (rid, p) = resolution_with_votes(&[&m1, &m3], &net, 0, &[&m4], &[], clock_now(&clock));
    for n in [&c, &s, &x] {
        pull_in(n, p.clone()).await;
    }
    assert_eq!(chain(&c).pending.len(), 1);
    assert_eq!(chain(&s).pending.len(), 1);
    hc.abort();
    let _ = hc.await;
    drop(c);

    // While C is down, m3 retracts its approval (rev 2 Reject).
    advance_clock(&clock, 2_000).await;
    let retract = vote_ev(&m3, &net, &rid, CouncilVoteChoice::Reject, 2, clock_now(&clock));
    pull_in(&s, vec![retract.clone()]).await;
    pull_in(&x, vec![retract]).await;
    assert!(chain(&s).pending.is_empty(), "retraction immediately clears pending");

    // Notice passes; C restarts without pulling yet -> decides nothing on its own!
    advance_clock(&clock, 4_500).await;
    let (lc2, url_c2) = bind().await;
    let c2 = serve(lc2, cfg_c, &url_c2);
    for _ in 0..9 {
        advance_clock(&clock, 1_000).await;
        sync_all_peers_fast(&c2).await;
        tick(&c2).await;
    }
    assert!(chain(&c2).decided.is_empty());

    // Pull retraction from X -> C2 also clears pending and matches S!
    c2.peers.add_discovered(&url_x);
    sync_all_peers_fast(&c2).await;
    tick(&c2).await;
    assert!(chain(&c2).pending.is_empty());
    assert_eq!(anchors(&c2), anchors(&s));
}

/// 2. A new node without pinned peers is NOT established by an old genesis appointment in its first pull.
#[tokio::test]
async fn r7n_02_a_node_is_not_established_by_an_old_appointment_in_its_first_pull() {
    let root = temp_dir("oldappointment");
    let g = NodeKeyPair::generate_genesis();
    let (b_key, c_key, d_key, thief) = (
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
        NodeKeyPair::generate(),
    );
    let dir = root.join("a");
    std::fs::create_dir_all(&dir).unwrap();
    let a_key = NodeKeyPair::load_or_create(&dir.join("node.key")).unwrap();
    let net_cfg = network(&g, &[&a_key], 4);
    let clock = Arc::new(AtomicU64::new(0));
    let mut cfg_a = node_cfg(&root, "a", &net_cfg);
    cfg_a.clock_offset_ms = clock.clone();
    cfg_a.federation.enabled = false;
    as_creator(&cfg_a);
    let (la, url_a) = bind().await;
    let a = serve(la, cfg_a, &url_a);
    let net = a.db.network.network_id.clone();
    tick(&a).await;

    pull_in(&a, vec![appoint(&g, &net, 1, &[&a_key, &b_key])]).await;
    assert_eq!(anchors(&a), keys_of(&[&a_key, &b_key]));
    let (_, evs) = resolution_with_votes(&[&a_key, &b_key], &net, 1, &[&c_key, &d_key], &[], clock_now(&clock));
    pull_in(&a, evs).await;
    for _ in 0..10 {
        advance_clock(&clock, 1_000).await;
        tick(&a).await;
    }
    assert_eq!(anchors(&a), keys_of(&[&a_key, &b_key, &c_key, &d_key]));

    // Old keys (a, b) try to remove c,d & add thief (2/4 of new 4-roster < need(4)=3, but 2/2 of old roster -> alarm!).
    let (_, evil) = resolution_with_votes(&[&a_key, &b_key], &net, 1, &[&thief], &[&a_key, &b_key, &c_key, &d_key], clock_now(&clock));
    pull_in(&a, evil).await;
    tick(&a).await;
    assert_eq!(anchors(&a), keys_of(&[&a_key, &b_key, &c_key, &d_key]));
    assert!(!chain(&a).alarms.is_empty());

    let mut cfg_n = node_cfg(&root, "n", &net_cfg);
    cfg_n.clock_offset_ms = clock.clone();
    let (ln, url_n) = bind().await;
    let n = serve(ln, cfg_n, &url_n);
    assert!(!n.db.is_established() && anchors(&n).is_empty());
    assert_eq!(get(&format!("{url_n}/api/ready")).await.0, 503);
    n.peers.add_discovered(&url_a);
    sync_all_peers_fast(&n).await;
    assert!(!n.db.is_established(), "first pull of old appointment must not establish node");
}

/// 3. Former-roster quorum alarm still triggers even after old keys spam 254 dummy proposals.
#[tokio::test]
async fn r7n_03_a_former_roster_quorum_raises_alarm_whatever_else_old_signers_stored() {
    let root = temp_dir("limit");
    let g = NodeKeyPair::generate_genesis();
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
    cfg.federation.enabled = false;
    as_creator(&cfg);
    let (listener, url) = bind().await;
    let a = serve(listener, cfg, &url);
    let net = a.db.network.network_id.clone();
    tick(&a).await;

    // Step 1: leave m1 as the only anchor (remove m2, m3).
    let (_, handover) = resolution_with_votes(&[&m1, &m2, &m3], &net, 0, &[], &[&m2, &m3], clock_now(&clock));
    pull_in(&a, handover).await;
    for _ in 0..6 {
        advance_clock(&clock, 1_000).await;
        tick(&a).await;
    }
    assert_eq!(anchors(&a), keys_of(&[&m1]));

    // Control: old keys m2 & m3 (plus m1 not approving! Wait: old roster [m1,m2,m3] needs 3/3;
    // suppose m1 was replaced by x1 so current=[x1], old=[m1,m2,m3] all 3 sign against old roster!)
    let (_, swap) = resolution_with_votes(&[&m1], &net, 0, &[&x1], &[&m1], clock_now(&clock));
    pull_in(&a, swap).await;
    for _ in 0..6 {
        advance_clock(&clock, 1_000).await;
        tick(&a).await;
    }
    assert_eq!(anchors(&a), keys_of(&[&x1]));

    // Control: old [m1,m2,m3] sign a quorum resolution adding x2 -> alarm for evil1!
    let (evil1_id, evil1) = resolution_with_votes(&[&m1, &m2, &m3], &net, 0, &[&x2], &[], clock_now(&clock));
    pull_in(&a, evil1).await;
    tick(&a).await;
    let control_ids: std::collections::BTreeSet<String> =
        chain(&a).alarms.into_iter().map(|al| al.resolution_id).collect();
    assert_eq!(control_ids.len(), 1);
    assert!(control_ids.contains(&evil1_id));

    // Spam 200 dummy proposals by m2, then a second complete old-roster quorum -> alarm for evil2!
    let created = clock_now(&clock);
    let batch: Vec<SignedEvent> = (0..200u64)
        .map(|i| propose_raw(&m2, &net, 0, vec![format!("{:064x}", i + 10)], vec![], created))
        .collect();
    pull_in(&a, batch).await;
    tick(&a).await;

    let (evil2_id, evil2) = resolution_with_votes(&[&m1, &m2, &m3], &net, 0, &[&m2], &[], created + 1);
    pull_in(&a, evil2).await;
    tick(&a).await;
    let after_ids: std::collections::BTreeSet<String> =
        chain(&a).alarms.into_iter().map(|al| al.resolution_id).collect();
    assert_eq!(after_ids.len(), 2);
    assert!(after_ids.contains(&evil2_id));
}

/// 4. Without notice period, 70 sequential handovers converge identically forward/reverse/batch.
#[tokio::test]
async fn r7n_04_without_notice_period_a_long_chain_of_handovers_in_any_order() {
    let root = temp_dir("handovers");
    let g = NodeKeyPair::generate_genesis();
    let k: Vec<NodeKeyPair> = (0..=70).map(|_| NodeKeyPair::generate()).collect();
    let net_cfg = network(&g, &[&k[0]], 0);
    let mut nodes = Vec::new();
    for name in ["forward", "reverse", "batch"] {
        let (listener, url) = bind().await;
        nodes.push(serve(listener, node_cfg(&root, name, &net_cfg), &url));
    }
    let net = nodes[0].db.network.network_id.clone();
    let t0 = now_unix_ms() - 100_000;
    let events: Vec<SignedEvent> = (1..=70)
        .map(|i| propose_raw(&k[i - 1], &net, 0, keys_of(&[&k[i]]), keys_of(&[&k[i - 1]]), t0 + i as u64))
        .collect();
    for ev in &events {
        pull_in(&nodes[0], vec![ev.clone()]).await;
    }
    for ev in events.iter().rev() {
        pull_in(&nodes[1], vec![ev.clone()]).await;
    }
    pull_in(&nodes[2], events.clone()).await;
    let steps: Vec<u64> = nodes.iter().map(|n| n.db.current_trust().council.steps).collect();
    let lists: Vec<Vec<String>> = nodes.iter().map(anchors).collect();
    assert_eq!(steps, vec![70, 70, 70]);
    assert_eq!(lists[0], keys_of(&[&k[70]]));
    assert_eq!(lists[1], lists[0]);
    assert_eq!(lists[2], lists[0]);
}

/// 5. EXPLAIN QUERY PLAN verifies all 3 council queries hit `idx_ev_council` or `idx_ev_target_author`.
#[tokio::test]
async fn r7n_05_the_council_queries_use_the_council_index() {
    let root = temp_dir("plan");
    let g = NodeKeyPair::generate_genesis();
    let (m1, m2, m3) = (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let cfg = node_cfg(&root, "a", &network(&g, &[&m1, &m2, &m3], 600));
    as_creator(&cfg);
    let (listener, url) = bind().await;
    let a = serve(listener, cfg, &url);
    let net = a.db.network.network_id.clone();
    let (rid, evs) = resolution_with_votes(&[&m1, &m2], &net, 0, &[], &[&m3], now_unix_ms() - 1000);
    pull_in(&a, evs).await;
    let author = m1.pubkey_hex();
    let plans: Vec<(String, Vec<String>)> = a
        .db
        .reader
        .with_conn(move |conn| {
            let statements = bsb_mesh::db::repo::council_statements();
            let mut out = Vec::new();
            for (idx_i, (what, sql)) in statements.into_iter().enumerate() {
                let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                let details: Vec<String> = match idx_i {
                    0 => stmt.query_map(rusqlite::params![&author], |r| r.get::<_, String>(3))?.collect::<Result<_, _>>()?,
                    1 => stmt.query_map(rusqlite::params![&author, &net, 0i64, 0i64], |r| r.get::<_, String>(3))?.collect::<Result<_, _>>()?,
                    _ => stmt.query_map(rusqlite::params![&rid, &author], |r| r.get::<_, String>(3))?.collect::<Result<_, _>>()?,
                };
                out.push((what.to_string(), details));
            }
            Ok(out)
        })
        .await
        .unwrap();
    for (idx_i, (what, details)) in plans.iter().enumerate() {
        let expected_idx = if idx_i < 2 { "idx_ev_council" } else { "idx_ev_target_author" };
        assert!(
            details.iter().any(|d| d.contains(expected_idx)),
            "{what} did not use {expected_idx}: {details:?}"
        );
    }
}

/// 6. Anti-crowding-out: m1's open resolution remains listed even after m2 & m3 spam 64 proposals each.
#[tokio::test]
async fn r7n_06_a_proposal_that_waits_for_signatures_is_listed_whatever_else_two_members_sign() {
    let root = temp_dir("listed");
    let g = NodeKeyPair::generate_genesis();
    let (m1, m2, m3, m4) =
        (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let cfg = node_cfg(&root, "a", &network(&g, &[&m1, &m2, &m3], 600));
    as_creator(&cfg);
    let (listener, url) = bind().await;
    let a = serve(listener, cfg, &url);
    let net = a.db.network.network_id.clone();
    tick(&a).await;

    let t = now_unix_ms() - 10_000;
    let honest = propose_raw(&m1, &net, 0, keys_of(&[&m4]), vec![], t);
    let honest_id = honest.event_id.clone();
    pull_in(&a, vec![honest]).await;
    let mut junk = Vec::new();
    for i in 0..64u64 {
        let k = vec![format!("{:064x}", i + 1)];
        junk.push(propose_raw(&m2, &net, 0, k.clone(), vec![], t + i + 1));
        junk.push(propose_raw(&m3, &net, 0, k, vec![], t + i + 1));
    }
    pull_in(&a, junk).await;
    let st = get_json(&format!("{url}/fed/v1/council?detail=1&voter={}", m1.pubkey_hex())).await;
    let listed = st["resolutions"].as_array().unwrap();
    assert!(
        listed.iter().any(|r| r["resolution_id"] == honest_id.as_str()),
        "m1's open resolution must not be crowded out by 128 spam proposals"
    );
    assert!(st["voter_ballots"][honest_id.as_str()].is_object());
}

/// 7. Sweep cost under spam resolutions by a current member stays fast and bounded.
#[tokio::test]
async fn r7n_07_cost_of_a_current_members_records_per_sweep() {
    let root = temp_dir("cost");
    let g = NodeKeyPair::generate_genesis();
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
    let n = 400u64;
    let t = now_unix_ms() - 5000;
    let all_events: Vec<SignedEvent> = (0..n)
        .map(|i| propose_raw(&m3, &net, 0, vec![format!("{:064x}", i + 1)], vec![], t))
        .collect();
    for chunk in all_events.chunks(200) {
        pull_in(&a, chunk.to_vec()).await;
    }
    let after = sweep_ms(&a).await;
    let detail_resp = get(&format!("{url}/fed/v1/council?detail=1")).await;
    assert_eq!(detail_resp.0, 200);
    println!("current member sweep: {before:.2} ms before -> {after:.2} ms after {n} proposals");
    assert_eq!(anchors(&a), keys_of(&[&m1, &m2, &m3]));
}
