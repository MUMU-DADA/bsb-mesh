//! Review 6 real-node integration tests adapted for Rule Set 7 (independent council resolutions).

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::council::{ChainState, ChainStore};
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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;

fn temp_dir(tag: &str) -> crate::common::TempDir {
    crate::common::temp_dir(&format!("r6n_{tag}"))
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

fn serve_with_handle(listener: TcpListener, mut cfg: Config, url: &str) -> (AppState, tokio::task::JoinHandle<()>) {
    cfg.node.listen = listener.local_addr().unwrap().to_string();
    cfg.node.public_url = url.to_string();
    let state = AppState::build(cfg).unwrap();
    let router = build_router(state.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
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
        out.push(
            SignedEvent::build_and_sign(
                s,
                EventOrigin::Native,
                EventKind::CouncilVote,
                serde_json::to_value(CouncilVotePayload {
                    network: network.into(),
                    resolution_id: rid.clone(),
                    choice: CouncilVoteChoice::Approve,
                    rev: 1,
                    reason: String::new(),
                })
                .unwrap(),
                created_at,
                VOTE_BITS,
            )
            .unwrap(),
        );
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

#[tokio::test]
async fn r6n_01_three_real_nodes_that_pin_each_other_take_an_uncontested_change() {
    let root = temp_dir("mesh3");
    let g = NodeKeyPair::generate_genesis();
    let (m1, m2, m3, m4) =
        (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let net_cfg = network(&g, &[&m1, &m2, &m3], 4);
    let mut bound = Vec::new();
    for _ in 0..3 {
        bound.push(bind().await);
    }
    let urls: Vec<String> = bound.iter().map(|(_, u)| u.clone()).collect();
    let clock = Arc::new(AtomicU64::new(0));
    let mut nodes: Vec<AppState> = Vec::new();
    for (i, (listener, url)) in bound.into_iter().enumerate() {
        let mut cfg = node_cfg(&root, &format!("n{i}"), &net_cfg);
        cfg.clock_offset_ms = clock.clone();
        cfg.federation.pinned_peers = urls.iter().filter(|u| **u != url).cloned().collect();
        as_creator(&cfg);
        nodes.push(serve(listener, cfg, &url));
    }
    let net = nodes[0].db.network.network_id.clone();

    let (_rid, evs) = resolution_with_votes(&[&m1, &m2, &m3], &net, 0, &[&m4], &[], clock_now(&clock));
    pull_in(&nodes[0], evs).await;
    for i in 0..3 {
        for j in 0..3 {
            if i != j {
                sync_one_peer_fast(&nodes[i], &urls[j]).await.unwrap();
            }
        }
        tick(&nodes[i]).await;
    }
    for n in &nodes {
        assert_eq!(chain(n).pending.len(), 1, "pending on every node");
    }

    advance_clock(&clock, 4_300).await;
    for _ in 0..12 {
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    sync_one_peer_fast(&nodes[i], &urls[j]).await.unwrap();
                }
            }
            tick(&nodes[i]).await;
        }
        advance_clock(&clock, 1_000).await;
    }
    let all_applied = nodes.iter().all(|n| anchors(n) == keys_of(&[&m1, &m2, &m3, &m4]));
    assert!(all_applied, "all three nodes must finalize and apply m4");
}

#[tokio::test]
async fn r6n_02_without_notice_period_any_order_and_batching_gives_the_same_list_and_view() {
    let root = temp_dir("orders");
    let g = NodeKeyPair::generate_genesis();
    let m: Vec<NodeKeyPair> = (0..7).map(|_| NodeKeyPair::generate()).collect();
    let (m1, m2, m3, m4, m5, m6, stranger) = (&m[0], &m[1], &m[2], &m[3], &m[4], &m[5], &m[6]);
    let user = NodeKeyPair::generate();
    let net_cfg = network(&g, &[m1, m2, m3], 0);
    let (probe_listener, probe_url) = bind().await;
    let probe = serve(probe_listener, node_cfg(&root, "probe", &net_cfg), &probe_url);
    let net = probe.db.network.network_id.clone();

    let segs: Vec<SignedEvent> = ["BV1ra", "BV1rb", "BV1rc", "BV1rd"].iter().map(|v| submit(&user, v)).collect();
    let t = now_unix_ms() - 60_000;
    let mut events: Vec<SignedEvent> = Vec::new();
    events.extend(resolution_with_votes(&[m1, m2, m3], &net, 0, &[m4], &[], t).1);
    events.extend(resolution_with_votes(&[m1, m2, m4], &net, 0, &[], &[m3], t + 1000).1);
    events.extend(resolution_with_votes(&[m1, m2, m4], &net, 0, &[], &[m2], t + 2000).1);
    events.extend(resolution_with_votes(&[m1, m4], &net, 0, &[m6], &[], t + 3000).1);
    events.extend(resolution_with_votes(&[m1, m4, m6], &net, 0, &[], &[m1], t + 4000).1);
    // Stranger & non-genesis noise
    events.push(propose_raw(stranger, &net, 0, keys_of(&[stranger]), vec![], t + 5000));
    events.push(appoint(m1, &net, 3, &[m1]));
    // Genesis appointment epoch 1 (two lists under epoch 1: lexicographically smaller wins)
    events.push(appoint(&g, &net, 1, &[m2, m3]));
    events.push(appoint(&g, &net, 1, &[m1, m5]));
    events.extend(resolution_with_votes(&[m2, m3], &net, 1, &[m5], &[], t + 6000).1);
    events.extend(resolution_with_votes(&[m1, m5], &net, 1, &[m6], &[], t + 6500).1);
    events.extend(resolution_with_votes(&[m2, m3, m5], &net, 1, &[], &[m2], t + 7000).1);
    events.extend(resolution_with_votes(&[m1, m5, m6], &net, 1, &[], &[m1, m5], t + 7500).1);
    events.extend(segs.iter().cloned());
    for (who, seg) in [(m1, 0), (m5, 0), (m6, 0), (m2, 1), (m3, 1), (m5, 1), (m3, 2), (m6, 2), (m4, 3), (m6, 3)] {
        events.push(hide(who, &segs[seg].event_id));
    }

    pull_in(&probe, events.clone()).await;
    let fingerprint = |state: &AppState| {
        let t = state.db.current_trust();
        (anchors(state), chain(state).digest(), t.council.epoch, t.council.steps, t.digest())
    };
    let want = fingerprint(&probe);
    let mut want_served = Vec::new();
    for v in ["BV1ra", "BV1rb", "BV1rc", "BV1rd"] {
        want_served.push(served(&probe_url, v).await);
    }
    assert_eq!(want.2, 1);

    let mut rng = Lcg(0x0bad_5eed);
    for run in 0..10 {
        let mut order = events.clone();
        if run == 0 {
            order.reverse();
        } else {
            for i in (1..order.len()).rev() {
                order.swap(i, rng.below(i + 1));
            }
        }
        let (listener, url) = bind().await;
        let (node, handle) = serve_with_handle(listener, node_cfg(&root, &format!("o{run}"), &net_cfg), &url);
        let mut rest = order.as_slice();
        while !rest.is_empty() {
            let take = (if run % 2 == 0 { 1 } else { 1 + rng.below(5) }).min(rest.len());
            pull_in(&node, rest[..take].to_vec()).await;
            rest = &rest[take..];
        }
        let got = fingerprint(&node);
        let mut got_served = Vec::new();
        for v in ["BV1ra", "BV1rb", "BV1rc", "BV1rd"] {
            got_served.push(served(&url, v).await);
        }
        handle.abort();
        drop(node);
        assert_eq!((got, got_served), (want.clone(), want_served.clone()), "run {run} diverged");
    }
}

#[tokio::test]
async fn r6n_03_a_pending_change_is_listed_whatever_else_one_member_signs() {
    let root = temp_dir("hidden");
    let g = NodeKeyPair::generate_genesis();
    let (m1, m2, m3, m4) =
        (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let cfg = node_cfg(&root, "a", &network(&g, &[&m1, &m2, &m3], 600));
    as_creator(&cfg);
    let (listener, url) = bind().await;
    let a = serve(listener, cfg, &url);
    let net = a.db.network.network_id.clone();

    let t = now_unix_ms() - 10_000;
    let (pending_id, evs) = resolution_with_votes(&[&m1, &m2, &m3], &net, 0, &[&m4], &[], t);
    pull_in(&a, evs).await;
    let st = get_json(&format!("{url}/fed/v1/council?detail=1")).await;
    assert_eq!(st["pending"][0]["resolution_id"], pending_id.as_str());

    let mut junk = Vec::new();
    for i in 0..80u64 {
        junk.push(propose_raw(&m3, &net, 0, vec![format!("{:064x}", i + 1)], vec![], t + i));
    }
    pull_in(&a, junk).await;
    let st = get_json(&format!("{url}/fed/v1/council?detail=1")).await;
    let listed = st["resolutions"].as_array().unwrap();
    let shown = listed.iter().any(|r| r["resolution_id"] == pending_id.as_str() && r["status"] == "notice");
    assert!(shown, "pending notice resolution must remain listed despite 80 junk proposals");
}

#[tokio::test]
async fn r6n_04_cost_of_a_former_members_records_per_sweep() {
    let root = temp_dir("cost");
    let g = NodeKeyPair::generate_genesis();
    let (m1, m2, m3, m4) =
        (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let clock = Arc::new(AtomicU64::new(0));
    let mut cfg = node_cfg(&root, "a", &network(&g, &[&m1, &m2, &m3, &m4], 2));
    cfg.clock_offset_ms = clock.clone();
    as_creator(&cfg);
    let (listener, url) = bind().await;
    let a = serve(listener, cfg, &url);
    let net = a.db.network.network_id.clone();
    a.db.membership.chain.set_alone(true);
    tick(&a).await;

    let (_, evs) = resolution_with_votes(&[&m1, &m2, &m3], &net, 0, &[], &[&m4], clock_now(&clock));
    pull_in(&a, evs).await;
    for _ in 0..6 {
        advance_clock(&clock, 1_000).await;
        tick(&a).await;
    }
    assert_eq!(anchors(&a), keys_of(&[&m1, &m2, &m3]));

    async fn sweep_ms(a: &AppState) -> f64 {
        let started = Instant::now();
        for _ in 0..5 {
            tick(a).await;
        }
        started.elapsed().as_secs_f64() * 1000.0 / 5.0
    }
    let before = sweep_ms(&a).await;
    let n = 500u64;
    let created = clock_now(&clock);
    let all_events: Vec<SignedEvent> = (0..n)
        .map(|i| propose_raw(&m4, &net, 0, vec![format!("{:064x}", i + 1)], vec![], created))
        .collect();
    for chunk in all_events.chunks(250) {
        pull_in(&a, chunk.to_vec()).await;
    }
    let after = sweep_ms(&a).await;
    println!("former member sweep: {before:.2} ms before -> {after:.2} ms after {n} proposals");
    assert_eq!(anchors(&a), keys_of(&[&m1, &m2, &m3]));
}

#[tokio::test]
async fn r6n_05_a_chain_file_that_becomes_unreadable_while_the_node_runs() {
    let root = temp_dir("badfile");
    let g = NodeKeyPair::generate_genesis();
    let (m1, m2, m3, user) =
        (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let cfg = node_cfg(&root, "a", &network(&g, &[&m1, &m2, &m3], 600));
    as_creator(&cfg);
    let path = ChainStore::path_for(&cfg.node.db_path);
    let (listener, url) = bind().await;
    let a = serve(listener, cfg, &url);
    let seg = submit(&user, "BV1bad");
    pull_in(&a, vec![seg.clone()]).await;
    tick(&a).await;

    std::fs::write(&path, "{ \"network_id\": ").unwrap();
    let sweep = a.db.refresh_trust_expiry().await.map_err(|e| format!("{e:#}"));
    let page = vec![submit(&user, "BV1bad2"), hide(&m1, &seg.event_id)];
    let ids: Vec<String> = page.iter().map(|e| e.event_id.clone()).collect();
    let pulled = a
        .verify_and_ingest_batch(page, IngestSource::PeerPull)
        .await
        .map(|s| (s.accepted, s.duplicates))
        .map_err(|e| format!("{e:#}"));
    let stored = ids.iter().filter(|id| a.db.has_event(id)).count();
    let ready = get(&format!("{url}/api/ready")).await.0;
    assert!(
        sweep.is_ok() && pulled.is_ok() && stored == 2 && ready == 200,
        "node keeps running and repairs damaged chain file"
    );
}
