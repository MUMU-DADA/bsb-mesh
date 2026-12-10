//! Review 6: the anchor list's rules (rule set 5) on real nodes: database, writer, federation
//! round, HTTP. Companion of tests/review6_rule.rs. REVIEW_6.md says which tests fail.
//!
//! Run: cargo test review6_node -- --nocapture

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::council::{proposal_id, ChainState, ChainStore};
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::sync_one_peer_fast;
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
    // (ADAPTED for draft 4: the file names the definition it was made for.)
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
// 1. ANCHORS.md section 6: "Once more than two thirds have signed, the change is pending for the
//    notice period and then takes effect on every node by itself."
// ---------------------------------------------------------------------------------------------

/// Three real nodes that were all there, each with the other two as pinned peers. One
/// uncontested proposal. Each node, in turn: one federation round with each pinned peer (pulls
/// the records, asks `/fed/v1/council`), then its sweep. Nothing is slow, down or hostile.
#[tokio::test]
async fn r6n_01_three_real_nodes_that_pin_each_other_take_an_uncontested_change() {
    let root = temp_dir("mesh3");
    let g = NodeKeyPair::generate();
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
    for n in &nodes {
        assert!(n.db.is_established());
        assert_eq!(anchors(n), keys_of(&[&m1, &m2, &m3]));
    }

    // All three members sign "admit m4". The records reach node 0 and from there the others.
    pull_in(&nodes[0], [&m1, &m2, &m3].map(|k| step(k, &net, 0, 1, &[&m1, &m2, &m3, &m4])).to_vec()).await;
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

    // The notice period (4 s) passes. Then, for 12 more seconds (the grace period is 4 s): each
    // node in turn does one round with each of its two pinned peers and then its sweep.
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
    let mut report = Vec::new();
    for (i, n) in nodes.iter().enumerate() {
        let c = chain(n);
        report.push(format!(
            "node {i}: applies {} anchor nodes, decided {:?}, waiting: {:?}",
            anchors(n).len(),
            c.decided.iter().map(|d| (d.seq, d.is_final)).collect::<Vec<_>>(),
            n.db.membership.chain.waiting()
        ));
    }
    let all_applied = nodes.iter().all(|n| anchors(n) == keys_of(&[&m1, &m2, &m3, &m4]));
    let _ = std::fs::remove_dir_all(&root);
    assert!(all_applied, "12 s after a 4 s notice period:\n{}", report.join("\n"));
}

// ---------------------------------------------------------------------------------------------
// 2. ANCHORS.md 3.6 (no notice period): "The list is a function of the records alone".
//    The same records in any order and any batching: same list, same chain, same served view.
// ---------------------------------------------------------------------------------------------
#[tokio::test]
async fn r6n_02_without_notice_period_any_order_and_batching_gives_the_same_list_and_view() {
    let root = temp_dir("orders");
    let g = NodeKeyPair::generate();
    let m: Vec<NodeKeyPair> = (0..7).map(|_| NodeKeyPair::generate()).collect();
    let (m1, m2, m3, m4, m5, m6, stranger) = (&m[0], &m[1], &m[2], &m[3], &m[4], &m[5], &m[6]);
    let user = NodeKeyPair::generate();
    let net_cfg = network(&g, &[m1, m2, m3], 0);
    let (probe_listener, probe_url) = bind().await;
    let probe = serve(probe_listener, node_cfg(&root, "probe", &net_cfg), &probe_url);
    let net = probe.db.network.network_id.clone();

    let segs: Vec<SignedEvent> = ["BV1ra", "BV1rb", "BV1rc", "BV1rd"].iter().map(|v| submit(&user, v)).collect();
    let mut events: Vec<SignedEvent> = Vec::new();
    // Epoch 0. Step 1: all three admit m4.
    events.extend([m1, m2, m3].map(|k| step(k, &net, 0, 1, &[m1, m2, m3, m4])));
    // Step 2: three of four drop m3 (the new member's signature is needed).
    events.extend([m1, m2, m4].map(|k| step(k, &net, 0, 2, &[m1, m2, m4])));
    // Step 3: two complete proposals: void.
    events.extend([m1, m2, m4].map(|k| step(k, &net, 0, 3, &[m1, m2, m4, m5])));
    events.extend([m1, m2, m4].map(|k| step(k, &net, 0, 3, &[m1, m2])));
    // Step 4: drop m2. Step 5: m1 and m4 admit m6. Step 6: m4, m6 and m1 drop m1.
    events.extend([m1, m2, m4].map(|k| step(k, &net, 0, 4, &[m1, m4])));
    events.extend([m1, m4].map(|k| step(k, &net, 0, 5, &[m1, m4, m6])));
    events.extend([m1, m4, m6].map(|k| step(k, &net, 0, 6, &[m4, m6])));
    // Noise: a stranger, a removed member, a member for a step far ahead, a never-member.
    events.push(step(stranger, &net, 0, 7, &[stranger]));
    events.push(step(m3, &net, 0, 7, &[m3]));
    events.push(step(m4, &net, 0, 9, &[m4]));
    events.push(step(m5, &net, 0, 4, &[m5]));
    events.push(appoint(m1, &net, 3, &[m1]));
    // The genesis key: appointment 1, completed for two different lists (the one that sorts
    // first counts), and steps signed under each of them.
    events.push(appoint(&g, &net, 1, &[m2, m3]));
    events.push(appoint(&g, &net, 1, &[m1, m5]));
    events.extend([m2, m3].map(|k| step(k, &net, 1, 1, &[m2, m3, m5])));
    events.extend([m1, m5].map(|k| step(k, &net, 1, 1, &[m1, m5, m6])));
    events.extend([m2, m3, m5].map(|k| step(k, &net, 1, 2, &[m3, m5])));
    events.extend([m1, m5, m6].map(|k| step(k, &net, 1, 2, &[m6])));
    // Segments, and who wants which of them hidden.
    events.extend(segs.iter().cloned());
    for (who, seg) in [(m1, 0), (m5, 0), (m6, 0), (m2, 1), (m3, 1), (m5, 1), (m3, 2), (m6, 2), (m4, 3), (m6, 3)] {
        events.push(hide(who, &segs[seg].event_id));
    }

    // The reference: everything in the order above, one batch.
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
    println!(
        "reference: {} anchor nodes, epoch {}, {} steps, served per video {:?}",
        want.0.len(),
        want.2,
        want.3,
        want_served
    );
    assert_eq!((want.2, want.0.len() <= 3), (1, true));

    let mut rng = Lcg(0x0bad_5eed);
    let mut differing = Vec::new();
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
        // No sweep in between: the list has to follow from the ingest alone.
        let got = fingerprint(&node);
        let mut got_served = Vec::new();
        for v in ["BV1ra", "BV1rb", "BV1rc", "BV1rd"] {
            got_served.push(served(&url, v).await);
        }
        handle.abort();
        drop(node);
        if got != want || got_served != want_served {
            differing.push(format!(
                "run {run}: anchors {} (reference {}), steps {} ({}), chain digest equal: {}, trust digest equal: {}, served {:?} ({:?})",
                got.0.len(),
                want.0.len(),
                got.3,
                want.3,
                got.1 == want.1,
                got.4 == want.4,
                got_served,
                want_served
            ));
        }
    }
    let _ = std::fs::remove_dir_all(&root);
    assert!(differing.is_empty(), "{}", differing.join("\n"));
}

// ---------------------------------------------------------------------------------------------
// 3. ANCHORS.md 3.8 "Nothing happens in the dark ... every node shows pending proposals".
//    `/fed/v1/council?detail=1` gives the first 64 proposals by id (api/fed.rs:431); `council
//    status`, `council sign` and the one-signature-per-step check read only that list.
// ---------------------------------------------------------------------------------------------

/// One of three members signs 64 extra lists for the step in progress, chosen so that their ids
/// sort before the id of the complete, pending proposal.
#[tokio::test]
async fn r6n_03_a_pending_change_is_listed_whatever_else_one_member_signs() {
    let root = temp_dir("hidden");
    let g = NodeKeyPair::generate();
    let (m1, m2, m3, m4) =
        (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let cfg = node_cfg(&root, "a", &network(&g, &[&m1, &m2, &m3], 600));
    as_creator(&cfg);
    let (listener, url) = bind().await;
    let a = serve(listener, cfg, &url);
    let net = a.db.network.network_id.clone();
    let target = keys_of(&[&m1, &m2, &m3, &m4]);
    let pending_id = proposal_id(&net, 0, 1, &target);
    pull_in(&a, [&m1, &m2, &m3].map(|k| step(k, &net, 0, 1, &[&m1, &m2, &m3, &m4])).to_vec()).await;
    let st = get_json(&format!("{url}/fed/v1/council?detail=1")).await;
    assert_eq!(st["pending"][0]["proposal"], pending_id.as_str());
    assert!(st["proposals"].as_array().unwrap().iter().any(|p| p["id"] == pending_id.as_str()));

    let mut junk = Vec::new();
    let mut i = 0u64;
    while junk.len() < 64 {
        i += 1;
        let list = vec![format!("{i:064x}")];
        if proposal_id(&net, 0, 1, &list) < pending_id {
            junk.push(council_record_for(&m3, &net, 0, 1, list));
        }
        assert!(i < 2_000_000, "the pending id sorts too early for this to take reasonable time; run again");
    }
    println!("tried {i} lists to find 64 whose proposal id sorts before the pending one");
    pull_in(&a, junk).await;
    let st = get_json(&format!("{url}/fed/v1/council?detail=1")).await;
    let listed = st["proposals"].as_array().unwrap();
    let shown = listed.iter().any(|p| p["id"] == pending_id.as_str());
    let m1_signature_shown = listed.iter().any(|p| {
        p["signers"].as_array().map(|s| s.iter().any(|k| k.as_str() == Some(m1.pubkey_hex().as_str()))).unwrap_or(false)
    });
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        shown && m1_signature_shown,
        "{} proposals listed; the complete pending proposal among them: {shown}; any proposal m1 signed among them (what `council propose/sign/close` check before signing a second one): {m1_signature_shown}; `pending` still has {} entry",
        listed.len(),
        st["pending"].as_array().unwrap().len(),
    );
}

// ---------------------------------------------------------------------------------------------
// 4. Cost (measurement, no assertion beyond sanity): the sweep of a node after a FORMER member
//    stored records. Every sweep loads every council record of every key that was ever on a
//    list of the epoch.
// ---------------------------------------------------------------------------------------------
#[tokio::test]
async fn r6n_04_cost_of_a_former_members_records_per_sweep() {
    let root = temp_dir("cost");
    let g = NodeKeyPair::generate();
    let (m1, m2, m3, m4) =
        (NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate(), NodeKeyPair::generate());
    let clock = Arc::new(AtomicU64::new(0));
    let mut cfg = node_cfg(&root, "a", &network(&g, &[&m1, &m2, &m3, &m4], 2));
    cfg.clock_offset_ms = clock.clone();
    as_creator(&cfg);
    let (listener, url) = bind().await;
    let a = serve(listener, cfg, &url);
    let net = a.db.network.network_id.clone();
    // ADAPTED after the review (F2): a node that may have peers settles nothing before a pull
    // from one of them is through. This node has none, which on a running node the federation
    // loop finds out after a moment; no loop runs in this test.
    a.db.membership.chain.set_alone(true);
    tick(&a).await;
    // m4 is removed in step 1.
    pull_in(&a, [&m1, &m2, &m3].map(|k| step(k, &net, 0, 1, &[&m1, &m2, &m3])).to_vec()).await;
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
    // The former member signs N lists of 32 keys each for the old step.
    let n = 3_000u64;
    let started = Instant::now();
    let created = clock_now(&clock);
    let all_events: Vec<SignedEvent> = std::thread::scope(|scope| {
        let chunks = 4u64;
        let per = n.div_ceil(chunks);
        let handles: Vec<_> = (0..chunks)
            .map(|c| {
                let start = c * per;
                let end = ((c + 1) * per).min(n);
                let m4_ref = &m4;
                let net_ref = &net;
                scope.spawn(move || {
                    let mut v = Vec::with_capacity((end - start) as usize);
                    for i in start..end {
                        let list: Vec<String> = (0..32u64).map(|k| format!("{:060x}{:04x}", i, k)).collect();
                        v.push(council_record_for_at(m4_ref, net_ref, 0, 1, list, created));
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
    let _ = get(&format!("{url}/fed/v1/council")).await;
    let plain = started.elapsed();
    println!(
        "sweep: {before:.2} ms before, {after:.2} ms after {n} records of a former member (made and stored in {made:?}): {:.1} microseconds per record and sweep; GET /fed/v1/council {plain:?}",
        (after - before) * 1000.0 / n as f64
    );
    assert_eq!(anchors(&a), keys_of(&[&m1, &m2, &m3]));
    let _ = std::fs::remove_dir_all(&root);
}

// ---------------------------------------------------------------------------------------------
// 5. ANCHORS.md 3.5: "A chain file that cannot be read stops the node." That is what happens at
//    start. `ChainStore::advance` also reads the file again on every pass of a running node.
// ---------------------------------------------------------------------------------------------

/// While the node runs, the chain file becomes unreadable (an editor left it half-written, a
/// restore went wrong, its permissions changed). The node should either stop or go on with the
/// chain it has in memory.
#[tokio::test]
async fn r6n_05_a_chain_file_that_becomes_unreadable_while_the_node_runs() {
    let root = temp_dir("badfile");
    let g = NodeKeyPair::generate();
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
    // The sweep (federation.rs:155 drops its error without a log line).
    let sweep = a.db.refresh_trust_expiry().await.map_err(|e| format!("{e:#}"));
    // A page pulled from a peer: an ordinary submission and one statement of an anchor node.
    let page = vec![submit(&user, "BV1bad2"), hide(&m1, &seg.event_id)];
    let ids: Vec<String> = page.iter().map(|e| e.event_id.clone()).collect();
    let pulled = a
        .verify_and_ingest_batch(page, IngestSource::PeerPull)
        .await
        .map(|s| (s.accepted, s.duplicates))
        .map_err(|e| format!("{e:#}"));
    let stored = ids.iter().filter(|id| a.db.has_event(id)).count();
    let ready = get(&format!("{url}/api/ready")).await.0;
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        sweep.is_ok() && pulled.is_ok() && stored == 2,
        "the node keeps running (/api/ready answers {ready}); the sweep: {sweep:?}; a pulled page with one anchor statement in it: {pulled:?}; {stored} of its 2 events stored"
    );
}
