//! Review 6: adversarial checks of rule set 5 as coded in `src/council.rs`, against
//! docs/ANCHORS.md section 3. Pure rule level: `ChainState`, `PeerView`, `ChainStore`.
//!
//! Every test states the property (from the spec text, or from the tree's own tests) and fails
//! when the code does not have it. REVIEW_6.md says which of them fail on the tree under review.
//!
//! Run: cargo test review6_rule -- --nocapture
//!
//! ADAPTED after the review, by the author of the code under review (each place is marked
//! "ADAPTED"). The fixes brought one new notion: a node decides by its own clock only what it
//! WATCHED become complete, i.e. what turned up while it was up and up to date with its peers
//! (a pass at most ten minutes before, ANCHORS.md 3.4). Where a test stood for "a node that is
//! up" with passes hours apart, a pass shortly before the event was added, nothing else
//! (r6_06, r6_08, r6_15). Three tests expected a node WITHOUT pinned peers to arrive at the
//! right history by itself after it had been away or had lost its chain (r6_05 second half,
//! r6_09, r6_10); no rule can do that from the records alone, so they now assert what the fix
//! does instead: the node decides nothing it did not watch, keeps the list it had, says what it
//! waits for, and gets the right history from a node that was there (`adopt`). r6_12 compares
//! what it is about (alarms and decisions): the watch mark moves with every pass by design.
//!
//! ADAPTED A SECOND TIME, for draft 4 of the rule (SPEC_RULESET5_v4.md), after REVIEW_7 showed
//! that "watching" cannot be known. Draft 4 has no "watching": a node without pinned peers
//! decides by itself only when it does not federate (`alone(t)` in this file) or is the only
//! anchor node; any other node without pinned peers decides nothing about the list. Marked
//! "ADAPTED (draft 4)":
//!   - r6_05, r6_10: the node under test federates and has no pinned peers (`unpinned`); the
//!     expectation is the one of the first adaptation (it decides nothing, keeps its list, says
//!     so); only the message differs.
//!   - r6_08: an appointment by the genesis key does NOT make a node established any more (a
//!     node cannot tell a new appointment from an old one). It applies at once on every node
//!     that is established; the others follow their pinned peers, or their operator.
//!   - r6_09: `establish` is refused where the records hold a member's signature
//!     (`nothing_signed_in_epoch`); the history comes from a node that has it.
//!   - r6_11: the original expectation is NOT met, on purpose: limit 4 of ANCHORS.md 3.8 (more
//!     than half of a node's pinned peers, with more than two thirds of the keys, make it take a
//!     complete proposal at once). The test asserts the limit and its bound.
//!   - r6_13: the creator's file names the definition it was made for.

use bsb_mesh::council::{
    proposal_id, ChainState, ChainStore, CouncilRules, DecidedStep, Outcome, PeerReport, PeerView, Record,
};

const SEC: u64 = 1_000;
const MIN: u64 = 60 * SEC;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
const THREE_DAYS: u64 = 3 * 86_400;
/// The notice period of the test networks, in ms.
const T: u64 = 3 * DAY;

fn key(c: char) -> String {
    c.to_string().repeat(64)
}

fn keys(names: &str) -> Vec<String> {
    let mut v: Vec<String> = names.chars().map(key).collect();
    v.sort();
    v
}

fn rules(genesis: &str, seeds: &str, notice_secs: u64) -> CouncilRules {
    CouncilRules {
        network_id: "net-1".into(),
        genesis_keys: genesis.chars().map(key).collect(),
        required: 1,
        seeds: keys(seeds),
        notice_secs,
    }
}

fn rec(author: char, epoch: u64, seq: u64, anchors: &str) -> Record {
    Record {
        event_id: format!("{author}{epoch}{seq}{anchors}"),
        author: key(author),
        network: "net-1".into(),
        epoch,
        seq,
        anchors: keys(anchors),
    }
}

fn signed(signers: &str, epoch: u64, seq: u64, anchors: &str) -> Vec<Record> {
    signers.chars().map(|s| rec(s, epoch, seq, anchors)).collect()
}

fn pid(epoch: u64, seq: u64, anchors: &str) -> String {
    proposal_id("net-1", epoch, seq, &keys(anchors))
}

fn alone(t: u64) -> PeerView {
    PeerView::alone(t)
}

/// The view of a node whose pinned peers are the given chains, asked at `at`.
/// ADAPTED (draft 4): the view of a node that federates, has no pinned peers, and whose key is `own`.
fn unpinned(own: char, t: u64) -> PeerView {
    PeerView { caught_up_at_ms: t, own_key: key(own), ..PeerView::default() }
}

fn pinned(r: &CouncilRules, chains: &[&ChainState], total: usize, at: u64) -> PeerView {
    PeerView { pinned_total: total, reports: chains.iter().map(|c| c.report(r, at)).collect(), caught_up_at_ms: at, ..PeerView::default() }
}

fn outcomes(c: &ChainState) -> Vec<(u64, String, bool)> {
    c.decided
        .iter()
        .map(|d| {
            let o = match &d.outcome {
                Outcome::Void => "void".to_string(),
                Outcome::Settled { anchors, .. } => {
                    anchors.iter().map(|k| k.chars().next().unwrap()).collect::<String>()
                }
            };
            (d.seq, o, d.is_final)
        })
        .collect()
}

fn letters(list: &[String]) -> String {
    list.iter().map(|k| k.chars().next().unwrap()).collect()
}

/// One pass of node `i` the way a running node does it: it has just asked its pinned peers
/// (their answer as of `now`), then it advances.
fn pass(nodes: &mut [ChainState], i: usize, pins: &[usize], pinned_total: usize, r: &CouncilRules, records: &[Record], now: u64) {
    let reports: Vec<PeerReport> = pins.iter().map(|&j| nodes[j].report(r, now)).collect();
    let view = PeerView { pinned_total, reports, caught_up_at_ms: now, ..PeerView::default() };
    nodes[i].advance(r, records, now, &view);
}

// ---------------------------------------------------------------------------------------------
// 1. Liveness: ANCHORS.md section 6, "Once more than two thirds have signed, the change is
//    pending for the notice period and then takes effect on every node by itself."
// ---------------------------------------------------------------------------------------------

/// Three honest, established nodes that pin each other (so each has two pinned peers). One
/// uncontested proposal, complete on all three at the same moment. No attacker, no outage, no
/// clock trouble. The nodes do their passes one after the other (20 s apart), each with a fresh
/// answer from both peers.
#[test]
fn r6_01_three_nodes_that_pin_each_other_take_an_uncontested_change() {
    let r = rules("g", "abcd", THREE_DAYS);
    let records = signed("abc", 0, 1, "abce");
    let mut nodes: Vec<ChainState> = (0..3).map(|_| ChainState::new(&r, true, 0)).collect();
    let pins = [[1usize, 2], [0, 2], [0, 1]];
    for i in 0..3 {
        pass(&mut nodes, i, &pins[i], 2, &r, &records, 0);
    }
    assert!(nodes.iter().all(|n| n.pending.len() == 1));
    // From the end of the notice period: every node passes once a minute for three hours, then
    // once an hour for ten days.
    let mut t = T;
    while t < T + 10 * DAY {
        for i in 0..3 {
            pass(&mut nodes, i, &pins[i], 2, &r, &records, t + i as u64 * 20 * SEC);
        }
        t += if t < T + 3 * HOUR { MIN } else { HOUR };
    }
    let state: Vec<_> = nodes.iter().map(|n| (letters(&n.applied_list()), outcomes(n))).collect();
    let all_applied = nodes.iter().all(|n| n.applied_list() == keys("abce"));
    // What an ordinary outage makes of that state: node 1 is down for two hours (maintenance).
    // Nodes 0 and 2 go on passing, each with one answer of two.
    for step in 0..120u64 {
        let now = t + step * MIN;
        pass(&mut nodes, 0, &[2], 2, &r, &records, now);
        pass(&mut nodes, 2, &[0], 2, &r, &records, now + 20 * SEC);
    }
    // Node 1 is back; ten more days.
    let mut t = t + 2 * HOUR;
    let end = t + 10 * DAY;
    while t < end {
        for i in 0..3 {
            pass(&mut nodes, i, &pins[i], 2, &r, &records, t + i as u64 * 20 * SEC);
        }
        t += HOUR;
    }
    let later: Vec<_> = nodes.iter().map(|n| (letters(&n.applied_list()), outcomes(n))).collect();
    assert!(
        all_applied,
        "ten days after the notice period ended, (list applied, decided steps) per node: {state:?}\n\
         after node 1 was down for two hours, and ten more days: {later:?}"
    );
}

/// The same with the passes of a running node: every node asks each pinned peer every 15 s
/// (`sync_interval_secs`), sweeps every 60 s (federation.rs:149), an answer counts for 10
/// minutes, and the phases of those timers are random per node. Counts, over many runs, how
/// often some node that is up has not applied the change 3 hours after the notice period ended
/// (the grace period is one hour).
#[test]
fn r6_02_census_of_meshes_with_real_timers() {
    struct Lcg(u64);
    impl Lcg {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) % n
        }
    }
    let r = rules("g", "abcd", THREE_DAYS);
    let records = signed("abc", 0, 1, "abce");
    let configs = [(2usize, 0usize), (3, 0), (4, 0), (5, 0), (6, 0), (7, 0), (4, 1), (6, 1), (7, 1)];
    let runs = 200usize;
    let mut master = Lcg(0x5eed_0006);
    let seeds: Vec<Vec<u64>> = configs
        .iter()
        .map(|_| {
            (0..runs)
                .map(|_| {
                    master.0 = master.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    master.0
                })
                .collect()
        })
        .collect();
    let total_jobs = configs.len() * runs;
    let next_job = std::sync::atomic::AtomicUsize::new(0);
    let stuck_per_cfg: Vec<std::sync::atomic::AtomicUsize> =
        (0..configs.len()).map(|_| std::sync::atomic::AtomicUsize::new(0)).collect();
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(2, 8);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let job = next_job.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if job >= total_jobs {
                    break;
                }
                let cfg_idx = job / runs;
                let run_idx = job % runs;
                let (n, down) = configs[cfg_idx];
                let mut rng = Lcg(seeds[cfg_idx][run_idx]);
                let up: Vec<usize> = (0..n - down).collect();
                let mut nodes: Vec<ChainState> = (0..n).map(|_| ChainState::new(&r, true, 0)).collect();
                // Everybody saw the proposal complete at t = 0.
                for &i in &up {
                    nodes[i].advance(&r, &records, 0, &alone(0));
                }
                // notes[i][j]: what i last heard from j, and when.
                let mut notes: Vec<Vec<Option<(PeerReport, u64)>>> = vec![vec![None; n]; n];
                let mut caught: Vec<u64> = vec![0; n];
                // Events: (time, 0 = ask the peers / 1 = sweep, node).
                let mut events: Vec<(u64, u8, usize)> = Vec::new();
                let (from, to) = (T - 2 * MIN, T + 3 * HOUR);
                for &i in &up {
                    let mut t = from + rng.below(15 * SEC);
                    while t < to {
                        events.push((t, 0, i));
                        t += 15 * SEC;
                    }
                    let mut t = from + rng.below(60 * SEC);
                    while t < to {
                        events.push((t, 1, i));
                        t += 60 * SEC;
                    }
                }
                events.sort();
                for (t, kind, i) in events {
                    if kind == 0 {
                        for &j in &up {
                            if j != i {
                                notes[i][j] = Some((nodes[j].report(&r, t), t));
                            }
                        }
                        caught[i] = t;
                    } else {
                        let reports: Vec<PeerReport> = notes[i]
                            .iter()
                            .flatten()
                            .filter(|(_, at)| t - *at <= 600 * SEC)
                            .map(|(rep, _)| rep.clone())
                            .collect();
                        let view = PeerView { pinned_total: n - 1, reports, caught_up_at_ms: caught[i], ..PeerView::default() };
                        nodes[i].advance(&r, &records, t, &view);
                    }
                }
                if up.iter().any(|&i| nodes[i].applied_list() != keys("abce")) {
                    stuck_per_cfg[cfg_idx].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            });
        }
    });
    let mut table = Vec::new();
    let mut stuck_total = 0usize;
    for ((n, down), cnt) in configs.into_iter().zip(stuck_per_cfg) {
        let stuck_runs = cnt.load(std::sync::atomic::Ordering::Relaxed);
        stuck_total += stuck_runs;
        table.push(format!(
            "{n} nodes pinning each other ({} pinned peers each), {down} down: change not applied everywhere after T + 3 h in {stuck_runs} of {runs} runs",
            n - 1
        ));
    }
    for line in &table {
        println!("{line}");
    }
    assert_eq!(stuck_total, 0, "\n{}", table.join("\n"));
}

// ---------------------------------------------------------------------------------------------
// 2. Agreement: the tree's own unit test `a_node_alone_with_a_second_proposal_comes_back_to_its
//    _pinned_peers` promises "As long as they call the step open its decision stays fresh, and
//    then it goes with them."
// ---------------------------------------------------------------------------------------------

/// The same scenario as that unit test, plus one restart of the node (or ten minutes without an
/// answer from its pinned peers) during the two days in which its lone decision waits.
#[test]
fn r6_03_a_lone_decision_stays_fresh_across_a_restart() {
    let r = rules("g", "abcd", THREE_DAYS);
    let records = signed("abc", 0, 1, "abce");
    let conflict = [records.clone(), signed("abd", 0, 1, "abd")].concat();
    let mut me = ChainState::new(&r, true, 0);
    let mut p1 = ChainState::new(&r, true, 0);
    let mut p2 = ChainState::new(&r, true, 0);
    for c in [&mut me, &mut p1, &mut p2] {
        c.advance(&r, &records, 0, &alone(0));
    }
    // Day 1: somebody hands the second complete proposal to this node only. It voids, fresh.
    me.advance(&r, &conflict, DAY, &pinned(&r, &[&p1, &p2], 2, DAY));
    assert_eq!(me.decided[0].outcome, Outcome::Void);
    me.advance(&r, &conflict, DAY + 90 * MIN, &pinned(&r, &[&p1, &p2], 2, DAY + 90 * MIN));
    assert!(!me.decided[0].is_final, "the pinned peers still call the step open");
    // Day 1 + 2 h: the node restarts. The first pass of a started node runs while the database
    // is opened (db/mod.rs:674), with its pinned peers configured and no answer from them yet.
    let just_started = PeerView { pinned_total: 2, reports: Vec::new(), caught_up_at_ms: 0, ..PeerView::default() };
    me.advance(&r, &conflict, DAY + 2 * HOUR, &just_started);
    let final_after_restart = me.decided[0].is_final;
    // Day 3: its pinned peers, which never saw the second proposal, settle.
    for t in [3 * DAY, 3 * DAY + HOUR] {
        p1.advance(&r, &records, t, &alone(t));
        p2.advance(&r, &records, t, &alone(t));
    }
    for t in [3 * DAY + HOUR, 3 * DAY + 2 * HOUR, 4 * DAY] {
        me.advance(&r, &conflict, t, &pinned(&r, &[&p1, &p2], 2, t));
    }
    assert!(
        !final_after_restart && me.digest() == p1.digest(),
        "final right after the restart: {final_after_restart}; this node {:?} (applies {}), its two pinned peers {:?} (apply {})",
        outcomes(&me),
        letters(&me.applied_list()),
        outcomes(&p1),
        letters(&p1.applied_list()),
    );
}

/// ANCHORS.md 3.4 f: "A node cut off from its pinned peers therefore keeps the list it has and
/// takes no step."
#[test]
fn r6_04_a_node_cut_off_from_its_pinned_peers_keeps_the_list_it_has() {
    let r = rules("g", "abcd", THREE_DAYS);
    let records = signed("abc", 0, 1, "abce");
    let mut me = ChainState::new(&r, true, 0);
    let mut p1 = ChainState::new(&r, true, 0);
    let mut p2 = ChainState::new(&r, true, 0);
    for c in [&mut me, &mut p1, &mut p2] {
        c.advance(&r, &records, 0, &alone(0));
    }
    // Notice over: it settles together with its peers' "ripe" (fresh, nothing applied).
    me.advance(&r, &records, T + 1, &pinned(&r, &[&p1, &p2], 2, T + 1));
    assert!(me.decided.len() == 1 && !me.decided[0].is_final && me.applied_list() == keys("abcd"));
    // A minute later it loses its pinned peers for a day.
    let silent = PeerView { pinned_total: 2, reports: Vec::new(), caught_up_at_ms: T + 1, ..PeerView::default() };
    for t in [T + 20 * MIN, T + 2 * HOUR, T + DAY] {
        me.advance(&r, &records, t, &silent);
    }
    assert_eq!(
        letters(&me.applied_list()),
        "abcd",
        "cut off since one minute after its fresh decision, it changed the list it applies"
    );
}

// ---------------------------------------------------------------------------------------------
// 3. ANCHORS.md 3.4 c.2: "after P became ripe the node has pulled everything ... (a node
//    without pinned peers: everything one peer had; a node without peers: nothing to wait for)".
// ---------------------------------------------------------------------------------------------

/// A node without pinned peers (the creator of a network, which everybody else pins) is down
/// for the second half of a notice period. On day 2 the members complete a veto; every running
/// node voids the step. The creator restarts on day 3.5.
#[test]
fn r6_05_a_restarted_node_without_pinned_peers_pulls_before_it_settles() {
    let r = rules("g", "abcd", THREE_DAYS);
    let p = signed("abc", 0, 1, "abce");
    let veto = signed("abd", 0, 1, "abcd");
    let both = [p.clone(), veto].concat();
    let dir = crate::common::unique_temp_dir("r6_05");
    let path = ChainStore::path_for(&dir.join("node.db"));
    // ADAPTED (draft 4): the file names its definition; the store is told the node's own key
    // (one of the four anchor nodes) and its definition, as db/mod.rs does.
    ChainStore::write_file(&path, &ChainState::of_a_creator("review6")).unwrap();

    // Day 0: the creator sees the proposal complete, like everybody.
    {
        let store = ChainStore::open(&path).unwrap();
        store.configure_peers(&[], false); // a node without pinned peers that federates
        store.configure_node(&key('a'), "review6");
        // ADAPTED: the creator's very first start finds no record about the list (a creator's
        // file on a node that already holds such records is a leftover, see r6_13).
        store.advance(&r, 0, |_| Ok(Vec::new())).unwrap();
        store.advance(&r, 0, |_| Ok(p.clone())).unwrap();
        assert_eq!(store.chain().pending.len(), 1);
    }
    // A node that stayed up: the veto reaches it on day 2, inside its notice period.
    let mut online = ChainState::new(&r, true, 0);
    online.advance(&r, &p, 0, &alone(0));
    online.advance(&r, &p, 2 * DAY - MIN, &alone(2 * DAY - MIN)); // ADAPTED: it is up (a pass a minute before)
    online.advance(&r, &both, 2 * DAY, &alone(2 * DAY));
    online.advance(&r, &both, 2 * DAY + 2 * HOUR, &alone(2 * DAY + 2 * HOUR));
    assert_eq!(outcomes(&online), vec![(1, "void".to_string(), true)]);

    // Day 3.5: the creator starts again. First pass: when the database is opened, before any
    // peer was contacted. Its database holds what it held when it went down.
    let t = 3 * DAY + 12 * HOUR;
    let store = ChainStore::open(&path).unwrap();
    store.configure_peers(&[], false);
    store.configure_node(&key('a'), "review6");
    store.advance(&r, t, |_| Ok(p.clone())).unwrap();
    let at_start = outcomes(&store.chain());
    // Five seconds later the first pull from a peer is through: the veto is there.
    store.note_caught_up("http://peer.example", t + 5 * SEC);
    store.advance(&r, t + 5 * SEC, |_| Ok(both.clone())).unwrap();
    store.advance(&r, t + 2 * HOUR, |_| Ok(both.clone())).unwrap();
    let c = store.chain();
    let waiting = store.waiting().unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    // ADAPTED (second half): the veto became complete while this node was down. Without pinned
    // peers it cannot tell whether that was inside the notice period (void, as here) or after
    // everybody settled (then the veto is void): it decides nothing, applies what the node that
    // stayed up applies, and says what it waits for. The original asserted that it ends with
    // the same digest as the node that stayed up.
    // ADAPTED (draft 4): the message. (It decides nothing because it has no pinned peers and
    // is not the only anchor node.)
    assert!(
        at_start.is_empty() && c.decided.is_empty() && c.applied_list() == online.applied_list() && waiting.contains("no pinned peers"),
        "decided in the first pass after the restart, before any pull: {at_start:?}; two hours later the restarted node has {:?} and applies {} (waiting: {waiting:?}), a node that stayed up has {:?} and applies {}",
        outcomes(&c),
        letters(&c.applied_list()),
        outcomes(&online),
        letters(&online.applied_list()),
    );
}

// ---------------------------------------------------------------------------------------------
// 4. ANCHORS.md 3.4 d: "A settled list takes effect when its decision is final, not before, so
//    no list is applied and taken back."
// ---------------------------------------------------------------------------------------------

/// `council adopt --from URL` (ChainState::adopt) from an honest node that settled a step a
/// minute ago: on that node the decision is fresh and nothing is applied.
#[test]
fn r6_06_adopt_does_not_apply_a_list_its_source_has_not_applied() {
    let r = rules("g", "abcd", THREE_DAYS);
    let records = signed("abc", 0, 1, "abce");
    let conflict = [records.clone(), signed("abd", 0, 1, "abd")].concat();
    let mut source = ChainState::new(&r, true, 0);
    let mut p1 = ChainState::new(&r, true, 0);
    let mut p2 = ChainState::new(&r, true, 0);
    for c in [&mut source, &mut p1, &mut p2] {
        c.advance(&r, &records, 0, &alone(0));
    }
    // The source settles at the end of its notice period; its two pinned peers get a second
    // complete proposal before they have settled, and void.
    // (They answered "ripe" at T + 1 s; the second proposal reached them at T + 30 s, before
    // their own next pass.)
    // ADAPTED: the two peers are nodes that are up (a pass a few minutes before the notice ends;
    // they were asked at T + 1 s and answered "ripe").
    p1.advance(&r, &records, T - 5 * MIN, &alone(T - 5 * MIN));
    p2.advance(&r, &records, T - 5 * MIN, &alone(T - 5 * MIN));
    source.advance(&r, &records, T + SEC, &pinned(&r, &[&p1, &p2], 2, T + SEC));
    assert_eq!(outcomes(&source), vec![(1, "abce".to_string(), false)]);
    p1.advance(&r, &conflict, T + 30 * SEC, &alone(T + 30 * SEC));
    p2.advance(&r, &conflict, T + 30 * SEC, &alone(T + 30 * SEC));
    assert_eq!(p1.decided[0].outcome, Outcome::Void);
    // In that minute an operator takes the history from the source.
    let mut me = ChainState::new(&r, false, T);
    me.adopt(&r, &conflict, &source.report(&r, T + MIN), T + MIN).unwrap();
    let applied_by_adopter = letters(&me.applied_list());
    // ADAPTED: the adopter is a running node too (its next pass is a minute away, not two hours).
    me.advance(&r, &conflict, T + 2 * MIN, &alone(T + 2 * MIN));
    // The source hears from its peers and follows them, as the rule says; the adopter is final.
    source.advance(&r, &conflict, T + 2 * MIN, &pinned(&r, &[&p1, &p2], 2, T + 2 * MIN));
    for t in [T + 2 * HOUR, T + DAY] {
        source.advance(&r, &conflict, t, &pinned(&r, &[&p1, &p2], 2, t));
        me.advance(&r, &conflict, t, &alone(t));
    }
    assert!(
        applied_by_adopter == "abcd" && me.digest() == source.digest(),
        "right after `adopt` the adopter applied {applied_by_adopter} (its source applied abcd); a day later the adopter has {:?}, its source {:?}",
        outcomes(&me),
        outcomes(&source),
    );
}

// ---------------------------------------------------------------------------------------------
// 5. ANCHORS.md section 6: "Two nodes agree on the list and its history exactly when
//    `chain_digest` is equal." PROTOCOL.md: "Two nodes of one network with the same
//    `chain_digest` and the same records return the same `anchors`".
// ---------------------------------------------------------------------------------------------
#[test]
fn r6_07_equal_chain_digests_mean_equal_anchor_lists() {
    let r = rules("g", "abcd", THREE_DAYS);
    let records = signed("abc", 0, 1, "abce");
    let mut problems = Vec::new();
    // (a) A node that was there and a node that just joined and has heard from nobody.
    let there = ChainState::new(&r, true, 0);
    let joined = ChainState::new(&r, false, 0);
    if there.digest() == joined.digest() && there.applied_list() != joined.applied_list() {
        problems.push(format!(
            "same digest, one applies {:?}, the other {:?} (not established)",
            letters(&there.applied_list()),
            letters(&joined.applied_list())
        ));
    }
    // (b) Two nodes inside each other's grace period.
    let mut a = ChainState::new(&r, true, 0);
    a.advance(&r, &records, 0, &alone(0));
    let mut b = a.clone();
    a.advance(&r, &records, T, &alone(T));
    b.advance(&r, &records, T + 50 * MIN, &alone(T + 50 * MIN));
    a.advance(&r, &records, T + HOUR, &alone(T + HOUR));
    b.advance(&r, &records, T + HOUR, &alone(T + HOUR));
    if a.digest() == b.digest() && a.applied_list() != b.applied_list() {
        problems.push(format!(
            "same digest, one applies {}, the other {} (its decision is still fresh)",
            letters(&a.applied_list()),
            letters(&b.applied_list())
        ));
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

// ---------------------------------------------------------------------------------------------
// 6. ANCHORS.md 3.8: "The genesis key always overrides, at once, on every node, whatever state
//    the node is in." Section 5 lists "every node lost its chain" among the fires it is for.
// ---------------------------------------------------------------------------------------------
#[test]
fn r6_08_a_genesis_appointment_reaches_a_node_that_is_not_established() {
    let r = rules("g", "abcd", THREE_DAYS);
    let fire = vec![rec('g', 1, 0, "ab")];
    // Every node lost its chain. One without pinned peers; one with three pinned peers, which
    // are in the same position.
    let mut lone = ChainState::new(&r, false, 0);
    let mut peer = ChainState::new(&r, false, 0);
    let mut meshed = ChainState::new(&r, false, 0);
    let silent = |t: u64| PeerView { pinned_total: 3, reports: Vec::new(), caught_up_at_ms: t, ..PeerView::default() };
    let mut t = DAY;
    while t < 12 * DAY {
        lone.advance(&r, &fire, t, &alone(t));
        peer.advance(&r, &fire, t, &silent(t));
        meshed.advance(&r, &fire, t, &pinned(&r, &[&peer, &peer, &peer], 3, t));
        t += 6 * HOUR;
    }
    assert_eq!((lone.epoch, meshed.epoch), (1, 1), "both hold and recognise the appointment");
    // ADAPTED (draft 4): the original asserted that both apply [a,b] eleven days later (the
    // first adaptation: if they were running when the appointment arrived). Draft 4 does not
    // let a record make a node established: a node cannot tell an appointment made a minute ago
    // from one made a year ago with steps since (REVIEW_7 N3). What the documents now say:
    // after every node lost its chain, the genesis key names the list, the operators of the
    // nodes the others pin run `council establish` (safe then: the epoch has no steps), and the
    // rest follow their pinned peers.
    assert!(!lone.established && !meshed.established && lone.applied_list().is_empty());
    assert!(bsb_mesh::council::nothing_signed_in_epoch(&r, &fire), "`establish` is allowed here");
    peer.establish();
    lone.establish();
    lone.advance(&r, &fire, t, &alone(t));
    peer.advance(&r, &fire, t, &silent(t));
    meshed.advance(&r, &fire, t, &pinned(&r, &[&peer, &peer, &peer], 3, t));
    assert!(
        lone.applied_list() == keys("ab") && meshed.applied_list() == keys("ab"),
        "after `establish` on the node without pinned peers and on the pinned peers: the node without pinned peers \
         applies {:?} (established: {}), the node with three pinned peers applies {:?} (established: {})",
        letters(&lone.applied_list()),
        lone.established,
        letters(&meshed.applied_list()),
        meshed.established,
    );
    // An established node takes an appointment at once, whatever its peers say.
    let mut there = ChainState::new(&r, true, 0);
    there.advance(&r, &fire, DAY, &silent(DAY));
    assert_eq!(there.applied_list(), keys("ab"));
}

// ---------------------------------------------------------------------------------------------
// 7. ANCHORS.md 3.8 "No list without the current members", and section 6:
//    "bsb-mesh council establish --yes   # the creator of a network that lost its chain file".
//    The start-up warning (db/mod.rs:1418) says the same.
// ---------------------------------------------------------------------------------------------

/// The scenario of the tree's own unit test (a network grown from one seed; later the seed's
/// old key signs other outcomes for old steps): there a node that was not there "decides
/// nothing". Here the creator lost its chain file, kept its database, and its operator runs the
/// command the documentation names for that.
#[test]
fn r6_09_establish_on_a_creator_that_lost_its_chain_file() {
    let r = rules("g", "s", THREE_DAYS);
    let history = [signed("s", 0, 1, "bs"), signed("bs", 0, 2, "bcs")].concat();
    let mut old = ChainState::new(&r, true, 0);
    // ADAPTED: a node that is up (a pass every ten minutes), not five passes in six days.
    let mut t = 0;
    while t <= 7 * DAY {
        old.advance(&r, &history, t, &alone(t));
        t += 10 * MIN;
    }
    assert_eq!(old.applied_list(), keys("bcs"));
    let now = 100 * DAY;

    // ADAPTED from here on. The original ran `establish` and asserted that the creator then
    // applies the network's list [b,c,s], with and without forged records. No rule can give it
    // that from the records alone. What the fix does: `establish` makes the node decide nothing
    // it did not watch (and the command refuses when the epoch has steps); the history comes
    // from a node that was there.
    let forged = [history.clone(), signed("s", 0, 1, "x"), signed("s", 0, 2, "x"), signed("s", 0, 3, "x")].concat();
    assert!(!old.advance(&r, &forged, now, &alone(now)).changed, "a node that kept its chain: an alarm, nothing else");
    for (what, records) in [("(a) no forgery", &history), ("(b) the old key signed [x] for steps 1 to 3", &forged)] {
        // ADAPTED (draft 4): the command refuses, because the records the creator holds show
        // signatures of a member for steps of this epoch (council_cli.rs, `establish`).
        assert!(!bsb_mesh::council::nothing_signed_in_epoch(&r, records), "{what}: `establish` is refused");
        // The creator stays not established (it applies no list and serves nothing) ...
        let mut creator = ChainState::new(&r, false, now);
        let mut t = now;
        while t <= now + 8 * DAY {
            creator.advance(&r, records, t, &unpinned('s', t));
            t += HOUR;
        }
        assert!(
            !creator.established && creator.decided.is_empty() && creator.applied_list().is_empty(),
            "{what}: eight days later the creator decided {:?} and applies {:?}",
            outcomes(&creator),
            letters(&creator.applied_list()),
        );
        // ... until it has the history of a node that has it, checked against the records.
        assert_eq!(creator.adopt(&r, records, &old.report(&r, t), t).unwrap(), 2, "{what}");
        assert_eq!(creator.applied_list(), keys("bcs"), "{what}");
    }
}

/// The same exposure without any command: a node without pinned peers that was there, was then
/// offline while the list moved on, and comes back. (S, then B, retire in steps 4; their old
/// keys leak afterwards.)
#[test]
fn r6_10_a_node_without_pinned_peers_that_was_offline_for_some_steps() {
    let r = rules("g", "s", THREE_DAYS);
    let step1 = signed("s", 0, 1, "bs");
    let later = [
        signed("bs", 0, 2, "bcs"),   // need 2 of [b,s]
        signed("bcs", 0, 3, "bcds"), // need 3 of [b,c,s]
        signed("cds", 0, 4, "cd"),   // need 3 of [b,c,d,s]: s and b leave
    ]
    .concat();
    // The node was there for step 1 ...
    // ADAPTED (draft 4): it is the creator (key s), federates and has no pinned peers. It
    // decided step 1 as the only anchor node.
    let mut node = ChainState::new(&r, true, 0);
    for t in [0, 3 * DAY, 3 * DAY + HOUR] {
        node.advance(&r, &step1, t, &unpinned('s', t));
    }
    assert_eq!(outcomes(&node), vec![(1, "bs".to_string(), true)]);
    // ... and is offline from day 4 to day 100, while steps 2 to 4 are decided by everybody
    // else. On day 90 the retired keys of S and B sign [x] for steps 2, 3 and 4.
    let forged = [signed("bs", 0, 2, "x"), signed("bs", 0, 3, "x"), signed("bs", 0, 4, "x")].concat();
    let all = [step1, later, forged].concat();
    let mut t = 100 * DAY;
    let mut waiting = None;
    while t <= 104 * DAY {
        waiting = node.advance(&r, &all, t, &unpinned('s', t)).waiting;
        t += HOUR;
    }
    // ADAPTED: the original asserted that the node applies [c,d] four days after coming back.
    // Alone it cannot know which of the two complete lists for step 2 came first. What the fix
    // does: it decides nothing about steps it did not watch, keeps the list it had, and says so.
    assert_eq!(
        (letters(&node.applied_list()).as_str(), node.decided.len()),
        ("bs", 1),
        "four days after coming back the node has decided {:?}",
        outcomes(&node)
    );
    // ADAPTED (draft 4): the message.
    assert!(waiting.unwrap_or_default().contains("no pinned peers"));
    // With the history of a node that was there it is where the network is.
    let honest_records = [signed("s", 0, 1, "bs"), signed("bs", 0, 2, "bcs"), signed("bcs", 0, 3, "bcds"), signed("cds", 0, 4, "cd")].concat();
    let mut there = ChainState::new(&r, true, 0);
    let mut u = 0;
    while u <= 14 * DAY {
        there.advance(&r, &honest_records, u, &alone(u));
        u += 10 * MIN;
    }
    assert_eq!(letters(&there.applied_list()), "cd");
    assert_eq!(node.adopt(&r, &all, &there.report(&r, t), t).unwrap(), 4);
    assert_eq!(letters(&node.applied_list()), "cd");
}

// ---------------------------------------------------------------------------------------------
// 8. ANCHORS.md 1 and 3.8: a change "takes effect once it has been public for the network's
//    notice period"; "A change is public for T before it settles"; limit 4 is titled "New nodes
//    trust their pinned peers".
// ---------------------------------------------------------------------------------------------

/// An ESTABLISHED node that was there all along, three pinned peers, two of which lie. The
/// proposal became complete one minute ago.
///
/// ADAPTED (draft 4): the original asserted that the node keeps its own notice period. Draft 4
/// states the opposite as limit 4 of ANCHORS.md 3.8 (as the design review of draft 3 did, R4
/// "cost"): more than half of a node's pinned peers, with more than two thirds of the anchor
/// keys, make that node take a complete proposal at once. The sentences of sections 1 and 3.8
/// this test was written against now say so. Asserted: the limit, and that one of three, or a
/// proposal without the signatures, moves nobody.
#[test]
fn r6_11_an_established_node_keeps_the_notice_period_whatever_two_of_three_pinned_peers_say() {
    let r = rules("g", "abcd", THREE_DAYS);
    let records = signed("abc", 0, 1, "abce");
    let honest = ChainState::new(&r, true, 0);
    let mut liar = ChainState::new(&r, true, 0);
    liar.decided.push(DecidedStep {
        seq: 1,
        outcome: Outcome::Settled { proposal: pid(0, 1, "abce"), anchors: keys("abce") },
        decided_at_ms: 0,
        is_final: true,
    });
    let mut me = ChainState::new(&r, true, 0);
    me.advance(&r, &records, MIN, &pinned(&r, &[&liar, &liar, &honest], 3, MIN));
    assert_eq!(letters(&me.applied_list()), "abce", "limit 4: {:?}", outcomes(&me));
    let mut one_liar = ChainState::new(&r, true, 0);
    one_liar.advance(&r, &records, MIN, &pinned(&r, &[&liar, &honest, &honest], 3, MIN));
    assert_eq!(letters(&one_liar.applied_list()), "abcd", "one of three: {:?}", outcomes(&one_liar));
    let mut unsigned = ChainState::new(&r, true, 0);
    unsigned.advance(&r, &records[..2], MIN, &pinned(&r, &[&liar, &liar, &honest], 3, MIN));
    assert_eq!(letters(&unsigned.applied_list()), "abcd", "two of four signatures: {:?}", outcomes(&unsigned));
}

// ---------------------------------------------------------------------------------------------
// 9. Alarms: ANCHORS.md 3.4 e "at most 8 per step"; council.rs MAX_ALARMS = 256 "the oldest go
//    first". Nothing arrives between two passes: nothing should change between them.
// ---------------------------------------------------------------------------------------------
#[test]
fn r6_12_alarms_are_stable_when_nothing_new_arrives() {
    let r = rules("g", "s", 10);
    let mut records = Vec::new();
    for step in 1..=40u64 {
        records.extend(signed("s", 0, step, "s"));
    }
    let mut c = ChainState::new(&r, true, 0);
    let mut t = 0;
    while c.decided.len() < 40 || !c.decided.iter().all(|d| d.is_final) {
        t += 10 * SEC;
        c.advance(&r, &records, t, &alone(t));
        assert!(t < 3_600 * SEC, "40 closed steps should be through by now");
    }
    // Later the key signs eight other lists for each of the 40 old steps.
    for step in 1..=40u64 {
        for other in "12345678".chars() {
            records.push(rec('s', 0, step, &format!("s{other}")));
        }
    }
    c.advance(&r, &records, t + MIN, &alone(t + MIN));
    let first = c.clone();
    let mut rewrites = 0;
    for i in 2..=6u64 {
        let before = c.clone();
        c.advance(&r, &records, t + i * MIN, &alone(t + i * MIN));
        // ADAPTED: was `c != before`. The watch mark moves with every pass by design (the store
        // writes it down every few minutes); what must not move is what this test is about.
        if c.alarms != before.alarms || c.decided != before.decided || c.pending != before.pending {
            rewrites += 1;
        }
    }
    assert!(
        rewrites == 0,
        "{} alarms kept; the chain (and with it the chain file, and the ALARM lines in the log) changed in {rewrites} of 5 later passes although nothing arrived; alarms of step 1 kept after the first pass: {}, after the sixth: {}",
        c.alarms.len(),
        first.alarms.iter().filter(|a| a.seq == 1).count(),
        c.alarms.iter().filter(|a| a.seq == 1).count(),
    );
}

// ---------------------------------------------------------------------------------------------
// 10. "Established": the file `init --new-network` writes binds to the first network the node
//     runs under (council.rs:1058). ANCHORS.md 3.5: a node that was not there "applies no list".
// ---------------------------------------------------------------------------------------------

/// An operator runs `bsb-mesh init` (which, without a main network compiled in, starts a network
/// of its own and writes the creator's chain file), then decides to join an existing network
/// and runs `bsb-mesh init --network-file their.toml` with the same `--data-dir`. main.rs writes
/// the chain file in the first case and does not touch it in the second.
#[test]
fn r6_13_a_leftover_creator_file_does_not_make_a_joining_node_established() {
    let dir = crate::common::unique_temp_dir("r6_13");
    let path = ChainStore::path_for(&dir.join("bsb-mesh.db"));
    // ADAPTED (draft 4): the file names the definition it was made for; the node now runs under
    // another one.
    ChainStore::write_file(&path, &ChainState::of_a_creator("its-own-network")).unwrap(); // first `init`
    // The network it joins: grown from one seed, whose old key was copied later.
    let r = rules("g", "s", THREE_DAYS);
    let records =
        [signed("s", 0, 1, "bs"), signed("bs", 0, 2, "bc"), signed("s", 0, 1, "x"), signed("s", 0, 2, "x")].concat();
    let store = ChainStore::open(&path).unwrap();
    store.configure_peers(&[], false);
    store.configure_node(&key('z'), "their-network");
    let now = 100 * DAY;
    let council = store.advance(&r, now, |_| Ok(records.clone())).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !council.established && council.anchors.is_empty(),
        "the joining node counts as established and applies {:?} at its first start; decided {:?}",
        council.anchors.iter().map(|k| k.chars().next().unwrap()).collect::<String>(),
        outcomes(&store.chain()),
    );
}

// ---------------------------------------------------------------------------------------------
// 11. Cost (measurement, no assertion): what one FORMER member can make every node load and
//     group on every pass. `ChainStore::advance` loads every council record of every key that
//     was ever on a list of the epoch (council.rs:1071-1090), on every sweep, for good.
// ---------------------------------------------------------------------------------------------
#[test]
fn r6_14_cost_of_a_former_members_records_per_pass() {
    let r = rules("g", "abcd", THREE_DAYS);
    let mut records = signed("abc", 0, 1, "abc"); // d is removed in step 1
    let mut c = ChainState::new(&r, true, 0);
    for t in [0, T, T + HOUR] {
        c.advance(&r, &records, t, &alone(t));
    }
    assert_eq!(outcomes(&c), vec![(1, "abc".to_string(), true)]);
    let started = std::time::Instant::now();
    c.advance(&r, &records, T + 2 * HOUR, &alone(T + 2 * HOUR));
    let base = started.elapsed();
    // d, no longer a member, signs 50 000 different lists of 32 keys for the old step 1.
    let n = 50_000usize;
    for i in 0..n {
        let mut anchors: Vec<String> = (0..32).map(|k| format!("{:060x}{:04x}", i, k)).collect();
        anchors.sort();
        records.push(Record {
            event_id: format!("junk{i}"),
            author: key('d'),
            network: "net-1".into(),
            epoch: 0,
            seq: 1,
            anchors,
        });
    }
    let started = std::time::Instant::now();
    let out = c.advance(&r, &records, T + 3 * HOUR, &alone(T + 3 * HOUR));
    let loaded = started.elapsed();
    println!(
        "one pass over the chain, records already in memory: {base:?} without, {loaded:?} with {n} records of a former member ({} MB of keys); changed: {}, alarms: {}",
        n * 32 * 64 / 1_000_000,
        out.changed,
        c.alarms.len()
    );
    assert!(c.member_keys().contains(&key('d')), "a former member's records are loaded on every pass");
}

// ---------------------------------------------------------------------------------------------
// 12. A part that holds (ANCHORS.md 3.8 "Final where it was seen", "No list without the current
//     members"), for a node without pinned peers that stays up: random honest histories; an
//     attacker who has every former member's key and copies of fewer than a third of the
//     current keys signs its own list for random old, current and future steps.
// ---------------------------------------------------------------------------------------------
#[test]
fn r6_15_holds_a_node_that_stayed_up_is_not_moved_by_former_keys() {
    struct Lcg(u64);
    impl Lcg {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) % n
        }
    }
    let pool: Vec<char> = "abcdefhijklmnopqrstuvwxy".chars().collect(); // g: genesis key, z: the attacker
    let next_run = std::sync::atomic::AtomicU64::new(0);
    let steps_total = std::sync::atomic::AtomicUsize::new(0);
    let alarms_total = std::sync::atomic::AtomicUsize::new(0);
    let forged_total = std::sync::atomic::AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(2, 8);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let run = next_run.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if run >= 300 {
                    break;
                }
                let mut rng = Lcg(run * 7919 + 17);
                let mut list: Vec<char> = pool[..4].to_vec();
                let seeds: String = list.iter().collect();
                let r = rules("g", &seeds, THREE_DAYS);
                let mut node = ChainState::new(&r, true, 0);
                let mut records: Vec<Record> = Vec::new();
                let mut former: Vec<char> = Vec::new();
                let mut honest: Vec<String> = Vec::new(); // the honest list after step i + 1
                let mut next_new = 4usize;
                let mut finals = 0usize;
                let mut local_forged = 0usize;
                let mut t = 0u64;
                while t < 90 * DAY {
                    t += 6 * HOUR;
                    let held_before = records.len();
                    let step = node.decided.len() as u64 + 1;
                    // The honest members propose the next change once the last one is in force.
                    if (honest.len() as u64) < step && node.decided.iter().all(|d| d.is_final) && rng.below(3) == 0 {
                        let mut new_list = list.clone();
                        if next_new < pool.len() && (list.len() <= 3 || (list.len() < 7 && rng.below(2) == 0)) {
                            new_list.push(pool[next_new]);
                            next_new += 1;
                        } else if new_list.len() > 2 {
                            let i = rng.below(new_list.len() as u64) as usize;
                            new_list.remove(i);
                        }
                        let (signers, target): (String, String) = (list.iter().collect(), new_list.iter().collect());
                        records.extend(signed(&signers, 0, step, &target));
                        honest.push(target);
                    }
                    // The attacker: every former key, and copies of (n - 1) / 3 current keys.
                    if rng.below(2) == 0 {
                        let s = 1 + rng.below(step + 1);
                        let stolen = list.iter().take((list.len() - 1) / 3);
                        let signers: String = former.iter().chain(stolen).collect();
                        if !signers.is_empty() {
                            records.extend(signed(&signers, 0, s, "z"));
                            local_forged += 1;
                        }
                    }
                    // ADAPTED: a node that stayed up had a pass a minute before these records arrived.
                    node.advance(&r, &records[..held_before], t - MIN, &alone(t - MIN));
                    node.advance(&r, &records, t, &alone(t));
                    // Who is a member, as the honest network sees it.
                    if node.decided.len() == honest.len() {
                        if let Some(now_list) = honest.last() {
                            let new: Vec<char> = now_list.chars().collect();
                            for c in &list {
                                if !new.contains(c) && !former.contains(c) {
                                    former.push(*c);
                                }
                            }
                            list = new;
                        }
                    }
                    // Every decided step is the honest proposal; what was final stays; the applied list
                    // is the honest list after the final steps.
                    for (i, d) in node.decided.iter().enumerate() {
                        match &d.outcome {
                            Outcome::Settled { anchors, .. } => {
                                assert_eq!(anchors, &keys(&honest[i]), "run {run}, t {t}: step {} settled with another list", i + 1)
                            }
                            Outcome::Void => panic!("run {run}, t {t}: step {} is void", i + 1),
                        }
                    }
                    let now_final = node.decided.iter().take_while(|d| d.is_final).count();
                    assert!(now_final >= finals, "run {run}, t {t}: a final step was taken back");
                    finals = now_final;
                    let want = if finals == 0 { keys(&seeds) } else { keys(&honest[finals - 1]) };
                    assert_eq!(node.applied_list(), want, "run {run}, t {t}");
                }
                steps_total.fetch_add(node.decided.len(), std::sync::atomic::Ordering::Relaxed);
                alarms_total.fetch_add(node.alarms.len(), std::sync::atomic::Ordering::Relaxed);
                forged_total.fetch_add(local_forged, std::sync::atomic::Ordering::Relaxed);
            });
        }
    });
    let steps_total = steps_total.load(std::sync::atomic::Ordering::Relaxed);
    let alarms_total = alarms_total.load(std::sync::atomic::Ordering::Relaxed);
    let forged_total = forged_total.load(std::sync::atomic::Ordering::Relaxed);
    println!(
        "300 histories: {steps_total} honest steps decided, {forged_total} forged signature sets published, {alarms_total} alarms raised, no step moved"
    );
    assert!(steps_total > 1500 && alarms_total > 300, "the histories are too thin to mean anything");
}
