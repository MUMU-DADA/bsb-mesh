//! Review 7: a census of the reworked rule (`src/council.rs`) in meshes, with the timers of a
//! running node. Every node is a real `ChainStore` (in memory); the calls are the ones a node
//! makes:
//!   - every 15 s (random phase) a round with each peer it pulls from: the records the peer
//!     holds (a pass inside the ingest when something about the list is new), `note_caught_up`
//!     (and a pass at once when the node is not watching), and from a pinned peer its answer to
//!     `/fed/v1/council` (`note_report`);
//!   - every 60 s (random phase) the sweep: a pass.
//! An answer counts for 10 minutes (council.rs). The notice period is 3 days, the grace period
//! one hour. Every node watched the first proposal P ("admit e", signed by a, b, c of a, b, c, d)
//! become complete within 20 s of each other. The window that is simulated runs from 12 minutes
//! before the end of the notice period to 2 h 40 min after it.
//!
//! A contest is a second complete proposal Q (signed by a, b, d) handed to some nodes at a given
//! moment; it spreads with the pulls.
//!
//! Counted per scenario, over RUNS runs with random timer phases:
//!   stall: at the end some node that is up has no FINAL decision for step 1;
//!   split: two nodes that are up have different FINAL outcomes for step 1.
//! "no quorum": nodes that are up of which at most half of the pinned peers are honest and
//! answer `/fed/v1/council` (ANCHORS.md 3.8 limits 4 and 5 say such a node waits). The tests
//! fail when a scenario WITHOUT such nodes has a stall or a split.
//!
//! Run: cargo test review7_census -- --nocapture
//!
//! ADAPTED for draft 4 of the rule (SPEC_RULESET5_v4.md) by the author of the code, after this
//! review (each place is marked ADAPTED):
//!   - the node no longer makes "a pass at once when it is not watching"; the field
//!     `unwitnessed` is gone;
//!   - the star: in draft 4 a node without pinned peers decides only while it is the only anchor
//!     node. The star is therefore run as what it is at the start of a network: the creator is
//!     the only anchor node (list [a]), P = "admit b" and Q = "the list stays" are signed by its
//!     key, the others pin it;
//!   - a node without pinned peers that is NOT the only anchor node (the last node of "clique and
//!     a node without pinned peers") decides nothing by design. It is left out of the count of
//!     stalls and splits, and the run fails if it decides anything.

use bsb_mesh::council::{proposal_id, ChainState, ChainStore, CouncilRules, Outcome, PeerReport, Record, StepReport};

const SEC: u64 = 1_000;
const MIN: u64 = 60 * SEC;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
const T: u64 = 3 * DAY;
const G: u64 = HOUR;
const B: u64 = 20_000 * DAY;
const RUNS: usize = 40;

struct Lcg(u64);
impl Lcg {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

fn key(c: char) -> String {
    c.to_string().repeat(64)
}

fn keys(names: &str) -> Vec<String> {
    let mut v: Vec<String> = names.chars().map(key).collect();
    v.sort();
    v
}

fn signed(signers: &str, anchors: &str) -> Vec<Record> {
    signers
        .chars()
        .map(|s| Record {
            event_id: format!("{s}{anchors}"),
            author: key(s),
            network: "net-1".into(),
            epoch: 0,
            seq: 1,
            anchors: keys(anchors),
        })
        .collect()
}

fn url(i: usize) -> String {
    format!("https://n{i}.example")
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Lie {
    /// "Nothing decided, nothing ripe", whatever happens.
    Quiet,
    /// "Step 1 is void, final."
    VoidFinal,
    /// "Step 1 settled with Q, final."
    QFinal,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Honest,
    /// Answers nothing, does nothing.
    Down,
    /// Runs like an honest node and answers pulls, but not `/fed/v1/council`.
    Silent,
    /// Runs like an honest node; three of four requests to it time out.
    Slow,
    /// Does not run the rule; answers pulls and reports a fixed lie.
    Liar(Lie),
}

#[derive(Clone)]
struct Scenario {
    name: String,
    pins: Vec<Vec<usize>>,
    pulls: Vec<Vec<usize>>,
    kind: Vec<Kind>,
    /// (ms relative to the end of the notice period, the nodes Q is handed to)
    contest: Option<(i64, Vec<usize>)>,
    /// ADAPTED: node 0 is the only anchor node of the network (the star).
    sole_hub: bool,
}

impl Scenario {
    fn new(name: &str, pins: Vec<Vec<usize>>, pulls: Vec<Vec<usize>>) -> Self {
        let n = pins.len();
        Scenario { name: name.to_string(), pins, pulls, kind: vec![Kind::Honest; n], contest: None, sole_hub: false }
    }
    fn with(mut self, node: usize, kind: Kind, what: &str) -> Self {
        self.kind[node] = kind;
        self.name = format!("{}, {what}", self.name);
        self
    }
    fn contest(mut self, rel_ms: i64, nodes: Vec<usize>, what: &str) -> Self {
        self.contest = Some((rel_ms, nodes));
        self.name = format!("{}; Q {what}", self.name);
        self
    }
    fn runs(&self, i: usize) -> bool {
        matches!(self.kind[i], Kind::Honest | Kind::Silent | Kind::Slow)
    }
    /// ADAPTED: a node that federates, has no pinned peers and is not the only anchor node. In
    /// draft 4 it decides nothing about the list.
    fn decides_nothing_by_design(&self, i: usize) -> bool {
        self.pins[i].is_empty() && !self.pulls[i].is_empty() && !(self.sole_hub && i == 0)
    }
    /// Running nodes of which at most half of the pinned peers are honest and answer
    /// `/fed/v1/council`.
    fn without_quorum(&self) -> usize {
        (0..self.kind.len())
            .filter(|&i| self.runs(i) && !self.pins[i].is_empty())
            .filter(|&i| {
                // ADAPTED: a pinned peer that decides nothing by design (it has no pinned peers
                // itself and is not the only anchor node) answers, but backs no decision.
                let answering = self.pins[i]
                    .iter()
                    .filter(|&&j| matches!(self.kind[j], Kind::Honest | Kind::Slow) && !self.decides_nothing_by_design(j))
                    .count();
                2 * answering <= self.pins[i].len()
            })
            .count()
    }
}

fn clique(n: usize) -> Scenario {
    let pins: Vec<Vec<usize>> = (0..n).map(|i| (0..n).filter(|j| *j != i).collect()).collect();
    Scenario::new(&format!("clique of {n} ({} pinned each)", n - 1), pins.clone(), pins)
}

/// `h` hubs that pin each other; `l` leaves that pin the hubs. Hubs also pull from the leaves
/// (which announced themselves).
fn hubs_and_leaves(h: usize, l: usize) -> Scenario {
    let n = h + l;
    let mut pins = Vec::new();
    let mut pulls = Vec::new();
    for i in 0..n {
        if i < h {
            pins.push((0..h).filter(|j| *j != i).collect::<Vec<_>>());
            pulls.push((0..n).filter(|j| *j != i).collect::<Vec<_>>());
        } else {
            pins.push((0..h).collect::<Vec<_>>());
            pulls.push((0..h).collect::<Vec<_>>());
        }
    }
    Scenario::new(&format!("{h} hubs pinning each other, {l} leaves pinning the hubs"), pins, pulls)
}

/// Node i pins the next `k` nodes of a ring; it also pulls from the nodes that pin it.
fn ring(n: usize, k: usize) -> Scenario {
    let pins: Vec<Vec<usize>> = (0..n).map(|i| (1..=k).map(|d| (i + d) % n).collect()).collect();
    let pulls: Vec<Vec<usize>> = (0..n)
        .map(|i| {
            let mut v: Vec<usize> = pins[i].clone();
            for (j, p) in pins.iter().enumerate() {
                if p.contains(&i) && !v.contains(&j) {
                    v.push(j);
                }
            }
            v
        })
        .collect();
    Scenario::new(&format!("ring of {n}, each pins the next {k}"), pins, pulls)
}

/// Node 0 (the creator) pins nobody and pulls from everybody; everybody else pins node 0 only.
fn star(n: usize) -> Scenario {
    let mut pins = vec![Vec::new()];
    let mut pulls = vec![(1..n).collect::<Vec<_>>()];
    for i in 1..n {
        pins.push(vec![0]);
        pulls.push((0..n).filter(|j| *j != i).collect());
    }
    let mut s = Scenario::new(
        &format!("star of {n}: the creator is the only anchor node and pins nobody, the others pin the creator"),
        pins,
        pulls,
    );
    s.sole_hub = true;
    s
}

/// A clique of `n` and one more node (the last) without pinned peers that pulls from all of
/// them; they pull from it and, if `pinned`, also pin it.
fn clique_and_loner(n: usize, pinned: bool) -> Scenario {
    let mut s = clique(n);
    for i in 0..n {
        s.pulls[i].push(n);
        if pinned {
            s.pins[i].push(n);
        }
    }
    s.pins.push(Vec::new());
    s.pulls.push((0..n).collect());
    s.kind.push(Kind::Honest);
    s.name = format!(
        "clique of {n} and a node without pinned peers{}",
        if pinned { ", which they pin too" } else { "" }
    );
    s
}

struct Sim<'a> {
    r: &'a CouncilRules,
    sc: &'a Scenario,
    stores: Vec<ChainStore>,
    held: Vec<u8>,
    p: &'a [Record],
    q: &'a [Record],
    p_id: String,
    q_id: String,
    log: Vec<String>,
}

impl<'a> Sim<'a> {
    fn brief(&self, c: &ChainState) -> String {
        match c.decided.first() {
            None => format!("open({} pending)", c.pending.len()),
            Some(d) => {
                let what = match &d.outcome {
                    Outcome::Void => "void",
                    Outcome::Settled { proposal, .. } if *proposal == self.p_id => "P",
                    Outcome::Settled { proposal, .. } if *proposal == self.q_id => "Q",
                    _ => "?",
                };
                format!("{what}/{}", if d.is_final { "final" } else { "fresh" })
            }
        }
    }

    fn pass(&mut self, i: usize, t: u64, why: &str) {
        let before = self.brief(&self.stores[i].chain());
        let held = self.held[i];
        let (p, q) = (self.p, self.q);
        self.stores[i]
            .advance(self.r, t, |_| {
                let mut v = Vec::new();
                if held & 1 != 0 {
                    v.extend_from_slice(p);
                }
                if held & 2 != 0 {
                    v.extend_from_slice(q);
                }
                Ok(v)
            })
            .unwrap();
        let after = self.brief(&self.stores[i].chain());
        if before != after {
            let rel = (t as i64 - (B + T) as i64) / 1000;
            self.log.push(format!("  T{rel:+} s  n{i} ({why}): {before} -> {after}"));
        }
    }

    fn report_of(&self, j: usize, t: u64) -> Option<PeerReport> {
        match self.sc.kind[j] {
            Kind::Honest | Kind::Slow => Some(self.stores[j].chain().report(self.r, t)),
            Kind::Down | Kind::Silent => None,
            Kind::Liar(lie) => {
                let quiet = ChainState::new(self.r, true, 0).report(self.r, 0);
                let fixed = |outcome: &str| PeerReport {
                    decided: vec![StepReport { seq: 1, outcome: outcome.to_string(), is_final: true }],
                    ..quiet.clone()
                };
                match lie {
                    Lie::Quiet => Some(quiet),
                    Lie::VoidFinal => Some(fixed("void")),
                    Lie::QFinal => Some(fixed(&self.q_id)),
                }
            }
        }
    }

    /// One round of node `i` with every peer it pulls from.
    fn ask(&mut self, i: usize, t: u64, rng: &mut Lcg) {
        for k in 0..self.sc.pulls[i].len() {
            let j = self.sc.pulls[i][k];
            let answers = match self.sc.kind[j] {
                Kind::Down => false,
                Kind::Slow => rng.below(4) == 0,
                _ => true,
            };
            if !answers {
                continue;
            }
            let new = self.held[j] & !self.held[i];
            if new != 0 {
                self.held[i] |= new;
                self.pass(i, t, "ingest");
            }
            self.stores[i].note_caught_up(&url(j), t);
            if self.sc.pins[i].contains(&j) {
                if let Some(report) = self.report_of(j, t) {
                    self.stores[i].note_report(&url(j), report, t);
                }
            }
        }
    }
}

struct RunResult {
    stall: bool,
    split: bool,
    end: String,
    log: Vec<String>,
}

fn run_once(r: &CouncilRules, sc: &Scenario, rng: &mut Lcg, p: &[Record], q: &[Record]) -> RunResult {
    let n = sc.kind.len();
    let stores: Vec<ChainStore> = (0..n)
        .map(|i| {
            let s = ChainStore::in_memory();
            let pins: Vec<String> = sc.pins[i].iter().map(|&j| url(j)).collect();
            s.configure_peers(&pins, sc.pulls[i].is_empty());
            // ADAPTED: the node's own key, as db/mod.rs tells the chain. Node 0 of the star
            // holds the key of the only anchor node; no other node's key matters here.
            s.configure_node(&key(if sc.sole_hub && i == 0 { 'a' } else { 'z' }), "");
            s
        })
        .collect();
    let mut sim = Sim {
        r,
        sc,
        stores,
        held: vec![0; n],
        p,
        q,
        p_id: proposal_id("net-1", 0, 1, &p[0].anchors),
        q_id: proposal_id("net-1", 0, 1, &q[0].anchors),
        log: Vec::new(),
    };
    // Everybody is up and up to date when P becomes complete, and sees it within 20 s.
    for step in 0..3u64 {
        let t = B - 150 * SEC + step * 60 * SEC;
        for i in (0..n).filter(|&i| sc.runs(i)) {
            sim.ask(i, t, rng);
            sim.pass(i, t, "sweep");
        }
    }
    for i in 0..n {
        sim.held[i] = 1;
        if sc.runs(i) {
            sim.pass(i, B + rng.below(20 * SEC), "ingest");
        }
    }
    sim.log.clear();
    // The window: (time, 0 = round with the peers / 1 = sweep / 2 = Q handed over, node).
    let (from, to) = (B + T - 12 * MIN, B + T + G + 100 * MIN);
    let mut events: Vec<(u64, u8, usize)> = Vec::new();
    for i in (0..n).filter(|&i| sc.runs(i)) {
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
    if let Some((rel, nodes)) = &sc.contest {
        for &i in nodes {
            events.push((((B + T) as i64 + *rel) as u64, 2, i));
        }
    }
    events.sort();
    for (t, what, i) in events {
        match what {
            0 => sim.ask(i, t, rng),
            1 => sim.pass(i, t, "sweep"),
            _ => {
                sim.held[i] |= 2;
                if sc.runs(i) {
                    sim.pass(i, t, "Q handed over");
                }
            }
        }
    }
    let chains: Vec<Option<ChainState>> = (0..n).map(|i| sc.runs(i).then(|| sim.stores[i].chain())).collect();
    // ADAPTED: nodes that decide nothing by design are not counted, and must not have decided.
    for i in (0..n).filter(|&i| sc.decides_nothing_by_design(i)) {
        if let Some(c) = &chains[i] {
            assert!(c.decided.is_empty(), "{}: n{i} has no pinned peers and decided {:?}", sc.name, c.decided);
        }
    }
    let counted: Vec<&ChainState> =
        (0..n).filter(|&i| !sc.decides_nothing_by_design(i)).filter_map(|i| chains[i].as_ref()).collect();
    let finals: Vec<String> = counted
        .iter()
        .filter_map(|c| c.decided.first().filter(|d| d.is_final).map(|d| d.outcome.key().to_string()))
        .collect();
    let running = counted.len();
    let stall = finals.len() < running;
    let split = finals.windows(2).any(|w| w[0] != w[1]);
    let end = (0..n)
        .map(|i| match &chains[i] {
            Some(c) => format!("n{i}: {}", sim.brief(c)),
            None => format!("n{i}: ({:?})", sc.kind[i]),
        })
        .collect::<Vec<_>>()
        .join(", ");
    RunResult { stall, split, end, log: sim.log }
}

#[derive(Default)]
struct Count {
    stalls: usize,
    splits: usize,
    stall_trace: Option<String>,
    split_trace: Option<String>,
}

fn census(scenarios: &[Scenario], seed: u64, runs: usize) -> Vec<Count> {
    let r = CouncilRules {
        network_id: "net-1".into(),
        genesis_keys: vec![key('g')],
        required: 1,
        seeds: keys("abcd"),
        notice_secs: T / 1000,
    };
    let (p, q) = (signed("abc", "abce"), signed("abd", "abd"));
    // ADAPTED: the star's network has one anchor node; its key signs P ("admit b") and Q ("the
    // list stays").
    let r_sole = CouncilRules { seeds: keys("a"), ..r.clone() };
    let (p_sole, q_sole) = (signed("a", "ab"), signed("a", "a"));

    // Pre-draw one deterministic seed per (scenario, run) so parallel execution is reproducible.
    let mut master = Lcg(seed);
    let run_seeds: Vec<Vec<u64>> = (0..scenarios.len())
        .map(|_| {
            (0..runs)
                .map(|_| {
                    master.0 = master.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    master.0
                })
                .collect()
        })
        .collect();

    let total_jobs = scenarios.len() * runs;
    let next_job = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<std::sync::Mutex<Vec<Option<RunResult>>>> =
        (0..scenarios.len()).map(|_| std::sync::Mutex::new((0..runs).map(|_| None).collect())).collect();
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(2, 4);

    let started_all = std::time::Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let job = next_job.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if job >= total_jobs {
                    break;
                }
                let idx = job / runs;
                let run_idx = job % runs;
                let sc = &scenarios[idx];
                let mut rng = Lcg(run_seeds[idx][run_idx]);
                let res = if sc.sole_hub {
                    run_once(&r_sole, sc, &mut rng, &p_sole, &q_sole)
                } else {
                    run_once(&r, sc, &mut rng, &p, &q)
                };
                results[idx].lock().unwrap()[run_idx] = Some(res);
            });
        }
    });
    let elapsed_secs = started_all.elapsed().as_secs_f64();

    let mut out = Vec::with_capacity(scenarios.len());
    for (sc, slot) in scenarios.iter().zip(results) {
        let mut c = Count::default();
        for res in slot.into_inner().unwrap().into_iter().map(Option::unwrap) {
            let trace = || {
                let mut lines = res.log.clone();
                if lines.len() > 40 {
                    let cut = lines.len() - 40;
                    lines.truncate(40);
                    lines.push(format!("  ... ({cut} more changes)"));
                }
                format!("{}\n  end: {}", lines.join("\n"), res.end)
            };
            if res.stall {
                c.stalls += 1;
                if c.stall_trace.is_none() && !res.split {
                    c.stall_trace = Some(trace());
                }
            }
            if res.split {
                c.splits += 1;
                if c.split_trace.is_none() {
                    c.split_trace = Some(trace());
                }
            }
        }
        println!(
            "{:<110} runs {runs:>3}  stall {:>3}  split {:>3}  no quorum: {} node(s)   [{elapsed_secs:.1} s total]",
            sc.name,
            c.stalls,
            c.splits,
            sc.without_quorum(),
        );
        out.push(c);
    }
    println!();
    for (sc, c) in scenarios.iter().zip(&out) {
        if let Some(t) = &c.stall_trace {
            println!("STALL, first run of: {}\n{t}\n", sc.name);
        }
        if let Some(t) = &c.split_trace {
            println!("SPLIT, first run of: {}\n{t}\n", sc.name);
        }
    }
    out
}

/// Uncontested change; cliques of 2 to 7 with 0, 1, 2 nodes down, silent or slow.
#[test]
fn r7c_01_uncontested_cliques() {
    let mut scenarios = Vec::new();
    for n in 2..=7usize {
        scenarios.push(clique(n));
    }
    for n in 3..=7usize {
        scenarios.push(clique(n).with(n - 1, Kind::Down, "1 down"));
    }
    for n in 5..=7usize {
        scenarios.push(clique(n).with(n - 1, Kind::Down, "1 down").with(n - 2, Kind::Down, "1 more down"));
    }
    for n in [4usize, 5, 6] {
        scenarios.push(clique(n).with(n - 1, Kind::Silent, "1 silent on purpose"));
        scenarios.push(clique(n).with(n - 1, Kind::Slow, "1 slow"));
        scenarios.push(clique(n).with(n - 1, Kind::Liar(Lie::Quiet), "1 that always reports 'nothing decided'"));
    }
    scenarios.push(clique(6).with(5, Kind::Slow, "1 slow").with(4, Kind::Down, "1 down"));
    scenarios.push(clique(7).with(6, Kind::Slow, "1 slow").with(5, Kind::Slow, "1 more slow").with(4, Kind::Down, "1 down"));
    let counts = census(&scenarios, 0x5eed_0701, RUNS);
    // With everybody up and honest the change has to go through everywhere.
    let bad: Vec<String> = scenarios
        .iter()
        .zip(&counts)
        .filter(|(sc, c)| sc.without_quorum() == 0 && (c.stalls > 0 || c.splits > 0))
        .map(|(sc, c)| format!("{}: {} stalls, {} splits of {RUNS}", sc.name, c.stalls, c.splits))
        .collect();
    assert!(bad.is_empty(), "scenarios in which every node has a majority of answering pinned peers:\n{}", bad.join("\n"));
}

/// Uncontested change; hubs and leaves, rings (asymmetric pins), the star, nodes without pinned
/// peers mixed in.
#[test]
fn r7c_02_uncontested_other_graphs() {
    let scenarios = vec![
        hubs_and_leaves(3, 4),
        hubs_and_leaves(3, 4).with(6, Kind::Down, "1 leaf down"),
        hubs_and_leaves(3, 4).with(2, Kind::Down, "1 hub down"),
        hubs_and_leaves(3, 4).with(2, Kind::Silent, "1 hub silent on purpose"),
        hubs_and_leaves(3, 4).with(2, Kind::Slow, "1 hub slow"),
        hubs_and_leaves(4, 4),
        hubs_and_leaves(4, 4).with(3, Kind::Down, "1 hub down"),
        hubs_and_leaves(5, 4).with(4, Kind::Down, "1 hub down").with(3, Kind::Slow, "1 hub slow"),
        ring(5, 3),
        ring(5, 3).with(4, Kind::Down, "1 down"),
        ring(7, 3),
        ring(7, 3).with(6, Kind::Down, "1 down"),
        ring(7, 3).with(6, Kind::Silent, "1 silent on purpose"),
        ring(6, 1),
        star(5),
        star(5).with(4, Kind::Down, "1 other down"),
        star(5).with(0, Kind::Slow, "the creator slow"),
        clique_and_loner(4, false),
        clique_and_loner(4, true),
        clique_and_loner(4, true).with(3, Kind::Down, "1 of the clique down"),
        clique_and_loner(3, true).with(3, Kind::Down, "the node without pinned peers down"),
    ];
    let counts = census(&scenarios, 0x5eed_0702, RUNS);
    let bad: Vec<String> = scenarios
        .iter()
        .zip(&counts)
        .filter(|(sc, c)| sc.without_quorum() == 0 && (c.stalls > 0 || c.splits > 0))
        .map(|(sc, c)| format!("{}: {} stalls, {} splits of {RUNS}", sc.name, c.stalls, c.splits))
        .collect();
    assert!(bad.is_empty(), "scenarios in which every node has a majority of answering pinned peers:\n{}", bad.join("\n"));
}

/// A second complete proposal handed to one node, to half of the nodes, at various moments
/// around the end of the notice period; everybody up and honest unless said otherwise.
#[test]
fn r7c_03_contests() {
    let moments: [(i64, &str); 7] = [
        (-(5 * MIN as i64), "5 min before the end of the notice period"),
        (-(20 * SEC as i64), "20 s before"),
        (5 * SEC as i64, "5 s after"),
        (40 * SEC as i64, "40 s after"),
        (3 * MIN as i64, "3 min after"),
        (30 * MIN as i64, "30 min after"),
        (2 * HOUR as i64, "2 h after"),
    ];
    let mut scenarios = Vec::new();
    for (rel, when) in moments {
        scenarios.push(clique(3).contest(rel, vec![0], &format!("to 1 node {when}")));
        scenarios.push(clique(4).contest(rel, vec![0], &format!("to 1 node {when}")));
        scenarios.push(clique(4).contest(rel, vec![0, 1], &format!("to 2 nodes {when}")));
        scenarios.push(clique(5).contest(rel, vec![0], &format!("to 1 node {when}")));
        scenarios.push(clique(4).with(3, Kind::Down, "1 down").contest(rel, vec![0], &format!("to 1 node {when}")));
        scenarios.push(clique(6).with(5, Kind::Down, "1 down").contest(rel, vec![0], &format!("to 1 node {when}")));
        scenarios.push(hubs_and_leaves(3, 4).contest(rel, vec![0], &format!("to 1 hub {when}")));
        scenarios.push(hubs_and_leaves(3, 4).contest(rel, vec![6], &format!("to 1 leaf {when}")));
        scenarios.push(star(5).contest(rel, vec![0], &format!("to the creator {when}")));
        scenarios.push(star(5).contest(rel, vec![4], &format!("to 1 other {when}")));
        scenarios.push(clique_and_loner(4, true).contest(rel, vec![4], &format!("to the node without pinned peers {when}")));
        scenarios.push(clique_and_loner(4, true).contest(rel, vec![0], &format!("to 1 of the clique {when}")));
        scenarios.push(ring(7, 3).contest(rel, vec![0], &format!("to 1 node {when}")));
    }
    let counts = census(&scenarios, 0x5eed_0703, RUNS);
    let (stalls, splits): (usize, usize) = counts.iter().fold((0, 0), |a, c| (a.0 + c.stalls, a.1 + c.splits));
    println!("contests: {stalls} stalled runs, {splits} split runs of {}", scenarios.len() * RUNS);
    // Everybody up, everybody hears everybody: no two nodes should end with different final
    // outcomes, and nobody should be left without one.
    let bad: Vec<String> = scenarios
        .iter()
        .zip(&counts)
        .filter(|(sc, c)| sc.without_quorum() == 0 && (c.stalls > 0 || c.splits > 0))
        .map(|(sc, c)| format!("{}: {} stalls, {} splits of {RUNS}", sc.name, c.stalls, c.splits))
        .collect();
    assert!(bad.is_empty(), "\n{}", bad.join("\n"));
}

/// Fewer than half of every node's pinned peers lie (or are down), with and without a contest.
#[test]
fn r7c_04_fewer_than_half_lying() {
    let mut scenarios = Vec::new();
    for (lie, what) in [(Lie::Quiet, "'nothing decided'"), (Lie::VoidFinal, "'void, final'"), (Lie::QFinal, "'settled Q, final'")] {
        let liar = |n: usize, k: usize| {
            let mut s = clique(n);
            for i in 0..k {
                s = s.with(n - 1 - i, Kind::Liar(lie), &format!("1 reporting {what}"));
            }
            s
        };
        // The liars hold Q from the start of the notice period's last minutes or publish it later.
        for (rel, when) in [(-(5 * MIN as i64), "5 min before the end"), (20 * SEC as i64, "20 s after"), (30 * MIN as i64, "30 min after")] {
            scenarios.push(liar(4, 1).contest(rel, vec![3], &format!("published by the liar {when}")));
            scenarios.push(liar(6, 2).contest(rel, vec![5], &format!("published by a liar {when}")));
            scenarios.push(liar(6, 2).with(0, Kind::Down, "1 honest down").contest(rel, vec![5], &format!("published by a liar {when}")));
            scenarios.push(liar(4, 1).contest(rel, vec![0], &format!("handed to 1 honest node {when}")));
            scenarios.push(liar(6, 2).contest(rel, vec![0], &format!("handed to 1 honest node {when}")));
        }
        scenarios.push(liar(4, 1));
        scenarios.push(liar(6, 2));
    }
    let counts = census(&scenarios, 0x5eed_0704, RUNS);
    let (stalls, splits): (usize, usize) = counts.iter().fold((0, 0), |a, c| (a.0 + c.stalls, a.1 + c.splits));
    println!("fewer than half lying: {stalls} stalled runs, {splits} split runs of {}", scenarios.len() * RUNS);
    // ADAPTED: limit 8 of ANCHORS.md 3.8. A second proposal that lands in the minute in which
    // the nodes settle, while pinned peers lie, can leave an even division among the honest
    // nodes that no threshold counted against ALL pinned peers resolves: some have the list
    // final, the others a void that is not final. (A rule that let fewer than half of the pinned
    // peers move a node would resolve it, and would hand the liars the step.) Such runs are
    // counted and bounded here; everywhere else there must be none, and never two different
    // FINAL outcomes.
    let at_the_edge = |sc: &Scenario| sc.contest.as_ref().map(|(rel, _)| rel.abs() < 2 * MIN as i64).unwrap_or(false);
    let limit_8: usize =
        scenarios.iter().zip(&counts).filter(|(sc, _)| sc.without_quorum() == 0 && at_the_edge(sc)).map(|(_, c)| c.stalls).sum();
    println!("of them in scenarios where every node has a quorum and Q lands at the edge (limit 8): {limit_8}");
    let bad: Vec<String> = scenarios
        .iter()
        .zip(&counts)
        .filter(|(sc, c)| {
            sc.without_quorum() == 0
                && (c.splits > 0 || (c.stalls > 0 && !at_the_edge(sc)) || c.stalls * 4 > RUNS)
        })
        .map(|(sc, c)| format!("{}: {} stalls, {} splits of {RUNS}", sc.name, c.stalls, c.splits))
        .collect();
    assert!(bad.is_empty(), "\n{}", bad.join("\n"));
}
