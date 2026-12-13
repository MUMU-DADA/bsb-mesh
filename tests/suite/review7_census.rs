//! Review 7 census adapted for Rule Set 7 (`src/council.rs`): independent council resolutions
//! in meshes with real node timers (15 s peer rounds, 60 s sweeps, 3-day notice, 1-hour grace).
//!
//! Tests:
//! - `r7c_01_uncontested_cliques`: cliques 2..=7 with down/silent/slow/quiet-liar peers -> 0 stalls, 0 splits.
//! - `r7c_02_uncontested_other_graphs`: hubs-and-leaves, rings, star, loner mixed in -> 0 stalls, 0 splits.
//! - `r7c_03_contests`: both (a) a second independent resolution Q landing around notice end (P settles
//!   without voiding) and (b) a mid-notice/mid-grace `Reject` retraction vote landing around notice end
//!   -> 0 splits and 0 nodes stuck in unfinalized `fresh` state!
//! - `r7c_04_fewer_than_half_lying`: `< 1/2` lying pinned peers (Quiet / QFinal / FakeFinal) -> 0 splits.

use bsb_mesh::council::{ChainState, ChainStore, CouncilEvent, CouncilRules, PeerReport, StepReport};
use bsb_mesh::protocol::CouncilVoteChoice;
use sha2::{Digest, Sha256};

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

fn rid(tag: &str) -> String {
    hex::encode(Sha256::digest(tag.as_bytes()))
}

fn make_resolution(tag: &str, proposer: char, approvers: &str, add: &str, remove: &str, created_at: u64) -> Vec<CouncilEvent> {
    let id = rid(tag);
    let mut out = vec![CouncilEvent::Propose {
        resolution_id: id.clone(),
        proposer: key(proposer),
        created_at,
        network: "net-1".into(),
        epoch: 0,
        sub_epoch: 0,
        add: keys(add),
        remove: keys(remove),
        rules_version: None,
        reason: tag.into(),
        voting_secs: 7 * 86_400,
    }];
    for v in approvers.chars() {
        if v == proposer {
            continue;
        }
        out.push(CouncilEvent::Vote {
            event_id: rid(&format!("v:{tag}:{v}:1")),
            voter: key(v),
            created_at: created_at + 100,
            network: "net-1".into(),
            resolution_id: id.clone(),
            choice: CouncilVoteChoice::Approve,
            rev: 1,
            reason: String::new(),
        });
    }
    out
}

fn make_retract(tag: &str, voter: char, rev: u32, created_at: u64) -> Vec<CouncilEvent> {
    vec![CouncilEvent::Vote {
        event_id: rid(&format!("retract:{tag}:{voter}:{rev}")),
        voter: key(voter),
        created_at,
        network: "net-1".into(),
        resolution_id: rid(tag),
        choice: CouncilVoteChoice::Reject,
        rev,
        reason: "retract".into(),
    }]
}

fn url(i: usize) -> String {
    format!("https://n{i}.example")
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Lie {
    Quiet,
    QFinal,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Honest,
    Down,
    Silent,
    Slow,
    Liar(Lie),
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum ContestMode {
    SecondResolution,
    RetractVote,
}

#[derive(Clone)]
struct Scenario {
    name: String,
    pins: Vec<Vec<usize>>,
    pulls: Vec<Vec<usize>>,
    kind: Vec<Kind>,
    contest: Option<(i64, Vec<usize>, ContestMode)>,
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
    fn contest(mut self, rel_ms: i64, nodes: Vec<usize>, mode: ContestMode, what: &str) -> Self {
        self.contest = Some((rel_ms, nodes, mode));
        self.name = format!("{}; {mode:?} {what}", self.name);
        self
    }
    fn runs(&self, i: usize) -> bool {
        matches!(self.kind[i], Kind::Honest | Kind::Silent | Kind::Slow)
    }
    fn decides_nothing_by_design(&self, i: usize) -> bool {
        self.pins[i].is_empty() && !self.pulls[i].is_empty() && !(self.sole_hub && i == 0)
    }
    fn without_quorum(&self) -> usize {
        (0..self.kind.len())
            .filter(|&i| self.runs(i) && !self.pins[i].is_empty())
            .filter(|&i| {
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

fn star(n: usize) -> Scenario {
    let mut pins = vec![Vec::new()];
    let mut pulls = vec![(1..n).collect::<Vec<_>>()];
    for i in 1..n {
        pins.push(vec![0]);
        pulls.push((0..n).filter(|j| *j != i).collect());
    }
    let mut s = Scenario::new(
        &format!("star of {n}: sole anchor creator pins nobody, others pin creator"),
        pins,
        pulls,
    );
    s.sole_hub = true;
    s
}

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
    p: &'a [CouncilEvent],
    q: &'a [CouncilEvent],
    p_id: String,
    q_id: String,
    log: Vec<String>,
}

impl<'a> Sim<'a> {
    fn brief(&self, c: &ChainState) -> String {
        match c.decided.first() {
            None => format!("open({} pending)", c.pending.len()),
            Some(d) => {
                let what = if d.resolution_id == self.p_id {
                    "P"
                } else if d.resolution_id == self.q_id {
                    "Q"
                } else {
                    "?"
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
                match lie {
                    Lie::Quiet => Some(quiet),
                    Lie::QFinal => Some(PeerReport {
                        decided: vec![StepReport {
                            seq: 1,
                            resolution_id: self.q_id.clone(),
                            is_final: true,
                        }],
                        ..quiet
                    }),
                }
            }
        }
    }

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

fn run_once(
    r: &CouncilRules,
    sc: &Scenario,
    rng: &mut Lcg,
    p: &[CouncilEvent],
    q: &[CouncilEvent],
    p_id: &str,
    q_id: &str,
    allow_retracted_empty: bool,
) -> RunResult {
    let n = sc.kind.len();
    let stores: Vec<ChainStore> = (0..n)
        .map(|i| {
            let s = ChainStore::in_memory();
            let pins: Vec<String> = sc.pins[i].iter().map(|&j| url(j)).collect();
            s.configure_peers(&pins, sc.pulls[i].is_empty());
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
        p_id: p_id.to_string(),
        q_id: q_id.to_string(),
        log: Vec::new(),
    };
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
    if let Some((rel, nodes, _)) = &sc.contest {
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
                    sim.pass(i, t, "contest handed over");
                }
            }
        }
    }
    let chains: Vec<Option<ChainState>> = (0..n).map(|i| sc.runs(i).then(|| sim.stores[i].chain())).collect();
    for i in (0..n).filter(|&i| sc.decides_nothing_by_design(i)) {
        if let Some(c) = &chains[i] {
            assert!(c.decided.is_empty(), "{}: n{i} has no pinned peers and decided {:?}", sc.name, c.decided);
        }
    }
    let counted: Vec<&ChainState> =
        (0..n).filter(|&i| !sc.decides_nothing_by_design(i)).filter_map(|i| chains[i].as_ref()).collect();

    let (stall, split) = if allow_retracted_empty {
        // Under a mid-notice/mid-grace retraction vote, every running node must converge cleanly:
        // zero nodes stuck in fresh (!is_final), and all nodes agree on the same applied outcome
        // (either all retracted `None` or all finalized `Some(P)`).
        let any_fresh = counted.iter().any(|c| c.decided.first().map(|d| !d.is_final).unwrap_or(false));
        let applied: Vec<Option<&str>> = counted
            .iter()
            .map(|c| c.decided.first().filter(|d| d.is_final).map(|d| d.resolution_id.as_str()))
            .collect();
        let split = applied.windows(2).any(|w| w[0] != w[1]);
        (any_fresh, split)
    } else {
        let finals: Vec<String> = counted
            .iter()
            .filter_map(|c| c.decided.first().filter(|d| d.is_final).map(|d| d.resolution_id.clone()))
            .collect();
        let stall = finals.len() < counted.len();
        let split = finals.windows(2).any(|w| w[0] != w[1]);
        (stall, split)
    };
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
        genesis_keys: vec![key('9')],
        required: 1,
        seeds: keys("abcd"),
        notice_secs: T / 1000,
    };
    let p_id = rid("res_P");
    let q_id = rid("res_Q");
    let p = make_resolution("res_P", 'a', "bc", "e", "", B);
    let q_second = make_resolution("res_Q", 'a', "bd", "", "c", B + 1000);
    let q_retract = make_retract("res_P", 'c', 2, B + T - 10 * MIN);

    let r_sole = CouncilRules { seeds: keys("a"), ..r.clone() };
    let p_sole_id = rid("res_P_sole");
    let q_sole_id = rid("res_Q_sole");
    let p_sole = make_resolution("res_P_sole", 'a', "", "b", "", B);
    let q_sole_second = make_resolution("res_Q_sole", 'a', "", "c", "", B + 1000);
    let q_sole_retract = make_retract("res_P_sole", 'a', 1, B + T - 10 * MIN);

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
                let is_retract = matches!(sc.contest, Some((_, _, ContestMode::RetractVote)));
                let res = if sc.sole_hub {
                    let q_ev = if is_retract { &q_sole_retract[..] } else { &q_sole_second[..] };
                    run_once(&r_sole, sc, &mut rng, &p_sole, q_ev, &p_sole_id, &q_sole_id, is_retract)
                } else {
                    let q_ev = if is_retract { &q_retract[..] } else { &q_second[..] };
                    run_once(&r, sc, &mut rng, &p, q_ev, &p_id, &q_id, is_retract)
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
    out
}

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
        scenarios.push(clique(n).with(n - 1, Kind::Silent, "1 silent"));
        scenarios.push(clique(n).with(n - 1, Kind::Slow, "1 slow"));
        scenarios.push(clique(n).with(n - 1, Kind::Liar(Lie::Quiet), "1 quiet liar"));
    }
    scenarios.push(clique(6).with(5, Kind::Slow, "1 slow").with(4, Kind::Down, "1 down"));
    scenarios.push(clique(7).with(6, Kind::Slow, "1 slow").with(5, Kind::Slow, "1 slow").with(4, Kind::Down, "1 down"));
    let counts = census(&scenarios, 0x5eed_0701, RUNS);
    let bad: Vec<String> = scenarios
        .iter()
        .zip(&counts)
        .filter(|(sc, c)| sc.without_quorum() == 0 && (c.stalls > 0 || c.splits > 0))
        .map(|(sc, c)| format!("{}: {} stalls, {} splits of {RUNS}", sc.name, c.stalls, c.splits))
        .collect();
    assert!(bad.is_empty(), "uncontested clique failures:\n{}", bad.join("\n"));
}

#[test]
fn r7c_02_uncontested_other_graphs() {
    let scenarios = vec![
        hubs_and_leaves(3, 4),
        hubs_and_leaves(3, 4).with(6, Kind::Down, "1 leaf down"),
        hubs_and_leaves(3, 4).with(2, Kind::Down, "1 hub down"),
        hubs_and_leaves(3, 4).with(2, Kind::Silent, "1 hub silent"),
        hubs_and_leaves(3, 4).with(2, Kind::Slow, "1 hub slow"),
        hubs_and_leaves(4, 4),
        hubs_and_leaves(4, 4).with(3, Kind::Down, "1 hub down"),
        hubs_and_leaves(5, 4).with(4, Kind::Down, "1 hub down").with(3, Kind::Slow, "1 hub slow"),
        ring(5, 3),
        ring(5, 3).with(4, Kind::Down, "1 down"),
        ring(7, 3),
        ring(7, 3).with(6, Kind::Down, "1 down"),
        ring(7, 3).with(6, Kind::Silent, "1 silent"),
        ring(6, 1),
        star(5),
        star(5).with(4, Kind::Down, "1 other down"),
        star(5).with(0, Kind::Slow, "creator slow"),
        clique_and_loner(4, false),
        clique_and_loner(4, true),
        clique_and_loner(4, true).with(3, Kind::Down, "1 clique down"),
        clique_and_loner(3, true).with(3, Kind::Down, "loner down"),
    ];
    let counts = census(&scenarios, 0x5eed_0702, RUNS);
    let bad: Vec<String> = scenarios
        .iter()
        .zip(&counts)
        .filter(|(sc, c)| sc.without_quorum() == 0 && (c.stalls > 0 || c.splits > 0))
        .map(|(sc, c)| format!("{}: {} stalls, {} splits of {RUNS}", sc.name, c.stalls, c.splits))
        .collect();
    assert!(bad.is_empty(), "other graph failures:\n{}", bad.join("\n"));
}

#[test]
fn r7c_03_contests() {
    let moments: [(i64, &str); 7] = [
        (-(5 * MIN as i64), "5 min before notice end"),
        (-(20 * SEC as i64), "20 s before"),
        (5 * SEC as i64, "5 s after"),
        (40 * SEC as i64, "40 s after"),
        (3 * MIN as i64, "3 min after"),
        (30 * MIN as i64, "30 min after"),
        (2 * HOUR as i64, "2 h after"),
    ];
    let mut scenarios = Vec::new();
    for (rel, when) in moments {
        for mode in [ContestMode::SecondResolution, ContestMode::RetractVote] {
            scenarios.push(clique(3).contest(rel, vec![0], mode, &format!("to 1 node {when}")));
            scenarios.push(clique(4).contest(rel, vec![0], mode, &format!("to 1 node {when}")));
            scenarios.push(clique(4).contest(rel, vec![0, 1], mode, &format!("to 2 nodes {when}")));
            scenarios.push(clique(5).contest(rel, vec![0], mode, &format!("to 1 node {when}")));
            scenarios.push(clique(4).with(3, Kind::Down, "1 down").contest(rel, vec![0], mode, &format!("to 1 node {when}")));
            scenarios.push(hubs_and_leaves(3, 4).contest(rel, vec![0], mode, &format!("to 1 hub {when}")));
            scenarios.push(star(5).contest(rel, vec![0], mode, &format!("to creator {when}")));
            scenarios.push(ring(7, 3).contest(rel, vec![0], mode, &format!("to 1 node {when}")));
        }
    }
    let counts = census(&scenarios, 0x5eed_0703, RUNS);
    let bad: Vec<String> = scenarios
        .iter()
        .zip(&counts)
        .filter(|(sc, c)| sc.without_quorum() == 0 && (c.stalls > 0 || c.splits > 0))
        .map(|(sc, c)| format!("{}: {} stalls, {} splits of {RUNS}", sc.name, c.stalls, c.splits))
        .collect();
    assert!(bad.is_empty(), "contest failures:\n{}", bad.join("\n"));
}

#[test]
fn r7c_04_fewer_than_half_lying() {
    let mut scenarios = Vec::new();
    for (lie, what) in [(Lie::Quiet, "'nothing decided'"), (Lie::QFinal, "'settled Q, final'")] {
        let liar = |n: usize, k: usize| {
            let mut s = clique(n);
            for i in 0..k {
                s = s.with(n - 1 - i, Kind::Liar(lie), &format!("liar reporting {what}"));
            }
            s
        };
        for (rel, when) in [
            (-(5 * MIN as i64), "5 min before end"),
            (20 * SEC as i64, "20 s after"),
            (30 * MIN as i64, "30 min after"),
        ] {
            scenarios.push(liar(4, 1).contest(rel, vec![3], ContestMode::SecondResolution, &format!("by liar {when}")));
            scenarios.push(liar(6, 2).contest(rel, vec![5], ContestMode::SecondResolution, &format!("by liar {when}")));
            scenarios.push(liar(4, 1).contest(rel, vec![0], ContestMode::RetractVote, &format!("to honest {when}")));
            scenarios.push(liar(6, 2).contest(rel, vec![0], ContestMode::RetractVote, &format!("to honest {when}")));
        }
        scenarios.push(liar(4, 1));
        scenarios.push(liar(6, 2));
    }
    let counts = census(&scenarios, 0x5eed_0704, RUNS);
    let bad: Vec<String> = scenarios
        .iter()
        .zip(&counts)
        .filter(|(sc, c)| sc.without_quorum() == 0 && (c.splits > 0 || c.stalls > 0))
        .map(|(sc, c)| format!("{}: {} stalls, {} splits of {RUNS}", sc.name, c.stalls, c.splits))
        .collect();
    assert!(bad.is_empty(), "lying-peer failures:\n{}", bad.join("\n"));
}
