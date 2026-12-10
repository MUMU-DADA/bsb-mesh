//! Review 7: the reworked rule set 5 (`src/council.rs`), rule and store level. Every test states
//! a sentence of docs/ANCHORS.md (or of the brief of the rework) and fails when the code does
//! not have it. REVIEW_7.md says which fail and why.
//!
//! Where a test stands for a running node, the calls are the ones the node makes, in the order
//! it makes them, with the place in the code:
//!   - start: `ChainStore::open`, `configure_peers(pinned, alone)` (db/mod.rs:546-569), first
//!     pass (db/mod.rs:687);
//!   - a pulled page that holds a record about the list: a pass inside the ingest
//!     (db/repo.rs:428-444), BEFORE the round is through;
//!   - the end of a round with a peer: `note_caught_up`, and a pass at once when the node is not
//!     watching (federation.rs:379-391); from a pinned peer then `note_report`;
//!   - the federation loop every `sync_interval_secs`: `set_alone(false)` when the peer registry
//!     is not empty, `set_alone(true)` when it is empty and the node is up for min(120 s, T)
//!     (federation.rs:325-335). The registry starts with the pinned peers of the config and
//!     nothing else (state.rs:321-337): discovered peers are not kept over a restart;
//!   - the sweep: a pass every 60 s (federation.rs:143-165).
//!
//! Run: cargo test --test review7_rule -- --nocapture --test-threads 1
//!
//! ADAPTED for draft 4 of the rule (SPEC_RULESET5_v4.md), by the author of the code, after this
//! review. Draft 4 removes "watching", "alone", the guard against cutting a notice period short
//! and the appointment that establishes a node; a node without pinned peers decides by itself
//! only when it does not federate or is the only anchor node, and otherwise decides nothing.
//! What was changed here, test by test (each place is marked ADAPTED):
//!   - helpers: the node no longer makes the calls `set_alone` (federation loop) and "a pass at
//!     once when not watching"; a creator's file names its definition and the store is told the
//!     node's own key (`configure_node`), as db/mod.rs does. Peers that only serve as "a node
//!     that decided" use `PeerView::alone` (they decide by themselves) where the original used
//!     "no pinned peers, caught up".
//!   - r7_01, r7_02, r7_03, r7_04, r7_07, r7_10, r7_14 (first variant): scenario unchanged; the
//!     expectation "decides nothing / is not established" is the original one; only the wording
//!     of the waiting message and the fields `unwitnessed` / `watched_ms` (gone) changed.
//!   - r7_05, r7_06: the original expectation (pinned peers cannot cut a notice period short) is
//!     NOT met by draft 4, on purpose: it is limit 4 of ANCHORS.md 3.8. The tests now assert the
//!     limit and its bound (fewer than "more than half" move nobody), so that a change shows.
//!   - r7_08: the single-node network decides because its node is the only anchor node.
//!   - r7_09: the node calls `mark()` / `rollback()` instead of `chain()` / `restore()`.
//!   - r7_11, r7_12, r7_13, r7_15: unchanged expectations.
//!   - r7_14 (second variant): split in two. A node that is not the only anchor node decides
//!     nothing (original expectation). The creator itself, after it lost chain file AND database
//!     and its operator ran `establish` (the command cannot see a history in an empty database;
//!     its text and the documents send such a node to `council adopt`), decides from the records
//!     it holds: limit 6, asserted as such.

use bsb_mesh::council::{
    proposal_id, ChainState, ChainStore, CouncilRules, DecidedStep, Outcome, PeerReport, PeerView, Record, StepReport,
};
use std::path::PathBuf;

const SEC: u64 = 1_000;
const MIN: u64 = 60 * SEC;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
const THREE_DAYS: u64 = 3 * 86_400;
const T: u64 = 3 * DAY;
const PEER: &str = "https://peer.example";
/// ADAPTED: the fingerprint of the definition the creators in these tests made.
const DEFINITION: &str = "review7-definition";
/// The tests of running nodes count from here (a time like today's, so that a watch mark of 0
/// means what it means on a real node: never).
const B: u64 = 20_000 * DAY;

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

fn letters(list: &[String]) -> String {
    list.iter().map(|k| k.chars().next().unwrap()).collect()
}

fn outcomes(c: &ChainState) -> Vec<(u64, String, bool)> {
    c.decided
        .iter()
        .map(|d| {
            let o = match &d.outcome {
                Outcome::Void => "void".to_string(),
                Outcome::Settled { anchors, .. } => letters(anchors),
            };
            (d.seq, o, d.is_final)
        })
        .collect()
}

fn temp_chain(tag: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("bsb_mesh_review7_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = ChainStore::path_for(&dir.join("node.db"));
    (dir, path)
}

/// One pass of the store over the given records.
fn pass(store: &ChainStore, r: &CouncilRules, t: u64, records: &[Record]) {
    store.advance(r, t, |_| Ok(records.to_vec())).unwrap();
}

/// A round with a peer that had nothing the node did not hold already, as the node does it:
/// noted as caught up (federation.rs, `council_round`). ADAPTED: no pass at once any more.
fn round_without_news(store: &ChainStore, _r: &CouncilRules, url: &str, t: u64, _records: &[Record]) {
    store.note_caught_up(url, t);
}

/// A round with a peer whose pages bring `records`: the ingest pass first, then the end of the
/// round.
fn round_with_news(store: &ChainStore, r: &CouncilRules, url: &str, t: u64, records: &[Record]) {
    pass(store, r, t, records);
    store.note_caught_up(url, t);
}

/// ADAPTED: open the chain of a node that federates and has no pinned peers, as db/mod.rs does:
/// its own key is the first seed of the definition (the creator's key).
fn open_node(path: &PathBuf, r: &CouncilRules) -> ChainStore {
    let store = ChainStore::open(path).unwrap();
    store.configure_peers(&[], false);
    store.configure_node(&r.seeds[0], DEFINITION);
    store
}

/// A view for a peer that only serves as "a node that decided" (ADAPTED: it decides by itself).
fn deciding(t: u64) -> PeerView {
    PeerView::alone(t)
}

/// The view of a node that federates, has no pinned peers, and whose key is `own` (ADAPTED).
fn unpinned(own: char, t: u64) -> PeerView {
    PeerView { caught_up_at_ms: t, own_key: key(own), ..PeerView::default() }
}

/// A creator without pinned peers that has peers (it pulled from them before): started, and up
/// around `at` (a round and a sweep shortly before), with `before` held.
fn creator_that_is_up(path: &PathBuf, r: &CouncilRules, at: u64, before: &[Record]) -> ChainStore {
    if !path.exists() {
        ChainStore::write_file(path, &ChainState::of_a_creator(DEFINITION)).unwrap();
    }
    let store = open_node(path, r);
    pass(&store, r, at.saturating_sub(3 * MIN), before);
    for back in [2 * MIN, MIN] {
        round_without_news(&store, r, PEER, at.saturating_sub(back), before);
        pass(&store, r, at.saturating_sub(back), before);
    }
    store
}

// ---------------------------------------------------------------------------------------------
// 1. F2 again. ANCHORS.md 3.4 c (2): "after that moment the node has pulled everything ... (without
//    pinned peers: one peer; without any peer: nothing to wait for; a node that has just started
//    has not pulled yet)". 3.4 b of the old text / 3.4 c now: two complete proposals: void.
// ---------------------------------------------------------------------------------------------

/// The scenario of r6_05, with what a real node does after its restart. The creator has no
/// pinned peers; the peers it pulls from were discovered (they announced themselves), and a
/// restarted node starts with an empty peer registry. Nobody announces anything in its first two
/// minutes (the others have it in backoff, up to 320 s, state.rs:433-441). The federation loop
/// then declares the node alone.
#[test]
fn r7_01_a_restarted_node_without_pinned_peers_does_not_settle_before_it_has_pulled() {
    let r = rules("g", "abcd", THREE_DAYS);
    let p = signed("abc", 0, 1, "abce");
    let veto = signed("abd", 0, 1, "abcd");
    let both = [p.clone(), veto].concat();
    let (dir, path) = temp_chain("01");

    // Day 0, minute 5: the creator is up and sees P become complete.
    {
        let store = creator_that_is_up(&path, &r, B + 5 * MIN, &[]);
        round_with_news(&store, &r, PEER, B + 5 * MIN, &p);
        let c = store.chain();
        assert!(c.established && c.pending.len() == 1, "saw P become complete: {c:?}");
    }
    // Day 1: it goes down. Day 2: the veto is complete on every node that is up (a node that
    // stayed up voids the step, see r6_05).
    // Day 3.5: it starts again.
    let t = B + 3 * DAY + 12 * HOUR;
    let store = open_node(&path, &r); // no pinned peers
    pass(&store, &r, t, &p); // first pass, at open
    let at_start = outcomes(&store.chain());
    // t + 2 min: the registry is still empty. (ADAPTED: the federation loop no longer tells the
    // chain anything about that.)
    pass(&store, &r, t + 3 * MIN, &p); // the next sweep
    let after_three_minutes = outcomes(&store.chain());
    // t + 10 min: the first peer announces itself and is pulled: the veto arrives.
    round_with_news(&store, &r, PEER, t + 10 * MIN, &both);
    pass(&store, &r, t + 11 * MIN, &both);
    pass(&store, &r, t + 2 * HOUR, &both);
    let c = store.chain();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        at_start.is_empty() && after_three_minutes.is_empty() && c.applied_list() == keys("abcd"),
        "first pass after the restart: {at_start:?}; three minutes later, having pulled from nobody: {after_three_minutes:?}; \
         two hours later, with the veto (complete since day 2) in its database: {:?}, applies {}, alarms {}; \
         a node that stayed up has step 1 void and applies abcd",
        outcomes(&c),
        letters(&c.applied_list()),
        c.alarms.len(),
    );
}

/// The same restart with peers that answer at once, one of which has nothing new for this node
/// (it was down as well, or it is behind, or it keeps the veto to itself). "One peer" is enough
/// for 3.4 c (2), and the pass comes at once (federation.rs:383-389).
#[test]
fn r7_02_one_peer_that_is_behind_is_enough_for_a_restarted_node_to_settle() {
    let r = rules("g", "abcd", THREE_DAYS);
    let p = signed("abc", 0, 1, "abce");
    let both = [p.clone(), signed("abd", 0, 1, "abcd")].concat();
    let (dir, path) = temp_chain("02");
    {
        let store = creator_that_is_up(&path, &r, B + 5 * MIN, &[]);
        round_with_news(&store, &r, PEER, B + 5 * MIN, &p);
        assert_eq!(store.chain().pending.len(), 1);
    }
    let t = B + 3 * DAY + 12 * HOUR;
    let store = open_node(&path, &r);
    pass(&store, &r, t, &p);
    // ADAPTED: the message (it decides nothing, and says why).
    assert!(store.chain().decided.is_empty() && store.waiting().unwrap().contains("no pinned peers"));
    // The first round (all peers at the same time, federation.rs:342). Peer X answers first:
    // nothing new.
    round_without_news(&store, &r, "https://x.example", t + SEC, &p);
    let after_first_peer = outcomes(&store.chain());
    // Peer Y's page, a second later: the veto.
    round_with_news(&store, &r, "https://y.example", t + 2 * SEC, &both);
    pass(&store, &r, t + 2 * HOUR, &both);
    let c = store.chain();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        after_first_peer.is_empty() && c.applied_list() == keys("abcd"),
        "after the round with the peer that had nothing new: {after_first_peer:?}; two hours later: {:?}, applies {} \
         (the veto was complete on day 2; a node that stayed up applies abcd)",
        outcomes(&c),
        letters(&c.applied_list()),
    );
}

// ---------------------------------------------------------------------------------------------
// 2. F3b again. ANCHORS.md 3.4 "What it finds complete after a start, an outage or a rebuilt
//    database may have been complete for a day or for a year: the node cannot tell, and it does
//    not put its own clock to it"; 3.8 limit 6 "A node without pinned peers decides only what it
//    watched". The adapted r6_10 asserts: decides nothing, keeps its list, says what it waits for.
// ---------------------------------------------------------------------------------------------

/// r6_10 on a node as it runs. Two ways the 96 days it missed arrive "while it is watching":
/// (a) nobody announces in its first two minutes, so it counts as alone, and alone is watching;
/// (b) the first peer to answer has nothing new, and one peer is enough to be up to date.
#[test]
fn r7_03_a_node_without_pinned_peers_that_was_away_decides_nothing_it_did_not_watch() {
    let r = rules("g", "s", THREE_DAYS);
    let step1 = signed("s", 0, 1, "bs");
    let honest_later =
        [signed("bs", 0, 2, "bcs"), signed("bcs", 0, 3, "bcds"), signed("cds", 0, 4, "cd")].concat();
    // On day 90 the retired keys of S and B sign [x] for steps 2, 3 and 4.
    let forged = [signed("bs", 0, 2, "x"), signed("bs", 0, 3, "x"), signed("bs", 0, 4, "x")].concat();
    let all = [step1.clone(), honest_later, forged].concat();
    let mut problems = Vec::new();
    for variant in ["(a) alone after two minutes", "(b) the first peer has nothing new"] {
        let (dir, path) = temp_chain(if variant.starts_with("(a)") { "03a" } else { "03b" });
        // It was there for step 1 (up around the moments that matter) ...
        {
            let store = creator_that_is_up(&path, &r, B + 5 * MIN, &[]);
            round_with_news(&store, &r, PEER, B + 5 * MIN, &step1);
            assert_eq!(store.chain().pending.len(), 1);
        }
        {
            let ripe = B + 5 * MIN + T;
            let store = creator_that_is_up(&path, &r, ripe, &step1);
            round_without_news(&store, &r, PEER, ripe, &step1);
            pass(&store, &r, ripe, &step1);
            round_without_news(&store, &r, PEER, ripe + HOUR, &step1);
            pass(&store, &r, ripe + HOUR, &step1);
            assert_eq!(outcomes(&store.chain()), vec![(1, "bs".to_string(), true)]);
        }
        // ... and is offline from day 4 to day 100.
        let back = B + 100 * DAY;
        let store = open_node(&path, &r);
        pass(&store, &r, back, &step1);
        let mut t = back;
        if variant.starts_with("(a)") {
            // (ADAPTED: no `set_alone` calls; the node no longer makes them.)
            pass(&store, &r, back + 3 * MIN, &step1);
            pass(&store, &r, back + 4 * MIN, &step1);
            t = back + 5 * MIN; // a peer announces itself; it is pulled
        } else {
            round_without_news(&store, &r, "https://x.example", back + SEC, &step1);
            t += 3 * SEC;
        }
        round_with_news(&store, &r, PEER, t, &all);
        let noted = store.chain();
        // It stays up: a round and a sweep every five minutes.
        let end = t + T + 2 * HOUR;
        while t < end {
            t += 5 * MIN;
            round_without_news(&store, &r, PEER, t, &all);
            pass(&store, &r, t, &all);
        }
        let c = store.chain();
        let waiting = store.waiting().unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        // ADAPTED: the message.
        if !(c.decided.len() == 1 && c.applied_list() == keys("bs") && waiting.contains("no pinned peers")) {
            problems.push(format!(
                "{variant}: when the 96 days arrived it noted {} proposal(s) for step {} and had decided {:?}; \
                 three days and two hours later it has {:?} and applies {} (the network: cd); waiting: {waiting:?}",
                noted.pending.len(),
                noted.step_in_progress(),
                outcomes(&noted),
                outcomes(&c),
                letters(&c.applied_list()),
            ));
        }
    }
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}

// ---------------------------------------------------------------------------------------------
// 3. Rule 5. ANCHORS.md 3.5: "A node that sees a genesis appointment arrive while it is watching
//    was there when the epoch began ... (A node that finds the appointment among the records of
//    its first pull was not.)"
// ---------------------------------------------------------------------------------------------

/// A NEW node without pinned peers. At its first start it has no pinned peers and never pulled:
/// `configure_peers(.., alone = true)` (db/mod.rs:565-569), and alone is watching. Its first pull
/// brings an appointment the genesis key made a year ago and what the anchor nodes did since.
#[test]
fn r7_04_a_new_node_is_not_established_by_an_appointment_it_finds_in_its_first_pull() {
    let r = rules("g", "s", THREE_DAYS);
    // A year ago: appointment 1 names [a,b]. Since then a and b admitted c (step 1), and a, b, c
    // dropped a (step 2). The network's list is [b,c]. Later the old keys of a and b leak and
    // sign [x] for step 1.
    let history = [
        vec![rec('g', 1, 0, "ab")],
        signed("ab", 1, 1, "abc"),
        signed("abc", 1, 2, "bc"),
        signed("ab", 1, 1, "x"),
    ]
    .concat();
    let now = B + 400 * DAY;
    let (dir, path) = temp_chain("04");
    let store = ChainStore::open(&path).unwrap(); // no chain file: it joins
    store.configure_peers(&[], false); // ADAPTED: it federates (and nothing else is told the chain)
    store.configure_node(&key('z'), DEFINITION);
    pass(&store, &r, now, &[]); // at open
    assert!(!store.chain().established);
    pass(&store, &r, now + MIN, &[]); // sweep
    // now + 90 s: the first peer turns up and is pulled.
    round_with_news(&store, &r, PEER, now + 90 * SEC, &history);
    let first = store.chain();
    let mut t = now + 90 * SEC;
    while t < now + T + 3 * HOUR {
        t += 5 * MIN;
        round_without_news(&store, &r, PEER, t, &history);
        pass(&store, &r, t, &history);
    }
    let c = store.chain();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !first.established && first.applied_list().is_empty(),
        "after its first pull the new node is established: {}, applies {:?} (the network: bc), decided {:?}; \
         three days later: decided {:?}, applies {:?}",
        first.established,
        letters(&first.applied_list()),
        outcomes(&first),
        outcomes(&c),
        letters(&c.applied_list()),
    );
}

// ---------------------------------------------------------------------------------------------
// 4. Rule 4. ANCHORS.md 3.4 b: "a node that WATCHED P become complete does not take 'settled P'
//    while more than G of P's notice period is still to run on its own clock. What the pinned
//    peers say can stand in for a notice period the node did not watch, never cut short one it
//    is counting itself." 3.8 limit 4: on a node that was there they can "pick between complete
//    proposals for the step in progress once the node's own notice period has all but run out".
// ---------------------------------------------------------------------------------------------

fn quiet(r: &CouncilRules) -> PeerReport {
    ChainState::new(r, true, 0).report(r, 0)
}

fn says(r: &CouncilRules, outcome: &str, is_final: bool) -> PeerReport {
    PeerReport { decided: vec![StepReport { seq: 1, outcome: outcome.to_string(), is_final }], ..quiet(r) }
}

/// r6_11 against a majority that knows the rule. The node is up all the time and was there from
/// the start. Two of its three pinned peers report "settled P, final" one minute after P became
/// complete.
///
/// ADAPTED: the original asserted that the node keeps its own notice period (rule 4 of the rework).
/// Draft 4 has no such rule: more than half of a node's pinned peers, together with more than two
/// thirds of the anchor keys, make that node take a complete proposal at once. That is limit 4 of
/// ANCHORS.md 3.8, accepted by the design review of draft 3 (R4, "cost") and stated there in so
/// many words. The test asserts the limit and its bound.
#[test]
fn r7_05_two_of_three_pinned_peers_can_cut_short_a_notice_period_which_is_limit_4() {
    let r = rules("g", "abcd", THREE_DAYS);
    let p = signed("abc", 0, 1, "abce");
    let (h, l1, l2) = ("https://honest.example", "https://l1.example", "https://l2.example");
    let mut results = Vec::new();
    for liars in [2usize, 1] {
        let store = ChainStore::in_memory();
        store.configure_peers(&[h.to_string(), l1.to_string(), l2.to_string()], false);
        // Thirty minutes of normal running: a round with every pinned peer every 15 s, a sweep
        // every minute.
        for step in 0..=120u64 {
            let t = B + step * 15 * SEC;
            for url in [h, l1, l2] {
                store.note_caught_up(url, t);
                assert!(store.note_report(url, quiet(&r), t));
            }
            if step % 4 == 0 {
                pass(&store, &r, t, &[]);
            }
        }
        // Minute 30: the members' signatures arrive; P is complete. The node notes it.
        pass(&store, &r, B + 30 * MIN + SEC, &p);
        assert_eq!(store.chain().pending.len(), 1);
        // Minute 31: the liars report "step 1: settled P, final".
        let t = B + 31 * MIN;
        for (i, url) in [h, l1, l2].into_iter().enumerate() {
            store.note_caught_up(url, t);
            let lies = i >= 3 - liars;
            store.note_report(url, if lies { says(&r, &pid(0, 1, "abce"), true) } else { quiet(&r) }, t);
        }
        pass(&store, &r, t, &p);
        results.push(letters(&store.chain().applied_list()));
    }
    println!("{results:#?}");
    assert_eq!(results[0], "abce", "limit 4: two of three pinned peers and three of four keys");
    assert_eq!(results[1], "abcd", "one of three moves nobody");
}

/// Four pinned peers, three of them collude with three of the four members (need(4) = 3): first
/// two complete proposals (the node voids the step), then a third list, which the three report
/// as settled and final.
///
/// ADAPTED: the original asserted that the node does not take the third list. In draft 4 a void
/// is not final until more than half of the pinned peers report void, and another outcome that
/// more than half of them call final is taken if the records bear it out: limits 1 and 4 (more
/// than two thirds of the keys AND more than half of the node's pinned peers). The test asserts
/// the limit and its bound: exactly half of the pinned peers move nobody.
#[test]
fn r7_06_three_of_four_pinned_peers_with_three_of_four_keys_get_their_list_which_is_limits_1_and_4() {
    let r = rules("g", "abcd", THREE_DAYS);
    let p = signed("abc", 0, 1, "abcd"); // "the list stays"
    let q = signed("abc", 0, 1, "abce");
    let wanted = signed("abc", 0, 1, "abc"); // what they are after: d out, now
    let two = [p, q].concat();
    let three = [two.clone(), wanted].concat();
    let urls: Vec<String> = ["h", "h2", "l1", "l2", "l3"].iter().map(|n| format!("https://{n}.example")).collect();
    let mut results = Vec::new();
    for liars in [3usize, 2] {
        // (Four pinned peers: h and the three, or h, h2 and two.)
        let pinned: Vec<String> = if liars == 3 { [&urls[0..1], &urls[2..5]].concat() } else { urls[0..4].to_vec() };
        let honest = pinned.len() - liars;
        let store = ChainStore::in_memory();
        store.configure_peers(&pinned, false);
        let round = |t: u64, lie: &PeerReport| {
            for (i, url) in pinned.iter().enumerate() {
                store.note_caught_up(url, t);
                store.note_report(url, if i < honest { quiet(&r) } else { lie.clone() }, t);
            }
        };
        for m in 0..20u64 {
            round(B + m * MIN, &quiet(&r));
            pass(&store, &r, B + m * MIN, &[]);
        }
        // Minute 20: two complete proposals for step 1. The node voids it, as the rule says;
        // nobody confirms the void, so it is not final.
        round(B + 20 * MIN, &quiet(&r));
        pass(&store, &r, B + 20 * MIN, &two);
        let c = store.chain();
        assert!(c.decided.len() == 1 && c.decided[0].outcome == Outcome::Void && !c.decided[0].is_final, "{c:?}");
        // Minute 21: a third list is complete; the liars report it as settled and final.
        for m in 21..=141u64 {
            round(B + m * MIN, &says(&r, &pid(0, 1, "abc"), true));
            pass(&store, &r, B + m * MIN, &three);
        }
        let c = store.chain();
        results.push((letters(&c.applied_list()), outcomes(&c)));
    }
    println!("{results:#?}");
    assert_eq!(results[0].0, "abc", "limits 1 and 4: three of four pinned peers, three of four keys");
    assert_eq!(results[1].0, "abcd", "two of four pinned peers are not more than half: {:?}", results[1].1);
}

// ---------------------------------------------------------------------------------------------
// 5. The commands and "watching". ANCHORS.md 3.5: `council adopt` "takes from one named node the
//    steps that are final there"; `council import` "takes the final steps of an exported chain";
//    `council establish` "never makes a node decide what it did not watch". Section 6: "A creator
//    that loses it takes the history back from a node that was there (`council adopt`) or from
//    its backup (`council import`)."
// ---------------------------------------------------------------------------------------------

/// `adopt_from` and `import` hand back a chain whose watch mark is "now" (council.rs:1066 via
/// `ChainState::new(.., true, now)`, council.rs:1124). Whatever the node holds beyond the steps
/// it was given, it then counts as something it watched become complete.
#[test]
fn r7_07_after_adopt_or_import_a_node_still_decides_nothing_it_did_not_watch() {
    let r = rules("g", "s", THREE_DAYS);
    let step1 = signed("s", 0, 1, "bs");
    let honest_later =
        [signed("bs", 0, 2, "bcs"), signed("bcs", 0, 3, "bcds"), signed("cds", 0, 4, "cd")].concat();
    let forged = [signed("bs", 0, 2, "x"), signed("bs", 0, 3, "x"), signed("bs", 0, 4, "x")].concat();
    let all = [step1.clone(), honest_later, forged].concat();
    // ADAPTED: the node is the creator (key s). It decided step 1 as the only anchor node.
    let caught = |t: u64| unpinned('s', t);
    // What the node had on day 4, when it went away (also: its backup of that day, and the
    // chain of a second node of the same operator that went away with it).
    let mut day4 = ChainState::new(&r, true, B);
    let mut t = B;
    while t <= B + 4 * DAY {
        day4.advance(&r, &step1, t, &caught(t));
        t += 5 * MIN;
    }
    assert_eq!(outcomes(&day4), vec![(1, "bs".to_string(), true)]);
    let back = B + 100 * DAY;
    let mut problems = Vec::new();
    for variant in ["adopt from a node that is itself at step 1", "import of the backup of day 4"] {
        // Back on day 100, without pinned peers: as designed, it waits.
        let mut node = day4.clone();
        node.advance(&r, &all, back, &caught(0));
        let mut t = back;
        while t < back + HOUR {
            t += 5 * MIN;
            node.advance(&r, &all, t, &caught(t));
        }
        assert!(node.decided.len() == 1, "{variant}: it waits for its operator: {node:?}");
        // The operator acts.
        if variant.starts_with("adopt") {
            let got = node.adopt_from(&r, &all, &day4.report(&r, t), t).unwrap();
            assert_eq!((got.taken, got.stopped, got.replaced), (1, None, Vec::new()));
        } else {
            node.import(&r, day4.clone(), t).unwrap();
        }
        let end = t + T + 2 * HOUR;
        while t < end {
            t += 5 * MIN;
            node.advance(&r, &all, t, &caught(t));
        }
        if node.decided.len() != 1 || node.applied_list() != keys("bs") {
            problems.push(format!(
                "{variant}: three days later the node has {:?} and applies {} (the network: cd)",
                outcomes(&node),
                letters(&node.applied_list())
            ));
        }
    }
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}

// ---------------------------------------------------------------------------------------------
// 6. Who decides whether a node without pinned peers is watching. ANCHORS.md 3.8 limit 6: "A
//    node without pinned peers decides only what it watched ... right for a single-node network".
//    Section 6: "A node without pinned peers is fine alone".
// ---------------------------------------------------------------------------------------------

/// A single-node network: one anchor node, no peers, up all the time. Somebody starts a node on
/// this network and announces it (`POST /fed/v1/announce`; the handshake is an honest answer to
/// `/fed/v1/info`). From then on the registry is not empty, so the node is no longer alone
/// (federation.rs:331-332); the newcomer names a `latest_seq` the node never reaches, so the node
/// is never caught up with anybody.
#[test]
fn r7_08_a_stranger_cannot_stop_a_node_without_pinned_peers_from_watching() {
    let r = rules("g", "s", THREE_DAYS);
    let p = signed("s", 0, 1, "bs");
    let store = ChainStore::in_memory(); // established
    // ADAPTED: the node's own key is the seed's, as on the creator of a single-node network.
    store.configure_node(&key('s'), DEFINITION);
    for m in 0..=10u64 {
        pass(&store, &r, B + m * MIN, &[]);
    }
    // Minute 10: the stranger's node is in the registry.
    for m in 11..=30u64 {
        store.set_alone(false);
        pass(&store, &r, B + m * MIN, &[]);
    }
    // (ADAPTED: `set_alone(false)` now means "this node federates"; that it has a peer nobody
    // chose changes nothing: the list is its own key alone.)
    // Minute 31: the operator's proposal reaches the node.
    pass(&store, &r, B + 31 * MIN, &p);
    let noted = store.chain();
    let mut t = B + 31 * MIN;
    while t < B + 5 * DAY {
        t += HOUR;
        store.set_alone(false);
        pass(&store, &r, t, &p);
    }
    let c = store.chain();
    assert!(
        c.applied_list() == keys("bs"),
        "twenty minutes after a stranger announced a node the proposal was noted ({} pending); five days later: \
         decided {:?}, applies {}, waiting: {:?}",
        noted.pending.len(),
        outcomes(&c),
        letters(&c.applied_list()),
        store.waiting(),
    );
}

// ---------------------------------------------------------------------------------------------
// 7. The store: `restore()` after a failed ingest and a `council` command (brief, point 9).
// ---------------------------------------------------------------------------------------------

/// The writer takes a copy of the chain before a batch (db/mod.rs:953) and puts it back when
/// the batch fails (db/mod.rs:970). If the pass inside that batch was the one that read a
/// `council` command's change from the file, the copy is from before the command.
#[test]
fn r7_09_a_failed_ingest_does_not_undo_a_council_command() {
    let r = rules("g", "abcd", THREE_DAYS);
    let p = signed("abc", 0, 1, "abce");
    let (dir, path) = temp_chain("09");
    // A node that joined and has nobody to ask: not established.
    let store = ChainStore::open(&path).unwrap();
    store.configure_peers(&[], false);
    pass(&store, &r, B + 10 * DAY, &p);
    assert!(!store.chain().established);
    // A node that was there: P settled and final.
    let caught = deciding;
    let mut source = ChainState::new(&r, true, B);
    let mut t = B;
    while t <= B + T + 2 * HOUR {
        source.advance(&r, &p, t, &caught(t));
        t += 5 * MIN;
    }
    assert_eq!(outcomes(&source), vec![(1, "abce".to_string(), true)]);
    // The operator runs `council adopt --from` it (council_cli.rs:578-592). "A running node
    // reads it within a minute."
    let now = B + 10 * DAY + MIN;
    let taken = ChainStore::update_file(&path, |on_disk| {
        let mut chain = on_disk.unwrap();
        let got = chain.adopt_from(&r, &p, &source.report(&r, now), now)?;
        Ok((chain, got.taken))
    })
    .unwrap();
    assert_eq!(taken, 1);
    // The next batch from a peer holds a record about the list, so a pass runs inside it; then
    // the batch fails (its commit, or a materialisation).
    // ADAPTED: the writer's calls are now `mark()` before the batch and `rollback()` after a
    // failure (db/mod.rs).
    store.mark();
    pass(&store, &r, now + 10 * SEC, &p);
    let read = store.chain();
    store.rollback();
    pass(&store, &r, now + MIN, &p);
    let in_memory = store.chain();
    let on_disk = ChainStore::read_file(&path).unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(read.established && read.final_steps() == 1, "the node read the adopted chain");
    assert!(
        in_memory.established && on_disk.established && on_disk.final_steps() == 1,
        "the node had read the adopted chain (established, 1 final step). After the failed batch and one more pass: \
         in memory established: {}, steps {:?}; on disk established: {}, steps {:?}",
        in_memory.established,
        outcomes(&in_memory),
        on_disk.established,
        outcomes(&on_disk),
    );
}

// ---------------------------------------------------------------------------------------------
// 8. Clocks. ANCHORS.md 3.8 limit 8 names one effect of a clock that jumps forward.
// ---------------------------------------------------------------------------------------------

/// The watch mark is a time on the node's clock. One pass while the clock is ahead (a bad time
/// sync that is corrected a minute later) leaves a mark in the future, and the node counts as
/// watching until real time has passed it, also across the time it is down.
#[test]
fn r7_10_one_pass_with_the_clock_ahead_does_not_make_a_node_watching_for_weeks() {
    let r = rules("g", "s", THREE_DAYS);
    let step1 = signed("s", 0, 1, "bs");
    let later = [signed("bs", 0, 2, "bcs"), signed("bs", 0, 2, "x")].concat();
    let all = [step1.clone(), later].concat();
    // ADAPTED: the node is the creator (key s); it decided step 1 as the only anchor node.
    let caught = |t: u64| unpinned('s', t);
    let mut node = ChainState::new(&r, true, B);
    let mut t = B;
    while t <= B + 4 * DAY {
        node.advance(&r, &step1, t, &caught(t));
        t += 5 * MIN;
    }
    assert_eq!(outcomes(&node), vec![(1, "bs".to_string(), true)]);
    // Day 4: for one pass the clock is 40 days ahead. Then it is right again.
    node.advance(&r, &step1, B + 44 * DAY, &caught(B + 44 * DAY));
    node.advance(&r, &step1, B + 4 * DAY + 10 * MIN, &caught(B + 4 * DAY + 10 * MIN));
    // The node is down from day 5 to day 30. On day 20 step 2 is decided by the others; later
    // the two old keys sign another list for it.
    let back = B + 30 * DAY;
    node.advance(&r, &all, back, &caught(0));
    // ADAPTED: there is no watch mark any more; the node decides nothing about step 2 because
    // it has no pinned peers and is not the only anchor node, whatever its clock did.
    for t in [back + MIN, back + 4 * DAY, back + 40 * DAY] {
        node.advance(&r, &all, t, &caught(t));
    }
    assert!(
        node.decided.len() == 1 && node.pending.len() == 2,
        "back after 25 days: decided {:?}, {} proposal(s) noted for step 2",
        outcomes(&node),
        node.pending.len(),
    );
}

/// And rule 4 with a first-seen time from two minutes in which the clock was ahead: the pinned
/// peers, all honest, cannot bring the node along until its own clock has caught up with that
/// moment.
#[test]
fn r7_11_a_node_whose_clock_was_ahead_when_it_noted_a_proposal_still_follows_its_pinned_peers() {
    let r = rules("g", "abcd", THREE_DAYS);
    let p = signed("abc", 0, 1, "abce");
    let caught = deciding;
    let mut peers: Vec<ChainState> = (0..3).map(|_| ChainState::new(&r, true, B)).collect();
    let mut me = ChainState::new(&r, true, B);
    let view = |peers: &[ChainState], t: u64, stamp: u64| PeerView {
        pinned_total: 3,
        reports: peers.iter().map(|c| c.report(&r, t)).collect(),
        caught_up_at_ms: stamp, ..PeerView::default()
    };
    for m in 0..3u64 {
        me.advance(&r, &[], B + m * MIN, &view(&peers, B + m * MIN, B + m * MIN));
    }
    for c in peers.iter_mut() {
        c.advance(&r, &p, B + 3 * MIN, &caught(B + 3 * MIN));
    }
    // For two minutes this node's clock is 30 days ahead; P reaches it in the second of them.
    let ahead = 30 * DAY;
    me.advance(&r, &[], B + 3 * MIN + ahead, &view(&peers, B + 3 * MIN, B + 3 * MIN + ahead));
    me.advance(&r, &p, B + 4 * MIN + ahead, &view(&peers, B + 4 * MIN, B + 4 * MIN + ahead));
    assert!(me.pending.len() == 1);
    // From then on its clock is right. Its peers settle after three days and are final an hour on.
    let mut t = B + 5 * MIN;
    let mut waiting = None;
    while t <= B + T + DAY {
        for c in peers.iter_mut() {
            c.advance(&r, &p, t, &caught(t));
        }
        waiting = me.advance(&r, &p, t, &view(&peers, t, t)).waiting;
        t += 5 * MIN;
    }
    assert!(peers.iter().all(|c| c.applied_list() == keys("abce")));
    assert_eq!(
        letters(&me.applied_list()),
        "abce",
        "a day after all three pinned peers applied the change this node applies {}; it waits: {waiting:?}",
        letters(&me.applied_list())
    );
}

// ---------------------------------------------------------------------------------------------
// 9. ANCHORS.md 3.8 limit 5: "A node needs answers from more than half of all its pinned peers
//    to take a step: with one or two pinned peers every one of them, with three two, with five
//    three."
// ---------------------------------------------------------------------------------------------

/// Three pinned peers, one of them down for good. The node voided a step alone (the scenario of
/// the unit test `a_fresh_decision_is_final_only_when_the_pinned_peers_say_the_same`); the two
/// that answer settle. Switching a fresh decision takes more than half of (the pinned peers and
/// the node itself): three of four, which the two cannot be.
#[test]
fn r7_12_with_two_of_three_pinned_peers_answering_a_node_follows_them() {
    let r = rules("g", "abcd", THREE_DAYS);
    let p = signed("abc", 0, 1, "abce");
    let conflict = [p.clone(), signed("abd", 0, 1, "abd")].concat();
    let caught = deciding;
    let mut me = ChainState::new(&r, true, B);
    let mut p1 = ChainState::new(&r, true, B);
    let mut p2 = ChainState::new(&r, true, B);
    let two = |a: &ChainState, b: &ChainState, t: u64| PeerView {
        pinned_total: 3,
        reports: vec![a.report(&r, t), b.report(&r, t)],
        caught_up_at_ms: t, ..PeerView::default()
    };
    for m in 0..3u64 {
        let t = B + m * MIN;
        me.advance(&r, &p, t, &two(&p1, &p2, t));
        p1.advance(&r, &p, t, &caught(t));
        p2.advance(&r, &p, t, &caught(t));
    }
    // Day 1: the second complete proposal reaches this node only. It voids the step (fresh).
    me.advance(&r, &p, B + DAY - MIN, &two(&p1, &p2, B + DAY - MIN));
    me.advance(&r, &conflict, B + DAY, &two(&p1, &p2, B + DAY));
    assert_eq!(outcomes(&me), vec![(1, "void".to_string(), false)]);
    // Day 3: the two that answer settle, and are final an hour later. Ten more days.
    let mut t = B + T - 10 * MIN;
    while t < B + T + 10 * DAY {
        p1.advance(&r, &p, t, &caught(t));
        p2.advance(&r, &p, t, &caught(t));
        me.advance(&r, &conflict, t, &two(&p1, &p2, t));
        t += if t < B + T + 3 * HOUR { 5 * MIN } else { HOUR };
    }
    assert!(p1.applied_list() == keys("abce") && p2.applied_list() == keys("abce"));
    assert!(
        me.digest() == p1.digest(),
        "ten days after both answering pinned peers applied abce, this node has {:?} and applies {}",
        outcomes(&me),
        letters(&me.applied_list()),
    );
}

/// One pinned peer, which is what `init --network-file` writes for a network file that names
/// one node (main.rs:256). "More than half of (its pinned peers and itself)" is then two of two,
/// and the node's own voice is for its own decision: a fresh decision that differs from the
/// pinned peer's can be neither switched nor confirmed.
#[test]
fn r7_13_a_node_with_one_pinned_peer_follows_it_while_its_decision_is_fresh() {
    let r = rules("g", "abcd", THREE_DAYS);
    let p = signed("abc", 0, 1, "abce");
    let conflict = [p.clone(), signed("abd", 0, 1, "abd")].concat();
    // ADAPTED: the node B pins stands for any node that decided. (In draft 4 a creator whose
    // list has four members needs pinned peers of its own to decide.)
    let caught = deciding;
    let one = |a: &ChainState, t: u64| PeerView { pinned_total: 1, reports: vec![a.report(&r, t)], caught_up_at_ms: t, ..PeerView::default() };
    let mut a = ChainState::new(&r, true, B); // the creator, pins nobody
    let mut b = ChainState::new(&r, true, B); // pins the creator
    for m in 0..3u64 {
        let t = B + m * MIN;
        a.advance(&r, &p, t, &caught(t));
        b.advance(&r, &p, t, &one(&a, t));
    }
    // The second complete proposal reaches B a minute before the end of the notice period and
    // the creator (which was restarting) a minute after it had settled.
    for t in [B + T - 2 * MIN, B + T - MIN] {
        a.advance(&r, &p, t, &caught(t));
        b.advance(&r, if t < B + T - MIN { &p } else { &conflict }, t, &one(&a, t));
    }
    assert_eq!(outcomes(&b), vec![(1, "void".to_string(), false)]);
    let mut t = B + T;
    while t < B + T + 10 * DAY {
        a.advance(&r, if t < B + T + 2 * MIN { &p } else { &conflict }, t, &caught(t));
        b.advance(&r, &conflict, t, &one(&a, t));
        t += if t < B + T + 3 * HOUR { MIN } else { HOUR };
    }
    assert_eq!(outcomes(&a), vec![(1, "abce".to_string(), true)]);
    assert!(
        b.digest() == a.digest(),
        "ten days later the creator applies {} (final); the node that pins it has {:?}, applies {}, and reports \
         agreement with its pinned peer as {:?}",
        letters(&a.applied_list()),
        outcomes(&b),
        letters(&b.applied_list()),
        b.agreement(&one(&a, t)),
    );
}

/// A leftover creator file on a node that runs under another definition, and `council establish`
/// on a node whose database is empty: the records arrive after that.
///
/// ADAPTED (see the head of this file). Variants:
///   (a) the leftover file: it counts for nothing (it names another definition);
///   (b) `establish` on a node that is not the only anchor node: it decides nothing;
///   (c) `establish` on the creator itself after it lost chain file AND database (the command
///       cannot see a history there; its text points such a node to `council adopt`): the only
///       anchor node decides from the records it holds. Limit 6 of ANCHORS.md 3.8, asserted as such.
#[test]
fn r7_14_a_node_established_by_a_file_or_by_establish_decides_nothing_it_did_not_watch() {
    let r = rules("g", "s", THREE_DAYS);
    let history = [signed("s", 0, 1, "bs"), signed("s", 0, 1, "x")].concat();
    let now = B + 100 * DAY;
    let mut problems = Vec::new();
    for variant in ["a leftover creator file", "b `establish` on another node", "c `establish` on the creator that lost everything"] {
        let (dir, path) = temp_chain(&format!("14{}", &variant[..1]));
        if variant.starts_with('a') {
            ChainStore::write_file(&path, &ChainState::of_a_creator("another-definition")).unwrap();
        }
        let store = ChainStore::open(&path).unwrap();
        store.configure_peers(&[], false);
        store.configure_node(&key(if variant.starts_with('c') { 's' } else { 'z' }), DEFINITION);
        pass(&store, &r, now, &[]);
        assert!(!store.chain().established, "{variant}");
        if !variant.starts_with('a') {
            ChainStore::update_file(&path, |on_disk| {
                let mut chain = on_disk.unwrap();
                chain.establish();
                Ok((chain, ()))
            })
            .unwrap();
            pass(&store, &r, now + 30 * SEC, &[]);
            pass(&store, &r, now + 90 * SEC, &[]);
        }
        let applied_before = letters(&store.chain().applied_list());
        // Then the first peer is there and its records arrive.
        let t = now + 2 * MIN;
        round_with_news(&store, &r, PEER, t, &history);
        for t in [t + 6 * SEC, t + 2 * HOUR] {
            round_without_news(&store, &r, PEER, t, &history);
            pass(&store, &r, t, &history);
        }
        let c = store.chain();
        let waiting = store.waiting().unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        let ok = match &variant[..1] {
            "a" => c.decided.is_empty() && !c.established && applied_before.is_empty(),
            "b" => c.decided.is_empty() && waiting.contains("no pinned peers"),
            // Limit 6: two complete proposals signed by its own key, void by its own records.
            _ => outcomes(&c) == vec![(1, "void".to_string(), true)] && c.applied_list() == keys("s"),
        };
        if !ok {
            problems.push(format!(
                "{variant}: applying {applied_before:?} before the records arrived; then decided {:?}; waiting: {waiting:?}",
                outcomes(&c)
            ));
        }
    }
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}

/// `council adopt` from a node that settled a step a minute ago takes nothing (the step is not
/// final there), but leaves a chain that "watches since now": the node then counts a notice
/// period of its own for a proposal it never saw become complete, and rule 4 keeps its pinned
/// peers from bringing it along.
#[test]
fn r7_15_adopt_during_the_sources_grace_period_does_not_hold_a_node_back_for_days() {
    let r = rules("g", "abcd", THREE_DAYS);
    let p = signed("abc", 0, 1, "abce");
    let caught = deciding;
    let mut peers: Vec<ChainState> = (0..3).map(|_| ChainState::new(&r, true, B)).collect();
    let mut t = B;
    while t <= B + T + MIN {
        for c in peers.iter_mut() {
            c.advance(&r, &p, t, &caught(t));
        }
        t += 5 * MIN;
    }
    assert!(peers.iter().all(|c| c.decided.len() == 1 && !c.decided[0].is_final));
    let view = |peers: &[ChainState], t: u64| PeerView {
        pinned_total: 3,
        reports: peers.iter().map(|c| c.report(&r, t)).collect(),
        caught_up_at_ms: t, ..PeerView::default()
    };
    // Two new nodes with the same three pinned peers. One is left alone; on the other the
    // operator runs `council adopt --from` one of the peers, five minutes after they settled.
    let mut left_alone = ChainState::new(&r, false, t);
    let mut adopted = ChainState::new(&r, false, t);
    let got = adopted.adopt_from(&r, &p, &peers[0].report(&r, t), t).unwrap();
    assert_eq!(got.taken, 0);
    let end = t + DAY;
    let mut waiting = None;
    while t < end {
        t += 5 * MIN;
        for c in peers.iter_mut() {
            c.advance(&r, &p, t, &caught(t));
        }
        left_alone.advance(&r, &p, t, &view(&peers, t));
        waiting = adopted.advance(&r, &p, t, &view(&peers, t)).waiting;
    }
    assert_eq!(letters(&left_alone.applied_list()), "abce", "control: the node nobody touched follows its pinned peers");
    assert_eq!(
        letters(&adopted.applied_list()),
        "abce",
        "a day after its three pinned peers applied the change, the node `adopt` was run on applies {}; waiting: {waiting:?}",
        letters(&adopted.applied_list())
    );
}

// (Keeps `DecidedStep` in use for helpers that build a peer's chain by hand.)
#[allow(dead_code)]
fn settled_final(seq: u64, anchors: &str) -> DecidedStep {
    DecidedStep {
        seq,
        outcome: Outcome::Settled { proposal: pid(0, seq, anchors), anchors: keys(anchors) },
        decided_at_ms: 0,
        is_final: true,
    }
}
