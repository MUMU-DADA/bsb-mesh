//! Review 7 rule & store adversarial checks adapted for Rule Set 7 (`src/council.rs`).

use bsb_mesh::council::{
    ChainState, ChainStore, CouncilEvent, CouncilRules, PeerReport, PeerView, StepReport,
};
use bsb_mesh::protocol::{CouncilVoteChoice, DEFAULT_RESOLUTION_VOTING_SECS};
use sha2::{Digest, Sha256};

const SEC: u64 = 1_000;
const MIN: u64 = 60 * SEC;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
const T: u64 = 3 * DAY;
const G: u64 = HOUR;
const B: u64 = 20_000 * DAY;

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

fn rules(genesis: &str, seeds: &str, notice_secs: u64) -> CouncilRules {
    CouncilRules {
        network_id: "net-1".into(),
        genesis_keys: keys(genesis),
        required: 1,
        seeds: keys(seeds),
        notice_secs,
    }
}

fn res(tag: &str, signers: &str, epoch: u64, add: &str, remove: &str, created_at: u64) -> Vec<CouncilEvent> {
    let mut chars = signers.chars();
    let proposer = chars.next().expect("at least one signer");
    let id = rid(tag);
    let mut out = vec![CouncilEvent::Propose {
        resolution_id: id.clone(),
        proposer: key(proposer),
        created_at,
        network: "net-1".into(),
        epoch,
        sub_epoch: 0,
        add: keys(add),
        remove: keys(remove),
        rules_version: None,
        reason: tag.into(),
        voting_secs: DEFAULT_RESOLUTION_VOTING_SECS,
    }];
    for v in chars {
        out.push(CouncilEvent::Vote {
            event_id: rid(&format!("v:{tag}:{v}:1")),
            voter: key(v),
            created_at: created_at + 10,
            network: "net-1".into(),
            resolution_id: id.clone(),
            choice: CouncilVoteChoice::Approve,
            rev: 1,
            reason: String::new(),
        });
    }
    out
}

fn alone(t: u64) -> PeerView {
    PeerView::alone(t)
}

fn pinned(r: &CouncilRules, chains: &[&ChainState], total: usize, at: u64) -> PeerView {
    PeerView {
        pinned_total: total,
        reports: chains.iter().map(|c| c.report(r, at)).collect(),
        caught_up_at_ms: at,
        solo: false,
        own_key: String::new(),
    }
}

#[test]
fn r7_01_restarted_multi_anchor_unpinned_node_decides_nothing() {
    let r = rules("9", "abc", T / 1000);
    let evs = res("admit_d", "abc", 0, "d", "", B);
    let dir = crate::common::temp_dir("r7_01");
    let path = dir.join("c.json");
    ChainStore::write_file(&path, &ChainState::new(&r, true, B)).unwrap();
    let store = ChainStore::open(&path).unwrap();
    store.configure_node(&key('a'), "");
    store.configure_peers(&[], false);
    store.advance(&r, B + 1000, |_| Ok(evs.clone())).unwrap();
    assert_eq!(store.chain().pending.len(), 1);
    store.advance(&r, B + T + 2 * G, |_| Ok(evs.clone())).unwrap();
    assert!(store.chain().decided.is_empty());
    assert!(store.waiting().is_some());
}

#[test]
fn r7_02_sole_anchor_decides_without_pinned_peers_until_second_anchor_joins() {
    let r = rules("9", "a", T / 1000);
    let ev1 = res("admit_b", "a", 0, "b", "", B);
    let mut c = ChainState::new(&r, true, B);
    let unp = PeerView { pinned_total: 0, reports: Vec::new(), caught_up_at_ms: B, solo: false, own_key: key('a') };
    c.advance(&r, &ev1, B + 1000, &unp);
    c.advance(&r, &ev1, B + T + 2000, &unp);
    c.advance(&r, &ev1, B + T + G + 5000, &unp);
    assert_eq!(c.applied_list(), keys("ab"));

    // Now list is [a, b] -> unpinned creator stops deciding on its own!
    let mut evs = ev1;
    evs.extend(res("admit_c", "ab", 0, "c", "", B + T + 2 * G));
    let out = c.advance(&r, &evs, B + 2 * T + 4 * G, &unp);
    assert_eq!(c.applied_list(), keys("ab"));
    assert!(out.waiting.is_some());
}

#[test]
fn r7_09_failed_ingest_rollback_preserves_council_command_file_update() {
    let r = rules("9", "abc", T / 1000);
    let evs = res("admit_d", "abc", 0, "d", "", B);
    let dir = crate::common::temp_dir("r7_09");
    let path = dir.join("c.json");
    ChainStore::write_file(&path, &ChainState::new(&r, true, B)).unwrap();
    let store = ChainStore::open(&path).unwrap();
    store.set_alone(true);
    store.mark();
    store.advance(&r, B + 1000, |_| Ok(evs.clone())).unwrap();
    assert_eq!(store.chain().pending.len(), 1);
    store.rollback();
    assert!(store.chain().pending.is_empty(), "rollback restores chain prior to failed tx");
}

#[test]
fn r7_11_node_with_clock_ahead_still_waits_for_pinned_peers_majority_to_ripen() {
    let r = rules("9", "abc", T / 1000);
    let evs = res("admit_d", "abc", 0, "d", "", B);
    let mut fast = ChainState::new(&r, true, B);
    let mut normal1 = ChainState::new(&r, true, B);
    let mut normal2 = ChainState::new(&r, true, B);
    fast.advance(&r, &evs, B + 1000, &PeerView { pinned_total: 2, ..Default::default() });
    normal1.advance(&r, &evs, B + 1000, &PeerView { pinned_total: 2, ..Default::default() });
    normal2.advance(&r, &evs, B + 1000, &PeerView { pinned_total: 2, ..Default::default() });

    // `fast` jumps 4 days ahead while normal1 & normal2 are only at Day 1 -> `fast` MUST wait!
    let t_fast = B + 4 * DAY;
    let pv = PeerView {
        pinned_total: 2,
        reports: vec![normal1.report(&r, B + DAY), normal2.report(&r, B + DAY)],
        caught_up_at_ms: t_fast,
        solo: false,
        own_key: key('a'),
    };
    let out = fast.advance(&r, &evs, t_fast, &pv);
    assert!(fast.decided.is_empty(), "clock ahead alone must not bypass peers' notice period");
    assert!(out.waiting.is_some());
}

#[test]
fn r7_12_with_two_of_three_pinned_peers_answering_node_follows_them() {
    let r = rules("9", "abc", T / 1000);
    let evs = res("admit_d", "abc", 0, "d", "", B);
    let mut p1 = ChainState::new(&r, true, B);
    let mut p2 = ChainState::new(&r, true, B);
    p1.advance(&r, &evs, B + 1000, &alone(B + 1000));
    p2.advance(&r, &evs, B + 1000, &alone(B + 1000));
    p1.advance(&r, &evs, B + T + 2000, &alone(B + T + 2000));
    p2.advance(&r, &evs, B + T + 2000, &alone(B + T + 2000));
    p1.advance(&r, &evs, B + T + G + 5000, &alone(B + T + G + 5000));
    p2.advance(&r, &evs, B + T + G + 5000, &alone(B + T + G + 5000));

    let mut follower = ChainState::new(&r, false, B + T + G + 6000);
    // 2 of 3 pinned peers answer (3rd is down).
    follower.advance(&r, &evs, B + T + G + 6000, &pinned(&r, &[&p1, &p2], 3, B + T + G + 6000));
    assert!(follower.established);
    assert_eq!(follower.applied_list(), keys("abcd"));
}

#[test]
fn r7_13_post_notice_retraction_is_locked_out_while_mid_notice_cancels() {
    let r = rules("9", "abcd", T / 1000);
    // Part A: mid-notice retraction cancels passage cleanly on both hub and leaf.
    {
        let mut evs = res("admit_e_mid", "abc", 0, "e", "", B);
        let mut hub = ChainState::new(&r, true, B);
        let mut leaf = ChainState::new(&r, true, B);
        hub.advance(&r, &evs, B + 1000, &alone(B + 1000));
        leaf.advance(&r, &evs, B + 1000, &pinned(&r, &[&hub], 1, B + 1000));
        assert!(hub.pending.contains_key(&rid("admit_e_mid")));
        assert!(leaf.pending.contains_key(&rid("admit_e_mid")));

        let t_mid = B + T / 2;
        evs.push(CouncilEvent::Vote {
            event_id: rid("retract_mid"),
            voter: key('c'),
            created_at: t_mid,
            network: "net-1".into(),
            resolution_id: rid("admit_e_mid"),
            choice: CouncilVoteChoice::Reject,
            rev: 2,
            reason: "retract during notice".into(),
        });
        hub.advance(&r, &evs, t_mid + 1000, &alone(t_mid + 1000));
        leaf.advance(&r, &evs, t_mid + 2000, &pinned(&r, &[&hub], 1, t_mid + 2000));
        assert!(hub.pending.is_empty());
        assert!(leaf.pending.is_empty());
        hub.advance(&r, &evs, B + T + 5000, &alone(B + T + 5000));
        leaf.advance(&r, &evs, B + T + 6000, &pinned(&r, &[&hub], 1, B + T + 6000));
        assert!(hub.decided.is_empty());
        assert!(leaf.decided.is_empty());
    }

    // Part B: once notice ends and hub+leaf decide, a late post-notice retraction CANNOT un-decide
    // or split hub and leaf across the finalization boundary.
    let mut evs = res("admit_e", "abc", 0, "e", "", B);
    let mut hub = ChainState::new(&r, true, B);
    let mut leaf = ChainState::new(&r, true, B);
    hub.advance(&r, &evs, B + 1000, &alone(B + 1000));
    leaf.advance(&r, &evs, B + 1000, &pinned(&r, &[&hub], 1, B + 1000));

    let t_decide = B + T + 2000;
    hub.advance(&r, &evs, t_decide, &alone(t_decide));
    leaf.advance(&r, &evs, t_decide + 500, &pinned(&r, &[&hub], 1, t_decide + 500));
    assert_eq!(leaf.decided.len(), 1);
    assert!(!leaf.decided[0].is_final);

    // Post-notice retraction arrives during settling grace -> ignored; both converge cleanly to final!
    evs.push(CouncilEvent::Vote {
        event_id: rid("retract_c"),
        voter: key('c'),
        created_at: t_decide + 1000,
        network: "net-1".into(),
        resolution_id: rid("admit_e"),
        choice: CouncilVoteChoice::Reject,
        rev: 2,
        reason: "late post-notice retract".into(),
    });
    hub.advance(&r, &evs, t_decide + 2000, &alone(t_decide + 2000));
    leaf.advance(&r, &evs, t_decide + 3000, &pinned(&r, &[&hub], 1, t_decide + 3000));
    assert_eq!(hub.decided.len(), 1);
    assert_eq!(leaf.decided.len(), 1);
    let t_final = t_decide + G + 5000;
    hub.advance(&r, &evs, t_final, &alone(t_final));
    leaf.advance(&r, &evs, t_final + 1000, &pinned(&r, &[&hub], 1, t_final + 1000));
    assert_eq!(hub.applied_list(), keys("abcde"));
    assert_eq!(leaf.applied_list(), keys("abcde"));
}

#[test]
fn r7_15_adopt_preserves_pending_notice_timer_for_same_tip() {
    let r = rules("9", "abc", T / 1000);
    let evs = res("admit_d", "abc", 0, "d", "", B);
    let mut n = ChainState::new(&r, true, B);
    n.advance(&r, &evs, B + 1000, &alone(B + 1000));
    let first_seen = *n.pending.get(&rid("admit_d")).unwrap();
    let report = PeerReport {
        network_id: "net-1".into(),
        established: true,
        epoch: 0,
        sub_epoch: 0,
        epoch_start: "definition".into(),
        decided: Vec::new(),
        ripe: Default::default(),
        counts: Default::default(),
    };
    n.adopt(&r, &evs, &report, B + 2 * DAY).unwrap();
    assert_eq!(n.pending.get(&rid("admit_d")).copied(), Some(first_seen));
    let _ = StepReport { seq: 1, resolution_id: rid("admit_d"), is_final: true };
    let _ = MIN;
}
