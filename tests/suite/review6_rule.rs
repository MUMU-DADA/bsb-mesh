//! Review 6 rule-level adversarial checks adapted for Rule Set 7 (`src/council.rs`).

use bsb_mesh::council::{
    nothing_signed_in_epoch, ChainState, ChainStore, CouncilEvent, CouncilRules, PeerView,
    StepReport, FINAL_COUNT,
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

fn appoint(author: char, epoch: u64, anchors: &str) -> CouncilEvent {
    CouncilEvent::Appoint {
        event_id: rid(&format!("app:{author}:{epoch}:{anchors}")),
        author: key(author),
        network: "net-1".into(),
        epoch,
        sub_epoch: 0,
        anchors: keys(anchors),
        rules_version: None,
        delegate_keys: vec![],
        delegates_required: 0,
    }
}

fn alone(t: u64) -> PeerView {
    PeerView::alone(t)
}

fn unpinned(own: char, t: u64) -> PeerView {
    PeerView { pinned_total: 0, reports: Vec::new(), caught_up_at_ms: t, solo: false, own_key: key(own) }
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
fn r6_01_three_nodes_that_pin_each_other_take_an_uncontested_change() {
    let r = rules("9", "abc", T / 1000);
    let evs = res("admit_d", "abc", 0, "d", "", B);
    let mut nodes = vec![ChainState::new(&r, true, B); 3];
    for nd in &mut nodes {
        nd.advance(&r, &evs, B + 1000, &PeerView { pinned_total: 2, ..Default::default() });
    }
    let mut t = B + T + 5_000;
    for _ in 0..12 {
        t += 10 * MIN;
        let snaps = nodes.clone();
        for i in 0..3 {
            let others: Vec<&ChainState> = snaps.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, c)| c).collect();
            nodes[i].advance(&r, &evs, t, &pinned(&r, &others, 2, t));
        }
    }
    for nd in &nodes {
        assert_eq!(nd.applied_list(), keys("abcd"));
        assert_eq!(nd.final_steps(), 1);
    }
}

#[test]
fn r6_03_a_lone_decision_stays_fresh_across_a_restart() {
    let r = rules("9", "abc", T / 1000);
    let evs = res("admit_d", "abc", 0, "d", "", B);
    let dir = crate::common::temp_dir("r6_03");
    let path = dir.join("c.json");
    let store = ChainStore::open(&path).unwrap();
    store.set_alone(true);
    ChainStore::write_file(&path, &ChainState::new(&r, true, B)).unwrap();
    store.advance(&r, B + 1000, |_| Ok(evs.clone())).unwrap();
    store.advance(&r, B + T + 2000, |_| Ok(evs.clone())).unwrap();
    assert_eq!(store.chain().decided.len(), 1);
    assert!(!store.chain().decided[0].is_final);
    assert_eq!(store.chain().applied_list(), keys("abc"), "not applied during grace");
    drop(store);

    let store2 = ChainStore::open(&path).unwrap();
    store2.set_alone(true);
    store2.advance(&r, B + T + G / 2, |_| Ok(evs.clone())).unwrap();
    assert!(!store2.chain().decided[0].is_final);
    store2.advance(&r, B + T + G + 5000, |_| Ok(evs.clone())).unwrap();
    assert!(store2.chain().decided[0].is_final);
    assert_eq!(store2.chain().applied_list(), keys("abcd"));
}

#[test]
fn r6_04_a_node_cut_off_from_its_pinned_peers_keeps_the_list_it_has() {
    let r = rules("9", "abc", T / 1000);
    let evs = res("admit_d", "abc", 0, "d", "", B);
    let mut c = ChainState::new(&r, true, B);
    let cutoff = PeerView { pinned_total: 3, reports: Vec::new(), caught_up_at_ms: 0, solo: false, own_key: key('a') };
    c.advance(&r, &evs, B + 1000, &cutoff);
    c.advance(&r, &evs, B + T + 2 * G, &cutoff);
    assert!(c.decided.is_empty());
    assert_eq!(c.applied_list(), keys("abc"));
}

#[test]
fn r6_05_unpinned_node_in_multi_anchor_network_decides_nothing_until_adopt() {
    let r = rules("9", "abc", T / 1000);
    let evs = res("admit_d", "abc", 0, "d", "", B);
    let mut solo = ChainState::new(&r, true, B);
    solo.advance(&r, &evs, B + 1000, &alone(B + 1000));
    solo.advance(&r, &evs, B + T + 2000, &alone(B + T + 2000));
    solo.advance(&r, &evs, B + T + G + 5000, &alone(B + T + G + 5000));
    assert_eq!(solo.applied_list(), keys("abcd"));

    let mut unp = ChainState::new(&r, true, B);
    let out = unp.advance(&r, &evs, B + T + 2 * G, &unpinned('a', B + T + 2 * G));
    assert!(unp.decided.is_empty());
    assert!(out.waiting.is_some());

    let taken = unp.adopt(&r, &evs, &solo.report(&r, B + T + 2 * G), B + T + 2 * G).unwrap();
    assert_eq!(taken, 1);
    assert_eq!(unp.applied_list(), keys("abcd"));
}

#[test]
fn r6_06_adopt_does_not_apply_a_list_its_source_has_not_applied() {
    let r = rules("9", "abc", T / 1000);
    let evs = res("admit_d", "abc", 0, "d", "", B);
    let mut src = ChainState::new(&r, true, B);
    src.advance(&r, &evs, B + 1000, &alone(B + 1000));
    src.advance(&r, &evs, B + T + 2000, &alone(B + T + 2000));
    assert!(!src.decided[0].is_final);

    let mut dst = ChainState::new(&r, false, B + T + 3000);
    let out = dst.adopt_from(&r, &evs, &src.report(&r, B + T + 3000), B + T + 3000).unwrap();
    assert_eq!(out.taken, 0);
    assert!(out.stopped.is_some());
    assert_eq!(dst.applied_list(), keys("abc"));
}

#[test]
fn r6_07_equal_chain_digests_mean_equal_anchor_lists() {
    let r = rules("9", "abc", T / 1000);
    let evs = res("admit_d", "abc", 0, "d", "", B);
    let mut a = ChainState::new(&r, true, B);
    let mut b = ChainState::new(&r, true, B);
    assert_eq!(a.digest(), b.digest());
    a.advance(&r, &evs, B + 1000, &alone(B + 1000));
    a.advance(&r, &evs, B + T + 2000, &alone(B + T + 2000));
    a.advance(&r, &evs, B + T + G + 5000, &alone(B + T + G + 5000));
    assert_ne!(a.digest(), b.digest());
    b.adopt(&r, &evs, &a.report(&r, B + T + G + 5000), B + T + G + 5000).unwrap();
    assert_eq!(a.digest(), b.digest());
    assert_eq!(a.applied_list(), b.applied_list());
}

#[test]
fn r6_08_genesis_appointment_does_not_establish_unestablished_node() {
    let r = rules("9", "abc", T / 1000);
    let fire = vec![appoint('9', 1, "de")];
    assert!(nothing_signed_in_epoch(&r, &fire));
    let mut c = ChainState::new(&r, false, B);
    c.advance(&r, &fire, B + 1000, &PeerView { pinned_total: 2, ..Default::default() });
    assert!(!c.established);
    assert_eq!(c.epoch, 1);
    assert!(c.applied_list().is_empty());
}

#[test]
fn r6_09_establish_refused_once_epoch_has_member_resolution() {
    let r = rules("9", "abc", T / 1000);
    assert!(nothing_signed_in_epoch(&r, &[]));
    let evs = res("r1", "a", 0, "d", "", B);
    assert!(!nothing_signed_in_epoch(&r, &evs));
}

#[test]
fn r6_11_two_of_three_pinned_peers_with_final_outcome_are_adopted() {
    let r = rules("9", "abc", T / 1000);
    let evs = res("admit_d", "abc", 0, "d", "", B);
    let mut c = ChainState::new(&r, true, B);
    let mut peer_report = c.report(&r, B + 1000);
    peer_report.decided.push(StepReport { seq: 1, resolution_id: rid("admit_d"), is_final: true });
    let pv = PeerView {
        pinned_total: 3,
        reports: vec![peer_report.clone(), peer_report],
        caught_up_at_ms: B + 1000,
        solo: false,
        own_key: key('a'),
    };
    c.advance(&r, &evs, B + 1000, &pv);
    assert_eq!(c.applied_list(), keys("abcd"));
    assert_eq!(c.final_steps(), 1);
}

#[test]
fn r6_12_alarms_are_stable_when_nothing_new_arrives() {
    let r = rules("9", "abc", T / 1000);
    let mut evs = res("swap", "abc", 0, "de", "bc", B);
    let mut c = ChainState::new(&r, true, B);
    c.advance(&r, &evs, B + 1000, &alone(B + 1000));
    c.advance(&r, &evs, B + T + 2000, &alone(B + T + 2000));
    c.advance(&r, &evs, B + T + G + 5000, &alone(B + T + G + 5000));
    assert_eq!(c.applied_list(), keys("ade"));

    evs.extend(res("evil", "abc", 0, "z", "de", B + T + 2 * G));
    c.advance(&r, &evs, B + T + 2 * G + 1000, &alone(B + T + 2 * G + 1000));
    let before = c.alarms.clone();
    assert_eq!(before.len(), 1);
    c.advance(&r, &evs, B + T + 3 * G, &alone(B + T + 3 * G));
    assert_eq!(c.alarms, before);
}

#[test]
fn r6_13_leftover_creator_file_does_not_establish_different_network() {
    let dir = crate::common::temp_dir("r6_13");
    let path = dir.join("c.json");
    ChainStore::write_file(&path, &ChainState::of_a_creator("def-1")).unwrap();
    let store = ChainStore::open(&path).unwrap();
    store.configure_node(&key('a'), "def-2");
    store.configure_peers(&["https://p1.example".into()], false);
    let r = rules("9", "abc", T / 1000);
    store.advance(&r, B, |_| Ok(Vec::new())).unwrap();
    assert!(!store.chain().established);
}

#[test]
fn r6_15_node_that_stayed_up_is_never_moved_by_former_keys() {
    let r = rules("9", "abc", T / 1000);
    let mut evs = res("step1", "abc", 0, "def", "abc", B);
    let mut nodes = vec![ChainState::new(&r, true, B); 3];
    for nd in &mut nodes {
        nd.advance(&r, &evs, B + 1000, &PeerView { pinned_total: 2, ..Default::default() });
    }
    let mut t = B + T + 5_000;
    for _ in 0..12 {
        t += 10 * MIN;
        let snaps = nodes.clone();
        for i in 0..3 {
            let others: Vec<&ChainState> = snaps.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, c)| c).collect();
            nodes[i].advance(&r, &evs, t, &pinned(&r, &others, 2, t));
        }
    }
    assert_eq!(nodes[0].applied_list(), keys("def"));

    // Former keys [a, b, c] sign 20 resolutions trying to add rogue key 'z' -> ignored + alarms!
    for k in 0..20 {
        evs.extend(res(&format!("hijack_{k}"), "abc", 0, "z", "bc", t + k * 1000));
    }
    for _ in 0..5 {
        t += 10 * MIN;
        let snaps = nodes.clone();
        for i in 0..3 {
            let others: Vec<&ChainState> = snaps.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, c)| c).collect();
            nodes[i].advance(&r, &evs, t, &pinned(&r, &others, 2, t));
        }
    }
    for nd in &nodes {
        assert_eq!(nd.applied_list(), keys("def"));
        assert!(!nd.alarms.is_empty());
        assert_eq!(FINAL_COUNT, 8);
    }
}
