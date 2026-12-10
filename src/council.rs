//! Who the anchor nodes of a network are (rule set 5, docs/ANCHORS.md section 3).
//!
//! Two layers:
//!
//! - **Records** (`council.appoint`), pure functions of what a node holds:
//!   [`epoch_start`] (the newest complete appointment by the genesis keys starts an *epoch* and
//!   overrides everything) and [`proposals`] (inside an epoch the anchor nodes change their own
//!   list in numbered *steps*; a proposal is complete when more than two thirds of the current
//!   list signed it).
//! - **The chain** ([`ChainState`]), which is a node's OWN memory and is NOT a function of the
//!   records alone: a complete proposal is first *pending* for the network's notice period, counted
//!   on this node's clock; if no second complete proposal for that step turns up, it *settles* and
//!   is final here. A complete proposal that turns up for a step decided earlier is ignored (and
//!   raises an alarm): that is what keeps keys stolen later, and removed members, from rewriting
//!   the list. Two complete proposals inside the notice period make the step *void*.
//!
//! A node does not decide alone. It decides together with its *pinned peers* (the peers its
//! operator chose): it settles a proposal when its own notice period is over AND the proposal is
//! ripe or settled on more than half of them, and it takes from more than half of them what they
//! decided, if the records it holds bear that out ([`PeerView`]). Peers a node merely discovered
//! play no part. A node without pinned peers decides by itself only when nobody else could have
//! a say: federation is off, or the list in force is its own key and nothing else. Any other
//! node without pinned peers decides nothing about the list. The chain lives in a file of its
//! own ([`ChainStore`]) so that it survives a rebuilt database.
//!
//! Everything computed FROM the list (segments, votes, statistics) stays a pure function of the
//! records and the list.
//!
//! A network whose notice period is 0 has no chain worth the name: its list is a pure function of
//! the records (one complete proposal settles a step, two void it), with no protection against
//! keys that sign another outcome for an old step later. Tests and private networks only.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tracing::{error, info, warn};

/// Longest time a fresh decision waits before it can become final, and with it the time a
/// settled list waits before it takes effect.
pub const GRACE_SECS: u64 = 3600;
/// How deep a decision has to be backed by the pinned peers before it is final (ANCHORS.md 3.4 d).
pub const FINAL_COUNT: u8 = 8;
/// Most conflicting proposals remembered (as alarms) per decided step.
pub const MAX_ALARMS_PER_STEP: usize = 8;
/// Most alarms kept in all. Alarms are cleared by a new epoch; past this number no more are added.
pub const MAX_ALARMS: usize = 256;
/// Steps a node decides in one pass at most (catching up after a long absence takes several).
const MAX_STEPS_PER_PASS: usize = 256;
/// A pinned peer's answer counts for this long.
pub const REPORT_MAX_AGE_MS: u64 = 600_000;
/// Most decided steps a peer's answer may list.
pub const MAX_REPORT_STEPS: usize = 65_536;
/// Proposals for decided steps that one pass checks for completeness (the rest wait for the next).
pub const MAX_OLD_CHECKS_PER_PASS: usize = 256;
/// Proposals for decided steps that can wait for such a check.
const MAX_OLD_CHECKS_WAITING: usize = 4096;
/// Turns one pass takes at most to load the records of members that a decided step brought in.
const MAX_LOAD_TURNS: usize = 4096;

/// The parts of the network definition this rule uses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CouncilRules {
    pub network_id: String,
    pub genesis_keys: Vec<String>,
    /// How many genesis keys have to sign the same appointment.
    pub required: usize,
    /// The anchor nodes until an appointment is in force.
    pub seeds: Vec<String>,
    /// The notice period. 0: no notice period (see the module text).
    pub notice_secs: u64,
}

impl CouncilRules {
    pub fn notice_ms(&self) -> u64 {
        self.notice_secs.saturating_mul(1000)
    }

    pub fn grace_ms(&self) -> u64 {
        self.notice_secs.min(GRACE_SECS).saturating_mul(1000)
    }

    pub fn immediate(&self) -> bool {
        self.notice_secs == 0
    }

    /// A definition that names nobody: no anchor nodes now, and nobody who could ever name any.
    fn names_nobody(&self) -> bool {
        self.genesis_keys.is_empty() && self.seeds.is_empty()
    }
}

/// One stored `council.appoint` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub event_id: String,
    /// The key that signed it.
    pub author: String,
    pub network: String,
    /// The number of the genesis appointment (`seq == 0`), or the epoch a proposal belongs to.
    pub epoch: u64,
    /// 0: a genesis appointment. From 1: the step inside the epoch this record signs for.
    pub seq: u64,
    /// The complete resulting list: sorted, unique.
    pub anchors: Vec<String>,
}

/// How many members of a list of `n` are "more than two thirds".
pub fn need(n: usize) -> usize {
    2 * n / 3 + 1
}

/// What a signature is for. Two records sign the same thing exactly when this is equal.
pub fn proposal_id(network: &str, epoch: u64, seq: u64, anchors: &[String]) -> String {
    let mut h = Sha256::new();
    h.update(b"bsb-mesh:council:v1\n");
    h.update(network.as_bytes());
    h.update(format!("\n{epoch}\n{seq}\n").as_bytes());
    h.update(anchors.join(",").as_bytes());
    hex::encode(h.finalize())
}

/// Where an epoch starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochStart {
    pub epoch: u64,
    /// The appointment's proposal id; `"definition"` for epoch 0.
    pub id: String,
    pub list: Vec<String>,
    /// The genesis keys that signed it.
    pub signers: BTreeSet<String>,
}

/// The newest complete appointment by the genesis keys; without one, the definition's own list.
/// A pure function of the records: among several lists completed under the highest number, the
/// one that sorts first (key by key, a shorter list before the longer one it starts).
pub fn epoch_start(rules: &CouncilRules, records: &[Record]) -> EpochStart {
    let required = rules.required.max(1);
    let mut signed: BTreeMap<(u64, &[String]), BTreeSet<&str>> = BTreeMap::new();
    for r in records {
        if r.seq != 0
            || r.epoch == 0
            || r.network != rules.network_id
            || r.anchors.is_empty()
            || !rules.genesis_keys.iter().any(|k| *k == r.author)
        {
            continue;
        }
        signed.entry((r.epoch, r.anchors.as_slice())).or_default().insert(r.author.as_str());
    }
    // Ordered by number, then by list: the first complete entry of the highest number wins.
    let mut best: Option<(u64, &[String], &BTreeSet<&str>)> = None;
    for ((epoch, anchors), signers) in &signed {
        if signers.len() >= required && best.map(|(e, _, _)| *epoch > e).unwrap_or(true) {
            best = Some((*epoch, anchors, signers));
        }
    }
    match best {
        Some((epoch, anchors, signers)) => EpochStart {
            epoch,
            id: proposal_id(&rules.network_id, epoch, 0, anchors),
            list: anchors.to_vec(),
            signers: signers.iter().map(|s| s.to_string()).collect(),
        },
        None => {
            let mut list = rules.seeds.clone();
            list.sort();
            list.dedup();
            EpochStart { epoch: 0, id: "definition".into(), list, signers: BTreeSet::new() }
        }
    }
}

/// A list the members of the current list signed for one step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub id: String,
    pub anchors: Vec<String>,
    /// The members of the list it is measured against that signed it.
    pub signers: BTreeSet<String>,
    /// Signed by more than two thirds of that list.
    pub complete: bool,
}

/// The step records of one network, by (epoch, step).
struct Index<'a> {
    network_id: &'a str,
    by_step: HashMap<(u64, u64), Vec<&'a Record>>,
}

impl<'a> Index<'a> {
    fn new(rules: &'a CouncilRules, records: &'a [Record]) -> Self {
        let mut by_step: HashMap<(u64, u64), Vec<&Record>> = HashMap::new();
        for r in records {
            if r.seq != 0 && r.network == rules.network_id && !r.anchors.is_empty() {
                by_step.entry((r.epoch, r.seq)).or_default().push(r);
            }
        }
        Index { network_id: &rules.network_id, by_step }
    }

    /// The proposals for step `seq` of `epoch` as measured against `list`, ordered by id. Only
    /// signatures of members of `list` count, whenever they were made. A proposal equal to
    /// `list` is a proposal like any other (it closes a step without changing anything).
    fn proposals(&self, epoch: u64, seq: u64, list: &[String], complete_only: bool) -> Vec<Proposal> {
        let Some(recs) = self.by_step.get(&(epoch, seq)) else { return Vec::new() };
        if seq == 0 || list.is_empty() {
            return Vec::new();
        }
        let members: BTreeSet<&str> = list.iter().map(String::as_str).collect();
        let mut signed: BTreeMap<&[String], BTreeSet<&str>> = BTreeMap::new();
        for r in recs {
            if members.contains(r.author.as_str()) {
                signed.entry(r.anchors.as_slice()).or_default().insert(r.author.as_str());
            }
        }
        let needed = need(list.len());
        let mut out: Vec<Proposal> = signed
            .into_iter()
            .filter(|(_, signers)| !complete_only || signers.len() >= needed)
            .map(|(anchors, signers)| Proposal {
                id: proposal_id(self.network_id, epoch, seq, anchors),
                anchors: anchors.to_vec(),
                complete: signers.len() >= needed,
                signers: signers.into_iter().map(str::to_string).collect(),
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    fn complete(&self, epoch: u64, seq: u64, list: &[String]) -> Vec<Proposal> {
        self.proposals(epoch, seq, list, true)
    }
}

/// Every proposal for step `seq` of `epoch` that at least one member of `list` signed.
pub fn proposals(rules: &CouncilRules, records: &[Record], epoch: u64, seq: u64, list: &[String]) -> Vec<Proposal> {
    Index::new(rules, records).proposals(epoch, seq, list, false)
}

/// The proposals for step `seq` of `epoch` that more than two thirds of `list` signed.
pub fn complete_proposals(
    rules: &CouncilRules,
    records: &[Record],
    epoch: u64,
    seq: u64,
    list: &[String],
) -> Vec<Proposal> {
    Index::new(rules, records).complete(epoch, seq, list)
}

/// How a step ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    /// The proposal settled: its list is the list from here on.
    Settled { proposal: String, anchors: Vec<String> },
    /// Two complete proposals met inside the notice period: nothing changes, the number is used up.
    Void,
}

impl Outcome {
    /// The proposal id, or `"void"`.
    pub fn key(&self) -> &str {
        match self {
            Outcome::Settled { proposal, .. } => proposal,
            Outcome::Void => "void",
        }
    }

    fn settled(p: &Proposal) -> Self {
        Outcome::Settled { proposal: p.id.clone(), anchors: p.anchors.clone() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecidedStep {
    pub seq: u64,
    pub outcome: Outcome,
    /// This node's clock when it decided.
    pub decided_at_ms: u64,
    /// False while the decision is fresh: it still follows the pinned peers' majority, and a
    /// settled list is not applied yet.
    pub is_final: bool,
}

/// What a node remembers about a step it decided, for as long as the decision is fresh.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StepNote {
    /// The complete proposals the node had noted for the step, and when it first saw each.
    pub seen: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alarm {
    pub epoch: u64,
    pub seq: u64,
    /// The proposal that became complete after the step was decided.
    pub proposal: String,
    pub seen_at_ms: u64,
}

/// One decided step as a node tells others.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepReport {
    pub seq: u64,
    /// The proposal id, or `"void"`.
    pub outcome: String,
    #[serde(default)]
    pub is_final: bool,
}

/// What a node says about its own chain (`GET /fed/v1/council`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerReport {
    pub network_id: String,
    pub established: bool,
    pub epoch: u64,
    pub epoch_start: String,
    /// Its decided steps, in order from step 1.
    #[serde(default)]
    pub decided: Vec<StepReport>,
    /// For the step in progress: the proposal whose notice period is over on that node, if any.
    #[serde(default)]
    pub ripe: Option<String>,
    /// For each decided step that is not final: its count, i.e. how deep the decision is backed
    /// by that node's own pinned peers (step -> count; a step that is missing counts 0).
    #[serde(default)]
    pub counts: BTreeMap<u64, u8>,
}

fn is_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl PeerReport {
    /// Is this an answer a node could have given? (Ids are ids, steps are numbered from 1 in
    /// order, final steps come before fresh ones, and the list is not absurdly long.)
    pub fn is_well_formed(&self) -> bool {
        (self.epoch_start == "definition" || is_id(&self.epoch_start))
            && self.network_id.len() <= 64
            && self.decided.len() <= MAX_REPORT_STEPS
            && self.decided.iter().enumerate().all(|(i, s)| s.seq == i as u64 + 1 && (s.outcome == "void" || is_id(&s.outcome)))
            && self.decided.windows(2).all(|w| w[0].is_final || !w[1].is_final)
            && self.counts.len() <= self.decided.len()
            && self.ripe.as_deref().map(is_id).unwrap_or(true)
    }
}

/// What a node knows from its pinned peers at the moment it advances its chain.
#[derive(Debug, Clone, Default)]
pub struct PeerView {
    /// How many pinned peers the node is configured with (whether or not they answered).
    pub pinned_total: usize,
    /// The answers of the pinned peers that gave one.
    pub reports: Vec<PeerReport>,
    /// The latest moment (this node's clock) at which the node had pulled everything more than
    /// half of its pinned peers had to offer. A node that has not completed such a pull since it
    /// started: 0. Without pinned peers it means nothing.
    pub caught_up_at_ms: u64,
    /// This node does not federate: no record reaches it but through its own door.
    pub solo: bool,
    /// This node's own key (empty: not known, as in offline tools).
    pub own_key: String,
}

impl PeerView {
    /// A view for a node that does not federate: it decides by itself.
    pub fn alone(now_ms: u64) -> Self {
        PeerView { caught_up_at_ms: now_ms, solo: true, ..PeerView::default() }
    }

    /// The pinned peers that are established and in the same epoch as `c`.
    fn on_same_epoch<'a>(&'a self, c: &'a ChainState) -> impl Iterator<Item = &'a PeerReport> + 'a {
        self.reports.iter().filter(move |r| {
            r.established && r.network_id == c.network_id && r.epoch == c.epoch && r.epoch_start == c.epoch_start
        })
    }

    /// How many pinned peers report which outcome for step `seq`: outcome -> (all, of them final).
    fn tally(&self, c: &ChainState, seq: u64) -> BTreeMap<String, (usize, usize)> {
        let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        if seq == 0 {
            return counts;
        }
        for r in self.on_same_epoch(c) {
            if let Some(step) = r.decided.get(seq as usize - 1).filter(|s| s.seq == seq) {
                let e = counts.entry(step.outcome.clone()).or_default();
                e.0 += 1;
                e.1 += usize::from(step.is_final);
            }
        }
        counts
    }

    /// The outcome more than half of ALL pinned peers report for a step (decided, fresh or
    /// final), and whether more than half of all pinned peers call it final.
    fn majority_outcome(&self, c: &ChainState, seq: u64) -> Option<(String, bool)> {
        self.tally(c, seq)
            .into_iter()
            .find(|(_, (n, _))| 2 * n > self.pinned_total)
            .map(|(key, (_, finals))| (key, 2 * finals > self.pinned_total))
    }

    /// The outcome more than half of ALL pinned peers report for a step as FINAL.
    fn final_majority(&self, c: &ChainState, seq: u64) -> Option<String> {
        self.tally(c, seq).into_iter().find(|(_, (_, finals))| 2 * finals > self.pinned_total).map(|(key, _)| key)
    }

    /// The count of this node's decision `own` for step `seq`: the highest number n for which
    /// more than half of ALL pinned peers back the decision, each with a count of at least
    /// n - 1. A void is backed by a peer that reports void for the step; a settled decision by
    /// a peer that reports the step as decided, whatever the outcome (if enough of them say
    /// void, the decision changes; that is another rule). What a peer reports as final counts
    /// as any number, and so does a void for a settled decision. Capped at [`FINAL_COUNT`].
    ///
    /// Nodes that back each other raise each other's count by one with every round of answers;
    /// a node that hangs on a peer whose own decision nobody backs stays one above that peer.
    fn backing(&self, c: &ChainState, seq: u64, own: &str) -> u8 {
        if seq == 0 || self.pinned_total == 0 {
            return 0;
        }
        let mut levels: Vec<u8> = self
            .on_same_epoch(c)
            .filter_map(|r| r.decided.get(seq as usize - 1).filter(|s| s.seq == seq).map(|s| (r, s)))
            .filter(|(_, s)| own != "void" || s.outcome == "void")
            .map(|(r, s)| {
                if s.is_final || (own != "void" && s.outcome == "void") {
                    u8::MAX
                } else {
                    r.counts.get(&seq).copied().unwrap_or(0)
                }
            })
            .collect();
        let needed = self.pinned_total / 2 + 1;
        if levels.len() < needed {
            return 0;
        }
        levels.sort_unstable_by(|a, b| b.cmp(a));
        levels[needed - 1].saturating_add(1).min(FINAL_COUNT)
    }

    /// How many pinned peers report `outcome` for step `seq`.
    fn reporting(&self, c: &ChainState, seq: u64, outcome: &str) -> usize {
        self.tally(c, seq).get(outcome).map(|t| t.0).unwrap_or(0)
    }

    /// Do more than half of ALL pinned peers vouch that step `seq` is the current one: they
    /// report it as their step in progress, or as decided but not yet final?
    fn vouches(&self, c: &ChainState, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        let n = self
            .on_same_epoch(c)
            .filter(|r| match r.decided.get(seq as usize - 1) {
                Some(step) => !step.is_final,
                None => r.decided.len() as u64 + 1 == seq,
            })
            .count();
        2 * n > self.pinned_total
    }

    /// Pinned peers on which `proposal` is ripe or settled for step `seq`.
    fn ripe_or_settled(&self, c: &ChainState, seq: u64, proposal: &str) -> usize {
        if seq == 0 {
            return 0;
        }
        self.on_same_epoch(c)
            .filter(|r| match r.decided.get(seq as usize - 1) {
                Some(step) => step.outcome == proposal,
                None => r.decided.len() as u64 + 1 == seq && r.ripe.as_deref() == Some(proposal),
            })
            .count()
    }
}

/// How a node's chain compares with its pinned peers'.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Agreement {
    /// Pinned peers configured.
    pub pinned: usize,
    /// Of them: gave an answer lately.
    pub answered: usize,
    /// Of those: established, in the same epoch, and no step that both decided differs.
    pub agree: usize,
    /// Of those: established, in the same epoch, and a step that both decided differs (final or
    /// not: a difference that lasts longer than the grace period needs looking at).
    pub differ: usize,
    /// Of those: established, in another epoch (ahead or behind).
    pub elsewhere: usize,
}

/// A node's own memory of the anchor list: persisted in a file of its own, not in the database.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChainState {
    /// Empty: not bound to a network yet (the file `init` writes for a network's creator).
    pub network_id: String,
    /// False for a node that was not there for the steps of this epoch and has not yet taken
    /// them from its pinned peers. Such a node applies no anchor list.
    pub established: bool,
    pub epoch: u64,
    pub epoch_start: String,
    pub epoch_signers: Vec<String>,
    /// The list the epoch started with.
    pub base: Vec<String>,
    /// Decided steps, in order from step 1. Final steps come first.
    pub decided: Vec<DecidedStep>,
    /// When the step in progress came into progress on this node.
    pub step_started_at_ms: u64,
    /// Complete proposals for the step in progress -> when this node first saw them complete
    /// (never earlier than `step_started_at_ms`).
    pub pending: BTreeMap<String, u64>,
    /// What the node noted about each step whose decision is not final yet.
    pub notes: BTreeMap<u64, StepNote>,
    /// The count of each decided step that is not final (how deep its pinned peers back it).
    pub counts: BTreeMap<u64, u8>,
    pub alarms: Vec<Alarm>,
    /// Set in the file `init --new-network` writes: the founding fingerprint (genesis keys and
    /// starting anchor nodes) of the network this node created. Empty on every other node.
    pub creator_of: String,
}

/// What the rest of the node needs to know: the list that applies, and how it came about.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Council {
    /// The anchor nodes in force (empty while the node is not established).
    pub anchors: BTreeSet<String>,
    /// The number of the genesis appointment the list goes back to (0: the definition's list).
    pub epoch: u64,
    /// Steps of this epoch that are decided for good.
    pub steps: u64,
    /// The genesis keys that signed the appointment the epoch started from.
    pub signers: BTreeSet<String>,
    pub established: bool,
}

/// The list as a pure function of the records: what a network without notice period applies.
pub fn resolve(rules: &CouncilRules, records: &[Record]) -> Council {
    let rules = CouncilRules { notice_secs: 0, ..rules.clone() };
    let mut chain = ChainState::new(&rules, true, 0);
    chain.advance(&rules, records, 0, &PeerView::alone(0));
    chain.council()
}

/// Which `council.appoint` records a pass needs ([`ChainStore::advance`] asks for exactly these).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wanted {
    /// Every genesis appointment (`seq = 0`) signed by one of these.
    pub genesis_keys: Vec<String>,
    /// Signatures for steps of this epoch ...
    pub epoch: u64,
    /// ... from this step on ...
    pub from_seq: u64,
    /// ... by these keys.
    pub members: BTreeSet<String>,
    /// And, to see whether a second proposal for a step that is final has become complete: every
    /// signature for exactly these proposals.
    pub old: Vec<OldProposal>,
}

/// A proposal for a step that is final on this node, for which a signature has just arrived.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OldProposal {
    pub seq: u64,
    pub anchors: Vec<String>,
    /// The list that was in force at that step: only these keys' signatures count.
    pub signers: Vec<String>,
}

impl ChainState {
    /// The chain of a node that starts from nothing.
    /// `established`: true for a node that is there from now on (the creator of a network; always
    /// in a network without notice period, or one that names nobody); a node that joins an
    /// existing network starts as not established.
    pub fn new(rules: &CouncilRules, established: bool, now_ms: u64) -> Self {
        let start = epoch_start(rules, &[]);
        let established = established || rules.immediate() || rules.names_nobody();
        ChainState {
            network_id: rules.network_id.clone(),
            established,
            epoch: start.epoch,
            epoch_start: start.id,
            epoch_signers: Vec::new(),
            base: start.list,
            decided: Vec::new(),
            step_started_at_ms: now_ms,
            pending: BTreeMap::new(),
            notes: BTreeMap::new(),
            counts: BTreeMap::new(),
            alarms: Vec::new(),
            creator_of: String::new(),
        }
    }

    /// What `init --new-network` writes for the creator of a network: established under a
    /// definition with this founding fingerprint
    /// ([`crate::network::NetworkParams::definition_id`]), and under no other.
    pub fn of_a_creator(definition: &str) -> Self {
        ChainState { established: true, creator_of: definition.to_string(), ..ChainState::default() }
    }

    /// May this node decide by itself? Only when nobody else could have a say: it has no pinned
    /// peers, and either it does not federate or the list its step in progress is measured
    /// against is its own key and nothing else.
    pub fn on_its_own(&self, view: &PeerView) -> bool {
        view.pinned_total == 0
            && (view.solo || (!view.own_key.is_empty() && self.tip_list().as_slice() == std::slice::from_ref(&view.own_key)))
    }

    /// Is this something a node could have written? (Checked when a chain is read from a file.)
    pub fn check(&self) -> Result<()> {
        for (i, s) in self.decided.iter().enumerate() {
            if s.seq != i as u64 + 1 {
                bail!("step {} is in the place of step {}", s.seq, i + 1);
            }
        }
        if self.decided.windows(2).any(|w| !w[0].is_final && w[1].is_final) {
            bail!("a final step follows one that is not final");
        }
        Ok(())
    }

    /// The list after the first `steps` decided steps.
    fn list_after(&self, steps: usize) -> Vec<String> {
        let mut list = &self.base;
        for s in self.decided.iter().take(steps) {
            if let Outcome::Settled { anchors, .. } = &s.outcome {
                list = anchors;
            }
        }
        list.clone()
    }

    /// The list the step in progress is measured against (fresh decisions included).
    pub fn tip_list(&self) -> Vec<String> {
        self.list_after(self.decided.len())
    }

    /// Number of the step in progress.
    pub fn step_in_progress(&self) -> u64 {
        self.decided.len() as u64 + 1
    }

    /// How many steps are decided for good.
    pub fn final_steps(&self) -> usize {
        self.decided.iter().take_while(|s| s.is_final).count()
    }

    /// The list that applies: nothing while not established; a fresh decision not yet.
    pub fn applied_list(&self) -> Vec<String> {
        if self.established {
            self.list_after(self.final_steps())
        } else {
            Vec::new()
        }
    }

    pub fn council(&self) -> Council {
        Council {
            anchors: self.applied_list().into_iter().collect(),
            epoch: self.epoch,
            steps: self.final_steps() as u64,
            signers: self.epoch_signers.iter().cloned().collect(),
            established: self.established,
        }
    }

    /// The proposal of the step in progress whose notice period is over on this node.
    pub fn ripe(&self, rules: &CouncilRules, now_ms: u64) -> Option<String> {
        if !self.established || self.pending.len() != 1 {
            return None;
        }
        let (id, first) = self.pending.iter().next()?;
        (now_ms.saturating_sub(*first) >= rules.notice_ms()).then(|| id.clone())
    }

    pub fn report(&self, rules: &CouncilRules, now_ms: u64) -> PeerReport {
        let finals = self.final_steps();
        PeerReport {
            network_id: self.network_id.clone(),
            established: self.established,
            epoch: self.epoch,
            epoch_start: self.epoch_start.clone(),
            decided: if self.established {
                self.decided
                    .iter()
                    .enumerate()
                    .map(|(i, s)| StepReport { seq: s.seq, outcome: s.outcome.key().to_string(), is_final: i < finals })
                    .collect()
            } else {
                Vec::new()
            },
            ripe: self.ripe(rules, now_ms),
            counts: if self.established {
                self.decided
                    .iter()
                    .skip(finals)
                    .filter_map(|s| self.counts.get(&s.seq).filter(|n| **n > 0).map(|n| (s.seq, *n)))
                    .collect()
            } else {
                BTreeMap::new()
            },
        }
    }

    /// A fingerprint of the list that applies and of how it came about: whether the node is
    /// established, the epoch, and every step that is final. Two nodes with the same fingerprint
    /// apply the same list.
    pub fn digest(&self) -> String {
        let mut h = Sha256::new();
        h.update(
            format!("{}\n{}\n{}\n{}\n", self.network_id, self.epoch, self.epoch_start, u8::from(self.established))
                .as_bytes(),
        );
        for s in self.decided.iter().take(self.final_steps()) {
            h.update(format!("{}:{}\n", s.seq, s.outcome.key()).as_bytes());
        }
        hex::encode(h.finalize())
    }

    /// How this chain compares with what the pinned peers report.
    pub fn agreement(&self, view: &PeerView) -> Agreement {
        let mut a = Agreement { pinned: view.pinned_total, answered: view.reports.len(), ..Agreement::default() };
        for r in &view.reports {
            if !r.established || r.network_id != self.network_id {
                continue;
            }
            if r.epoch != self.epoch || r.epoch_start != self.epoch_start {
                a.elsewhere += 1;
                continue;
            }
            let same = self.decided.iter().zip(r.decided.iter()).all(|(mine, theirs)| mine.outcome.key() == theirs.outcome);
            if same {
                a.agree += 1;
            } else {
                a.differ += 1;
            }
        }
        a
    }

    /// Decide the step in progress. A step is never final before the steps in front of it.
    fn decide(&mut self, outcome: Outcome, now_ms: u64, is_final: bool) {
        let seq = self.step_in_progress();
        let is_final = is_final && self.final_steps() == self.decided.len();
        let note = StepNote { seen: std::mem::take(&mut self.pending) };
        if !is_final {
            self.notes.insert(seq, note);
        }
        self.decided.push(DecidedStep { seq, outcome, decided_at_ms: now_ms, is_final });
        self.step_started_at_ms = now_ms;
    }

    /// Note the complete proposals of the step in progress that are new to this node.
    fn note_complete(&mut self, complete: &[Proposal], now_ms: u64) {
        for p in complete {
            if !self.pending.contains_key(&p.id) {
                self.pending.insert(p.id.clone(), now_ms.max(self.step_started_at_ms));
            }
        }
    }

    /// Bring the chain up to date with the records held, the clock and what the pinned peers say.
    /// `records`: what [`Self::wanted`] names (more does not hurt). Says whether the list that
    /// applies changed, and what the node is waiting for, if anything.
    pub fn advance(&mut self, rules: &CouncilRules, records: &[Record], now_ms: u64, view: &PeerView) -> Advance {
        let before = self.council();
        let idx = Index::new(rules, records);
        let mut waiting = None;

        // 1. The genesis keys: always, at once, on a node that is established. The chain never
        //    goes back to an earlier start (a node whose database was rebuilt holds no records
        //    for a while). An appointment does not make a node established: a node cannot tell
        //    an appointment made a minute ago from one made a year ago.
        let start = epoch_start(rules, records);
        let newer = start.epoch > self.epoch
            || (start.epoch == self.epoch && start.id != self.epoch_start && start.list < self.base);
        if newer {
            self.epoch = start.epoch;
            self.epoch_start = start.id.clone();
            self.base = start.list.clone();
            self.decided.clear();
            self.pending.clear();
            self.notes.clear();
            self.counts.clear();
            self.step_started_at_ms = now_ms;
            self.alarms.clear();
        }
        if start.epoch == self.epoch && start.id == self.epoch_start {
            self.epoch_signers = start.signers.into_iter().collect();
        }

        if rules.immediate() || rules.names_nobody() {
            self.established = true;
            self.recompute_without_notice(&idx, now_ms);
        } else {
            self.settle_what_is_not_final(rules, &idx, now_ms, view);
            waiting = self.take_steps(rules, &idx, now_ms, view);
            self.raise_alarms(&idx, now_ms);
        }
        Advance { changed: before != self.council(), waiting }
    }

    /// No notice period: every step from the records alone.
    fn recompute_without_notice(&mut self, idx: &Index, now_ms: u64) {
        let mut decided: Vec<DecidedStep> = Vec::new();
        let mut list = self.base.clone();
        loop {
            let seq = decided.len() as u64 + 1;
            let complete = idx.complete(self.epoch, seq, &list);
            let outcome = match complete.as_slice() {
                [] => break,
                [only] => Outcome::settled(only),
                _ => Outcome::Void,
            };
            if let Outcome::Settled { anchors, .. } = &outcome {
                list = anchors.clone();
            }
            let decided_at_ms = self
                .decided
                .get(decided.len())
                .filter(|d| d.outcome == outcome)
                .map(|d| d.decided_at_ms)
                .unwrap_or(now_ms);
            decided.push(DecidedStep { seq, outcome, decided_at_ms, is_final: true });
        }
        self.decided = decided;
        self.pending.clear();
        self.notes.clear();
        self.counts.clear();
    }

    /// Decisions that are not final yet (ANCHORS.md 3.4 d). A node with pinned peers:
    ///
    /// 1. takes an outcome that more than half of ALL its pinned peers call final (its own
    ///    outcome: it is final here too; another one: it takes that, final);
    /// 2. changes "settled" to "void" when at least half of them report void (void wins among
    ///    decisions that are not final, also in an even division; a settled list wins only once
    ///    it is final on more than half of them);
    /// 3. otherwise makes a decision final when it is backed deep enough by them
    ///    ([`PeerView::backing`]: count [`FINAL_COUNT`]), a settled one not before it has stood
    ///    for the grace period. A decision the pinned peers do not back stays open: a void
    ///    changes nothing, a settled list that is not final is not applied, and (1) can still
    ///    put either right.
    ///
    /// Always only as far as the records this node holds bear the outcome out, and never a step
    /// before the steps in front of it. A node without pinned peers has nobody to ask: its void
    /// is final at once, its settled list after the grace period.
    fn settle_what_is_not_final(&mut self, rules: &CouncilRules, idx: &Index, now_ms: u64, view: &PeerView) {
        let grace = rules.grace_ms();
        let mut i = self.final_steps();
        let mut all_final_so_far = true;
        while i < self.decided.len() {
            let seq = self.decided[i].seq;
            if view.pinned_total > 0 {
                let own = self.decided[i].outcome.key().to_string();
                let complete = idx.complete(self.epoch, seq, &self.list_after(i));
                let noted_two = self.notes.get(&seq).map(|n| n.seen.len() >= 2).unwrap_or(false);
                let void_possible = own == "void" || complete.len() >= 2 || noted_two;
                let mut change: Option<(Outcome, bool)> = None;
                if let Some(key) = view.final_majority(self, seq).filter(|key| *key != own) {
                    if key == "void" {
                        if void_possible {
                            change = Some((Outcome::Void, true));
                        }
                    } else if let Some(p) = complete.iter().find(|p| p.id == key) {
                        change = Some((Outcome::settled(p), true));
                    }
                }
                if change.is_none()
                    && own != "void"
                    && void_possible
                    && 2 * view.reporting(self, seq, "void") >= view.pinned_total
                {
                    change = Some((Outcome::Void, false));
                }
                if let Some((outcome, is_final)) = change {
                    // Whatever was decided after it was measured against another list.
                    self.decided.truncate(i);
                    self.notes.retain(|s, _| *s <= seq);
                    self.counts.retain(|s, _| *s < seq);
                    self.pending.clear();
                    self.step_started_at_ms = now_ms;
                    let is_final = is_final && all_final_so_far;
                    self.decided.push(DecidedStep { seq, outcome, decided_at_ms: now_ms, is_final });
                }
            }
            if !self.decided[i].is_final {
                let d = &self.decided[i];
                let key = d.outcome.key().to_string();
                let stood = now_ms.saturating_sub(d.decided_at_ms) >= grace;
                let count = view.backing(self, seq, &key);
                let same_final = view.pinned_total > 0 && view.final_majority(self, seq).as_deref() == Some(key.as_str());
                let now_final = all_final_so_far
                    && match (&d.outcome, view.pinned_total) {
                        (Outcome::Settled { .. }, 0) => stood,
                        (Outcome::Void, 0) => true,
                        (Outcome::Settled { .. }, _) => same_final || (count >= FINAL_COUNT && stood),
                        (Outcome::Void, _) => count >= FINAL_COUNT,
                    };
                if now_final {
                    self.decided[i].is_final = true;
                } else if count > 0 {
                    self.counts.insert(seq, count);
                } else {
                    self.counts.remove(&seq);
                }
            }
            if self.decided[i].is_final {
                self.notes.remove(&seq);
                self.counts.remove(&seq);
            } else {
                all_final_so_far = false;
            }
            i += 1;
        }
    }

    /// The step in progress (several, when catching up; ANCHORS.md 3.4 a to c). Returns what
    /// the node waits for.
    fn take_steps(&mut self, rules: &CouncilRules, idx: &Index, now_ms: u64, view: &PeerView) -> Option<String> {
        for _ in 0..MAX_STEPS_PER_PASS {
            let seq = self.step_in_progress();
            let complete = idx.complete(self.epoch, seq, &self.tip_list());
            if self.established {
                // The notice period of a proposal starts when this node first sees it complete
                // for the step in progress, whenever the signatures were made.
                self.note_complete(&complete, now_ms);
            }
            // Two complete proposals for this step, whether or not the records are (still) here.
            let contested = |c: &Self| complete.len() >= 2 || c.pending.len() >= 2;

            if view.pinned_total == 0 {
                if !self.established {
                    return Some(
                        "not established: this node does not know how the anchor list came about and has no pinned peers to ask (`bsb-mesh council adopt --from URL`)"
                            .to_string(),
                    );
                }
                if !self.on_its_own(view) {
                    // Peers nobody chose cannot tell this node what the network holds, and it
                    // cannot know by itself: it does not guess.
                    return Some(
                        "this node has no pinned peers and is not the only anchor node: it does not follow changes of the anchor list. Give it pinned peers (`[federation] pinned_peers`), or take the history from a node by hand (`bsb-mesh council adopt --from URL`)"
                            .to_string(),
                    );
                }
                // On its own: the records it holds and its own clock. (A settled list takes
                // effect after the grace period here too.)
                if contested(self) {
                    self.decide(Outcome::Void, now_ms, true);
                    continue;
                }
                let Some(only) = complete.first() else { return None };
                let first = *self.pending.get(&only.id).unwrap_or(&now_ms);
                if now_ms < first.saturating_add(rules.notice_ms()) {
                    return None;
                }
                self.decide(Outcome::settled(only), now_ms, false);
                continue;
            }

            // (a) A step more than half of the pinned peers already decided: take it from them,
            //     if the records this node holds bear it out.
            if let Some((key, majority_final)) = view.majority_outcome(self, seq) {
                let borne_out = if key == "void" {
                    contested(self).then_some(Outcome::Void)
                } else {
                    complete.iter().find(|p| p.id == key).map(Outcome::settled)
                };
                let Some(outcome) = borne_out else {
                    return Some(format!(
                        "step {seq}: more than half of the pinned peers decided it; the records are still on their way"
                    ));
                };
                self.decide(outcome, now_ms, majority_final);
                continue;
            }

            if !self.established {
                // Established once more than half of the pinned peers say this is the step the
                // network is at.
                if !view.vouches(self, seq) {
                    return Some(format!(
                        "not established: fewer than half of the {} pinned peers confirm step {seq} as the step in progress",
                        view.pinned_total
                    ));
                }
                self.established = true;
                self.note_complete(&complete, now_ms);
            }

            // (b) Void, if more than half of the pinned peers say that this is the step the
            //     network is at. Not final: it changes nothing, and if it is wrong the pinned
            //     peers put it right.
            if contested(self) {
                if !view.vouches(self, seq) {
                    return Some(format!(
                        "step {seq}: two complete proposals; waiting for more than half of the {} pinned peers to confirm that this is the step in progress",
                        view.pinned_total
                    ));
                }
                self.decide(Outcome::Void, now_ms, false);
                continue;
            }

            // (c) Settled: this node's notice period is over, it has heard from its pinned
            //     peers since, and the proposal is ripe or settled on more than half of
            //     (them and itself).
            let Some(only) = complete.first() else { return None };
            let first = *self.pending.get(&only.id).unwrap_or(&now_ms);
            let ripe_at = first.saturating_add(rules.notice_ms());
            if now_ms < ripe_at {
                return None;
            }
            // (A pull that BEGAN after the notice period was over: the store notes when a pull
            // that reached everything began.)
            if view.caught_up_at_ms < ripe_at {
                return Some(format!(
                    "step {seq}: the notice period is over; waiting to pull from more than half of the pinned peers once more"
                ));
            }
            if 2 * (view.ripe_or_settled(self, seq, &only.id) + 1) <= view.pinned_total + 1 {
                return Some(format!(
                    "step {seq}: the notice period is over here; waiting for it to be over on more than half of the pinned peers"
                ));
            }
            self.decide(Outcome::settled(only), now_ms, false);
        }
        None
    }

    /// Complete proposals for steps that are over: ignored, and worth knowing about.
    fn raise_alarms(&mut self, idx: &Index, now_ms: u64) {
        for i in 0..self.final_steps() {
            if self.alarms.len() >= MAX_ALARMS {
                return;
            }
            let step = &self.decided[i];
            let Outcome::Settled { proposal, .. } = &step.outcome else { continue };
            let (seq, settled) = (step.seq, proposal.clone());
            for p in idx.complete(self.epoch, seq, &self.list_after(i)) {
                let known = self.alarms.iter().filter(|a| a.epoch == self.epoch && a.seq == seq).count();
                if p.id != settled
                    && known < MAX_ALARMS_PER_STEP
                    && self.alarms.len() < MAX_ALARMS
                    && !self.alarms.iter().any(|a| a.epoch == self.epoch && a.seq == seq && a.proposal == p.id)
                {
                    self.alarms.push(Alarm { epoch: self.epoch, seq, proposal: p.id, seen_at_ms: now_ms });
                }
            }
        }
    }

    /// The members of every list the epoch has passed through.
    pub fn member_keys(&self) -> BTreeSet<String> {
        let mut keys: BTreeSet<String> = self.base.iter().cloned().collect();
        for s in &self.decided {
            if let Outcome::Settled { anchors, .. } = &s.outcome {
                keys.extend(anchors.iter().cloned());
            }
        }
        keys
    }

    /// The keys whose signatures can still decide something: the members of the list in force
    /// and of every list a fresh decision would bring.
    fn active_keys(&self, from: usize) -> BTreeSet<String> {
        let mut keys: BTreeSet<String> = self.list_after(from).into_iter().collect();
        for s in self.decided.iter().skip(from) {
            if let Outcome::Settled { anchors, .. } = &s.outcome {
                keys.extend(anchors.iter().cloned());
            }
        }
        keys
    }

    /// The records the next pass needs (without the decided steps to re-check, which the store
    /// adds).
    pub fn wanted(&self, rules: &CouncilRules) -> Wanted {
        // Without notice period every step is worked out again from the records.
        let from = if rules.immediate() || rules.names_nobody() { 0 } else { self.final_steps() };
        Wanted {
            genesis_keys: rules.genesis_keys.clone(),
            epoch: self.epoch,
            from_seq: from as u64 + 1,
            members: self.active_keys(from),
            old: Vec::new(),
        }
    }

    /// The operator's word that nothing has been decided in the current epoch (the creator of a
    /// network; the first node of an epoch in which nothing has happened yet).
    pub fn establish(&mut self) {
        self.established = true;
    }

    /// Take the steps one named node reports as FINAL, in order. All of them, or nothing: if
    /// the records this node holds do not bear one of them out, it is an error and nothing
    /// changes. Replaces what this node had decided itself. Returns how many steps were taken.
    pub fn adopt(&mut self, rules: &CouncilRules, records: &[Record], report: &PeerReport, now_ms: u64) -> Result<usize> {
        Ok(self.adopt_from(rules, records, report, now_ms)?.taken)
    }

    /// [`Self::adopt`], and what was left out.
    pub fn adopt_from(
        &mut self,
        rules: &CouncilRules,
        records: &[Record],
        report: &PeerReport,
        now_ms: u64,
    ) -> Result<Adoption> {
        if rules.immediate() {
            bail!("this network has no notice period: its anchor list follows from the records alone");
        }
        if !report.is_well_formed() {
            bail!("that node's answer is not a well-formed report");
        }
        if report.network_id != rules.network_id {
            bail!("that node is on another network ({})", short(&report.network_id));
        }
        if !report.established {
            bail!("that node is not established itself");
        }
        let start = epoch_start(rules, records);
        if (start.epoch, start.id.as_str()) != (report.epoch, report.epoch_start.as_str()) {
            bail!(
                "that node is in epoch {} ({}), the records this node holds give epoch {} ({}): let this node finish pulling records first",
                report.epoch,
                short(&report.epoch_start),
                start.epoch,
                short(&start.id),
            );
        }
        let idx = Index::new(rules, records);
        let mut chain = ChainState::new(rules, true, now_ms);
        chain.epoch = start.epoch;
        chain.epoch_start = start.id;
        chain.base = start.list;
        chain.epoch_signers = start.signers.into_iter().collect();
        let mut stopped = None;
        for step in &report.decided {
            let seq = chain.step_in_progress();
            if !step.is_final {
                stopped = Some(format!("step {seq} is decided on that node but not final yet"));
                break;
            }
            let complete = idx.complete(chain.epoch, seq, &chain.tip_list());
            let outcome = if step.outcome == "void" {
                (complete.len() >= 2).then_some(Outcome::Void)
            } else {
                complete.iter().find(|p| p.id == step.outcome).map(Outcome::settled)
            };
            let Some(outcome) = outcome else {
                // Half a history would leave this node established on a list the network left
                // long ago: nothing is taken.
                bail!(
                    "step {seq}: the records this node holds do not bear out what that node says ({}). Nothing was changed. Let this node finish pulling records (it does so while it runs) and run the command again",
                    short(&step.outcome)
                );
            };
            chain.decide(outcome, now_ms, true);
        }
        // Steps that were final here and are not the same there.
        let replaced: Vec<u64> = if (self.epoch, &self.epoch_start) == (chain.epoch, &chain.epoch_start) {
            self.decided
                .iter()
                .take(self.final_steps())
                .filter(|s| chain.decided.get(s.seq as usize - 1).map(|t| t.outcome.key()) != Some(s.outcome.key()))
                .map(|s| s.seq)
                .collect()
        } else {
            Vec::new()
        };
        let same_epoch = (self.epoch, &self.epoch_start) == (chain.epoch, &chain.epoch_start);
        if same_epoch {
            chain.alarms = std::mem::take(&mut self.alarms);
            // The step in progress is the one it was: its proposals keep the time they were
            // first seen here.
            if self.established && self.step_in_progress() == chain.step_in_progress() && self.tip_list() == chain.tip_list() {
                chain.pending = std::mem::take(&mut self.pending);
                chain.step_started_at_ms = self.step_started_at_ms;
            }
        }
        chain.creator_of = std::mem::take(&mut self.creator_of);
        let taken = chain.decided.len();
        *self = chain;
        Ok(Adoption { taken, reported: report.decided.len(), stopped, replaced })
    }

    /// Take a chain written by `council export`: the operator's word that it is right. Only its
    /// final steps are taken.
    pub fn import(&mut self, rules: &CouncilRules, mut other: ChainState, now_ms: u64) -> Result<()> {
        if other.network_id != rules.network_id {
            bail!("that chain is for another network ({})", short(&other.network_id));
        }
        other.check()?;
        let finals = other.final_steps();
        other.decided.truncate(finals);
        other.established = true;
        other.pending.clear();
        other.notes.clear();
        other.step_started_at_ms = now_ms;
        if (self.epoch, &self.epoch_start) == (other.epoch, &other.epoch_start) {
            // What this node saw itself stays: its alarms, and the proposals of the step in
            // progress if that step is the same.
            for a in std::mem::take(&mut self.alarms) {
                if other.alarms.len() < MAX_ALARMS && !other.alarms.contains(&a) {
                    other.alarms.push(a);
                }
            }
            if self.established && self.step_in_progress() == other.step_in_progress() && self.tip_list() == other.tip_list() {
                other.pending = std::mem::take(&mut self.pending);
                other.step_started_at_ms = self.step_started_at_ms;
            }
        }
        other.creator_of = std::mem::take(&mut self.creator_of);
        *self = other;
        Ok(())
    }
}

/// What [`ChainState::adopt_from`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Adoption {
    /// Steps taken.
    pub taken: usize,
    /// Steps the other node reported as decided.
    pub reported: usize,
    /// Why it stopped before the end of the report, if it did.
    pub stopped: Option<String>,
    /// Steps that were final on this node with another outcome (or are no longer decided).
    pub replaced: Vec<u64>,
}

/// What [`ChainState::advance`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Advance {
    /// The list that applies (or whether one applies at all) changed.
    pub changed: bool,
    /// Why nothing more is decided, when that is worth telling the operator.
    pub waiting: Option<String>,
}

/// What a node has heard from its peers lately.
#[derive(Debug, Default)]
struct PeerNotes {
    /// The pinned peers of the config.
    pinned: Vec<String>,
    /// Peer URLs that turned out to be this node itself.
    own: BTreeSet<String>,
    /// This node does not federate.
    solo: bool,
    /// This node's own key.
    own_key: String,
    /// url -> (its answer, when).
    reports: HashMap<String, (PeerReport, u64)>,
    /// url -> when a pull last reached everything that peer had (in this process).
    caught_up: HashMap<String, u64>,
}

fn norm_url(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

impl PeerNotes {
    fn pinned(&self) -> impl Iterator<Item = &String> {
        self.pinned.iter().filter(|u| !self.own.contains(*u))
    }

    fn view(&self, now_ms: u64) -> PeerView {
        let pinned: Vec<&String> = self.pinned().collect();
        let reports = pinned
            .iter()
            .filter_map(|u| self.reports.get(*u))
            .filter(|(_, at)| now_ms.saturating_sub(*at) <= REPORT_MAX_AGE_MS)
            .map(|(r, _)| r.clone())
            .collect();
        let caught_up_at_ms = if !pinned.is_empty() {
            // The moment by which more than half of them had been pulled dry.
            let mut times: Vec<u64> = pinned.iter().map(|u| self.caught_up.get(*u).copied().unwrap_or(0)).collect();
            times.sort_unstable_by(|a, b| b.cmp(a));
            times[pinned.len() / 2]
        } else {
            0
        };
        PeerView { pinned_total: pinned.len(), reports, caught_up_at_ms, solo: self.solo, own_key: self.own_key.clone() }
    }
}

struct StoreInner {
    chain: ChainState,
    /// The file's text as this process last read or wrote it.
    on_disk: Option<String>,
    /// The chain in memory is ahead of the file (a write failed).
    unsaved: bool,
    peers: PeerNotes,
    /// The founding fingerprint of the definition this node runs under.
    definition: String,
    waiting: Option<String>,
    /// Proposals for steps that are final here for which a signature arrived: to be checked for
    /// completeness at the next pass (step, list).
    recheck: BTreeSet<(u64, Vec<String>)>,
    /// The chain as the first pass since [`ChainStore::mark`] found it (read from the file,
    /// before it was advanced).
    rollback: Option<ChainState>,
}

/// A node's chain, where it is kept, and what its peers said. Shared by the writer (which
/// advances it whenever a record or the clock may have changed something), the federation loop
/// (which brings the peers' answers) and the API.
pub struct ChainStore {
    /// `None`: in memory only (tests, offline tools).
    path: Option<PathBuf>,
    inner: Mutex<StoreInner>,
}

impl std::fmt::Debug for ChainStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainStore").field("path", &self.path).finish()
    }
}

impl Default for ChainStore {
    fn default() -> Self {
        Self::in_memory()
    }
}

/// Run `f` while holding the lock that the node and the `council` commands take around every
/// read-change-write of a chain file.
fn with_file_lock<R>(path: &Path, f: impl FnOnce() -> Result<R>) -> Result<R> {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(PathBuf::from(name))
        .with_context(|| format!("cannot open the lock file of {}", path.display()))?;
    lock.lock().with_context(|| format!("cannot lock {}", path.display()))?;
    let out = f();
    let _ = lock.unlock();
    out
}

impl ChainStore {
    /// A chain that is not written anywhere, for a node that was there from the start and does
    /// not federate (tests, offline tools).
    pub fn in_memory() -> Self {
        ChainStore {
            path: None,
            inner: Mutex::new(StoreInner {
                chain: ChainState { established: true, ..ChainState::default() },
                on_disk: None,
                unsaved: false,
                peers: PeerNotes { solo: true, ..PeerNotes::default() },
                definition: String::new(),
                waiting: None,
                recheck: BTreeSet::new(),
                rollback: None,
            }),
        }
    }

    /// Where a node keeps its chain: next to the database, under the database's name with
    /// `council.json` in place of its extension (`bsb-mesh.db` -> `bsb-mesh.council.json`). Not
    /// `<database file>.something`: whoever rebuilds a database deletes `bsb-mesh.db*`, and the
    /// chain is the one file that must survive that.
    pub fn path_for(db_path: &Path) -> PathBuf {
        db_path.with_extension("council.json")
    }

    /// Open the chain file. A file that cannot be read is an error, never a fresh start: the
    /// chain is the one thing a node cannot work out again by itself.
    pub fn open(path: &Path) -> Result<Self> {
        let (chain, on_disk) = match Self::read(path)? {
            Some((chain, text)) => (chain, Some(text)),
            None => (ChainState::default(), None),
        };
        Ok(ChainStore {
            path: Some(path.to_path_buf()),
            inner: Mutex::new(StoreInner {
                chain,
                on_disk,
                unsaved: false,
                peers: PeerNotes::default(),
                definition: String::new(),
                waiting: None,
                recheck: BTreeSet::new(),
                rollback: None,
            }),
        })
    }

    fn read(path: &Path) -> Result<Option<(ChainState, String)>> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        let chain: ChainState = serde_json::from_str(&text)
            .map_err(anyhow::Error::from)
            .and_then(|c: ChainState| c.check().map(|_| c))
            .with_context(|| {
                format!(
                    "{} is damaged. It is this node's record of how the anchor list came about; restore it \
                     from a backup, or move it away and run `bsb-mesh council adopt`",
                    path.display()
                )
            })?;
        Ok(Some((chain, text)))
    }

    fn write(path: &Path, chain: &ChainState) -> Result<String> {
        let text = serde_json::to_string_pretty(chain)?;
        let mut tmp = path.as_os_str().to_os_string();
        tmp.push(format!(".tmp-{}", std::process::id()));
        let tmp = PathBuf::from(tmp);
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp).with_context(|| format!("cannot write {}", tmp.display()))?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))?;
        Ok(text)
    }

    /// Write a chain file (used by `init`).
    pub fn write_file(path: &Path, chain: &ChainState) -> Result<String> {
        with_file_lock(path, || Self::write(path, chain))
    }

    /// Read a chain file as it is.
    pub fn read_file(path: &Path) -> Result<Option<ChainState>> {
        Ok(Self::read(path)?.map(|(chain, _)| chain))
    }

    /// Read, change and write a chain file in one go (the `council` commands; a running node
    /// picks the change up at its next pass).
    pub fn update_file<R>(path: &Path, f: impl FnOnce(Option<ChainState>) -> Result<(ChainState, R)>) -> Result<R> {
        with_file_lock(path, || {
            let (chain, out) = f(Self::read(path)?.map(|(chain, _)| chain))?;
            Self::write(path, &chain)?;
            Ok(out)
        })
    }

    /// Bring the chain up to date and return the anchor list that applies. `load` returns the
    /// stored `council.appoint` records a [`Wanted`] names.
    pub fn advance<F>(&self, rules: &CouncilRules, now_ms: u64, load: F) -> Result<Council>
    where
        F: FnMut(&Wanted) -> Result<Vec<Record>>,
    {
        match &self.path {
            Some(path) => with_file_lock(path, || self.advance_locked(rules, now_ms, load)),
            None => self.advance_locked(rules, now_ms, load),
        }
    }

    fn advance_locked<F>(&self, rules: &CouncilRules, now_ms: u64, mut load: F) -> Result<Council>
    where
        F: FnMut(&Wanted) -> Result<Vec<Record>>,
    {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let g = &mut *guard;
        // Changed by a `council` command behind this process's back?
        if let Some(path) = &self.path {
            match Self::read(path) {
                Ok(Some((chain, text))) => {
                    if g.on_disk.as_deref() != Some(text.as_str()) {
                        if g.on_disk.is_some() {
                            info!("The anchor list's history was changed on disk (a `council` command): read again");
                        }
                        g.chain = chain;
                        g.on_disk = Some(text);
                        g.unsaved = false;
                    }
                }
                Ok(None) => g.unsaved = g.on_disk.is_some() || g.unsaved,
                Err(e) => {
                    // What this process holds in memory is good; the file is put right from it.
                    error!("{e:#}. This node goes on with the copy it holds in memory and writes the file again.");
                    let mut aside = path.as_os_str().to_os_string();
                    aside.push(".damaged");
                    let _ = std::fs::rename(path, PathBuf::from(aside));
                    g.unsaved = true;
                }
            }
        }
        if g.chain.network_id != rules.network_id {
            // The creator of a network knows that nothing has happened in it yet. Its file says
            // which network it founded (genesis keys and starting anchor nodes; the id itself is
            // not known at `init`: the genesis data are imported later, parameters may still be
            // tuned), and counts for such a network only, and only as long as it holds no
            // decision.
            let creator = self.path.is_none()
                || (g.chain.established
                    && !g.chain.creator_of.is_empty()
                    && g.chain.creator_of == g.definition
                    && g.chain.epoch == 0
                    && g.chain.decided.is_empty());
            if !creator && !g.chain.network_id.is_empty() {
                warn!(
                    "This node's record of the anchor list is for another network ({}); under this \
                     definition it starts again and is not established",
                    short(&g.chain.network_id)
                );
            }
            let creator_of = if creator { std::mem::take(&mut g.chain.creator_of) } else { String::new() };
            g.chain = ChainState::new(rules, creator, now_ms);
            g.chain.creator_of = creator_of;
        }
        let before = g.chain.clone();
        if g.rollback.is_none() {
            g.rollback = Some(before.clone());
        }
        let view = g.peers.view(now_ms);
        let mut wanted = g.chain.wanted(rules);
        // Proposals for steps that are final here and got a signature: are they complete now?
        let finals = g.chain.final_steps() as u64;
        let mut taken = 0;
        while taken < MAX_OLD_CHECKS_PER_PASS {
            let Some((seq, anchors)) = g.recheck.pop_first() else { break };
            taken += 1;
            if seq == 0 || seq > finals {
                continue;
            }
            let signers = g.chain.list_after(seq as usize - 1);
            wanted.old.push(OldProposal { seq, anchors, signers });
        }
        for _ in 0..MAX_LOAD_TURNS {
            let records = load(&wanted)?;
            let out = g.chain.advance(rules, &records, now_ms, &view);
            if out.waiting != g.waiting {
                match &out.waiting {
                    Some(w) => info!("Anchor nodes: {w}"),
                    None => info!("Anchor nodes: no longer waiting"),
                }
            }
            g.waiting = out.waiting;
            // A step that was decided may have brought in members whose earlier signatures count
            // from now on, and a new epoch has steps of its own: look again with those records.
            let next = g.chain.wanted(rules);
            if next.epoch == wanted.epoch && next.members.is_subset(&wanted.members) {
                break;
            }
            if next.epoch != wanted.epoch {
                wanted = next;
            } else {
                wanted.members.extend(next.members);
            }
        }
        let changed = g.chain != before;
        if changed {
            log_changes(rules, &before, &g.chain, now_ms);
        }
        if changed || g.unsaved || (self.path.is_some() && g.on_disk.is_none()) {
            self.write_locked(g);
        }
        Ok(g.chain.council())
    }

    /// Write the chain in memory to its file (the caller holds the file lock).
    fn write_locked(&self, g: &mut StoreInner) {
        if let Some(path) = &self.path {
            match Self::write(path, &g.chain) {
                Ok(text) => {
                    g.on_disk = Some(text);
                    g.unsaved = false;
                }
                Err(e) => {
                    // Tried again at the next pass. Until then a restart would lose it.
                    error!("could not write this node's record of the anchor list: {e:#}");
                    g.unsaved = true;
                }
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StoreInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn chain(&self) -> ChainState {
        self.lock().chain.clone()
    }

    /// Called before a database transaction that may advance the chain. If the transaction is
    /// rolled back, [`Self::rollback`] takes the chain back to where the first pass after this
    /// call found it.
    pub fn mark(&self) {
        self.lock().rollback = None;
    }

    /// The database transaction that advanced the chain was rolled back: the chain goes back
    /// with it, in memory and in its file. What a `council` command wrote to the file meanwhile
    /// stays (the pass read it before it advanced).
    pub fn rollback(&self) {
        let go = |this: &Self| {
            let mut guard = this.lock();
            let g = &mut *guard;
            if let Some(chain) = g.rollback.take() {
                if g.chain != chain {
                    warn!("Anchor nodes: the records a decision rested on were not stored; the decision is taken back");
                    g.chain = chain;
                    g.unsaved = true;
                    this.write_locked(g);
                }
            }
            Ok(())
        };
        let _ = match &self.path {
            Some(path) => with_file_lock(path, || go(self)),
            None => go(self),
        };
    }

    pub fn waiting(&self) -> Option<String> {
        self.lock().waiting.clone()
    }

    pub fn view(&self, now_ms: u64) -> PeerView {
        self.lock().peers.view(now_ms)
    }

    /// How the chain compares with the pinned peers' answers.
    pub fn agreement(&self, now_ms: u64) -> Agreement {
        let g = self.lock();
        g.chain.agreement(&g.peers.view(now_ms))
    }

    /// Does a `council.appoint` record of this author, for this epoch and step and with this
    /// list, call for a pass right now?
    pub fn concerns(&self, rules: &CouncilRules, author: &str, epoch: u64, seq: u64, anchors: &[String]) -> bool {
        if seq == 0 {
            return rules.genesis_keys.iter().any(|k| k == author);
        }
        let mut g = self.lock();
        if rules.immediate() || rules.names_nobody() {
            return g.chain.member_keys().contains(author);
        }
        if epoch != g.chain.epoch {
            // (A step of a later epoch is read when that epoch starts.)
            return false;
        }
        let finals = g.chain.final_steps();
        if seq as usize > finals {
            return g.chain.active_keys(finals).contains(author);
        }
        // A signature for a step that is final here, by a key of that step's list: it changes
        // nothing, but if it completes a second proposal the node must say so. Checked in the
        // same pass, for exactly that proposal.
        if g.chain.list_after(seq as usize - 1).iter().any(|k| k == author) && g.recheck.len() < MAX_OLD_CHECKS_WAITING {
            g.recheck.insert((seq, anchors.to_vec()));
            return true;
        }
        false
    }

    /// The pinned peers of the config. `solo`: this node does not federate.
    pub fn configure_peers(&self, pinned: &[String], solo: bool) {
        let mut g = self.lock();
        g.peers.pinned = pinned.iter().map(|u| norm_url(u)).filter(|u| !u.is_empty()).collect();
        g.peers.pinned.sort();
        g.peers.pinned.dedup();
        g.peers.solo = solo;
    }

    /// This node does not federate (true), or does (false).
    pub fn set_alone(&self, solo: bool) {
        self.lock().peers.solo = solo;
    }

    /// This node's own key, and the founding fingerprint of the definition it runs under.
    pub fn configure_node(&self, own_key: &str, definition: &str) {
        let mut g = self.lock();
        g.peers.own_key = own_key.to_string();
        g.definition = definition.to_string();
    }

    pub fn is_pinned(&self, url: &str) -> bool {
        let url = norm_url(url);
        self.lock().peers.pinned().any(|u| *u == url)
    }

    /// The peer at `url` is this node itself.
    pub fn note_self(&self, url: &str) {
        self.lock().peers.own.insert(norm_url(url));
    }

    /// A pinned peer's answer. One that no node could have given is dropped.
    pub fn note_report(&self, url: &str, report: PeerReport, now_ms: u64) -> bool {
        if !report.is_well_formed() {
            return false;
        }
        self.lock().peers.reports.insert(norm_url(url), (report, now_ms));
        true
    }

    /// A pull from `url` reached everything that peer had.
    pub fn note_caught_up(&self, url: &str, now_ms: u64) {
        self.lock().peers.caught_up.insert(norm_url(url), now_ms);
    }
}

/// Do the records a node holds leave room for its operator's word that nothing has been decided
/// in the current epoch (`council establish`)? Not if they hold a signature of a member of the
/// epoch's first list for any step: the list may have a history then, and a node cannot be told
/// that it has none.
pub fn nothing_signed_in_epoch(rules: &CouncilRules, records: &[Record]) -> bool {
    let start = epoch_start(rules, records);
    !records
        .iter()
        .any(|r| r.seq >= 1 && r.epoch == start.epoch && r.network == rules.network_id && start.list.contains(&r.author))
}

/// The first characters of an id, for people.
pub fn short(id: &str) -> String {
    id.chars().take(12).collect()
}

fn log_changes(rules: &CouncilRules, before: &ChainState, after: &ChainState, now_ms: u64) {
    let same_epoch = (before.epoch, &before.epoch_start) == (after.epoch, &after.epoch_start);
    if !same_epoch && after.epoch > 0 {
        info!(
            "Anchor nodes: appointment no. {} by the genesis key(s) is in force ({} anchor node(s))",
            after.epoch,
            after.base.len()
        );
    }
    if rules.immediate() || rules.names_nobody() {
        return;
    }
    if !before.established && after.established {
        info!("Anchor nodes: this node is established ({} step(s) of epoch {} decided)", after.decided.len(), after.epoch);
    }
    for (id, first) in &after.pending {
        if !before.pending.contains_key(id) || !same_epoch {
            info!(
                "Anchor nodes: a change of the list (step {}, proposal {}) is complete; its notice period ends in {} s unless a second complete proposal turns up",
                after.step_in_progress(),
                short(id),
                first.saturating_add(rules.notice_ms()).saturating_sub(now_ms) / 1000,
            );
        }
    }
    for (i, s) in after.decided.iter().enumerate() {
        let was = before.decided.get(i).filter(|_| same_epoch);
        if was.map(|w| &w.outcome) != Some(&s.outcome) {
            match &s.outcome {
                Outcome::Settled { proposal, anchors } => info!(
                    "Anchor nodes: step {} settled (proposal {}, {} anchor node(s)){}",
                    s.seq,
                    short(proposal),
                    anchors.len(),
                    if s.is_final { "" } else { "; it takes effect once it has stood for the grace period" }
                ),
                Outcome::Void => warn!(
                    "Anchor nodes: step {} is void (two complete proposals met); the list stays as it was",
                    s.seq
                ),
            }
        } else if was.map(|w| w.is_final) == Some(false) && s.is_final {
            info!("Anchor nodes: step {} is final", s.seq);
        }
    }
    for a in &after.alarms {
        if !before.alarms.contains(a) {
            warn!(
                "ALARM: a second complete list change for step {} of epoch {} (proposal {}) arrived after the \
                 step was decided. It is ignored. More than two thirds of that step's anchor keys signed it: \
                 some of them are in the wrong hands.",
                a.seq,
                a.epoch,
                short(&a.proposal)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: u64 = 60_000;
    const DAY: u64 = 86_400_000;
    const HOUR: u64 = 3_600_000;
    const THREE_DAYS: u64 = 3 * 86_400;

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
            network_id: "1".repeat(64),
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
            network: "1".repeat(64),
            epoch,
            seq,
            anchors: keys(anchors),
        }
    }

    fn signed(signers: &str, epoch: u64, seq: u64, anchors: &str) -> Vec<Record> {
        signers.chars().map(|s| rec(s, epoch, seq, anchors)).collect()
    }

    fn pid(epoch: u64, seq: u64, anchors: &str) -> String {
        proposal_id(&"1".repeat(64), epoch, seq, &keys(anchors))
    }

    fn alone(t: u64) -> PeerView {
        PeerView::alone(t)
    }

    /// The view of a node whose pinned peers are the given chains, asked at `at`.
    fn pinned(r: &CouncilRules, chains: &[&ChainState], total: usize, at: u64) -> PeerView {
        PeerView {
            pinned_total: total,
            reports: chains.iter().map(|c| c.report(r, at)).collect(),
            caught_up_at_ms: at,
            ..PeerView::default()
        }
    }

    /// The view of a node of whose `total` pinned peers `answering` answer, with nothing decided:
    /// they say that step 1 is the step in progress.
    fn at_step_one(r: &CouncilRules, answering: usize, total: usize, t: u64) -> PeerView {
        let quiet = ChainState::new(r, true, 0);
        pinned(r, &vec![&quiet; answering], total, t)
    }

    /// The view of a node with `total` pinned peers none of which answers.
    fn silent(total: usize, t: u64) -> PeerView {
        PeerView { pinned_total: total, caught_up_at_ms: t, ..PeerView::default() }
    }

    /// The view of a node that federates, has no pinned peers, and whose key is `own`.
    fn unpinned(own: char, t: u64) -> PeerView {
        PeerView { caught_up_at_ms: t, own_key: key(own), ..PeerView::default() }
    }

    /// A node that is up: a pass every ten minutes from `from` to `to` with the same records.
    fn run(c: &mut ChainState, r: &CouncilRules, records: &[Record], from: u64, to: u64) {
        let mut t = from;
        while t <= to {
            c.advance(r, records, t, &alone(t));
            t += 10 * MIN;
        }
    }

    #[test]
    fn the_genesis_key_starts_an_epoch_and_nobody_else_can() {
        let r = rules("g", "a", 0);
        assert_eq!(epoch_start(&r, &[]).list, keys("a"));
        // An anchor node, a stranger, and the right key for another network: nothing.
        let mut elsewhere = rec('g', 5, 0, "x");
        elsewhere.network = "2".repeat(64);
        let noise = vec![rec('a', 1, 0, "ax"), rec('x', 9, 0, "x"), elsewhere];
        assert_eq!(epoch_start(&r, &noise).epoch, 0);
        // The highest number wins whatever the order; two lists under one number: the first.
        let mut records = vec![rec('g', 1, 0, "b"), rec('g', 3, 0, "d"), rec('g', 2, 0, "c"), rec('g', 3, 0, "e")];
        let s1 = epoch_start(&r, &records);
        records.reverse();
        assert_eq!(s1, epoch_start(&r, &records));
        assert_eq!((s1.epoch, s1.list.clone()), (3, keys("d")));
        // A list comes before a longer one it starts.
        assert_eq!(epoch_start(&r, &[rec('g', 4, 0, "ab"), rec('g', 4, 0, "a")]).list, keys("a"));
        // Several genesis keys: the same number and list from enough of them.
        let mut two = rules("gh", "a", 0);
        two.required = 2;
        assert_eq!(epoch_start(&two, &[rec('g', 1, 0, "b"), rec('h', 1, 0, "c")]).epoch, 0);
        assert_eq!(epoch_start(&two, &[rec('g', 1, 0, "b"), rec('h', 1, 0, "b")]).list, keys("b"));
    }

    #[test]
    fn more_than_two_thirds_of_the_current_list_complete_a_proposal() {
        assert_eq!((1..=9).map(need).collect::<Vec<_>>(), vec![1, 2, 3, 3, 4, 5, 5, 6, 7]);
        let r = rules("g", "abcd", 0);
        let list = keys("abcd");
        // Two of four is not enough; three are; strangers do not count.
        assert!(complete_proposals(&r, &signed("ab", 0, 1, "abcde"), 0, 1, &list).is_empty());
        let mut records = signed("abx", 0, 1, "abcde");
        assert!(complete_proposals(&r, &records, 0, 1, &list).is_empty());
        assert_eq!(proposals(&r, &records, 0, 1, &list)[0].signers.len(), 2);
        records.extend(signed("c", 0, 1, "abcde"));
        let done = complete_proposals(&r, &records, 0, 1, &list);
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].anchors, keys("abcde"));
        // Signatures for another step, another epoch or another list do not add up.
        let mixed = [signed("ab", 0, 1, "abcde"), signed("c", 0, 2, "abcde"), signed("d", 1, 1, "abcde")].concat();
        assert!(complete_proposals(&r, &mixed, 0, 1, &list).is_empty());
    }

    #[test]
    fn without_a_notice_period_the_list_follows_from_the_records_alone() {
        let r = rules("g", "abcd", 0);
        let mut c = ChainState::new(&r, false, 0);
        assert!(c.established);
        let mut records = signed("abc", 0, 1, "abce");
        assert!(c.advance(&r, &records, 10, &alone(10)).changed);
        assert_eq!(c.applied_list(), keys("abce"));
        // The next step is measured against the new list: `d` no longer counts, `e` does.
        records.extend(signed("abd", 0, 2, "abcd"));
        assert!(!c.advance(&r, &records, 20, &alone(20)).changed);
        records.extend(signed("e", 0, 2, "abcd"));
        assert!(c.advance(&r, &records, 30, &alone(30)).changed);
        assert_eq!(c.applied_list(), keys("abcd"));
        assert_eq!(resolve(&r, &records).anchors, keys("abcd").into_iter().collect());
        // A genesis appointment overrides all of it.
        records.push(rec('g', 1, 0, "z"));
        assert!(c.advance(&r, &records, 40, &alone(40)).changed);
        assert_eq!((c.applied_list(), c.epoch, c.decided.len()), (keys("z"), 1, 0));
        // A second complete proposal for a step voids it here, whenever it turns up.
        let contested = [signed("abc", 0, 1, "abce"), signed("abd", 0, 1, "abd")].concat();
        assert_eq!(resolve(&r, &contested).anchors, keys("abcd").into_iter().collect());
        // A definition that names nobody has nothing to wait for either, whatever its notice period.
        let nobody = CouncilRules { genesis_keys: vec![], seeds: vec![], notice_secs: THREE_DAYS, ..r.clone() };
        assert!(ChainState::new(&nobody, false, 5).established);
    }

    #[test]
    fn a_proposal_waits_out_the_notice_period_and_is_final_after() {
        let r = rules("g", "abcd", THREE_DAYS);
        let mut c = ChainState::new(&r, true, 0);
        let mut records = signed("abc", 0, 1, "abce");
        run(&mut c, &r, &[], 0, DAY - 10 * MIN);
        assert!(!c.advance(&r, &records, DAY, &alone(DAY)).changed);
        assert_eq!((c.applied_list(), c.pending.len()), (keys("abcd"), 1));
        assert!(c.ripe(&r, 4 * DAY - 1).is_none() && c.ripe(&r, 4 * DAY).is_some());
        // One second before the notice period is over: nothing. Then: settled, not applied.
        for t in [2 * DAY, 3 * DAY, 4 * DAY - 1000] {
            c.advance(&r, &records, t, &alone(t));
            assert!(c.decided.is_empty(), "the notice period runs from day 1 to day 4");
        }
        assert!(!c.advance(&r, &records, 4 * DAY, &alone(4 * DAY)).changed);
        assert_eq!(c.decided.len(), 1);
        assert_eq!(c.applied_list(), keys("abcd"), "settled, not applied yet");
        c.advance(&r, &records, 4 * DAY + HOUR - 1000, &alone(4 * DAY + HOUR - 1000));
        assert_eq!(c.applied_list(), keys("abcd"), "the grace period is an hour");
        assert!(c.advance(&r, &records, 4 * DAY + HOUR, &alone(4 * DAY + HOUR)).changed);
        assert_eq!(c.applied_list(), keys("abce"));

        // Years later the removed member and two others sign another outcome for that step:
        // ignored, one alarm, however often it is looked at.
        records.extend(signed("abd", 0, 1, "abd"));
        for t in [900 * DAY, 901 * DAY] {
            assert!(!c.advance(&r, &records, t, &alone(t)).changed);
        }
        assert_eq!(c.applied_list(), keys("abce"));
        assert_eq!(c.alarms.len(), 1);
        // A rebuilt database (no records for a while) takes nothing back.
        assert!(!c.advance(&r, &[], 902 * DAY, &alone(902 * DAY)).changed);
        assert_eq!((c.applied_list(), c.decided.len()), (keys("abce"), 1));
    }

    #[test]
    fn two_complete_proposals_inside_the_notice_period_void_the_step() {
        let r = rules("g", "abcd", THREE_DAYS);
        let mut c = ChainState::new(&r, true, 0);
        // a and b signed "admit e" and thought better of it; a, b, c then sign "d out, f in".
        let mut records = [signed("ab", 0, 1, "abcde"), signed("abc", 0, 1, "abcf")].concat();
        run(&mut c, &r, &records, 0, 2 * DAY - 10 * MIN);
        assert_eq!(c.pending.len(), 1);
        // d completes the abandoned proposal two days in: the step is void, nothing changes.
        records.extend(signed("d", 0, 1, "abcde"));
        run(&mut c, &r, &records, 2 * DAY, 3 * DAY - 10 * MIN);
        assert_eq!(c.decided.last().map(|s| &s.outcome), Some(&Outcome::Void));
        assert_eq!(c.tip_list(), keys("abcd"));
        // They try again under the next number; d has nothing left to spoil it with.
        records.extend(signed("abc", 0, 2, "abcf"));
        run(&mut c, &r, &records, 3 * DAY, 6 * DAY + 2 * HOUR);
        assert_eq!(c.applied_list(), keys("abcf"));
        assert!(c.alarms.is_empty(), "a void step raises no alarm");
        // A node that noted both proposals remembers that there were two, records or no
        // records. (Here: a node without pinned peers that is not the only anchor node. It
        // decides nothing; later its operator gives it pinned peers.)
        let mut d = ChainState::new(&r, true, 0);
        let out = d.advance(&r, &[signed("abc", 0, 1, "abcf"), signed("abd", 0, 1, "abcde")].concat(), 0, &unpinned('a', 0));
        assert!(out.waiting.unwrap().contains("no pinned peers"));
        assert_eq!((d.pending.len(), d.decided.len()), (2, 0), "noted, not decided");
        d.advance(&r, &signed("abc", 0, 1, "abcf"), 5 * DAY, &at_step_one(&r, 2, 3, 5 * DAY));
        assert_eq!(d.decided[0].outcome, Outcome::Void);
        assert!(!d.decided[0].is_final, "a void is final once the pinned peers back it");
    }

    #[test]
    fn a_step_can_be_closed_without_changing_the_list() {
        let r = rules("g", "abcd", THREE_DAYS);
        let mut c = ChainState::new(&r, true, 0);
        // An abandoned proposal with two signatures; the members bury it by settling the list
        // as it is under that number.
        let mut records = [signed("ab", 0, 1, "abcde"), signed("abc", 0, 1, "abcd")].concat();
        run(&mut c, &r, &records, 0, 3 * DAY + HOUR);
        assert_eq!((c.decided.len(), c.applied_list()), (1, keys("abcd")));
        // The abandoned proposal completed later is one more alarm, nothing else.
        records.extend(signed("cd", 0, 1, "abcde"));
        assert!(!c.advance(&r, &records, 9 * DAY, &alone(9 * DAY)).changed);
        assert_eq!((c.applied_list(), c.alarms.len()), (keys("abcd"), 1));
    }

    #[test]
    fn signatures_made_in_advance_get_no_head_start() {
        let r = rules("g", "abcd", THREE_DAYS);
        let mut c = ChainState::new(&r, true, 0);
        // Three members sign steps 1 and 2 on the same day, and a step for the next epoch.
        let records = [signed("abc", 0, 1, "abce"), signed("abc", 0, 2, "ab"), signed("abc", 1, 1, "a")].concat();
        run(&mut c, &r, &records, 0, 3 * DAY);
        assert_eq!(c.decided.len(), 1, "step 2 starts its own notice period when step 1 is decided");
        run(&mut c, &r, &records, 3 * DAY, 6 * DAY - 10 * MIN);
        assert_eq!(c.decided.len(), 1);
        run(&mut c, &r, &records, 6 * DAY, 6 * DAY);
        assert_eq!(c.decided.len(), 2);
        // The genesis key restates the list as epoch 1 on day 30: the step signed for epoch 1
        // long ago starts ITS notice period now.
        let mut records = records;
        run(&mut c, &r, &records, 6 * DAY, 30 * DAY - 10 * MIN);
        records.push(rec('g', 1, 0, "abcd"));
        run(&mut c, &r, &records, 30 * DAY, 33 * DAY - 10 * MIN);
        assert_eq!((c.epoch, c.applied_list(), c.decided.len()), (1, keys("abcd"), 0));
        run(&mut c, &r, &records, 33 * DAY, 33 * DAY);
        assert_eq!(c.decided.len(), 1);
    }

    #[test]
    fn a_node_that_was_not_there_takes_old_steps_from_its_pinned_peers_or_waits() {
        let r = rules("g", "s", THREE_DAYS);
        // The network grew from one seed: s admitted b, then s and b admitted c.
        let history = [signed("s", 0, 1, "bs"), signed("bs", 0, 2, "bcs")].concat();
        let mut old = ChainState::new(&r, true, 0);
        run(&mut old, &r, &history, 0, 7 * DAY);
        assert_eq!(old.applied_list(), keys("bcs"));

        // Later the seed's key is stolen and signs another outcome for step 1, and more.
        let forged = [history.clone(), signed("s", 0, 1, "x"), signed("s", 0, 2, "x"), signed("s", 0, 3, "x")].concat();
        let now = 100 * DAY;
        assert!(!old.advance(&r, &forged, now, &alone(now)).changed);
        assert_eq!((old.applied_list(), old.alarms.len()), (keys("bcs"), 1));

        // A new node holds the same records. Without pinned peers it decides nothing.
        let mut lone = ChainState::new(&r, false, now);
        let out = lone.advance(&r, &forged, now + 10 * DAY, &alone(now + 10 * DAY));
        assert!(out.waiting.unwrap().starts_with("not established"));
        assert!(!lone.established && lone.applied_list().is_empty() && lone.decided.is_empty() && lone.pending.is_empty());
        assert!(!lone.report(&r, now).established);

        // With three pinned peers that agree it has the honest chain at once.
        let mut joined = ChainState::new(&r, false, now);
        assert!(joined.advance(&r, &forged, now, &pinned(&r, &[&old, &old, &old], 3, now)).changed);
        assert_eq!((joined.applied_list(), joined.established), (keys("bcs"), true));
        assert_eq!(joined.digest(), old.digest());

        // One of the three lies ("step 1 was void"): two honest ones still carry it.
        let mut liar = old.clone();
        liar.decided[0].outcome = Outcome::Void;
        let mut two_of_three = ChainState::new(&r, false, now);
        two_of_three.advance(&r, &forged, now, &pinned(&r, &[&old, &liar, &old], 3, now));
        assert_eq!(two_of_three.applied_list(), keys("bcs"));
        assert_eq!(
            two_of_three.agreement(&pinned(&r, &[&old, &liar, &old], 3, now)),
            Agreement { pinned: 3, answered: 3, agree: 2, differ: 1, elsewhere: 0 }
        );
        // Only one of three answers: not more than half of ALL pinned peers. It waits.
        let mut waiting = ChainState::new(&r, false, now);
        waiting.advance(&r, &forged, now + 10 * DAY, &pinned(&r, &[&old], 3, now + 10 * DAY));
        assert!(!waiting.established && waiting.applied_list().is_empty());
        // A majority that claims a list nobody signed moves nobody.
        let mut invented = old.clone();
        invented.decided[0].outcome = Outcome::Settled { proposal: "f".repeat(64), anchors: keys("y") };
        let mut wary = ChainState::new(&r, false, now);
        wary.advance(&r, &forged, now, &pinned(&r, &[&invented, &invented, &old], 3, now));
        assert!(wary.decided.is_empty() && wary.applied_list().is_empty());
        // The same node, told by its operator to take the chain from a named node: all of it,
        // or nothing.
        assert!(wary.adopt(&r, &forged, &invented.report(&r, now), now).is_err(), "it is not borne out");
        assert!(!wary.established && wary.applied_list().is_empty() && wary.decided.is_empty());
        assert_eq!(wary.adopt(&r, &forged, &old.report(&r, now), now).unwrap(), 2);
        assert_eq!((wary.applied_list(), wary.digest()), (keys("bcs"), old.digest()));
    }

    #[test]
    fn a_node_without_pinned_peers_decides_only_while_it_is_the_only_anchor_node() {
        let r = rules("g", "s", THREE_DAYS);
        // The creator of a network: it federates, pins nobody, and the list is its own key.
        // Nobody else can sign anything that counts: it decides by itself.
        let step1 = signed("s", 0, 1, "bs");
        let mut node = ChainState::new(&r, true, 0);
        let mut t = 0;
        while t <= 3 * DAY + HOUR {
            node.advance(&r, &step1, t, &unpinned('s', t));
            t += 10 * MIN;
        }
        assert_eq!(node.applied_list(), keys("bs"));
        // From here on the list names somebody else, and this node still has no pinned peers.
        // Peers nobody chose cannot tell it what the network holds: it decides nothing more,
        // whether it was there all along and sees a single proposal ...
        let honest = [step1.clone(), signed("bs", 0, 2, "bcs")].concat();
        let mut there = node.clone();
        while t <= 12 * DAY {
            let out = there.advance(&r, &honest, t, &unpinned('s', t));
            assert!(out.waiting.as_deref().unwrap_or("").contains("no pinned peers"), "{:?}", out.waiting);
            t += HOUR;
        }
        assert_eq!((there.decided.len(), there.applied_list()), (1, keys("bs")));
        // (it still notes what it sees, and tells those who pin it when its notice period is over)
        assert_eq!(there.report(&r, 12 * DAY).ripe, Some(pid(0, 2, "bcs")));
        // ... or was away for months and comes back to two complete proposals, one of them
        // signed with keys that fell into the wrong hands since.
        let forged = [honest.clone(), signed("bs", 0, 2, "x"), signed("bs", 0, 3, "x")].concat();
        let back = 100 * DAY;
        let mut away = node.clone();
        for t in [back, back + MIN, back + 5 * DAY, back + 50 * DAY] {
            away.advance(&r, &forged, t, &unpinned('s', t));
        }
        assert_eq!((away.decided.len(), away.applied_list()), (1, keys("bs")));
        // A node that is not on the list at all decides nothing from the start.
        let mut stranger = ChainState::new(&r, true, 0);
        for t in [0, 4 * DAY, 9 * DAY] {
            stranger.advance(&r, &step1, t, &unpinned('z', t));
        }
        assert!(stranger.decided.is_empty());
        // With pinned peers that were there, the node that was away is up to date at once.
        let mut peer = ChainState::new(&r, true, 0);
        run(&mut peer, &r, &honest, 0, 8 * DAY);
        let mut with_peers = node.clone();
        with_peers.advance(&r, &forged, back, &pinned(&r, &[&peer, &peer, &peer], 3, back));
        assert_eq!(with_peers.applied_list(), keys("bcs"));
        assert_eq!(with_peers.digest(), peer.digest());
    }

    #[test]
    fn a_genesis_appointment_applies_at_once_where_the_list_is_known() {
        let r = rules("g", "abcd", THREE_DAYS);
        let t0 = 50 * DAY;
        let fire = vec![rec('g', 1, 0, "ab")];
        // An established node takes it at once, whatever its peers say or do not say.
        let mut there = ChainState::new(&r, true, 0);
        there.advance(&r, &fire, t0, &silent(3, t0));
        assert_eq!((there.epoch, there.applied_list()), (1, keys("ab")));
        // A node that is not established does not become so by an appointment: it cannot tell
        // one made a minute ago from one made a year ago, with steps since. It takes the epoch
        // and goes on asking.
        let mut lost = ChainState::new(&r, false, t0);
        lost.advance(&r, &[], t0, &silent(3, t0));
        let out = lost.advance(&r, &fire, t0 + MIN, &silent(3, t0 + MIN));
        assert!(!lost.established && lost.epoch == 1 && lost.applied_list().is_empty());
        assert!(out.waiting.unwrap().starts_with("not established"));
        // Its pinned peers tell it (two of three are enough) ...
        lost.advance(&r, &fire, t0 + 2 * MIN, &pinned(&r, &[&there, &there], 3, t0 + 2 * MIN));
        assert_eq!(lost.applied_list(), keys("ab"));
        // ... or its operator, where there are none to ask.
        let mut by_hand = ChainState::new(&r, false, t0);
        by_hand.advance(&r, &fire, t0, &alone(t0));
        assert!(by_hand.applied_list().is_empty());
        by_hand.establish();
        by_hand.advance(&r, &fire, t0 + MIN, &alone(t0 + MIN));
        assert_eq!(by_hand.applied_list(), keys("ab"));
        // A second list under the same number that sorts first replaces the epoch, steps and all.
        let again = vec![rec('g', 1, 0, "ab"), rec('g', 1, 0, "a")];
        there.advance(&r, &again, t0 + 4 * MIN, &silent(3, t0 + 4 * MIN));
        assert_eq!(there.applied_list(), keys("a"));
        there.advance(&r, &fire, t0 + 5 * MIN, &silent(3, t0 + 5 * MIN));
        assert_eq!(there.applied_list(), keys("a"), "and it does not go back");
    }

    #[test]
    fn what_more_than_half_of_the_pinned_peers_can_and_cannot_do() {
        // What the pinned peers are trusted with, stated as a test: with the stolen seed key's
        // proposal "x" complete for step 1, two lying pinned peers of three get a NEW node to
        // take it. A node on which the step is final is not moved.
        let r = rules("g", "s", THREE_DAYS);
        let records = [signed("s", 0, 1, "bs"), signed("s", 0, 1, "x")].concat();
        let mut honest = ChainState::new(&r, true, 0);
        run(&mut honest, &r, &records[..1], 0, 4 * DAY);
        let mut liar = honest.clone();
        liar.decided[0].outcome = Outcome::Settled { proposal: pid(0, 1, "x"), anchors: keys("x") };
        let now = 50 * DAY;
        let lies = pinned(&r, &[&liar, &liar, &honest], 3, now);
        let mut newcomer = ChainState::new(&r, false, now);
        newcomer.advance(&r, &records, now, &lies);
        assert_eq!(newcomer.applied_list(), keys("x"));
        assert!(!honest.advance(&r, &records, now, &lies).changed);
        assert_eq!(honest.applied_list(), keys("bs"));

        // They can also make a node take a complete proposal before its own notice period is
        // over (limit 4 of ANCHORS.md 3.8) ...
        let r = rules("g", "abcd", THREE_DAYS);
        let p = signed("abc", 0, 1, "abce");
        let quiet = ChainState::new(&r, true, 0);
        let mut early = ChainState::new(&r, true, 0);
        early.decided.push(DecidedStep {
            seq: 1,
            outcome: Outcome::Settled { proposal: pid(0, 1, "abce"), anchors: keys("abce") },
            decided_at_ms: 0,
            is_final: true,
        });
        let mut rushed = ChainState::new(&r, true, 0);
        rushed.advance(&r, &p, MIN, &pinned(&r, &[&early, &early, &quiet], 3, MIN));
        assert_eq!(rushed.applied_list(), keys("abce"));
        // ... but only what the signatures bear out, and only with more than half of ALL of them.
        let mut unsigned = ChainState::new(&r, true, 0);
        unsigned.advance(&r, &p[..2], MIN, &pinned(&r, &[&early, &early, &quiet], 3, MIN));
        assert!(unsigned.decided.is_empty() && unsigned.applied_list() == keys("abcd"));
        let mut unmoved = ChainState::new(&r, true, 0);
        unmoved.advance(&r, &p, MIN, &pinned(&r, &[&early, &quiet, &quiet], 3, MIN));
        unmoved.advance(&r, &p, 2 * MIN, &pinned(&r, &[&early], 3, 2 * MIN));
        assert!(unmoved.decided.is_empty());
    }

    #[test]
    fn nodes_that_pin_each_other_settle_together_whatever_the_order_of_their_passes() {
        let r = rules("g", "abcd", THREE_DAYS);
        let records = signed("abc", 0, 1, "abce");
        for (n, down) in [(2, 0), (3, 0), (4, 0), (4, 1), (5, 0), (5, 1), (7, 3)] {
            // n nodes, each pinning all the others; `down` of them never answer.
            let mut nodes: Vec<ChainState> = (0..n).map(|_| ChainState::new(&r, true, 0)).collect();
            let up = n - down;
            let pass = |nodes: &mut Vec<ChainState>, i: usize, t: u64| {
                let reports = (0..up).filter(|j| *j != i).map(|j| nodes[j].report(&r, t)).collect();
                // (It can pull from the peers that are up.)
                let caught_up_at_ms = if 2 * (up - 1) > n - 1 { t } else { 0 };
                let view = PeerView { pinned_total: n - 1, reports, caught_up_at_ms, ..PeerView::default() };
                nodes[i].advance(&r, &records, t, &view);
            };
            for i in 0..up {
                pass(&mut nodes, i, 0);
            }
            // One node after the other, 20 s apart, round after round.
            let mut t = 3 * DAY;
            while t < 3 * DAY + 3 * HOUR {
                for i in 0..up {
                    pass(&mut nodes, i, t);
                    t += 20_000;
                }
            }
            let enough = 2 * (up - 1) > n - 1;
            for (i, c) in nodes.iter().enumerate().take(up) {
                assert_eq!(
                    c.applied_list() == keys("abce"),
                    enough,
                    "{n} nodes, {down} down, node {i}: decided {:?}",
                    c.decided
                );
            }
        }
    }

    #[test]
    fn a_node_settles_with_its_pinned_peers_and_follows_them_while_a_decision_is_fresh() {
        let r = rules("g", "abcd", THREE_DAYS);
        let records = signed("abc", 0, 1, "abce");
        let mut me = ChainState::new(&r, true, 0);
        let mut p1 = ChainState::new(&r, true, 0);
        let mut p2 = ChainState::new(&r, true, 0);
        for c in [&mut me, &mut p1, &mut p2] {
            c.advance(&r, &records, 0, &alone(0));
        }
        let t = 3 * DAY;
        // Own notice over, but neither pinned peer is ripe yet (their clocks run behind): wait.
        let out = me.advance(&r, &records, t, &PeerView { caught_up_at_ms: t, ..pinned(&r, &[&p1, &p2], 2, t - 60_000) });
        assert!(me.decided.is_empty() && out.waiting.is_some());
        // It has not caught up with its peers since the notice ended: it does not settle either,
        // although both of them are ripe.
        let mut behind = me.clone();
        behind.advance(&r, &records, t + 1, &PeerView { caught_up_at_ms: t - 1, ..pinned(&r, &[&p1, &p2], 2, t) });
        assert!(behind.decided.is_empty());
        // One of the two is ripe: with this node that is two of three.
        let mut one_ripe = pinned(&r, &[&p1, &p2], 2, t + 1);
        one_ripe.reports[1].ripe = None;
        me.advance(&r, &records, t + 1, &one_ripe);
        assert_eq!(me.decided.len(), 1);

        // A conflicting proposal reaches the two peers just inside their period and this node
        // just after: they void, this node settled. While its decision is fresh it follows them.
        let conflict = [records.clone(), signed("abd", 0, 1, "abd")].concat();
        run(&mut p1, &r, &records, 0, t - 10 * MIN);
        run(&mut p2, &r, &records, 0, t - 10 * MIN);
        p1.advance(&r, &conflict, t - 1, &alone(t - 1));
        p2.advance(&r, &conflict, t - 1, &alone(t - 1));
        assert_eq!(p1.decided[0].outcome, Outcome::Void);
        me.advance(&r, &conflict, t + 10_000, &pinned(&r, &[&p1, &p2], 2, t + 10_000));
        assert_eq!(me.decided[0].outcome, Outcome::Void);
        assert_eq!(me.applied_list(), keys("abcd"));
        // After the grace period, with both of them saying the same, the decision is final;
        // whatever anybody reports afterwards changes nothing.
        me.advance(&r, &conflict, t + 2 * HOUR, &pinned(&r, &[&p1, &p2], 2, t + 2 * HOUR));
        assert!(me.decided[0].is_final);
        let mut changed = p1.clone();
        changed.decided[0].outcome = Outcome::Settled { proposal: pid(0, 1, "abce"), anchors: keys("abce") };
        me.advance(&r, &conflict, t + 3 * HOUR, &pinned(&r, &[&changed, &changed], 2, t + 3 * HOUR));
        assert_eq!(me.decided[0].outcome, Outcome::Void);
        assert!(me.alarms.is_empty());
    }

    #[test]
    fn a_void_stays_open_until_the_pinned_peers_say_the_same_and_a_final_list_wins_over_it() {
        let r = rules("g", "abcd", THREE_DAYS);
        let records = signed("abc", 0, 1, "abce");
        let conflict = [records.clone(), signed("abd", 0, 1, "abd")].concat();
        let mut me = ChainState::new(&r, true, 0);
        let mut p1 = ChainState::new(&r, true, 0);
        let mut p2 = ChainState::new(&r, true, 0);
        for c in [&mut me, &mut p1, &mut p2] {
            c.advance(&r, &records, 0, &alone(0));
        }
        // Somebody hands a conflicting complete proposal to ONE node on day 1 and to nobody
        // else. That node voids the step.
        me.advance(&r, &conflict, DAY, &pinned(&r, &[&p1, &p2], 2, DAY));
        assert_eq!(me.decided[0].outcome, Outcome::Void);
        // Its peers have decided nothing: whether they answer or not (a restart, an outage),
        // its void is not final, however long it stands.
        me.advance(&r, &conflict, DAY + 2 * HOUR, &pinned(&r, &[&p1, &p2], 2, DAY + 2 * HOUR));
        me.advance(&r, &conflict, DAY + 3 * HOUR, &silent(2, 0));
        me.advance(&r, &conflict, 2 * DAY, &pinned(&r, &[&p1], 2, 2 * DAY));
        assert!(!me.decided[0].is_final);
        // They settle two days later. While their decision is not final either, nothing moves ...
        run(&mut p1, &r, &records, 3 * DAY, 3 * DAY);
        run(&mut p2, &r, &records, 3 * DAY, 3 * DAY);
        me.advance(&r, &conflict, 3 * DAY + MIN, &pinned(&r, &[&p1, &p2], 2, 3 * DAY + MIN));
        assert_eq!(me.decided[0].outcome, Outcome::Void);
        // ... and once it is final on more than half of them, this node takes it, final.
        run(&mut p1, &r, &records, 3 * DAY + HOUR, 3 * DAY + HOUR);
        run(&mut p2, &r, &records, 3 * DAY + HOUR, 3 * DAY + HOUR);
        me.advance(&r, &conflict, 3 * DAY + HOUR, &pinned(&r, &[&p1, &p2], 2, 3 * DAY + HOUR));
        assert_eq!(me.applied_list(), keys("abce"));
        assert_eq!(me.digest(), p1.digest());

        // The same with ONE pinned peer (what `init --network-file` writes) ...
        let mut one = ChainState::new(&r, true, 0);
        one.advance(&r, &conflict, DAY, &pinned(&r, &[&ChainState::new(&r, true, 0)], 1, DAY));
        assert_eq!(one.decided[0].outcome, Outcome::Void);
        one.advance(&r, &conflict, 3 * DAY + HOUR, &pinned(&r, &[&p1], 1, 3 * DAY + HOUR));
        assert_eq!(one.applied_list(), keys("abce"));
        // ... and with three of which one is down.
        let mut three = ChainState::new(&r, true, 0);
        three.advance(&r, &conflict, DAY, &at_step_one(&r, 2, 3, DAY));
        assert_eq!(three.decided[0].outcome, Outcome::Void);
        three.advance(&r, &conflict, 3 * DAY + HOUR, &pinned(&r, &[&p1, &p2], 3, 3 * DAY + HOUR));
        assert_eq!(three.applied_list(), keys("abce"));
        // One of three is not more than half.
        let mut lonely = ChainState::new(&r, true, 0);
        lonely.advance(&r, &conflict, DAY, &at_step_one(&r, 2, 3, DAY));
        lonely.advance(&r, &conflict, 9 * DAY, &pinned(&r, &[&p1], 3, 9 * DAY));
        assert!(lonely.decided[0].outcome == Outcome::Void && !lonely.decided[0].is_final);
        // A void that is final on more than half of the pinned peers is final here, and then
        // nothing they say changes it.
        let mut v1 = ChainState::new(&r, true, 0);
        v1.advance(&r, &conflict, DAY, &alone(DAY));
        let mut confirmed = ChainState::new(&r, true, 0);
        confirmed.advance(&r, &conflict, DAY, &at_step_one(&r, 2, 2, DAY));
        confirmed.advance(&r, &conflict, DAY + MIN, &pinned(&r, &[&v1, &v1], 2, DAY + MIN));
        assert!(confirmed.decided[0].is_final);
        confirmed.advance(&r, &conflict, 9 * DAY, &pinned(&r, &[&p1, &p2], 2, 9 * DAY));
        assert_eq!(confirmed.decided[0].outcome, Outcome::Void);

        // A node that settles and then loses its pinned peers makes nothing final: it keeps
        // the list it has until they answer again and have decided themselves.
        let mut cut = ChainState::new(&r, true, 0);
        let (q1, q2) = (ChainState::new(&r, true, 0), ChainState::new(&r, true, 0));
        let mut qs = [q1, q2];
        for c in qs.iter_mut().chain(std::iter::once(&mut cut)) {
            c.advance(&r, &records, 0, &alone(0));
        }
        cut.advance(&r, &records, 3 * DAY + 1, &pinned(&r, &[&qs[0], &qs[1]], 2, 3 * DAY + 1));
        assert_eq!(cut.decided.len(), 1);
        for t in [3 * DAY + 2 * HOUR, 4 * DAY, 30 * DAY] {
            cut.advance(&r, &records, t, &silent(2, 3 * DAY + 1));
        }
        assert_eq!(cut.applied_list(), keys("abcd"));
        // They answer again, still undecided themselves ("ripe"): that backs nothing.
        cut.advance(&r, &records, 30 * DAY + MIN, &pinned(&r, &[&qs[0], &qs[1]], 2, 30 * DAY + MIN));
        assert_eq!(cut.applied_list(), keys("abcd"));
        for q in qs.iter_mut() {
            run(q, &r, &records, 30 * DAY, 30 * DAY + HOUR);
        }
        cut.advance(&r, &records, 30 * DAY + 2 * HOUR, &pinned(&r, &[&qs[0], &qs[1]], 2, 30 * DAY + 2 * HOUR));
        assert_eq!(cut.applied_list(), keys("abce"));
    }

    #[test]
    fn a_decision_is_final_when_it_is_backed_deep_enough() {
        let r = rules("g", "abcd", THREE_DAYS);
        let conflict = [signed("abc", 0, 1, "abce"), signed("abd", 0, 1, "abd")].concat();
        // Two nodes that pin each other void a step. Each backs the other one level deeper with
        // every exchange of answers; at FINAL_COUNT the void is final on both.
        let (mut a, mut b) = (ChainState::new(&r, true, 0), ChainState::new(&r, true, 0));
        a.advance(&r, &conflict, MIN, &at_step_one(&r, 1, 1, MIN));
        b.advance(&r, &conflict, MIN, &pinned(&r, &[&a], 1, MIN));
        assert!(a.decided[0].outcome == Outcome::Void && b.decided[0].outcome == Outcome::Void);
        let mut rounds = 0;
        while !(a.decided[0].is_final && b.decided[0].is_final) {
            rounds += 1;
            assert!(rounds < 20, "counts: {:?} {:?}", a.counts, b.counts);
            let t = MIN + rounds * 15_000;
            a.advance(&r, &conflict, t, &pinned(&r, &[&b], 1, t));
            b.advance(&r, &conflict, t, &pinned(&r, &[&a], 1, t));
        }
        assert!((4..=8).contains(&rounds), "{rounds} rounds");
        // A leaf that pins one hub. The hub voided, and nobody backs the hub's void (its own
        // pinned peers settled). The leaf's void stays one above the hub's and is never final ...
        let mut hub = ChainState::new(&r, true, 0);
        hub.advance(&r, &conflict, MIN, &at_step_one(&r, 2, 2, MIN));
        let mut leaf = ChainState::new(&r, true, 0);
        for i in 0..40u64 {
            let t = MIN + i * 15_000;
            hub.advance(&r, &conflict, t, &at_step_one(&r, 2, 2, t));
            leaf.advance(&r, &conflict, t, &pinned(&r, &[&hub], 1, t));
        }
        assert!(leaf.decided[0].outcome == Outcome::Void && !leaf.decided[0].is_final);
        assert_eq!((hub.counts.get(&1), leaf.counts.get(&1)), (None, Some(&1)));
        // ... so when the hub's pinned peers make the list final and the hub takes it, the leaf
        // follows.
        let mut settled = ChainState::new(&r, true, 0);
        settled.advance(&r, &conflict[..3], 0, &alone(0));
        run(&mut settled, &r, &conflict[..3], 3 * DAY, 3 * DAY + HOUR);
        let t = 3 * DAY + 2 * HOUR;
        hub.advance(&r, &conflict, t, &pinned(&r, &[&settled, &settled], 2, t));
        leaf.advance(&r, &conflict, t, &pinned(&r, &[&hub], 1, t));
        assert_eq!((hub.applied_list(), leaf.applied_list()), (keys("abce"), keys("abce")));
        // The same for a settled list: a leaf whose only pinned peer has not decided (it is
        // "ripe" and cannot settle) makes nothing final, however long it waits.
        let p = signed("abc", 0, 1, "abce");
        let mut stuck_hub = ChainState::new(&r, true, 0);
        stuck_hub.advance(&r, &p, 0, &silent(2, 0));
        let mut leaf = ChainState::new(&r, true, 0);
        leaf.advance(&r, &p, 0, &silent(1, 0));
        for t in [3 * DAY, 3 * DAY + 2 * HOUR, 9 * DAY] {
            stuck_hub.advance(&r, &p, t, &silent(2, t));
            leaf.advance(&r, &p, t, &pinned(&r, &[&stuck_hub], 1, t));
        }
        assert!(stuck_hub.decided.is_empty());
        assert!(leaf.decided.len() == 1 && !leaf.decided[0].is_final && leaf.applied_list() == keys("abcd"));
    }

    #[test]
    fn void_wins_among_decisions_that_are_not_final_and_later_steps_are_decided_again() {
        let r = rules("g", "abcd", THREE_DAYS);
        let p = signed("abc", 0, 1, "abce");
        let q = signed("abd", 0, 1, "abd");
        let both = [p.clone(), q.clone()].concat();
        // This node and one pinned peer settled P; the second proposal reached the two other
        // pinned peers in time and they voided the step.
        let mut me = ChainState::new(&r, true, 0);
        me.advance(&r, &p, 0, &alone(0));
        let mut with_p = me.clone();
        let t = 3 * DAY;
        with_p.advance(&r, &p, t, &alone(t));
        let mut voided = ChainState::new(&r, true, 0);
        voided.advance(&r, &both, t - MIN, &at_step_one(&r, 2, 3, t - MIN));
        assert!(voided.decided[0].outcome == Outcome::Void && !voided.decided[0].is_final);
        me.advance(&r, &p, t, &pinned(&r, &[&with_p, &with_p, &with_p], 3, t));
        assert_eq!(me.decided[0].outcome.key(), pid(0, 1, "abce"));
        // It had gone on to note a proposal for step 2 on top of its list.
        let step2 = signed("abe", 0, 2, "ab");
        let more = [both.clone(), step2.clone()].concat();
        me.advance(&r, &[p.clone(), step2].concat(), t + MIN, &pinned(&r, &[&with_p, &with_p, &with_p], 3, t + MIN));
        assert_eq!(me.pending.len(), 1);
        // One of three says void: fewer than half, nothing moves. (Nor without the records.)
        me.advance(&r, &more, t + 2 * MIN, &pinned(&r, &[&with_p, &with_p, &voided], 3, t + 2 * MIN));
        assert_eq!(me.decided[0].outcome.key(), pid(0, 1, "abce"));
        let mut blind = me.clone();
        blind.advance(&r, &p, t + 2 * MIN, &pinned(&r, &[&with_p, &voided, &voided], 3, t + 2 * MIN));
        assert_eq!(blind.decided[0].outcome.key(), pid(0, 1, "abce"), "it does not hold the second proposal");
        // An even division (two of four) goes to void as well.
        let mut even = me.clone();
        even.advance(&r, &more, t + 3 * MIN, &pinned(&r, &[&with_p, &voided, &voided], 4, t + 3 * MIN));
        assert_eq!(even.decided[0].outcome, Outcome::Void);
        // Two of three: void, although nobody's decision is final yet.
        me.advance(&r, &more, t + 3 * MIN, &pinned(&r, &[&with_p, &voided, &voided], 3, t + 3 * MIN));
        assert_eq!(me.decided[0].outcome, Outcome::Void);
        assert!(me.pending.is_empty(), "what it noted for step 2 was measured against another list");
        assert_eq!(me.applied_list(), keys("abcd"));
        // The peer that settled P follows in the same way; a void never goes back to a list
        // that is not final on more than half of the pinned peers.
        me.advance(&r, &more, t + 4 * MIN, &pinned(&r, &[&with_p, &with_p, &with_p], 3, t + 4 * MIN));
        assert_eq!(me.decided[0].outcome, Outcome::Void);
        // After the grace period nothing changes a settled list that is final here.
        let mut late = ChainState::new(&r, true, 0);
        late.advance(&r, &p, 0, &alone(0));
        late.advance(&r, &p, t, &pinned(&r, &[&with_p, &with_p, &with_p], 3, t));
        with_p.advance(&r, &p, t + HOUR, &alone(t + HOUR));
        late.advance(&r, &p, t + HOUR, &pinned(&r, &[&with_p, &with_p, &with_p], 3, t + HOUR));
        assert!(late.decided[0].is_final);
        late.advance(&r, &both, t + 2 * HOUR, &pinned(&r, &[&voided, &voided, &voided], 3, t + 2 * HOUR));
        assert_eq!((late.applied_list(), late.alarms.len()), (keys("abce"), 1));
    }

    #[test]
    fn a_node_cut_off_from_its_pinned_peers_keeps_the_list_it_has() {
        let r = rules("g", "abcd", THREE_DAYS);
        let records = [signed("abc", 0, 1, "abce"), signed("abd", 0, 1, "abd")].concat();
        let mut me = ChainState::new(&r, true, 0);
        // Three pinned peers, none answers. A single proposal: noted, and never settled.
        me.advance(&r, &records[..3], MIN, &silent(3, MIN));
        assert_eq!(me.pending.len(), 1, "it notes when it first saw the proposal complete");
        let out = me.advance(&r, &records[..3], 4 * DAY, &silent(3, 4 * DAY));
        assert!(me.decided.is_empty() && out.waiting.is_some());
        // A second complete proposal: noted, and not decided either (not even void: a node
        // that hears from nobody cannot know that this is the step the network is at).
        me.advance(&r, &records, 5 * DAY, &silent(3, 5 * DAY));
        let out = me.advance(&r, &records, 9 * DAY, &silent(3, 9 * DAY));
        assert!(me.decided.is_empty() && me.pending.len() == 2);
        assert!(out.waiting.unwrap().contains("two complete proposals"));
        assert_eq!(me.applied_list(), keys("abcd"));
        // With more than half of them answering it voids the step; a void nobody backs is not final.
        me.advance(&r, &records, 9 * DAY + MIN, &at_step_one(&r, 2, 3, 9 * DAY + MIN));
        me.advance(&r, &records, 20 * DAY, &at_step_one(&r, 2, 3, 20 * DAY));
        assert!(me.decided[0].outcome == Outcome::Void && !me.decided[0].is_final);
        // Peers in another epoch, on another network, or not established, are no answer either.
        let mut ahead = ChainState::new(&r, true, 0);
        ahead.advance(&r, &[rec('g', 1, 0, "abcd")], 0, &alone(0));
        let other = ChainState::new(&CouncilRules { network_id: "2".repeat(64), ..r.clone() }, true, 0);
        let new = ChainState::new(&r, false, 0);
        let mut one = ChainState::new(&r, true, 0);
        one.advance(&r, &records[..3], MIN, &pinned(&r, &[&ahead, &other, &new], 3, MIN));
        one.advance(&r, &records[..3], 5 * DAY, &pinned(&r, &[&ahead, &other, &new], 3, 5 * DAY));
        assert!(one.decided.is_empty());
        assert_eq!(
            one.agreement(&pinned(&r, &[&ahead, &other, &new], 3, MIN)),
            Agreement { pinned: 3, answered: 3, agree: 0, differ: 0, elsewhere: 1 }
        );
    }

    #[test]
    fn adopting_takes_what_is_final_on_the_other_node_and_no_more() {
        let r = rules("g", "abcd", THREE_DAYS);
        let p = signed("abc", 0, 1, "abce");
        let mut source = ChainState::new(&r, true, 0);
        source.advance(&r, &p, 0, &alone(0));
        source.advance(&r, &p, 3 * DAY, &alone(3 * DAY));
        assert!(source.decided.len() == 1 && !source.decided[0].is_final);
        // A minute after the source settled: nothing is final there, so nothing is taken.
        let mut me = ChainState::new(&r, false, 3 * DAY);
        let got = me.adopt_from(&r, &p, &source.report(&r, 3 * DAY + MIN), 3 * DAY + MIN).unwrap();
        assert_eq!((got.taken, got.reported, got.stopped.is_some()), (0, 1, true));
        assert!(me.established && me.applied_list() == keys("abcd"));
        // An hour later it is.
        source.advance(&r, &p, 3 * DAY + HOUR, &alone(3 * DAY + HOUR));
        let got = me.adopt_from(&r, &p, &source.report(&r, 3 * DAY + HOUR), 3 * DAY + HOUR).unwrap();
        assert_eq!((got.taken, got.stopped), (1, None));
        assert_eq!(me.applied_list(), keys("abce"));
        // Adopting from a node that has another outcome for a step that was final here says so.
        let q = signed("abd", 0, 1, "abd");
        let mut other = ChainState::new(&r, true, 0);
        other.advance(&r, &q, 0, &alone(0));
        run(&mut other, &r, &q, 3 * DAY, 3 * DAY + HOUR);
        let both = [p.clone(), q].concat();
        let got = me.adopt_from(&r, &both, &other.report(&r, 4 * DAY), 4 * DAY).unwrap();
        assert_eq!(got.replaced, vec![1]);
        // An exported chain is taken as it is, without its fresh steps; a malformed one is not.
        let mut exported = source.clone();
        exported.decided[0].is_final = false;
        let mut imported = ChainState::new(&r, false, 0);
        imported.import(&r, exported.clone(), 9 * DAY).unwrap();
        assert!(imported.established && imported.decided.is_empty());
        exported.decided[0].seq = 0;
        assert!(imported.import(&r, exported, 9 * DAY).is_err());
        // An answer no node could give is refused.
        let mut odd = source.report(&r, 9 * DAY);
        odd.epoch_start = "é".repeat(40);
        assert!(me.adopt_from(&r, &both, &odd, 9 * DAY).is_err());
    }

    #[test]
    fn alarms_are_raised_once_and_stop_at_the_limit() {
        let r = rules("g", "abcd", THREE_DAYS);
        let p = signed("abc", 0, 1, "abce");
        let mut c = ChainState::new(&r, true, 0);
        run(&mut c, &r, &p, 0, 3 * DAY + HOUR);
        // Twelve other lists completed for step 1 later: eight alarms, and the same eight at
        // every later pass.
        let mut records = p.clone();
        for extra in "fghijklmnopq".chars() {
            records.extend(signed("abd", 0, 1, &format!("ab{extra}")));
        }
        c.advance(&r, &records, 10 * DAY, &alone(10 * DAY));
        let first = c.alarms.clone();
        assert_eq!(first.len(), MAX_ALARMS_PER_STEP);
        c.advance(&r, &records, 11 * DAY, &alone(11 * DAY));
        assert_eq!(c.alarms, first);
        // A new epoch clears them.
        records.push(rec('g', 1, 0, "abcd"));
        c.advance(&r, &records, 12 * DAY, &alone(12 * DAY));
        assert!(c.alarms.is_empty());
    }

    #[test]
    fn the_digest_stands_for_the_list_that_applies() {
        let r = rules("g", "abcd", THREE_DAYS);
        let p = signed("abc", 0, 1, "abce");
        let there = ChainState::new(&r, true, 0);
        let joined = ChainState::new(&r, false, 0);
        assert_ne!(there.digest(), joined.digest(), "one applies the list, the other nothing");
        let mut a = there.clone();
        a.advance(&r, &p, 0, &alone(0));
        let mut b = a.clone();
        a.advance(&r, &p, 3 * DAY, &alone(3 * DAY));
        b.advance(&r, &p, 3 * DAY + 50 * MIN, &alone(3 * DAY + 50 * MIN));
        a.advance(&r, &p, 3 * DAY + HOUR, &alone(3 * DAY + HOUR));
        b.advance(&r, &p, 3 * DAY + HOUR, &alone(3 * DAY + HOUR));
        assert!(a.applied_list() != b.applied_list() && a.digest() != b.digest());
        b.advance(&r, &p, 3 * DAY + 2 * HOUR, &alone(3 * DAY + 2 * HOUR));
        assert!(a.applied_list() == b.applied_list() && a.digest() == b.digest());
        // What a node reports as final is exactly what it applies.
        let rep = b.report(&r, 4 * DAY);
        assert!(rep.is_well_formed() && rep.decided[0].is_final);
    }

    #[test]
    fn the_chain_survives_being_written_down() {
        let r = rules("g", "abcd", THREE_DAYS);
        let mut c = ChainState::new(&r, true, 0);
        let records = [signed("abc", 0, 1, "abce"), signed("abd", 0, 1, "abd"), signed("abc", 0, 2, "abcf")].concat();
        c.advance(&r, &records[..3], MIN, &at_step_one(&r, 2, 3, MIN));
        c.advance(&r, &records[..6], 2 * MIN, &at_step_one(&r, 2, 3, 2 * MIN));
        c.advance(&r, &records, 3 * MIN, &at_step_one(&r, 2, 3, 3 * MIN));
        assert_eq!((c.decided.len(), c.pending.len(), c.notes.len()), (1, 1, 1));
        let text = serde_json::to_string(&c).unwrap();
        let back: ChainState = serde_json::from_str(&text).unwrap();
        assert_eq!(back, c);
        assert_eq!(back.digest(), c.digest());
        assert!(c.member_keys().contains(&key('a')));
        // The file a creator starts from names the definition it was made for.
        let blank: ChainState =
            serde_json::from_str(&serde_json::to_string(&ChainState::of_a_creator("d1")).unwrap()).unwrap();
        assert!(blank.established && blank.network_id.is_empty() && blank.creator_of == "d1");
        // A file written before a field existed, or with fields that no longer exist, still reads.
        let old: ChainState = serde_json::from_str(
            r#"{"network_id":"n","established":true,"decided":[],"watched_ms":5,"unwitnessed":true,"notes":{"1":{"seen":{},"blind":true}}}"#,
        )
        .unwrap();
        assert!(old.established && old.creator_of.is_empty() && old.notes.len() == 1);
    }

    fn temp_chain(tag: &str) -> (PathBuf, PathBuf) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "bsb_mesh_council_{tag}_{}_{}",
            std::process::id(),
            id
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = ChainStore::path_for(&dir.join("node.db"));
        (dir, path)
    }

    #[test]
    fn the_store_keeps_the_chain_in_its_file_and_picks_up_outside_changes() {
        let (dir, path) = temp_chain("file");
        assert!(path.ends_with("node.council.json"));
        assert!(ChainStore::path_for(Path::new("/data/bsb-mesh")).ends_with("bsb-mesh.council.json"));
        let r = rules("g", "abcd", THREE_DAYS);
        let records = signed("abc", 0, 1, "abce");
        let none = |_: &Wanted| Ok(Vec::new());
        let load = |_: &Wanted| Ok(records.clone());
        let t0 = 10 * DAY;
        let peer = "https://peer.example";

        // No file: a node that joined. It is not established and applies nothing.
        let store = ChainStore::open(&path).unwrap();
        store.configure_peers(&[peer.to_string()], false);
        assert!(store.advance(&r, t0, load).unwrap().anchors.is_empty());
        assert!(store.waiting().unwrap().starts_with("not established"));
        // Its operator says that nothing has been decided in this epoch: it applies the list,
        // and notes the proposal that turns up.
        ChainStore::update_file(&path, |c| {
            let mut c = c.unwrap();
            c.establish();
            Ok((c, ()))
        })
        .unwrap();
        assert_eq!(store.advance(&r, t0 + MIN, none).unwrap().anchors.len(), 4);
        store.advance(&r, t0 + 2 * MIN, none).unwrap();
        store.advance(&r, t0 + 3 * MIN, load).unwrap();
        assert_eq!(store.chain().pending.len(), 1);
        // A restart continues where it was: the notice period is not counted again. But the
        // node settles nothing before it has pulled from its pinned peer again, and before the
        // proposal is ripe there too.
        drop(store);
        let store = ChainStore::open(&path).unwrap();
        store.configure_peers(&[peer.to_string()], false);
        let t = t0 + 4 * DAY;
        store.advance(&r, t, load).unwrap();
        assert!(store.chain().decided.is_empty() && store.waiting().unwrap().contains("waiting to pull"));
        store.note_caught_up("https://peer.example/", t + 5_000);
        store.advance(&r, t + 6_000, load).unwrap();
        assert!(store.chain().decided.is_empty() && store.waiting().unwrap().contains("more than half of the pinned peers"));
        let theirs = store.chain().report(&r, t + 6_000);
        assert!(theirs.ripe.is_some());
        assert!(store.note_report(peer, theirs.clone(), t + 7_000));
        store.advance(&r, t + 8_000, load).unwrap();
        assert_eq!(store.chain().decided.len(), 1);
        // It takes effect once the pinned peer backs it: here, once the peer calls it final.
        assert_eq!(store.advance(&r, t + 2 * HOUR, load).unwrap().anchors.len(), 4);
        assert!(store.note_report(peer, theirs, t + 2 * HOUR));
        assert_eq!(store.advance(&r, t + 2 * HOUR, load).unwrap().anchors.len(), 4, "a peer that is only ripe backs nothing");
        let mut theirs_final = store.chain().report(&r, t + 2 * HOUR);
        theirs_final.decided[0].is_final = true;
        assert!(store.note_report(peer, theirs_final.clone(), t + 2 * HOUR));
        assert_eq!(store.advance(&r, t + 2 * HOUR, load).unwrap().anchors, keys("abce").into_iter().collect());
        // The file is damaged while the node runs: it goes on with what it holds and writes
        // the file again.
        std::fs::write(&path, "{ not json").unwrap();
        assert_eq!(store.advance(&r, t0 + 5 * DAY, load).unwrap().anchors.len(), 4);
        assert_eq!(ChainStore::read_file(&path).unwrap().unwrap().decided.len(), 1);
        // A database transaction that advanced the chain is rolled back: the chain goes back
        // with it, but not what a command wrote to the file in between.
        let extra = [records.clone(), signed("abe", 0, 2, "ab"), signed("abc", 0, 2, "abc")].concat();
        store.mark();
        ChainStore::update_file(&path, |c| {
            let mut c = c.unwrap();
            c.alarms.push(Alarm { epoch: 0, seq: 1, proposal: "f".repeat(64), seen_at_ms: 1 });
            Ok((c, ()))
        })
        .unwrap();
        assert!(store.note_report(peer, theirs_final, t0 + 5 * DAY + MIN));
        store.advance(&r, t0 + 5 * DAY + MIN, |_| Ok(extra.clone())).unwrap();
        assert_eq!(store.chain().decided.len(), 2, "two complete proposals for step 2: void");
        store.rollback();
        assert_eq!((store.chain().decided.len(), store.chain().alarms.len()), (1, 1));
        let on_disk = ChainStore::read_file(&path).unwrap().unwrap();
        assert_eq!((on_disk.decided.len(), on_disk.alarms.len()), (1, 1));
        // Another network definition: the old chain does not carry over.
        let other = CouncilRules { network_id: "2".repeat(64), ..r.clone() };
        assert!(store.advance(&other, t0 + 6 * DAY, none).unwrap().anchors.is_empty());
        // A damaged file stops a node that is starting.
        std::fs::write(&path, "{ not json").unwrap();
        assert!(ChainStore::open(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_creators_file_is_for_the_definition_it_was_made_for() {
        let r = rules("g", "s", THREE_DAYS);
        let history = [signed("s", 0, 1, "bs"), signed("s", 0, 1, "x")].concat();
        let now = 100 * DAY;
        // The creator: established, and the list applies.
        let (dir, path) = temp_chain("creator");
        ChainStore::write_file(&path, &ChainState::of_a_creator("definition-1")).unwrap();
        let store = ChainStore::open(&path).unwrap();
        store.configure_peers(&[], false);
        store.configure_node(&key('s'), "definition-1");
        assert_eq!(store.advance(&r, now, |_| Ok(Vec::new())).unwrap().anchors.len(), 1);
        // It imports its genesis data after that first start: another network id, the same
        // definition, nothing decided yet. Still the creator.
        let with_genesis = CouncilRules { network_id: "3".repeat(64), ..r.clone() };
        assert_eq!(store.advance(&with_genesis, now + MIN, |_| Ok(Vec::new())).unwrap().anchors.len(), 1);
        assert_eq!(store.chain().network_id, "3".repeat(64));
        // Once it holds a decision, its chain is that network's and no other's.
        let own = |_: &Wanted| Ok(vec![rec('s', 0, 1, "bs"), Record { network: "3".repeat(64), ..rec('s', 0, 1, "bs") }]);
        store.advance(&with_genesis, now + 2 * MIN, own).unwrap();
        store.advance(&with_genesis, now + 4 * DAY, own).unwrap();
        assert_eq!(store.chain().decided.len(), 1);
        assert!(store.advance(&r, now + 5 * DAY, |_| Ok(Vec::new())).unwrap().anchors.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
        // The same file left behind on a node that then runs under another definition (it
        // joined somebody's network): it counts for nothing, also before any record arrives.
        let (dir, path) = temp_chain("leftover");
        ChainStore::write_file(&path, &ChainState::of_a_creator("definition-1")).unwrap();
        let store = ChainStore::open(&path).unwrap();
        store.configure_peers(&[], false);
        store.configure_node(&key('s'), "definition-2");
        let council = store.advance(&r, now, |_| Ok(Vec::new())).unwrap();
        assert!(!council.established && council.anchors.is_empty());
        for t in [now + 1_000, now + 6_000, now + 9 * DAY] {
            store.advance(&r, t, |_| Ok(history.clone())).unwrap();
        }
        assert!(store.chain().decided.is_empty() && !store.chain().established);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_store_asks_for_the_records_that_can_still_matter() {
        let r = rules("g", "abcd", THREE_DAYS);
        let store = ChainStore::in_memory();
        let p = signed("abc", 0, 1, "abce");
        let asked = std::cell::RefCell::new(Vec::<Wanted>::new());
        let load = |w: &Wanted| {
            asked.borrow_mut().push(w.clone());
            Ok(p.clone())
        };
        store.advance(&r, 0, load).unwrap();
        store.advance(&r, MIN, load).unwrap();
        store.advance(&r, MIN + 3 * DAY, load).unwrap();
        asked.borrow_mut().clear();
        store.advance(&r, MIN + 3 * DAY + HOUR, load).unwrap();
        // The pass in which step 1 became final asked from step 1, the member the fresh list
        // brings in included (its earlier signatures count from now on).
        let seen = asked.borrow().clone();
        assert_eq!((seen.len(), seen[0].from_seq), (1, 1));
        assert!(seen[0].members.contains(&key('e')) && seen[0].members.contains(&key('d')));
        asked.borrow_mut().clear();
        store.advance(&r, MIN + 4 * DAY, load).unwrap();
        // From then on: step 2 onwards, by the members of the list in force; `d` is history.
        let seen = asked.borrow().clone();
        assert_eq!((seen.len(), seen[0].from_seq, seen[0].epoch), (1, 2, 0));
        assert_eq!(seen[0].members, keys("abce").into_iter().collect());
        assert!(seen[0].old.is_empty());
        // A signature for the step that is final, by a key of that step's list, calls for a
        // pass that looks at exactly the proposal it belongs to. A stranger's does not; a
        // current member's signature for the next step does.
        let list = keys("abd");
        assert!(store.concerns(&r, &key('d'), 0, 1, &list));
        assert!(!store.concerns(&r, &key('x'), 0, 1, &list) && !store.concerns(&r, &key('e'), 0, 1, &list));
        assert!(store.concerns(&r, &key('e'), 0, 2, &list));
        assert!(!store.concerns(&r, &key('x'), 0, 2, &list) && !store.concerns(&r, &key('e'), 3, 1, &list));
        assert!(store.concerns(&r, &key('g'), 9, 0, &list) && !store.concerns(&r, &key('a'), 9, 0, &list));
        asked.borrow_mut().clear();
        store.advance(&r, MIN + 4 * DAY + MIN, load).unwrap();
        let seen = asked.borrow().clone();
        assert_eq!(seen[0].old, vec![OldProposal { seq: 1, anchors: keys("abd"), signers: keys("abcd") }]);
        asked.borrow_mut().clear();
        store.advance(&r, MIN + 4 * DAY + 2 * MIN, load).unwrap();
        assert!(asked.borrow()[0].old.is_empty(), "looked at once");
    }

    #[test]
    fn pinned_peers_are_counted_whether_or_not_they_answer() {
        let mut notes = PeerNotes::default();
        notes.pinned = vec!["https://a".into(), "https://b".into(), "https://c".into()];
        notes.own.insert("https://c".into());
        notes.reports.insert("https://a".into(), (PeerReport::default(), 1_000));
        notes.reports.insert("https://x".into(), (PeerReport::default(), 1_000));
        notes.caught_up.insert("https://a".into(), 500);
        let v = notes.view(2_000);
        assert_eq!((v.pinned_total, v.reports.len(), v.caught_up_at_ms), (2, 1, 0), "both of two must be caught up");
        notes.caught_up.insert("https://b".into(), 700);
        assert_eq!(notes.view(2_000).caught_up_at_ms, 500);
        // An answer goes stale.
        assert!(notes.view(1_000 + REPORT_MAX_AGE_MS + 1).reports.is_empty());
        // Without pinned peers no pull from anybody counts for anything: the node decides by
        // itself (it does not federate, or it is the only anchor node) or not at all.
        notes.pinned.clear();
        notes.own_key = "k".into();
        let v = notes.view(2_000);
        assert_eq!((v.pinned_total, v.caught_up_at_ms, v.solo, v.own_key.as_str()), (0, 0, false, "k"));
        notes.solo = true;
        assert!(notes.view(2_000).solo);
    }
}
