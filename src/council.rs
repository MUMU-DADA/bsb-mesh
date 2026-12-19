//! Who the anchor nodes of a network are (rule set 8, docs/ANCHORS.md section 3).
//!
//! Two layers:
//!
//! - **Records**:
//!   - `council.appoint` (`seq == 0`, `epoch >= 1`, signed by the network's parent genesis key(s)
//!     when `sub_epoch == 0`, or by authorized child delegate key(s) when `sub_epoch >= 1`):
//!     starts a new `(epoch, sub_epoch)` and overrides everything before it (`epoch_start`).
//!   - `council.propose` (signed by an anchor node): an independent resolution identified by its
//!     `event_id` (`resolution_id`), proposing `add` / `remove` deltas or an in-place
//!     `rules_version` upgrade, a human-readable `reason`, and a custom voting window `voting_secs`
//!     (default 7 days, bounded between 3 days and 30 days on mainnet). Multiple resolutions
//!     coexist and run in parallel without blocking or voiding each other.
//!   - `council.vote` (signed by an anchor node): an explicit ballot (`approve` / `reject` /
//!     `abstain`, monotonic LWW `rev`) targeting a specific `resolution_id`. The proposer holds an
//!     implicit `approve` (`rev = 0`) that they may override with an explicit vote (`rev >= 1`).
//! - **The chain** ([`ChainState`]), persisted in a file of its own (`bsb-mesh.council.json`) next
//!   to the database (and mirrored in `meta.council_chain_json`):
//!   - A resolution reaches quorum when `>= need(|L|)` members of the *entire* current anchor
//!     roster (`2/2` at `n = 2`, `2/3` at `n = 3`, `floor(2n/3) + 1` for `n >= 4`; or `1/1` for a
//!     pure unilateral self-resignation) hold a timely `approve` ballot (`created_at <= deadline_ms`).
//!     Non-voters and `abstain` ballots do NOT shrink the denominator (so tallying treats them like
//!     opposing votes, defeating DDoS / holiday takeovers), while governance history and per-anchor
//!     participation statistics explicitly distinguish `approve`, `reject`, `abstain`, and `missed`
//!     (closed/expired without voting).
//!   - As soon as a resolution reaches quorum before `deadline_ms`, it immediately enters its
//!     notice period (`council_notice_secs`, 3 days on mainnet) without waiting for `deadline_ms`.
//!     During the voting and notice periods, anchors may retract their vote (`rev + 1` -> `reject`
//!     or `abstain`), even past `deadline_ms`; once the notice period finishes and the step settles
//!     into grace confirmation, retractions are locked out.
//!   - Each node settles ripe resolutions together with its *pinned peers* (`[federation]
//!     pinned_peers`), backing provisional decisions to depth `FINAL_COUNT` (8) plus `grace_ms`
//!     before applying them. Once final, a step is immutable on that node (a post-finalization
//!     vote flip cannot undo it or break newly joining nodes).

use crate::protocol::{
    CouncilVoteChoice, DEFAULT_RESOLUTION_VOTING_SECS, MAX_ANCHORS, MAX_RESOLUTION_VOTING_SECS,
    MIN_MAINNET_RESOLUTION_VOTING_SECS,
};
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
/// How deep a decision has to be backed by the pinned peers before it is final (ANCHORS.md 3.4).
pub const FINAL_COUNT: u8 = 8;
/// Most conflicting/late alarms remembered per finalized step.
pub const MAX_ALARMS_PER_STEP: usize = 8;
/// Most alarms kept in all. Alarms are cleared by a new epoch; past this number no more are added.
pub const MAX_ALARMS: usize = 256;
/// Steps a node decides in one pass at most (catching up after a long absence takes several).
const MAX_STEPS_PER_PASS: usize = 256;
/// A pinned peer's answer counts for this long.
pub const REPORT_MAX_AGE_MS: u64 = 600_000;
/// Most decided steps a peer's answer may list.
pub const MAX_REPORT_STEPS: usize = 65_536;
/// Most ripe resolution ids a peer's answer may list.
pub const MAX_REPORT_RIPE: usize = 64;
/// Maximum propagation/clock-skew grace past a resolution's `deadline_ms` for seeing it complete
/// on mainnet (5 minutes, matching `MAX_FUTURE_SKEW_MS`). Scaled down on short-notice testnets.
pub const DEADLINE_SKEW_GRACE_MS: u64 = 300_000;
/// Resolutions queued for alarm recheck per pass.
pub const MAX_OLD_CHECKS_PER_PASS: usize = 256;
/// Maximum queued alarm recheck ids.
const MAX_OLD_CHECKS_WAITING: usize = 4096;
/// Maximum turns `ChainStore::advance` runs to load records of newly admitted members.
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
    /// The notice period. 0: no notice period (tests / single-owner private networks).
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

    /// Minimum allowed custom `voting_secs` for a resolution in this network:
    /// 3 days on mainnet (`notice_secs = 3d`), `notice_secs` on shorter-notice testnets, or 1s when
    /// `notice_secs == 0`.
    pub fn min_voting_secs(&self) -> u64 {
        if self.notice_secs == 0 {
            1
        } else {
            self.notice_secs.min(MIN_MAINNET_RESOLUTION_VOTING_SECS).max(1)
        }
    }

    /// Maximum allowed custom `voting_secs`: 30 days.
    pub fn max_voting_secs(&self) -> u64 {
        MAX_RESOLUTION_VOTING_SECS
    }

    /// Default `voting_secs` when omitted in CLI: 7 days.
    pub fn default_voting_secs(&self) -> u64 {
        DEFAULT_RESOLUTION_VOTING_SECS
    }

    /// Local clock skew grace past `deadline_ms` before refusing to start notice on a newly-complete
    /// resolution. 5 minutes on mainnet; scaled down to `notice_ms / 2` on fast test networks so
    /// short expiration tests do not wait 5 minutes.
    pub fn deadline_grace_ms(&self) -> u64 {
        if self.notice_secs == 0 {
            0
        } else {
            DEADLINE_SKEW_GRACE_MS.min(self.notice_ms() / 2)
        }
    }

    /// Lookback window (ms) for active `council.propose` records during a normal pass.
    pub fn active_propose_window_ms(&self) -> u64 {
        MAX_RESOLUTION_VOTING_SECS
            .saturating_add(self.notice_secs)
            .saturating_add(GRACE_SECS)
            .saturating_add(2 * 86_400)
            .saturating_mul(1000)
    }

    /// A definition that names nobody: no anchor nodes now, and nobody who could ever name any.
    fn names_nobody(&self) -> bool {
        self.genesis_keys.is_empty() && self.seeds.is_empty()
    }
}

/// One stored governance record (`council.appoint`, `council.propose`, or `council.vote`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CouncilEvent {
    /// Emergency genesis-key (`sub_epoch == 0`) or child-delegate (`sub_epoch >= 1`) appointment (`seq == 0`, `epoch >= 1`).
    Appoint {
        event_id: String,
        author: String,
        network: String,
        epoch: u64,
        sub_epoch: u64,
        anchors: Vec<String>,
        rules_version: Option<u32>,
        delegate_keys: Vec<String>,
        delegates_required: u32,
    },
    /// Independent council resolution (`resolution_id == event_id`).
    Propose {
        resolution_id: String,
        proposer: String,
        created_at: u64,
        network: String,
        epoch: u64,
        sub_epoch: u64,
        add: Vec<String>,
        remove: Vec<String>,
        rules_version: Option<u32>,
        reason: String,
        voting_secs: u64,
    },
    /// Explicit ballot on a specific `resolution_id`.
    Vote {
        event_id: String,
        voter: String,
        created_at: u64,
        network: String,
        resolution_id: String,
        choice: CouncilVoteChoice,
        rev: u32,
        reason: String,
    },
}

/// How many members of a list of `n` are required to pass a resolution:
/// - `n = 1` -> `1`
/// - `n = 2` -> `2` (unanimous)
/// - `n = 3` -> `2` (2-of-3 tolerance for 1 offline founding anchor; any two quorums still overlap)
/// - `n >= 4` -> `floor(2n / 3) + 1` (strictly more than two thirds)
pub fn need(n: usize) -> usize {
    match n {
        0 => 1,
        3 => 2,
        _ => 2 * n / 3 + 1,
    }
}

/// How many active `reject` votes mathematically block a resolution from reaching quorum
/// without someone changing their vote (`n - need(n) + 1`).
pub fn reject_blocking_threshold(n: usize) -> usize {
    if n == 0 {
        1
    } else {
        n.saturating_sub(need(n)).saturating_add(1)
    }
}

/// Deterministic id for a genesis appointment (`seq == 0`).
pub fn genesis_appointment_id(network: &str, epoch: u64, anchors: &[String]) -> String {
    genesis_appointment_id_with_rules(network, epoch, anchors, None)
}

/// Deterministic id for a genesis appointment (`seq == 0`), binding `rules_version` only when
/// upgrading past baseline [`crate::network::RULES_VERSION`] so legacy appointment IDs stay identical.
pub fn genesis_appointment_id_with_rules(
    network: &str,
    epoch: u64,
    anchors: &[String],
    rules_version: Option<u32>,
) -> String {
    genesis_appointment_id_full(network, epoch, 0, anchors, rules_version, &[], 0)
}

/// Deterministic id for any root (`sub_epoch == 0`) or child (`sub_epoch >= 1`) appointment,
/// preserving byte-identical IDs for legacy root appointments without `delegate_keys`.
pub fn genesis_appointment_id_full(
    network: &str,
    epoch: u64,
    sub_epoch: u64,
    anchors: &[String],
    rules_version: Option<u32>,
    delegate_keys: &[String],
    delegates_required: u32,
) -> String {
    let mut h = Sha256::new();
    h.update(b"bsb-mesh:council:v1\n");
    h.update(network.as_bytes());
    h.update(format!("\n{epoch}\n0\n").as_bytes());
    h.update(anchors.join(",").as_bytes());
    if let Some(rv) = rules_version {
        if rv > crate::network::RULES_VERSION {
            h.update(format!("\nrv={rv}").as_bytes());
        }
    }
    if sub_epoch > 0 {
        h.update(format!("\nsub={sub_epoch}").as_bytes());
    }
    if !delegate_keys.is_empty() {
        h.update(format!("\ndel={delegates_required}:{}", delegate_keys.join(",")).as_bytes());
    }
    hex::encode(h.finalize())
}

/// Whether a `council.propose` record is a **pure unilateral self-resignation**:
/// no additions, no rules upgrade, and `remove` contains strictly the proposer's own key.
///
/// Unilateral self-resignations require only the resigning anchor's own `Approve` ballot (1/1)
/// and immediately enter the network's notice period (`council_notice_secs`), subject to the
/// invariant that at least one anchor node must remain (`apply_delta` rejects emptying the roster).
/// Other anchors cannot block or hijack a self-resignation; only the resigning anchor (by
/// retracting during the notice period) or the emergency genesis key (`council.appoint`) can halt
/// it before settlement.
pub fn is_self_resignation(
    proposer: &str,
    add: &[String],
    remove: &[String],
    rules_version: Option<u32>,
) -> bool {
    add.is_empty() && rules_version.is_none() && remove.len() == 1 && remove[0] == proposer
}

/// Apply an independent resolution's `(add, remove)` delta to a sorted anchor roster `list`.
/// Returns `Some(next_list)` iff the resulting roster differs from `list` and has `1..=MAX_ANCHORS`
/// members.
pub fn apply_delta(list: &[String], add: &[String], remove: &[String]) -> Option<Vec<String>> {
    let mut set: BTreeSet<String> = list.iter().cloned().collect();
    for k in remove {
        set.remove(k);
    }
    for k in add {
        set.insert(k.clone());
    }
    if set.is_empty() || set.len() > MAX_ANCHORS {
        return None;
    }
    let next: Vec<String> = set.into_iter().collect();
    if next.as_slice() == list {
        None
    } else {
        Some(next)
    }
}

/// Apply an independent resolution's `(add, remove)` roster delta and optional `target_rules_v`
/// upgrade to `(list, current_rules_v)`.
///
/// - When `target_rules_v` is `Some(v)`, requires `v > current_rules_v` and
///   `v <= MAX_FUTURE_RULES_VERSION`.
/// - A pure rules-upgrade resolution (`add.is_empty() && remove.is_empty()`) keeps `list` unchanged
///   as long as `1..=MAX_ANCHORS` and `target_rules_v.is_some()`.
pub fn apply_transition(
    list: &[String],
    current_rules_v: u32,
    add: &[String],
    remove: &[String],
    target_rules_v: Option<u32>,
) -> Option<(Vec<String>, u32)> {
    let cur_v = current_rules_v.max(crate::network::RULES_VERSION);
    let next_v = match target_rules_v {
        Some(v) => {
            if v <= cur_v || v > crate::network::MAX_FUTURE_RULES_VERSION {
                return None;
            }
            v
        }
        None => cur_v,
    };
    let next_list = if add.is_empty() && remove.is_empty() {
        target_rules_v?;
        if list.is_empty() || list.len() > MAX_ANCHORS {
            return None;
        }
        list.to_vec()
    } else {
        apply_delta(list, add, remove)?
    };
    Some((next_list, next_v))
}

/// Where an `(epoch, sub_epoch)` starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochStart {
    pub epoch: u64,
    pub sub_epoch: u64,
    /// The appointment's id; `"definition"` for `(0, 0)`.
    pub id: String,
    pub list: Vec<String>,
    /// Active rules version set by this epoch start (`>= RULES_VERSION`).
    pub rules_version: u32,
    /// The root genesis keys (`sub_epoch == 0`) or child delegate keys (`sub_epoch >= 1`) that signed it.
    pub signers: BTreeSet<String>,
    /// Child/delegate genesis keys authorized by the active root epoch (`empty` when none / revoked).
    pub delegate_keys: Vec<String>,
    /// Threshold of `delegate_keys` required to enact a child appointment (`0` when `delegate_keys` is empty).
    pub delegates_required: u32,
}

type RootGroupKey<'a> = (u64, &'a [String], u32, &'a [String], u32);

fn valid_delegate_group(delegate_keys: &[String], delegates_required: u32) -> bool {
    if delegate_keys.is_empty() {
        delegates_required == 0
    } else {
        delegate_keys.len() <= crate::network::MAX_GENESIS_KEYS
            && delegates_required >= 1
            && (delegates_required as usize) <= delegate_keys.len()
            && delegate_keys.iter().all(|k| is_id(k))
            && delegate_keys.windows(2).all(|w| w[0] < w[1])
    }
}

/// Extract the `delegate_keys` authorized by the highest complete parent (`sub_epoch == 0`)
/// appointment among `events` (used by two-phase DB loading so child records are fetched even when
/// they arrived out-of-order before their parent certificate).
pub fn active_delegate_keys_from_root_records(
    network_id: &str,
    genesis_keys: &[String],
    genesis_required: usize,
    events: &[CouncilEvent],
) -> Vec<String> {
    let required = genesis_required.max(1);
    let mut signed: BTreeMap<RootGroupKey<'_>, BTreeSet<&str>> = BTreeMap::new();
    for ev in events {
        let CouncilEvent::Appoint {
            author,
            network,
            epoch,
            sub_epoch,
            anchors,
            rules_version,
            delegate_keys,
            delegates_required,
            ..
        } = ev
        else {
            continue;
        };
        if *epoch == 0
            || *sub_epoch != 0
            || network != network_id
            || anchors.is_empty()
            || !valid_delegate_group(delegate_keys, *delegates_required)
            || !genesis_keys.iter().any(|k| k == author)
        {
            continue;
        }
        let rv = rules_version
            .unwrap_or(crate::network::RULES_VERSION)
            .max(crate::network::RULES_VERSION);
        if rv > crate::network::MAX_FUTURE_RULES_VERSION {
            continue;
        }
        signed
            .entry((
                *epoch,
                anchors.as_slice(),
                rv,
                delegate_keys.as_slice(),
                *delegates_required,
            ))
            .or_default()
            .insert(author.as_str());
    }
    let mut best: Option<(u64, &[String])> = None;
    for ((epoch, _, _, del_keys, _), signers) in &signed {
        if signers.len() >= required && best.map(|(e, _)| *epoch > e).unwrap_or(true) {
            best = Some((*epoch, *del_keys));
        }
    }
    best.map(|(_, ks)| ks.to_vec()).unwrap_or_default()
}

/// Two-stage parent/child `(epoch, sub_epoch)` resolution:
/// 1. Find the complete root appointment (`sub_epoch == 0`, signed by `>= required` keys in
///    `rules.genesis_keys`) with the highest `epoch` (tie-breaking canonically). Without one,
///    `(epoch = 0, sub_epoch = 0)` starts from `rules.seeds` with no child delegates.
/// 2. If the winning root appointment authorizes `delegate_keys` (`delegates_required >= 1`), look
///    for complete child appointments (`epoch == root.epoch`, `sub_epoch >= 1`, `delegate_keys == []`,
///    `rules_version >= root.rules_version`, signed by `>= delegates_required` keys in
///    `root.delegate_keys`) and pick the highest `sub_epoch` (tie-breaking canonically).
///    Because `root.epoch` dominates lexicographically, signing `root.epoch + 1` with the root
///    certificate(s) immediately revokes/rotates all child keys regardless of how high `sub_epoch`
///    a compromised child key signed.
pub fn epoch_start(rules: &CouncilRules, events: &[CouncilEvent]) -> EpochStart {
    let required = rules.required.max(1);
    let mut root_signed: BTreeMap<RootGroupKey<'_>, BTreeSet<&str>> = BTreeMap::new();
    for ev in events {
        let CouncilEvent::Appoint {
            author,
            network,
            epoch,
            sub_epoch,
            anchors,
            rules_version,
            delegate_keys,
            delegates_required,
            ..
        } = ev
        else {
            continue;
        };
        if *epoch == 0
            || *sub_epoch != 0
            || network != &rules.network_id
            || anchors.is_empty()
            || !valid_delegate_group(delegate_keys, *delegates_required)
            || !rules.genesis_keys.iter().any(|k| k == author)
        {
            continue;
        }
        let rv = rules_version
            .unwrap_or(crate::network::RULES_VERSION)
            .max(crate::network::RULES_VERSION);
        if rv > crate::network::MAX_FUTURE_RULES_VERSION {
            continue;
        }
        root_signed
            .entry((
                *epoch,
                anchors.as_slice(),
                rv,
                delegate_keys.as_slice(),
                *delegates_required,
            ))
            .or_default()
            .insert(author.as_str());
    }
    let mut best_root: Option<(RootGroupKey<'_>, &BTreeSet<&str>)> = None;
    for (&k, signers) in &root_signed {
        if signers.len() >= required && best_root.map(|(bk, _)| k.0 > bk.0).unwrap_or(true) {
            best_root = Some((k, signers));
        }
    }

    let Some(((root_epoch, root_anchors, root_rv, del_keys, del_req), root_signers)) = best_root
    else {
        let mut list = rules.seeds.clone();
        list.sort();
        list.dedup();
        return EpochStart {
            epoch: 0,
            sub_epoch: 0,
            id: "definition".into(),
            list,
            rules_version: crate::network::RULES_VERSION,
            signers: BTreeSet::new(),
            delegate_keys: Vec::new(),
            delegates_required: 0,
        };
    };

    if !del_keys.is_empty() && del_req >= 1 {
        let child_req = del_req as usize;
        let mut child_signed: BTreeMap<(u64, &[String], u32), BTreeSet<&str>> = BTreeMap::new();
        for ev in events {
            let CouncilEvent::Appoint {
                author,
                network,
                epoch,
                sub_epoch,
                anchors,
                rules_version,
                delegate_keys,
                delegates_required,
                ..
            } = ev
            else {
                continue;
            };
            if *epoch != root_epoch
                || *sub_epoch == 0
                || network != &rules.network_id
                || anchors.is_empty()
                || !delegate_keys.is_empty()
                || *delegates_required != 0
                || !del_keys.iter().any(|k| k == author)
            {
                continue;
            }
            let rv = rules_version.unwrap_or(root_rv).max(crate::network::RULES_VERSION);
            if rv < root_rv || rv > crate::network::MAX_FUTURE_RULES_VERSION {
                continue;
            }
            child_signed
                .entry((*sub_epoch, anchors.as_slice(), rv))
                .or_default()
                .insert(author.as_str());
        }
        let mut best_child: Option<((u64, &[String], u32), &BTreeSet<&str>)> = None;
        for (&ck, signers) in &child_signed {
            if signers.len() >= child_req
                && best_child.map(|(bck, _)| ck.0 > bck.0).unwrap_or(true)
            {
                best_child = Some((ck, signers));
            }
        }
        if let Some(((sub_ep, child_anchors, child_rv), child_signers)) = best_child {
            return EpochStart {
                epoch: root_epoch,
                sub_epoch: sub_ep,
                id: genesis_appointment_id_full(
                    &rules.network_id,
                    root_epoch,
                    sub_ep,
                    child_anchors,
                    Some(child_rv),
                    del_keys,
                    del_req,
                ),
                list: child_anchors.to_vec(),
                rules_version: child_rv,
                signers: child_signers.iter().map(|s| s.to_string()).collect(),
                delegate_keys: del_keys.to_vec(),
                delegates_required: del_req,
            };
        }
    }

    EpochStart {
        epoch: root_epoch,
        sub_epoch: 0,
        id: genesis_appointment_id_full(
            &rules.network_id,
            root_epoch,
            0,
            root_anchors,
            Some(root_rv),
            del_keys,
            del_req,
        ),
        list: root_anchors.to_vec(),
        rules_version: root_rv,
        signers: root_signers.iter().map(|s| s.to_string()).collect(),
        delegate_keys: del_keys.to_vec(),
        delegates_required: del_req,
    }
}

#[derive(Debug, Clone, Copy)]
struct PropRef<'a> {
    resolution_id: &'a str,
    proposer: &'a str,
    created_at: u64,
    epoch: u64,
    sub_epoch: u64,
    add: &'a [String],
    remove: &'a [String],
    rules_version: Option<u32>,
    reason: &'a str,
    voting_secs: u64,
}

impl<'a> PropRef<'a> {
    fn deadline_ms(&self) -> u64 {
        self.created_at.saturating_add(self.voting_secs.saturating_mul(1000))
    }

    fn canonical_key(&self) -> (u64, &'a str) {
        (self.created_at, self.resolution_id)
    }
}

#[derive(Debug, Clone, Copy)]
struct VoteRef<'a> {
    event_id: &'a str,
    created_at: u64,
    choice: CouncilVoteChoice,
    rev: u32,
    reason: &'a str,
}

#[derive(Debug, Clone)]
struct LiveBallot<'a> {
    choice: CouncilVoteChoice,
    rev: u32,
    voted_at_ms: u64,
    reason: &'a str,
    is_proposer: bool,
}

/// Indexed view of `council.propose` and `council.vote` events for one network.
struct ResolutionIndex<'a> {
    props: BTreeMap<&'a str, PropRef<'a>>,
    by_epoch: HashMap<(u64, u64), Vec<&'a str>>,
    votes: HashMap<(&'a str, &'a str), Vec<VoteRef<'a>>>,
    /// The ballots as rule set 9 counts them: an approval dated after the deadline is dropped
    /// before the rest is put in order, so it displaces nothing.
    votes9: HashMap<(&'a str, &'a str), Vec<VoteRef<'a>>>,
    /// `(resolution, voter)`: the voter signed an approval of the resolution dated up to its
    /// deadline, whatever else they signed.
    approved_in_time: BTreeSet<(&'a str, &'a str)>,
}

impl<'a> ResolutionIndex<'a> {
    fn new(rules: &'a CouncilRules, events: &'a [CouncilEvent]) -> Self {
        let min_v = rules.min_voting_secs();
        let max_v = rules.max_voting_secs();
        let mut props: BTreeMap<&'a str, PropRef<'a>> = BTreeMap::new();
        let mut by_epoch: HashMap<(u64, u64), Vec<&'a str>> = HashMap::new();
        let mut votes: HashMap<(&'a str, &'a str), Vec<VoteRef<'a>>> = HashMap::new();

        for ev in events {
            match ev {
                CouncilEvent::Appoint { .. } => {}
                CouncilEvent::Propose {
                    resolution_id,
                    proposer,
                    created_at,
                    network,
                    epoch,
                    sub_epoch,
                    add,
                    remove,
                    rules_version,
                    reason,
                    voting_secs,
                } => {
                    if network != &rules.network_id
                        || (*epoch == 0 && *sub_epoch > 0)
                        || *voting_secs < min_v
                        || *voting_secs > max_v
                        || (add.is_empty() && remove.is_empty() && rules_version.is_none())
                    {
                        continue;
                    }
                    if props.contains_key(resolution_id.as_str()) {
                        continue;
                    }
                    let pr = PropRef {
                        resolution_id: resolution_id.as_str(),
                        proposer: proposer.as_str(),
                        created_at: *created_at,
                        epoch: *epoch,
                        sub_epoch: *sub_epoch,
                        add: add.as_slice(),
                        remove: remove.as_slice(),
                        rules_version: *rules_version,
                        reason: reason.as_str(),
                        voting_secs: *voting_secs,
                    };
                    props.insert(pr.resolution_id, pr);
                    by_epoch.entry((*epoch, *sub_epoch)).or_default().push(pr.resolution_id);
                }
                CouncilEvent::Vote {
                    event_id,
                    voter,
                    created_at,
                    network,
                    resolution_id,
                    choice,
                    rev,
                    reason,
                } => {
                    if network != &rules.network_id || *rev == 0 {
                        continue;
                    }
                    votes.entry((resolution_id.as_str(), voter.as_str())).or_default().push(VoteRef {
                        event_id: event_id.as_str(),
                        created_at: *created_at,
                        choice: *choice,
                        rev: *rev,
                        reason: reason.as_str(),
                    });
                }
            }
        }
        // What rule set 9 and the test of a reported step look at, taken before the ballots are
        // put in order: an approval dated after the deadline counts for nothing.
        let mut approved_in_time: BTreeSet<(&'a str, &'a str)> = BTreeSet::new();
        let mut votes9: HashMap<(&'a str, &'a str), Vec<VoteRef<'a>>> = HashMap::new();
        for ((res_id, voter), vs) in votes.iter() {
            let deadline = props.get(res_id).map(|p| p.deadline_ms());
            let timely = |v: &VoteRef<'a>| {
                v.choice != CouncilVoteChoice::Approve || deadline.is_none_or(|d| v.created_at <= d)
            };
            if deadline.is_some()
                && vs.iter().any(|v| v.choice == CouncilVoteChoice::Approve && timely(v))
            {
                approved_in_time.insert((*res_id, *voter));
            }
            votes9.insert((*res_id, *voter), vs.iter().copied().filter(|v| timely(v)).collect());
        }
        // Normalize per-(resolution, voter) ballots into a strictly monotonic `rev` sequence with
        // non-decreasing `created_at` so a voter cannot backdate a higher-rev Reject earlier than
        // their own prior Approve (or earlier than their own proposal if proposer).
        for map in [&mut votes, &mut votes9] {
            for ((res_id, voter), vs) in map.iter_mut() {
                vs.sort_by(|a, b| {
                    (a.rev, a.created_at, a.event_id).cmp(&(b.rev, b.created_at, b.event_id))
                });
                let mut deduped: Vec<VoteRef<'a>> = Vec::with_capacity(vs.len());
                for v in vs.drain(..) {
                    if let Some(last) = deduped.last_mut() {
                        if last.rev == v.rev {
                            *last = v;
                            continue;
                        }
                    }
                    deduped.push(v);
                }
                let min_proposer_ts = props
                    .get(res_id)
                    .filter(|p| p.proposer == *voter)
                    .map(|p| p.created_at);
                let mut monotonic: Vec<VoteRef<'a>> = Vec::with_capacity(deduped.len());
                for v in deduped {
                    if let Some(min_ts) = min_proposer_ts {
                        if v.created_at < min_ts {
                            continue;
                        }
                    }
                    if let Some(prev) = monotonic.last() {
                        if v.created_at < prev.created_at {
                            continue;
                        }
                    }
                    monotonic.push(v);
                }
                *vs = monotonic;
            }
        }
        // Keep deterministic canonical order `(created_at, resolution_id)` inside every epoch.
        for ids in by_epoch.values_mut() {
            ids.sort_by(|a, b| props[a].canonical_key().cmp(&props[b].canonical_key()));
        }
        ResolutionIndex { props, by_epoch, votes, votes9, approved_in_time }
    }

    /// Every voter's ballots on every resolution, in order, as the rules version in force counts
    /// them (formal/BsbMeshRules/Council.lean: `normalized`, `normalized9`).
    fn ballots(&self, rules_v: u32) -> &HashMap<(&'a str, &'a str), Vec<VoteRef<'a>>> {
        if rules_v >= crate::network::RULES_V9 {
            &self.votes9
        } else {
            &self.votes
        }
    }

    fn get(&self, resolution_id: &str) -> Option<PropRef<'a>> {
        self.props.get(resolution_id).copied()
    }

    fn epoch_resolutions(&self, epoch_pair: (u64, u64)) -> Vec<PropRef<'a>> {
        self.by_epoch
            .get(&epoch_pair)
            .map(|ids| ids.iter().filter_map(|id| self.props.get(id).copied()).collect())
            .unwrap_or_default()
    }

    /// Member `voter`'s current LWW ballot on `prop`:
    /// - `Approve` ballots only count if `created_at <= prop.deadline_ms()`;
    /// - `Reject` and `Abstain` ballots count at any time (so an anchor can retract approval even
    ///   when a 3-day notice period extends past `deadline_ms`);
    /// - If `voter` cast no explicit vote and is `prop.proposer`, yields implicit `(Approve, rev=0)`.
    fn live_ballot(&self, prop: PropRef<'a>, voter: &str, rules_v: u32) -> Option<LiveBallot<'a>> {
        let deadline = prop.deadline_ms();
        let best_vote = self.ballots(rules_v).get(&(prop.resolution_id, voter)).and_then(|vs| {
            vs.iter()
                .filter(|v| v.choice != CouncilVoteChoice::Approve || v.created_at <= deadline)
                .max_by(|a, b| {
                    (a.rev, a.created_at, a.event_id).cmp(&(b.rev, b.created_at, b.event_id))
                })
        });
        if let Some(v) = best_vote {
            Some(LiveBallot {
                choice: v.choice,
                rev: v.rev,
                voted_at_ms: v.created_at,
                reason: v.reason,
                is_proposer: voter == prop.proposer,
            })
        } else if voter == prop.proposer {
            Some(LiveBallot {
                choice: CouncilVoteChoice::Approve,
                rev: 0,
                voted_at_ms: prop.created_at,
                reason: "",
                is_proposer: true,
            })
        } else {
            None
        }
    }

    /// Member's highest explicit `council.vote` revision on `prop` (for CLI next-rev calculation).
    fn max_explicit_rev(&self, resolution_id: &str, voter: &str) -> u32 {
        self.votes
            .get(&(resolution_id, voter))
            .and_then(|vs| vs.iter().map(|v| v.rev).max())
            .unwrap_or(0)
    }

    /// Live LWW completeness check against `(list, current_rules_v)` (used while undecided or in
    /// the notice period).
    fn is_complete_now(
        &self,
        epoch_pair: (u64, u64),
        list: &[String],
        current_rules_v: u32,
        allowed_proposers: &BTreeSet<String>,
        resolution_id: &str,
    ) -> Option<(PropRef<'a>, Vec<String>, u32)> {
        if list.is_empty() {
            return None;
        }
        let prop = self.get(resolution_id)?;
        if (prop.epoch, prop.sub_epoch) != epoch_pair || !allowed_proposers.contains(prop.proposer) {
            return None;
        }
        let (next, next_rv) =
            apply_transition(list, current_rules_v, prop.add, prop.remove, prop.rules_version)?;
        if is_self_resignation(prop.proposer, prop.add, prop.remove, prop.rules_version) {
            if !list.iter().any(|m| m == prop.proposer) {
                return None;
            }
            let self_approved = matches!(
                self.live_ballot(prop, prop.proposer, current_rules_v),
                Some(b) if b.choice == CouncilVoteChoice::Approve
            );
            return self_approved.then_some((prop, next, next_rv));
        }
        let approves = list
            .iter()
            .filter(|m| {
                matches!(
                    self.live_ballot(prop, m.as_str(), current_rules_v),
                    Some(b) if b.choice == CouncilVoteChoice::Approve
                )
            })
            .count();
        (approves >= need(list.len())).then_some((prop, next, next_rv))
    }

    /// Do the records bear out a step somebody else reports as decided (pinned peers, a chain
    /// kept in the database, another node the operator names)? They do when at least
    /// `need(list.len())` members of `list` backed the resolution: proposed it, or signed an
    /// approval of it dated up to its deadline, whatever they signed afterwards. (A
    /// self-resignation: its proposer is on `list`.)
    ///
    /// The ballots are deliberately not replayed here. A ballot carries the date its signer
    /// wrote, so a member whose approval was needed could, long after a step was final, sign
    /// one more ballot dated back, and a replay no longer found the quorum: a node that joined
    /// later could not take the step from anybody. No replay repairs that, because the records
    /// of a step that passed, plus such a ballot, are exactly the records of a resolution that
    /// never had its quorum (formal/BsbMeshRules/Council.lean, `no_check_keeps_both_promises`).
    /// Whether the quorum held at one moment and through the notice period was judged by the
    /// nodes that were there. What the records still show is that enough members signed, and no
    /// record that arrives later takes that away (`later_records_cannot_unbear`). It holds for
    /// every step that was decided under either rule set
    /// (`what_was_complete_under_rules8_is_borne_out`), so it is the same for all of them.
    fn is_borne_out_historical(
        &self,
        epoch_pair: (u64, u64),
        list: &[String],
        current_rules_v: u32,
        allowed_proposers: &BTreeSet<String>,
        resolution_id: &str,
    ) -> Option<(PropRef<'a>, Vec<String>, u32)> {
        if list.is_empty() {
            return None;
        }
        let prop = self.get(resolution_id)?;
        if (prop.epoch, prop.sub_epoch) != epoch_pair || !allowed_proposers.contains(prop.proposer) {
            return None;
        }
        let (next, next_rv) =
            apply_transition(list, current_rules_v, prop.add, prop.remove, prop.rules_version)?;
        if is_self_resignation(prop.proposer, prop.add, prop.remove, prop.rules_version) {
            return list.iter().any(|m| m == prop.proposer).then_some((prop, next, next_rv));
        }
        let backers = list
            .iter()
            .filter(|m| {
                m.as_str() == prop.proposer
                    || self.approved_in_time.contains(&(prop.resolution_id, m.as_str()))
            })
            .count();
        (backers >= need(list.len())).then_some((prop, next, next_rv))
    }

    /// Simultaneous historical quorum check against `(list, current_rules_v)`:
    /// verifies that there existed at least one timestamp `t <= prop.deadline_ms()` at which
    /// `>= need(list.len())` distinct members of `list` *simultaneously* held `Approve` as their
    /// highest-`rev` monotonic ballot with `created_at <= t` (or, for unilateral self-resignation,
    /// that `prop.proposer` was on `list` and held `Approve` at some `t <= deadline_ms`).
    ///
    /// Used for alarms only. It is NOT the test of a reported step: one ballot signed later and
    /// dated back changes its answer (see `is_borne_out_historical`).
    fn held_quorum_simultaneously(
        &self,
        epoch_pair: (u64, u64),
        list: &[String],
        current_rules_v: u32,
        allowed_proposers: &BTreeSet<String>,
        resolution_id: &str,
    ) -> Option<(PropRef<'a>, Vec<String>, u32)> {
        if list.is_empty() {
            return None;
        }
        let prop = self.get(resolution_id)?;
        if (prop.epoch, prop.sub_epoch) != epoch_pair || !allowed_proposers.contains(prop.proposer) {
            return None;
        }
        let (next, next_rv) =
            apply_transition(list, current_rules_v, prop.add, prop.remove, prop.rules_version)?;
        let deadline = prop.deadline_ms();
        let ballots = self.ballots(current_rules_v);
        let is_self_resign =
            is_self_resignation(prop.proposer, prop.add, prop.remove, prop.rules_version);
        if is_self_resign && !list.iter().any(|m| m == prop.proposer) {
            return None;
        }
        let req = if is_self_resign { 1 } else { need(list.len()) };

        let mut candidate_ts = BTreeSet::new();
        if prop.created_at <= deadline {
            candidate_ts.insert(prop.created_at);
        }
        if is_self_resign {
            if let Some(vs) = ballots.get(&(prop.resolution_id, prop.proposer)) {
                for v in vs {
                    if v.choice == CouncilVoteChoice::Approve && v.created_at <= deadline {
                        candidate_ts.insert(v.created_at);
                    }
                }
            }
        } else {
            for m in list {
                if let Some(vs) = ballots.get(&(prop.resolution_id, m.as_str())) {
                    for v in vs {
                        if v.choice == CouncilVoteChoice::Approve && v.created_at <= deadline {
                            candidate_ts.insert(v.created_at);
                        }
                    }
                }
            }
        }

        let held_quorum_simultaneously = candidate_ts.into_iter().any(|t| {
            if is_self_resign {
                let latest = ballots
                    
                    .get(&(prop.resolution_id, prop.proposer))
                    .and_then(|vs| vs.iter().rfind(|v| v.created_at <= t));
                return match latest {
                    Some(v) => v.choice == CouncilVoteChoice::Approve,
                    None => prop.created_at <= t,
                };
            }
            let approves_at_t = list
                .iter()
                .filter(|m| {
                    let latest = ballots.get(&(prop.resolution_id, m.as_str())).and_then(|vs| {
                        vs.iter().rfind(|v| v.created_at <= t)
                    });
                    match latest {
                        Some(v) => v.choice == CouncilVoteChoice::Approve,
                        None => m.as_str() == prop.proposer && prop.created_at <= t,
                    }
                })
                .count();
            approves_at_t >= req
        });

        held_quorum_simultaneously.then_some((prop, next, next_rv))
    }

    /// All unsettled resolutions in `epoch` currently complete against `(list, current_rules_v)`,
    /// sorted canonically by `(created_at, resolution_id)`.
    fn complete_unsettled(
        &self,
        epoch_pair: (u64, u64),
        list: &[String],
        current_rules_v: u32,
        allowed_proposers: &BTreeSet<String>,
        settled: &BTreeSet<&str>,
    ) -> Vec<(PropRef<'a>, Vec<String>, u32)> {
        if list.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for prop in self.epoch_resolutions(epoch_pair) {
            if settled.contains(prop.resolution_id) {
                continue;
            }
            if let Some(hit) = self.is_complete_now(
                epoch_pair,
                list,
                current_rules_v,
                allowed_proposers,
                prop.resolution_id,
            ) {
                out.push(hit);
            }
        }
        out
    }
}

/// One settled roster transition in a node's chain (`bsb-mesh.council.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecidedStep {
    pub seq: u64,
    /// The independent `council.propose` `event_id` that settled at this step.
    pub resolution_id: String,
    #[serde(default)]
    pub add: Vec<String>,
    #[serde(default)]
    pub remove: Vec<String>,
    /// Optional in-network rules version activated by this step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_version: Option<u32>,
    /// Resulting sorted unique anchor roster after applying this resolution.
    pub anchors: Vec<String>,
    /// This node's clock when it decided this step.
    pub decided_at_ms: u64,
    /// False while the decision is fresh: reconciles conflicting outcomes with pinned peers,
    /// and is not applied until `is_final == true`.
    pub is_final: bool,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alarm {
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub sub_epoch: u64,
    pub seq: u64,
    pub resolution_id: String,
    /// `"expired_backdated_quorum"`, `"former_roster_quorum"` or `"unsupported_rules_upgrade"`.
    pub kind: String,
    pub seen_at_ms: u64,
}

/// One decided step as a node tells its peers in `GET /fed/v1/council`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepReport {
    pub seq: u64,
    pub resolution_id: String,
    #[serde(default)]
    pub is_final: bool,
}

/// What a node says about its own chain (`GET /fed/v1/council`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerReport {
    pub network_id: String,
    pub established: bool,
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub sub_epoch: u64,
    pub epoch_start: String,
    /// Its decided transitions, in order from seq 1.
    #[serde(default)]
    pub decided: Vec<StepReport>,
    /// Unsettled resolutions whose notice period is over on this node and that are still complete.
    #[serde(default)]
    pub ripe: BTreeSet<String>,
    /// For each decided step that is not final: how deep its pinned peers back it.
    #[serde(default)]
    pub counts: BTreeMap<u64, u8>,
}

fn is_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl PeerReport {
    /// Is this an answer an honest node could have given?
    pub fn is_well_formed(&self) -> bool {
        (self.epoch_start == "definition" || is_id(&self.epoch_start))
            && !(self.epoch == 0 && self.sub_epoch > 0)
            && self.sub_epoch <= crate::protocol::MAX_APPOINT_SEQ
            && self.network_id.len() <= 64
            && self.decided.len() <= MAX_REPORT_STEPS
            && self
                .decided
                .iter()
                .enumerate()
                .all(|(i, s)| s.seq == i as u64 + 1 && is_id(&s.resolution_id))
            && self.decided.windows(2).all(|w| w[0].is_final || !w[1].is_final)
            && self.counts.len() <= self.decided.len()
            && self.ripe.len() <= MAX_REPORT_RIPE
            && self.ripe.iter().all(|id| is_id(id))
    }
}

/// What a node knows from its pinned peers at the moment it advances its chain.
#[derive(Debug, Clone, Default)]
pub struct PeerView {
    /// How many pinned peers the node is configured with (whether or not they answered).
    pub pinned_total: usize,
    /// The answers of the pinned peers that gave one recently.
    pub reports: Vec<PeerReport>,
    /// Latest moment (this node's clock) at which the node had pulled everything more than half of
    /// its pinned peers had to offer.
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

    fn on_same_epoch<'a>(&'a self, c: &'a ChainState) -> impl Iterator<Item = &'a PeerReport> + 'a {
        self.reports.iter().filter(move |r| {
            r.established
                && r.network_id == c.network_id
                && r.epoch == c.epoch
                && r.sub_epoch == c.sub_epoch
                && r.epoch_start == c.epoch_start
        })
    }

    /// How many pinned peers report which `resolution_id` for step `seq`: id -> (all, of them final).
    fn tally(&self, c: &ChainState, seq: u64) -> BTreeMap<String, (usize, usize)> {
        let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        if seq == 0 {
            return counts;
        }
        for r in self.on_same_epoch(c) {
            if let Some(step) = r.decided.get(seq as usize - 1).filter(|s| s.seq == seq) {
                let e = counts.entry(step.resolution_id.clone()).or_default();
                e.0 += 1;
                e.1 += usize::from(step.is_final);
            }
        }
        counts
    }

    /// The `resolution_id` more than half of ALL pinned peers report for step `seq` (fresh or
    /// final), and whether more than half of ALL pinned peers call it final.
    fn majority_outcome(&self, c: &ChainState, seq: u64) -> Option<(String, bool)> {
        self.tally(c, seq)
            .into_iter()
            .find(|(_, (n, _))| 2 * n > self.pinned_total)
            .map(|(key, (_, finals))| (key, 2 * finals > self.pinned_total))
    }

    /// The `resolution_id` more than half of ALL pinned peers report for step `seq` as FINAL.
    fn final_majority(&self, c: &ChainState, seq: u64) -> Option<String> {
        self.tally(c, seq)
            .into_iter()
            .find(|(_, (_, finals))| 2 * finals > self.pinned_total)
            .map(|(key, _)| key)
    }

    /// How deep pinned peers back THIS node's decision `own` at step `seq` (matching `resolution_id`
    /// strictly so two conflicting fresh decisions never back each other). Capped at [`FINAL_COUNT`].
    fn backing(&self, c: &ChainState, seq: u64, own: &str) -> u8 {
        if seq == 0 || self.pinned_total == 0 {
            return 0;
        }
        let mut levels: Vec<u8> = self
            .on_same_epoch(c)
            .filter_map(|r| r.decided.get(seq as usize - 1).filter(|s| s.seq == seq).map(|s| (r, s)))
            .filter(|(_, s)| s.resolution_id == own)
            .map(|(r, s)| {
                if s.is_final {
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

    fn reporting(&self, c: &ChainState, seq: u64, resolution_id: &str) -> usize {
        self.tally(c, seq).get(resolution_id).map(|t| t.0).unwrap_or(0)
    }

    /// How many same-epoch established pinned peers report that step `seq` is NOT decided yet AND
    /// `resolution_id` is NOT ripe on them, plus whether ANY pinned peer already reports
    /// `resolution_id` as `is_final` at `seq`.
    fn undecided_against(&self, c: &ChainState, seq: u64, resolution_id: &str) -> (usize, bool) {
        if seq == 0 {
            return (0, false);
        }
        let mut undecided = 0usize;
        let mut any_final = false;
        for r in self.on_same_epoch(c) {
            match r.decided.get(seq as usize - 1).filter(|s| s.seq == seq) {
                Some(s) if s.resolution_id == resolution_id && s.is_final => {
                    any_final = true;
                }
                Some(s) if s.resolution_id != resolution_id => {
                    undecided += 1;
                }
                None if r.decided.len() as u64 + 1 == seq && !r.ripe.contains(resolution_id) => {
                    undecided += 1;
                }
                _ => {}
            }
        }
        (undecided, any_final)
    }

    /// Do more than half of ALL pinned peers vouch that `seq` is the current transition index?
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

    /// Pinned peers on which `resolution_id` is ripe (in `r.ripe`) or already settled at `seq`.
    fn ripe_or_settled(&self, c: &ChainState, seq: u64, resolution_id: &str) -> usize {
        if seq == 0 {
            return 0;
        }
        self.on_same_epoch(c)
            .filter(|r| match r.decided.get(seq as usize - 1) {
                Some(step) => step.resolution_id == resolution_id,
                None => r.decided.len() as u64 + 1 == seq && r.ripe.contains(resolution_id),
            })
            .count()
    }

    /// Resolution IDs mentioned by same-epoch pinned peers in `decided` (from `from_seq` on) or in
    /// `ripe`, so `load_council_wanted` can fetch them even if older than the active window.
    fn referenced_resolutions(&self, c: &ChainState, from_seq: u64) -> BTreeSet<String> {
        let mut ids = BTreeSet::new();
        for r in self.on_same_epoch(c) {
            for s in &r.decided {
                if s.seq >= from_seq {
                    ids.insert(s.resolution_id.clone());
                }
            }
            for id in &r.ripe {
                ids.insert(id.clone());
            }
        }
        ids
    }
}

/// How a node's chain compares with its pinned peers'.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Agreement {
    pub pinned: usize,
    pub answered: usize,
    pub agree: usize,
    pub differ: usize,
    pub elsewhere: usize,
}

/// A node's own memory of the anchor list: persisted in `bsb-mesh.council.json` next to the DB.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChainState {
    pub network_id: String,
    pub established: bool,
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub sub_epoch: u64,
    pub epoch_start: String,
    pub epoch_signers: Vec<String>,
    /// Active child/delegate public keys authorized by the active parent epoch (`sub_epoch == 0`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegate_keys: Vec<String>,
    /// Required M-of-N threshold of `delegate_keys` (`0` when `delegate_keys` is empty).
    #[serde(default)]
    pub delegates_required: u32,
    /// The list the epoch started with.
    pub base: Vec<String>,
    /// Rules version the epoch started with (`0` defaults to `RULES_VERSION`).
    #[serde(default)]
    pub base_rules_version: u32,
    /// Decided independent resolutions, in order from seq 1. Final steps come first.
    pub decided: Vec<DecidedStep>,
    /// When the current step slot opened on this node.
    pub step_started_at_ms: u64,
    /// Unsettled complete resolutions currently running their notice period:
    /// `resolution_id -> first_complete_at_ms`. Multiple independent resolutions run in parallel.
    pub pending: BTreeMap<String, u64>,
    /// The backing depth of each decided step that is not final yet.
    pub counts: BTreeMap<u64, u8>,
    pub alarms: Vec<Alarm>,
    /// Persisted alarm-recheck queue so pending old-resolution checks survive daemon restarts.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub recheck: BTreeSet<String>,
    /// Set in the file `init --new-network` writes: the founding fingerprint.
    pub creator_of: String,
}

/// What the rest of the node needs to know: the list that applies, and how it came about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Council {
    pub anchors: BTreeSet<String>,
    pub epoch: u64,
    pub sub_epoch: u64,
    pub steps: u64,
    pub signers: BTreeSet<String>,
    pub delegate_keys: Vec<String>,
    pub delegates_required: u32,
    pub established: bool,
    /// Active in-network rules version (`>= RULES_VERSION`).
    pub active_rules_version: u32,
}

impl Default for Council {
    fn default() -> Self {
        Self {
            anchors: BTreeSet::new(),
            epoch: 0,
            sub_epoch: 0,
            steps: 0,
            signers: BTreeSet::new(),
            delegate_keys: Vec::new(),
            delegates_required: 0,
            established: false,
            active_rules_version: crate::network::RULES_VERSION,
        }
    }
}

/// The list as a pure function of the records: what a network without notice period applies.
pub fn resolve(rules: &CouncilRules, events: &[CouncilEvent]) -> Council {
    let rules = CouncilRules { notice_secs: 0, ..rules.clone() };
    let mut chain = ChainState::new(&rules, true, 0);
    chain.advance(&rules, events, 0, &PeerView::alone(0));
    chain.council()
}

/// Which governance records a pass needs ([`ChainStore::advance`] asks for exactly these).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wanted {
    pub network_id: String,
    pub genesis_keys: Vec<String>,
    pub genesis_required: usize,
    pub epoch: u64,
    pub sub_epoch: u64,
    /// Anchor keys (current & historical in this epoch) whose `council.propose` / `council.vote`
    /// records are loaded.
    pub members: BTreeSet<String>,
    /// Earliest `created_at` (ms) for active `council.propose` records (0 = full epoch history).
    pub min_created_at_ms: u64,
    /// Explicit `resolution_id`s to fetch regardless of `min_created_at_ms` (pending, unfinalized,
    /// peer-reported, or alarm-recheck ids).
    pub pinned_resolutions: BTreeSet<String>,
}

impl ChainState {
    pub fn new(rules: &CouncilRules, established: bool, now_ms: u64) -> Self {
        let start = epoch_start(rules, &[]);
        let established = established || rules.immediate() || rules.names_nobody();
        ChainState {
            network_id: rules.network_id.clone(),
            established,
            epoch: start.epoch,
            sub_epoch: start.sub_epoch,
            epoch_start: start.id,
            epoch_signers: Vec::new(),
            delegate_keys: start.delegate_keys,
            delegates_required: start.delegates_required,
            base: start.list,
            base_rules_version: start.rules_version,
            decided: Vec::new(),
            step_started_at_ms: now_ms,
            pending: BTreeMap::new(),
            counts: BTreeMap::new(),
            alarms: Vec::new(),
            recheck: BTreeSet::new(),
            creator_of: String::new(),
        }
    }

    pub fn epoch_pair(&self) -> (u64, u64) {
        (self.epoch, self.sub_epoch)
    }

    pub fn of_a_creator(definition: &str) -> Self {
        ChainState { established: true, creator_of: definition.to_string(), ..ChainState::default() }
    }

    /// May this node decide by itself? Only when it has no pinned peers and either does not
    /// federate or is the only anchor node on the current list.
    pub fn on_its_own(&self, view: &PeerView) -> bool {
        view.pinned_total == 0
            && (view.solo
                || (!view.own_key.is_empty()
                    && self.tip_list().as_slice() == std::slice::from_ref(&view.own_key)))
    }

    pub fn check(&self) -> Result<()> {
        for (i, s) in self.decided.iter().enumerate() {
            if s.seq != i as u64 + 1 {
                bail!("step {} is in the place of step {}", s.seq, i + 1);
            }
            if !is_id(&s.resolution_id) {
                bail!("step {} has invalid resolution_id", s.seq);
            }
        }
        if self.decided.windows(2).any(|w| !w[0].is_final && w[1].is_final) {
            bail!("a final step follows one that is not final");
        }
        Ok(())
    }

    pub fn list_after(&self, steps: usize) -> Vec<String> {
        let mut list = &self.base;
        for s in self.decided.iter().take(steps) {
            list = &s.anchors;
        }
        list.clone()
    }

    pub fn rules_version_after(&self, steps: usize) -> u32 {
        let mut rv = self.base_rules_version.max(crate::network::RULES_VERSION);
        for s in self.decided.iter().take(steps) {
            if let Some(v) = s.rules_version {
                rv = rv.max(v);
            }
        }
        rv
    }

    pub fn tip_list(&self) -> Vec<String> {
        self.list_after(self.decided.len())
    }

    pub fn tip_rules_version(&self) -> u32 {
        self.rules_version_after(self.decided.len())
    }

    pub fn step_in_progress(&self) -> u64 {
        self.decided.len() as u64 + 1
    }

    pub fn final_steps(&self) -> usize {
        self.decided.iter().take_while(|s| s.is_final).count()
    }

    pub fn applied_list(&self) -> Vec<String> {
        if self.established {
            self.list_after(self.final_steps())
        } else {
            Vec::new()
        }
    }

    pub fn applied_rules_version(&self) -> u32 {
        if self.established {
            self.rules_version_after(self.final_steps())
        } else {
            crate::network::RULES_VERSION
        }
    }

    pub fn council(&self) -> Council {
        Council {
            anchors: self.applied_list().into_iter().collect(),
            epoch: self.epoch,
            sub_epoch: self.sub_epoch,
            steps: self.final_steps() as u64,
            signers: self.epoch_signers.iter().cloned().collect(),
            delegate_keys: self.delegate_keys.clone(),
            delegates_required: self.delegates_required,
            established: self.established,
            active_rules_version: self.applied_rules_version(),
        }
    }

    /// Cryptographically verify a mirrored `ChainState` (e.g. restored from `meta.council_chain_json`)
    /// against the stored governance records before trusting it on disk.
    pub fn verify_mirrored_chain(&self, rules: &CouncilRules, events: &[CouncilEvent]) -> bool {
        if self.network_id != rules.network_id || self.check().is_err() {
            return false;
        }
        let start = epoch_start(rules, events);
        let expected_base_rv = start.rules_version.max(crate::network::RULES_VERSION);
        let mirrored_base_rv = self.base_rules_version.max(crate::network::RULES_VERSION);
        if self.epoch != start.epoch
            || self.sub_epoch != start.sub_epoch
            || self.epoch_start != start.id
            || self.base != start.list
            || mirrored_base_rv != expected_base_rv
            || self.delegate_keys != start.delegate_keys
            || self.delegates_required != start.delegates_required
        {
            return false;
        }
        let idx = ResolutionIndex::new(rules, events);
        let mut cur_list = self.base.clone();
        let mut cur_rv = expected_base_rv;
        let mut allowed: BTreeSet<String> = self.base.iter().cloned().collect();
        let mut seen = BTreeSet::new();
        for (i, step) in self.decided.iter().enumerate() {
            if step.seq != i as u64 + 1 || !seen.insert(step.resolution_id.as_str()) {
                return false;
            }
            let Some((prop, next_list, next_rv)) = idx.is_borne_out_historical(
                self.epoch_pair(),
                &cur_list,
                cur_rv,
                &allowed,
                &step.resolution_id,
            ) else {
                return false;
            };
            let expected_step_rv = (next_rv > cur_rv).then_some(next_rv);
            if step.anchors != next_list
                || step.add.as_slice() != prop.add
                || step.remove.as_slice() != prop.remove
                || step.rules_version != expected_step_rv
            {
                return false;
            }
            allowed.extend(next_list.iter().cloned());
            cur_list = next_list;
            cur_rv = next_rv;
        }
        true
    }

    /// All unsettled resolutions in `self.pending` whose notice period is over on this node.
    pub fn ripe_set(&self, rules: &CouncilRules, now_ms: u64) -> BTreeSet<String> {
        if !self.established {
            return BTreeSet::new();
        }
        let notice = rules.notice_ms();
        self.pending
            .iter()
            .filter(|(_, first)| now_ms.saturating_sub(**first) >= notice)
            .take(MAX_REPORT_RIPE)
            .map(|(id, _)| id.clone())
            .collect()
    }

    pub fn report(&self, rules: &CouncilRules, now_ms: u64) -> PeerReport {
        let finals = self.final_steps();
        PeerReport {
            network_id: self.network_id.clone(),
            established: self.established,
            epoch: self.epoch,
            sub_epoch: self.sub_epoch,
            epoch_start: self.epoch_start.clone(),
            decided: if self.established {
                self.decided
                    .iter()
                    .enumerate()
                    .map(|(i, s)| StepReport {
                        seq: s.seq,
                        resolution_id: s.resolution_id.clone(),
                        is_final: i < finals,
                    })
                    .collect()
            } else {
                Vec::new()
            },
            ripe: self.ripe_set(rules, now_ms),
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

    pub fn digest(&self) -> String {
        let mut h = Sha256::new();
        if self.sub_epoch == 0 {
            h.update(
                format!(
                    "{}\n{}\n{}\n{}\n",
                    self.network_id,
                    self.epoch,
                    self.epoch_start,
                    u8::from(self.established)
                )
                .as_bytes(),
            );
        } else {
            h.update(
                format!(
                    "{}\n{}.{}\n{}\n{}\n",
                    self.network_id,
                    self.epoch,
                    self.sub_epoch,
                    self.epoch_start,
                    u8::from(self.established)
                )
                .as_bytes(),
            );
        }
        for s in self.decided.iter().take(self.final_steps()) {
            h.update(format!("{}:{}\n", s.seq, s.resolution_id).as_bytes());
        }
        hex::encode(h.finalize())
    }

    pub fn agreement(&self, view: &PeerView) -> Agreement {
        let mut a = Agreement { pinned: view.pinned_total, answered: view.reports.len(), ..Agreement::default() };
        for r in &view.reports {
            if !r.established || r.network_id != self.network_id {
                continue;
            }
            if r.epoch != self.epoch || r.sub_epoch != self.sub_epoch || r.epoch_start != self.epoch_start {
                a.elsewhere += 1;
                continue;
            }
            let same = self
                .decided
                .iter()
                .zip(r.decided.iter())
                .all(|(mine, theirs)| mine.resolution_id == theirs.resolution_id);
            if same {
                a.agree += 1;
            } else {
                a.differ += 1;
            }
        }
        a
    }

    /// All anchor keys that have been on any roster in the current epoch.
    pub fn member_keys(&self) -> BTreeSet<String> {
        let mut keys: BTreeSet<String> = self.base.iter().cloned().collect();
        for s in &self.decided {
            keys.extend(s.anchors.iter().cloned());
        }
        keys
    }

    fn settled_ids(&self) -> BTreeSet<String> {
        self.decided.iter().map(|s| s.resolution_id.clone()).collect()
    }

    fn record_alarm(&mut self, seq: u64, resolution_id: &str, kind: &str, now_ms: u64) {
        if self.alarms.len() >= MAX_ALARMS {
            return;
        }
        let per_step = self
            .alarms
            .iter()
            .filter(|a| {
                a.epoch == self.epoch
                    && a.sub_epoch == self.sub_epoch
                    && a.seq == seq
                    && a.kind == kind
            })
            .count();
        if per_step >= MAX_ALARMS_PER_STEP {
            return;
        }
        if self.alarms.iter().any(|a| {
            a.epoch == self.epoch
                && a.sub_epoch == self.sub_epoch
                && a.seq == seq
                && a.resolution_id == resolution_id
                && a.kind == kind
        }) {
            return;
        }
        self.alarms.push(Alarm {
            epoch: self.epoch,
            sub_epoch: self.sub_epoch,
            seq,
            resolution_id: resolution_id.to_string(),
            kind: kind.to_string(),
            seen_at_ms: now_ms,
        });
    }

    fn decide(
        &mut self,
        prop: PropRef<'_>,
        anchors: Vec<String>,
        next_rules_v: u32,
        now_ms: u64,
        is_final: bool,
    ) {
        let seq = self.step_in_progress();
        let prev_rv = self.tip_rules_version();
        let is_final = is_final && self.final_steps() == self.decided.len();
        self.pending.remove(prop.resolution_id);
        self.decided.push(DecidedStep {
            seq,
            resolution_id: prop.resolution_id.to_string(),
            add: prop.add.to_vec(),
            remove: prop.remove.to_vec(),
            rules_version: (next_rules_v > prev_rv).then_some(next_rules_v),
            anchors,
            decided_at_ms: now_ms,
            is_final,
        });
        self.step_started_at_ms = now_ms;
    }

    /// Keep `self.pending` synchronized with currently-complete unsettled resolutions:
    /// - Retain parallel pending resolutions that remain complete against `tip_list()` (or against
    ///   the pre-fresh roster while an unfinalized step is reconciling so genuinely ripe competing
    ///   resolutions retain their local notice timestamp).
    /// - Drop any resolution that settled, became moot, or lost quorum via a vote change.
    /// - Start notice for newly-complete resolutions iff `now_ms <= deadline_ms + deadline_grace_ms`;
    ///   if a resolution's deadline already passed before it ever reached quorum on this node,
    ///   refuse it and raise an `"expired_backdated_quorum"` alarm.
    fn sync_pending(&mut self, rules: &CouncilRules, idx: &ResolutionIndex<'_>, now_ms: u64) {
        if !self.established {
            return;
        }
        let tip = self.tip_list();
        let tip_rv = self.tip_rules_version();
        let has_fresh = self.final_steps() < self.decided.len();
        let applied = if has_fresh { self.applied_list() } else { Vec::new() };
        let applied_rv = if has_fresh { self.applied_rules_version() } else { tip_rv };
        let allowed = self.member_keys();
        let settled_owned = self.settled_ids();
        let settled: BTreeSet<&str> = settled_owned.iter().map(String::as_str).collect();
        let grace = rules.deadline_grace_ms();

        // Drop anything settled, moot, or retracted below quorum.
        let ep = self.epoch_pair();
        self.pending.retain(|id, _| {
            !settled.contains(id.as_str())
                && (idx.is_complete_now(ep, &tip, tip_rv, &allowed, id).is_some()
                    || (has_fresh
                        && idx
                            .is_complete_now(ep, &applied, applied_rv, &allowed, id)
                            .is_some()))
        });

        // Add newly-complete resolutions whose voting deadline has not already passed.
        let complete = idx.complete_unsettled(ep, &tip, tip_rv, &allowed, &settled);
        let cur_seq = self.step_in_progress();
        for (prop, _, _) in complete {
            if self.pending.contains_key(prop.resolution_id) {
                continue;
            }
            if now_ms <= prop.deadline_ms().saturating_add(grace) {
                self.pending.insert(prop.resolution_id.to_string(), now_ms);
            } else {
                self.record_alarm(cur_seq, prop.resolution_id, "expired_backdated_quorum", now_ms);
            }
        }
    }

    /// Advance the chain with the records held, the clock, and what pinned peers report.
    pub fn advance(
        &mut self,
        rules: &CouncilRules,
        events: &[CouncilEvent],
        now_ms: u64,
        view: &PeerView,
    ) -> Advance {
        let before = self.council();
        let idx = ResolutionIndex::new(rules, events);
        let mut waiting = None;

        // 1. Emergency genesis appointments (parent root or authorized child delegate): immediate epoch reset.
        let start = epoch_start(rules, events);
        // Two complete appointments with the same number: the records name the one with the
        // smaller content (`epoch_start` compares the list, then the rules version, then the child
        // keys and their threshold), and so does this node, whichever of the two it received
        // first. (Comparing the list alone left a node on the appointment it saw first when the
        // two named the same list: formal/BsbMeshRules/Epochs.lean.)
        let newer = (start.epoch, start.sub_epoch) > (self.epoch, self.sub_epoch)
            || ((start.epoch, start.sub_epoch) == (self.epoch, self.sub_epoch)
                && start.id != self.epoch_start
                && (&start.list, start.rules_version, &start.delegate_keys, start.delegates_required)
                    < (
                        &self.base,
                        self.base_rules_version.max(crate::network::RULES_VERSION),
                        &self.delegate_keys,
                        self.delegates_required,
                    ));
        if newer {
            self.epoch = start.epoch;
            self.sub_epoch = start.sub_epoch;
            self.epoch_start = start.id.clone();
            self.delegate_keys = start.delegate_keys.clone();
            self.delegates_required = start.delegates_required;
            self.base = start.list.clone();
            self.base_rules_version = start.rules_version;
            self.decided.clear();
            self.pending.clear();
            self.counts.clear();
            self.step_started_at_ms = now_ms;
            self.alarms.clear();
            self.recheck.clear();
        }
        if (start.epoch, start.sub_epoch) == (self.epoch, self.sub_epoch)
            && start.id == self.epoch_start
        {
            self.epoch_signers = start.signers.into_iter().collect();
            self.delegate_keys = start.delegate_keys;
            self.delegates_required = start.delegates_required;
            if self.base_rules_version < start.rules_version {
                self.base_rules_version = start.rules_version;
            }
        }

        if rules.immediate() || rules.names_nobody() {
            self.established = true;
            self.recompute_without_notice(&idx, now_ms);
        } else {
            self.settle_what_is_not_final(rules, &idx, now_ms, view);
            waiting = self.take_steps(rules, &idx, now_ms, view);
            self.raise_alarms(&idx, now_ms);
        }
        if self.applied_rules_version() > crate::network::MAX_SUPPORTED_RULES_VERSION {
            let rid = self
                .decided
                .iter()
                .take(self.final_steps())
                .rev()
                .find(|s| s.rules_version.is_some())
                .map(|s| s.resolution_id.clone())
                .unwrap_or_else(|| self.epoch_start.clone());
            self.record_alarm(
                self.final_steps() as u64,
                &rid,
                "unsupported_rules_upgrade",
                now_ms,
            );
        } else {
            // This alarm speaks of the program, not of the records: a program that knows the
            // rule set in force (the operator upgraded it) no longer has anything to warn about.
            self.alarms.retain(|a| a.kind != "unsupported_rules_upgrade");
        }
        Advance { changed: before != self.council(), waiting }
    }

    /// No notice period (`council_notice_secs == 0`): settle all complete resolutions deterministically
    /// in canonical `(created_at, resolution_id)` order regardless of arrival order.
    fn recompute_without_notice(&mut self, idx: &ResolutionIndex<'_>, now_ms: u64) {
        let mut decided: Vec<DecidedStep> = Vec::new();
        let mut list = self.base.clone();
        let mut cur_rv = self.base_rules_version.max(crate::network::RULES_VERSION);
        let mut allowed: BTreeSet<String> = self.base.iter().cloned().collect();
        let mut settled_owned: BTreeSet<String> = BTreeSet::new();
        let ep = self.epoch_pair();
        loop {
            let settled: BTreeSet<&str> = settled_owned.iter().map(String::as_str).collect();
            let complete = idx.complete_unsettled(ep, &list, cur_rv, &allowed, &settled);
            let Some((prop, next, next_rv)) = complete.into_iter().next() else {
                break;
            };
            let seq = decided.len() as u64 + 1;
            let decided_at_ms = self
                .decided
                .get(decided.len())
                .filter(|d| d.resolution_id == prop.resolution_id && d.anchors == next)
                .map(|d| d.decided_at_ms)
                .unwrap_or(now_ms);
            settled_owned.insert(prop.resolution_id.to_string());
            allowed.extend(next.iter().cloned());
            let step_rv = (next_rv > cur_rv).then_some(next_rv);
            list = next.clone();
            cur_rv = next_rv;
            decided.push(DecidedStep {
                seq,
                resolution_id: prop.resolution_id.to_string(),
                add: prop.add.to_vec(),
                remove: prop.remove.to_vec(),
                rules_version: step_rv,
                anchors: next,
                decided_at_ms,
                is_final: true,
            });
        }
        self.decided = decided;
        self.pending.clear();
        self.counts.clear();
    }

    /// Reconcile and finalize decisions that are not final yet (`!is_final`):
    /// 1. If `> 1/2` of pinned peers report an outcome `FINAL` (and simultaneous historical quorum
    ///    bears it out), adopt it as `FINAL`.
    /// 2. Retractions are locked out once the notice period has ended and a step is decided
    ///    (retractions during `voting` and `pending` notice still cancel passage via `sync_pending`,
    ///    preventing finalization-boundary splits).
    /// 3. If pinned peers report a different outcome: adopt a `> 1/2` majority outcome (verified
    ///    historically), or in an exact tie (`own` not backed by `> 1/2`), switch to a canonically
    ///    earlier `(created_at, resolution_id)` ONLY if it also completed its full local notice
    ///    period on this node (closing notice-period bypass attacks).
    /// 4. Otherwise mark `is_final = true` once backed to depth `FINAL_COUNT` and stood for `grace`.
    fn settle_what_is_not_final(
        &mut self,
        rules: &CouncilRules,
        idx: &ResolutionIndex<'_>,
        now_ms: u64,
        view: &PeerView,
    ) {
        let grace = rules.grace_ms();
        let notice = rules.notice_ms();
        let mut i = self.final_steps();
        let mut all_final_so_far = true;
        while i < self.decided.len() {
            let seq = self.decided[i].seq;
            let own = self.decided[i].resolution_id.clone();
            let list_before = self.list_after(i);
            let rv_before = self.rules_version_after(i);
            let allowed = self.member_keys();

            let ep = self.epoch_pair();

            // 1. Majority-FINAL from pinned peers always wins (verified historically).
            if view.pinned_total > 0 {
                if let Some(fin_id) = view.final_majority(self, seq) {
                    if fin_id == own {
                        if idx
                            .is_borne_out_historical(
                                ep,
                                &list_before,
                                rv_before,
                                &allowed,
                                &fin_id,
                            )
                            .is_some()
                            && all_final_so_far
                        {
                            self.decided[i].is_final = true;
                            self.counts.remove(&seq);
                            i += 1;
                            continue;
                        }
                    } else if let Some((prop, next, next_rv)) = idx.is_borne_out_historical(
                        ep,
                        &list_before,
                        rv_before,
                        &allowed,
                        &fin_id,
                    ) {
                        self.decided.truncate(i);
                        self.counts.retain(|s, _| *s < seq);
                        let is_final = all_final_so_far;
                        self.decide(prop, next, next_rv, now_ms, is_final);
                        if self.decided[i].is_final {
                            self.counts.remove(&seq);
                        } else {
                            all_final_so_far = false;
                        }
                        i += 1;
                        continue;
                    }
                }
            }

            // 2. Post-notice retraction lockout with minority-stranding escape:
            //    Once notice finishes and a step is decided, retractions cannot un-decide it once
            //    >= 1/2 of nodes have decided it or any peer reports it final (preventing
            //    finalization-boundary splits). However, if a retraction arrived right at the
            //    notice boundary so the majority of pinned peers never decided `own`, drop this
            //    unbacked minority provisional decision so it does not stall in `!is_final`.
            if view.pinned_total > 0
                && idx
                    .is_complete_now(ep, &list_before, rv_before, &allowed, &own)
                    .is_none()
            {
                let rep = view.reporting(self, seq, &own);
                let (undecided, any_peer_final) = view.undecided_against(self, seq, &own);
                let stranded_minority = !any_peer_final
                    && 2 * rep <= view.pinned_total
                    && ((view.pinned_total == 1 && undecided == 1) || undecided > rep + 1);
                if stranded_minority {
                    self.decided.truncate(i);
                    self.counts.retain(|s, _| *s < seq);
                    self.step_started_at_ms = now_ms;
                    break;
                }
            }

            // 3. Reconcile conflicting fresh decisions across pinned peers (post-notice retractions
            //    cannot un-decide a settled step).
            if view.pinned_total > 0 {
                let mut switch_to: Option<(PropRef<'_>, Vec<String>, u32)> = None;
                if let Some((maj_id, _)) = view.majority_outcome(self, seq) {
                    if maj_id != own {
                        if let Some(hit) = idx.is_borne_out_historical(
                            ep,
                            &list_before,
                            rv_before,
                            &allowed,
                            &maj_id,
                        ) {
                            switch_to = Some(hit);
                        }
                    }
                } else if 2 * view.reporting(self, seq, &own) <= view.pinned_total {
                    // Tie-breaker when neither `own` nor another resolution has > 1/2:
                    // only switch to a canonically earlier resolution that ALSO completed its full
                    // local notice period on THIS node (preventing single-peer notice-period bypass).
                    if let Some(own_prop) = idx.get(&own) {
                        let mut best_other: Option<(PropRef<'_>, Vec<String>, u32)> = None;
                        for (other_id, _) in view.tally(self, seq) {
                            if other_id == own {
                                continue;
                            }
                            let locally_ripe = self
                                .pending
                                .get(&other_id)
                                .is_some_and(|first| now_ms.saturating_sub(*first) >= notice);
                            if !locally_ripe {
                                continue;
                            }
                            if let Some((prop, next, next_rv)) = idx.is_borne_out_historical(
                                ep,
                                &list_before,
                                rv_before,
                                &allowed,
                                &other_id,
                            ) {
                                if prop.canonical_key() < own_prop.canonical_key()
                                    && best_other
                                        .as_ref()
                                        .map(|(b, _, _)| prop.canonical_key() < b.canonical_key())
                                        .unwrap_or(true)
                                {
                                    best_other = Some((prop, next, next_rv));
                                }
                            }
                        }
                        switch_to = best_other;
                    }
                }
                if let Some((prop, next, next_rv)) = switch_to {
                    self.decided.truncate(i);
                    self.counts.retain(|s, _| *s < seq);
                    self.decide(prop, next, next_rv, now_ms, false);
                }
            }

            // 3. Finalization check (depth FINAL_COUNT + grace_ms).
            if !self.decided[i].is_final {
                let d = &self.decided[i];
                let key = d.resolution_id.clone();
                let stood = now_ms.saturating_sub(d.decided_at_ms) >= grace;
                let count = view.backing(self, seq, &key);
                let now_final = all_final_so_far
                    && match view.pinned_total {
                        0 => stood,
                        _ => count >= FINAL_COUNT && stood,
                    };
                if now_final {
                    self.decided[i].is_final = true;
                    self.counts.remove(&seq);
                } else {
                    if count > 0 {
                        self.counts.insert(seq, count);
                    } else {
                        self.counts.remove(&seq);
                    }
                    all_final_so_far = false;
                }
            }
            i += 1;
        }
    }

    /// Advance the step in progress: adopt steps already decided by `> 1/2` of pinned peers, or
    /// settle the next ripe independent resolution in canonical `(created_at, resolution_id)` order.
    fn take_steps(
        &mut self,
        rules: &CouncilRules,
        idx: &ResolutionIndex<'_>,
        now_ms: u64,
        view: &PeerView,
    ) -> Option<String> {
        for _ in 0..MAX_STEPS_PER_PASS {
            if self.established {
                self.sync_pending(rules, idx, now_ms);
            }
            let ep = self.epoch_pair();
            let seq = self.step_in_progress();
            let tip = self.tip_list();
            let tip_rv = self.tip_rules_version();
            let allowed = self.member_keys();

            if view.pinned_total == 0 {
                if !self.established {
                    return Some(
                        "not established: this node does not know how the anchor list came about and has no pinned peers to ask (`bsb-mesh council adopt --from URL`)"
                            .to_string(),
                    );
                }
                if !self.on_its_own(view) {
                    return Some(
                        "this node has no pinned peers and is not the only anchor node: it does not follow changes of the anchor list. Give it pinned peers (`[federation] pinned_peers`), or take the history from a node by hand (`bsb-mesh council adopt --from URL`)"
                            .to_string(),
                    );
                }
                // Do not stack a second provisional local decision until the current one is final.
                if self.final_steps() < self.decided.len() {
                    return None;
                }
                let notice = rules.notice_ms();
                let mut ripe_candidates: Vec<(PropRef<'_>, Vec<String>, u32)> = self
                    .pending
                    .iter()
                    .filter(|(_, first)| now_ms.saturating_sub(**first) >= notice)
                    .filter_map(|(id, _)| {
                        idx.is_complete_now(ep, &tip, tip_rv, &allowed, id)
                    })
                    .collect();
                ripe_candidates.sort_by_key(|(p, _, _)| p.canonical_key());
                let Some((prop, next, next_rv)) = ripe_candidates.into_iter().next() else {
                    return None;
                };
                self.decide(prop, next, next_rv, now_ms, false);
                continue;
            }

            // (a) A step more than half of pinned peers already decided: adopt it if simultaneous
            //     historical quorum bears it out (even if a late post-notice retraction arrived).
            if let Some((maj_id, majority_final)) = view.majority_outcome(self, seq) {
                let borne =
                    idx.is_borne_out_historical(ep, &tip, tip_rv, &allowed, &maj_id);
                let Some((prop, next, next_rv)) = borne else {
                    return Some(format!(
                        "step {seq}: more than half of the pinned peers decided resolution {}; the records are still on their way",
                        short(&maj_id)
                    ));
                };
                self.decide(prop, next, next_rv, now_ms, majority_final);
                continue;
            }

            if !self.established {
                if !view.vouches(self, seq) {
                    return Some(format!(
                        "not established: fewer than half of the {} pinned peers confirm step {seq} as the step in progress",
                        view.pinned_total
                    ));
                }
                self.established = true;
                self.sync_pending(rules, idx, now_ms);
            }

            // Wait for any provisional fresh decision to finalize before self-initiating the next one.
            if self.final_steps() < self.decided.len() {
                return None;
            }

            // (b) Settle the canonically earliest ripe resolution that is also ripe/settled on
            //     more than half of (pinned_peers + self) after a fresh pull.
            let notice = rules.notice_ms();
            let mut ripe_candidates: Vec<(PropRef<'_>, Vec<String>, u32, u64)> = self
                .pending
                .iter()
                .filter_map(|(id, first)| {
                    let ripe_at = first.saturating_add(notice);
                    if now_ms < ripe_at {
                        return None;
                    }
                    let (prop, next, next_rv) =
                        idx.is_complete_now(ep, &tip, tip_rv, &allowed, id)?;
                    Some((prop, next, next_rv, ripe_at))
                })
                .collect();
            if ripe_candidates.is_empty() {
                return None;
            }
            ripe_candidates.sort_by_key(|(p, _, _, _)| p.canonical_key());

            let mut waiting_msg: Option<String> = None;
            let mut settled_one = false;
            for (prop, next, next_rv, ripe_at) in ripe_candidates {
                if view.caught_up_at_ms < ripe_at {
                    waiting_msg.get_or_insert_with(|| {
                        format!(
                            "step {seq}: the notice period for {} is over; waiting to pull from more than half of the pinned peers once more",
                            short(prop.resolution_id)
                        )
                    });
                    continue;
                }
                if 2 * (view.ripe_or_settled(self, seq, prop.resolution_id) + 1)
                    <= view.pinned_total + 1
                {
                    waiting_msg.get_or_insert_with(|| {
                        format!(
                            "step {seq}: the notice period for {} is over here; waiting for it to be over on more than half of the pinned peers",
                            short(prop.resolution_id)
                        )
                    });
                    continue;
                }
                self.decide(prop, next, next_rv, now_ms, false);
                settled_one = true;
                break;
            }
            if !settled_one {
                return waiting_msg;
            }
        }
        None
    }

    /// Detect stolen/former keys trying to gather a quorum on an unsettled resolution
    /// against an old finalized roster `L_old` that no longer holds power.
    fn raise_alarms(&mut self, idx: &ResolutionIndex<'_>, now_ms: u64) {
        if self.alarms.len() >= MAX_ALARMS {
            return;
        }
        let finals = self.final_steps();
        if finals == 0 {
            return;
        }
        let tip = self.tip_list();
        let tip_rv = self.tip_rules_version();
        let allowed = self.member_keys();
        let settled_owned = self.settled_ids();
        let settled: BTreeSet<&str> = settled_owned.iter().map(String::as_str).collect();

        let ep = self.epoch_pair();
        for i in 0..finals {
            let old_list = self.list_after(i);
            let old_rv = self.rules_version_after(i);
            if old_list == tip {
                continue;
            }
            let seq = self.decided[i].seq;
            for prop in idx.epoch_resolutions(ep) {
                if settled.contains(prop.resolution_id) {
                    continue;
                }
                if is_self_resignation(prop.proposer, prop.add, prop.remove, prop.rules_version)
                    && tip.iter().any(|m| m == prop.proposer)
                {
                    // An active anchor who legitimately withdrew their own resignation before a
                    // later roster change is not a former-roster takeover attempt.
                    continue;
                }
                if idx
                    .is_complete_now(ep, &tip, tip_rv, &allowed, prop.resolution_id)
                    .is_some()
                {
                    continue;
                }
                if idx
                    .held_quorum_simultaneously(
                        ep,
                        &old_list,
                        old_rv,
                        &allowed,
                        prop.resolution_id,
                    )
                    .is_some()
                {
                    self.record_alarm(seq, prop.resolution_id, "former_roster_quorum", now_ms);
                }
            }
        }
    }

    /// The records the next pass needs.
    pub fn wanted(&self, rules: &CouncilRules, now_ms: u64, view: &PeerView) -> Wanted {
        let min_created_at_ms = if rules.immediate() || rules.names_nobody() {
            0
        } else {
            now_ms.saturating_sub(rules.active_propose_window_ms())
        };
        let from_seq = if rules.immediate() || rules.names_nobody() {
            1
        } else {
            self.final_steps() as u64 + 1
        };
        let mut pinned_resolutions: BTreeSet<String> = self.pending.keys().cloned().collect();
        for s in self.decided.iter().skip(self.final_steps()) {
            pinned_resolutions.insert(s.resolution_id.clone());
        }
        pinned_resolutions.extend(view.referenced_resolutions(self, from_seq));
        Wanted {
            network_id: rules.network_id.clone(),
            genesis_keys: rules.genesis_keys.clone(),
            genesis_required: rules.required.max(1),
            epoch: self.epoch,
            sub_epoch: self.sub_epoch,
            members: self.member_keys(),
            min_created_at_ms,
            pinned_resolutions,
        }
    }

    pub fn establish(&mut self) {
        self.established = true;
    }

    pub fn adopt(
        &mut self,
        rules: &CouncilRules,
        events: &[CouncilEvent],
        report: &PeerReport,
        now_ms: u64,
    ) -> Result<usize> {
        Ok(self.adopt_from(rules, events, report, now_ms)?.taken)
    }

    pub fn adopt_from(
        &mut self,
        rules: &CouncilRules,
        events: &[CouncilEvent],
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
        let start = epoch_start(rules, events);
        if (start.epoch, start.sub_epoch, start.id.as_str())
            != (report.epoch, report.sub_epoch, report.epoch_start.as_str())
        {
            bail!(
                "that node is in epoch {}.{} ({}), the records this node holds give epoch {}.{} ({}): let this node finish pulling records first",
                report.epoch,
                report.sub_epoch,
                short(&report.epoch_start),
                start.epoch,
                start.sub_epoch,
                short(&start.id),
            );
        }
        let idx = ResolutionIndex::new(rules, events);
        let mut chain = ChainState::new(rules, true, now_ms);
        chain.epoch = start.epoch;
        chain.sub_epoch = start.sub_epoch;
        chain.epoch_start = start.id;
        chain.delegate_keys = start.delegate_keys;
        chain.delegates_required = start.delegates_required;
        chain.base = start.list;
        chain.base_rules_version = start.rules_version;
        chain.epoch_signers = start.signers.into_iter().collect();
        let mut stopped = None;
        for step in &report.decided {
            let seq = chain.step_in_progress();
            if !step.is_final {
                stopped = Some(format!("step {seq} is decided on that node but not final yet"));
                break;
            }
            let tip = chain.tip_list();
            let tip_rv = chain.tip_rules_version();
            let allowed = chain.member_keys();
            let Some((prop, next, next_rv)) = idx.is_borne_out_historical(
                chain.epoch_pair(),
                &tip,
                tip_rv,
                &allowed,
                &step.resolution_id,
            ) else {
                bail!(
                    "step {seq}: the records this node holds do not bear out resolution {}. Nothing was changed. Let this node finish pulling records and run the command again",
                    short(&step.resolution_id)
                );
            };
            chain.decide(prop, next, next_rv, now_ms, true);
        }
        let same_epoch =
            (self.epoch, self.sub_epoch, &self.epoch_start) == (chain.epoch, chain.sub_epoch, &chain.epoch_start);
        let replaced: Vec<u64> = if same_epoch {
            self.decided
                .iter()
                .take(self.final_steps())
                .filter(|s| {
                    chain.decided.get(s.seq as usize - 1).map(|t| t.resolution_id.as_str())
                        != Some(s.resolution_id.as_str())
                })
                .map(|s| s.seq)
                .collect()
        } else {
            Vec::new()
        };
        if same_epoch {
            chain.alarms = std::mem::take(&mut self.alarms);
            if self.established
                && self.step_in_progress() == chain.step_in_progress()
                && self.tip_list() == chain.tip_list()
            {
                chain.pending = std::mem::take(&mut self.pending);
                chain.step_started_at_ms = self.step_started_at_ms;
            }
        }
        chain.creator_of = std::mem::take(&mut self.creator_of);
        let taken = chain.decided.len();
        *self = chain;
        Ok(Adoption { taken, reported: report.decided.len(), stopped, replaced })
    }

    pub fn import(&mut self, rules: &CouncilRules, mut other: ChainState, now_ms: u64) -> Result<()> {
        if other.network_id != rules.network_id {
            bail!("that chain is for another network ({})", short(&other.network_id));
        }
        other.check()?;
        let finals = other.final_steps();
        other.decided.truncate(finals);
        other.established = true;
        other.pending.clear();
        other.counts.clear();
        other.step_started_at_ms = now_ms;
        if (self.epoch, self.sub_epoch, &self.epoch_start)
            == (other.epoch, other.sub_epoch, &other.epoch_start)
        {
            for a in std::mem::take(&mut self.alarms) {
                if other.alarms.len() < MAX_ALARMS && !other.alarms.contains(&a) {
                    other.alarms.push(a);
                }
            }
            if self.established
                && self.step_in_progress() == other.step_in_progress()
                && self.tip_list() == other.tip_list()
            {
                other.pending = std::mem::take(&mut self.pending);
                other.step_started_at_ms = self.step_started_at_ms;
            }
        }
        other.creator_of = std::mem::take(&mut self.creator_of);
        *self = other;
        Ok(())
    }
}

/// Resolution lifecycle state for audit history, CLI, API, and dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionStatus {
    /// Open for voting (`now_ms < deadline_ms`, not yet complete).
    Voting,
    /// Reached quorum (`>= need(|L|)`) before `deadline_ms`; waiting out `council_notice_secs`.
    Notice,
    /// Provisionally decided (`!is_final`); confirming with pinned peers during grace period.
    Settling,
    /// Finalized and applied in the node's chain.
    Passed,
    /// Active `reject + abstain` ballots made reaching quorum mathematically impossible.
    Rejected,
    /// Closed past `deadline_ms` without reaching quorum (timed out).
    Expired,
    /// Delta no longer changes the current roster (superseded or invalid size).
    Moot,
}

impl ResolutionStatus {
    pub fn is_open(self) -> bool {
        matches!(self, ResolutionStatus::Voting | ResolutionStatus::Notice | ResolutionStatus::Settling)
    }

    pub fn counts_for_participation(self) -> bool {
        matches!(
            self,
            ResolutionStatus::Passed | ResolutionStatus::Rejected | ResolutionStatus::Expired
        )
    }
}

/// One anchor's ballot status on a resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberBallotStatus {
    Approve,
    Reject,
    Abstain,
    /// Resolution is still open and this anchor has not voted yet.
    Pending,
    /// Resolution closed (`passed` / `rejected` / `expired`) without any timely vote from this anchor.
    Missed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberBallotView {
    pub member: String,
    pub status: MemberBallotStatus,
    pub rev: u32,
    pub voted_at_ms: Option<u64>,
    pub is_proposer: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolutionView {
    pub resolution_id: String,
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub sub_epoch: u64,
    pub proposer: String,
    pub created_at_ms: u64,
    pub voting_secs: u64,
    pub deadline_ms: u64,
    pub add: Vec<String>,
    pub remove: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_version: Option<u32>,
    #[serde(default)]
    pub is_self_resignation: bool,
    pub reason: String,
    pub status: ResolutionStatus,
    pub decided_seq: Option<u64>,
    pub decided_at_ms: Option<u64>,
    pub first_complete_at_ms: Option<u64>,
    pub ripe_at_ms: Option<u64>,
    pub roster_size: usize,
    pub needed: usize,
    pub approves_count: usize,
    pub rejects_count: usize,
    pub abstains_count: usize,
    pub missed_count: usize,
    pub pending_count: usize,
    pub ballots: Vec<MemberBallotView>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorGovernanceStats {
    pub member: String,
    pub currently_active: bool,
    pub proposals_created: usize,
    pub closed_eligible: usize,
    pub open_eligible: usize,
    pub approved: usize,
    pub rejected: usize,
    pub abstained: usize,
    pub missed: usize,
    pub pending_open: usize,
    /// `(approved + rejected + abstained) * 1000 / closed_eligible` (`1000` when `closed_eligible == 0`).
    pub participation_rate_milli: u32,
    pub last_activity_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceTotals {
    pub total_resolutions: usize,
    pub voting: usize,
    pub notice: usize,
    pub settling: usize,
    pub passed: usize,
    pub rejected: usize,
    pub expired: usize,
    pub moot: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoterBallotInfo {
    pub choice: CouncilVoteChoice,
    pub explicit_rev: u32,
    pub effective_rev: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceOverview {
    pub resolutions: Vec<ResolutionView>,
    pub resolutions_total: usize,
    pub member_stats: Vec<AnchorGovernanceStats>,
    pub totals: GovernanceTotals,
    pub voter_ballots: BTreeMap<String, VoterBallotInfo>,
}

/// Build full traceable resolution views and per-anchor participation statistics for `chain.epoch`.
pub fn inspect_governance(
    rules: &CouncilRules,
    chain: &ChainState,
    events: &[CouncilEvent],
    now_ms: u64,
    voter: Option<&str>,
) -> GovernanceOverview {
    let idx = ResolutionIndex::new(rules, events);
    let allowed = chain.member_keys();
    let tip = chain.tip_list();
    let tip_rv = chain.tip_rules_version();
    let applied = chain.applied_list();
    let active_set: BTreeSet<&str> = applied.iter().map(String::as_str).collect();
    let decided_by_id: HashMap<&str, (usize, &DecidedStep)> = chain
        .decided
        .iter()
        .enumerate()
        .map(|(i, s)| (s.resolution_id.as_str(), (i, s)))
        .collect();
    let notice_ms = rules.notice_ms();

    let mut stats_map: BTreeMap<String, AnchorGovernanceStats> = BTreeMap::new();
    for m in &allowed {
        stats_map.insert(
            m.clone(),
            AnchorGovernanceStats {
                member: m.clone(),
                currently_active: active_set.contains(m.as_str()),
                participation_rate_milli: 1000,
                ..Default::default()
            },
        );
    }

    let mut resolutions = Vec::new();
    let mut totals = GovernanceTotals::default();
    let mut voter_ballots = BTreeMap::new();

    for prop in idx.epoch_resolutions(chain.epoch_pair()) {
        if !allowed.contains(prop.proposer) {
            continue;
        }
        let deadline_ms = prop.deadline_ms();
        if let Some(st) = stats_map.get_mut(prop.proposer) {
            st.proposals_created += 1;
            st.last_activity_at_ms = Some(st.last_activity_at_ms.map_or(prop.created_at, |t| t.max(prop.created_at)));
        }

        let is_self_resign =
            is_self_resignation(prop.proposer, prop.add, prop.remove, prop.rules_version);
        let (roster, status, decided_seq, decided_at_ms, first_complete_at_ms, ripe_at_ms) =
            if let Some((idx_pos, step)) = decided_by_id.get(prop.resolution_id) {
                let st = if step.is_final {
                    ResolutionStatus::Passed
                } else {
                    ResolutionStatus::Settling
                };
                (
                    chain.list_after(*idx_pos),
                    st,
                    Some(step.seq),
                    Some(step.decided_at_ms),
                    None,
                    None,
                )
            } else if apply_transition(
                &tip,
                chain.tip_rules_version(),
                prop.add,
                prop.remove,
                prop.rules_version,
            )
            .is_none()
            {
                (tip.clone(), ResolutionStatus::Moot, None, None, None, None)
            } else if let Some(&first) = chain.pending.get(prop.resolution_id) {
                (
                    tip.clone(),
                    ResolutionStatus::Notice,
                    None,
                    None,
                    Some(first),
                    Some(first.saturating_add(notice_ms)),
                )
            } else if now_ms < deadline_ms {
                (tip.clone(), ResolutionStatus::Voting, None, None, None, None)
            } else {
                // Closed past deadline without entering notice / settling: distinguish Rejected vs Expired.
                let st = if is_self_resign {
                    let self_rejected = matches!(
                        idx.live_ballot(prop, prop.proposer, tip_rv),
                        Some(b) if b.choice == CouncilVoteChoice::Reject
                    );
                    if self_rejected {
                        ResolutionStatus::Rejected
                    } else {
                        ResolutionStatus::Expired
                    }
                } else {
                    let rejects = tip
                        .iter()
                        .filter(|m| {
                            matches!(
                                idx.live_ballot(prop, m.as_str(), tip_rv),
                                Some(b) if b.choice == CouncilVoteChoice::Reject
                            )
                        })
                        .count();
                    if rejects >= reject_blocking_threshold(tip.len()) {
                        ResolutionStatus::Rejected
                    } else {
                        ResolutionStatus::Expired
                    }
                };
                (tip.clone(), st, None, None, None, None)
            };

        if let Some(vkey) = voter {
            if let Some(b) = idx.live_ballot(prop, vkey, tip_rv) {
                voter_ballots.insert(
                    prop.resolution_id.to_string(),
                    VoterBallotInfo {
                        choice: b.choice,
                        explicit_rev: idx.max_explicit_rev(prop.resolution_id, vkey),
                        effective_rev: b.rev,
                    },
                );
            }
        }

        // For a unilateral self-resignation, only the resigning anchor's ballot is required
        // (other anchors are neither required to vote nor penalized as `missed`).
        let ballot_members: Vec<&String> = if is_self_resign {
            roster.iter().filter(|m| m.as_str() == prop.proposer).collect()
        } else {
            roster.iter().collect()
        };

        let mut approves_count = 0usize;
        let mut rejects_count = 0usize;
        let mut abstains_count = 0usize;
        let mut missed_count = 0usize;
        let mut pending_count = 0usize;
        let mut ballots = Vec::with_capacity(ballot_members.len());

        for m in ballot_members {
            let live = idx.live_ballot(prop, m.as_str(), tip_rv);
            let (b_status, rev, voted_at_ms, is_proposer, reason) = match live {
                Some(b) => {
                    let bs = match b.choice {
                        CouncilVoteChoice::Approve => {
                            approves_count += 1;
                            MemberBallotStatus::Approve
                        }
                        CouncilVoteChoice::Reject => {
                            rejects_count += 1;
                            MemberBallotStatus::Reject
                        }
                        CouncilVoteChoice::Abstain => {
                            abstains_count += 1;
                            MemberBallotStatus::Abstain
                        }
                    };
                    (bs, b.rev, Some(b.voted_at_ms), b.is_proposer, b.reason.to_string())
                }
                None => {
                    let bs = if status.is_open() || status == ResolutionStatus::Moot {
                        pending_count += 1;
                        MemberBallotStatus::Pending
                    } else {
                        missed_count += 1;
                        MemberBallotStatus::Missed
                    };
                    (bs, 0, None, m.as_str() == prop.proposer, String::new())
                }
            };

            if let Some(st) = stats_map.get_mut(m) {
                if let Some(ts) = voted_at_ms {
                    st.last_activity_at_ms = Some(st.last_activity_at_ms.map_or(ts, |t| t.max(ts)));
                }
                if status.counts_for_participation() {
                    st.closed_eligible += 1;
                    match b_status {
                        MemberBallotStatus::Approve => st.approved += 1,
                        MemberBallotStatus::Reject => st.rejected += 1,
                        MemberBallotStatus::Abstain => st.abstained += 1,
                        MemberBallotStatus::Missed => st.missed += 1,
                        MemberBallotStatus::Pending => {}
                    }
                } else if status.is_open() {
                    st.open_eligible += 1;
                    if b_status == MemberBallotStatus::Pending {
                        st.pending_open += 1;
                    }
                }
            }

            ballots.push(MemberBallotView {
                member: m.clone(),
                status: b_status,
                rev,
                voted_at_ms,
                is_proposer,
                reason,
            });
        }

        totals.total_resolutions += 1;
        match status {
            ResolutionStatus::Voting => totals.voting += 1,
            ResolutionStatus::Notice => totals.notice += 1,
            ResolutionStatus::Settling => totals.settling += 1,
            ResolutionStatus::Passed => totals.passed += 1,
            ResolutionStatus::Rejected => totals.rejected += 1,
            ResolutionStatus::Expired => totals.expired += 1,
            ResolutionStatus::Moot => totals.moot += 1,
        }

        resolutions.push(ResolutionView {
            resolution_id: prop.resolution_id.to_string(),
            epoch: prop.epoch,
            sub_epoch: prop.sub_epoch,
            proposer: prop.proposer.to_string(),
            created_at_ms: prop.created_at,
            voting_secs: prop.voting_secs,
            deadline_ms,
            add: prop.add.to_vec(),
            remove: prop.remove.to_vec(),
            rules_version: prop.rules_version,
            is_self_resignation: is_self_resign,
            reason: prop.reason.to_string(),
            status,
            decided_seq,
            decided_at_ms,
            first_complete_at_ms,
            ripe_at_ms,
            roster_size: roster.len(),
            needed: if is_self_resign { 1 } else { need(roster.len()) },
            approves_count,
            rejects_count,
            abstains_count,
            missed_count,
            pending_count,
            ballots,
        });
    }

    let mut member_stats: Vec<AnchorGovernanceStats> = stats_map
        .into_values()
        .map(|mut st| {
            if st.closed_eligible > 0 {
                let voted = st.approved + st.rejected + st.abstained;
                st.participation_rate_milli = ((voted as u64 * 1000) / st.closed_eligible as u64) as u32;
            }
            st
        })
        .collect();
    member_stats.sort_by(|a, b| b.currently_active.cmp(&a.currently_active).then(a.member.cmp(&b.member)));

    // Priority sort: Settling > Notice > Voting > Passed > Rejected > Expired > Moot,
    // then newest created_at first.
    let rank = |s: ResolutionStatus| -> u8 {
        match s {
            ResolutionStatus::Settling => 0,
            ResolutionStatus::Notice => 1,
            ResolutionStatus::Voting => 2,
            ResolutionStatus::Passed => 3,
            ResolutionStatus::Rejected => 4,
            ResolutionStatus::Expired => 5,
            ResolutionStatus::Moot => 6,
        }
    };
    resolutions.sort_by(|a, b| {
        rank(a.status)
            .cmp(&rank(b.status))
            .then_with(|| b.approves_count.cmp(&a.approves_count))
            .then_with(|| b.created_at_ms.cmp(&a.created_at_ms))
            .then_with(|| a.resolution_id.cmp(&b.resolution_id))
    });
    let resolutions_total = resolutions.len();

    GovernanceOverview {
        resolutions,
        resolutions_total,
        member_stats,
        totals,
        voter_ballots,
    }
}

/// What [`ChainState::adopt_from`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Adoption {
    pub taken: usize,
    pub reported: usize,
    pub stopped: Option<String>,
    pub replaced: Vec<u64>,
}

/// What [`ChainState::advance`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Advance {
    pub changed: bool,
    pub waiting: Option<String>,
}

#[derive(Debug, Default)]
struct PeerNotes {
    pinned: Vec<String>,
    own: BTreeSet<String>,
    solo: bool,
    own_key: String,
    reports: HashMap<String, (PeerReport, u64)>,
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
            let mut times: Vec<u64> =
                pinned.iter().map(|u| self.caught_up.get(*u).copied().unwrap_or(0)).collect();
            times.sort_unstable_by(|a, b| b.cmp(a));
            times[pinned.len() / 2]
        } else {
            0
        };
        PeerView {
            pinned_total: pinned.len(),
            reports,
            caught_up_at_ms,
            solo: self.solo,
            own_key: self.own_key.clone(),
        }
    }
}

struct StoreInner {
    chain: ChainState,
    on_disk: Option<String>,
    unsaved: bool,
    peers: PeerNotes,
    definition: String,
    waiting: Option<String>,
    rollback: Option<ChainState>,
}

/// A node's chain, where it is kept, and what its peers said.
pub struct ChainStore {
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
                rollback: None,
            }),
        }
    }

    pub fn path_for(db_path: &Path) -> PathBuf {
        db_path.with_extension("council.json")
    }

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
            let mut f =
                std::fs::File::create(&tmp).with_context(|| format!("cannot write {}", tmp.display()))?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))?;
        Ok(text)
    }

    pub fn write_file(path: &Path, chain: &ChainState) -> Result<String> {
        with_file_lock(path, || Self::write(path, chain))
    }

    pub fn read_file(path: &Path) -> Result<Option<ChainState>> {
        Ok(Self::read(path)?.map(|(chain, _)| chain))
    }

    pub fn update_file<R>(
        path: &Path,
        f: impl FnOnce(Option<ChainState>) -> Result<(ChainState, R)>,
    ) -> Result<R> {
        with_file_lock(path, || {
            let (chain, out) = f(Self::read(path)?.map(|(chain, _)| chain))?;
            Self::write(path, &chain)?;
            Ok(out)
        })
    }

    pub fn advance<F>(&self, rules: &CouncilRules, now_ms: u64, load: F) -> Result<Council>
    where
        F: FnMut(&Wanted) -> Result<Vec<CouncilEvent>>,
    {
        match &self.path {
            Some(path) => with_file_lock(path, || self.advance_locked(rules, now_ms, load)),
            None => self.advance_locked(rules, now_ms, load),
        }
    }

    fn advance_locked<F>(&self, rules: &CouncilRules, now_ms: u64, mut load: F) -> Result<Council>
    where
        F: FnMut(&Wanted) -> Result<Vec<CouncilEvent>>,
    {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let g = &mut *guard;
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
                    error!("{e:#}. This node goes on with the copy it holds in memory and writes the file again.");
                    let mut aside = path.as_os_str().to_os_string();
                    aside.push(".damaged");
                    let _ = std::fs::rename(path, PathBuf::from(aside));
                    g.unsaved = true;
                }
            }
        }
        if g.chain.network_id != rules.network_id {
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
        let mut wanted = g.chain.wanted(rules, now_ms, &view);
        let mut taken = 0;
        while taken < MAX_OLD_CHECKS_PER_PASS {
            let Some(rid) = g.chain.recheck.pop_first() else { break };
            taken += 1;
            wanted.pinned_resolutions.insert(rid);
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
            let next = g.chain.wanted(rules, now_ms, &view);
            if (next.epoch, next.sub_epoch) == (wanted.epoch, wanted.sub_epoch)
                && next.members.is_subset(&wanted.members)
                && next.pinned_resolutions.is_subset(&wanted.pinned_resolutions)
            {
                break;
            }
            if (next.epoch, next.sub_epoch) != (wanted.epoch, wanted.sub_epoch) {
                wanted = next;
            } else {
                wanted.members.extend(next.members);
                wanted.pinned_resolutions.extend(next.pinned_resolutions);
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

    fn write_locked(&self, g: &mut StoreInner) {
        if let Some(path) = &self.path {
            match Self::write(path, &g.chain) {
                Ok(text) => {
                    g.on_disk = Some(text);
                    g.unsaved = false;
                }
                Err(e) => {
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

    pub fn mark(&self) {
        self.lock().rollback = None;
    }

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

    pub fn agreement(&self, now_ms: u64) -> Agreement {
        let g = self.lock();
        g.chain.agreement(&g.peers.view(now_ms))
    }

    /// Does a newly stored `council.appoint` call for a council pass right now?
    pub fn concerns_appoint(&self, rules: &CouncilRules, author: &str, network: &str) -> bool {
        if network != rules.network_id {
            return false;
        }
        if rules.genesis_keys.iter().any(|k| k == author) {
            return true;
        }
        self.lock().chain.delegate_keys.iter().any(|k| k == author)
    }

    /// Does a newly stored `council.propose` call for a council pass right now?
    pub fn concerns_propose(
        &self,
        rules: &CouncilRules,
        author: &str,
        network: &str,
        epoch: u64,
        sub_epoch: u64,
        resolution_id: &str,
    ) -> bool {
        if network != rules.network_id {
            return false;
        }
        let mut g = self.lock();
        if (epoch, sub_epoch) != g.chain.epoch_pair() {
            return false;
        }
        if !g.chain.member_keys().contains(author) {
            return false;
        }
        if g.chain.recheck.len() < MAX_OLD_CHECKS_WAITING
            && g.chain.recheck.insert(resolution_id.to_string())
        {
            g.unsaved = true;
        }
        true
    }

    /// Does a newly stored `council.vote` call for a council pass right now?
    pub fn concerns_vote(
        &self,
        rules: &CouncilRules,
        author: &str,
        network: &str,
        resolution_id: &str,
    ) -> bool {
        if network != rules.network_id {
            return false;
        }
        let mut g = self.lock();
        if !g.chain.member_keys().contains(author) {
            return false;
        }
        if g.chain.recheck.len() < MAX_OLD_CHECKS_WAITING
            && g.chain.recheck.insert(resolution_id.to_string())
        {
            g.unsaved = true;
        }
        true
    }

    pub fn configure_peers(&self, pinned: &[String], solo: bool) {
        let mut g = self.lock();
        g.peers.pinned = pinned.iter().map(|u| norm_url(u)).filter(|u| !u.is_empty()).collect();
        g.peers.pinned.sort();
        g.peers.pinned.dedup();
        g.peers.solo = solo;
    }

    pub fn set_alone(&self, solo: bool) {
        self.lock().peers.solo = solo;
    }

    pub fn configure_node(&self, own_key: &str, definition: &str) {
        let mut g = self.lock();
        g.peers.own_key = own_key.to_string();
        g.definition = definition.to_string();
    }

    pub fn is_pinned(&self, url: &str) -> bool {
        let url = norm_url(url);
        self.lock().peers.pinned().any(|u| *u == url)
    }

    pub fn note_self(&self, url: &str) {
        self.lock().peers.own.insert(norm_url(url));
    }

    pub fn note_report(&self, url: &str, report: PeerReport, now_ms: u64) -> bool {
        if !report.is_well_formed() {
            return false;
        }
        self.lock().peers.reports.insert(norm_url(url), (report, now_ms));
        true
    }

    pub fn note_caught_up(&self, url: &str, now_ms: u64) {
        self.lock().peers.caught_up.insert(norm_url(url), now_ms);
    }
}

/// Do the records a node holds leave room for `council establish` ("nothing has been decided in
/// the current epoch")? Refused if any member of the epoch's starting list has authored a
/// `council.propose` in this epoch.
pub fn nothing_signed_in_epoch(rules: &CouncilRules, events: &[CouncilEvent]) -> bool {
    let start = epoch_start(rules, events);
    !events.iter().any(|ev| match ev {
        CouncilEvent::Propose { proposer, network, epoch, sub_epoch, .. } => {
            (*epoch, *sub_epoch) == (start.epoch, start.sub_epoch)
                && network == &rules.network_id
                && start.list.contains(proposer)
        }
        _ => false,
    })
}

pub fn short(id: &str) -> String {
    id.chars().take(12).collect()
}

fn log_changes(rules: &CouncilRules, before: &ChainState, after: &ChainState, now_ms: u64) {
    let same_epoch = (before.epoch, before.sub_epoch, &before.epoch_start)
        == (after.epoch, after.sub_epoch, &after.epoch_start);
    if !same_epoch && after.epoch > 0 {
        if after.sub_epoch == 0 {
            info!(
                "Anchor nodes: appointment no. {} by the parent genesis key(s) is in force ({} anchor node(s), {} delegate key(s))",
                after.epoch,
                after.base.len(),
                after.delegate_keys.len()
            );
        } else {
            info!(
                "Anchor nodes: child appointment no. {}.{} by the authorized delegate key(s) is in force ({} anchor node(s))",
                after.epoch,
                after.sub_epoch,
                after.base.len()
            );
        }
    }
    if rules.immediate() || rules.names_nobody() {
        return;
    }
    if !before.established && after.established {
        info!(
            "Anchor nodes: this node is established ({} resolution(s) of epoch {} decided)",
            after.decided.len(),
            after.epoch
        );
    }
    for (id, first) in &after.pending {
        if !before.pending.contains_key(id) || !same_epoch {
            info!(
                "Anchor nodes: resolution {} entered notice period; notice period ends in {} s",
                short(id),
                first.saturating_add(rules.notice_ms()).saturating_sub(now_ms) / 1000,
            );
        }
    }
    for (i, s) in after.decided.iter().enumerate() {
        let was = before.decided.get(i).filter(|_| same_epoch);
        if was.map(|w| w.resolution_id.as_str()) != Some(s.resolution_id.as_str()) {
            info!(
                "Anchor nodes: step {} provisionally settled resolution {} ({} anchor node(s)); waiting for confirmation",
                s.seq,
                short(&s.resolution_id),
                s.anchors.len()
            );
        }
        if s.is_final && !was.map(|w| w.is_final).unwrap_or(false) {
            info!(
                "Anchor nodes: step {} (resolution {}) is final ({} anchor node(s) in force)",
                s.seq,
                short(&s.resolution_id),
                s.anchors.len()
            );
        }
    }
    for al in &after.alarms {
        if !before.alarms.contains(al) {
            warn!(
                "ALARM: council {} on epoch {} step {} (resolution {}). Ignored; investigate key compromise.",
                al.kind,
                al.epoch,
                al.seq,
                short(&al.resolution_id)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    const DAY_MS: u64 = 86_400_000;
    const HOUR_MS: u64 = 3_600_000;

    fn key(c: char) -> String {
        format!("{c}").repeat(64)
    }

    fn keys(s: &str) -> Vec<String> {
        let mut v: Vec<String> = s.chars().map(key).collect();
        v.sort();
        v
    }

    fn rid(tag: &str) -> String {
        hex::encode(Sha256::digest(tag.as_bytes()))
    }

    fn rules(genesis: &str, seeds: &str, notice_secs: u64) -> CouncilRules {
        CouncilRules {
            network_id: NET.into(),
            genesis_keys: keys(genesis),
            required: 1,
            seeds: keys(seeds),
            notice_secs,
        }
    }

    fn appoint_ev(author: char, epoch: u64, anchors: &str) -> CouncilEvent {
        CouncilEvent::Appoint {
            event_id: rid(&format!("app:{author}:{epoch}:{anchors}")),
            author: key(author),
            network: NET.into(),
            epoch,
            sub_epoch: 0,
            anchors: keys(anchors),
            rules_version: None,
            delegate_keys: Vec::new(),
            delegates_required: 0,
        }
    }

    fn prop_ev(
        id: &str,
        proposer: char,
        created_at: u64,
        epoch: u64,
        add: &str,
        remove: &str,
        voting_secs: u64,
    ) -> CouncilEvent {
        CouncilEvent::Propose {
            resolution_id: rid(id),
            proposer: key(proposer),
            created_at,
            network: NET.into(),
            epoch,
            sub_epoch: 0,
            add: keys(add),
            remove: keys(remove),
            rules_version: None,
            reason: format!("res {id}"),
            voting_secs,
        }
    }

    fn vote_ev(
        res_tag: &str,
        voter: char,
        created_at: u64,
        choice: CouncilVoteChoice,
        rev: u32,
    ) -> CouncilEvent {
        CouncilEvent::Vote {
            event_id: rid(&format!("v:{res_tag}:{voter}:{rev}:{created_at}")),
            voter: key(voter),
            created_at,
            network: NET.into(),
            resolution_id: rid(res_tag),
            choice,
            rev,
            reason: String::new(),
        }
    }

    fn peer_view(r: &CouncilRules, peers: &[&ChainState], total: usize, now_ms: u64) -> PeerView {
        PeerView {
            pinned_total: total,
            reports: peers.iter().map(|c| c.report(r, now_ms)).collect(),
            caught_up_at_ms: now_ms,
            solo: false,
            own_key: String::new(),
        }
    }

    fn settle_clique(
        r: &CouncilRules,
        nodes: &mut [ChainState],
        events: &[CouncilEvent],
        mut now: u64,
        rounds: usize,
        step_ms: u64,
    ) -> u64 {
        let n = nodes.len();
        for _ in 0..rounds {
            now += step_ms;
            let snaps: Vec<ChainState> = nodes.to_vec();
            for i in 0..n {
                let others: Vec<&ChainState> =
                    snaps.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, c)| c).collect();
                let pv = peer_view(r, &others, n - 1, now);
                nodes[i].advance(r, events, now, &pv);
            }
        }
        now
    }

    #[test]
    fn genesis_key_starts_epoch_and_clears_old_epoch_resolutions() {
        let r = rules("9", "abc", 0);
        let mut evs = vec![
            prop_ev("r1", 'a', 1000, 0, "d", "", DEFAULT_RESOLUTION_VOTING_SECS),
            vote_ev("r1", 'b', 1100, CouncilVoteChoice::Approve, 1),
            vote_ev("r1", 'c', 1200, CouncilVoteChoice::Approve, 1),
        ];
        assert_eq!(resolve(&r, &evs).anchors, keys("abcd").into_iter().collect());

        // Non-genesis key cannot start an epoch.
        evs.push(appoint_ev('a', 1, "ef"));
        assert_eq!(resolve(&r, &evs).epoch, 0);

        // Genesis key starts epoch 1, overriding epoch 0.
        evs.push(appoint_ev('9', 1, "ef"));
        let c = resolve(&r, &evs);
        assert_eq!(c.epoch, 1);
        assert_eq!(c.anchors, keys("ef").into_iter().collect());
    }

    #[test]
    fn parallel_independent_resolutions_both_pass_without_blocking_or_voiding() {
        let r = rules("9", "abcd", 3 * 86_400);
        let t0 = 1_000_000_000_000u64;
        // R1 adds e; R2 removes d; R3 adds f (only 1 vote -> never blocks R1 or R2!).
        let evs = vec![
            prop_ev("r1", 'a', t0, 0, "e", "", 7 * 86_400),
            vote_ev("r1", 'b', t0 + 1000, CouncilVoteChoice::Approve, 1),
            vote_ev("r1", 'c', t0 + 2000, CouncilVoteChoice::Approve, 1),
            prop_ev("r2", 'a', t0 + 5000, 0, "", "d", 7 * 86_400),
            vote_ev("r2", 'b', t0 + 6000, CouncilVoteChoice::Approve, 1),
            vote_ev("r2", 'c', t0 + 7000, CouncilVoteChoice::Approve, 1),
            vote_ev("r2", 'e', t0 + 8000, CouncilVoteChoice::Approve, 1),
            prop_ev("r3_unpopular", 'a', t0 + 9000, 0, "f", "", 3 * 86_400),
        ];
        let mut nodes = vec![
            ChainState::new(&r, true, t0),
            ChainState::new(&r, true, t0),
            ChainState::new(&r, true, t0),
        ];
        // T0: both R1 and R2 enter pending simultaneously!
        let mut now = settle_clique(&r, &mut nodes, &evs, t0 + 10_000, 2, 1000);
        assert_eq!(nodes[0].pending.len(), 2);
        assert!(nodes[0].pending.contains_key(&rid("r1")));
        assert!(nodes[0].pending.contains_key(&rid("r2")));

        // Advance past 3-day notice period -> R1 settles first (canonical earlier created_at),
        // reaches FINAL_COUNT + grace (~80 min), then R2 (still ripe!) settles second and confirms!
        now = settle_clique(&r, &mut nodes, &evs, now + 3 * DAY_MS + 10_000, 24, 10 * 60_000);
        for nd in &nodes {
            assert_eq!(nd.applied_list(), keys("abce"));
            assert_eq!(nd.final_steps(), 2);
            assert_eq!(nd.decided[0].resolution_id, rid("r1"));
            assert_eq!(nd.decided[1].resolution_id, rid("r2"));
        }

        // Check governance history & stats: r3_unpopular expired past 3d, with b/c/e marked `missed`!
        let ov = inspect_governance(&r, &nodes[0], &evs, now, None);
        assert_eq!(ov.totals.passed, 2);
        assert_eq!(ov.totals.expired, 1);
        let r3 = ov.resolutions.iter().find(|x| x.resolution_id == rid("r3_unpopular")).unwrap();
        assert_eq!(r3.status, ResolutionStatus::Expired);
        assert_eq!(r3.approves_count, 1);
        assert_eq!(r3.missed_count, 3);
        let a_stat = ov.member_stats.iter().find(|s| s.member == key('a')).unwrap();
        assert_eq!(a_stat.proposals_created, 3);
        assert_eq!(a_stat.approved, 3);
        assert_eq!(a_stat.missed, 0);
        assert_eq!(a_stat.participation_rate_milli, 1000);
    }

    #[test]
    fn mid_notice_vote_retraction_cancels_passage_even_past_voting_deadline() {
        let r = rules("9", "abcd", 3 * 86_400);
        let t0 = 1_000_000_000_000u64;
        // 3-day voting window; reaches 3/4 on Day 2 -> notice runs Day 2..Day 5 (past Day 3 deadline!).
        let mut evs = vec![
            prop_ev("r1", 'a', t0, 0, "e", "", 3 * 86_400),
            vote_ev("r1", 'b', t0 + 2 * DAY_MS, CouncilVoteChoice::Approve, 1),
            vote_ev("r1", 'c', t0 + 2 * DAY_MS + 1000, CouncilVoteChoice::Approve, 1),
        ];
        let mut nodes = vec![
            ChainState::new(&r, true, t0),
            ChainState::new(&r, true, t0),
            ChainState::new(&r, true, t0),
        ];
        let now = settle_clique(&r, &mut nodes, &evs, t0 + 2 * DAY_MS + 5000, 2, 1000);
        assert!(nodes[0].pending.contains_key(&rid("r1")));

        // Day 4 (inside 3-day notice period, AFTER Day 3 voting deadline!): c retracts to Reject (rev 2)!
        let t_day4 = t0 + 4 * DAY_MS;
        evs.push(vote_ev("r1", 'c', t_day4, CouncilVoteChoice::Reject, 2));
        let now2 = settle_clique(&r, &mut nodes, &evs, t_day4 + 1000, 3, 1000);
        assert!(!nodes[0].pending.contains_key(&rid("r1")));

        // Even past Day 5, r1 NEVER settles!
        let _ = settle_clique(&r, &mut nodes, &evs, now2 + 2 * DAY_MS, 10, 15 * 60_000);
        assert_eq!(nodes[0].applied_list(), keys("abcd"));
        assert!(nodes[0].decided.is_empty());

        // Also check proposer's own rev=1 Reject withdraws their implicit rev=0 Approve.
        let _ = now;
    }

    #[test]
    fn post_finalization_reject_cannot_brick_new_joining_node() {
        let r = rules("9", "abcd", 3 * 86_400);
        let t0 = 1_000_000_000_000u64;
        let mut evs = vec![
            prop_ev("r1", 'a', t0, 0, "e", "", 7 * 86_400),
            vote_ev("r1", 'b', t0 + 1000, CouncilVoteChoice::Approve, 1),
            vote_ev("r1", 'c', t0 + 2000, CouncilVoteChoice::Approve, 1),
        ];
        let mut nodes = vec![
            ChainState::new(&r, true, t0),
            ChainState::new(&r, true, t0),
            ChainState::new(&r, true, t0),
        ];
        let mut now = settle_clique(&r, &mut nodes, &evs, t0 + 5000, 2, 1000);
        now = settle_clique(&r, &mut nodes, &evs, now + 3 * DAY_MS + 5000, 12, 10 * 60_000);
        assert_eq!(nodes[0].applied_list(), keys("abcde"));
        assert_eq!(nodes[0].final_steps(), 1);

        // Weeks later, compromised c casts rev=2 Reject on already-finalized r1!
        let later = now + 14 * DAY_MS;
        evs.push(vote_ev("r1", 'c', later, CouncilVoteChoice::Reject, 2));

        // New joining node learns history from the 3 pinned peers and verifies historical timely approves!
        let mut newcomer = ChainState::new(&r, false, later);
        let refs: Vec<&ChainState> = nodes.iter().collect();
        let pv = peer_view(&r, &refs, 3, later);
        newcomer.advance(&r, &evs, later, &pv);
        assert!(newcomer.established);
        assert_eq!(newcomer.applied_list(), keys("abcde"));
        assert_eq!(newcomer.digest(), nodes[0].digest());
    }

    #[test]
    fn expired_backdated_quorum_is_rejected_and_raises_alarm() {
        let r = rules("9", "abcd", 3 * 86_400);
        let t0 = 1_000_000_000_000u64;
        // 3-day voting window, only 2/4 approves during window -> expires at Day 3.
        let mut evs = vec![
            prop_ev("r_exp", 'a', t0, 0, "e", "", 3 * 86_400),
            vote_ev("r_exp", 'b', t0 + DAY_MS, CouncilVoteChoice::Approve, 1),
        ];
        let mut c = ChainState::new(&r, true, t0);
        c.advance(&r, &evs, t0 + 2 * DAY_MS, &PeerView::alone(t0 + 2 * DAY_MS));
        assert!(c.pending.is_empty());

        // On Day 10, attacker backdates c's Approve to Day 2 (< Day 3 deadline)!
        evs.push(vote_ev("r_exp", 'c', t0 + 2 * DAY_MS, CouncilVoteChoice::Approve, 1));
        c.advance(&r, &evs, t0 + 10 * DAY_MS, &PeerView::alone(t0 + 10 * DAY_MS));
        assert!(c.pending.is_empty(), "expired resolution must not enter notice");
        assert!(c.decided.is_empty());
        assert_eq!(c.alarms.len(), 1);
        assert_eq!(c.alarms[0].kind, "expired_backdated_quorum");
    }

    #[test]
    fn custom_voting_bounds_enforced_and_stats_distinguish_reject_abstain_missed() {
        let r = rules("9", "abcd", 3 * 86_400);
        assert_eq!(r.min_voting_secs(), 3 * 86_400);
        assert_eq!(r.default_voting_secs(), 7 * 86_400);
        assert_eq!(r.max_voting_secs(), 30 * 86_400);

        let t0 = 1_000_000_000_000u64;
        // Too short (< 3 days on mainnet) -> ignored!
        let evs = vec![
            prop_ev("too_short", 'a', t0, 0, "e", "", 3600),
            vote_ev("too_short", 'b', t0 + 10, CouncilVoteChoice::Approve, 1),
            vote_ev("too_short", 'c', t0 + 20, CouncilVoteChoice::Approve, 1),
            // Valid 5-day resolution: a=approve, b=reject, c=abstain, d=no vote -> closed at Day 5!
            // 4 anchors: need=3, reject_blocking_threshold=2 (b alone is 1 < 2 -> Expired; if c also rejected -> Rejected).
            prop_ev("r_mix", 'a', t0, 0, "e", "", 5 * 86_400),
            vote_ev("r_mix", 'b', t0 + 1000, CouncilVoteChoice::Reject, 1),
            vote_ev("r_mix", 'c', t0 + 2000, CouncilVoteChoice::Abstain, 1),
            // Valid 4-day resolution actively rejected by b & c (2 >= blocking threshold 2 -> Rejected!).
            prop_ev("r_rej", 'a', t0, 0, "f", "", 4 * 86_400),
            vote_ev("r_rej", 'b', t0 + 1000, CouncilVoteChoice::Reject, 1),
            vote_ev("r_rej", 'c', t0 + 2000, CouncilVoteChoice::Reject, 1),
        ];
        let mut c = ChainState::new(&r, true, t0);
        c.advance(&r, &evs, t0 + 1000, &PeerView::alone(t0 + 1000));
        assert!(c.pending.is_empty(), "too_short must be ignored");

        let ov = inspect_governance(&r, &c, &evs, t0 + 6 * DAY_MS, None);
        assert_eq!(ov.totals.total_resolutions, 2);
        assert_eq!(ov.totals.expired, 1);
        assert_eq!(ov.totals.rejected, 1);

        let rm = ov.resolutions.iter().find(|x| x.resolution_id == rid("r_mix")).unwrap();
        assert_eq!(rm.status, ResolutionStatus::Expired);
        assert_eq!((rm.approves_count, rm.rejects_count, rm.abstains_count, rm.missed_count), (1, 1, 1, 1));
        let rr = ov.resolutions.iter().find(|x| x.resolution_id == rid("r_rej")).unwrap();
        assert_eq!(rr.status, ResolutionStatus::Rejected);
        assert_eq!((rr.approves_count, rr.rejects_count, rr.abstains_count, rr.missed_count), (1, 2, 0, 1));

        // d missed both closed resolutions -> 0% participation! c voted on both (1 abstain + 1 reject) -> 100%!
        let d_stat = ov.member_stats.iter().find(|s| s.member == key('d')).unwrap();
        assert_eq!((d_stat.closed_eligible, d_stat.missed, d_stat.participation_rate_milli), (2, 2, 0));
        let c_stat = ov.member_stats.iter().find(|s| s.member == key('c')).unwrap();
        assert_eq!((c_stat.closed_eligible, c_stat.abstained, c_stat.rejected, c_stat.missed, c_stat.participation_rate_milli), (2, 1, 1, 0, 1000));
    }

    #[test]
    fn simultaneous_conflicting_resolutions_converge_in_ring_via_canonical_tie_breaker() {
        let r = rules("9", "abcd", 3 * 86_400);
        let t0 = 1_000_000_000_000u64;
        // R1 (t0) removes c, d & adds e; R2 (t0 + 1000) removes a, b & adds f.
        // Compromised anchors approved both! In a 4-ring (0-1-2-3-0), 0 & 1 settle R2 first while 2 & 3 settle R1 first.
        let evs = vec![
            prop_ev("r1_earlier", 'a', t0, 0, "e", "cd", 7 * 86_400),
            vote_ev("r1_earlier", 'b', t0 + 100, CouncilVoteChoice::Approve, 1),
            vote_ev("r1_earlier", 'c', t0 + 200, CouncilVoteChoice::Approve, 1),
            prop_ev("r2_later", 'c', t0 + 1000, 0, "f", "ab", 7 * 86_400),
            vote_ev("r2_later", 'a', t0 + 1100, CouncilVoteChoice::Approve, 1),
            vote_ev("r2_later", 'd', t0 + 1200, CouncilVoteChoice::Approve, 1),
        ];
        let mut nodes = vec![
            ChainState::new(&r, true, t0),
            ChainState::new(&r, true, t0),
            ChainState::new(&r, true, t0),
            ChainState::new(&r, true, t0),
        ];
        // Both conflicting resolutions completed their 3-day notice period on all nodes before
        // the 4-ring split: 0 & 1 provisionally decided r2_later; 2 & 3 decided r1_earlier.
        let t_settle = t0 + 3 * DAY_MS + 10_000;
        for nd in &mut nodes[0..2] {
            nd.pending.insert(rid("r1_earlier"), t0 + 1200);
            nd.decided.push(DecidedStep {
                seq: 1,
                resolution_id: rid("r2_later"),
                add: keys("f"),
                remove: keys("ab"),
                rules_version: None,
                anchors: keys("cdf"),
                decided_at_ms: t_settle,
                is_final: false,
            });
        }
        for nd in &mut nodes[2..4] {
            nd.pending.insert(rid("r2_later"), t0 + 1200);
            nd.decided.push(DecidedStep {
                seq: 1,
                resolution_id: rid("r1_earlier"),
                add: keys("e"),
                remove: keys("cd"),
                rules_version: None,
                anchors: keys("abe"),
                decided_at_ms: t_settle,
                is_final: false,
            });
        }
        // Run 4-ring rounds (each node pins its 2 neighbors: (i+3)%4 and (i+1)%4).
        let mut now = t_settle;
        for _ in 0..16 {
            now += 10 * 60_000;
            let snaps = nodes.clone();
            for i in 0..4 {
                let left = (i + 3) % 4;
                let right = (i + 1) % 4;
                let pv = peer_view(&r, &[&snaps[left], &snaps[right]], 2, now);
                nodes[i].advance(&r, &evs, now, &pv);
            }
        }
        // All 4 nodes in the ring converged cleanly to r1_earlier (canonical winner) and finalized!
        for nd in &nodes {
            assert_eq!(nd.final_steps(), 1);
            assert_eq!(nd.decided[0].resolution_id, rid("r1_earlier"));
            assert_eq!(nd.applied_list(), keys("abe"));
        }
    }

    #[test]
    fn former_roster_quorum_raises_alarm_without_changing_applied_list() {
        let r = rules("9", "abc", 3 * 86_400);
        let t0 = 1_000_000_000_000u64;
        // Step 1 replaces b,c with d,e -> final roster is [a, d, e].
        let mut evs = vec![
            prop_ev("handover", 'a', t0, 0, "de", "bc", 7 * 86_400),
            vote_ev("handover", 'b', t0 + 100, CouncilVoteChoice::Approve, 1),
            vote_ev("handover", 'c', t0 + 200, CouncilVoteChoice::Approve, 1),
        ];
        let mut c = ChainState::new(&r, true, t0);
        c.advance(&r, &evs, t0 + 1000, &PeerView::alone(t0 + 1000));
        c.advance(&r, &evs, t0 + 3 * DAY_MS + 2000, &PeerView::alone(t0 + 3 * DAY_MS + 2000));
        c.advance(&r, &evs, t0 + 3 * DAY_MS + HOUR_MS + 5000, &PeerView::alone(t0 + 3 * DAY_MS + HOUR_MS + 5000));
        assert_eq!(c.applied_list(), keys("ade"));

        // Later, stolen old keys a, b, c try to sign a resolution under old roster [a, b, c].
        let t_late = t0 + 4 * DAY_MS;
        evs.push(prop_ev("evil", 'b', t_late, 0, "z", "de", 7 * 86_400));
        evs.push(vote_ev("evil", 'a', t_late + 100, CouncilVoteChoice::Approve, 1));
        evs.push(vote_ev("evil", 'c', t_late + 200, CouncilVoteChoice::Approve, 1));
        c.advance(&r, &evs, t_late + 1000, &PeerView::alone(t_late + 1000));
        assert_eq!(c.applied_list(), keys("ade"));
        assert!(c.alarms.iter().any(|al| al.resolution_id == rid("evil") && al.kind == "former_roster_quorum"));
    }

    #[test]
    fn unilateral_self_resignation_enters_notice_without_peer_votes_and_ignores_peer_reject() {
        let r = rules("9", "abcd", 3 * 86_400);
        let t0 = 1_000_000_000_000u64;
        // Anchor `a` unilaterally resigns; all other anchors vote Reject — cannot block it.
        let evs = vec![
            prop_ev("resign_a", 'a', t0, 0, "", "a", 3 * 86_400),
            vote_ev("resign_a", 'b', t0 + 100, CouncilVoteChoice::Reject, 1),
            vote_ev("resign_a", 'c', t0 + 200, CouncilVoteChoice::Reject, 1),
            vote_ev("resign_a", 'd', t0 + 300, CouncilVoteChoice::Reject, 1),
        ];
        let mut c = ChainState::new(&r, true, t0);
        c.advance(&r, &evs, t0 + 1_000, &PeerView::alone(t0 + 1_000));
        assert!(c.pending.contains_key(&rid("resign_a")), "enters notice immediately on self-sign");
        assert_eq!(c.applied_list(), keys("abcd"), "still active during notice period");

        // Mid-notice inspection shows is_self_resignation=true, needed=1, only proposer's ballot.
        let ov_notice = inspect_governance(&r, &c, &evs, t0 + DAY_MS, None);
        let rv = ov_notice.resolutions.iter().find(|x| x.resolution_id == rid("resign_a")).unwrap();
        assert!(rv.is_self_resignation);
        assert_eq!(rv.status, ResolutionStatus::Notice);
        assert_eq!(rv.needed, 1);
        assert_eq!(rv.approves_count, 1);
        assert_eq!(rv.ballots.len(), 1);
        assert_eq!(rv.ballots[0].member, key('a'));

        // Notice completes + grace completes -> finalized cleanly to [b, c, d].
        let t_ripe = t0 + 3 * DAY_MS + 2_000;
        c.advance(&r, &evs, t_ripe, &PeerView::alone(t_ripe));
        assert_eq!(c.decided.len(), 1);
        assert!(!c.decided[0].is_final);
        let t_final = t_ripe + HOUR_MS + 1_000;
        c.advance(&r, &evs, t_final, &PeerView::alone(t_final));
        assert_eq!(c.final_steps(), 1);
        assert_eq!(c.applied_list(), keys("bcd"));

        // Verify mirrored chain check accepts self-resignation history and other anchors are not penalized as missed.
        assert!(c.verify_mirrored_chain(&r, &evs));
        let ov_done = inspect_governance(&r, &c, &evs, t_final + 1_000, None);
        let rv_done = ov_done.resolutions.iter().find(|x| x.resolution_id == rid("resign_a")).unwrap();
        assert_eq!(rv_done.status, ResolutionStatus::Passed);
        assert_eq!(rv_done.missed_count, 0);
        for other in ['b', 'c', 'd'] {
            let st = ov_done.member_stats.iter().find(|m| m.member == key(other)).unwrap();
            assert_eq!(st.closed_eligible, 0, "other anchors not counted as eligible voters on self-resign");
            assert_eq!(st.missed, 0);
            assert_eq!(st.participation_rate_milli, 1000);
        }
    }

    #[test]
    fn unilateral_self_resignation_retraction_cancels_cannot_be_hijacked_and_no_false_alarm() {
        let r = rules("9", "abc", 3 * 86_400);
        let t0 = 1_000_000_000_000u64;
        let mut evs = vec![prop_ev("resign_a", 'a', t0, 0, "", "a", 3 * 86_400)];
        let mut c = ChainState::new(&r, true, t0);
        c.advance(&r, &evs, t0 + 1_000, &PeerView::alone(t0 + 1_000));
        assert!(c.pending.contains_key(&rid("resign_a")));

        // `a` withdraws mid-notice; `b` and `c` voting Approve CANNOT hijack `a`'s retracted self-resignation.
        evs.push(vote_ev("resign_a", 'a', t0 + DAY_MS, CouncilVoteChoice::Reject, 1));
        evs.push(vote_ev("resign_a", 'b', t0 + DAY_MS + 100, CouncilVoteChoice::Approve, 1));
        evs.push(vote_ev("resign_a", 'c', t0 + DAY_MS + 200, CouncilVoteChoice::Approve, 1));
        c.advance(&r, &evs, t0 + DAY_MS + 1_000, &PeerView::alone(t0 + DAY_MS + 1_000));
        assert!(!c.pending.contains_key(&rid("resign_a")), "retraction drops self-resign from notice");

        // Even past the 3d deadline, it does not settle and is marked Rejected (withdrawn).
        let t_after = t0 + 4 * DAY_MS;
        c.advance(&r, &evs, t_after, &PeerView::alone(t_after));
        assert_eq!(c.applied_list(), keys("abc"));
        let ov = inspect_governance(&r, &c, &evs, t_after, None);
        let rv = ov.resolutions.iter().find(|x| x.resolution_id == rid("resign_a")).unwrap();
        assert_eq!(rv.status, ResolutionStatus::Rejected);

        // A subsequent unrelated roster change (admitting `d`) must NOT raise a false `former_roster_quorum` alarm!
        evs.push(prop_ev("add_d", 'b', t_after + 1_000, 0, "d", "", 7 * 86_400));
        evs.push(vote_ev("add_d", 'c', t_after + 2_000, CouncilVoteChoice::Approve, 1));
        c.advance(&r, &evs, t_after + 3_000, &PeerView::alone(t_after + 3_000));
        let t_ripe = t_after + 3 * DAY_MS + 5_000;
        c.advance(&r, &evs, t_ripe, &PeerView::alone(t_ripe));
        let t_fin = t_ripe + HOUR_MS + 1_000;
        c.advance(&r, &evs, t_fin, &PeerView::alone(t_fin));
        assert_eq!(c.applied_list(), keys("abcd"));
        assert!(
            c.alarms.is_empty(),
            "withdrawn self-resignation by still-active anchor must not raise false alarm: {:?}",
            c.alarms
        );
    }

    #[test]
    fn unilateral_self_resignation_last_anchor_floor_and_simultaneous_race() {
        let t0 = 1_000_000_000_000u64;

        // 1. Sole remaining anchor cannot resign.
        let r_solo = rules("9", "a", 3 * 86_400);
        let evs_solo = vec![prop_ev("solo_resign", 'a', t0, 0, "", "a", 3 * 86_400)];
        let mut c_solo = ChainState::new(&r_solo, true, t0);
        c_solo.advance(&r_solo, &evs_solo, t0 + 1_000, &PeerView::alone(t0 + 1_000));
        assert!(c_solo.pending.is_empty());
        c_solo.advance(&r_solo, &evs_solo, t0 + 4 * DAY_MS, &PeerView::alone(t0 + 4 * DAY_MS));
        assert_eq!(c_solo.applied_list(), keys("a"));
        let ov_solo = inspect_governance(&r_solo, &c_solo, &evs_solo, t0 + 4 * DAY_MS, None);
        assert_eq!(ov_solo.resolutions[0].status, ResolutionStatus::Moot);

        // 2. Last 2 anchors [a, b] resign simultaneously -> canonical order settles `a` first,
        //    leaving `b` as the last anchor; `b`'s resignation becomes Moot (last-anchor floor!).
        let r_pair = rules("9", "ab", 3 * 86_400);
        let evs_pair = vec![
            prop_ev("resign_a", 'a', t0, 0, "", "a", 3 * 86_400),
            prop_ev("resign_b", 'b', t0 + 1_000, 0, "", "b", 3 * 86_400),
        ];
        let mut c_pair = ChainState::new(&r_pair, true, t0);
        c_pair.advance(&r_pair, &evs_pair, t0 + 2_000, &PeerView::alone(t0 + 2_000));
        assert_eq!(c_pair.pending.len(), 2, "both valid while roster has 2 anchors");

        let t_ripe = t0 + 3 * DAY_MS + 5_000;
        c_pair.advance(&r_pair, &evs_pair, t_ripe, &PeerView::alone(t_ripe));
        assert_eq!(c_pair.decided.len(), 1);
        assert_eq!(c_pair.decided[0].resolution_id, rid("resign_a"));

        let t_fin = t_ripe + HOUR_MS + 1_000;
        c_pair.advance(&r_pair, &evs_pair, t_fin, &PeerView::alone(t_fin));
        assert_eq!(c_pair.final_steps(), 1);
        assert_eq!(c_pair.applied_list(), keys("b"));
        assert!(c_pair.pending.is_empty(), "second resignation dropped once only 1 anchor remains");

        // Advancing further never empties the roster.
        c_pair.advance(&r_pair, &evs_pair, t_fin + 5 * DAY_MS, &PeerView::alone(t_fin + 5 * DAY_MS));
        assert_eq!(c_pair.applied_list(), keys("b"));
        let ov_pair = inspect_governance(&r_pair, &c_pair, &evs_pair, t_fin + 1_000, None);
        let rb = ov_pair.resolutions.iter().find(|x| x.resolution_id == rid("resign_b")).unwrap();
        assert_eq!(rb.status, ResolutionStatus::Moot);
    }

    #[test]
    fn parent_child_certificates_multisig_delegation_rules_floor_and_root_revocation() {
        let mut r = rules("789", "abc", 0);
        r.required = 2; // 2-of-3 parent root multisig
        let base_rv = crate::network::RULES_VERSION + 1;
        let child_rv = crate::network::RULES_VERSION + 2;

        let parent_app = |author: char, epoch: u64, anchors: &str, rv: Option<u32>, dels: &str, dreq: u32| {
            let dk = keys(dels);
            CouncilEvent::Appoint {
                event_id: rid(&format!("p:{author}:{epoch}:{anchors}:{rv:?}:{dels}:{dreq}")),
                author: key(author),
                network: NET.into(),
                epoch,
                sub_epoch: 0,
                anchors: keys(anchors),
                rules_version: rv,
                delegate_keys: dk,
                delegates_required: dreq,
            }
        };
        let child_app = |author: char, epoch: u64, sub_epoch: u64, anchors: &str, rv: Option<u32>, bad_dels: &str| {
            let dk = keys(bad_dels);
            let dr = if dk.is_empty() { 0 } else { 1 };
            CouncilEvent::Appoint {
                event_id: rid(&format!("c:{author}:{epoch}.{sub_epoch}:{anchors}:{rv:?}:{bad_dels}")),
                author: key(author),
                network: NET.into(),
                epoch,
                sub_epoch,
                anchors: keys(anchors),
                rules_version: rv,
                delegate_keys: dk,
                delegates_required: dr,
            }
        };
        let prop_sub = |id: &str, proposer: char, created_at: u64, epoch: u64, sub_epoch: u64, add: &str| {
            CouncilEvent::Propose {
                resolution_id: rid(id),
                proposer: key(proposer),
                created_at,
                network: NET.into(),
                epoch,
                sub_epoch,
                add: keys(add),
                remove: Vec::new(),
                rules_version: None,
                reason: format!("res {id}"),
                voting_secs: DEFAULT_RESOLUTION_VOTING_SECS,
            }
        };

        // 1. Parent 2-of-3 ('7' + '8') authorizes 2-of-3 child keys ('1', '2', '3') at (1, 0) with base_rv.
        let mut evs = vec![
            parent_app('7', 1, "abc", Some(base_rv), "123", 2),
            parent_app('8', 1, "abc", Some(base_rv), "123", 2),
            // Resolution in (1, 0) by a + b adding d:
            prop_sub("r_1_0", 'a', 1_000, 1, 0, "d"),
            vote_ev("r_1_0", 'b', 1_100, CouncilVoteChoice::Approve, 1),
        ];
        let c10 = resolve(&r, &evs);
        assert_eq!((c10.epoch, c10.sub_epoch), (1, 0));
        assert_eq!(c10.anchors, keys("abcd").into_iter().collect());
        assert_eq!(c10.active_rules_version, base_rv);
        assert_eq!(c10.delegate_keys, keys("123"));
        assert_eq!(c10.delegates_required, 2);

        // 2. Single child signature ('1' alone), sub-delegation attempt ("子生孙"), or rules_version downgrade (< base_rv) are all ignored!
        evs.push(child_app('1', 1, 1, "abe", None, ""));
        evs.push(child_app('1', 1, 2, "abe", None, "4"));
        evs.push(child_app('2', 1, 2, "abe", None, "4"));
        evs.push(child_app('1', 1, 3, "abe", Some(crate::network::RULES_VERSION), ""));
        evs.push(child_app('2', 1, 3, "abe", Some(crate::network::RULES_VERSION), ""));
        let c_unchanged = resolve(&r, &evs);
        assert_eq!((c_unchanged.epoch, c_unchanged.sub_epoch), (1, 0));
        assert_eq!(c_unchanged.anchors, keys("abcd").into_iter().collect());

        // 3. Valid 2-of-3 child appointment ('1' + '2') at (1, 1) resets anchors to [a, b, e], inherits base_rv,
        //    and DOES NOT replay old (1, 0) proposal `r_1_0` even though `a` and `b` are 2/3 of [a, b, e]!
        evs.push(child_app('2', 1, 1, "abe", None, "")); // co-signs (1, 1) with '1' above (inherits parent base_rv)
        let c11_inherit = resolve(&r, &evs);
        assert_eq!((c11_inherit.epoch, c11_inherit.sub_epoch), (1, 1));
        assert_eq!(c11_inherit.anchors, keys("abe").into_iter().collect());
        assert_eq!(c11_inherit.active_rules_version, base_rv);
        assert_eq!(c11_inherit.steps, 0, "old (1, 0) proposal must never replay into (1, 1)");

        // Child (1, 4) upgrades rules_version to child_rv, and a new (1, 4) council resolution passes cleanly.
        evs.push(child_app('1', 1, 4, "abe", Some(child_rv), ""));
        evs.push(child_app('3', 1, 4, "abe", Some(child_rv), ""));
        evs.push(prop_sub("r_1_4", 'a', 2_000, 1, 4, "f"));
        evs.push(vote_ev("r_1_4", 'e', 2_100, CouncilVoteChoice::Approve, 1));
        let mut chain14 = ChainState::new(&r, true, 3_000);
        chain14.advance(&r, &evs, 3_000, &PeerView::alone(3_000));
        assert_eq!(chain14.epoch_pair(), (1, 4));
        assert_eq!(chain14.applied_list(), keys("abef"));
        assert_eq!(chain14.applied_rules_version(), child_rv);
        assert!(chain14.verify_mirrored_chain(&r, &evs));

        // 4. Compromised child keys ('1' + '2') sign maximum possible sub_epoch (1, MAX_APPOINT_SEQ) ->
        //    offline parent keys ('7' + '9') sign (2, 0) with empty delegate_keys -> immediately revokes & overrides!
        evs.push(child_app('1', 1, crate::protocol::MAX_APPOINT_SEQ, "0", None, ""));
        evs.push(child_app('2', 1, crate::protocol::MAX_APPOINT_SEQ, "0", None, ""));
        assert_eq!(resolve(&r, &evs).anchors, keys("0").into_iter().collect());

        evs.push(parent_app('7', 2, "abc", Some(child_rv), "", 0));
        evs.push(parent_app('9', 2, "abc", Some(child_rv), "", 0));
        // Compromised child keys also try signing (2, 1) under parent epoch 2 -> dead!
        evs.push(child_app('1', 2, 1, "0", None, ""));
        evs.push(child_app('2', 2, 1, "0", None, ""));

        let c20 = resolve(&r, &evs);
        assert_eq!((c20.epoch, c20.sub_epoch), (2, 0));
        assert_eq!(c20.anchors, keys("abc").into_iter().collect());
        assert!(c20.delegate_keys.is_empty());
        assert_eq!(c20.delegates_required, 0);
    }

    /// One member whose approval was needed signs one more ballot after the step is final, dated
    /// back. The nodes that were there keep the step; a node that joins afterwards, and a node
    /// that restarts from the chain kept in its database, still take it.
    /// (formal/BsbMeshRules/Council.lean: `one_late_ballot_unbears_a_final_step`,
    /// `later_records_cannot_unbear`.)
    #[test]
    fn a_ballot_dated_back_after_a_step_is_final_keeps_no_node_out() {
        let t0 = 1_000_000_000_000u64;
        let late_ballots = [
            // the last approver rejects with the next revision, dated the instant it approved
            vote_ev("r1", 'c', t0 + 2000, CouncilVoteChoice::Reject, 2),
            // ... with the SAME revision, dated one millisecond after its approval
            vote_ev("r1", 'c', t0 + 2001, CouncilVoteChoice::Reject, 1),
            // an earlier approver rejects, dated between its approval and the quorum
            vote_ev("r1", 'b', t0 + 1500, CouncilVoteChoice::Reject, 2),
            // the proposer rejects, dated the instant of the proposal
            vote_ev("r1", 'a', t0, CouncilVoteChoice::Reject, 1),
        ];
        for late in late_ballots {
            let r = rules("9", "abcd", 3 * 86_400);
            let mut evs = vec![
                prop_ev("r1", 'a', t0, 0, "e", "", 7 * 86_400),
                vote_ev("r1", 'b', t0 + 1000, CouncilVoteChoice::Approve, 1),
                vote_ev("r1", 'c', t0 + 2000, CouncilVoteChoice::Approve, 1),
            ];
            let mut nodes = vec![
                ChainState::new(&r, true, t0),
                ChainState::new(&r, true, t0),
                ChainState::new(&r, true, t0),
            ];
            let mut now = settle_clique(&r, &mut nodes, &evs, t0 + 5000, 2, 1000);
            now = settle_clique(&r, &mut nodes, &evs, now + 3 * DAY_MS + 5000, 12, 10 * 60_000);
            assert_eq!(nodes[0].applied_list(), keys("abcde"));
            assert_eq!(nodes[0].final_steps(), 1);

            evs.push(late.clone());
            let later = settle_clique(&r, &mut nodes, &evs, now + 14 * DAY_MS, 6, 10 * 60_000);
            for n in &nodes {
                assert_eq!(n.applied_list(), keys("abcde"), "{late:?}");
                assert_eq!(n.final_steps(), 1);
            }

            let mut newcomer = ChainState::new(&r, false, later);
            let refs: Vec<&ChainState> = nodes.iter().collect();
            let pv = peer_view(&r, &refs, 3, later);
            let adv = newcomer.advance(&r, &evs, later, &pv);
            assert!(newcomer.established, "{late:?}: {:?}", adv.waiting);
            assert_eq!(newcomer.applied_list(), keys("abcde"), "{late:?}");
            assert_eq!(newcomer.digest(), nodes[0].digest());
            assert!(nodes[0].verify_mirrored_chain(&r, &evs), "{late:?}");
        }
    }

    /// What pinned peers report still has to be signed for: a step that fewer members of the
    /// list ever backed than the quorum is taken from nobody.
    #[test]
    fn a_step_too_few_members_backed_is_taken_from_nobody() {
        let r = rules("9", "abcd", 3 * 86_400);
        let t0 = 1_000_000_000_000u64;
        // Two of four: the proposer and b. Three are needed.
        let evs = vec![
            prop_ev("r1", 'a', t0, 0, "e", "", 7 * 86_400),
            vote_ev("r1", 'b', t0 + 1000, CouncilVoteChoice::Approve, 1),
            // c's approval is dated after the deadline: it counts for nothing.
            vote_ev("r1", 'c', t0 + 8 * DAY_MS, CouncilVoteChoice::Approve, 1),
        ];
        // Three pinned peers that all claim the step is final.
        let mut liar = ChainState::new(&r, true, t0);
        liar.decided.push(DecidedStep {
            seq: 1,
            resolution_id: rid("r1"),
            add: keys("e"),
            remove: Vec::new(),
            rules_version: None,
            anchors: keys("abcde"),
            decided_at_ms: t0 + 4 * DAY_MS,
            is_final: true,
        });
        let later = t0 + 20 * DAY_MS;
        let peers = [&liar, &liar, &liar];
        let mut newcomer = ChainState::new(&r, false, later);
        let adv = newcomer.advance(&r, &evs, later, &peer_view(&r, &peers, 3, later));
        assert!(!newcomer.established);
        assert!(newcomer.decided.is_empty());
        assert!(adv.waiting.unwrap().contains("the records are still on their way"));
        assert!(!liar.verify_mirrored_chain(&r, &evs));
    }

    /// From rule set 9 on, an approval dated after the deadline displaces nothing: a member who
    /// took its approval back after the deadline cannot bring it back by signing a late approval
    /// with the same revision. (formal/BsbMeshRules/Council.lean:
    /// `an_approval_comes_back_after_the_deadline`, `late_approval_changes_nothing`.)
    #[test]
    fn from_rule_set_9_on_a_late_approval_displaces_nothing() {
        let r = rules("9", "abcd", 3 * 86_400);
        let t0 = 1_000_000_000_000u64;
        let evs = vec![
            prop_ev("r1", 'a', t0, 0, "e", "", 3 * 86_400),
            vote_ev("r1", 'b', t0 + 2 * DAY_MS, CouncilVoteChoice::Approve, 1),
            vote_ev("r1", 'c', t0 + 2 * DAY_MS + 1000, CouncilVoteChoice::Approve, 1),
            // Day 4, after the deadline of day 3: c takes its approval back ...
            vote_ev("r1", 'c', t0 + 4 * DAY_MS, CouncilVoteChoice::Reject, 2),
            // ... and an hour later signs an approval with the same revision.
            vote_ev("r1", 'c', t0 + 4 * DAY_MS + HOUR_MS, CouncilVoteChoice::Approve, 2),
        ];
        let idx = ResolutionIndex::new(&r, &evs);
        let prop = idx.get(&rid("r1")).unwrap();
        let list = keys("abcd");
        let allowed: BTreeSet<String> = list.iter().cloned().collect();
        let v9 = crate::network::RULES_V9;

        // Rule set 8: the late approval does not count, but it has displaced the rejection.
        assert_eq!(idx.live_ballot(prop, &key('c'), 8).unwrap().choice, CouncilVoteChoice::Approve);
        assert!(idx.is_complete_now((0, 0), &list, 8, &allowed, &rid("r1")).is_some());
        // Rule set 9: the rejection stands.
        assert_eq!(idx.live_ballot(prop, &key('c'), v9).unwrap().choice, CouncilVoteChoice::Reject);
        assert!(idx.is_complete_now((0, 0), &list, v9, &allowed, &rid("r1")).is_none());
        // A late approval never counts as backing, under either.
        assert!(idx.is_borne_out_historical((0, 0), &list, 8, &allowed, &rid("r1")).is_some());
        let only_late = vec![
            prop_ev("r2", 'a', t0, 0, "e", "", 3 * 86_400),
            vote_ev("r2", 'b', t0 + 4 * DAY_MS, CouncilVoteChoice::Approve, 1),
            vote_ev("r2", 'c', t0 + 4 * DAY_MS, CouncilVoteChoice::Approve, 1),
        ];
        let idx2 = ResolutionIndex::new(&r, &only_late);
        for rv in [8, v9] {
            assert!(idx2.is_borne_out_historical((0, 0), &list, rv, &allowed, &rid("r2")).is_none());
            assert!(idx2.is_complete_now((0, 0), &list, rv, &allowed, &rid("r2")).is_none());
        }
    }

    /// Two complete appointments with the same epoch number: every node ends with the one the
    /// records name, whichever it received first, also when the two name the same list.
    /// (formal/BsbMeshRules/Epochs.lean: `same_number_twice_depends_on_arrival`,
    /// `follow9_ends_with_what_the_records_name`.)
    /// The alarm "this program does not know the rules in force" is written into the chain file
    /// by the old program. The upgraded program reads that file and must drop the alarm.
    #[test]
    fn the_alarm_about_an_outdated_program_goes_away_with_the_upgrade() {
        let r = rules("9", "abc", 0);
        let t0 = 1_000_000_000_000u64;
        let pv = PeerView::alone(t0);
        let mut chain = ChainState::new(&r, true, t0);
        chain.alarms.push(Alarm {
            epoch: 0,
            sub_epoch: 0,
            seq: 1,
            resolution_id: rid("up9"),
            kind: "unsupported_rules_upgrade".into(),
            seen_at_ms: t0,
        });
        chain.alarms.push(Alarm {
            epoch: 0,
            sub_epoch: 0,
            seq: 1,
            resolution_id: rid("other"),
            kind: "expired_backdated_quorum".into(),
            seen_at_ms: t0,
        });
        chain.advance(&r, &[], t0 + 1000, &pv);
        let kinds: Vec<&str> = chain.alarms.iter().map(|a| a.kind.as_str()).collect();
        assert_eq!(kinds, vec!["expired_backdated_quorum"], "only the outdated-program alarm is dropped");
    }

    #[test]
    fn the_same_epoch_number_signed_twice_ends_the_same_in_every_order() {
        let app = |tag: &str, anchors: &str, rv: Option<u32>, del: &str| CouncilEvent::Appoint {
            event_id: rid(&format!("twice:{tag}")),
            author: key('9'),
            network: NET.into(),
            epoch: 1,
            sub_epoch: 0,
            anchors: keys(anchors),
            rules_version: rv,
            delegate_keys: keys(del),
            delegates_required: if del.is_empty() { 0 } else { 1 },
        };
        let pairs = [
            (app("a", "ef", None, ""), app("b", "eg", None, "")),
            (app("a", "ef", None, "d"), app("b", "ef", None, "")),
            (app("a", "ef", Some(9), ""), app("b", "ef", None, "")),
            (app("a", "ef", Some(9), "d"), app("b", "ef", Some(9), "c")),
        ];
        for (a, b) in pairs {
            let r = rules("9", "abc", 3 * 86_400);
            let t0 = 1_000_000_000_000u64;
            let pv = PeerView::alone(t0);
            let named = epoch_start(&r, &[a.clone(), b.clone()]);
            let mut first_a = ChainState::new(&r, true, t0);
            first_a.advance(&r, std::slice::from_ref(&a), t0, &pv);
            first_a.advance(&r, &[a.clone(), b.clone()], t0 + 1000, &pv);
            let mut first_b = ChainState::new(&r, true, t0);
            first_b.advance(&r, std::slice::from_ref(&b), t0, &pv);
            first_b.advance(&r, &[b.clone(), a.clone()], t0 + 1000, &pv);
            let mut together = ChainState::new(&r, true, t0);
            together.advance(&r, &[a.clone(), b.clone()], t0 + 1000, &pv);
            for c in [&first_a, &first_b, &together] {
                assert_eq!(c.epoch_start, named.id);
                assert_eq!(c.base, named.list);
                assert_eq!(c.base_rules_version, named.rules_version);
                assert_eq!(c.delegate_keys, named.delegate_keys);
                assert_eq!(c.delegates_required, named.delegates_required);
            }
        }
    }
}
