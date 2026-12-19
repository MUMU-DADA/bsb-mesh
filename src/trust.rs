//! Who carries authority, network-wide, and what they have decided.
//!
//! The answer is computed from the list of anchor nodes and the signed records in the shared
//! log. No node, including the one doing the computing, gets a say of its own.
//!
//! - The **anchor nodes** are the ones the network definition starts with, the ones its genesis
//!   keys appointed since, or what the anchor nodes made of their own list after that
//!   (`council.rs`, docs/ANCHORS.md section 3). How a node arrives at the list is the one thing
//!   here that is not a function of the records alone; everything below is a function of the
//!   records and the list.
//! - An anchor node forms a **unit** with a key (its bridge) when each has signed `trust` for the
//!   other and the key has signed for no other anchor node. Units matter for vote weighting: all
//!   votes of one unit together move a segment by a capped amount.
//! - `hide` on a segment, `lock` on a `(video, category)`, `ban` on a legacy user or on a key that
//!   is not an anchor node take effect when **more than half** of the current anchor nodes say so
//!   in their newest statement about that subject. An anchor takes its statement back with
//!   `revoke`.
//! - For each author only the newest attestation about a subject counts (by `created_at`, then
//!   `event_id`), so the outcome does not depend on the order in which events arrived. If that
//!   newest one has expired, the author has no say about the subject (an older, superseded
//!   statement does not come back).
//! - Nothing a key signed counts with authority while that key is not an anchor node (or the
//!   bridge of one), whenever it was signed.
//!
//! Time enters in exactly one way: `expires_at` is compared with the node's own clock, so around
//! an expiry two nodes can disagree for as long as their clocks (and their once-a-minute sweeps)
//! differ.

use crate::council::{ChainStore, Council, CouncilRules};
use crate::protocol::{TrustAction, TrustAttestPayload, TrustSubjectType};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorStanding {
    Banned,
    Neutral,
    Trusted,
}

/// The part of the network definition that decides who the anchor nodes are, and this node's
/// memory of how their list came about (`council::ChainStore`).
#[derive(Debug, Clone, Default)]
pub struct MembershipRules {
    pub council: CouncilRules,
    pub chain: Arc<ChainStore>,
}

impl MembershipRules {
    /// With a chain kept in memory only, for a node that counts as having been there from the
    /// start (tests, offline tools). A running node sets `chain` to the store of its chain file.
    pub fn from_network(net: &crate::network::NetworkParams) -> Self {
        Self {
            council: CouncilRules {
                network_id: net.network_id.clone(),
                genesis_keys: net.genesis_keys.clone(),
                required: net.genesis_keys_required as usize,
                seeds: net.seed_keys.clone(),
                notice_secs: net.council_notice_secs,
            },
            chain: Arc::new(ChainStore::in_memory()),
        }
    }
}

/// One stored `trust.attest` event of an author.
#[derive(Debug, Clone)]
pub struct Attestation {
    pub created_at: u64,
    pub event_id: String,
    pub rule: TrustAttestPayload,
}

/// Immutable compiled answer to "who carries authority, who and what is ruled out".
#[derive(Debug, Clone, Default)]
pub struct TrustSnapshot {
    /// The anchor nodes in force.
    pub anchors: BTreeSet<String>,
    /// The anchor nodes the network definition starts with (shown in the dashboard only).
    pub seed_pubkeys: HashSet<String>,
    /// Every key that belongs to a unit -> the anchor node of that unit (anchors map to themselves).
    pub unit_of: HashMap<String, String>,
    pub pubkey_standing: HashMap<String, AuthorStanding>,
    pub banned_pubkeys: HashSet<String>,
    /// The anchor nodes and their bridges.
    pub trusted_pubkeys: HashSet<String>,
    pub banned_legacy_users: HashSet<String>,
    pub hidden_segments: HashSet<String>,
    /// Keyed by `(service, video_id, category)`.
    pub locked_video_categories: HashMap<(String, String, String), bool>,
    /// How the list of anchor nodes came about: the appointment in force and who signed it.
    pub council: Arc<Council>,
    /// Active in-network rules version (`>= RULES_VERSION`, updated by genesis appointment or council resolution).
    pub active_rules_version: u32,
    /// The keys anchor nodes signed `trust` for that are among an anchor node's first
    /// `MAX_UNIT_KEYS`, whether or not a unit came of it. Only such a key's own statement about
    /// an anchor node can change the snapshot. (Bounded by `MAX_UNIT_KEYS` per anchor node; not
    /// part of the digest.)
    pub claimed_keys: HashSet<String>,
    /// Rule set 9: the regular keys. A key is regular while more than half of the anchor nodes
    /// say so in their newest statement about it, and it is neither banned nor a key that carries
    /// authority itself. Its votes are the community's (docs/ANCHORS.md section 4.3). Empty under
    /// earlier rules.
    pub regular_pubkeys: HashSet<String>,
}

/// The newest live rule of one author per subject.
#[derive(Debug, Default)]
struct AuthorRules {
    pubkey: BTreeMap<String, TrustAction>,
    legacy: BTreeMap<String, TrustAction>,
    segment: BTreeMap<String, TrustAction>,
    lock: BTreeMap<(String, String, String), TrustAction>,
}

fn reduce_author_rules(mut list: Vec<Attestation>, now_ms: u64, rules9: bool) -> AuthorRules {
    // Arrival order differs from node to node; the author's own clock plus the event id does not.
    list.sort_by(|a, b| (a.created_at, &a.event_id).cmp(&(b.created_at, &b.event_id)));
    // The newest statement per subject wins first; only then is it asked whether it still applies.
    // (Skipping expired ones before picking would bring an older, superseded statement back.)
    let mut out = AuthorRules::default();
    for att in list {
        let r = att.rule;
        // What rule set 9 added to the record (`regular`, `subject_ids`) does not exist under
        // earlier rules: a node whose binary predates it never stored such a record, so a node
        // that did store it must not let it stand in the place of an older statement either.
        if !rules9 && (r.action == TrustAction::Regular || !r.subject_ids.is_empty()) {
            continue;
        }
        let live = !is_expired(&r, now_ms);
        match r.subject_type {
            TrustSubjectType::Pubkey => {
                let first = r.subject_id.to_ascii_lowercase();
                for key in std::iter::once(first).chain(r.subject_ids.iter().cloned()) {
                    if live {
                        out.pubkey.insert(key, r.action);
                    } else {
                        out.pubkey.remove(&key);
                    }
                }
            }
            TrustSubjectType::LegacyUser => {
                let key = normalize_legacy_user_id(&r.subject_id);
                if live {
                    out.legacy.insert(key, r.action);
                } else {
                    out.legacy.remove(&key);
                }
            }
            TrustSubjectType::Segment => {
                if live {
                    out.segment.insert(r.subject_id, r.action);
                } else {
                    out.segment.remove(&r.subject_id);
                }
            }
            TrustSubjectType::VideoCategory => {
                let svc = r
                    .service
                    .as_deref()
                    .and_then(crate::sites::lookup_site)
                    .map(|s| s.name.to_string())
                    .unwrap_or_else(|| crate::sites::DEFAULT_SITE.to_string());
                let key = (svc, r.subject_id, r.category.unwrap_or_default());
                if live {
                    out.lock.insert(key, r.action);
                } else {
                    out.lock.remove(&key);
                }
            }
        }
    }
    out
}

/// The keys an author's newest statements call regular (rule set 9), out of all the
/// `trust.attest` records of that author.
pub fn regular_subjects(list: Vec<Attestation>, now_ms: u64) -> BTreeSet<String> {
    reduce_author_rules(list, now_ms, true)
        .pubkey
        .into_iter()
        .filter(|(_, action)| *action == TrustAction::Regular)
        .map(|(key, _)| key)
        .collect()
}

/// What one author's newest statements say, out of all the `trust.attest` records of that
/// author: per key, legacy user and segment the action in force (`revoke` included: the author
/// took an earlier statement back). For the tools of an anchor node's operator.
#[derive(Debug, Default, Clone)]
pub struct Says {
    pub pubkey: BTreeMap<String, TrustAction>,
    pub legacy: BTreeMap<String, TrustAction>,
    pub segment: BTreeMap<String, TrustAction>,
}

pub fn author_says(list: Vec<Attestation>, now_ms: u64, rules9: bool) -> Says {
    let r = reduce_author_rules(list, now_ms, rules9);
    Says { pubkey: r.pubkey, legacy: r.legacy, segment: r.segment }
}

/// Most keys per anchor node that are considered for its unit.
pub const MAX_UNIT_KEYS: usize = 16;

/// "No cap", as a number that can still be added to without overflowing.
pub const NO_CAP_MILLI: i64 = i64::MAX / 4;

/// How many anchor units have to agree before their votes take a segment out of service or
/// change its category (`k(n)` of docs/ANCHORS.md section 4.3).
pub fn units_needed(anchors: usize) -> usize {
    match anchors {
        0 | 1 => 1,
        n => std::cmp::max(2, n.div_ceil(3)),
    }
}

impl TrustSnapshot {
    /// Compile the snapshot for the moment `now_ms`. `load(author)` returns every stored
    /// `trust.attest` event of that author; it is only called for the anchor nodes and the keys
    /// they signed for, so attestations signed by anybody else cost nothing however many there
    /// are.
    ///
    /// `council`: the anchor list that applies on this node (`ChainStore::advance`, or
    /// `council::resolve` for a network without notice period).
    pub fn compile_network<F>(
        rules: &MembershipRules,
        now_ms: u64,
        council: Council,
        mut load: F,
    ) -> Result<Self>
    where
        F: FnMut(&str) -> Result<Vec<Attestation>>,
    {
        let mut snap = TrustSnapshot::default();
        let anchors = council.anchors.clone();
        snap.seed_pubkeys = rules.council.seeds.iter().cloned().collect();
        snap.active_rules_version = council
            .active_rules_version
            .max(crate::network::RULES_VERSION);
        snap.council = Arc::new(council);
        if anchors.is_empty() {
            return Ok(snap);
        }

        let need = anchors.len() / 2 + 1;
        // (Kept in step with `majority()`.)
        // key -> the anchors that signed `trust` for it.
        let mut bridge_claims: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let rules9 = snap.active_rules_version >= crate::network::RULES_V9;
        let mut ban_key: BTreeMap<String, usize> = BTreeMap::new();
        let mut regular: BTreeMap<String, usize> = BTreeMap::new();
        let mut ban_legacy: BTreeMap<String, usize> = BTreeMap::new();
        let mut hide: BTreeMap<String, usize> = BTreeMap::new();
        let mut lock: BTreeMap<(String, String, String), usize> = BTreeMap::new();
        // Anchors in key order, so "the smallest anchor key that trusts it" is the first one seen.
        for a in &anchors {
            let r = reduce_author_rules(load(a)?, now_ms, rules9);
            for (key, action) in r.pubkey {
                // Anchor nodes are named and removed by appointment, not by each other; and the
                // key that appoints is out of the anchor nodes' reach (a banned key is turned
                // away at the door, which must never happen to an appointment).
                if anchors.contains(&key) || rules.council.genesis_keys.contains(&key) {
                    continue;
                }
                match action {
                    TrustAction::Trust => {
                        bridge_claims.entry(key).or_default().push(a.clone());
                    }
                    TrustAction::Ban => *ban_key.entry(key).or_default() += 1,
                    TrustAction::Regular => *regular.entry(key).or_default() += 1,
                    _ => {}
                }
            }
            for (user, action) in r.legacy {
                if action == TrustAction::Ban {
                    *ban_legacy.entry(user).or_default() += 1;
                }
            }
            for (seg, action) in r.segment {
                if action == TrustAction::Hide {
                    *hide.entry(seg).or_default() += 1;
                }
            }
            for (key, action) in r.lock {
                if action == TrustAction::Lock {
                    *lock.entry(key).or_default() += 1;
                }
            }
        }

        for (k, n) in ban_key {
            if n >= need {
                snap.pubkey_standing.insert(k.clone(), AuthorStanding::Banned);
                snap.banned_pubkeys.insert(k);
            }
        }
        snap.banned_legacy_users = ban_legacy.into_iter().filter(|(_, n)| *n >= need).map(|(k, _)| k).collect();
        snap.hidden_segments = hide.into_iter().filter(|(_, n)| *n >= need).map(|(k, _)| k).collect();
        snap.locked_video_categories =
            lock.into_iter().filter(|(_, n)| *n >= need).map(|(k, _)| (k, true)).collect();

        for a in &anchors {
            snap.unit_of.insert(a.clone(), a.clone());
            snap.pubkey_standing.insert(a.clone(), AuthorStanding::Trusted);
            snap.trusted_pubkeys.insert(a.clone());
        }
        // A key joins an anchor's unit when both have signed for each other, and the key has
        // signed for no other anchor. (An anchor cannot pull somebody else's bridge into its unit
        // by signing for it: the bridge's own statement decides.) At most `MAX_UNIT_KEYS` keys
        // per anchor are looked at, in key order, so the cost of this step is bounded.
        // position of each claimed key in its claimant's list (1-based, key order, banned keys
        // not counted).
        let mut per_anchor: BTreeMap<&str, usize> = BTreeMap::new();
        for (bridge, claimants) in &bridge_claims {
            if snap.banned_pubkeys.contains(bridge) {
                continue;
            }
            let mut position: BTreeMap<&str, usize> = BTreeMap::new();
            for a in claimants {
                let n = per_anchor.entry(a.as_str()).or_default();
                *n += 1;
                position.insert(a.as_str(), *n);
            }
            // (Reading the key's own statements is what costs: only done for keys that are among
            // the first `MAX_UNIT_KEYS` of some anchor node.)
            if !position.values().any(|n| *n <= MAX_UNIT_KEYS) {
                continue;
            }
            snap.claimed_keys.insert(bridge.clone());
            let own = reduce_author_rules(load(bridge)?, now_ms, rules9);
            let trusted_anchors: Vec<&String> = own
                .pubkey
                .iter()
                .filter(|(k, action)| **action == TrustAction::Trust && anchors.contains(*k))
                .map(|(k, _)| k)
                .collect();
            let [anchor] = trusted_anchors.as_slice() else {
                continue;
            };
            // The anchor node it signed for must have signed for it, and count it among its
            // first `MAX_UNIT_KEYS`.
            match position.get(anchor.as_str()) {
                Some(n) if *n <= MAX_UNIT_KEYS => {}
                _ => continue,
            }
            let anchor = (*anchor).clone();
            snap.unit_of.insert(bridge.clone(), anchor);
            snap.pubkey_standing.insert(bridge.clone(), AuthorStanding::Trusted);
            snap.trusted_pubkeys.insert(bridge.clone());
        }
        // Regular keys (rule set 9; `regular` is empty under earlier rules): more than half of
        // the anchor nodes, and the key is neither banned nor a key of a unit (whose votes count
        // in full already).
        for (k, n) in regular {
            if n >= need && !snap.banned_pubkeys.contains(&k) && !snap.trusted_pubkeys.contains(&k) {
                snap.regular_pubkeys.insert(k);
            }
        }
        snap.anchors = anchors;
        Ok(snap)
    }

    /// Is rule set 9 in force?
    pub fn rules9(&self) -> bool {
        self.active_rules_version >= crate::network::RULES_V9
    }

    /// Is this a regular key (rule set 9)? Its votes are counted as the community's.
    pub fn is_regular(&self, pubkey: &str) -> bool {
        self.regular_pubkeys.contains(pubkey)
    }

    /// The most all votes of one unit together can move a segment, in milli-votes
    /// (`U = 2.0 / k(n)`). With a single anchor node (or none) there is nothing to cap: it is
    /// the whole authority anyway.
    pub fn unit_cap_milli(&self) -> i64 {
        if self.anchors.len() <= 1 {
            NO_CAP_MILLI
        } else {
            let k = units_needed(self.anchors.len()) as i64;
            (2000 + k - 1) / k
        }
    }

    /// The crowd's cap under this council: never more than half a unit's, so that fewer than
    /// `k(n)` units cannot hide a segment with the crowd's help.
    pub fn crowd_cap_milli(&self, configured: i64) -> i64 {
        if self.anchors.is_empty() {
            configured
        } else {
            configured.min(self.unit_cap_milli() / 2)
        }
    }

    /// How many units have to vote a segment down for it to go out of service, and to back
    /// another category for it to change (`k(n)`).
    pub fn units_needed(&self) -> usize {
        units_needed(self.anchors.len())
    }

    /// The score the category a segment was submitted with starts from. A challenger has to beat
    /// it: with a single anchor node (or none) that is one vote, as in mainline; with several it
    /// is what `k(n) - 1` units and the whole crowd can bring together at most.
    pub fn original_category_milli(&self) -> i64 {
        if self.anchors.len() <= 1 {
            1000
        } else {
            (self.units_needed() as i64 - 1) * self.unit_cap_milli()
                + self.crowd_category_cap_milli(i64::MAX)
        }
    }

    /// The most the whole crowd adds to one category of a segment. It is chosen so that the
    /// crowd never decides a category: alone it reaches a tie at best (which the original
    /// category wins), and with several anchor nodes it stays strictly under half a unit's cap,
    /// so that it neither completes what `k(n) - 1` units started nor stops what `k(n)` units
    /// agreed on by backing the original category.
    pub fn crowd_category_cap_milli(&self, configured: i64) -> i64 {
        if self.anchors.len() <= 1 {
            configured.min(1000)
        } else {
            configured.min((self.unit_cap_milli() - 1) / 2)
        }
    }

    /// How many anchor nodes are "more than half" of them.
    pub fn majority(&self) -> usize {
        self.anchors.len() / 2 + 1
    }

    /// The anchor node whose unit a key belongs to.
    pub fn unit(&self, pubkey: &str) -> Option<&str> {
        self.unit_of.get(pubkey).map(|s| s.as_str())
    }

    pub fn is_anchor(&self, pubkey: &str) -> bool {
        self.anchors.contains(pubkey)
    }

    /// A fingerprint of everything in this snapshot that results depend on. The database records
    /// which snapshot its materialized view was last brought in line with; if that is not the
    /// current one (a crash between a change and its recomputation, an appointment or an expiry
    /// while the node was down, a changed network definition), the view is recomputed.
    pub fn digest(&self) -> String {
        let mut h = Sha256::new();
        let mut feed = |tag: &str, mut items: Vec<String>| {
            items.sort();
            h.update(tag.as_bytes());
            h.update((items.len() as u64).to_le_bytes());
            for it in items {
                h.update((it.len() as u32).to_le_bytes());
                h.update(it.as_bytes());
            }
        };
        feed("anchors", self.anchors.iter().cloned().collect());
        feed(
            "units",
            self.unit_of.iter().map(|(k, a)| format!("{}\u{0}{}", k, a)).collect(),
        );
        feed("banned", self.banned_pubkeys.iter().cloned().collect());
        feed("legacy", self.banned_legacy_users.iter().cloned().collect());
        feed("hidden", self.hidden_segments.iter().cloned().collect());
        feed(
            "locks",
            self.locked_video_categories
                .iter()
                .filter(|(_, on)| **on)
                .map(|((svc, v, c), _)| format!("{}\u{0}{}\u{0}{}", svc, v, c))
                .collect(),
        );
        if self.active_rules_version > crate::network::RULES_VERSION {
            feed("rules_version", vec![self.active_rules_version.to_string()]);
        }
        if !self.regular_pubkeys.is_empty() {
            feed("regular", self.regular_pubkeys.iter().cloned().collect());
        }
        // Which rule set this program counted by. A program older than the rule set in force
        // stops serving but still writes its view, counted the old way, and marks it with the
        // fingerprint it knows, which has no such line. Once that node is upgraded the two
        // differ, and the whole view is counted again. (Without this line an upgraded node took
        // the old program's view for current: seen in the mixed-version rehearsal, 2026-12-19.)
        if self.rules9() {
            let counted = self.active_rules_version.min(crate::network::MAX_SUPPORTED_RULES_VERSION);
            feed("counted_as", vec![counted.to_string()]);
        }
        hex::encode(h.finalize())
    }

    /// A fingerprint of who the anchor nodes are and who is banned (a part of what `digest`
    /// covers). Statistics reports are accepted from anchor nodes only, so only a change here can
    /// make a report that was declined earlier acceptable now.
    pub fn members_digest(&self) -> String {
        let mut h = Sha256::new();
        let anchors: Vec<&String> = self.anchors.iter().collect();
        let mut banned: Vec<&String> = self.banned_pubkeys.iter().collect();
        banned.sort();
        for (tag, items) in [("anchors", anchors), ("banned", banned)] {
            h.update(tag.as_bytes());
            h.update((items.len() as u64).to_le_bytes());
            for it in items {
                h.update(it.as_bytes());
            }
        }
        hex::encode(h.finalize())
    }

    /// Canonical digest of every trust set that governs `display_profiles` eligibility
    /// (`anchors`, `trusted_pubkeys` including bound bridges, `banned_pubkeys`, and `banned_legacy_users`).
    pub fn profiles_trust_digest(&self) -> String {
        let mut h = Sha256::new();
        let anchors: Vec<&String> = self.anchors.iter().collect();
        let mut trusted: Vec<&String> = self.trusted_pubkeys.iter().collect();
        trusted.sort();
        let mut banned_pk: Vec<&String> = self.banned_pubkeys.iter().collect();
        banned_pk.sort();
        let mut banned_legacy: Vec<&String> = self.banned_legacy_users.iter().collect();
        banned_legacy.sort();
        for (tag, items) in [
            ("anchors", anchors),
            ("trusted", trusted),
            ("banned_pk", banned_pk),
            ("banned_legacy", banned_legacy),
        ] {
            h.update(tag.as_bytes());
            h.update((items.len() as u64).to_le_bytes());
            for it in items {
                h.update(it.as_bytes());
            }
        }
        hex::encode(h.finalize())
    }

    pub fn standing(&self, pubkey: &str) -> AuthorStanding {
        self.pubkey_standing
            .get(pubkey)
            .copied()
            .unwrap_or(AuthorStanding::Neutral)
    }

    /// Does this key carry authority (an anchor node, or the bridge of one)?
    pub fn is_trusted(&self, pubkey: &str) -> bool {
        self.trusted_pubkeys.contains(pubkey)
    }

    pub fn is_banned(&self, pubkey: &str) -> bool {
        self.banned_pubkeys.contains(pubkey)
    }

    pub fn is_segment_hidden(&self, segment_id: &str) -> bool {
        self.hidden_segments.contains(segment_id)
    }

    pub fn is_legacy_user_banned(&self, legacy_user_id: &str) -> bool {
        let stripped = legacy_user_id
            .strip_prefix("genesis:")
            .unwrap_or(legacy_user_id);
        self.banned_legacy_users.contains(stripped)
            || self.banned_legacy_users.contains(legacy_user_id)
    }

    pub fn is_category_locked(&self, service: &str, video_id: &str, category: &str) -> bool {
        let svc = crate::sites::lookup_site(service)
            .map(|s| s.name)
            .unwrap_or(service);
        self.locked_video_categories
            .get(&(svc.to_string(), video_id.to_string(), category.to_string()))
            .copied()
            .unwrap_or(false)
    }

    /// What changed between two snapshots, as far as stored results are concerned.
    pub fn diff_affected(&self, other: &TrustSnapshot) -> TrustDiff {
        let mut changed_pubkeys = HashSet::new();
        for k in self.pubkey_standing.keys().chain(other.pubkey_standing.keys()) {
            if self.standing(k) != other.standing(k) {
                changed_pubkeys.insert(k.clone());
            }
        }
        let changed_legacy: HashSet<String> = self
            .banned_legacy_users
            .symmetric_difference(&other.banned_legacy_users)
            .cloned()
            .collect();
        let changed_segments: HashSet<String> = self
            .hidden_segments
            .symmetric_difference(&other.hidden_segments)
            .cloned()
            .collect();
        let mut changed_videos: HashSet<(String, String)> = HashSet::new();
        for k in self
            .locked_video_categories
            .keys()
            .chain(other.locked_video_categories.keys())
        {
            if self.locked_video_categories.get(k) != other.locked_video_categories.get(k) {
                changed_videos.insert((k.0.clone(), k.1.clone()));
            }
        }
        // "Trusted" covers two things: an anchor node, and a key in an anchor node's unit. A key
        // that moves from one to the other, or from one unit into another, keeps its standing,
        // but what it signed counts differently (only an anchor node's signature counts for a
        // cid migration; votes are summed in another unit). Everything such a key signed is
        // looked at again.
        for k in self.anchors.symmetric_difference(&other.anchors) {
            changed_pubkeys.insert(k.clone());
        }
        for k in self.unit_of.keys().chain(other.unit_of.keys()) {
            if self.unit_of.get(k) != other.unit_of.get(k) {
                changed_pubkeys.insert(k.clone());
            }
        }
        // A key that became regular or stopped being regular: its votes count differently.
        for k in self.regular_pubkeys.symmetric_difference(&other.regular_pubkeys) {
            changed_pubkeys.insert(k.clone());
        }
        // The caps every vote sum is cut to depend on how many anchor nodes there are: when they
        // move, every voted-on segment can change. (A key changing unit only touches what that
        // key signed, which is covered above.)
        let weights_changed = self.unit_cap_milli() != other.unit_cap_milli()
            || self.anchors.is_empty() != other.anchors.is_empty()
            || self.active_rules_version != other.active_rules_version;
        // A single anchor node has powers that one of several has not (its own submissions pass
        // a locked category). When "there is exactly one" starts or stops being true, everything
        // the anchor nodes of either side signed is looked at again, although their standing
        // as such did not change.
        if (self.anchors.len() == 1) != (other.anchors.len() == 1) {
            changed_pubkeys.extend(self.anchors.iter().chain(other.anchors.iter()).cloned());
        }
        // How many anchor nodes have to sign a cid migration moved: every migration is recounted.
        let majority_changed = self.majority() != other.majority()
            || self.anchors.is_empty() != other.anchors.is_empty();
        TrustDiff {
            changed_pubkeys,
            changed_legacy,
            changed_segments,
            changed_videos,
            weights_changed,
            majority_changed,
        }
    }
}

#[derive(Debug, Default)]
pub struct TrustDiff {
    pub changed_pubkeys: HashSet<String>,
    pub changed_legacy: HashSet<String>,
    pub changed_segments: HashSet<String>,
    /// `(service, video_id)` pairs whose category lock state changed.
    pub changed_videos: HashSet<(String, String)>,
    /// The vote caps changed: every segment that has votes must be recomputed.
    pub weights_changed: bool,
    /// "More than half of the anchor nodes" became another number: every video somebody signed a
    /// cid migration for must be recomputed.
    pub majority_changed: bool,
}

impl TrustDiff {
    pub fn is_empty(&self) -> bool {
        self.changed_pubkeys.is_empty()
            && self.changed_legacy.is_empty()
            && self.changed_segments.is_empty()
            && self.changed_videos.is_empty()
            && !self.weights_changed
            && !self.majority_changed
    }
}

fn is_expired(r: &TrustAttestPayload, now_ms: u64) -> bool {
    matches!(r.expires_at, Some(exp) if exp > 0 && exp <= now_ms)
}

pub fn normalize_legacy_user_id(raw: &str) -> String {
    raw.strip_prefix("genesis:").unwrap_or(raw).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000;

    fn key(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn rules(seeds: &[char]) -> MembershipRules {
        MembershipRules {
            council: CouncilRules {
                network_id: "net".into(),
                genesis_keys: vec![key('9')],
                required: 1,
                seeds: seeds.iter().map(|c| key(*c)).collect(),
                notice_secs: 0,
            },
            ..MembershipRules::default()
        }
    }

    /// A tiny in-memory log of attestations.
    #[derive(Default, Clone)]
    struct Log(Vec<(String, Attestation)>, Vec<crate::council::CouncilEvent>);

    impl Log {
        fn add_full(
            &mut self,
            author: &str,
            at: u64,
            st: TrustSubjectType,
            subject: &str,
            action: TrustAction,
            expires_at: Option<u64>,
        ) {
            let n = self.0.len();
            self.0.push((
                author.to_string(),
                Attestation {
                    created_at: at,
                    event_id: format!("{n:064x}"),
                    rule: TrustAttestPayload {
                        subject_type: st,
                        subject_id: subject.to_string(),
                        action,
                        category: (st == TrustSubjectType::VideoCategory).then(|| "sponsor".to_string()),
                        service: (st == TrustSubjectType::VideoCategory).then(|| "Bilibili".to_string()),
                        reason: String::new(),
                        expires_at,
                        subject_ids: Vec::new(),
                    },
                },
            ));
        }

        fn add(&mut self, author: &str, at: u64, st: TrustSubjectType, subject: &str, action: TrustAction) {
            self.add_full(author, at, st, subject, action, None);
        }

        /// One statement about several keys (rule set 9).
        fn add_many(&mut self, author: &str, at: u64, subjects: &[String], action: TrustAction) {
            self.add_full(author, at, TrustSubjectType::Pubkey, &subjects[0], action, None);
            let last = self.0.last_mut().unwrap();
            last.1.rule.subject_ids = subjects[1..].to_vec();
            last.1.rule.validate("trust.attest").unwrap();
        }

        /// The genesis key names the same anchor nodes again and puts rule set 9 in force.
        fn with_rules9(mut self, anchors: &[char]) -> Self {
            let mut list: Vec<String> = anchors.iter().map(|c| key(*c)).collect();
            list.sort();
            self.1.push(crate::council::CouncilEvent::Appoint {
                event_id: key('f'),
                author: key('9'),
                network: "net".into(),
                epoch: 1,
                sub_epoch: 0,
                anchors: list,
                rules_version: Some(crate::network::RULES_V9),
                delegate_keys: Vec::new(),
                delegates_required: 0,
            });
            self
        }

        fn compile(&self, rules: &MembershipRules) -> TrustSnapshot {
            self.compile_at(rules, NOW)
        }

        fn compile_at(&self, rules: &MembershipRules, now: u64) -> TrustSnapshot {
            TrustSnapshot::compile_network(rules, now, crate::council::resolve(&rules.council, &self.1), |author| {
                Ok(self.0.iter().filter(|(a, _)| a == author).map(|(_, x)| x.clone()).collect())
            })
            .unwrap()
        }
    }

    use TrustAction::{Ban, Hide, Lock, Revoke, Trust};
    use TrustSubjectType::{LegacyUser, Pubkey, Segment, VideoCategory};

    #[test]
    fn without_a_starting_list_nobody_carries_authority() {
        let mut log = Log::default();
        log.add(&key('a'), 1, Segment, "seg", Hide);
        let snap = log.compile(&rules(&[]));
        assert!(snap.anchors.is_empty() && snap.hidden_segments.is_empty());
        assert_eq!(snap.crowd_cap_milli(1000), 1000);
    }

    #[test]
    fn a_lone_anchor_decides_alone() {
        let mut log = Log::default();
        log.add(&key('a'), 1, Segment, "seg", Hide);
        log.add(&key('a'), 2, LegacyUser, "user", Ban);
        log.add(&key('a'), 3, VideoCategory, "BV1", Lock);
        log.add(&key('a'), 4, Pubkey, &key('x'), Ban);
        let snap = log.compile(&rules(&['a']));
        assert!(snap.is_segment_hidden("seg"));
        assert!(snap.is_legacy_user_banned("user"));
        assert!(snap.is_category_locked("Bilibili", "BV1", "sponsor"));
        assert!(!snap.is_category_locked("YouTube", "BV1", "sponsor"));
        assert!(snap.is_banned(&key('x')));
        assert_eq!(snap.unit_cap_milli(), NO_CAP_MILLI);
        assert_eq!(snap.crowd_cap_milli(1000), 1000);
    }

    #[test]
    fn decisions_need_more_than_half_of_the_anchors() {
        let r = rules(&['a', 'b', 'c']);
        let mut log = Log::default();
        log.add(&key('a'), 1, Segment, "seg", Hide);
        log.add(&key('a'), 1, LegacyUser, "user", Ban);
        log.add(&key('a'), 1, VideoCategory, "BV1", Lock);
        log.add(&key('a'), 1, Pubkey, &key('x'), Ban);
        let one = log.compile(&r);
        assert!(!one.is_segment_hidden("seg"), "one of three is not enough");
        assert!(!one.is_legacy_user_banned("user"));
        assert!(!one.is_category_locked("Bilibili", "BV1", "sponsor"));
        assert!(!one.is_banned(&key('x')));

        log.add(&key('b'), 2, Segment, "seg", Hide);
        log.add(&key('b'), 2, LegacyUser, "user", Ban);
        log.add(&key('b'), 2, VideoCategory, "BV1", Lock);
        log.add(&key('b'), 2, Pubkey, &key('x'), Ban);
        let two = log.compile(&r);
        assert!(two.is_segment_hidden("seg"));
        assert!(two.is_legacy_user_banned("user"));
        assert!(two.is_category_locked("Bilibili", "BV1", "sponsor"));
        assert!(two.is_banned(&key('x')));

        // One of the two takes it back: no majority any more.
        log.add(&key('b'), 3, Segment, "seg", Revoke);
        assert!(!log.compile(&r).is_segment_hidden("seg"));

        // With two anchors, both are needed.
        let r2 = rules(&['a', 'b']);
        let mut log2 = Log::default();
        log2.add(&key('a'), 1, Segment, "seg", Hide);
        assert!(!log2.compile(&r2).is_segment_hidden("seg"));
        log2.add(&key('b'), 1, Segment, "seg", Hide);
        assert!(log2.compile(&r2).is_segment_hidden("seg"));
    }

    #[test]
    fn statements_of_keys_that_are_not_anchors_do_not_count() {
        let mut log = Log::default();
        for c in ['x', 'y', 'z'] {
            log.add(&key(c), 1, Segment, "seg", Hide);
            log.add(&key(c), 1, Pubkey, &key('q'), Trust);
        }
        let snap = log.compile(&rules(&['a']));
        assert!(!snap.is_segment_hidden("seg"));
        assert!(!snap.is_trusted(&key('q')));
    }

    #[test]
    fn a_unit_needs_both_signatures_and_nobody_can_ban_an_anchor() {
        let r = rules(&['a', 'b', 'c']);
        let mut log = Log::default();
        // Both b and c sign for p; p itself signs for c only: p is in c's unit.
        log.add(&key('b'), 1, Pubkey, &key('p'), Trust);
        log.add(&key('c'), 1, Pubkey, &key('p'), Trust);
        log.add(&key('p'), 1, Pubkey, &key('c'), Trust);
        log.add(&key('c'), 1, Pubkey, &key('q'), Trust);
        log.add(&key('q'), 1, Pubkey, &key('c'), Trust);
        // r is signed for by b, but has not signed for anybody: no unit.
        log.add(&key('b'), 1, Pubkey, &key('r'), Trust);
        // s signs for two anchors: no unit either.
        log.add(&key('a'), 1, Pubkey, &key('s'), Trust);
        log.add(&key('b'), 1, Pubkey, &key('s'), Trust);
        log.add(&key('s'), 1, Pubkey, &key('a'), Trust);
        log.add(&key('s'), 1, Pubkey, &key('b'), Trust);
        // Trusting another anchor means nothing; banning one neither.
        log.add(&key('a'), 1, Pubkey, &key('b'), Trust);
        log.add(&key('a'), 1, Pubkey, &key('c'), Ban);
        log.add(&key('b'), 1, Pubkey, &key('c'), Ban);
        let snap = log.compile(&r);
        assert_eq!(snap.unit(&key('p')), Some(key('c').as_str()), "the key's own statement decides");
        assert_eq!(snap.unit(&key('q')), Some(key('c').as_str()));
        assert_eq!(snap.unit(&key('r')), None);
        assert_eq!(snap.unit(&key('s')), None);
        assert!(!snap.is_trusted(&key('r')) && !snap.is_trusted(&key('s')));
        assert_eq!(snap.unit(&key('b')), Some(key('b').as_str()));
        assert!(snap.is_trusted(&key('p')) && snap.is_trusted(&key('q')));
        assert!(snap.is_anchor(&key('c')) && !snap.is_banned(&key('c')));

        // A majority can ban a bridge key; then it carries no authority.
        log.add(&key('a'), 2, Pubkey, &key('q'), Ban);
        log.add(&key('b'), 2, Pubkey, &key('q'), Ban);
        let snap = log.compile(&r);
        assert!(snap.is_banned(&key('q')) && !snap.is_trusted(&key('q')));
        assert_eq!(snap.unit(&key('q')), None);
    }

    #[test]
    fn the_newest_statement_counts_whatever_order_they_arrive_in() {
        let r = rules(&['a']);
        let mut log = Log::default();
        log.add(&key('a'), 5, Segment, "seg", Revoke);
        log.add(&key('a'), 3, Segment, "seg", Hide);
        assert!(!log.compile(&r).is_segment_hidden("seg"));
        let mut rev = log.clone();
        rev.0.reverse();
        assert_eq!(log.compile(&r).digest(), rev.compile(&r).digest());
    }

    #[test]
    fn an_expired_newest_statement_does_not_bring_an_older_one_back() {
        let r = rules(&['a']);
        let mut log = Log::default();
        log.add(&key('a'), 1, Segment, "seg", Hide);
        log.add_full(&key('a'), 2, Segment, "seg", Revoke, Some(NOW + 10));
        assert!(!log.compile_at(&r, NOW).is_segment_hidden("seg"));
        assert!(!log.compile_at(&r, NOW + 20).is_segment_hidden("seg"));
        let mut log = Log::default();
        log.add_full(&key('a'), 1, Segment, "seg", Hide, Some(NOW + 10));
        assert!(log.compile_at(&r, NOW).is_segment_hidden("seg"));
        assert!(!log.compile_at(&r, NOW + 20).is_segment_hidden("seg"));
    }

    #[test]
    fn an_appointment_changes_who_decides_and_what_they_signed_before_counts() {
        let r = rules(&['a']);
        let mut log = Log::default();
        log.add(&key('a'), 1, Segment, "by-a", Hide);
        log.add(&key('b'), 1, Segment, "by-b", Hide);
        let before = log.compile(&r);
        assert!(before.is_segment_hidden("by-a") && !before.is_segment_hidden("by-b"));

        // The genesis key appoints b in a's place.
        log.1.push(crate::council::CouncilEvent::Appoint {
            event_id: "e1".into(),
            author: key('9'),
            network: "net".into(),
            epoch: 1,
            sub_epoch: 0,
            anchors: vec![key('b')],
            rules_version: None,
            delegate_keys: Vec::new(),
            delegates_required: 0,
        });
        let after = log.compile(&r);
        assert_eq!(after.anchors.iter().cloned().collect::<Vec<_>>(), vec![key('b')]);
        assert_eq!(after.council.epoch, 1);
        assert!(!after.is_segment_hidden("by-a"), "a is no anchor node any more");
        assert!(after.is_segment_hidden("by-b"), "b's earlier statement applies now");
        assert!(!before.diff_affected(&after).is_empty());
        assert_ne!(before.digest(), after.digest());
    }

    #[test]
    fn a_unit_holds_sixteen_keys_and_reading_them_is_bounded() {
        // Anchor node `a` signs for 40 keys; all of them, and 200 strangers, sign for `a`.
        let mut log = Log::default();
        let claimed: Vec<String> = (0..40).map(|i| format!("{:064x}", 0x1000 + i)).collect();
        for k in &claimed {
            log.add(&key('a'), 1, Pubkey, k, Trust);
            log.add(k, 1, Pubkey, &key('a'), Trust);
        }
        for i in 0..200 {
            log.add(&format!("{:064x}", 0x9000 + i), 1, Pubkey, &key('a'), Trust);
        }
        // `b` signs for the 17th of them as well: that does not get it into `a`'s unit.
        log.add(&key('b'), 1, Pubkey, &claimed[16], Trust);
        let mut reads = 0usize;
        let r = rules(&['a', 'b']);
        let snap = TrustSnapshot::compile_network(&r, NOW, crate::council::resolve(&r.council, &[]), |author| {
            reads += 1;
            Ok(log.0.iter().filter(|(a, _)| a == author).map(|(_, x)| x.clone()).collect())
        })
        .unwrap();
        let in_unit: Vec<&String> = claimed.iter().filter(|k| snap.unit(k).is_some()).collect();
        assert_eq!(in_unit.len(), MAX_UNIT_KEYS);
        assert_eq!(in_unit, claimed[..MAX_UNIT_KEYS].iter().collect::<Vec<_>>(), "the first sixteen in key order");
        // Two anchor nodes, the sixteen, and the one key `b` asked about: nobody else is read.
        assert!(reads <= 2 + MAX_UNIT_KEYS + 1, "{reads} authors read");
        // Only keys that can still join are remembered: 16 of `a`, and the one `b` asked about.
        assert_eq!(snap.claimed_keys.len(), MAX_UNIT_KEYS + 1);

        // A genesis key is out of the anchor nodes' reach.
        let mut log = Log::default();
        log.add(&key('a'), 1, Pubkey, &key('9'), Ban);
        log.add(&key('a'), 1, Pubkey, &key('x'), Ban);
        let snap = log.compile(&rules(&['a']));
        assert!(!snap.is_banned(&key('9')) && snap.is_banned(&key('x')));
    }

    #[test]
    fn a_key_that_changes_role_or_unit_is_looked_at_again() {
        let mut log = Log::default();
        log.add(&key('a'), 1, Pubkey, &key('p'), Trust);
        log.add(&key('p'), 1, Pubkey, &key('a'), Trust);
        let in_unit = log.compile(&rules(&['a', 'b']));
        // `p` becomes an anchor node itself: trusted before and after.
        let promoted = log.compile(&rules(&['a', 'b', 'p']));
        assert_eq!(in_unit.standing(&key('p')), promoted.standing(&key('p')));
        let diff = in_unit.diff_affected(&promoted);
        assert!(diff.changed_pubkeys.contains(&key('p')));
        assert_ne!(in_unit.members_digest(), promoted.members_digest(), "who may report changed");
        // `p` moves from `a`'s unit into `b`'s.
        let mut moved = Log::default();
        moved.add(&key('b'), 1, Pubkey, &key('p'), Trust);
        moved.add(&key('p'), 1, Pubkey, &key('b'), Trust);
        let other_unit = moved.compile(&rules(&['a', 'b']));
        let diff = in_unit.diff_affected(&other_unit);
        assert!(diff.changed_pubkeys.contains(&key('p')) && !diff.weights_changed);
        // The category head start: one vote for a lone anchor node; with several, more than
        // `k - 1` units and the whole crowd reach, less than `k` units do.
        let lone = Log::default().compile(&rules(&['a']));
        assert_eq!(lone.original_category_milli(), 1000);
        // Alone, the crowd ties at best, whatever its configured cap.
        assert_eq!(lone.crowd_category_cap_milli(5000), 1000);
        assert_eq!(Log::default().compile(&rules(&[])).crowd_category_cap_milli(5000), 1000);
        for n in 2..=32usize {
            let seeds: Vec<String> = (0..n).map(|i| format!("{:064x}", 0x100 + i)).collect();
            let r = MembershipRules {
                council: CouncilRules { network_id: "net".into(), genesis_keys: vec![], required: 1, seeds, notice_secs: 0 },
                ..MembershipRules::default()
            };
            let snap = TrustSnapshot::compile_network(&r, NOW, crate::council::resolve(&r.council, &[]), |_| Ok(Vec::new()))
                .unwrap();
            let (k, u, head) = (snap.units_needed() as i64, snap.unit_cap_milli(), snap.original_category_milli());
            let crowd = snap.crowd_category_cap_milli(1_000_000);
            // The crowd cannot complete what `k - 1` units started ...
            assert!((k - 1) * u + crowd <= head, "n = {n}");
            // ... and cannot stop what `k` units agreed on by backing the original category.
            assert!(k * u > head + crowd, "n = {n}");
            assert!((k - 1) * u + snap.crowd_cap_milli(1_000_000) < 2000 && k * u >= 2000, "n = {n}");
        }
    }

    #[test]
    fn caps_follow_the_size_of_the_council() {
        let needed: Vec<usize> = (0..=21).map(units_needed).collect();
        assert_eq!(&needed[..10], &[1, 1, 2, 2, 2, 2, 2, 3, 3, 3]);
        assert_eq!(needed[21], 7);
        let lone = Log::default().compile(&rules(&['a']));
        assert_eq!(lone.unit_cap_milli(), NO_CAP_MILLI);
        assert_eq!(lone.crowd_cap_milli(1000), 1000);
        for (seeds, unit, crowd) in [
            (vec!['a', 'b'], 1000, 500),
            (vec!['a', 'b', 'c', 'd', 'e', 'f', '1'], 667, 333),
        ] {
            let snap = Log::default().compile(&rules(&seeds));
            assert_eq!(snap.unit_cap_milli(), unit);
            assert_eq!(snap.crowd_cap_milli(1000), crowd);
            // Fewer than k(n) units, even with the whole crowd, stay above -2.
            let k = units_needed(seeds.len()) as i64;
            assert!((k - 1) * unit + crowd < 2000);
            // k(n) units reach it.
            assert!(k * unit >= 2000);
        }
    }

    #[test]
    fn the_diff_says_when_every_vote_sum_has_to_be_redone() {
        let mut log = Log::default();
        log.add(&key('a'), 1, Pubkey, &key('p'), Trust);
        log.add(&key('p'), 1, Pubkey, &key('a'), Trust);
        let one = log.compile(&rules(&['a']));
        let two = log.compile(&rules(&['a', 'b']));
        assert!(one.diff_affected(&two).weights_changed);
        assert!(!one.diff_affected(&one).weights_changed && one.diff_affected(&one).is_empty());
        assert_ne!(one.digest(), two.digest());
        assert_ne!(one.members_digest(), two.members_digest());
    }

    /// The fingerprint as the released 0.1.7 program computes it: it knows no regular keys and
    /// no rule set above 8, and marks the view it writes with this.
    fn digest_of_0_1_7(s: &TrustSnapshot) -> String {
        let mut h = Sha256::new();
        let mut feed = |tag: &str, mut items: Vec<String>| {
            items.sort();
            h.update(tag.as_bytes());
            h.update((items.len() as u64).to_le_bytes());
            for it in items {
                h.update((it.len() as u32).to_le_bytes());
                h.update(it.as_bytes());
            }
        };
        feed("anchors", s.anchors.iter().cloned().collect());
        feed("units", s.unit_of.iter().map(|(k, a)| format!("{}\u{0}{}", k, a)).collect());
        feed("banned", s.banned_pubkeys.iter().cloned().collect());
        feed("legacy", s.banned_legacy_users.iter().cloned().collect());
        feed("hidden", s.hidden_segments.iter().cloned().collect());
        feed(
            "locks",
            s.locked_video_categories
                .iter()
                .filter(|(_, on)| **on)
                .map(|((svc, v, c), _)| format!("{}\u{0}{}\u{0}{}", svc, v, c))
                .collect(),
        );
        if s.active_rules_version > crate::network::RULES_VERSION {
            feed("rules_version", vec![s.active_rules_version.to_string()]);
        }
        hex::encode(h.finalize())
    }

    /// A node that still ran 0.1.7 when rule set 9 came into force kept writing its view, counted
    /// the old way. After its upgrade that view must not pass for current.
    #[test]
    fn a_view_counted_by_a_program_older_than_the_rules_in_force_is_counted_again() {
        use TrustAction::Ban;
        let r = rules(&['a', 'b', 'c']);
        let mut log = Log::default();
        log.add(&key('a'), 1, Pubkey, &key('1'), Ban);
        log.add(&key('b'), 1, Pubkey, &key('1'), Ban);

        // Rule set 8: both programs mark the view alike, so an upgrade recounts nothing.
        let eight = log.compile(&r);
        assert!(!eight.rules9());
        assert_eq!(eight.digest(), digest_of_0_1_7(&eight));

        // Rule set 9: the old program's mark differs from the new program's.
        let nine = log.with_rules9(&['a', 'b', 'c']).compile(&r);
        assert!(nine.rules9() && nine.regular_pubkeys.is_empty());
        assert_ne!(nine.digest(), digest_of_0_1_7(&nine));
    }

    #[test]
    fn regular_keys_take_more_than_half_and_rule_set_9() {
        use TrustAction::Regular;
        let r = rules(&['a', 'b', 'c']);
        let (x, y, z) = (key('1'), key('2'), key('3'));
        let mut log = Log::default();
        log.add(&key('a'), 1, Pubkey, &x, Regular);
        log.add(&key('b'), 1, Pubkey, &x, Regular);
        // One record about two keys, signed by two anchor nodes.
        log.add_many(&key('a'), 2, &[y.clone(), z.clone()], Regular);
        log.add_many(&key('c'), 2, &[y.clone(), z.clone()], Regular);

        // Under rule set 8 these statements do not exist.
        let old = log.compile(&r);
        assert_eq!(old.active_rules_version, crate::network::RULES_VERSION);
        assert!(old.regular_pubkeys.is_empty() && !old.rules9());

        let log9 = log.clone().with_rules9(&['a', 'b', 'c']);
        let snap = log9.compile(&r);
        assert!(snap.rules9());
        assert!(snap.is_regular(&x) && snap.is_regular(&y) && snap.is_regular(&z));
        assert_eq!(snap.standing(&x), AuthorStanding::Neutral, "regular is not authority");
        assert_ne!(snap.digest(), Log::default().with_rules9(&['a', 'b', 'c']).compile(&r).digest());

        // One of three is not enough.
        let mut one = Log::default().with_rules9(&['a', 'b', 'c']);
        one.add(&key('a'), 1, Pubkey, &x, Regular);
        assert!(!one.compile(&r).is_regular(&x));

        // An anchor node takes its statement back, for one key of a record about two.
        let mut back = log9.clone();
        back.add(&key('c'), 3, Pubkey, &y, Revoke);
        let snap2 = back.compile(&r);
        assert!(!snap2.is_regular(&y) && snap2.is_regular(&z) && snap2.is_regular(&x));
        let d = snap.diff_affected(&snap2);
        assert!(d.changed_pubkeys.contains(&y) && !d.changed_pubkeys.contains(&z));

        // A banned key is not regular; the ban is each anchor node's newest word about the key.
        let mut banned = log9.clone();
        banned.add(&key('a'), 5, Pubkey, &x, Ban);
        banned.add(&key('b'), 5, Pubkey, &x, Ban);
        let snap3 = banned.compile(&r);
        assert!(snap3.is_banned(&x) && !snap3.is_regular(&x));

        // A key of a unit carries authority; it is not counted as regular on top.
        let p = key('7');
        let mut unit = Log::default().with_rules9(&['a', 'b', 'c']);
        unit.add(&key('a'), 1, Pubkey, &p, Trust);
        unit.add(&p, 1, Pubkey, &key('a'), Trust);
        unit.add(&key('b'), 2, Pubkey, &p, Regular);
        unit.add(&key('c'), 2, Pubkey, &p, Regular);
        let snap4 = unit.compile(&r);
        assert!(snap4.is_trusted(&p) && !snap4.is_regular(&p));
    }

    /// While rule set 8 is in force, a `regular` statement must not stand in the place of an
    /// older statement of the same anchor node: nodes whose binary predates it never stored it.
    #[test]
    fn under_rule_set_8_a_regular_statement_displaces_nothing() {
        use TrustAction::Regular;
        let r = rules(&['a', 'b', 'c']);
        let x = key('1');
        let mut log = Log::default();
        log.add(&key('a'), 1, Pubkey, &x, Ban);
        log.add(&key('b'), 1, Pubkey, &x, Ban);
        log.add(&key('a'), 2, Pubkey, &x, Regular);
        assert!(log.compile(&r).is_banned(&x), "as on a node that declined the record");
        // Under rule set 9 it is that anchor node's newest word, and the ban has one voice left.
        let snap = log.with_rules9(&['a', 'b', 'c']).compile(&r);
        assert!(!snap.is_banned(&x) && !snap.is_regular(&x));
    }

    #[test]
    fn a_statement_about_several_keys_is_checked() {
        use TrustAction::Regular;
        let ids: Vec<String> = (1..=crate::protocol::MAX_ATTEST_SUBJECT_IDS as u64 + 2)
            .map(|n| format!("{n:064x}"))
            .collect();
        let mk = |subject: &str, more: &[String], action, st| TrustAttestPayload {
            subject_type: st,
            subject_id: subject.to_string(),
            action,
            category: None,
            service: None,
            reason: String::new(),
            expires_at: None,
            subject_ids: more.to_vec(),
        };
        let max = crate::protocol::MAX_ATTEST_SUBJECT_IDS;
        assert!(mk(&ids[0], &ids[1..=max], Regular, Pubkey).validate("t").is_ok());
        assert!(mk(&ids[0], &ids[1..=max], Revoke, Pubkey).validate("t").is_ok());
        assert!(mk(&ids[0], &ids[1..=max + 1], Regular, Pubkey).validate("t").is_err(), "too many");
        assert!(mk(&ids[0], &[ids[2].clone(), ids[1].clone()], Regular, Pubkey).validate("t").is_err(), "not ascending");
        assert!(mk(&ids[0], &[ids[1].clone(), ids[1].clone()], Regular, Pubkey).validate("t").is_err(), "twice");
        assert!(mk(&ids[1], &[ids[1].clone()], Regular, Pubkey).validate("t").is_err(), "repeats subject_id");
        assert!(mk(&ids[0], &["XYZ".to_string()], Regular, Pubkey).validate("t").is_err(), "not a key id");
        assert!(mk(&ids[0], &ids[1..3], Ban, Pubkey).validate("t").is_err(), "only regular and revoke");
        assert!(mk(&ids[0], &ids[1..3], Revoke, LegacyUser).validate("t").is_err(), "pubkeys only");
        assert!(mk("seg", &[], Regular, Segment).validate("t").is_err(), "regular is about a key");
    }
}
