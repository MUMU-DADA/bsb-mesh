//! A node's own door: who may put how much through it (`[risk]`).
//!
//! None of this is a rule of the network. A record another node stored is taken from it whatever
//! this module says (`formal/BsbMeshRules/Validity.lean`: `the_door_only_adds_checks`,
//! `what_is_stored_spreads`): it only decides what THIS node signs for through its bridge, and
//! what it is the first to store through its native door. So two nodes may be set differently
//! without ever disagreeing about a record, and what protects the network is in the rules (the
//! crowd's votes are capped; regular keys are named by more than half of the anchor nodes).
//!
//! Everything here is kept in memory and counted by this node's clock: 10-minute windows, and
//! days of the Asia/Shanghai calendar. A restart starts the counts again.
//!
//! Who is asked how much (`Tier`):
//! - a key of a unit (an anchor node, a bot it answers for): nothing but a stop far above its
//!   usual volume, for the day the key is stolen;
//! - a VIP of the genesis data, a regular contributor: a day's total;
//! - a newcomer (everybody else): 10 minutes and a day, and with all other newcomers behind the
//!   same address, on the same video, and at this node at the same time;
//! - a suspicious identity (most of its recent segments were voted out): half a newcomer's.

use crate::config::RiskConfig;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// `[risk] mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RiskMode {
    Off,
    #[default]
    Observe,
    Enforce,
}

/// What a door takes an identity for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// A key of a unit, or this node's own.
    Exempt,
    /// A VIP of the genesis data (legacy users only).
    Vip,
    Regular,
    Newcomer,
    Suspicious,
}

/// The limits, one name each: what `/metrics` and the answers of a door call them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rule {
    IdentTenMin,
    IdentDaySubmits,
    IdentDayVotes,
    IdentDayAgainst,
    IdentDayAgainstAuthor,
    IdentDayStatements,
    AddrTenMin,
    AddrDay,
    AddrIdentities,
    VideoDay,
    SurgeGate,
    TrustedCap,
    StaleDate,
    Duplicate,
    SyncPeerDay,
    SyncDay,
}

impl Rule {
    pub const ALL: [Rule; 16] = [
        Rule::IdentTenMin,
        Rule::IdentDaySubmits,
        Rule::IdentDayVotes,
        Rule::IdentDayAgainst,
        Rule::IdentDayAgainstAuthor,
        Rule::IdentDayStatements,
        Rule::AddrTenMin,
        Rule::AddrDay,
        Rule::AddrIdentities,
        Rule::VideoDay,
        Rule::SurgeGate,
        Rule::TrustedCap,
        Rule::StaleDate,
        Rule::Duplicate,
        Rule::SyncPeerDay,
        Rule::SyncDay,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Rule::IdentTenMin => "ident_10min",
            Rule::IdentDaySubmits => "ident_day_submits",
            Rule::IdentDayVotes => "ident_day_votes",
            Rule::IdentDayAgainst => "ident_day_against",
            Rule::IdentDayAgainstAuthor => "ident_day_against_author",
            Rule::IdentDayStatements => "ident_day_statements",
            Rule::AddrTenMin => "addr_10min",
            Rule::AddrDay => "addr_day",
            Rule::AddrIdentities => "addr_identities",
            Rule::VideoDay => "video_day",
            Rule::SurgeGate => "surge_gate",
            Rule::TrustedCap => "trusted_cap",
            Rule::StaleDate => "stale_date",
            Rule::Duplicate => "duplicate",
            Rule::SyncPeerDay => "sync_peer_day",
            Rule::SyncDay => "sync_day",
        }
    }

    /// What the one who was refused is told.
    pub fn message(self) -> &'static str {
        match self {
            Rule::IdentTenMin => "too many segments in ten minutes; try again shortly",
            Rule::IdentDaySubmits => "too many segments today; try again tomorrow",
            Rule::IdentDayVotes => "too many votes today; try again tomorrow",
            Rule::IdentDayAgainst => "too many votes against segments today; try again tomorrow",
            Rule::IdentDayAgainstAuthor => {
                "too many votes against this author's segments today; try again tomorrow"
            }
            Rule::IdentDayStatements => "too many profile changes today; try again tomorrow",
            Rule::AddrTenMin => "too many segments from this address in ten minutes; try again shortly",
            Rule::AddrDay => "too many segments from this address today; try again tomorrow",
            Rule::AddrIdentities => "too many new contributors from this address today",
            Rule::VideoDay => "this video has taken enough new segments for today",
            Rule::SurgeGate => "the node is busy; try again in a few minutes",
            Rule::TrustedCap => "this key is far above its usual volume; held until tomorrow",
            Rule::StaleDate => "the date of this record is too far in the past",
            Rule::Duplicate => "this segment has already been submitted",
            Rule::SyncPeerDay => "enough records of unknown authors from this peer for today",
            Rule::SyncDay => "enough records of unknown authors from unpinned peers for today",
        }
    }

    fn index(self) -> usize {
        Rule::ALL.iter().position(|r| *r == self).unwrap_or(0)
    }
}

/// What somebody wants to do at the door.
#[derive(Debug, Clone, Copy)]
pub enum Action<'a> {
    /// `n` segments for one video.
    Submit { video: &'a str },
    /// One vote; `against` for a downvote or a vote for another category.
    Vote { against: bool, author: &'a str },
    /// A name, an introduction, a picture.
    Statement,
}

#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// The key id, or a legacy user's public id: the same string a node knows them by.
    pub ident: &'a str,
    pub tier: Tier,
    /// The client's address as the node's limiters key it (`client_ip_key`); `None` when the
    /// door does not know it.
    pub addr: Option<&'a str>,
    pub action: Action<'a>,
    pub n: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub rule: Rule,
    pub retry_after_secs: u64,
}

const TEN_MIN_MS: u64 = 600_000;
const DAY_MS: u64 = 86_400_000;
/// 7 days of 10-minute windows.
const HISTORY_SLOTS: usize = 7 * 144;
/// Above this many entries a table is pruned before it grows; what does not fit is not counted
/// (the door stays open rather than the node running out of memory).
const MAX_IDENTS: usize = 1_000_000;
const MAX_ADDRS: usize = 500_000;
const MAX_VIDEOS: usize = 500_000;

fn slot_of(now_ms: u64) -> u64 {
    now_ms / TEN_MIN_MS
}

/// The day of the Asia/Shanghai calendar.
fn day_of(now_ms: u64) -> u64 {
    (now_ms + 8 * 3_600_000) / DAY_MS
}

fn secs_to_slot_end(now_ms: u64) -> u64 {
    (TEN_MIN_MS - now_ms % TEN_MIN_MS).div_ceil(1000)
}

fn secs_to_day_end(now_ms: u64) -> u64 {
    (DAY_MS - (now_ms + 8 * 3_600_000) % DAY_MS).div_ceil(1000)
}

#[derive(Debug, Default, Clone)]
struct IdentCount {
    slot: u64,
    slot_submits: u32,
    day: u64,
    submits: u32,
    votes: u32,
    against: u32,
    statements: u32,
    against_author: HashMap<String, u32>,
}

impl IdentCount {
    fn roll(&mut self, slot: u64, day: u64) {
        if self.slot != slot {
            self.slot = slot;
            self.slot_submits = 0;
        }
        if self.day != day {
            *self = IdentCount { slot: self.slot, slot_submits: self.slot_submits, day, ..IdentCount::default() };
        }
    }
}

#[derive(Debug, Default, Clone)]
struct AddrCount {
    slot: u64,
    slot_submits: u32,
    slot_refusals: u32,
    day: u64,
    submits: u32,
    idents: HashSet<String>,
    watch_until_ms: u64,
}

impl AddrCount {
    fn roll(&mut self, slot: u64, day: u64) {
        if self.slot != slot {
            self.slot = slot;
            self.slot_submits = 0;
            self.slot_refusals = 0;
        }
        if self.day != day {
            self.day = day;
            self.submits = 0;
            self.idents.clear();
        }
    }
}

/// All newcomers of this node together, 10 minutes at a time.
#[derive(Debug, Default)]
struct Surge {
    slot: u64,
    count: u32,
    /// This window reached the line: it is no measure of an ordinary day.
    hit: bool,
    history: VecDeque<u32>,
    line: u32,
}

impl Surge {
    fn roll(&mut self, slot: u64, cfg: &RiskConfig) {
        if self.slot == slot && self.line != 0 {
            return;
        }
        if self.slot != 0 && slot > self.slot {
            if !self.hit {
                self.push(self.count);
            }
            // Windows nobody came in are part of what is usual, too.
            for _ in 0..(slot - self.slot - 1).min(HISTORY_SLOTS as u64) {
                self.push(0);
            }
        }
        self.slot = slot;
        self.count = 0;
        self.hit = false;
        self.line = line_for(&self.history, cfg);
    }

    fn push(&mut self, n: u32) {
        if self.history.len() == HISTORY_SLOTS {
            self.history.pop_front();
        }
        self.history.push_back(n);
    }
}

/// How many newcomer segments 10 minutes may bring: the floor, or `surge_multiple` times the
/// 99th percentile of the windows of the last 7 days, whichever is more. 0: no such limit.
fn line_for(history: &VecDeque<u32>, cfg: &RiskConfig) -> u32 {
    if cfg.surge_floor_per_10min == 0 {
        return 0;
    }
    let usual = if history.is_empty() {
        0
    } else {
        let mut sorted: Vec<u32> = history.iter().copied().collect();
        sorted.sort_unstable();
        let idx = (sorted.len() * 99).div_ceil(100).saturating_sub(1);
        sorted[idx]
    };
    cfg.surge_floor_per_10min.max(usual.saturating_mul(cfg.surge_multiple))
}

/// A limit halved `halvings` times, never below 1; 0 stays 0 (no limit).
fn cut(limit: u32, halvings: u32) -> u32 {
    if limit == 0 {
        0
    } else {
        (limit >> halvings).max(1)
    }
}

fn over(have: u32, more: u32, limit: u32) -> bool {
    limit > 0 && have.saturating_add(more) > limit
}

/// What `GET /api/node/risk` shows.
#[derive(Debug, Clone, Serialize)]
pub struct RiskStatus {
    pub mode: RiskMode,
    /// The same switch for what unpinned peers bring (`sync_mode`), and how many records of
    /// authors this node does not know it took from them today.
    pub sync_mode: RiskMode,
    pub sync_taken_today: u32,
    /// Per limit: how often it refused, and how often it would have under `observe`.
    pub rules: Vec<RuleCount>,
    pub surge_line_per_10min: u32,
    pub surge_now: u32,
    pub surge_windows_known: usize,
    pub addresses_watched: usize,
    pub identities_counted: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleCount {
    pub rule: &'static str,
    pub refused: u64,
    pub would_refuse: u64,
}

pub struct Risk {
    cfg: RiskConfig,
    idents: DashMap<String, IdentCount>,
    addrs: DashMap<String, AddrCount>,
    videos: DashMap<String, (u64, u32)>,
    surge: Mutex<Surge>,
    /// peer -> (day, records of unknown authors taken from it), and the same for all of them.
    sync_peers: DashMap<String, (u64, u32)>,
    sync_all: Mutex<(u64, u32)>,
    refused: Vec<AtomicU64>,
    would_refuse: Vec<AtomicU64>,
    last_log: Mutex<Option<Instant>>,
}

impl Risk {
    pub fn new(cfg: RiskConfig) -> Self {
        Self {
            cfg,
            idents: DashMap::new(),
            addrs: DashMap::new(),
            videos: DashMap::new(),
            surge: Mutex::new(Surge::default()),
            sync_peers: DashMap::new(),
            sync_all: Mutex::new((0, 0)),
            refused: Rule::ALL.iter().map(|_| AtomicU64::new(0)).collect(),
            would_refuse: Rule::ALL.iter().map(|_| AtomicU64::new(0)).collect(),
            last_log: Mutex::new(None),
        }
    }

    pub fn mode(&self) -> RiskMode {
        self.cfg.mode
    }

    pub fn config(&self) -> &RiskConfig {
        &self.cfg
    }

    /// Ask, and count what is let through. `None`: go on. `Some`: refuse with `429`.
    ///
    /// Under `observe` the answer is always `None`; what would have been refused is counted and
    /// logged. Under `off` nothing is counted at all. Asking and counting are two steps: of two
    /// requests at the same instant both may pass the last free place. For a limit of this kind
    /// that is close enough.
    pub fn check(&self, req: &Request<'_>, now_ms: u64) -> Option<Refusal> {
        if self.cfg.mode == RiskMode::Off || req.n == 0 {
            return None;
        }
        match self.judge(req, now_ms) {
            None => {
                self.count(req, now_ms);
                None
            }
            Some(refusal) => {
                if let Some(addr) = req.addr {
                    self.note_refusal(addr, now_ms);
                }
                self.note(refusal.rule, req.ident, self.cfg.mode == RiskMode::Enforce);
                if self.cfg.mode == RiskMode::Enforce {
                    Some(refusal)
                } else {
                    self.count(req, now_ms);
                    None
                }
            }
        }
    }

    /// A limit that is judged outside this module (the date of a record, an exact duplicate):
    /// counted here so that every limit is switched and shown the same way. `true`: refuse.
    pub fn refuses(&self, rule: Rule, ident: &str) -> bool {
        match self.cfg.mode {
            RiskMode::Off => false,
            RiskMode::Observe => {
                self.note(rule, ident, false);
                false
            }
            RiskMode::Enforce => {
                self.note(rule, ident, true);
                true
            }
        }
    }

    pub fn sync_mode(&self) -> RiskMode {
        self.cfg.sync_mode
    }

    fn sync_counts(&self, peer: &str, day: u64) -> (u32, u32) {
        let of_peer = self.sync_peers.get(peer).filter(|c| c.0 == day).map(|c| c.1).unwrap_or(0);
        let all = self.sync_all.lock().unwrap_or_else(|e| e.into_inner());
        (of_peer, if all.0 == day { all.1 } else { 0 })
    }

    /// How many more records by authors this node does not know it takes today from this peer,
    /// which its operator did not pin. `None`: no limit applies (the switch is off, or the node
    /// only observes); the caller tells `sync_stored` what it took all the same.
    ///
    /// This is the one place where a node does not take what another node stored: a record an
    /// unpinned peer holds beyond its day stays there until a pinned peer (an anchor node, as a
    /// rule) has it, or until tomorrow. So an operator pins the nodes whose records it takes on
    /// their word, and everybody else's flood ends at the peers that took it.
    pub fn sync_room(&self, peer: &str, now_ms: u64) -> Option<u32> {
        if self.cfg.sync_mode != RiskMode::Enforce {
            return None;
        }
        let (of_peer, of_all) = self.sync_counts(peer, day_of(now_ms));
        let room = |have: u32, limit: u32| if limit == 0 { u32::MAX } else { limit.saturating_sub(have) };
        Some(
            room(of_peer, self.cfg.sync_new_records_per_peer_per_day)
                .min(room(of_all, self.cfg.sync_new_records_per_day)),
        )
    }

    /// `stored` records of unknown authors were taken from this unpinned peer and are new to
    /// this node, and `left` were left with it. Counted after the fact: what this node got from
    /// somebody else in the meantime is not on the peer's account.
    pub fn sync_stored(&self, peer: &str, stored: u32, left: u32, now_ms: u64) {
        if self.cfg.sync_mode == RiskMode::Off || (stored == 0 && left == 0) {
            return;
        }
        let day = day_of(now_ms);
        let (of_peer, of_all) = self.sync_counts(peer, day);
        let (lim_peer, lim_all) =
            (self.cfg.sync_new_records_per_peer_per_day, self.cfg.sync_new_records_per_day);
        // The limit that is the nearer one is the one that was met.
        let room = |have: u32, limit: u32| if limit == 0 { u32::MAX } else { limit.saturating_sub(have) };
        let rule = if room(of_peer, lim_peer) <= room(of_all, lim_all) { Rule::SyncPeerDay } else { Rule::SyncDay };
        if self.cfg.sync_mode == RiskMode::Enforce {
            for _ in 0..left {
                self.note(rule, peer, true);
            }
        } else {
            // What an enforcing door would have left: the part of `stored` beyond the limits.
            let beyond = |have: u32, limit: u32| {
                if limit == 0 { 0 } else { have.saturating_add(stored).saturating_sub(limit.max(have)) }
            };
            for _ in 0..beyond(of_peer, lim_peer).max(beyond(of_all, lim_all)) {
                self.note(rule, peer, false);
            }
        }
        if stored == 0 {
            return;
        }
        if self.sync_peers.len() < MAX_ADDRS || self.sync_peers.contains_key(peer) {
            let mut c = self.sync_peers.entry(peer.to_string()).or_insert((day, 0));
            if c.0 != day {
                *c = (day, 0);
            }
            c.1 = c.1.saturating_add(stored);
        }
        let mut all = self.sync_all.lock().unwrap_or_else(|e| e.into_inner());
        if all.0 != day {
            *all = (day, 0);
        }
        all.1 = all.1.saturating_add(stored);
    }

    /// Nothing more is taken from this unpinned peer today (so there is no point in asking it
    /// what it has that this node has not). Only a door that enforces says so.
    pub fn sync_exhausted(&self, peer: &str, now_ms: u64) -> bool {
        if self.cfg.sync_mode != RiskMode::Enforce {
            return false;
        }
        self.sync_room(peer, now_ms) == Some(0)
    }

    fn note(&self, rule: Rule, ident: &str, enforce: bool) {
        let table = if enforce { &self.refused } else { &self.would_refuse };
        table[rule.index()].fetch_add(1, Ordering::Relaxed);
        // One line a minute at most: a flood must not fill the log.
        let mut last = self.last_log.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_none_or(|t| t.elapsed().as_secs() >= 60) {
            *last = Some(Instant::now());
            let ident = &ident[..ident.len().min(12)];
            if enforce {
                tracing::info!("Door: refused {ident} ({})", rule.name());
            } else {
                tracing::info!(
                    "Door (observing, nothing is refused): {ident} is over a limit ({})",
                    rule.name()
                );
            }
        }
    }

    fn watched(&self, addr: Option<&str>, now_ms: u64) -> bool {
        addr.and_then(|a| self.addrs.get(a))
            .is_some_and(|a| a.watch_until_ms > now_ms)
    }

    fn judge(&self, req: &Request<'_>, now_ms: u64) -> Option<Refusal> {
        let cfg = &self.cfg;
        let (slot, day) = (slot_of(now_ms), day_of(now_ms));
        let soon = |rule| Some(Refusal { rule, retry_after_secs: secs_to_slot_end(now_ms) });
        let tomorrow = |rule| Some(Refusal { rule, retry_after_secs: secs_to_day_end(now_ms) });
        let mut me = self.idents.get(req.ident).map(|c| c.clone()).unwrap_or_default();
        me.roll(slot, day);
        let n = req.n;

        match req.tier {
            Tier::Exempt => {
                if matches!(req.action, Action::Submit { .. })
                    && over(me.submits, n, cfg.trusted_submits_per_day)
                {
                    return tomorrow(Rule::TrustedCap);
                }
                None
            }
            Tier::Vip | Tier::Regular => match req.action {
                Action::Submit { .. } => {
                    over(me.submits, n, cfg.regular_submits_per_day)
                        .then(|| tomorrow(Rule::IdentDaySubmits))
                        .flatten()
                }
                // A VIP is a moderator of the genesis data: their votes are not counted here.
                Action::Vote { .. } if req.tier == Tier::Vip => None,
                Action::Vote { against, author } => {
                    if over(me.votes, n, cfg.regular_votes_per_day) {
                        return tomorrow(Rule::IdentDayVotes);
                    }
                    if against {
                        if over(me.against, n, cfg.regular_against_per_day) {
                            return tomorrow(Rule::IdentDayAgainst);
                        }
                        let of_author = me.against_author.get(author).copied().unwrap_or(0);
                        if over(of_author, n, cfg.regular_against_per_author_per_day) {
                            return tomorrow(Rule::IdentDayAgainstAuthor);
                        }
                    }
                    None
                }
                Action::Statement => None,
            },
            Tier::Newcomer | Tier::Suspicious => {
                let watched = self.watched(req.addr, now_ms);
                let halvings = u32::from(req.tier == Tier::Suspicious) + u32::from(watched);
                match req.action {
                    Action::Submit { video } => {
                        if over(me.slot_submits, n, cut(cfg.new_submits_per_10min, halvings)) {
                            return soon(Rule::IdentTenMin);
                        }
                        if over(me.submits, n, cut(cfg.new_submits_per_day, halvings)) {
                            return tomorrow(Rule::IdentDaySubmits);
                        }
                        if let Some(addr) = req.addr {
                            let mut a = self.addrs.get(addr).map(|c| c.clone()).unwrap_or_default();
                            a.roll(slot, day);
                            let h = u32::from(watched);
                            if over(a.slot_submits, n, cut(cfg.addr_new_submits_per_10min, h)) {
                                return soon(Rule::AddrTenMin);
                            }
                            if over(a.submits, n, cut(cfg.addr_new_submits_per_day, h)) {
                                return tomorrow(Rule::AddrDay);
                            }
                            if cfg.addr_new_identities_per_day > 0
                                && !a.idents.contains(req.ident)
                                && a.idents.len() >= cfg.addr_new_identities_per_day as usize
                            {
                                return tomorrow(Rule::AddrIdentities);
                            }
                        }
                        let on_video = self
                            .videos
                            .get(video)
                            .filter(|v| v.0 == day)
                            .map(|v| v.1)
                            .unwrap_or(0);
                        if over(on_video, n, cfg.video_new_submits_per_day) {
                            return tomorrow(Rule::VideoDay);
                        }
                        let mut surge = self.surge.lock().unwrap_or_else(|e| e.into_inner());
                        surge.roll(slot, cfg);
                        if over(surge.count, n, surge.line) {
                            surge.hit = true;
                            return soon(Rule::SurgeGate);
                        }
                        None
                    }
                    Action::Vote { .. } => over(me.votes, n, cfg.new_votes_per_day)
                        .then(|| tomorrow(Rule::IdentDayVotes))
                        .flatten(),
                    Action::Statement => over(me.statements, n, cfg.new_statements_per_day)
                        .then(|| tomorrow(Rule::IdentDayStatements))
                        .flatten(),
                }
            }
        }
    }

    fn count(&self, req: &Request<'_>, now_ms: u64) {
        let (slot, day) = (slot_of(now_ms), day_of(now_ms));
        let n = req.n;
        if self.idents.len() < MAX_IDENTS || self.idents.contains_key(req.ident) {
            let mut me = self.idents.entry(req.ident.to_string()).or_default();
            me.roll(slot, day);
            match req.action {
                Action::Submit { .. } => {
                    me.slot_submits = me.slot_submits.saturating_add(n);
                    me.submits = me.submits.saturating_add(n);
                }
                Action::Vote { against, author } => {
                    me.votes = me.votes.saturating_add(n);
                    if against {
                        me.against = me.against.saturating_add(n);
                        // (Under `enforce` a day has at most `regular_against_per_day`
                        // authors; while observing, the table is kept small all the same.)
                        if req.tier == Tier::Regular
                            && (me.against_author.len() < 64 || me.against_author.contains_key(author))
                        {
                            *me.against_author.entry(author.to_string()).or_insert(0) += n;
                        }
                    }
                }
                Action::Statement => me.statements = me.statements.saturating_add(n),
            }
        }
        let newcomer = matches!(req.tier, Tier::Newcomer | Tier::Suspicious);
        let Action::Submit { video } = req.action else { return };
        if !newcomer {
            return;
        }
        if let Some(addr) = req.addr {
            if self.addrs.len() < MAX_ADDRS || self.addrs.contains_key(addr) {
                let mut a = self.addrs.entry(addr.to_string()).or_default();
                a.roll(slot, day);
                a.slot_submits = a.slot_submits.saturating_add(n);
                a.submits = a.submits.saturating_add(n);
                // (One more than the limit at most: under `observe` nobody is turned away.)
                if a.idents.len() <= self.cfg.addr_new_identities_per_day as usize {
                    a.idents.insert(req.ident.to_string());
                }
            }
        }
        if self.cfg.video_new_submits_per_day > 0
            && (self.videos.len() < MAX_VIDEOS || self.videos.contains_key(video))
        {
            let mut v = self.videos.entry(video.to_string()).or_insert((day, 0));
            if v.0 != day {
                *v = (day, 0);
            }
            v.1 = v.1.saturating_add(n);
        }
        let mut surge = self.surge.lock().unwrap_or_else(|e| e.into_inner());
        surge.roll(slot, &self.cfg);
        surge.count = surge.count.saturating_add(n);
        if surge.line > 0 && surge.count > surge.line {
            surge.hit = true;
        }
    }

    fn note_refusal(&self, addr: &str, now_ms: u64) {
        if self.cfg.addr_watch_refusals == 0 {
            return;
        }
        if self.addrs.len() >= MAX_ADDRS && !self.addrs.contains_key(addr) {
            return;
        }
        let mut a = self.addrs.entry(addr.to_string()).or_default();
        a.roll(slot_of(now_ms), day_of(now_ms));
        a.slot_refusals = a.slot_refusals.saturating_add(1);
        if a.slot_refusals >= self.cfg.addr_watch_refusals {
            a.watch_until_ms = now_ms.saturating_add(self.cfg.addr_watch_secs.saturating_mul(1000));
        }
    }

    /// Forget what belongs to another day (called now and then by the node's housekeeping).
    pub fn prune(&self, now_ms: u64) {
        let (slot, day) = (slot_of(now_ms), day_of(now_ms));
        self.idents.retain(|_, c| c.day == day || c.slot == slot);
        self.addrs.retain(|_, a| a.day == day || a.watch_until_ms > now_ms);
        self.videos.retain(|_, v| v.0 == day);
        self.sync_peers.retain(|_, c| c.0 == day);
    }

    pub fn status(&self, now_ms: u64) -> RiskStatus {
        let (line, count, known) = {
            let mut surge = self.surge.lock().unwrap_or_else(|e| e.into_inner());
            surge.roll(slot_of(now_ms), &self.cfg);
            (surge.line, surge.count, surge.history.len())
        };
        let sync_taken_today = {
            let all = self.sync_all.lock().unwrap_or_else(|e| e.into_inner());
            if all.0 == day_of(now_ms) { all.1 } else { 0 }
        };
        RiskStatus {
            mode: self.cfg.mode,
            sync_mode: self.cfg.sync_mode,
            sync_taken_today,
            rules: Rule::ALL
                .iter()
                .map(|r| RuleCount {
                    rule: r.name(),
                    refused: self.refused[r.index()].load(Ordering::Relaxed),
                    would_refuse: self.would_refuse[r.index()].load(Ordering::Relaxed),
                })
                .collect(),
            surge_line_per_10min: line,
            surge_now: count,
            surge_windows_known: known,
            addresses_watched: self.addrs.iter().filter(|a| a.watch_until_ms > now_ms).count(),
            identities_counted: self.idents.len(),
        }
    }
}

/// The name a legacy user (a public user id, no key) goes by in this module's tables: a key id
/// and a public user id are both 64 hex digits.
pub fn legacy_ident(legacy_user_hash: &str) -> String {
    format!("l:{legacy_user_hash}")
}

/// A door's memory of who is what (`Tier`), so that the database is asked once in a while only.
pub struct TierCache {
    map: DashMap<String, (Tier, Instant)>,
}

/// How long an answer is kept: a regular contributor stays one for a long time, a newcomer may
/// become one any day.
pub const TIER_KEEP_REGULAR_SECS: u64 = 86_400;
pub const TIER_KEEP_OTHER_SECS: u64 = 3_600;
const MAX_TIERS: usize = 500_000;

impl Default for TierCache {
    fn default() -> Self {
        Self { map: DashMap::new() }
    }
}

impl TierCache {
    pub fn get(&self, ident: &str) -> Option<Tier> {
        let hit = self.map.get(ident)?;
        let keep = match hit.0 {
            Tier::Regular | Tier::Vip => TIER_KEEP_REGULAR_SECS,
            _ => TIER_KEEP_OTHER_SECS,
        };
        (hit.1.elapsed().as_secs() < keep).then_some(hit.0)
    }

    pub fn put(&self, ident: &str, tier: Tier) {
        if self.map.len() < MAX_TIERS || self.map.contains_key(ident) {
            self.map.insert(ident.to_string(), (tier, Instant::now()));
        }
    }

    pub fn prune(&self) {
        self.map.retain(|_, v| v.1.elapsed().as_secs() < TIER_KEEP_REGULAR_SECS);
    }

    pub fn clear(&self) {
        self.map.clear();
    }
}

/// What the database knows about a contributor's segments (`repo::contributor_standing`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Standing {
    /// Segments in service, not voted below zero, that this node has had for 7 days.
    pub standing: u32,
    /// Of the newest segments since the genesis data: how many were read,
    pub recent: u32,
    /// and how many of them are hidden or voted below zero.
    pub recent_bad: u32,
}

/// At least this many of the newest segments voted out, and at least half of them.
pub const SUSPICIOUS_MIN_BAD: u32 = 10;

impl Standing {
    pub fn suspicious(&self) -> bool {
        self.recent_bad >= SUSPICIOUS_MIN_BAD && self.recent_bad * 2 >= self.recent
    }

    pub fn regular(&self) -> bool {
        self.standing as usize >= crate::db::repo::LEGACY_REGULAR_MIN_SEGMENTS
    }

    /// Suspicious comes first: most of what this identity did lately was voted out, whatever it
    /// did long ago.
    pub fn tier(&self) -> Tier {
        if self.suspicious() {
            Tier::Suspicious
        } else if self.regular() {
            Tier::Regular
        } else {
            Tier::Newcomer
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-12-19 12:00 Asia/Shanghai, at the start of a 10-minute window.
    const T0: u64 = 1_797_652_800_000;

    fn risk(mode: RiskMode) -> Risk {
        Risk::new(RiskConfig { mode, ..RiskConfig::default() })
    }

    fn submit<'a>(ident: &'a str, tier: Tier, addr: &'a str, video: &'a str, n: u32) -> Request<'a> {
        Request { ident, tier, addr: Some(addr), action: Action::Submit { video }, n }
    }

    fn vote<'a>(ident: &'a str, tier: Tier, against: bool, author: &'a str) -> Request<'a> {
        Request { ident, tier, addr: None, action: Action::Vote { against, author }, n: 1 }
    }

    #[test]
    fn the_calendar_is_shanghai_and_windows_are_ten_minutes() {
        assert_eq!(T0 % TEN_MIN_MS, 0);
        assert_eq!(secs_to_slot_end(T0), 600);
        assert_eq!(secs_to_slot_end(T0 + 599_001), 1);
        // Noon in Shanghai: twelve hours to the end of the day.
        assert_eq!(secs_to_day_end(T0), 12 * 3600);
        assert_eq!(day_of(T0), day_of(T0 + 12 * 3_600_000 - 1));
        assert_eq!(day_of(T0) + 1, day_of(T0 + 12 * 3_600_000));
    }

    #[test]
    fn a_newcomer_has_ten_minutes_and_a_day() {
        let r = risk(RiskMode::Enforce);
        // Different videos and addresses, so that only the identity's own limits are met.
        let go = |i: u32, at: u64| {
            let (v, a) = (format!("v{i}"), format!("a{i}"));
            r.check(&submit("new", Tier::Newcomer, &a, &v, 1), at)
        };
        for i in 0..10 {
            assert_eq!(go(i, T0), None, "segment {i}");
        }
        let refused = go(10, T0 + 1000).expect("the eleventh in ten minutes");
        assert_eq!(refused.rule, Rule::IdentTenMin);
        assert_eq!(refused.retry_after_secs, 599);
        // The next window is free again, until the day is used up: 50.
        let mut passed = 10;
        for w in 1..10u64 {
            for i in 0..10 {
                if go(100 * w as u32 + i, T0 + w * TEN_MIN_MS).is_none() {
                    passed += 1;
                }
            }
        }
        assert_eq!(passed, 50);
        assert_eq!(go(999, T0 + 20 * TEN_MIN_MS).map(|x| x.rule), Some(Rule::IdentDaySubmits));
        // Tomorrow it starts again.
        assert_eq!(go(1000, T0 + DAY_MS), None);
    }

    #[test]
    fn a_batch_is_counted_by_its_segments_and_refused_whole() {
        let r = risk(RiskMode::Enforce);
        assert_eq!(r.check(&submit("new", Tier::Newcomer, "a", "v1", 8), T0), None);
        // 8 + 3 would be 11: none of the three is taken, and none is counted.
        assert_eq!(
            r.check(&submit("new", Tier::Newcomer, "a", "v2", 3), T0).map(|x| x.rule),
            Some(Rule::IdentTenMin)
        );
        assert_eq!(r.check(&submit("new", Tier::Newcomer, "a", "v2", 2), T0), None);
    }

    #[test]
    fn regular_contributors_are_asked_for_a_day_only() {
        let r = risk(RiskMode::Enforce);
        // 300 in one window, from one address, on one video: none of the newcomers' limits.
        for i in 0..15 {
            assert_eq!(r.check(&submit("old", Tier::Regular, "a", "v", 20), T0), None, "batch {i}");
        }
        assert_eq!(
            r.check(&submit("old", Tier::Regular, "a", "v", 1), T0).map(|x| x.rule),
            Some(Rule::IdentDaySubmits)
        );
        // A VIP has the same day, and votes without a count.
        for _ in 0..500 {
            assert_eq!(r.check(&vote("vip", Tier::Vip, true, "x"), T0), None);
        }
    }

    #[test]
    fn votes_against_have_their_own_count_and_one_per_author() {
        let r = risk(RiskMode::Enforce);
        for i in 0..3 {
            assert_eq!(r.check(&vote("old", Tier::Regular, true, "victim"), T0), None, "vote {i}");
        }
        assert_eq!(
            r.check(&vote("old", Tier::Regular, true, "victim"), T0).map(|x| x.rule),
            Some(Rule::IdentDayAgainstAuthor)
        );
        // Upvotes for the same author are no votes against.
        assert_eq!(r.check(&vote("old", Tier::Regular, false, "victim"), T0), None);
        // 20 against in all (3 are used), each against another author.
        for i in 0..17 {
            let a = format!("author{i}");
            assert_eq!(r.check(&vote("old", Tier::Regular, true, &a), T0), None, "against {i}");
        }
        assert_eq!(
            r.check(&vote("old", Tier::Regular, true, "one more"), T0).map(|x| x.rule),
            Some(Rule::IdentDayAgainst)
        );
        // 100 votes in all: 21 are used.
        for i in 0..79 {
            assert_eq!(r.check(&vote("old", Tier::Regular, false, "x"), T0), None, "up {i}");
        }
        assert_eq!(
            r.check(&vote("old", Tier::Regular, false, "x"), T0).map(|x| x.rule),
            Some(Rule::IdentDayVotes)
        );
        // A newcomer: 30 a day.
        for _ in 0..30 {
            assert_eq!(r.check(&vote("new", Tier::Newcomer, true, "x"), T0), None);
        }
        assert_eq!(
            r.check(&vote("new", Tier::Newcomer, false, "x"), T0).map(|x| x.rule),
            Some(Rule::IdentDayVotes)
        );
    }

    #[test]
    fn newcomers_behind_one_address_share_its_limits() {
        let r = risk(RiskMode::Enforce);
        // Three newcomers at full speed is what one address may bring in 10 minutes: 20.
        let mut passed = 0;
        for who in ["n1", "n2", "n3"] {
            for i in 0..10 {
                let v = format!("{who}-{i}");
                if r.check(&submit(who, Tier::Newcomer, "addr", &v, 1), T0).is_none() {
                    passed += 1;
                }
            }
        }
        assert_eq!(passed, 20);
        // A regular contributor behind the same address is not held up by them.
        assert_eq!(r.check(&submit("old", Tier::Regular, "addr", "v", 5), T0), None);
        // Another address is another count.
        assert_eq!(r.check(&submit("n4", Tier::Newcomer, "elsewhere", "v", 1), T0), None);

        // Ten different newcomers a day; the eleventh is turned away, the first ten are not.
        let r = risk(RiskMode::Enforce);
        for i in 0..10 {
            let (who, v) = (format!("k{i}"), format!("w{i}"));
            let at = T0 + (i as u64 / 5) * TEN_MIN_MS;
            assert_eq!(r.check(&submit(&who, Tier::Newcomer, "addr", &v, 1), at), None, "identity {i}");
        }
        let at = T0 + 3 * TEN_MIN_MS;
        assert_eq!(
            r.check(&submit("k10", Tier::Newcomer, "addr", "w10", 1), at).map(|x| x.rule),
            Some(Rule::AddrIdentities)
        );
        assert_eq!(r.check(&submit("k3", Tier::Newcomer, "addr", "w11", 1), at), None);
    }

    #[test]
    fn an_address_that_keeps_hitting_limits_is_watched_for_an_hour() {
        let r = risk(RiskMode::Enforce);
        for i in 0..10 {
            let v = format!("v{i}");
            assert_eq!(r.check(&submit("n", Tier::Newcomer, "addr", &v, 1), T0), None);
        }
        // 20 refusals in the window put the address on the watch list.
        for _ in 0..20 {
            assert!(r.check(&submit("n", Tier::Newcomer, "addr", "v", 1), T0).is_some());
        }
        assert_eq!(r.status(T0).addresses_watched, 1);
        // In the next window another newcomer behind it has half: 5 in 10 minutes.
        let at = T0 + TEN_MIN_MS;
        let mut passed = 0;
        for i in 0..10 {
            let v = format!("m{i}");
            if r.check(&submit("m", Tier::Newcomer, "addr", &v, 1), at).is_none() {
                passed += 1;
            }
        }
        assert_eq!(passed, 5);
        // A regular contributor behind it is not touched, and after the hour it is over.
        assert_eq!(r.check(&submit("old", Tier::Regular, "addr", "v", 20), at), None);
        assert_eq!(r.status(T0 + 3_600_001 + TEN_MIN_MS).addresses_watched, 0);
    }

    #[test]
    fn a_suspicious_identity_has_half_a_newcomers() {
        let r = risk(RiskMode::Enforce);
        let mut passed = 0;
        for i in 0..10 {
            let (v, a) = (format!("v{i}"), format!("a{i}"));
            if r.check(&submit("s", Tier::Suspicious, &a, &v, 1), T0).is_none() {
                passed += 1;
            }
        }
        assert_eq!(passed, 5);
    }

    #[test]
    fn one_video_takes_ten_newcomer_segments_a_day() {
        let r = risk(RiskMode::Enforce);
        for i in 0..10 {
            let (who, a) = (format!("n{i}"), format!("a{i}"));
            assert_eq!(r.check(&submit(&who, Tier::Newcomer, &a, "hot", 1), T0), None);
        }
        assert_eq!(
            r.check(&submit("n10", Tier::Newcomer, "a10", "hot", 1), T0).map(|x| x.rule),
            Some(Rule::VideoDay)
        );
        assert_eq!(r.check(&submit("old", Tier::Regular, "a", "hot", 1), T0), None);
        assert_eq!(r.check(&submit("n10", Tier::Newcomer, "a10", "other", 1), T0), None);
    }

    #[test]
    fn the_gate_lets_the_floor_through_and_follows_what_is_usual() {
        let cfg = RiskConfig::default();
        // No history: the floor.
        assert_eq!(line_for(&VecDeque::new(), &cfg), 100);
        // A quiet network (busiest windows 9): still the floor.
        let quiet: VecDeque<u32> = (0..1008).map(|i| if i % 100 == 0 { 9 } else { 2 }).collect();
        assert_eq!(line_for(&quiet, &cfg), 100);
        // A network whose busiest ordinary windows bring 130: three times that.
        let busy: VecDeque<u32> = (0..1008).map(|i| if i % 50 == 0 { 130 } else { 40 }).collect();
        assert_eq!(line_for(&busy, &cfg), 390);
        // One freak window in a week (fewer than 1 in 100) does not move the line.
        let mut freak = quiet.clone();
        freak[500] = 5000;
        assert_eq!(line_for(&freak, &cfg), 100);
        // Switched off.
        assert_eq!(line_for(&busy, &RiskConfig { surge_floor_per_10min: 0, ..cfg }), 0);
    }

    #[test]
    fn the_gate_holds_newcomers_as_a_whole_and_nobody_else() {
        let r = Risk::new(RiskConfig {
            mode: RiskMode::Enforce,
            surge_floor_per_10min: 30,
            ..RiskConfig::default()
        });
        // Many newcomers, each within their own limits, each from another address and video.
        let mut passed = 0;
        for i in 0..50 {
            let (who, a, v) = (format!("n{i}"), format!("a{i}"), format!("v{i}"));
            match r.check(&submit(&who, Tier::Newcomer, &a, &v, 1), T0) {
                None => passed += 1,
                Some(x) => assert_eq!(x.rule, Rule::SurgeGate),
            }
        }
        assert_eq!(passed, 30);
        assert_eq!(r.check(&submit("old", Tier::Regular, "a", "v", 20), T0), None);
        // The next window is open again, and the window that hit the line is no part of what
        // counts as usual.
        assert_eq!(r.check(&submit("n99", Tier::Newcomer, "a99", "v99", 1), T0 + TEN_MIN_MS), None);
        let st = r.status(T0 + TEN_MIN_MS);
        assert_eq!((st.surge_line_per_10min, st.surge_now, st.surge_windows_known), (30, 1, 0));
        // A quiet window is.
        assert_eq!(r.status(T0 + 3 * TEN_MIN_MS).surge_windows_known, 2);
    }

    #[test]
    fn a_key_of_a_unit_is_stopped_far_above_its_usual_volume_only() {
        let r = Risk::new(RiskConfig {
            mode: RiskMode::Enforce,
            trusted_submits_per_day: 100,
            ..RiskConfig::default()
        });
        for _ in 0..5 {
            assert_eq!(r.check(&submit("bot", Tier::Exempt, "a", "v", 20), T0), None);
        }
        assert_eq!(
            r.check(&submit("bot", Tier::Exempt, "a", "v", 1), T0).map(|x| x.rule),
            Some(Rule::TrustedCap)
        );
        for _ in 0..1000 {
            assert_eq!(r.check(&vote("bot", Tier::Exempt, true, "x"), T0), None);
        }
    }

    #[test]
    fn observing_refuses_nothing_and_counts_what_it_would_have() {
        let r = risk(RiskMode::Observe);
        for i in 0..25 {
            let v = format!("v{i}");
            assert_eq!(r.check(&submit("n", Tier::Newcomer, "addr", &v, 1), T0), None);
        }
        let st = r.status(T0);
        let get = |name: &str| st.rules.iter().find(|x| x.rule == name).map(|x| (x.refused, x.would_refuse));
        // The 11th to the 25th are over the identity's 10 minutes.
        assert_eq!(get("ident_10min"), Some((0, 15)));
        assert!(st.rules.iter().all(|x| x.refused == 0));

        // Off: nothing at all.
        let r = risk(RiskMode::Off);
        for i in 0..25 {
            let v = format!("v{i}");
            assert_eq!(r.check(&submit("n", Tier::Newcomer, "addr", &v, 1), T0), None);
        }
        let st = r.status(T0);
        assert!(st.rules.iter().all(|x| x.refused == 0 && x.would_refuse == 0));
        assert_eq!(st.identities_counted, 0);

        // The limits judged elsewhere follow the same switch.
        assert!(!risk(RiskMode::Off).refuses(Rule::StaleDate, "k"));
        assert!(!risk(RiskMode::Observe).refuses(Rule::StaleDate, "k"));
        assert!(risk(RiskMode::Enforce).refuses(Rule::StaleDate, "k"));
    }

    #[test]
    fn an_unpinned_peer_brings_so_many_records_of_unknown_authors_a_day() {
        let cfg = RiskConfig {
            sync_mode: RiskMode::Enforce,
            sync_new_records_per_peer_per_day: 3,
            sync_new_records_per_day: 5,
            ..RiskConfig::default()
        };
        let r = Risk::new(cfg.clone());
        // A page of five: three have room, two are left with the peer.
        assert_eq!(r.sync_room("p1", T0), Some(3));
        r.sync_stored("p1", 3, 2, T0);
        assert_eq!(r.sync_room("p1", T0), Some(0));
        assert!(r.sync_exhausted("p1", T0) && !r.sync_exhausted("p2", T0));
        // All unpinned peers together: five, so another peer has room for two.
        assert_eq!(r.sync_room("p2", T0), Some(2));
        r.sync_stored("p2", 2, 3, T0);
        assert!(r.sync_exhausted("p3", T0), "the day of all of them is used up");
        // What the node got from somebody else in the meantime is not on a peer's account.
        r.sync_stored("p3", 0, 0, T0);
        let st = r.status(T0);
        let get = |name: &str| st.rules.iter().find(|x| x.rule == name).map(|x| (x.refused, x.would_refuse));
        assert_eq!((get("sync_peer_day"), get("sync_day")), (Some((2, 0)), Some((3, 0))));
        assert_eq!(st.sync_taken_today, 5);
        // Tomorrow is another day.
        assert_eq!(r.sync_room("p1", T0 + DAY_MS), Some(3));
        r.sync_stored("p1", 1, 0, T0 + DAY_MS);
        assert_eq!(r.status(T0 + DAY_MS).sync_taken_today, 1);

        // Observing (the default): no limit applies, and what would have been left is counted.
        assert_eq!(RiskConfig::default().sync_mode, RiskMode::Observe);
        let r = Risk::new(RiskConfig { sync_mode: RiskMode::Observe, ..cfg.clone() });
        assert_eq!(r.sync_room("p1", T0), None);
        r.sync_stored("p1", 2, 0, T0);
        r.sync_stored("p1", 3, 0, T0);
        assert!(!r.sync_exhausted("p1", T0));
        let st = r.status(T0);
        assert_eq!(st.rules.iter().find(|x| x.rule == "sync_peer_day").map(|x| x.would_refuse), Some(2));
        assert_eq!(st.sync_taken_today, 5);
        // The switch of the door for clients is another one.
        let r = Risk::new(RiskConfig { mode: RiskMode::Enforce, sync_mode: RiskMode::Off, ..cfg });
        assert_eq!(r.sync_room("p1", T0), None);
        r.sync_stored("p1", 9, 0, T0);
        assert_eq!(r.status(T0).sync_taken_today, 0);
    }

    #[test]
    fn a_limit_of_zero_is_no_limit() {
        let r = Risk::new(RiskConfig {
            mode: RiskMode::Enforce,
            new_submits_per_10min: 0,
            new_submits_per_day: 0,
            addr_new_submits_per_10min: 0,
            addr_new_submits_per_day: 0,
            addr_new_identities_per_day: 0,
            video_new_submits_per_day: 0,
            surge_floor_per_10min: 0,
            ..RiskConfig::default()
        });
        for _ in 0..40 {
            assert_eq!(r.check(&submit("n", Tier::Newcomer, "a", "v", 20), T0), None);
        }
    }

    #[test]
    fn yesterday_is_forgotten() {
        let r = risk(RiskMode::Enforce);
        r.check(&submit("n", Tier::Newcomer, "a", "v", 1), T0);
        assert_eq!(r.status(T0).identities_counted, 1);
        r.prune(T0 + DAY_MS);
        assert_eq!(r.status(T0 + DAY_MS).identities_counted, 0);
    }

    #[test]
    fn standing_decides_the_tier_and_suspicion_comes_first() {
        let s = |standing, recent, recent_bad| Standing { standing, recent, recent_bad };
        assert_eq!(s(0, 0, 0).tier(), Tier::Newcomer);
        assert_eq!(s(4, 4, 0).tier(), Tier::Newcomer);
        assert_eq!(s(5, 5, 0).tier(), Tier::Regular);
        // Nine bad ones are too few to say anything, even if they are all there is.
        assert_eq!(s(0, 9, 9).tier(), Tier::Newcomer);
        assert_eq!(s(0, 10, 10).tier(), Tier::Suspicious);
        // Ten bad ones of fifty are not half.
        assert_eq!(s(40, 50, 10).tier(), Tier::Regular);
        assert_eq!(s(25, 50, 25).tier(), Tier::Suspicious);
    }

    #[test]
    fn the_config_reads_from_toml_and_keeps_defaults_for_what_is_left_out() {
        let cfg: RiskConfig = toml::from_str("mode = \"enforce\"\nnew_submits_per_day = 80\n").unwrap();
        assert_eq!(cfg.mode, RiskMode::Enforce);
        assert_eq!(cfg.new_submits_per_day, 80);
        assert_eq!(cfg.new_submits_per_10min, 10);
        assert_eq!(RiskConfig::default().mode, RiskMode::Observe);
        assert!(toml::from_str::<RiskConfig>("mode = \"loud\"").is_err());
    }
}
