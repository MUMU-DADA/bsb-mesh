use crate::config::Config;
use crate::crypto::{
    bsb_public_user_id, parse_hex_32, parse_hex_64, sha256_hex, verify_domain_batch, NodeKeyPair,
    DOMAIN_EVENT_V1, DOMAIN_STATS_ROLLUP_V1,
};
use crate::db::{stats::StatsPolicyFilter, DbHandle, IngestSource, LocalRollupDraft};
use crate::protocol::{
    now_unix_ms, unix_ms_to_cst_date, EventKind, EventOrigin, ProtocolError, SignedEvent,
    SignedStatsRollup,
};
use crate::trust::TrustSnapshot;
use anyhow::Result;
use dashmap::DashMap;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tracing::warn;
use url::Url;

const MAX_RATE_LIMIT_BUCKETS: usize = 100_000;
const RATE_LIMIT_STALE_SECS: u64 = 120;
const MAX_VIEW_BUFFER_ENTRIES: usize = 50_000;
const MAX_USER_HASH_CACHE: usize = 10_000;
const MAX_STATS_CACHE_ENTRIES: usize = 128;
const SURGE_STICKY_COOLDOWN_SECS: u64 = 30;

/// Bounded in-memory per-key token bucket for IP rate limiting (prevents OOM under random-IP floods).
pub struct RateLimiter {
    buckets: DashMap<String, (f64, Instant)>,
    last_gc_ms: AtomicU64,
}

/// Shared bucket for clients that arrive while the table is full: they are throttled together
/// instead of being locked out, and the table is never scanned more than once per second.
const RATE_LIMIT_OVERFLOW_KEY: &str = "\u{0}overflow";

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: DashMap::new(),
            last_gc_ms: AtomicU64::new(0),
        }
    }

    pub fn allow(&self, key: &str, max_per_min: u32) -> bool {
        self.allow_n(key, 1, max_per_min)
    }

    pub fn allow_n(&self, key: &str, cost: u32, max_per_min: u32) -> bool {
        if max_per_min == 0 {
            return true;
        }
        let cap = max_per_min as f64;
        // A single request can never cost more than a full bucket; otherwise a batch larger than
        // the per-minute limit could never be accepted at all.
        let cost_f = (cost.max(1) as f64).min(cap);
        let refill_per_sec = cap / 60.0;
        let now = Instant::now();

        let mut key = key;
        if !self.buckets.contains_key(key) && self.buckets.len() >= MAX_RATE_LIMIT_BUCKETS {
            let now_ms = now_unix_ms();
            let last = self.last_gc_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last) >= 1000
                && self
                    .last_gc_ms
                    .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                self.buckets
                    .retain(|_, (_, ts)| now.duration_since(*ts).as_secs() < RATE_LIMIT_STALE_SECS);
            }
            if self.buckets.len() >= MAX_RATE_LIMIT_BUCKETS {
                key = RATE_LIMIT_OVERFLOW_KEY;
            }
        }

        let mut entry = self.buckets.entry(key.to_string()).or_insert((cap, now));
        let elapsed = now.duration_since(entry.1).as_secs_f64();
        entry.0 = (entry.0 + elapsed * refill_per_sec).min(cap);
        entry.1 = now;
        if entry.0 >= cost_f {
            entry.0 -= cost_f;
            true
        } else {
            false
        }
    }
}

/// Atomic sliding-window + sticky-cooldown untrusted ingest monitor for Adaptive PoW surge defense.
/// Packs `(window_sec: u32, count: u32)` in a single `AtomicU64` (zero reset race) and holds surge
/// active for `SURGE_STICKY_COOLDOWN_SECS` once triggered so attackers cannot slip 50 events/sec past
/// second boundaries.
pub struct SurgeMonitor {
    packed_sec_count: AtomicU64,
    surge_until_sec: AtomicU64,
}

impl SurgeMonitor {
    pub fn new() -> Self {
        Self {
            packed_sec_count: AtomicU64::new(0),
            surge_until_sec: AtomicU64::new(0),
        }
    }

    pub fn record_and_check_surge(&self, threshold_per_sec: u32) -> bool {
        if threshold_per_sec == 0 {
            return false;
        }
        let now_sec = now_unix_ms() / 1000;
        let now_sec32 = now_sec as u32;

        let new_count = loop {
            let cur = self.packed_sec_count.load(Ordering::Relaxed);
            let cur_sec = (cur >> 32) as u32;
            let cur_cnt = cur as u32;
            let next_cnt = if cur_sec == now_sec32 {
                cur_cnt.saturating_add(1)
            } else {
                1
            };
            let next = ((now_sec32 as u64) << 32) | (next_cnt as u64);
            if self
                .packed_sec_count
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break next_cnt;
            }
        };

        if new_count > threshold_per_sec {
            let until = now_sec.saturating_add(SURGE_STICKY_COOLDOWN_SECS);
            self.surge_until_sec.fetch_max(until, Ordering::Relaxed);
            return true;
        }
        now_sec <= self.surge_until_sec.load(Ordering::Relaxed)
    }

    pub fn is_currently_surging(&self, threshold_per_sec: u32) -> bool {
        if threshold_per_sec == 0 {
            return false;
        }
        let now_sec = now_unix_ms() / 1000;
        if now_sec <= self.surge_until_sec.load(Ordering::Relaxed) {
            return true;
        }
        let cur = self.packed_sec_count.load(Ordering::Relaxed);
        let cur_sec = (cur >> 32) as u32;
        let cur_cnt = cur as u32;
        cur_sec == (now_sec as u32) && cur_cnt > threshold_per_sec
    }
}

/// Custom DNS resolver enforcing SSRF private-network blocking AFTER DNS resolution
/// (defeats DNS Rebinding and wildcard domains such as `127.0.0.1.nip.io`).
struct SafeDnsResolver {
    reject_private: bool,
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let reject_private = self.reject_private;
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), 0)).await?;
            let filtered: Vec<SocketAddr> = addrs
                .filter(|sa| !reject_private || !is_private_ip(sa.ip()))
                .collect();
            if filtered.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "resolved IP blocked by SSRF private-network policy",
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            let iter: Addrs = Box::new(filtered.into_iter());
            Ok(iter)
        })
    }
}

/// Lock-free atomic telemetry counters for Ingress/Egress security funnel and API traffic.
#[derive(Default)]
pub struct NodeMetrics {
    pub ingress_accepted: AtomicU64,
    pub ingress_duplicates: AtomicU64,
    pub ingress_rejected: AtomicU64,
    pub rejected_bad_sig: AtomicU64,
    pub rejected_bad_payload_or_hash: AtomicU64,
    pub rejected_low_pow: AtomicU64,
    pub rejected_banned_author: AtomicU64,
    pub rejected_future_skew: AtomicU64,
    pub rejected_quota: AtomicU64,
    pub rejected_bridge_policy: AtomicU64,
    pub bridge_rate_limited: AtomicU64,
    pub egress_pulls_served: AtomicU64,
    pub egress_rate_limited: AtomicU64,
    pub reconcile_queries_served: AtomicU64,
    pub announces_received: AtomicU64,
    pub bsb_queries_served: AtomicU64,
    // Distributed stats & CRDT rollup security funnel
    pub views_deduped_or_limited: AtomicU64,
    pub rollups_accepted: AtomicU64,
    pub rollups_duplicates: AtomicU64,
    pub rollups_rejected: AtomicU64,
    pub rollups_rejected_bad_sig: AtomicU64,
    pub rollups_rejected_bad_structure: AtomicU64,
    pub rollups_rejected_low_pow: AtomicU64,
    pub rollups_rejected_banned_node: AtomicU64,
    pub rollups_rejected_untrusted_policy: AtomicU64,
    pub rollups_rejected_cap_exceeded: AtomicU64,
    pub rollups_rejected_date_or_skew: AtomicU64,
    pub rollups_equivocations_detected: AtomicU64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TrustSourceRuntimeStatus {
    pub name: String,
    pub url: String,
    pub pubkey: String,
    pub weight: f64,
    pub rules_count: usize,
    pub list_updated_at: u64,
    pub last_fetch_ok_ms: u64,
    pub last_fetch_error: Option<String>,
    pub using_cached_snapshot: bool,
}

#[derive(Debug, Clone)]
pub struct PeerEntry {
    pub url: String,
    pub pinned: bool,
    pub fail_count: u32,
    pub bad_score: u32,
    pub last_ok_ms: u64,
    pub next_try_ms: u64,
    pub node_pubkey: Option<String>,
    pub genesis_hash: Option<String>,
    pub remote_event_count: u64,
    pub remote_latest_seq: u64,
    pub local_cursor_seq: u64,
    /// Cursor (`recv_seq` on the peer) up to which this peer's stats rollups were pulled.
    pub rollup_cursor_seq: u64,
    pub rtt_ms: Option<u64>,
    /// When `bad_score` was last raised; the score halves for every `BAD_SCORE_HALF_LIFE_MS` since.
    pub last_penalty_ms: u64,
    /// The peer is skipped by every sync loop until this time.
    pub quarantine_until_ms: u64,
    /// The peer imported a different genesis snapshot (only meaningful with `require_genesis_match`).
    pub genesis_mismatch: bool,
    /// Earliest time the rollup cursor may be rewound to 0 again for a full re-scan.
    pub rollup_rescan_after_ms: u64,
}

const BAD_SCORE_QUARANTINE: u32 = 10;
const BAD_SCORE_HALF_LIFE_MS: u64 = 600_000;
const QUARANTINE_MS: u64 = 1_800_000;

impl PeerEntry {
    fn new(url: String, pinned: bool) -> Self {
        Self {
            url,
            pinned,
            fail_count: 0,
            bad_score: 0,
            last_ok_ms: 0,
            next_try_ms: 0,
            node_pubkey: None,
            genesis_hash: None,
            remote_event_count: 0,
            remote_latest_seq: 0,
            local_cursor_seq: 0,
            rollup_cursor_seq: 0,
            rtt_ms: None,
            last_penalty_ms: 0,
            quarantine_until_ms: 0,
            genesis_mismatch: false,
            rollup_rescan_after_ms: 0,
        }
    }

    /// `bad_score` after decay: a peer that stops misbehaving is forgiven over time.
    pub fn effective_bad_score(&self, now_ms: u64) -> u32 {
        let halvings = now_ms.saturating_sub(self.last_penalty_ms) / BAD_SCORE_HALF_LIFE_MS;
        if halvings >= 32 {
            0
        } else {
            self.bad_score >> halvings
        }
    }

    pub fn is_quarantined(&self, now_ms: u64) -> bool {
        self.quarantine_until_ms > now_ms
    }

    pub fn health_state(&self) -> &'static str {
        let now = now_unix_ms();
        if self.is_quarantined(now) {
            "quarantined"
        } else if self.genesis_mismatch {
            "genesis_mismatch"
        } else if self.fail_count > 0 {
            "degraded"
        } else if self.last_ok_ms > 0 {
            "healthy"
        } else {
            "pending"
        }
    }
}

pub struct PeerRegistry {
    peers: RwLock<HashMap<String, PeerEntry>>,
    max_dynamic: usize,
    reject_private: bool,
    self_public_url: String,
}

impl PeerRegistry {
    pub fn new(cfg: &Config) -> Self {
        let mut map = HashMap::new();
        let self_url = normalize_peer_url(&cfg.node.public_url).unwrap_or_default();
        for raw in &cfg.federation.pinned_peers {
            if let Some(norm) = normalize_peer_url(raw) {
                if !norm.is_empty() && norm != self_url {
                    map.insert(norm.clone(), PeerEntry::new(norm, true));
                }
            }
        }
        Self {
            peers: RwLock::new(map),
            max_dynamic: cfg.federation.max_dynamic_peers,
            reject_private: cfg.federation.reject_private_peers,
            self_public_url: self_url,
        }
    }

    pub fn add_discovered(&self, raw_url: &str) -> bool {
        let Some(norm) = normalize_peer_url(raw_url) else {
            return false;
        };
        if norm.is_empty() || norm == self.self_public_url {
            return false;
        }
        if !is_allowed_peer_url(&norm, self.reject_private) {
            return false;
        }
        let mut guard = self.peers.write().unwrap();
        if guard.contains_key(&norm) {
            return false;
        }
        let dyn_count = guard.values().filter(|p| !p.pinned).count();
        if dyn_count >= self.max_dynamic {
            // Evict worst-scoring non-pinned peer if it is unhealthy
            let now = now_unix_ms();
            if let Some(worst_key) = guard
                .values()
                .filter(|p| {
                    !p.pinned
                        && (p.effective_bad_score(now) > 0 || p.fail_count >= 3 || p.genesis_mismatch)
                })
                .max_by_key(|p| (p.genesis_mismatch, p.effective_bad_score(now), p.fail_count))
                .map(|p| p.url.clone())
            {
                guard.remove(&worst_key);
            } else {
                return false;
            }
        }
        guard.insert(norm.clone(), PeerEntry::new(norm, false));
        true
    }

    pub fn list_active_due(&self, now_ms: u64) -> Vec<PeerEntry> {
        let guard = self.peers.read().unwrap();
        guard
            .values()
            .filter(|p| !p.is_quarantined(now_ms) && p.next_try_ms <= now_ms)
            .cloned()
            .collect()
    }

    pub fn list_all(&self) -> Vec<PeerEntry> {
        self.peers.read().unwrap().values().cloned().collect()
    }

    pub fn healthy_urls(&self, limit: usize) -> Vec<String> {
        let now = now_unix_ms();
        let guard = self.peers.read().unwrap();
        let mut list: Vec<&PeerEntry> = guard
            .values()
            .filter(|p| {
                p.effective_bad_score(now) < 5 && p.fail_count < 3 && !p.genesis_mismatch
            })
            .collect();
        list.sort_by(|a, b| b.pinned.cmp(&a.pinned).then(b.last_ok_ms.cmp(&a.last_ok_ms)));
        list.into_iter().take(limit).map(|p| p.url.clone()).collect()
    }

    pub fn mark_ok(&self, url: &str) {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            p.fail_count = 0;
            p.last_ok_ms = now_unix_ms();
            p.next_try_ms = 0;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_handshake_telemetry(
        &self,
        url: &str,
        node_pubkey: String,
        genesis_hash: String,
        remote_event_count: u64,
        remote_latest_seq: u64,
        local_cursor_seq: u64,
        rtt_ms: u64,
    ) {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            p.fail_count = 0;
            p.last_ok_ms = now_unix_ms();
            p.next_try_ms = 0;
            p.node_pubkey = Some(node_pubkey);
            p.genesis_hash = Some(genesis_hash);
            p.remote_event_count = remote_event_count;
            p.remote_latest_seq = remote_latest_seq;
            p.local_cursor_seq = local_cursor_seq;
            p.rtt_ms = Some(rtt_ms);
        }
    }

    pub fn mark_fail(&self, url: &str) -> u32 {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            p.fail_count = p.fail_count.saturating_add(1);
            // Exponential backoff: 5s * 2^(min(fail, 6)) capped at ~5m
            let shift = p.fail_count.min(6);
            let backoff_ms = 5_000u64 << shift;
            p.next_try_ms = now_unix_ms().saturating_add(backoff_ms);
            return p.fail_count;
        }
        0
    }

    /// Raise a peer's `bad_score`. Only call this for behaviour the peer itself is provably
    /// responsible for (it relayed data whose hash or signature does not verify, or broke the wire
    /// format), never for data this node merely chose not to accept.
    pub fn penalize(&self, url: &str, penalty: u32) -> u32 {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            let now = now_unix_ms();
            p.bad_score = p.effective_bad_score(now).saturating_add(penalty);
            p.last_penalty_ms = now;
            if p.bad_score >= BAD_SCORE_QUARANTINE {
                p.quarantine_until_ms = now.saturating_add(QUARANTINE_MS);
            }
            return p.bad_score;
        }
        0
    }

    pub fn current_bad_score(&self, url: &str) -> u32 {
        let now = now_unix_ms();
        self.peers
            .read()
            .unwrap()
            .get(url)
            .map(|p| p.effective_bad_score(now))
            .unwrap_or(0)
    }

    pub fn set_genesis_mismatch(&self, url: &str, mismatch: bool) {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            p.genesis_mismatch = mismatch;
        }
    }

    pub fn rollup_cursor(&self, url: &str) -> u64 {
        self.peers
            .read()
            .unwrap()
            .get(url)
            .map(|p| p.rollup_cursor_seq)
            .unwrap_or(0)
    }

    pub fn set_rollup_cursor(&self, url: &str, seq: u64) {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            p.rollup_cursor_seq = seq;
        }
    }

    /// Rewind a peer's rollup cursor to the beginning, at most once per `min_gap_ms`.
    /// Returns whether the rewind happened.
    pub fn rewind_rollup_cursor(&self, url: &str, min_gap_ms: u64) -> bool {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            let now = now_unix_ms();
            if now >= p.rollup_rescan_after_ms {
                p.rollup_cursor_seq = 0;
                p.rollup_rescan_after_ms = now.saturating_add(min_gap_ms);
                return true;
            }
        }
        false
    }
}

/// Strictly normalize peer URL to `scheme://host[:port]` (strips path, query, fragment, userinfo)
/// so a single malicious host cannot eclipse `max_dynamic_peers` with `/1`, `/2`, ... paths.
pub fn normalize_peer_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let u = Url::parse(trimmed).ok()?;
    let scheme = u.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    if !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    let host = u.host_str()?.to_ascii_lowercase();
    match u.port() {
        Some(port) => Some(format!("{scheme}://{host}:{port}")),
        None => Some(format!("{scheme}://{host}")),
    }
}

/// SSRF defense: block loopback, RFC1918 private, link-local / cloud metadata, and CGNAT hosts.
pub fn is_allowed_peer_url(raw: &str, reject_private: bool) -> bool {
    let Ok(u) = Url::parse(raw) else {
        return false;
    };
    if u.scheme() != "http" && u.scheme() != "https" {
        return false;
    }
    if !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    if !reject_private {
        return true;
    }
    if u.scheme() != "https" {
        return false;
    }
    let Some(host) = u.host() else {
        return false;
    };
    match host {
        url::Host::Domain(d) => {
            let dl = d.to_ascii_lowercase();
            !(dl == "localhost"
                || dl.ends_with(".localhost")
                || dl.ends_with(".local")
                || dl.ends_with(".internal"))
        }
        url::Host::Ipv4(ip) => !is_private_ip(IpAddr::V4(ip)),
        url::Host::Ipv6(ip) => !is_private_ip(IpAddr::V6(ip)),
    }
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0 // 0.0.0.0/8 "this network"
                || o[0] >= 240 // 240.0.0.0/4 reserved
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmarking
        }
        IpAddr::V6(v6) => {
            // Defeat IPv4-mapped IPv6 bypasses like `[::ffff:127.0.0.1]` or `[::ffff:169.254.169.254]`
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96 embeds an IPv4 address
            if s[0] == 0x64 && s[1] == 0xff9b && s[2..6].iter().all(|&x| x == 0) {
                let v4 = std::net::Ipv4Addr::new(
                    (s[6] >> 8) as u8,
                    s[6] as u8,
                    (s[7] >> 8) as u8,
                    s[7] as u8,
                );
                return is_private_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
                || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

#[derive(Debug, Default)]
pub struct BatchVerifyStats {
    pub accepted: usize,
    pub duplicates: usize,
    /// `invalid + declined` (kept for API responses).
    pub rejected: usize,
    /// Events whose hash or signature does not verify. Whoever relayed them is at fault.
    pub invalid: usize,
    /// Well-formed events this node chose not to store under its own policy (ban, quota,
    /// proof-of-work level, clock window, bridge policy, unsupported payload). Says nothing about
    /// the peer that relayed them.
    pub declined: usize,
    pub new_event_ids: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Default)]
pub struct RollupVerifyStats {
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: usize,
    /// Rollups whose hash or signature does not verify (the relaying peer is at fault).
    pub invalid: usize,
    pub equivocations: usize,
    pub errors: Vec<String>,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub node_kp: Arc<NodeKeyPair>,
    pub bridge_kp: Arc<NodeKeyPair>,
    pub db: DbHandle,
    pub http: reqwest::Client,
    pub started_at: Instant,
    pub bridge_submit_limiter: Arc<RateLimiter>,
    pub bridge_vote_limiter: Arc<RateLimiter>,
    pub fed_egress_limiter: Arc<RateLimiter>,
    pub fed_announce_limiter: Arc<RateLimiter>,
    pub view_rate_limiter: Arc<RateLimiter>,
    pub announce_pull_sem: Arc<Semaphore>,
    pub bridge_pow_sem: Arc<Semaphore>,
    pub view_dedup: Arc<DashMap<String, Instant>>,
    pub stats_cache: Arc<DashMap<String, (u64, Instant, Vec<u8>)>>,
    pub stats_singleflight: Arc<DashMap<String, Arc<AsyncMutex<()>>>>,
    pub user_hash_cache: Arc<DashMap<String, String>>,
    pub flush_lock: Arc<AsyncMutex<()>>,
    pub surge_monitor: Arc<SurgeMonitor>,
    /// Keyed by `(stat_date_cst, segment_uuid)` to eliminate CST midnight drift!
    pub view_buffer: Arc<DashMap<(String, String), u64>>,
    pub peers: Arc<PeerRegistry>,
    pub status_requests: Arc<AtomicU64>,
    pub metrics: Arc<NodeMetrics>,
    pub trust_source_status: Arc<DashMap<String, TrustSourceRuntimeStatus>>,
    /// Bounds how many expensive whole-table statistics queries run at once, so they can never
    /// occupy every read connection that `/api/skipSegments` needs.
    pub heavy_read_sem: Arc<Semaphore>,
    /// When each day's rollup was last signed (spacing out signing and publishing).
    pub last_rollup_signed: Arc<DashMap<String, Instant>>,
    /// `(client ip, segment)` -> legacy user that voted from there (mainline: one user per IP per segment).
    pub vote_ip_guard: Arc<DashMap<String, (String, Instant)>>,
}

impl AppState {
    pub fn build(cfg: Config) -> Result<Self> {
        let node_kp = NodeKeyPair::load_or_create(&cfg.node.node_key_path)?;
        let bridge_kp = NodeKeyPair::load_or_create(&cfg.node.bridge_key_path)?;
        let db = DbHandle::open(&cfg, node_kp.pubkey_hex(), bridge_kp.pubkey_hex())?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(4))
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(SafeDnsResolver {
                reject_private: cfg.federation.reject_private_peers,
            }))
            .user_agent(format!("bsb-mesh/{}", env!("CARGO_PKG_VERSION")))
            .build()?;
        let peers = Arc::new(PeerRegistry::new(&cfg));
        let trust_source_status = Arc::new(DashMap::new());
        for src in &cfg.trust_sources {
            trust_source_status.insert(
                src.name.clone(),
                TrustSourceRuntimeStatus {
                    name: src.name.clone(),
                    url: src.url.clone(),
                    pubkey: src.pubkey.clone(),
                    weight: src.weight,
                    rules_count: 0,
                    list_updated_at: 0,
                    last_fetch_ok_ms: 0,
                    last_fetch_error: None,
                    using_cached_snapshot: false,
                },
            );
        }
        let bridge_pow_concurrency = cfg.legacy_bridge.max_pow_concurrency.max(1);

        Ok(Self {
            config: Arc::new(cfg),
            node_kp: Arc::new(node_kp),
            bridge_kp: Arc::new(bridge_kp),
            db,
            http,
            started_at: Instant::now(),
            bridge_submit_limiter: Arc::new(RateLimiter::new()),
            bridge_vote_limiter: Arc::new(RateLimiter::new()),
            fed_egress_limiter: Arc::new(RateLimiter::new()),
            fed_announce_limiter: Arc::new(RateLimiter::new()),
            view_rate_limiter: Arc::new(RateLimiter::new()),
            announce_pull_sem: Arc::new(Semaphore::new(8)),
            bridge_pow_sem: Arc::new(Semaphore::new(bridge_pow_concurrency)),
            view_dedup: Arc::new(DashMap::new()),
            stats_cache: Arc::new(DashMap::new()),
            stats_singleflight: Arc::new(DashMap::new()),
            user_hash_cache: Arc::new(DashMap::new()),
            flush_lock: Arc::new(AsyncMutex::new(())),
            surge_monitor: Arc::new(SurgeMonitor::new()),
            view_buffer: Arc::new(DashMap::new()),
            peers,
            status_requests: Arc::new(AtomicU64::new(0)),
            metrics: Arc::new(NodeMetrics::default()),
            trust_source_status,
            heavy_read_sem: Arc::new(Semaphore::new(2)),
            last_rollup_signed: Arc::new(DashMap::new()),
            vote_ip_guard: Arc::new(DashMap::new()),
        })
    }

    /// Proof-of-work this node asks of `author` for `kind`, before any surge uplift.
    pub fn base_pow_bits(&self, trust: &TrustSnapshot, kind: EventKind, author: &str) -> u32 {
        if trust.is_trusted(author) || author == self.node_kp.pubkey_hex() {
            return 0;
        }
        match kind {
            EventKind::SegmentSubmit | EventKind::SegmentCidMigrate | EventKind::TrustAttest => {
                self.config.pow.submit_bits
            }
            EventKind::SegmentVote => self.config.pow.vote_bits,
        }
    }

    /// Proof-of-work the local bridge must mine so its events are accepted by other nodes.
    pub fn bridge_pow_bits(&self, kind: EventKind) -> u32 {
        let trust = self.db.current_trust();
        self.base_pow_bits(&trust, kind, &self.bridge_kp.pubkey_hex())
    }

    /// Ingress funnel for signed events.
    ///
    /// 1. In-memory `event_id` dedup.
    /// 2. Envelope: an unknown protocol version or an oversized event is *declined*; an `event_id`
    ///    that is not the hash of the envelope is *invalid*.
    /// 3. Clock window, local ban list, bridge policy, payload rules: *declined*.
    /// 4. Proof-of-work, with the surge uplift only for `DirectPost`: *declined*.
    /// 5. Ed25519 signature: *invalid*.
    /// 6. Daily quota (only `DirectPost`, inside the writer): *declined*.
    ///
    /// "Invalid" is something every honest node agrees on, so relaying it is a fault of the peer.
    /// "Declined" depends on this node's own configuration, clock and history and therefore never
    /// counts against anyone.
    pub async fn verify_and_ingest_batch(
        &self,
        events: Vec<SignedEvent>,
        source: IngestSource,
    ) -> Result<BatchVerifyStats> {
        let mut stats = BatchVerifyStats::default();
        if events.is_empty() {
            return Ok(stats);
        }

        let trust = self.db.current_trust();
        let now_ms = now_unix_ms();
        let max_skew_ms = self.config.pow.max_future_skew_secs * 1000;
        let accept_remote_bridges = self.config.legacy_bridge.accept_remote_bridges;
        let node_pk = self.node_kp.pubkey_hex();
        let bridge_pk = self.bridge_kp.pubkey_hex();

        let mut candidates: Vec<(SignedEvent, [u8; 32], [u8; 32], [u8; 64])> = Vec::new();
        let mut seen_in_batch: HashSet<String> = HashSet::new();

        macro_rules! decline {
            ($metric:ident, $msg:expr) => {{
                stats.declined += 1;
                self.metrics.ingress_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics.$metric.fetch_add(1, Ordering::Relaxed);
                stats.errors.push($msg);
                continue;
            }};
        }
        macro_rules! invalid {
            ($metric:ident, $msg:expr) => {{
                stats.invalid += 1;
                self.metrics.ingress_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics.$metric.fetch_add(1, Ordering::Relaxed);
                stats.errors.push($msg);
                continue;
            }};
        }

        for ev in events {
            // Layer 1: O(1) dedup
            if self.db.has_event(&ev.event_id) || !seen_in_batch.insert(ev.event_id.clone()) {
                stats.duplicates += 1;
                self.metrics.ingress_duplicates.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // Layer 2: is the envelope what it claims to be? Checked before any local policy, so a
            // forged event can never hide behind "declined" (e.g. by also carrying a future date).
            if ev.v != crate::protocol::PROTOCOL_VERSION {
                // A newer envelope format cannot be judged by this node.
                decline!(
                    rejected_bad_payload_or_hash,
                    format!("{}: unsupported protocol version {}", ev.event_id, ev.v)
                );
            }
            let hash32 = match ev.verify_event_id() {
                Ok(h) => h,
                Err(e @ ProtocolError::EventTooLarge { .. }) => {
                    decline!(rejected_bad_payload_or_hash, format!("{}: {e}", ev.event_id));
                }
                Err(e) => {
                    invalid!(rejected_bad_payload_or_hash, format!("{}: {e}", ev.event_id));
                }
            };
            // Layer 3: clock window, ban list, bridge policy, payload rules (all local judgement)
            if let Err(e) = ev.check_future_skew(now_ms, max_skew_ms) {
                decline!(rejected_future_skew, format!("{}: {e}", ev.event_id));
            }
            if trust.is_banned(&ev.author) {
                decline!(rejected_banned_author, format!("{}: author banned", ev.event_id));
            }
            if source != IngestSource::Local
                && ev.origin == EventOrigin::Bridge
                && !accept_remote_bridges
            {
                decline!(
                    rejected_bridge_policy,
                    format!("{}: remote bridge events disabled", ev.event_id)
                );
            }
            if let Err(e) = ev.parse_and_validate_payload() {
                decline!(rejected_bad_payload_or_hash, format!("{}: {e}", ev.event_id));
            }

            // Layer 4: proof-of-work. The base level applies to everything; the surge uplift is an
            // admission control for direct posts only and is driven only by events that already
            // paid the base level (unsigned junk cannot switch it on).
            let exempt = trust.is_trusted(&ev.author)
                || ev.author == node_pk
                || (source == IngestSource::Local && ev.author == bridge_pk);
            if !exempt {
                let base = self.base_pow_bits(&trust, ev.kind, &ev.author);
                if let Err(e) = ev.check_pow(&hash32, base) {
                    decline!(rejected_low_pow, format!("{}: {e}", ev.event_id));
                }
                if base > 0
                    && source == IngestSource::DirectPost
                    && self
                        .surge_monitor
                        .record_and_check_surge(self.config.pow.adaptive_surge_per_sec)
                {
                    if let Err(e) = ev.check_pow(&hash32, base.saturating_add(4)) {
                        decline!(rejected_low_pow, format!("{}: {e} (surge)", ev.event_id));
                    }
                }
            }

            let (Ok(pk32), Ok(sig64)) = (parse_hex_32(&ev.author), parse_hex_64(&ev.sig)) else {
                invalid!(rejected_bad_sig, format!("{}: malformed key or signature", ev.event_id));
            };
            candidates.push((ev, pk32, hash32, sig64));
        }
        stats.rejected = stats.invalid + stats.declined;

        if candidates.is_empty() {
            return Ok(stats);
        }

        // Layer 5: Ed25519 verification (whole batch first, per item if anything fails)
        let batch_tuples: Vec<([u8; 32], [u8; 32], [u8; 64])> = candidates
            .iter()
            .map(|(_, pk, h, sig)| (*pk, *h, *sig))
            .collect();

        let valid_events: Vec<SignedEvent> =
            if verify_domain_batch(DOMAIN_EVENT_V1, &batch_tuples).is_ok() {
                candidates.into_iter().map(|(ev, _, _, _)| ev).collect()
            } else {
                let mut good = Vec::new();
                for (ev, _, h, _) in candidates {
                    if ev.verify_signature(&h).is_ok() {
                        good.push(ev);
                    } else {
                        stats.invalid += 1;
                        self.metrics.ingress_rejected.fetch_add(1, Ordering::Relaxed);
                        self.metrics.rejected_bad_sig.fetch_add(1, Ordering::Relaxed);
                        stats
                            .errors
                            .push(format!("{}: invalid ed25519 signature", ev.event_id));
                    }
                }
                good
            };
        stats.rejected = stats.invalid + stats.declined;

        if valid_events.is_empty() {
            return Ok(stats);
        }

        let outcome = self.db.ingest_events(valid_events, source).await?;
        stats.accepted = outcome.inserted;
        stats.duplicates += outcome.duplicates;
        stats.declined += outcome.quota_rejected;
        stats.rejected = stats.invalid + stats.declined;
        stats.errors.extend(outcome.quota_errors);
        self.metrics
            .ingress_accepted
            .fetch_add(outcome.inserted as u64, Ordering::Relaxed);
        self.metrics
            .ingress_duplicates
            .fetch_add(outcome.duplicates as u64, Ordering::Relaxed);
        if outcome.quota_rejected > 0 {
            self.metrics
                .ingress_rejected
                .fetch_add(outcome.quota_rejected as u64, Ordering::Relaxed);
            self.metrics
                .rejected_quota
                .fetch_add(outcome.quota_rejected as u64, Ordering::Relaxed);
        }
        stats.new_event_ids = outcome.new_event_ids;

        // Trigger asynchronous lightweight announce to peers when new local/received events arrive
        if !stats.new_event_ids.is_empty() && self.config.federation.enabled {
            let st = self.clone();
            let ids = stats.new_event_ids.clone();
            let seq = outcome.latest_seq;
            tokio::spawn(async move {
                crate::federation::broadcast_announce(&st, seq, ids).await;
            });
        }

        Ok(stats)
    }

    /// Cached 5,000-round BSB mainline `getHash(private_user_id, 5000)` matching `database.zip` & extension.
    pub fn cached_public_user_id(&self, private_user_id: &str) -> String {
        let key = sha256_hex(private_user_id.as_bytes());
        if let Some(cached) = self.user_hash_cache.get(&key) {
            return cached.value().clone();
        }
        let pub_id = bsb_public_user_id(private_user_id);
        if self.user_hash_cache.len() >= MAX_USER_HASH_CACHE {
            // Drop half the cache cleanly without unbounded growth
            let to_remove: Vec<String> = self
                .user_hash_cache
                .iter()
                .take(MAX_USER_HASH_CACHE / 2)
                .map(|e| e.key().clone())
                .collect();
            for k in to_remove {
                self.user_hash_cache.remove(&k);
            }
        }
        self.user_hash_cache.insert(key, pub_id.clone());
        pub_id
    }

    /// Singleflight + epoch-invalidated + TTL-bounded JSON cache helper (eliminates 480k-row cache stampedes).
    pub async fn get_or_compute_cached_json<F, Fut>(
        &self,
        cache_key: &str,
        ttl_secs: u64,
        allow_cache: bool,
        compute: F,
    ) -> Result<Vec<u8>>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Vec<u8>>> + Send + 'static,
    {
        if !allow_cache {
            return self.run_heavy(compute()).await;
        }
        let epoch = self.db.stats_epoch.load(Ordering::Relaxed);
        if let Some(entry) = self.stats_cache.get(cache_key) {
            let (ce, cat, bytes) = entry.value();
            if *ce == epoch && cat.elapsed().as_secs() < ttl_secs {
                return Ok(bytes.clone());
            }
        }

        // Singleflight mutex per cache_key so concurrent misses compute only ONCE
        let lock = self
            .stats_singleflight
            .entry(cache_key.to_string())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone();
        let _sf_guard = lock.lock().await;

        // Re-check cache after acquiring singleflight lock
        let epoch2 = self.db.stats_epoch.load(Ordering::Relaxed);
        if let Some(entry) = self.stats_cache.get(cache_key) {
            let (ce, cat, bytes) = entry.value();
            if *ce == epoch2 && cat.elapsed().as_secs() < ttl_secs {
                return Ok(bytes.clone());
            }
        }

        let bytes = self.run_heavy(compute()).await?;
        let now = Instant::now();
        if self.stats_cache.len() >= MAX_STATS_CACHE_ENTRIES {
            self.stats_cache
                .retain(|_, (_, cat, _)| now.duration_since(*cat).as_secs() < ttl_secs);
            if self.stats_cache.len() >= MAX_STATS_CACHE_ENTRIES {
                if let Some(oldest) = self
                    .stats_cache
                    .iter()
                    .min_by_key(|e| e.value().1)
                    .map(|e| e.key().clone())
                {
                    self.stats_cache.remove(&oldest);
                }
            }
        }
        self.stats_cache
            .insert(cache_key.to_string(), (epoch2, now, bytes.clone()));
        if self.stats_singleflight.len() > MAX_STATS_CACHE_ENTRIES * 2 {
            self.stats_singleflight.retain(|k, _| self.stats_cache.contains_key(k));
        }
        Ok(bytes)
    }

    /// Run a whole-table statistics computation under `heavy_read_sem` (at most two at a time).
    /// The permit belongs to a spawned task, not to the request: when the requester goes away the
    /// query still runs to its end, and it keeps counting against the limit until it has.
    async fn run_heavy<Fut>(&self, fut: Fut) -> Result<Vec<u8>>
    where
        Fut: std::future::Future<Output = Result<Vec<u8>>> + Send + 'static,
    {
        let permit = self.heavy_read_sem.clone().acquire_owned().await?;
        tokio::spawn(async move {
            let _permit = permit;
            fut.await
        })
        .await
        .map_err(|e| anyhow::anyhow!("statistics task failed: {e}"))?
    }

    pub fn stats_policy(&self) -> StatsPolicyFilter {
        StatsPolicyFilter::new(
            self.node_kp.pubkey_hex(),
            &self.config.stats,
            self.db.current_trust(),
        )
    }

    /// Record a local skip view with anti-spam protections:
    /// 1. Verify `uuid` exists in known segments set (blocks garbage UUID pollution at O(1))
    /// 2. Per-IP token-bucket rate limit (`max_views_per_ip_per_min`)
    /// 3. `(ip, uuid)` deduplication cooldown window (`view_dedup_window_secs`)
    /// 4. Keyed by `(today_cst, uuid)` to prevent CST midnight drift + bounded `view_buffer`
    pub fn record_view(&self, client_ip: &str, uuid: &str) -> bool {
        if !self.config.stats.enabled || uuid.is_empty() || uuid.len() > 128 {
            return false;
        }
        if !self.db.has_segment(uuid) {
            self.metrics
                .views_deduped_or_limited
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if !self
            .view_rate_limiter
            .allow(client_ip, self.config.stats.max_views_per_ip_per_min)
        {
            self.metrics
                .views_deduped_or_limited
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let dedup_secs = self.config.stats.view_dedup_window_secs;
        if dedup_secs > 0 {
            let dedup_key = format!("{client_ip}:{uuid}");
            let now = Instant::now();
            if let Some(prev) = self.view_dedup.get(&dedup_key) {
                if now.duration_since(*prev).as_secs() < dedup_secs {
                    self.metrics
                        .views_deduped_or_limited
                        .fetch_add(1, Ordering::Relaxed);
                    return false;
                }
            }
            // Hard bound: stale entries are pruned by every view flush; if the table is still full
            // the ping is dropped rather than scanning 200k entries on each request.
            if self.view_dedup.len() >= 200_000 {
                self.metrics
                    .views_deduped_or_limited
                    .fetch_add(1, Ordering::Relaxed);
                return false;
            }
            self.view_dedup.insert(dedup_key, now);
        }
        let today_cst = unix_ms_to_cst_date(now_unix_ms());
        let buf_key = (today_cst, uuid.to_string());
        if !self.view_buffer.contains_key(&buf_key)
            && self.view_buffer.len() >= MAX_VIEW_BUFFER_ENTRIES
        {
            self.metrics
                .views_deduped_or_limited
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
        *self.view_buffer.entry(buf_key).or_insert(0) += 1;
        true
    }

    async fn sign_and_store_local_drafts(&self, drafts: Vec<LocalRollupDraft>) {
        let pow_bits = self.config.stats.untrusted_rollup_pow_bits;
        for draft in drafts {
            let kp = self.node_kp.clone();
            let now = now_unix_ms();
            let stat_date = draft.stat_date;
            let rev = draft.rev;
            let entries = draft.entries;
            let signed = tokio::task::spawn_blocking(move || {
                SignedStatsRollup::build_and_sign(&kp, stat_date, rev, now, entries, pow_bits)
            })
            .await;

            match signed {
                Ok(Ok(rollup)) => {
                    let date = rollup.stat_date.clone();
                    if let Err(e) = self.db.store_local_rollup(rollup).await {
                        warn!("failed storing signed local stats rollup: {e}");
                    } else {
                        if self.last_rollup_signed.len() > 400 {
                            self.last_rollup_signed.clear();
                        }
                        self.last_rollup_signed.insert(date, Instant::now());
                    }
                }
                Ok(Err(e)) => warn!("failed signing local stats rollup: {e}"),
                Err(e) => warn!("local stats rollup signing task panicked: {e}"),
            }
        }
    }

    /// Startup crash recovery: sign any local `daily_skip_counters` dates newer than stored `stats_rollups`.
    pub async fn recover_unsigned_local_rollups(&self) {
        let _guard = self.flush_lock.lock().await;
        let max_entries = self.config.stats.max_entries_per_rollup.max(1);
        match self.db.recover_unsigned_local_drafts(max_entries).await {
            Ok(drafts) if !drafts.is_empty() => {
                self.sign_and_store_local_drafts(drafts).await;
            }
            Ok(_) => {}
            Err(e) => warn!("failed recovering unsigned local stats rollups: {e}"),
        }
    }

    /// Flush buffered skip counts and sign a fresh rollup for every touched day right away
    /// (shutdown, tests, operator tools).
    pub async fn flush_view_buffer(&self) {
        self.flush_view_buffer_inner(true).await;
    }

    /// Periodic flush: counters always reach the local database, but a day's rollup is re-signed
    /// at most every `stats.rollup_sign_interval_secs`, so peers are not sent a full new rollup on
    /// every flush. `recover_unsigned_local_rollups` picks up whatever was left unsigned.
    pub async fn flush_view_buffer_periodic(&self) {
        self.flush_view_buffer_inner(false).await;
    }

    /// Serialized flush of buffered local skip counts into `daily_skip_counters` and monotonic
    /// `SignedStatsRollup` signing (prevents concurrent flush races and CST midnight drift).
    async fn flush_view_buffer_inner(&self, sign_now: bool) {
        let _guard = self.flush_lock.lock().await;

        // Prune stale per-IP vote guards (one hour is the guard's lifetime).
        if !self.vote_ip_guard.is_empty() {
            let now = Instant::now();
            self.vote_ip_guard
                .retain(|_, (_, ts)| now.duration_since(*ts).as_secs() < 3600);
        }

        // Prune stale dedup entries periodically
        let dedup_secs = self.config.stats.view_dedup_window_secs;
        if dedup_secs > 0 && !self.view_dedup.is_empty() {
            let now = Instant::now();
            self.view_dedup
                .retain(|_, ts| now.duration_since(*ts).as_secs() < dedup_secs);
        }

        let keys: Vec<(String, String)> = self.view_buffer.iter().map(|e| e.key().clone()).collect();
        let mut drained = Vec::new();
        for k in keys {
            if let Some(((stat_date, id), count)) = self.view_buffer.remove(&k) {
                if count > 0 {
                    drained.push((stat_date, id, count));
                }
            }
        }
        if drained.is_empty() {
            return;
        }
        let max_entries = self.config.stats.max_entries_per_rollup.max(1);
        let drafts = match self.db.flush_views(drained, max_entries).await {
            Ok(d) => d,
            Err(e) => {
                warn!("failed flushing async view counts: {e}");
                return;
            }
        };
        let min_gap = Duration::from_secs(self.config.stats.rollup_sign_interval_secs);
        let due: Vec<LocalRollupDraft> = drafts
            .into_iter()
            .filter(|d| {
                sign_now
                    || self
                        .last_rollup_signed
                        .get(&d.stat_date)
                        .map(|t| t.elapsed() >= min_gap)
                        .unwrap_or(true)
            })
            .collect();
        if !due.is_empty() {
            self.sign_and_store_local_drafts(due).await;
        }
    }

    /// 6-layer Byzantine-resistant Security Funnel for incoming `SignedStatsRollup`s:
    /// 1. Banned reporting node check (Web-of-Trust)
    /// 2. Optional `trusted_nodes_only` policy check (100% Sybil-proof mode)
    /// 3. Future timestamp skew + CST date window guard
    /// 4. Strict canonical entry sorting/uniqueness + JCS SHA-256 verification
    /// 5. Per-segment/day & per-node/day inflation caps + Rollup PoW for untrusted nodes
    /// 6. Batch Ed25519 signature verification (`DOMAIN_STATS_ROLLUP_V1`)
    pub async fn verify_and_merge_rollups(
        &self,
        rollups: Vec<SignedStatsRollup>,
    ) -> Result<RollupVerifyStats> {
        let mut stats = RollupVerifyStats::default();
        if rollups.is_empty() {
            return Ok(stats);
        }

        let trust = self.db.current_trust();
        let self_pk = self.node_kp.pubkey_hex();
        let now_ms = now_unix_ms();
        let max_skew_ms = self.config.pow.max_future_skew_secs * 1000;
        let scfg = &self.config.stats;

        let mut candidates: Vec<(SignedStatsRollup, [u8; 32], [u8; 32], [u8; 64])> = Vec::new();
        let mut seen_hashes: HashSet<String> = HashSet::new();

        for r in rollups {
            if !seen_hashes.insert(r.rollup_hash.clone()) {
                stats.duplicates += 1;
                self.metrics
                    .rollups_duplicates
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // Never accept external copy of our own pubkey's rollup
            if r.node_pubkey == self_pk {
                stats.duplicates += 1;
                self.metrics
                    .rollups_duplicates
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // Layer 1: Banned node check
            if trust.is_banned(&r.node_pubkey) {
                stats.rejected += 1;
                self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .rollups_rejected_banned_node
                    .fetch_add(1, Ordering::Relaxed);
                stats
                    .errors
                    .push(format!("{}: reporting node banned", r.node_pubkey));
                continue;
            }
            // Layer 2: Trusted-only mode check
            let is_trusted = trust.is_trusted(&r.node_pubkey);
            if scfg.trusted_nodes_only && !is_trusted {
                stats.rejected += 1;
                self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .rollups_rejected_untrusted_policy
                    .fetch_add(1, Ordering::Relaxed);
                stats.errors.push(format!(
                    "{}: untrusted node rejected by trusted_nodes_only policy",
                    r.node_pubkey
                ));
                continue;
            }
            // Layer 3: Future clock skew & date window guard
            if let Err(e) = r
                .check_future_skew(now_ms, max_skew_ms)
                .and_then(|_| r.check_date_window(now_ms, scfg.max_rollup_age_days))
            {
                stats.rejected += 1;
                self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .rollups_rejected_date_or_skew
                    .fetch_add(1, Ordering::Relaxed);
                stats.errors.push(format!("{}: {e}", r.node_pubkey));
                continue;
            }
            // Layer 4: Structure, canonical sorting, uniqueness & JCS SHA-256
            let hash32 = match r.verify_hash_and_structure(scfg.max_entries_per_rollup) {
                Ok(h) => h,
                Err(e) => {
                    // A hash that does not match is the relaying peer's fault; anything else
                    // (entry cap, date format, version) is this node's own acceptance policy.
                    if matches!(e, ProtocolError::EventIdMismatch { .. } | ProtocolError::Crypto(_)) {
                        stats.invalid += 1;
                    }
                    stats.rejected += 1;
                    self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .rollups_rejected_bad_structure
                        .fetch_add(1, Ordering::Relaxed);
                    stats.errors.push(format!("{}: {e}", r.node_pubkey));
                    continue;
                }
            };
            // Layer 5: Anti-inflation daily caps & Rollup PoW
            let (seg_cap, total_cap) = if is_trusted {
                (
                    scfg.max_trusted_skips_per_segment_per_day,
                    scfg.max_trusted_total_skips_per_day,
                )
            } else {
                (
                    scfg.max_untrusted_skips_per_segment_per_day,
                    scfg.max_untrusted_total_skips_per_day,
                )
            };
            if (seg_cap > 0 && r.max_entry_skips() > seg_cap)
                || (total_cap > 0 && r.total_skips() > total_cap)
            {
                stats.rejected += 1;
                self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .rollups_rejected_cap_exceeded
                    .fetch_add(1, Ordering::Relaxed);
                stats.errors.push(format!(
                    "{}: rollup exceeds daily skip caps (max_entry={}, total={})",
                    r.node_pubkey,
                    r.max_entry_skips(),
                    r.total_skips()
                ));
                continue;
            }
            if !is_trusted {
                if let Err(e) = r.check_pow(&hash32, scfg.untrusted_rollup_pow_bits) {
                    stats.rejected += 1;
                    self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .rollups_rejected_low_pow
                        .fetch_add(1, Ordering::Relaxed);
                    stats.errors.push(format!("{}: {e}", r.node_pubkey));
                    continue;
                }
            }

            let pk32 = match parse_hex_32(&r.node_pubkey) {
                Ok(v) => v,
                Err(_) => {
                    stats.rejected += 1;
                    self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .rollups_rejected_bad_structure
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            let sig64 = match parse_hex_64(&r.sig) {
                Ok(v) => v,
                Err(_) => {
                    stats.rejected += 1;
                    self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .rollups_rejected_bad_sig
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            candidates.push((r, pk32, hash32, sig64));
        }

        if candidates.is_empty() {
            return Ok(stats);
        }

        // Layer 6: Batch Ed25519 signature verification (with per-item fallback)
        let batch_tuples: Vec<([u8; 32], [u8; 32], [u8; 64])> = candidates
            .iter()
            .map(|(_, pk, h, sig)| (*pk, *h, *sig))
            .collect();

        let valid_rollups: Vec<SignedStatsRollup> =
            if verify_domain_batch(DOMAIN_STATS_ROLLUP_V1, &batch_tuples).is_ok() {
                candidates.into_iter().map(|(r, _, _, _)| r).collect()
            } else {
                let mut good = Vec::new();
                for (r, _, h, _) in candidates {
                    if r.verify_signature(&h).is_ok() {
                        good.push(r);
                    } else {
                        stats.invalid += 1;
                        stats.rejected += 1;
                        self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                        self.metrics
                            .rollups_rejected_bad_sig
                            .fetch_add(1, Ordering::Relaxed);
                        stats
                            .errors
                            .push(format!("{}: invalid rollup ed25519 signature", r.node_pubkey));
                    }
                }
                good
            };

        if valid_rollups.is_empty() {
            return Ok(stats);
        }

        let outcome = self.db.merge_stats_rollups(valid_rollups).await?;
        stats.accepted = outcome.accepted;
        stats.duplicates += outcome.duplicates;
        stats.equivocations = outcome.equivocations;
        self.metrics
            .rollups_accepted
            .fetch_add(outcome.accepted as u64, Ordering::Relaxed);
        self.metrics
            .rollups_duplicates
            .fetch_add(outcome.duplicates as u64, Ordering::Relaxed);
        if outcome.equivocations > 0 {
            self.metrics
                .rollups_equivocations_detected
                .fetch_add(outcome.equivocations as u64, Ordering::Relaxed);
        }
        Ok(stats)
    }
}
