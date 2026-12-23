use crate::config::Config;
use crate::crypto::{
    bsb_public_user_id, compute_key_id, compute_key_id_hex, ct_eq_32, decode_pubkey_b64,
    decode_sig_b64, hmac_sha256, parse_hex_32, sha256_hex, sig_len_for_suite, verify_ed25519_half,
    verify_mldsa_half_catching_panic, CryptoError, MlDsaVerifyOutcome, NodeKeyPair, PqKeyCache,
    DOMAIN_DISPLAY_PROFILE_V1, DOMAIN_EVENT_V2, DOMAIN_NODE_CENSUS_V1, DOMAIN_STATS_ROLLUP_V3,
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN,
};
use crate::db::{
    node_census::LocalNodeCensusDraft,
    profiles as db_profiles,
    repo::{vote_parent_is_stored, VoteParent},
    statements as db_statements,
    stats::StatsPolicyFilter,
    DbHandle, IngestSource, LocalRollupDraft,
};
use crate::logging::{
    AuditInput, AuditKind, AuditLogger, AuditRouteTemplate, RequestPart, RequestTimer,
};
use crate::network::{
    CENSUS_MAX_ENTRIES, MAX_NAT_NODES_PER_IP_DAY, MAX_PUBLIC_NODES_PER_IP_DAY,
    ROLLUP_MAX_ENTRIES, ROLLUP_MAX_SKIPS_PER_NODE_DAY, ROLLUP_MAX_SKIPS_PER_SEGMENT,
};
use crate::protocol::{
    normalize_display_name, now_unix_ms, sign_node_bridge_bind, unix_ms_to_cst_date, EventKind,
    NodeCensusEntry, NodeReachability, ProfileSubjectKind, ProtocolError, SignedDisplayProfile,
    SignedEvent, SignedNodeCensusRollup, SignedStatsRollup, DISPLAY_PROFILE_FORMAT_VERSION,
    DISPLAY_PROFILE_MAX_POW_BITS, NODE_CENSUS_FORMAT_VERSION,
};
use crate::api::bsb::{PrefixEndpoint, SiteFoundBy};
use crate::statements::{SignedStatement, StatementBody, StatementKind};
use anyhow::Result;
use dashmap::DashMap;
use rand::{rngs::OsRng, RngCore};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tracing::{error, warn};
use url::Url;

const MAX_RATE_LIMIT_BUCKETS: usize = 100_000;
const RATE_LIMIT_STALE_SECS: u64 = 120;
const MAX_VIEW_BUFFER_ENTRIES: usize = 50_000;
const MAX_USER_HASH_CACHE: usize = 10_000;
const MAX_STATS_CACHE_ENTRIES: usize = 4_096;
const SURGE_STICKY_COOLDOWN_SECS: u64 = 30;
/// Maximum invalid direct-post signatures per client IP per minute before throttling (`docs/SIGNATURES.md` §5).
pub const MAX_BAD_SIGS_PER_IP_PER_MIN: u32 = 20;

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

    /// Non-consuming check: returns `true` when this key still has at least 1 token of budget
    /// (unseen keys have full budget and allocate nothing).
    pub fn has_budget(&self, key: &str, max_per_min: u32) -> bool {
        if max_per_min == 0 {
            return true;
        }
        let cap = max_per_min as f64;
        let refill_per_sec = cap / 60.0;
        let Some(entry) = self.buckets.get(key) else {
            return true;
        };
        let elapsed = Instant::now().duration_since(entry.1).as_secs_f64();
        let refilled = (entry.0 + elapsed * refill_per_sec).min(cap);
        refilled >= 1.0
    }

    /// Unconditionally charge `cost` tokens (clamped at 0.0) when an IP commits a bad signature
    /// on a direct post, draining its budget so subsequent posts are refused until it refills.
    pub fn charge_n(&self, key: &str, cost: u32, max_per_min: u32) {
        if max_per_min == 0 || cost == 0 {
            return;
        }
        let cap = max_per_min as f64;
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
        entry.0 = ((entry.0 + elapsed * refill_per_sec).min(cap) - cost as f64).max(0.0);
        entry.1 = now;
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

/// High-level route categories for local-only API traffic observability (never synced across nodes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficRouteCategory {
    BsbPrefixRead,
    BsbDirectRead,
    StatsAndUiRead,
    BridgeSubmit,
    BridgeVote,
    ViewPing,
    NativeMeshRead,
    NativeMeshWrite,
    FederationRpc,
}

#[derive(Default)]
pub struct TrafficMinuteSlot {
    pub minute_epoch: AtomicU64,
    pub total_reqs: AtomicU64,
    pub read_reqs: AtomicU64,
    pub write_reqs: AtomicU64,
    pub mesh_reqs: AtomicU64,
    pub fed_reqs: AtomicU64,
    pub rate_limited_429: AtomicU64,
    pub bytes_out: AtomicU64,
    lookups: AtomicU64,
    lookup_us: AtomicU64,
    lookup_queue_us: AtomicU64,
}

/// How long the lookups of the last minutes took in this program (`GET /mesh/v1/network`): what
/// tells a node that is busy from one that is far away.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct RecentLookups {
    pub minutes: u64,
    pub count: u64,
    /// Milliseconds per lookup, from its arrival until its answer was ready ...
    pub avg_ms: f64,
    /// ... and how many of them it waited for its turn to read the database.
    pub avg_queue_ms: f64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TrafficMinutePoint {
    pub minute_epoch: u64,
    pub total_reqs: u64,
    pub read_reqs: u64,
    pub write_reqs: u64,
    pub mesh_reqs: u64,
    pub fed_reqs: u64,
    pub rate_limited_429: u64,
    pub bytes_out: u64,
}

/// Fixed upper bounds (ms) for the first 7 HTTP duration buckets; the 8th bucket is `+Inf`.
pub const HTTP_LATENCY_BUCKET_BOUNDS_MS: [u64; 7] = [1, 5, 20, 100, 250, 1000, 5000];

/// Requests of the bsb-mesh browser extension, counted by the mark it puts into `Accept`
/// (`application/json;client=bsb-mesh-extension;v=0.8.1;ch=cws;platform=chrome;os=windows`, see the
/// extension's `client-mark.ts`): where the copy came from, the browser, the system and the version.
/// The extension as a userscript says `ch=userscript`, and in `via=` which script manager runs it.
/// Only known words are counted (anything else is "other"), nothing that tells people apart is
/// kept, the counts live in memory until the node stops, and only the operator sees them
/// (`/api/localMonitor` with the local token).
#[derive(Default)]
pub struct ExtensionClients {
    total: AtomicU64,
    channels: [AtomicU64; EXT_CHANNELS.len()],
    platforms: [AtomicU64; EXT_PLATFORMS.len()],
    systems: [AtomicU64; EXT_SYSTEMS.len()],
    managers: [AtomicU64; EXT_MANAGERS.len()],
    /// At most [`EXT_MAX_VERSIONS`] versions; requests of further ones count as "other".
    versions: StdMutex<BTreeMap<String, u64>>,
}

/// The words the extension uses (`ClientChannel`, `ClientPlatform`, `ClientOs`, `ScriptManagerName`);
/// "other" last.
pub const EXT_CHANNELS: [&str; 7] = ["dev", "cws", "edge-store", "amo", "github", "userscript", "other"];
pub const EXT_PLATFORMS: [&str; 6] = ["chrome", "edge", "firefox", "safari", "opera", "other"];
pub const EXT_SYSTEMS: [&str; 7] = ["windows", "macos", "linux", "android", "ios", "chromeos", "other"];
pub const EXT_MANAGERS: [&str; 7] =
    ["tampermonkey", "violentmonkey", "userscripts", "scriptcat", "greasemonkey", "stay", "other"];
pub const EXT_MAX_VERSIONS: usize = 32;

/// What the operator sees: counts since the node started, only the non-zero ones.
#[derive(Debug, Clone, Default, Serialize, serde::Deserialize, PartialEq)]
pub struct ExtensionClientsView {
    pub requests: u64,
    pub channels: BTreeMap<String, u64>,
    pub platforms: BTreeMap<String, u64>,
    pub systems: BTreeMap<String, u64>,
    /// Script managers, of the requests that came from the userscript; left out when there were none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub managers: BTreeMap<String, u64>,
    pub versions: BTreeMap<String, u64>,
}

impl ExtensionClients {
    /// Count one request whose `Accept` is `accept`, if it carries the extension's mark.
    pub fn record(&self, accept: &str) {
        if !accept.contains("client=bsb-mesh-extension") {
            return;
        }
        let (mut client, mut version, mut channel, mut platform, mut system) = ("", "", "", "", "");
        let mut manager = None;
        for part in accept.split([';', ',']) {
            let Some((k, v)) = part.split_once('=') else { continue };
            let v = v.trim().trim_matches('"');
            match k.trim() {
                "client" => client = v,
                "v" => version = v,
                "ch" => channel = v,
                "platform" => platform = v,
                "os" => system = v,
                "via" => manager = Some(v),
                _ => {}
            }
        }
        if client != "bsb-mesh-extension" {
            return;
        }
        let slot = |words: &[&str], v: &str| words.iter().position(|w| *w == v).unwrap_or(words.len() - 1);
        self.total.fetch_add(1, Ordering::Relaxed);
        self.channels[slot(&EXT_CHANNELS, channel)].fetch_add(1, Ordering::Relaxed);
        self.platforms[slot(&EXT_PLATFORMS, platform)].fetch_add(1, Ordering::Relaxed);
        self.systems[slot(&EXT_SYSTEMS, system)].fetch_add(1, Ordering::Relaxed);
        if let Some(manager) = manager {
            self.managers[slot(&EXT_MANAGERS, manager)].fetch_add(1, Ordering::Relaxed);
        }
        let plain_version = !version.is_empty()
            && version.len() <= 16
            && version.split('.').count() <= 4
            && version.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        let mut versions = self.versions.lock().unwrap_or_else(|e| e.into_inner());
        let known = plain_version && (versions.contains_key(version) || versions.len() < EXT_MAX_VERSIONS);
        *versions.entry(if known { version } else { "other" }.to_string()).or_insert(0) += 1;
    }

    pub fn view(&self) -> ExtensionClientsView {
        let counts = |words: &[&str], cells: &[AtomicU64]| -> BTreeMap<String, u64> {
            words
                .iter()
                .zip(cells)
                .map(|(w, c)| (w.to_string(), c.load(Ordering::Relaxed)))
                .filter(|(_, n)| *n > 0)
                .collect()
        };
        ExtensionClientsView {
            requests: self.total.load(Ordering::Relaxed),
            channels: counts(&EXT_CHANNELS, &self.channels),
            platforms: counts(&EXT_PLATFORMS, &self.platforms),
            systems: counts(&EXT_SYSTEMS, &self.systems),
            managers: counts(&EXT_MANAGERS, &self.managers),
            versions: self.versions.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        }
    }
}

/// Lock-free local-only HTTP traffic counters, 8-bucket latency histogram & 60-minute ring buffer.
pub struct LocalTrafficMetrics {
    /// Requests of the browser extension by the mark it sends (shown to the operator only).
    pub clients: ExtensionClients,
    pub bsb_prefix_reads: AtomicU64,
    pub bsb_direct_reads: AtomicU64,
    pub stats_and_ui_reads: AtomicU64,
    pub bridge_submits: AtomicU64,
    pub bridge_votes: AtomicU64,
    pub view_pings: AtomicU64,
    pub native_mesh_reads: AtomicU64,
    pub native_mesh_writes: AtomicU64,
    pub federation_rpc: AtomicU64,
    pub status_2xx: AtomicU64,
    pub status_4xx: AtomicU64,
    pub status_429: AtomicU64,
    pub status_5xx: AtomicU64,
    pub responses_total: AtomicU64,
    pub response_bytes_total: AtomicU64,
    pub stats_cache_hits: AtomicU64,
    pub stats_cache_misses: AtomicU64,
    prefix_requests: [[AtomicU64; 5]; 3],
    latency_buckets: [AtomicU64; 8],
    pub latency_sum_ms: AtomicU64,
    pub latency_count: AtomicU64,
    /// Of all requests together: the time spent waiting for a turn to read the database.
    pub queue_sum_us: AtomicU64,
    slots: [TrafficMinuteSlot; 60],
}

impl Default for LocalTrafficMetrics {
    fn default() -> Self {
        Self {
            clients: ExtensionClients::default(),
            bsb_prefix_reads: AtomicU64::new(0),
            bsb_direct_reads: AtomicU64::new(0),
            stats_and_ui_reads: AtomicU64::new(0),
            bridge_submits: AtomicU64::new(0),
            bridge_votes: AtomicU64::new(0),
            view_pings: AtomicU64::new(0),
            native_mesh_reads: AtomicU64::new(0),
            native_mesh_writes: AtomicU64::new(0),
            federation_rpc: AtomicU64::new(0),
            status_2xx: AtomicU64::new(0),
            status_4xx: AtomicU64::new(0),
            status_429: AtomicU64::new(0),
            status_5xx: AtomicU64::new(0),
            responses_total: AtomicU64::new(0),
            response_bytes_total: AtomicU64::new(0),
            stats_cache_hits: AtomicU64::new(0),
            stats_cache_misses: AtomicU64::new(0),
            prefix_requests: Default::default(),
            latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            latency_sum_ms: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
            queue_sum_us: AtomicU64::new(0),
            slots: std::array::from_fn(|_| TrafficMinuteSlot::default()),
        }
    }
}

impl LocalTrafficMetrics {
    pub fn count_prefix_request(&self, endpoint: PrefixEndpoint, by: SiteFoundBy) {
        self.prefix_requests[endpoint as usize][by as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn prefix_requests(&self, endpoint: PrefixEndpoint, by: SiteFoundBy) -> u64 {
        self.prefix_requests[endpoint as usize][by as usize].load(Ordering::Relaxed)
    }

    pub fn record_http(
        &self,
        category: TrafficRouteCategory,
        status_code: u16,
        bytes_out: u64,
        duration_ms: u64,
        now_ms: u64,
    ) {
        let mut is_read = false;
        let mut is_write = false;
        let mut is_mesh = false;
        let mut is_fed = false;
        match category {
            TrafficRouteCategory::BsbPrefixRead => {
                self.bsb_prefix_reads.fetch_add(1, Ordering::Relaxed);
                is_read = true;
            }
            TrafficRouteCategory::BsbDirectRead => {
                self.bsb_direct_reads.fetch_add(1, Ordering::Relaxed);
                is_read = true;
            }
            TrafficRouteCategory::StatsAndUiRead => {
                self.stats_and_ui_reads.fetch_add(1, Ordering::Relaxed);
                is_read = true;
            }
            TrafficRouteCategory::BridgeSubmit => {
                self.bridge_submits.fetch_add(1, Ordering::Relaxed);
                is_write = true;
            }
            TrafficRouteCategory::BridgeVote => {
                self.bridge_votes.fetch_add(1, Ordering::Relaxed);
                is_write = true;
            }
            TrafficRouteCategory::ViewPing => {
                self.view_pings.fetch_add(1, Ordering::Relaxed);
                is_write = true;
            }
            TrafficRouteCategory::NativeMeshRead => {
                self.native_mesh_reads.fetch_add(1, Ordering::Relaxed);
                is_mesh = true;
            }
            TrafficRouteCategory::NativeMeshWrite => {
                self.native_mesh_writes.fetch_add(1, Ordering::Relaxed);
                is_mesh = true;
            }
            TrafficRouteCategory::FederationRpc => {
                self.federation_rpc.fetch_add(1, Ordering::Relaxed);
                is_fed = true;
            }
        }

        self.responses_total.fetch_add(1, Ordering::Relaxed);
        self.response_bytes_total
            .fetch_add(bytes_out, Ordering::Relaxed);

        // Single atomic bucket increment on the hot path; prefix sums computed only when /metrics reads.
        let bucket_idx = match duration_ms {
            0..=1 => 0,
            2..=5 => 1,
            6..=20 => 2,
            21..=100 => 3,
            101..=250 => 4,
            251..=1000 => 5,
            1001..=5000 => 6,
            _ => 7,
        };
        self.latency_buckets[bucket_idx].fetch_add(1, Ordering::Relaxed);
        self.latency_sum_ms
            .fetch_add(duration_ms, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);

        if (200..300).contains(&status_code) || status_code == 304 {
            self.status_2xx.fetch_add(1, Ordering::Relaxed);
        } else if status_code == 429 {
            self.status_429.fetch_add(1, Ordering::Relaxed);
            self.status_4xx.fetch_add(1, Ordering::Relaxed);
        } else if (400..500).contains(&status_code) {
            self.status_4xx.fetch_add(1, Ordering::Relaxed);
        } else if status_code >= 500 {
            self.status_5xx.fetch_add(1, Ordering::Relaxed);
        }

        let slot = self.slot_of(now_ms);
        slot.total_reqs.fetch_add(1, Ordering::Relaxed);
        if is_read {
            slot.read_reqs.fetch_add(1, Ordering::Relaxed);
        }
        if is_write {
            slot.write_reqs.fetch_add(1, Ordering::Relaxed);
        }
        if is_mesh {
            slot.mesh_reqs.fetch_add(1, Ordering::Relaxed);
        }
        if is_fed {
            slot.fed_reqs.fetch_add(1, Ordering::Relaxed);
        }
        if status_code == 429 {
            slot.rate_limited_429.fetch_add(1, Ordering::Relaxed);
        }
        slot.bytes_out.fetch_add(bytes_out, Ordering::Relaxed);
    }

    /// The counters of the minute `now_ms` lies in, emptied if they still hold an earlier one.
    fn slot_of(&self, now_ms: u64) -> &TrafficMinuteSlot {
        let cur_min = now_ms / 60_000;
        let slot = &self.slots[(cur_min % 60) as usize];
        let prev_min = slot.minute_epoch.load(Ordering::Acquire);
        if prev_min != cur_min
            && slot
                .minute_epoch
                .compare_exchange(prev_min, cur_min, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            slot.total_reqs.store(0, Ordering::Relaxed);
            slot.read_reqs.store(0, Ordering::Relaxed);
            slot.write_reqs.store(0, Ordering::Relaxed);
            slot.mesh_reqs.store(0, Ordering::Relaxed);
            slot.fed_reqs.store(0, Ordering::Relaxed);
            slot.rate_limited_429.store(0, Ordering::Relaxed);
            slot.bytes_out.store(0, Ordering::Relaxed);
            slot.lookups.store(0, Ordering::Relaxed);
            slot.lookup_us.store(0, Ordering::Relaxed);
            slot.lookup_queue_us.store(0, Ordering::Relaxed);
        }
        slot
    }

    /// Note how long an answered lookup took in this program, and how much of it was waiting.
    pub fn record_lookup(&self, took: Duration, queue: Duration, now_ms: u64) {
        let slot = self.slot_of(now_ms);
        slot.lookups.fetch_add(1, Ordering::Relaxed);
        slot.lookup_us.fetch_add(took.as_micros() as u64, Ordering::Relaxed);
        slot.lookup_queue_us.fetch_add(queue.as_micros() as u64, Ordering::Relaxed);
    }

    /// The lookups of this minute and the four before it.
    pub fn recent_lookups(&self, now_ms: u64) -> RecentLookups {
        const MINUTES: u64 = 5;
        let this_min = now_ms / 60_000;
        let (mut count, mut took_us, mut queue_us) = (0u64, 0u64, 0u64);
        for minute in (this_min + 1).saturating_sub(MINUTES)..=this_min {
            let slot = &self.slots[(minute % 60) as usize];
            if slot.minute_epoch.load(Ordering::Acquire) == minute {
                count += slot.lookups.load(Ordering::Relaxed);
                took_us += slot.lookup_us.load(Ordering::Relaxed);
                queue_us += slot.lookup_queue_us.load(Ordering::Relaxed);
            }
        }
        // (Tenths of a millisecond.)
        let avg_ms = |sum_us: u64| (sum_us as f64 / count.max(1) as f64 / 100.0).round() / 10.0;
        RecentLookups {
            minutes: MINUTES,
            count,
            avg_ms: avg_ms(took_us),
            avg_queue_ms: avg_ms(queue_us),
        }
    }

    /// Snapshot cumulative Prometheus histogram `(cumulative_buckets[8], sum_ms, count)`.
    pub fn snapshot_latency_histogram(&self) -> ([u64; 8], u64, u64) {
        let mut cum = [0u64; 8];
        let mut running = 0u64;
        for (i, slot) in self.latency_buckets.iter().enumerate() {
            running = running.saturating_add(slot.load(Ordering::Relaxed));
            cum[i] = running;
        }
        let sum = self.latency_sum_ms.load(Ordering::Relaxed);
        let count = running.max(self.latency_count.load(Ordering::Relaxed));
        cum[7] = count;
        (cum, sum, count)
    }

    pub fn snapshot_minute_series(&self, now_ms: u64) -> Vec<TrafficMinutePoint> {
        let now_min = now_ms / 60_000;
        let start_min = now_min.saturating_sub(59);
        let mut out = Vec::with_capacity(60);
        for m in start_min..=now_min {
            let slot = &self.slots[(m % 60) as usize];
            if slot.minute_epoch.load(Ordering::Acquire) == m {
                out.push(TrafficMinutePoint {
                    minute_epoch: m,
                    total_reqs: slot.total_reqs.load(Ordering::Relaxed),
                    read_reqs: slot.read_reqs.load(Ordering::Relaxed),
                    write_reqs: slot.write_reqs.load(Ordering::Relaxed),
                    mesh_reqs: slot.mesh_reqs.load(Ordering::Relaxed),
                    fed_reqs: slot.fed_reqs.load(Ordering::Relaxed),
                    rate_limited_429: slot.rate_limited_429.load(Ordering::Relaxed),
                    bytes_out: slot.bytes_out.load(Ordering::Relaxed),
                });
            } else {
                out.push(TrafficMinutePoint {
                    minute_epoch: m,
                    total_reqs: 0,
                    read_reqs: 0,
                    write_reqs: 0,
                    mesh_reqs: 0,
                    fed_reqs: 0,
                    rate_limited_429: 0,
                    bytes_out: 0,
                });
            }
        }
        out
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
    pub genesis_chunks_served: AtomicU64,
    pub genesis_bytes_out: AtomicU64,
    pub genesis_rate_limited: AtomicU64,
    pub fed_ingress_rate_limited: AtomicU64,
    pub http_5xx_faults_total: AtomicU64,
    /// How long reading all Bilibili labels took the last time (`DbHandle::keep_labels_in_memory`).
    pub labels_read_through_ms: AtomicU64,
    pub logs_dropped_total: Arc<AtomicU64>,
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
    // Federated node census & presence witness funnel
    pub census_rollups_accepted: AtomicU64,
    pub census_rollups_duplicates: AtomicU64,
    pub census_rollups_rejected: AtomicU64,
    pub census_equivocations_detected: AtomicU64,
    pub node_heartbeats_accepted: AtomicU64,
    pub node_heartbeats_rejected: AtomicU64,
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
    /// Hosted sites advertised by this peer in `/fed/v1/info` (empty for legacy peers -> Bilibili).
    pub remote_enabled_services: Vec<String>,
    /// Local `service_scope_epoch` when `rollup_cursor_seq` was last synchronized.
    pub rollup_scope_epoch: u64,
    pub rtt_ms: Option<u64>,
    /// When `bad_score` was last raised; the score halves for every `BAD_SCORE_HALF_LIFE_MS` since.
    pub last_penalty_ms: u64,
    /// The peer is skipped by every sync loop until this time.
    pub quarantine_until_ms: u64,
    /// The peer belongs to a different network (other genesis data, genesis keys, starting list or rules).
    pub network_mismatch: bool,
    /// Earliest time the rollup cursor may be rewound to 0 again for a full re-scan.
    pub rollup_rescan_after_ms: u64,
    /// This node's and the peer's view of who the anchor nodes are (digests) at the last full re-read of this peer's rollups, and when the next
    /// unconditional one is due.
    pub rollup_reread_members: Option<String>,
    pub rollup_full_reread_after_ms: u64,
    /// Cursor (`recv_seq` on the peer) up to which this peer's node census rollups were pulled.
    pub census_cursor_seq: u64,
    pub census_rescan_after_ms: u64,
    pub census_reread_members: Option<String>,
    pub census_full_reread_after_ms: u64,
    /// Cursor (`recv_seq` on the peer) up to which this peer's signed display profiles were pulled.
    pub profiles_cursor_seq: u64,
    pub profiles_rescan_after_ms: u64,
    pub profiles_reread_trust: Option<String>,
    pub profiles_full_reread_after_ms: u64,
    /// Cursor (`recv_seq` on the peer) up to which this peer's signed statements were pulled.
    pub statements_cursor_seq: u64,
    pub statements_reread_after_ms: u64,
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
            remote_enabled_services: Vec::new(),
            rollup_scope_epoch: 0,
            rtt_ms: None,
            last_penalty_ms: 0,
            quarantine_until_ms: 0,
            network_mismatch: false,
            rollup_rescan_after_ms: 0,
            rollup_reread_members: None,
            rollup_full_reread_after_ms: 0,
            census_cursor_seq: 0,
            census_rescan_after_ms: 0,
            census_reread_members: None,
            census_full_reread_after_ms: 0,
            profiles_cursor_seq: 0,
            profiles_rescan_after_ms: 0,
            profiles_reread_trust: None,
            profiles_full_reread_after_ms: 0,
            statements_cursor_seq: 0,
            statements_reread_after_ms: 0,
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

    pub fn health_state(&self, now: u64) -> &'static str {
        if self.is_quarantined(now) {
            "quarantined"
        } else if self.network_mismatch {
            "network_mismatch"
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
    clock_offset_ms: Arc<AtomicU64>,
    audit: Option<Arc<AuditLogger>>,
    /// Persistent DFS lexicographic resume cursor keyed by `(peer_url, scope_key)`.
    reconcile_resume_prefix: RwLock<HashMap<(String, String), String>>,
    /// Per-target-peer debounce timestamp (ms) for announce-triggered pulls.
    last_announce_pull_ms: RwLock<HashMap<String, u64>>,
    /// How far each peer was read while this node's software is too old for the network's rules.
    paused_cursor: RwLock<HashMap<String, u64>>,
}

impl PeerRegistry {
    pub fn new(cfg: &Config) -> Self {
        Self::with_audit(cfg, None)
    }

    pub fn with_audit(cfg: &Config, audit: Option<Arc<AuditLogger>>) -> Self {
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
            clock_offset_ms: cfg.clock_offset_ms.clone(),
            audit,
            reconcile_resume_prefix: RwLock::new(HashMap::new()),
            last_announce_pull_ms: RwLock::new(HashMap::new()),
            paused_cursor: RwLock::new(HashMap::new()),
        }
    }

    pub fn paused_cursor(&self, peer_url: &str) -> u64 {
        self.paused_cursor.read().unwrap().get(peer_url).copied().unwrap_or(0)
    }

    pub fn set_paused_cursor(&self, peer_url: &str, cursor: Option<u64>) {
        match cursor {
            Some(c) => {
                self.paused_cursor.write().unwrap().insert(peer_url.to_string(), c);
            }
            None => {
                if self.paused_cursor.read().unwrap().contains_key(peer_url) {
                    self.paused_cursor.write().unwrap().remove(peer_url);
                }
            }
        }
    }

    pub fn reconcile_resume_prefix(&self, peer_url: &str, scope_key: &str) -> String {
        self.reconcile_resume_prefix
            .read()
            .unwrap()
            .get(&(peer_url.to_string(), scope_key.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    pub fn set_reconcile_resume_prefix(&self, peer_url: &str, scope_key: &str, prefix: String) {
        let mut guard = self.reconcile_resume_prefix.write().unwrap();
        if prefix.is_empty() {
            guard.remove(&(peer_url.to_string(), scope_key.to_string()));
        } else {
            if guard.len() >= 2_048 {
                guard.clear();
            }
            guard.insert((peer_url.to_string(), scope_key.to_string()), prefix);
        }
    }

    pub fn allow_announce_pull(&self, key: &str, now_ms: u64, debounce_ms: u64) -> bool {
        let mut guard = self.last_announce_pull_ms.write().unwrap();
        if let Some(&prev) = guard.get(key) {
            if now_ms.saturating_sub(prev) < debounce_ms {
                return false;
            }
        }
        if guard.len() >= 2_048 {
            guard.retain(|_, ts| now_ms.saturating_sub(*ts) < debounce_ms.saturating_mul(4));
        }
        guard.insert(key.to_string(), now_ms);
        true
    }

    /// Cheap pre-filter before doing an outbound `/fed/v1/info` handshake for a discovered URL.
    pub fn can_accept_discovered(&self, raw_url: &str) -> Option<String> {
        let norm = normalize_peer_url(raw_url)?;
        if norm.is_empty() || norm == self.self_public_url {
            return None;
        }
        if !is_allowed_peer_url(&norm, self.reject_private) {
            return None;
        }
        let guard = self.peers.read().unwrap();
        if guard.contains_key(&norm) {
            return None;
        }
        let dyn_count = guard.values().filter(|p| !p.pinned).count();
        if dyn_count >= self.max_dynamic {
            let now = self.now_ms();
            let has_evictable = guard.values().any(|p| {
                !p.pinned
                    && (p.effective_bad_score(now) > 0 || p.fail_count >= 3 || p.network_mismatch)
            });
            if !has_evictable {
                return None;
            }
        }
        Some(norm)
    }

    fn now_ms(&self) -> u64 {
        now_unix_ms().saturating_add(self.clock_offset_ms.load(Ordering::Relaxed))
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
            let now = self.now_ms();
            if let Some(worst_key) = guard
                .values()
                .filter(|p| {
                    !p.pinned
                        && (p.effective_bad_score(now) > 0 || p.fail_count >= 3 || p.network_mismatch)
                })
                .max_by_key(|p| (p.network_mismatch, p.effective_bad_score(now), p.fail_count))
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

    /// Did this node's operator name the peer (`[federation] pinned_peers`)? A peer the node
    /// merely found is not pinned, and neither is an address it does not know.
    pub fn is_pinned(&self, url: &str) -> bool {
        self.peers.read().unwrap().get(url).is_some_and(|p| p.pinned)
    }

    pub fn list_all(&self) -> Vec<PeerEntry> {
        self.peers.read().unwrap().values().cloned().collect()
    }

    pub fn healthy_urls(&self, limit: usize) -> Vec<String> {
        let now = self.now_ms();
        let guard = self.peers.read().unwrap();
        let mut list: Vec<&PeerEntry> = guard
            .values()
            .filter(|p| {
                p.effective_bad_score(now) < 5 && p.fail_count < 3 && !p.network_mismatch
            })
            .collect();
        list.sort_by(|a, b| b.pinned.cmp(&a.pinned).then(b.last_ok_ms.cmp(&a.last_ok_ms)));
        list.into_iter().take(limit).map(|p| p.url.clone()).collect()
    }

    pub fn mark_ok(&self, url: &str) {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            p.fail_count = 0;
            p.last_ok_ms = self.now_ms();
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
            p.last_ok_ms = self.now_ms();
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
            p.next_try_ms = self.now_ms().saturating_add(backoff_ms);
            return p.fail_count;
        }
        0
    }

    /// Raise a peer's `bad_score`. Only call this for behaviour the peer itself is provably
    /// responsible for (it relayed data whose hash or signature does not verify, or broke the wire
    /// format), never for data this node merely chose not to accept.
    pub fn penalize(&self, url: &str, penalty: u32) -> u32 {
        let mut entered_quarantine = false;
        let new_score = if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            let now = self.now_ms();
            let was_quarantined = p.is_quarantined(now);
            p.bad_score = p.effective_bad_score(now).saturating_add(penalty);
            p.last_penalty_ms = now;
            if p.bad_score >= BAD_SCORE_QUARANTINE {
                p.quarantine_until_ms = now.saturating_add(QUARANTINE_MS);
                if !was_quarantined {
                    entered_quarantine = true;
                }
            }
            p.bad_score
        } else {
            0
        };
        if entered_quarantine {
            if let Some(ref audit) = self.audit {
                audit.record(AuditInput::system(
                    AuditKind::PeerQuarantined,
                    AuditRouteTemplate::InternalSystem,
                    "bad_score_quarantine",
                ));
            }
        }
        new_score
    }

    pub fn current_bad_score(&self, url: &str) -> u32 {
        let now = self.now_ms();
        self.peers
            .read()
            .unwrap()
            .get(url)
            .map(|p| p.effective_bad_score(now))
            .unwrap_or(0)
    }

    pub fn is_quarantined(&self, url: &str) -> bool {
        let now = self.now_ms();
        self.peers
            .read()
            .unwrap()
            .get(url)
            .is_some_and(|p| p.is_quarantined(now))
    }

    pub fn set_network_mismatch(&self, url: &str, mismatch: bool) {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            p.network_mismatch = mismatch;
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

    /// Record the hosted site list advertised by a peer in `/fed/v1/info`.
    pub fn record_peer_services(&self, url: &str, services: Vec<String>) {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            p.remote_enabled_services = services;
        }
    }

    /// Return the last advertised hosted site list for a peer (empty if unseen or legacy peer).
    pub fn peer_enabled_services(&self, url: &str) -> Vec<String> {
        self.peers
            .read()
            .unwrap()
            .get(url)
            .map(|p| p.remote_enabled_services.clone())
            .unwrap_or_default()
    }

    /// If the local node's effective hosted site set expanded (`epoch > p.rollup_scope_epoch`),
    /// immediately rewind this peer's rollup cursor to 0 so historical rollups for the newly
    /// enabled site(s) backfill without waiting for the periodic full re-read timer.
    pub fn sync_rollup_scope_epoch(&self, url: &str, epoch: u64) {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            if epoch > p.rollup_scope_epoch {
                p.rollup_scope_epoch = epoch;
                p.rollup_cursor_seq = 0;
                p.rollup_rescan_after_ms = 0;
            }
        }
    }

    /// A read of a peer's rollups from the very beginning starts now: remember under which views
    /// of who the anchor nodes are (this node's and the peer's, `members_digest`) it is made, and
    /// when the next unconditional full read is due.
    pub fn note_rollup_full_read(&self, url: &str, full_gap_ms: u64, members_digest: &str) {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            p.rollup_reread_members = Some(members_digest.to_string());
            p.rollup_full_reread_after_ms = self.now_ms().saturating_add(full_gap_ms);
        }
    }

    /// Rewind a peer's rollup cursor to the beginning so that its whole history is read again.
    /// Reports are accepted and handed out by signer, so a full re-read can only bring something
    /// new when this node's or the peer's view of who the anchor nodes are is not the one the
    /// last full read was made under (`members_digest`); otherwise it happens once in a long
    /// while as a safety net (see `note_rollup_full_read`).
    /// Never more often than once per `min_gap_ms`. Returns whether the rewind happened.
    pub fn rewind_rollup_cursor(&self, url: &str, min_gap_ms: u64, members_digest: &str) -> bool {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            let now = self.now_ms();
            if now < p.rollup_rescan_after_ms {
                return false;
            }
            let members_unchanged = p.rollup_reread_members.as_deref() == Some(members_digest);
            if members_unchanged && now < p.rollup_full_reread_after_ms {
                return false;
            }
            p.rollup_cursor_seq = 0;
            p.rollup_rescan_after_ms = now.saturating_add(min_gap_ms);
            return true;
        }
        false
    }

    pub fn census_cursor(&self, url: &str) -> u64 {
        self.peers
            .read()
            .unwrap()
            .get(url)
            .map(|p| p.census_cursor_seq)
            .unwrap_or(0)
    }

    pub fn set_census_cursor(&self, url: &str, seq: u64) {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            p.census_cursor_seq = seq;
        }
    }

    pub fn note_census_full_read(&self, url: &str, full_gap_ms: u64, members_digest: &str) {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            p.census_reread_members = Some(members_digest.to_string());
            p.census_full_reread_after_ms = self.now_ms().saturating_add(full_gap_ms);
        }
    }

    pub fn rewind_census_cursor(&self, url: &str, min_gap_ms: u64, members_digest: &str) -> bool {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            let now = self.now_ms();
            if now < p.census_rescan_after_ms {
                return false;
            }
            let members_unchanged = p.census_reread_members.as_deref() == Some(members_digest);
            if members_unchanged && now < p.census_full_reread_after_ms {
                return false;
            }
            p.census_cursor_seq = 0;
            p.census_rescan_after_ms = now.saturating_add(min_gap_ms);
            return true;
        }
        false
    }

    pub fn profiles_cursor(&self, url: &str) -> u64 {
        self.peers
            .read()
            .unwrap()
            .get(url)
            .map(|p| p.profiles_cursor_seq)
            .unwrap_or(0)
    }

    pub fn statements_cursor(&self, url: &str) -> u64 {
        self.peers.read().unwrap().get(url).map(|p| p.statements_cursor_seq).unwrap_or(0)
    }

    pub fn set_statements_cursor(&self, url: &str, seq: u64) {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            p.statements_cursor_seq = seq;
        }
    }

    /// Everything the peer had to offer was read, and its statements still differ from this
    /// node's: start over from the beginning, but at most once per `gap_ms`.
    pub fn reread_statements(&self, url: &str, gap_ms: u64) {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            let now = self.now_ms();
            if now >= p.statements_reread_after_ms {
                p.statements_cursor_seq = 0;
                p.statements_reread_after_ms = now.saturating_add(gap_ms);
            }
        }
    }

    pub fn set_profiles_cursor(&self, url: &str, seq: u64) {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            p.profiles_cursor_seq = seq;
        }
    }

    pub fn note_profiles_full_read(&self, url: &str, full_gap_ms: u64, trust_digest: &str) {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            p.profiles_reread_trust = Some(trust_digest.to_string());
            p.profiles_full_reread_after_ms = self.now_ms().saturating_add(full_gap_ms);
        }
    }

    pub fn rewind_profiles_cursor(&self, url: &str, min_gap_ms: u64, trust_digest: &str) -> bool {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            let now = self.now_ms();
            if now < p.profiles_rescan_after_ms {
                return false;
            }
            let trust_unchanged = p.profiles_reread_trust.as_deref() == Some(trust_digest);
            if trust_unchanged && now < p.profiles_full_reread_after_ms {
                return false;
            }
            p.profiles_cursor_seq = 0;
            p.profiles_rescan_after_ms = now.saturating_add(min_gap_ms);
            return true;
        }
        false
    }
}

/// Strictly normalize peer URL to `scheme://host[:port]` (strips path, query, fragment, userinfo)
/// Bind a TCP listener with dual-stack support when listening on the IPv6 wildcard `[::]:port`.
///
/// `tokio::net::TcpListener::bind` leaves `IPV6_V6ONLY` at the OS kernel default, which rejects
/// IPv4 clients on systems with `bindv6only=1` (Windows, BSD, hardened Linux). Explicitly setting
/// `IPV6_V6ONLY = false` for `[::]:port` guarantees dual-stack IPv6 + IPv4 service while keeping
/// explicit interface bindings (such as `[::1]:port` or a single global IPv6) untouched.
pub fn bind_tcp_listener(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let _ = sock.set_only_v6(false);
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    let std_listener: std::net::TcpListener = sock.into();
    tokio::net::TcpListener::from_std(std_listener)
}

/// Convert a configured `[node] listen` address into a loopback-reachable local HTTP URL for CLI
/// commands (`council status`, `propose`, `vote`, etc.). Unspecified wildcards `0.0.0.0:port` and
/// `[::]:port` are mapped to `http://127.0.0.1:port` and `http://[::1]:port`.
pub fn local_connect_url_for_listen(listen: &str) -> String {
    let trimmed = listen.trim();
    match trimmed.parse::<SocketAddr>() {
        Ok(SocketAddr::V4(v4)) if v4.ip().is_unspecified() => {
            format!("http://127.0.0.1:{}", v4.port())
        }
        Ok(SocketAddr::V6(v6)) if v6.ip().is_unspecified() => {
            format!("http://[::1]:{}", v6.port())
        }
        Ok(sa) => format!("http://{sa}"),
        Err(_) => format!("http://{trimmed}"),
    }
}

/// Normalize a peer URL to `scheme://host[:port]` (stripping paths, queries, fragments)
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
            // Deprecated IPv4-compatible IPv6 `::x.y.z.w` (RFC 4291)
            if s[0..6].iter().all(|&x| x == 0) && !v6.is_unspecified() && !v6.is_loopback() {
                return true;
            }
            // NAT64 well-known prefix 64:ff9b::/96 embeds an IPv4 address (RFC 6052)
            if s[0] == 0x64 && s[1] == 0xff9b && s[2..6].iter().all(|&x| x == 0) {
                let v4 = std::net::Ipv4Addr::new(
                    (s[6] >> 8) as u8,
                    s[6] as u8,
                    (s[7] >> 8) as u8,
                    s[7] as u8,
                );
                return is_private_ip(IpAddr::V4(v4));
            }
            // NAT64 local-use translation prefix 64:ff9b:1::/48 (RFC 8215)
            if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001 {
                return true;
            }
            // 6to4 prefix 2002::/16 embeds an IPv4 address in bits 16..48 (RFC 3056)
            if s[0] == 0x2002 {
                let v4 = std::net::Ipv4Addr::new(
                    (s[1] >> 8) as u8,
                    s[1] as u8,
                    (s[2] >> 8) as u8,
                    s[2] as u8,
                );
                if is_private_ip(IpAddr::V4(v4)) {
                    return true;
                }
            }
            // Teredo prefix 2001:0000::/32 embeds server IPv4 in s[2..4] and obfuscated client IPv4 in !s[6..8] (RFC 4380)
            if s[0] == 0x2001 && s[1] == 0x0000 {
                let server_v4 = std::net::Ipv4Addr::new(
                    (s[2] >> 8) as u8,
                    s[2] as u8,
                    (s[3] >> 8) as u8,
                    s[3] as u8,
                );
                let client_v4 = std::net::Ipv4Addr::new(
                    (!s[6] >> 8) as u8,
                    !s[6] as u8,
                    (!s[7] >> 8) as u8,
                    !s[7] as u8,
                );
                if is_private_ip(IpAddr::V4(server_v4)) || is_private_ip(IpAddr::V4(client_v4)) {
                    return true;
                }
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
                || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // 100::/64 discard-only (RFC 6666)
                || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0) // 2001:2::/48 benchmarking (RFC 5180)
                || (s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 documentation (RFC 3849)
                || (s[0] == 0x2001 && ((s[1] & 0xfff0) == 0x0010 || (s[1] & 0xfff0) == 0x0020)) // ORCHID / ORCHIDv2
        }
    }
}

#[derive(Debug, Default)]
pub struct BatchVerifyStats {
    pub accepted: usize,
    pub duplicates: usize,
    /// `invalid + declined` (kept for API responses).
    pub rejected: usize,
    /// Events whose shape, hash, attached key binding, or signature does not verify. Whoever relayed them is at fault.
    pub invalid: usize,
    /// Well-formed events this node chose not to store under its own policy (ban, quota,
    /// proof-of-work level, clock window, bridge policy, unsupported payload, unknown key, verifier fault).
    pub declined: usize,
    /// Records declined specifically because their author's public key was absent from both the batch and `keys`.
    /// On a peer pull this is a serving-rule violation (penalty 1).
    pub unknown_key: usize,
    /// Records that failed signature or key-shape/binding verification (charged against direct-post per-IP limiter).
    pub bad_sigs: usize,
    pub new_event_ids: Vec<String>,
    pub errors: Vec<String>,
    /// Of `declined`: what this node's door (`[risk]`) refused for the time being, and how many
    /// seconds from now the same will be taken again (the longest of them).
    pub rate_limited: usize,
    pub retry_after_secs: u64,
}

#[derive(Debug, Default, Serialize)]
pub struct StatementIngest {
    pub accepted: usize,
    pub duplicates: usize,
    /// Kinds or versions this software does not know.
    pub skipped: usize,
    /// Well-formed, but not taken (clock, proof-of-work, limits, another network).
    pub declined: usize,
    /// Wrong hash or signature.
    pub invalid: usize,
    pub errors: Vec<String>,
    /// Of `declined`: what this node's door (`[risk]`) refused for the time being.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub rate_limited: usize,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub retry_after_secs: u64,
}

fn is_zero_usize(n: &usize) -> bool {
    *n == 0
}
fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

impl BatchVerifyStats {
    /// Add up the results of two parts of one batch.
    pub fn absorb(&mut self, other: BatchVerifyStats) {
        self.accepted += other.accepted;
        self.duplicates += other.duplicates;
        self.rejected += other.rejected;
        self.invalid += other.invalid;
        self.declined += other.declined;
        self.unknown_key += other.unknown_key;
        self.bad_sigs += other.bad_sigs;
        self.new_event_ids.extend(other.new_event_ids);
        self.errors.extend(other.errors);
        self.rate_limited += other.rate_limited;
        self.retry_after_secs = self.retry_after_secs.max(other.retry_after_secs);
    }
}

#[derive(Debug, Default)]
pub struct RollupVerifyStats {
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: usize,
    /// Rollups whose hash, attached key binding, or signature does not verify (the relaying peer is at fault).
    pub invalid: usize,
    /// Rollups declined because their author's public key was absent from both the batch and `keys`.
    pub unknown_key: usize,
    /// Rollups that failed signature or key-shape/binding verification (charged against direct-post per-IP limiter).
    pub bad_sigs: usize,
    pub equivocations: usize,
    pub errors: Vec<String>,
}

/// Cached serialized + optional pre-gzipped payload for `/api/skipSegments` endpoints.
#[derive(Clone)]
pub struct CachedSegmentResponse {
    pub epoch: (u64, u32),
    pub is_empty: bool,
    pub etag: String,
    pub raw_json: axum::body::Bytes,
    pub gzip_json: Option<axum::body::Bytes>,
    pub byte_cost: usize,
}

impl CachedSegmentResponse {
    pub fn empty(epoch: (u64, u32)) -> Self {
        Self {
            epoch,
            is_empty: true,
            etag: String::new(),
            raw_json: axum::body::Bytes::new(),
            gzip_json: None,
            byte_cost: 96,
        }
    }

    pub fn from_json_bytes(epoch: (u64, u32), serialized: Vec<u8>) -> Self {
        let etag = format!("\"{}\"", &sha256_hex(&serialized)[..16]);
        let gzip_json = if serialized.len() >= 256 {
            let mut enc =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            if enc.write_all(&serialized).is_ok() {
                enc.finish().ok().map(axum::body::Bytes::from)
            } else {
                None
            }
        } else {
            None
        };
        let gz_len = gzip_json.as_ref().map_or(0, |b| b.len());
        let raw_len = serialized.len();
        Self {
            epoch,
            is_empty: false,
            etag,
            raw_json: axum::body::Bytes::from(serialized),
            gzip_json,
            byte_cost: raw_len + gz_len + 96,
        }
    }
}

struct SegmentCacheInner {
    map: HashMap<String, (u64, CachedSegmentResponse)>,
    order: BTreeMap<u64, String>,
    used_bytes: usize,
    tick: u64,
}

/// Optional byte-bounded in-process LRU response cache for `/api/skipSegments` and
/// `/api/skipSegments/{prefix}`, invalidated lock-free via `SegmentEpochTracker`.
pub struct SegmentResponseCache {
    max_bytes: usize,
    inner: StdMutex<SegmentCacheInner>,
    pub hits: AtomicU64,
    pub misses: AtomicU64,
}

impl SegmentResponseCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            inner: StdMutex::new(SegmentCacheInner {
                map: HashMap::new(),
                order: BTreeMap::new(),
                used_bytes: 0,
                tick: 0,
            }),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.max_bytes > 0
    }

    pub fn get(&self, key: &str, expected_epoch: (u64, u32)) -> Option<CachedSegmentResponse> {
        if self.max_bytes == 0 {
            return None;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let found = g.map.get(key).map(|(t, v)| (*t, v.epoch));
        match found {
            Some((old_tick, ep)) if ep == expected_epoch => {
                g.order.remove(&old_tick);
                g.tick = g.tick.wrapping_add(1);
                let new_tick = g.tick;
                g.order.insert(new_tick, key.to_string());
                let val = if let Some((t, v)) = g.map.get_mut(key) {
                    *t = new_tick;
                    v.clone()
                } else {
                    return None;
                };
                self.hits.fetch_add(1, Ordering::Relaxed);
                Some(val)
            }
            Some((old_tick, _)) => {
                g.order.remove(&old_tick);
                if let Some((_, old)) = g.map.remove(key) {
                    g.used_bytes = g.used_bytes.saturating_sub(old.byte_cost + key.len());
                }
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    pub fn insert(&self, key: String, entry: CachedSegmentResponse) {
        if self.max_bytes == 0 {
            return;
        }
        let cost = entry.byte_cost + key.len();
        if cost > self.max_bytes {
            return;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((old_tick, old)) = g.map.remove(&key) {
            g.order.remove(&old_tick);
            g.used_bytes = g.used_bytes.saturating_sub(old.byte_cost + key.len());
        }
        while g.used_bytes + cost > self.max_bytes {
            let Some((&oldest_tick, _)) = g.order.iter().next() else {
                break;
            };
            let Some(oldest_key) = g.order.remove(&oldest_tick) else {
                break;
            };
            if let Some((_, evicted)) = g.map.remove(&oldest_key) {
                g.used_bytes = g.used_bytes.saturating_sub(evicted.byte_cost + oldest_key.len());
            }
        }
        g.tick = g.tick.wrapping_add(1);
        let new_tick = g.tick;
        g.order.insert(new_tick, key.clone());
        g.map.insert(key, (new_tick, entry));
        g.used_bytes += cost;
    }

    pub fn used_bytes(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).used_bytes
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// How long the door keeps its answer to "is this legacy user a regular contributor".
pub const LEGACY_REGULAR_CACHE_SECS: u64 = 600;
/// Votes against segments (downvotes, votes for another category) the door of a bridge that
/// belongs to an anchor node's unit takes from one legacy user in a day, and of those against
/// the segments of one author (`[legacy_bridge] guard_votes`).
pub const LEGACY_AGAINST_PER_DAY: u32 = 20;
pub const LEGACY_AGAINST_PER_AUTHOR_DAY: u32 = 3;

/// One legacy user's votes against segments on one day (Asia/Shanghai), at this node's door.
#[derive(Debug, Clone)]
pub struct LegacyAgainstBudget {
    pub day: String,
    pub total: u32,
    pub per_author: HashMap<String, u32>,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    /// Addresses clients can be sent to, as this node last saw them (`crate::discovery`).
    pub services: Arc<crate::discovery::ServiceDirectory>,
    pub node_kp: Arc<NodeKeyPair>,
    pub bridge_kp: Arc<NodeKeyPair>,
    pub db: DbHandle,
    pub http: reqwest::Client,
    pub started_at: Instant,
    pub bridge_submit_limiter: Arc<RateLimiter>,
    pub bridge_vote_limiter: Arc<RateLimiter>,
    pub fed_egress_limiter: Arc<RateLimiter>,
    pub fed_announce_limiter: Arc<RateLimiter>,
    /// This node's own announces to its peers, sent together when they come in quick succession.
    pub announce_outbox: Arc<crate::federation::AnnounceOutbox>,
    pub view_rate_limiter: Arc<RateLimiter>,
    /// Per-IP rate limiter for direct posts that fail signature verification (`docs/SIGNATURES.md` §5).
    pub bad_sig_ip_limiter: Arc<RateLimiter>,
    /// Bounded 1,024-entry LRU cache of parsed ML-DSA verifying keys keyed by verified `key_id`.
    pub pq_key_cache: Arc<PqKeyCache>,
    pub announce_pull_sem: Arc<Semaphore>,
    pub bridge_pow_sem: Arc<Semaphore>,
    pub view_dedup: Arc<DashMap<String, Instant>>,
    pub stats_cache: Arc<DashMap<String, (u64, Instant, Vec<u8>)>>,
    pub stats_singleflight: Arc<DashMap<String, Arc<AsyncMutex<()>>>>,
    pub node_aggregates: Arc<crate::db::node_census::NodeAggregateCache>,
    pub segment_cache: Arc<SegmentResponseCache>,
    pub user_hash_cache: Arc<DashMap<String, String>>,
    pub flush_lock: Arc<AsyncMutex<()>>,
    pub surge_monitor: Arc<SurgeMonitor>,
    /// Keyed by `(stat_date_cst, segment_uuid)` to eliminate CST midnight drift!
    pub view_buffer: Arc<DashMap<(String, String), u64>>,
    /// Per-day, per-subnet (`/24` IPv4 or `/48` IPv6) skip view budget (`<= 2,000`/day).
    pub view_subnet_daily: Arc<DashMap<(String, String), u32>>,
    pub peers: Arc<PeerRegistry>,
    pub status_requests: Arc<AtomicU64>,
    pub metrics: Arc<NodeMetrics>,
    /// Bounds how many expensive whole-table statistics queries run at once, so they can never
    /// occupy every read connection that `/api/skipSegments` needs.
    pub heavy_read_sem: Arc<Semaphore>,
    /// When each `(service, stat_date)` rollup was last signed (spacing out signing and publishing).
    pub last_rollup_signed: Arc<DashMap<(String, String), Instant>>,
    /// `(client ip, segment)` -> legacy user that voted from there (mainline: one user per IP per segment).
    pub vote_ip_guard: Arc<DashMap<String, (String, Instant)>>,
    /// legacy user -> (is a regular contributor, when that was looked up). Door policy only
    /// (`[legacy_bridge] guard_votes`).
    pub legacy_regular_cache: Arc<DashMap<String, (bool, Instant)>>,
    /// legacy user -> the votes against segments taken from them today at this node's door.
    pub legacy_against_budget: Arc<DashMap<String, LegacyAgainstBudget>>,
    /// This node's door policy (`[risk]`): who may put how much through it.
    pub risk: Arc<crate::risk::Risk>,
    /// Where to get a client of the network: what the console's page `/install` shows
    /// (fixed addresses; `[clients] show` says whether the page is there).
    pub clients: Arc<crate::clients::ClientsPage>,
    /// identity -> what the door takes it for, kept for a while.
    pub risk_tiers: Arc<crate::risk::TierCache>,
    /// Random 32-byte per-boot HMAC secret for stateless 60s NAT heartbeat challenges.
    pub challenge_secret: [u8; 32],
    /// Bilateral binding signature signed once at boot by `bridge_kp` proving `bridge_pubkey -> node_pubkey`.
    pub own_bridge_bind_sig: String,
    pub fed_challenge_limiter: Arc<RateLimiter>,
    pub fed_heartbeat_limiter: Arc<RateLimiter>,
    pub fed_genesis_limiter: Arc<RateLimiter>,
    pub fed_profiles_limiter: Arc<RateLimiter>,
    pub statements_limiter: Arc<RateLimiter>,
    pub set_username_limiter: Arc<RateLimiter>,
    pub user_id_search_limiter: Arc<RateLimiter>,
    pub user_hash_miss_limiter: Arc<RateLimiter>,
    pub genesis_egress_sem: Arc<Semaphore>,
    /// Mandatory constant-time Bearer token guarding `/api/node/*` (loaded from `[node] local_api_token`
    /// or auto-generated in `<node_key_parent>/local_api.token` with mode `0600`).
    pub effective_local_api_token: Arc<String>,
    pub census_lock: Arc<AsyncMutex<()>>,
    /// When each day's node census rollup was last signed.
    pub last_census_signed: Arc<DashMap<String, Instant>>,
    /// Per-day, per-IP/subnet, per-reachability set of admitted non-anchor `node_pubkey`s.
    pub census_ip_budget: Arc<DashMap<(String, String, &'static str), HashSet<String>>>,
    /// Bounded queue of `PeerPull` events temporarily declined for `FutureTimestamp`
    /// (`created_at <= now_ms + 24h`), retried automatically once their timestamp falls in window.
    pub deferred_future_events: Arc<StdMutex<BTreeMap<(u64, String), SignedEvent>>>,
    /// Local-only HTTP traffic counters & 60-minute ring buffer (never synced across nodes).
    pub traffic: Arc<LocalTrafficMetrics>,
    /// Bounded zero-PII audit & slow-request logger (200-slot ring buffer + 256-slot stdout drain).
    pub audit: Arc<AuditLogger>,
}

/// Resolve the mandatory Bearer token guarding `/api/node/*`:
/// 1. Use `[node] local_api_token` when non-empty.
/// 2. Otherwise read (or atomically create with `0600` permissions) `<node_key_parent>/local_api.token`.
fn resolve_or_create_local_api_token(cfg: &Config) -> String {
    let from_cfg = cfg.node.local_api_token.trim();
    if !from_cfg.is_empty() {
        return from_cfg.to_string();
    }
    let path = crate::config::local_api_token_path_for(&cfg.node.node_key_path);
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let trimmed = existing.trim();
        if trimmed.len() >= 16 {
            return trimmed.to_string();
        }
    }
    let generated = crate::config::generate_local_api_token_hex();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
        {
            let _ = f.write_all(generated.as_bytes());
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::write(&path, generated.as_bytes());
    }
    generated
}

impl AppState {
    pub fn build(cfg: Config) -> Result<Self> {
        let node_kp = Arc::new(NodeKeyPair::load_or_create(&cfg.node.node_key_path)?);
        let bridge_kp = Arc::new(NodeKeyPair::load_or_create(&cfg.node.bridge_key_path)?);
        let db = DbHandle::open(&cfg, &node_kp, &bridge_kp)?;
        if !cfg.node.name.trim().is_empty() {
            let profile_pow = db.network.vote_pow_bits.min(DISPLAY_PROFILE_MAX_POW_BITS);
            db.sync_configured_node_name_blocking(
                node_kp.clone(),
                cfg.node.name.clone(),
                profile_pow,
            )?;
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(4))
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(SafeDnsResolver {
                reject_private: cfg.federation.reject_private_peers,
            }))
            .user_agent(format!("bsb-mesh/{}", env!("CARGO_PKG_VERSION")))
            .build()?;
        let metrics = Arc::new(NodeMetrics::default());
        let audit = AuditLogger::new(
            &cfg.logging,
            cfg.clock_offset_ms.clone(),
            metrics.logs_dropped_total.clone(),
        );
        let peers = Arc::new(PeerRegistry::with_audit(&cfg, Some(audit.clone())));
        let bridge_pow_concurrency = cfg.legacy_bridge.max_pow_concurrency.max(1);
        let mut challenge_secret = [0u8; 32];
        OsRng.fill_bytes(&mut challenge_secret);
        let own_bridge_bind_sig = if node_kp.pubkey_hex() != bridge_kp.pubkey_hex() {
            sign_node_bridge_bind(&bridge_kp, &db.network.network_id, &node_kp.pubkey_hex())?
        } else {
            String::new()
        };

        let segment_cache_bytes = cfg.bsb_api.segment_cache_mb.saturating_mul(1024 * 1024);
        let effective_local_api_token = resolve_or_create_local_api_token(&cfg);
        let genesis_egress_permits = (cfg.node.read_pool_size / 3).clamp(1, 2);

        let risk_cfg = cfg.risk.clone();
        let clients = Arc::new(crate::clients::page(cfg.clients.show));
        Ok(Self {
            config: Arc::new(cfg),
            node_kp,
            bridge_kp,
            db,
            http,
            started_at: Instant::now(),
            bridge_submit_limiter: Arc::new(RateLimiter::new()),
            bridge_vote_limiter: Arc::new(RateLimiter::new()),
            fed_egress_limiter: Arc::new(RateLimiter::new()),
            fed_announce_limiter: Arc::new(RateLimiter::new()),
            announce_outbox: Arc::new(crate::federation::AnnounceOutbox::default()),
            view_rate_limiter: Arc::new(RateLimiter::new()),
            bad_sig_ip_limiter: Arc::new(RateLimiter::new()),
            pq_key_cache: Arc::new(PqKeyCache::new()),
            announce_pull_sem: Arc::new(Semaphore::new(8)),
            bridge_pow_sem: Arc::new(Semaphore::new(bridge_pow_concurrency)),
            view_dedup: Arc::new(DashMap::new()),
            stats_cache: Arc::new(DashMap::new()),
            stats_singleflight: Arc::new(DashMap::new()),
            node_aggregates: Arc::default(),
            segment_cache: Arc::new(SegmentResponseCache::new(segment_cache_bytes)),
            user_hash_cache: Arc::new(DashMap::new()),
            flush_lock: Arc::new(AsyncMutex::new(())),
            surge_monitor: Arc::new(SurgeMonitor::new()),
            view_buffer: Arc::new(DashMap::new()),
            view_subnet_daily: Arc::new(DashMap::new()),
            peers,
            services: Arc::default(),
            status_requests: Arc::new(AtomicU64::new(0)),
            metrics,
            heavy_read_sem: Arc::new(Semaphore::new(2)),
            last_rollup_signed: Arc::new(DashMap::new()),
            vote_ip_guard: Arc::new(DashMap::new()),
            legacy_regular_cache: Arc::new(DashMap::new()),
            legacy_against_budget: Arc::new(DashMap::new()),
            risk: Arc::new(crate::risk::Risk::new(risk_cfg)),
            clients,
            risk_tiers: Arc::new(crate::risk::TierCache::default()),
            challenge_secret,
            own_bridge_bind_sig,
            fed_challenge_limiter: Arc::new(RateLimiter::new()),
            fed_heartbeat_limiter: Arc::new(RateLimiter::new()),
            fed_genesis_limiter: Arc::new(RateLimiter::new()),
            fed_profiles_limiter: Arc::new(RateLimiter::new()),
            statements_limiter: Arc::new(RateLimiter::new()),
            set_username_limiter: Arc::new(RateLimiter::new()),
            user_id_search_limiter: Arc::new(RateLimiter::new()),
            user_hash_miss_limiter: Arc::new(RateLimiter::new()),
            genesis_egress_sem: Arc::new(Semaphore::new(genesis_egress_permits)),
            effective_local_api_token: Arc::new(effective_local_api_token),
            census_lock: Arc::new(AsyncMutex::new(())),
            last_census_signed: Arc::new(DashMap::new()),
            census_ip_budget: Arc::new(DashMap::new()),
            deferred_future_events: Arc::new(StdMutex::new(BTreeMap::new())),
            traffic: Arc::new(LocalTrafficMetrics::default()),
            audit,
        })
    }

    pub fn now_ms(&self) -> u64 {
        self.db.now_ms()
    }

    pub fn effective_enabled_services(&self) -> Vec<String> {
        self.db.effective_enabled_services()
    }

    pub fn is_service_enabled(&self, service: &str) -> bool {
        self.db.is_service_enabled(service)
    }

    fn stash_deferred_future_event(&self, ev: &SignedEvent) {
        self.stash_deferred_until(ev, ev.created_at);
    }

    fn stash_deferred_until(&self, ev: &SignedEvent, due_ts: u64) {
        const MAX_DEFERRED_FUTURE_EVENTS: usize = 2_048;
        let key = (due_ts, ev.event_id.clone());
        let mut g = self
            .deferred_future_events
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if g.contains_key(&key) {
            return;
        }
        if g.len() >= MAX_DEFERRED_FUTURE_EVENTS {
            // Keep events closer to becoming due; drop the farthest-future entry if ours is sooner.
            if let Some(last_key) = g.keys().next_back().cloned() {
                if key < last_key {
                    g.remove(&last_key);
                    g.insert(key, ev.clone());
                }
            }
        } else {
            g.insert(key, ev.clone());
        }
    }

    /// Re-ingest any `PeerPull` events that were previously deferred solely for `FutureTimestamp`
    /// once their `created_at` falls within `now_ms + MAX_FUTURE_SKEW_MS`.
    pub async fn retry_due_deferred_future_events(&self) -> usize {
        let now_ms = self.now_ms();
        let due_cutoff = now_ms.saturating_add(crate::protocol::MAX_FUTURE_SKEW_MS);
        let far_cutoff = now_ms.saturating_add(86_400_000);
        let due: Vec<SignedEvent> = {
            let mut g = self
                .deferred_future_events
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            g.retain(|(ts, _), _| *ts <= far_cutoff);
            let due_keys: Vec<(u64, String)> = g
                .range(..=(due_cutoff, "\u{10ffff}".to_string()))
                .take(500)
                .map(|(k, _)| k.clone())
                .collect();
            let mut out = Vec::with_capacity(due_keys.len());
            for k in due_keys {
                if let Some(ev) = g.remove(&k) {
                    out.push(ev);
                }
            }
            out
        };
        if due.is_empty() {
            return 0;
        }
        match self.ingest_pulled(due).await {
            Ok((res, parentless)) => {
                let _ = self.set_aside_with_parent(parentless);
                res.accepted
            }
            Err(_) => 0,
        }
    }

    /// Votes whose parent record is waiting for this node's clock wait together with it. Returns
    /// the votes no waiting parent was found for.
    pub fn set_aside_with_parent(&self, votes: Vec<SignedEvent>) -> Vec<SignedEvent> {
        if votes.is_empty() {
            return votes;
        }
        let waiting: HashMap<String, u64> = self
            .deferred_future_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .map(|(due_ts, id)| (id.clone(), *due_ts))
            .collect();
        let mut left = Vec::new();
        for ev in votes {
            let parent_due = ev
                .parse_and_validate_payload()
                .ok()
                .and_then(|p| VoteParent::of(&p, SignedEvent::logical_scope_from_parsed(&p)))
                .and_then(|p| waiting.get(p.id()).copied());
            match parent_due {
                Some(ts) => self.stash_deferred_until(&ev, ts.max(ev.created_at)),
                None => left.push(ev),
            }
        }
        left
    }

    /// The parent that has to be stored before this pulled vote may be. `None` when there is
    /// nothing to look up: not a vote, already stored, or a record `verify_and_ingest_batch` turns
    /// away anyway (and judges better: a wrong hash is the relaying peer's fault).
    fn parent_to_check(&self, ev: &SignedEvent, rules_supported: bool) -> Option<VoteParent> {
        if !matches!(ev.kind, EventKind::SegmentVote | EventKind::CouncilVote)
            || (!rules_supported && ev.kind == EventKind::SegmentVote)
            || ev.v != crate::protocol::PROTOCOL_VERSION
            || self.db.has_event(&ev.event_id)
        {
            return None;
        }
        let hash32 = ev.verify_event_id().ok()?;
        ev.check_pow(&hash32, self.base_pow_bits(ev.kind)).ok()?;
        let parsed = ev.parse_and_validate_payload().ok()?;
        let scope = SignedEvent::logical_scope_from_parsed(&parsed);
        if scope != crate::sites::GLOBAL_SCOPE && !self.is_service_enabled(scope) {
            return None;
        }
        VoteParent::of(&parsed, scope)
    }

    /// Store records pulled from a peer, parents before votes: everything that is not a vote is
    /// verified and WRITTEN first, then each vote is kept only if what it votes on is in the
    /// database by now, on the same site. Returns the votes that failed this test, untouched, for
    /// the caller to look for their parents.
    ///
    /// A vote without a parent says nothing about the peer that served it: this node may have
    /// turned the parent away itself (clock, rules version), may not host the parent's site, or
    /// the peer may have been handed the vote by somebody else. So it is never held against it.
    pub async fn ingest_pulled(
        &self,
        events: Vec<SignedEvent>,
    ) -> Result<(BatchVerifyStats, Vec<SignedEvent>)> {
        let mut stats = BatchVerifyStats::default();

        // A key may be attached to only one record of its author: do not lose it in the split.
        let mut carried: HashMap<String, String> = HashMap::new();
        for ev in &events {
            if let Some(pk_b64) = ev.pubkey.as_ref().filter(|_| !carried.contains_key(&ev.author)) {
                if let Ok((_, pk_bytes)) = decode_pubkey_b64(pk_b64) {
                    if compute_key_id_hex(&pk_bytes) == ev.author {
                        carried.insert(ev.author.clone(), pk_b64.clone());
                    }
                }
            }
        }
        let with_key = |mut ev: SignedEvent| {
            if ev.pubkey.is_none() {
                ev.pubkey = carried.get(&ev.author).cloned();
            }
            ev
        };

        let (votes, others): (Vec<SignedEvent>, Vec<SignedEvent>) = events
            .into_iter()
            .map(with_key)
            .partition(|e| matches!(e.kind, EventKind::SegmentVote | EventKind::CouncilVote));
        if !others.is_empty() {
            stats.absorb(self.verify_and_ingest_batch(others, IngestSource::PeerPull).await?);
        }
        if votes.is_empty() {
            return Ok((stats, Vec::new()));
        }

        let rules_supported = self.db.is_rules_version_supported();
        let parents: Vec<Option<VoteParent>> =
            votes.iter().map(|ev| self.parent_to_check(ev, rules_supported)).collect();
        let keep: Vec<bool> = if parents.iter().all(Option::is_none) {
            vec![true; votes.len()]
        } else {
            self.db
                .reader
                .with_db(move |conn| {
                    parents
                        .iter()
                        .map(|p| match p {
                            Some(p) => vote_parent_is_stored(conn, p),
                            None => Ok(true),
                        })
                        .collect::<Result<Vec<bool>>>()
                })
                .await?
        };
        let mut ready = Vec::with_capacity(votes.len());
        let mut parentless = Vec::new();
        for (ev, ok) in votes.into_iter().zip(keep) {
            if ok {
                ready.push(ev);
            } else {
                parentless.push(ev);
            }
        }
        if !ready.is_empty() {
            stats.absorb(self.verify_and_ingest_batch(ready, IngestSource::PeerPull).await?);
        }
        Ok((stats, parentless))
    }

    /// Proof-of-work every event of this kind must carry on this network, whoever signed it.
    /// (No exemptions: an event that some nodes accepted and others refused would leave them with
    /// different records.)
    pub fn base_pow_bits(&self, kind: EventKind) -> u32 {
        self.db.network.pow_bits(kind)
    }

    /// Proof-of-work the local bridge mines for the events it signs.
    pub fn bridge_pow_bits(&self, kind: EventKind) -> u32 {
        self.base_pow_bits(kind)
    }

    /// Required PoW bits for mutable `SignedDisplayProfile` records (`<= 14`, `0` on zero-PoW test nets).
    pub fn profile_pow_bits(&self) -> u32 {
        self.db.network.vote_pow_bits.min(DISPLAY_PROFILE_MAX_POW_BITS)
    }

    /// Ingress funnel for signed events (`docs/SIGNATURES.md` §4–§5):
    ///
    /// Whole-batch pre-pass: collect every attached `pubkey` that decodes validly and hashes to
    /// its record's `author`, regardless of what happens to the carrying record.
    ///
    /// Per record (verdicts are NEVER cached by `event_id`):
    /// 1. Shapes and lengths (`v`, hex ids, base64url alphabet & lengths): *invalid*.
    /// 2. Already stored: *duplicate*.
    /// 3. Envelope hash equals `event_id`: *invalid* otherwise (`EventTooLarge`: *declined*).
    /// 4. Clock window, payload rules, and for `DirectPost` the ban list: *declined*.
    /// 5. Network proof-of-work (+ surge uplift for `DirectPost`): *declined*.
    /// 6. Key lookup: attached key mismatch -> *invalid*; no key in batch or `keys` -> *declined* (`unknown_key`).
    /// 7. Ed25519 half (strict RFC 8032, run off-thread in `spawn_blocking`): *invalid*.
    /// 8. ML-DSA half (only if Ed25519 passed, `catch_unwind` + 1,024-entry LRU): *invalid*;
    ///    a caught panic inside the ML-DSA crate is *declined*, logged as an alarm, and never blames a peer.
    /// 9. Daily quota (`DirectPost` only, inside writer) -> store record and, if new, its key together.
    pub async fn verify_and_ingest_batch(
        &self,
        events: Vec<SignedEvent>,
        source: IngestSource,
    ) -> Result<BatchVerifyStats> {
        self.verify_and_ingest_batch_from(events, source, None).await
    }

    /// `verify_and_ingest_batch` for a door that knows the address the records came from
    /// (`client_ip_key`): this node's door policy counts newcomers by address, too (`[risk]`).
    pub async fn verify_and_ingest_batch_from(
        &self,
        events: Vec<SignedEvent>,
        source: IngestSource,
        addr: Option<&str>,
    ) -> Result<BatchVerifyStats> {
        let mut stats = BatchVerifyStats::default();
        if events.is_empty() {
            return Ok(stats);
        }

        let trust = self.db.current_trust();
        let rules_supported = self.db.is_rules_version_supported();
        let deactivated = self.db.deactivated_keys();
        let now_ms = self.now_ms();
        let max_skew_ms = crate::protocol::MAX_FUTURE_SKEW_MS;

        // Whole-batch pre-pass: harvest every valid attached `pubkey` that hashes to its author.
        let mut batch_keys: HashMap<String, (u8, Vec<u8>)> = HashMap::new();
        for ev in &events {
            if parse_hex_32(&ev.author).is_ok() {
                if let Some(ref pk_b64) = ev.pubkey {
                    if !pk_b64.is_empty() {
                        if let Ok((suite, pk_bytes)) = decode_pubkey_b64(pk_b64) {
                            if compute_key_id_hex(&pk_bytes) == ev.author {
                                batch_keys
                                    .entry(ev.author.clone())
                                    .or_insert((suite, pk_bytes));
                            }
                        }
                    }
                }
            }
        }

        // Process parent events (`submit` / `propose` / etc.) stably ahead of child votes within
        // the same batch so `[vote, submit]` or `[council.vote, council.propose]` in one batch
        // always resolves in causal order.
        let mut events = events;
        events.sort_by_key(|e| matches!(e.kind, EventKind::SegmentVote | EventKind::CouncilVote));

        struct Candidate {
            ev: SignedEvent,
            author_id: [u8; 32],
            hash32: [u8; 32],
            suite: u8,
            pk_bytes: Vec<u8>,
            sig_bytes: Vec<u8>,
        }

        let mut candidates: Vec<Candidate> = Vec::new();
        let mut seen_in_batch: HashSet<String> = HashSet::new();
        let mut submitted_in_batch: HashSet<(String, &'static str)> = HashSet::new();
        let mut proposed_in_batch: HashSet<String> = HashSet::new();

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
            // Step 1: Shapes and lengths (`v`, hex ids, base64url alphabet & lengths): invalid.
            if ev.v != crate::protocol::PROTOCOL_VERSION {
                invalid!(
                    rejected_bad_payload_or_hash,
                    format!("{}: unsupported or legacy protocol version {}", ev.event_id, ev.v)
                );
            }
            if parse_hex_32(&ev.event_id).is_err() {
                invalid!(
                    rejected_bad_payload_or_hash,
                    format!("{}: malformed event_id", ev.event_id)
                );
            }
            let Ok(author_id) = parse_hex_32(&ev.author) else {
                stats.bad_sigs += 1;
                invalid!(
                    rejected_bad_sig,
                    format!("{}: malformed author key_id", ev.event_id)
                );
            };
            let Ok(sig_bytes) = decode_sig_b64(&ev.sig) else {
                stats.bad_sigs += 1;
                invalid!(
                    rejected_bad_sig,
                    format!("{}: malformed base64url signature", ev.event_id)
                );
            };
            let attached_key = if let Some(ref pk_b64) = ev.pubkey {
                if pk_b64.is_empty() {
                    stats.bad_sigs += 1;
                    invalid!(
                        rejected_bad_sig,
                        format!("{}: pubkey must be absent or a non-empty string", ev.event_id)
                    );
                }
                match decode_pubkey_b64(pk_b64) {
                    Ok(k) => Some(k),
                    Err(_) => {
                        stats.bad_sigs += 1;
                        invalid!(
                            rejected_bad_sig,
                            format!("{}: malformed attached pubkey", ev.event_id)
                        );
                    }
                }
            } else {
                None
            };

            // Step 2: Already stored: duplicate.
            if self.db.has_event(&ev.event_id) || !seen_in_batch.insert(ev.event_id.clone()) {
                stats.duplicates += 1;
                self.metrics.ingress_duplicates.fetch_add(1, Ordering::Relaxed);
                continue;
            }

            // Step 3: Envelope hash equals `event_id`: invalid otherwise (`EventTooLarge` declined).
            let hash32 = match ev.verify_event_id() {
                Ok(h) => h,
                Err(e @ ProtocolError::EventTooLarge { .. }) => {
                    decline!(rejected_bad_payload_or_hash, format!("{}: {e}", ev.event_id));
                }
                Err(e) => {
                    invalid!(rejected_bad_payload_or_hash, format!("{}: {e}", ev.event_id));
                }
            };

            // Step 4: Clock window, active_rules_version gate, payload rules, and (for DirectPost) ban list: declined.
            if !rules_supported
                && !matches!(
                    ev.kind,
                    EventKind::CouncilAppoint | EventKind::CouncilPropose | EventKind::CouncilVote
                )
            {
                decline!(
                    rejected_bridge_policy,
                    format!(
                        "{}: node software outdated for active network rules_version; upgrade bsb-mesh",
                        ev.event_id
                    )
                );
            }
            if ev.kind != EventKind::CouncilAppoint {
                if let Err(e) = ev.check_future_skew(now_ms, max_skew_ms) {
                    if source == IngestSource::PeerPull
                        && matches!(e, ProtocolError::FutureTimestamp { .. })
                        && ev.created_at <= now_ms.saturating_add(86_400_000)
                    {
                        self.stash_deferred_future_event(&ev);
                    }
                    decline!(rejected_future_skew, format!("{}: {e}", ev.event_id));
                }
            }
            if source == IngestSource::DirectPost && trust.is_banned(&ev.author) {
                decline!(rejected_banned_author, format!("{}: author banned", ev.event_id));
            }
            // Like the ban list, a matter of this node's own door only: records pulled from peers
            // are kept, so nodes do not end up with different ones.
            if source == IngestSource::DirectPost
                && matches!(
                    ev.kind,
                    EventKind::SegmentSubmit | EventKind::SegmentVote | EventKind::SegmentCidMigrate
                )
                && deactivated.contains(&ev.author)
            {
                decline!(
                    rejected_bridge_policy,
                    format!("{}: the author switched this key off", ev.event_id)
                );
            }
            let parsed = match ev.parse_and_validate_payload() {
                Ok(p) => p,
                Err(e) => {
                    let is_unsupported_svc = matches!(
                        &e,
                        ProtocolError::InvalidPayload(_, msg) if msg.starts_with("unsupported service ")
                    );
                    if is_unsupported_svc {
                        decline!(rejected_bridge_policy, format!("{}: {e}", ev.event_id));
                    } else {
                        decline!(rejected_bad_payload_or_hash, format!("{}: {e}", ev.event_id));
                    }
                }
            };
            let scope = SignedEvent::logical_scope_from_parsed(&parsed);
            if scope != crate::sites::GLOBAL_SCOPE && !self.is_service_enabled(scope) {
                decline!(
                    rejected_bridge_policy,
                    format!("{}: service '{scope}' is not enabled on this node", ev.event_id)
                );
            }
            match &parsed {
                crate::protocol::ParsedPayload::SegmentSubmit(_) => {
                    submitted_in_batch.insert((ev.event_id.clone(), scope));
                }
                crate::protocol::ParsedPayload::CouncilPropose(_) => {
                    proposed_in_batch.insert(ev.event_id.clone());
                }
                crate::protocol::ParsedPayload::SegmentVote(v)
                    if source == IngestSource::DirectPost
                        && !self.db.has_segment(&v.target_uuid)
                        && !submitted_in_batch.contains(&(v.target_uuid.clone(), scope)) =>
                {
                    decline!(
                        rejected_bad_payload_or_hash,
                        format!(
                            "{}: vote target segment '{}' does not exist",
                            ev.event_id, v.target_uuid
                        )
                    );
                }
                crate::protocol::ParsedPayload::CouncilVote(cv)
                    if source != IngestSource::PeerPull
                        && !self.db.has_event(&cv.resolution_id)
                        && !proposed_in_batch.contains(&cv.resolution_id) =>
                {
                    decline!(
                        rejected_bad_payload_or_hash,
                        format!(
                            "{}: council vote target resolution '{}' does not exist",
                            ev.event_id, cv.resolution_id
                        )
                    );
                }
                _ => {}
            }

            // Step 5: Proof-of-work: declined.
            let base = self.base_pow_bits(ev.kind);
            if let Err(e) = ev.check_pow(&hash32, base) {
                self.audit.record(AuditInput::system(
                    AuditKind::SignatureOrPowRejected,
                    AuditRouteTemplate::InternalSystem,
                    "low_pow",
                ));
                decline!(rejected_low_pow, format!("{}: {e}", ev.event_id));
            }
            // (Never for an appointment, a resolution or a ballot: no surge at a node's door
            // may keep the genesis key or the anchor nodes from changing the list.)
            if base > 0
                && source == IngestSource::DirectPost
                && !trust.is_trusted(&ev.author)
                && !matches!(
                    ev.kind,
                    EventKind::CouncilAppoint | EventKind::CouncilPropose | EventKind::CouncilVote
                )
                && self
                    .surge_monitor
                    .record_and_check_surge(self.config.pow.adaptive_surge_per_sec)
            {
                if let Err(e) = ev.check_pow(&hash32, base.saturating_add(4)) {
                    self.audit.record(AuditInput::system(
                        AuditKind::SignatureOrPowRejected,
                        AuditRouteTemplate::InternalSystem,
                        "low_pow_surge",
                    ));
                    decline!(rejected_low_pow, format!("{}: {e} (surge)", ev.event_id));
                }
            }

            // Step 6: Key lookup. An attached key that does not hash to `author` is invalid;
            // no key in either the batch or `keys` table is declined with `unknown_key`.
            let (suite, pk_bytes) = if let Some((s, pk)) = attached_key {
                if compute_key_id(&pk) != author_id {
                    stats.bad_sigs += 1;
                    invalid!(
                        rejected_bad_sig,
                        format!("{}: attached pubkey does not hash to author", ev.event_id)
                    );
                }
                (s, pk)
            } else if let Some((s, pk)) = batch_keys.get(&ev.author) {
                (*s, pk.clone())
            } else if let Some((s, pk)) = self.db.get_key(&ev.author) {
                (s, pk)
            } else {
                stats.unknown_key += 1;
                decline!(rejected_bad_sig, format!("{}: unknown_key", ev.event_id));
            };

            if Some(sig_bytes.len()) != sig_len_for_suite(suite) {
                stats.bad_sigs += 1;
                invalid!(
                    rejected_bad_sig,
                    format!("{}: signature length does not match key suite", ev.event_id)
                );
            }

            candidates.push(Candidate {
                ev,
                author_id,
                hash32,
                suite,
                pk_bytes,
                sig_bytes,
            });
        }
        stats.rejected = stats.invalid + stats.declined;
        if stats.bad_sigs > 0 {
            self.audit.record(AuditInput::system(
                AuditKind::SignatureOrPowRejected,
                AuditRouteTemplate::InternalSystem,
                "bad_signature",
            ));
        }

        if candidates.is_empty() {
            return Ok(stats);
        }

        // Steps 7 & 8: Off-thread hybrid verification (Ed25519 first, then ML-DSA inside catch_unwind).
        let pq_cache = self.pq_key_cache.clone();
        let verify_results = tokio::task::spawn_blocking(move || {
            let mut valid: Vec<(SignedEvent, u8, Vec<u8>)> = Vec::with_capacity(candidates.len());
            let mut invalid_msgs: Vec<String> = Vec::new();
            let mut fault_msgs: Vec<String> = Vec::new();

            for c in candidates {
                let ed_pk: &[u8; 32] = match c.pk_bytes[1..1 + ED25519_PUBKEY_LEN].try_into() {
                    Ok(v) => v,
                    Err(_) => {
                        invalid_msgs.push(format!("{}: invalid ed25519 key slice", c.ev.event_id));
                        continue;
                    }
                };
                let ed_sig: &[u8; 64] = match c.sig_bytes[..ED25519_SIG_LEN].try_into() {
                    Ok(v) => v,
                    Err(_) => {
                        invalid_msgs.push(format!("{}: invalid ed25519 sig slice", c.ev.event_id));
                        continue;
                    }
                };
                // Step 7: Ed25519 first — ML-DSA and its key cache are untouched if this fails.
                if verify_ed25519_half(ed_pk, DOMAIN_EVENT_V2, &c.hash32, ed_sig).is_err() {
                    invalid_msgs.push(format!("{}: invalid ed25519 signature", c.ev.event_id));
                    continue;
                }
                // Step 8: ML-DSA with catch_unwind + 1,024-entry parsed-key LRU.
                match verify_mldsa_half_catching_panic(
                    &pq_cache,
                    &c.author_id,
                    c.suite,
                    &c.pk_bytes[1 + ED25519_PUBKEY_LEN..],
                    DOMAIN_EVENT_V2,
                    &c.hash32,
                    &c.sig_bytes[ED25519_SIG_LEN..],
                ) {
                    MlDsaVerifyOutcome::Valid => valid.push((c.ev, c.suite, c.pk_bytes)),
                    MlDsaVerifyOutcome::Invalid => {
                        invalid_msgs.push(format!("{}: invalid ml-dsa signature", c.ev.event_id));
                    }
                    MlDsaVerifyOutcome::LibraryFault(msg) => {
                        error!(
                            "ALARM: ML-DSA verifier panicked while checking event {}: {}",
                            c.ev.event_id, msg
                        );
                        fault_msgs.push(format!(
                            "{}: ml-dsa verifier fault ({msg})",
                            c.ev.event_id
                        ));
                    }
                }
            }
            (valid, invalid_msgs, fault_msgs)
        })
        .await
        .map_err(|e| anyhow::anyhow!("signature verification task failed: {e}"))?;

        let (valid_events, invalid_msgs, fault_msgs) = verify_results;
        if !invalid_msgs.is_empty() {
            let n = invalid_msgs.len();
            stats.invalid += n;
            stats.bad_sigs += n;
            self.metrics
                .ingress_rejected
                .fetch_add(n as u64, Ordering::Relaxed);
            self.metrics
                .rejected_bad_sig
                .fetch_add(n as u64, Ordering::Relaxed);
            self.audit.record(AuditInput::system(
                AuditKind::SignatureOrPowRejected,
                AuditRouteTemplate::InternalSystem,
                "bad_signature",
            ));
            stats.errors.extend(invalid_msgs);
        }
        if !fault_msgs.is_empty() {
            let n = fault_msgs.len();
            stats.declined += n;
            self.metrics
                .ingress_rejected
                .fetch_add(n as u64, Ordering::Relaxed);
            stats.errors.extend(fault_msgs);
        }
        stats.rejected = stats.invalid + stats.declined;

        if valid_events.is_empty() {
            return Ok(stats);
        }

        let prev_services = self.effective_enabled_services();

        // This node's own door (`[risk]`). Asked after the signatures were checked, so that
        // nobody can use up somebody else's day with records they did not sign; and of direct
        // posts only: what a peer stored is taken from it as it is.
        let (valid_events, quota_exempt) = if source == IngestSource::DirectPost {
            self.native_door(valid_events, addr, now_ms, &mut stats).await?
        } else {
            (valid_events, Vec::new())
        };
        if valid_events.is_empty() {
            stats.rejected = stats.invalid + stats.declined;
            return Ok(stats);
        }

        // Step 9: Quota + atomic storage of records and any new author public keys.
        let outcome = self
            .db
            .ingest_events_exempting(valid_events, source, quota_exempt)
            .await?;
        if outcome.inserted > 0 {
            let after_trust = self.db.current_trust();
            let after_services = self.effective_enabled_services();
            if after_trust.active_rules_version != trust.active_rules_version {
                self.audit.record(AuditInput::system(
                    AuditKind::GovernanceTransition,
                    AuditRouteTemplate::InternalSystem,
                    "rules_version_changed",
                ));
            } else if after_trust.anchors != trust.anchors {
                self.audit.record(AuditInput::system(
                    AuditKind::GovernanceTransition,
                    AuditRouteTemplate::InternalSystem,
                    "anchor_roster_changed",
                ));
            } else if after_trust.council.established != trust.council.established {
                self.audit.record(AuditInput::system(
                    AuditKind::GovernanceTransition,
                    AuditRouteTemplate::InternalSystem,
                    "council_established_changed",
                ));
            } else if after_services != prev_services {
                self.audit.record(AuditInput::system(
                    AuditKind::GovernanceTransition,
                    AuditRouteTemplate::InternalSystem,
                    "hosted_services_changed",
                ));
            }
        }
        stats.accepted = outcome.inserted;
        stats.duplicates += outcome.duplicates;
        stats.declined += outcome.quota_rejected + outcome.parentless_rejected;
        stats.rejected = stats.invalid + stats.declined;
        stats.errors.extend(outcome.quota_errors);
        stats.errors.extend(outcome.parentless_errors);
        self.metrics
            .ingress_accepted
            .fetch_add(outcome.inserted as u64, Ordering::Relaxed);
        self.metrics
            .ingress_duplicates
            .fetch_add(outcome.duplicates as u64, Ordering::Relaxed);
        if outcome.parentless_rejected > 0 {
            let n = outcome.parentless_rejected as u64;
            self.metrics.ingress_rejected.fetch_add(n, Ordering::Relaxed);
            self.metrics
                .rejected_bad_payload_or_hash
                .fetch_add(n, Ordering::Relaxed);
        }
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

    /// The door for what a peer brings that this node's operator did not pin (`[risk]
    /// sync_mode`). Returns what goes on to be verified and stored, the ids of the records that
    /// were counted against the peer's day (records of authors this node does not know), and
    /// how many were left with the peer.
    ///
    /// Everything from a pinned peer goes on. From an unpinned one: what is stored already,
    /// appointments, resolutions and ballots (no door keeps the anchor nodes from changing the
    /// list), and the records of authors this node knows: keys of a unit, anchor nodes, regular
    /// contributors. The rest is taken within the peer's day.
    pub async fn sync_door(
        &self,
        peer_url: &str,
        events: Vec<SignedEvent>,
    ) -> Result<(Vec<SignedEvent>, Vec<String>, usize)> {
        use crate::risk::{RiskMode, Tier};
        if self.risk.sync_mode() == RiskMode::Off || events.is_empty() || self.peers.is_pinned(peer_url) {
            return Ok((events, Vec::new(), 0));
        }
        // (`None`: this node only observes. Everything goes on, and is counted afterwards.)
        let room = self.risk.sync_room(peer_url, self.now_ms()).map(|n| n as usize);
        let mut kept = Vec::with_capacity(events.len());
        let mut counted = Vec::new();
        let mut left = 0usize;
        for ev in events {
            let known = self.db.has_event(&ev.event_id)
                || matches!(
                    ev.kind,
                    EventKind::CouncilAppoint | EventKind::CouncilPropose | EventKind::CouncilVote
                )
                || matches!(
                    self.risk_tier_of_key(&ev.author).await?,
                    Tier::Exempt | Tier::Vip | Tier::Regular
                );
            if known {
                kept.push(ev);
            } else if room.is_none_or(|n| counted.len() < n) {
                counted.push(ev.event_id.clone());
                kept.push(ev);
            } else {
                left += 1;
            }
        }
        if left > 0 {
            self.metrics.ingress_rejected.fetch_add(left as u64, Ordering::Relaxed);
            self.metrics.rejected_quota.fetch_add(left as u64, Ordering::Relaxed);
        }
        Ok((kept, counted, left))
    }

    /// The door for segments and votes signed elsewhere (`[risk]`): what stays, and the authors
    /// the fixed daily quota is not asked of (regular contributors, where this door enforces
    /// its own, larger day for them).
    async fn native_door(
        &self,
        valid: Vec<(SignedEvent, u8, Vec<u8>)>,
        addr: Option<&str>,
        now_ms: u64,
        stats: &mut BatchVerifyStats,
    ) -> Result<(Vec<(SignedEvent, u8, Vec<u8>)>, Vec<String>)> {
        use crate::protocol::ParsedPayload;
        use crate::risk::{Action, Request, RiskMode, Rule, Tier};
        if self.risk.mode() == RiskMode::Off {
            return Ok((valid, Vec::new()));
        }
        let max_past_ms = self.risk.config().max_past_skew_secs.saturating_mul(1000);
        let mut kept = Vec::with_capacity(valid.len());
        let mut exempt: Vec<String> = Vec::new();
        for item in valid {
            let ev = &item.0;
            let parsed = match ev.parse_and_validate_payload() {
                Ok(p @ (ParsedPayload::SegmentSubmit(_) | ParsedPayload::SegmentVote(_))) => p,
                // Everything else (statements of anchor nodes, the list, cid migrations) is
                // outside this policy.
                _ => {
                    kept.push(item);
                    continue;
                }
            };
            let tier = self.risk_tier_of_key(&ev.author).await?;
            let mut refused: Option<(Rule, u64)> = None;

            // The date in a record is written by its author.
            if tier != Tier::Exempt
                && max_past_ms > 0
                && ev.created_at.saturating_add(max_past_ms) < now_ms
                && self.risk.refuses(Rule::StaleDate, &ev.author)
            {
                refused = Some((Rule::StaleDate, 0));
            }
            if refused.is_none() {
                let verdict = match &parsed {
                    ParsedPayload::SegmentSubmit(p) => {
                        // The same segment twice by the same key is one segment.
                        let again = if tier == Tier::Exempt {
                            false
                        } else {
                            let (p, author) = (p.clone(), ev.author.clone());
                            self.db
                                .reader
                                .with_db(move |conn| crate::db::repo::own_duplicate_segment(conn, &author, &p))
                                .await?
                        };
                        if again && self.risk.refuses(Rule::Duplicate, &ev.author) {
                            Some(crate::risk::Refusal { rule: Rule::Duplicate, retry_after_secs: 0 })
                        } else {
                            let video = format!("{}:{}", p.service, p.video_id);
                            self.risk.check(
                                &Request {
                                    ident: &ev.author,
                                    tier,
                                    addr,
                                    action: Action::Submit { video: &video },
                                    n: 1,
                                },
                                now_ms,
                            )
                        }
                    }
                    ParsedPayload::SegmentVote(p) => {
                        let against = matches!(
                            p.vote_type,
                            crate::protocol::VoteType::Down | crate::protocol::VoteType::Category
                        );
                        // Whose segment it is matters for a regular contributor's votes against
                        // segments only.
                        let author = if against && tier == Tier::Regular {
                            let target = p.target_uuid.clone();
                            self.db
                                .reader
                                .with_db(move |conn| crate::db::repo::segment_contributor(conn, &target))
                                .await?
                                .unwrap_or_default()
                        } else {
                            String::new()
                        };
                        self.risk.check(
                            &Request {
                                ident: &ev.author,
                                tier,
                                addr,
                                action: Action::Vote { against, author: &author },
                                n: 1,
                            },
                            now_ms,
                        )
                    }
                    _ => None,
                };
                refused = verdict.map(|v| (v.rule, v.retry_after_secs));
            }
            match refused {
                Some((rule, retry)) => {
                    stats.declined += 1;
                    // (A date too far back and a segment sent twice are not a matter of
                    // waiting: they are declined like anything else this node does not take.)
                    if !matches!(rule, Rule::StaleDate | Rule::Duplicate) {
                        stats.rate_limited += 1;
                        stats.retry_after_secs = stats.retry_after_secs.max(retry);
                    }
                    stats.errors.push(format!("{}: {} ({})", ev.event_id, rule.message(), rule.name()));
                    self.metrics.ingress_rejected.fetch_add(1, Ordering::Relaxed);
                    self.metrics.rejected_quota.fetch_add(1, Ordering::Relaxed);
                }
                None => {
                    if tier == Tier::Regular
                        && self.risk.mode() == RiskMode::Enforce
                        && !exempt.contains(&ev.author)
                    {
                        exempt.push(ev.author.clone());
                    }
                    kept.push(item);
                }
            }
        }
        Ok((kept, exempt))
    }

    /// Effective mandatory Bearer token guarding `/api/node/*`.
    pub fn effective_local_api_token(&self) -> &str {
        self.effective_local_api_token.as_str()
    }

    /// Cached 5,000-round BSB mainline `getHash(private_user_id, 5000)` matching `database.zip` & extension.
    /// Is this legacy user a regular contributor (door policy of `[legacy_bridge] guard_votes`)?
    /// The answer is kept for a while; `lookup` reads the database on a miss.
    pub async fn legacy_user_is_regular(&self, legacy_user_hash: &str) -> Result<bool> {
        if let Some(hit) = self.legacy_regular_cache.get(legacy_user_hash) {
            if hit.1.elapsed().as_secs() < LEGACY_REGULAR_CACHE_SECS {
                return Ok(hit.0);
            }
        }
        let own = crate::db::repo::bridge_namespaced_id(&self.bridge_kp.pubkey_hex(), legacy_user_hash);
        let plain = legacy_user_hash.to_string();
        let now_ms = self.now_ms();
        let regular = self
            .db
            .reader
            .with_db(move |conn| {
                crate::db::repo::legacy_user_is_regular(conn, &[plain.as_str(), own.as_str()], now_ms)
            })
            .await?;
        if self.legacy_regular_cache.len() < 200_000 {
            self.legacy_regular_cache
                .insert(legacy_user_hash.to_string(), (regular, Instant::now()));
        }
        Ok(regular)
    }

    /// What this node's door takes a key for (`[risk]`). A key of a unit, an anchor node's key
    /// and this node's own are exempt; everybody else is what their segments make them, and a
    /// key the anchor nodes name regular (rule set 9) is one here, too.
    pub async fn risk_tier_of_key(&self, key: &str) -> Result<crate::risk::Tier> {
        use crate::risk::Tier;
        let trust = self.db.current_trust();
        if trust.is_trusted(key)
            || trust.is_anchor(key)
            || key == self.node_kp.pubkey_hex()
            || key == self.bridge_kp.pubkey_hex()
        {
            return Ok(Tier::Exempt);
        }
        let tier = self.risk_tier_lookup(key.to_string(), vec![key.to_string()], false).await?;
        Ok(if tier == Tier::Newcomer && trust.is_regular(key) { Tier::Regular } else { tier })
    }

    /// What this node's door takes a legacy user for: a VIP of the genesis data, or what the
    /// segments under the ids this bridge knows them by make them.
    pub async fn risk_tier_of_legacy(&self, legacy_user_hash: &str) -> Result<crate::risk::Tier> {
        let own = crate::db::repo::bridge_namespaced_id(&self.bridge_kp.pubkey_hex(), legacy_user_hash);
        self.risk_tier_lookup(
            crate::risk::legacy_ident(legacy_user_hash),
            vec![legacy_user_hash.to_string(), own],
            true,
        )
        .await
    }

    async fn risk_tier_lookup(
        &self,
        ident: String,
        contributor_ids: Vec<String>,
        legacy: bool,
    ) -> Result<crate::risk::Tier> {
        if let Some(tier) = self.risk_tiers.get(&ident) {
            return Ok(tier);
        }
        let now_ms = self.now_ms();
        let genesis_rows = if self.config.storage.hdd_covering_index {
            crate::db::repo::STANDING_GENESIS_ROWS_HDD
        } else {
            crate::db::repo::STANDING_GENESIS_ROWS
        };
        let tier = self
            .db
            .reader
            .with_db(move |conn| {
                if legacy && crate::db::stats::is_genesis_vip(conn, &contributor_ids[0])? {
                    return Ok(crate::risk::Tier::Vip);
                }
                let ids: Vec<&str> = contributor_ids.iter().map(String::as_str).collect();
                Ok(crate::db::repo::contributor_standing(conn, &ids, now_ms, genesis_rows)?.tier())
            })
            .await?;
        self.risk_tiers.put(&ident, tier);
        Ok(tier)
    }

    /// Count one vote against a segment of `author` for this legacy user today. `false`: the
    /// user has used up the day's votes against segments, or those against this author.
    pub fn take_legacy_against_budget(&self, legacy_user_hash: &str, author: &str) -> bool {
        let today = crate::protocol::unix_ms_to_cst_date(self.now_ms());
        let mut entry = self
            .legacy_against_budget
            .entry(legacy_user_hash.to_string())
            .or_insert_with(|| LegacyAgainstBudget { day: today.clone(), total: 0, per_author: HashMap::new() });
        if entry.day != today {
            *entry = LegacyAgainstBudget { day: today, total: 0, per_author: HashMap::new() };
        }
        let of_author = entry.per_author.get(author).copied().unwrap_or(0);
        if entry.total >= LEGACY_AGAINST_PER_DAY || of_author >= LEGACY_AGAINST_PER_AUTHOR_DAY {
            return false;
        }
        entry.total += 1;
        entry.per_author.insert(author.to_string(), of_author + 1);
        true
    }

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

    /// Rate-limited variant of [`Self::cached_public_user_id`]: cached hits are free; cache misses
    /// (5,000-round SHA-256) are bounded per IP to `120` derivations/min.
    pub fn cached_public_user_id_for_ip(
        &self,
        ip_key: &str,
        private_user_id: &str,
    ) -> Option<String> {
        let key = sha256_hex(private_user_id.as_bytes());
        if let Some(cached) = self.user_hash_cache.get(&key) {
            return Some(cached.value().clone());
        }
        if !self.user_hash_miss_limiter.allow(ip_key, 120) {
            self.metrics
                .bridge_rate_limited
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(self.cached_public_user_id(private_user_id))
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
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<Vec<u8>>> + Send + 'static,
    {
        if !allow_cache {
            return self.run_heavy(compute()).await;
        }
        let arrived = Instant::now();
        if let Some(bytes) = self.cached_stats_json(cache_key, ttl_secs, None) {
            return Ok(bytes);
        }

        // One computation per key at a time. A caller who leaves while waiting here just leaves.
        let lock = self
            .stats_singleflight
            .entry(cache_key.to_string())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone();
        let guard = lock.lock_owned().await;
        if let Some(bytes) = self.cached_stats_json(cache_key, ttl_secs, Some(arrived)) {
            return Ok(bytes);
        }

        self.traffic
            .stats_cache_misses
            .fetch_add(1, Ordering::Relaxed);
        // From here on the work belongs to a task of its own, together with the lock: when the
        // caller goes away (a closed page, a proxy that gives up after 100 seconds) the answer is
        // still finished and kept, and nobody starts the same query a second time meanwhile.
        let state = self.clone();
        let key = cache_key.to_string();
        tokio::spawn(async move {
            let _guard = guard;
            let epoch = state.db.stats_epoch.load(Ordering::Relaxed);
            let bytes = state.run_heavy(compute()).await?;
            state.keep_stats_json(key, ttl_secs, epoch, bytes.clone());
            Ok(bytes)
        })
        .await
        .map_err(|e| anyhow::anyhow!("statistics task failed: {e}"))?
    }

    /// The kept answer for `cache_key`, if it still holds: same data, not older than `ttl_secs`.
    /// With `finished_after`, an answer completed since then is good as well: it was being
    /// computed while the caller waited, and on a slow disk new events arrive faster than that.
    fn cached_stats_json(
        &self,
        cache_key: &str,
        ttl_secs: u64,
        finished_after: Option<Instant>,
    ) -> Option<Vec<u8>> {
        let entry = self.stats_cache.get(cache_key)?;
        let (epoch, finished_at, bytes) = entry.value();
        let current = *epoch == self.db.stats_epoch.load(Ordering::Relaxed)
            && finished_at.elapsed().as_secs() < ttl_secs;
        if !current && !finished_after.is_some_and(|t| *finished_at >= t) {
            return None;
        }
        self.traffic
            .stats_cache_hits
            .fetch_add(1, Ordering::Relaxed);
        Some(bytes.clone())
    }

    fn keep_stats_json(&self, cache_key: String, ttl_secs: u64, epoch: u64, bytes: Vec<u8>) {
        let now = Instant::now();
        if self.stats_cache.len() >= MAX_STATS_CACHE_ENTRIES {
            self.stats_cache
                .retain(|_, (_, cat, _)| now.duration_since(*cat).as_secs() < ttl_secs);
            if self.stats_cache.len() >= MAX_STATS_CACHE_ENTRIES {
                // Prefer evicting oldest per-user `user:*` entry first so user-profile lookups
                // never evict global overview/leaderboard/telemetry caches.
                let victim = self
                    .stats_cache
                    .iter()
                    .filter(|e| e.key().starts_with("user:"))
                    .min_by_key(|e| e.value().1)
                    .map(|e| e.key().clone())
                    .or_else(|| {
                        self.stats_cache
                            .iter()
                            .min_by_key(|e| e.value().1)
                            .map(|e| e.key().clone())
                    });
                if let Some(oldest) = victim {
                    self.stats_cache.remove(&oldest);
                }
            }
        }
        self.stats_cache
            .insert(cache_key, (epoch, now, bytes));
        if self.stats_singleflight.len() > MAX_STATS_CACHE_ENTRIES * 2 {
            self.stats_singleflight.retain(|k, _| self.stats_cache.contains_key(k));
        }
    }

    /// Run a whole-table statistics computation under `heavy_read_sem` (at most two at a time).
    /// The permit belongs to a spawned task, not to the request: when the requester goes away the
    /// query still runs to its end, and it keeps counting against the limit until it has.
    pub async fn run_heavy<T, Fut>(&self, fut: Fut) -> Result<T>
    where
        T: Send + 'static,
        Fut: std::future::Future<Output = Result<T>> + Send + 'static,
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
        StatsPolicyFilter::new(self.node_kp.pubkey_hex(), self.db.current_trust())
            .with_self_bridge(self.bridge_kp.pubkey_hex())
            .with_network_id(self.db.network.network_id.clone())
            .with_deactivated(self.db.deactivated_keys())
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
        let today_cst = unix_ms_to_cst_date(self.now_ms());
        // Daily per-subnet (`/24` IPv4 or `/48` IPv6) view budget prevents a handful of IPs
        // from filling an anchor's daily skip cap and crowding out real views.
        const MAX_VIEWS_PER_SUBNET_PER_DAY: u32 = 2_000;
        let subnet_key = crate::api::bsb::subnet_key_for_rate_limit_key(client_ip);
        if self.view_subnet_daily.len() > 16_384 {
            self.view_subnet_daily.retain(|(d, _), _| d == &today_cst);
        }
        {
            let mut count = self
                .view_subnet_daily
                .entry((today_cst.clone(), subnet_key))
                .or_insert(0);
            if *count >= MAX_VIEWS_PER_SUBNET_PER_DAY {
                self.metrics
                    .views_deduped_or_limited
                    .fetch_add(1, Ordering::Relaxed);
                return false;
            }
            *count += 1;
        }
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
        // Only anchor nodes' reports are counted, and an anchor node needs no proof-of-work.
        let pow_bits = 0;
        for draft in drafts {
            let kp = self.node_kp.clone();
            let now = self.now_ms();
            let service = draft.service;
            let stat_date = draft.stat_date;
            let rev = draft.rev;
            let entries = draft.entries;
            let signed = tokio::task::spawn_blocking(move || {
                SignedStatsRollup::build_and_sign_for_service(
                    &kp, service, stat_date, rev, now, entries, pow_bits,
                )
            })
            .await;

            match signed {
                Ok(Ok(rollup)) => {
                    let key = (rollup.service.clone(), rollup.stat_date.clone());
                    if let Err(e) = self
                        .db
                        .store_local_rollup(
                            rollup,
                            self.node_kp.suite(),
                            self.node_kp.public_key_bytes().to_vec(),
                        )
                        .await
                    {
                        warn!("failed storing signed local stats rollup: {e}");
                    } else {
                        if self.last_rollup_signed.len() > 800 {
                            self.last_rollup_signed.clear();
                        }
                        self.last_rollup_signed.insert(key, Instant::now());
                    }
                }
                Ok(Err(e)) => warn!("failed signing local stats rollup: {e}"),
                Err(e) => warn!("local stats rollup signing task panicked: {e}"),
            }
        }
    }

    /// Startup crash recovery: sign any day whose raw counters (`local_skip_counters`) are newer than this node's stored rollup.
    pub async fn recover_unsigned_local_rollups(&self) {
        let _guard = self.flush_lock.lock().await;
        let max_entries = ROLLUP_MAX_ENTRIES;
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

    /// Serialized flush of buffered local skip counts into `local_skip_counters` and monotonic
    /// `SignedStatsRollup` signing (prevents concurrent flush races and CST midnight drift).
    async fn flush_view_buffer_inner(&self, sign_now: bool) {
        let _guard = self.flush_lock.lock().await;

        // Prune stale per-IP vote guards (one hour is the guard's lifetime).
        if !self.vote_ip_guard.is_empty() {
            let now = Instant::now();
            self.vote_ip_guard
                .retain(|_, (_, ts)| now.duration_since(*ts).as_secs() < 3600);
        }
        // ... and what the door remembers about legacy users' votes against segments.
        if !self.legacy_regular_cache.is_empty() {
            let now = Instant::now();
            self.legacy_regular_cache
                .retain(|_, (_, ts)| now.duration_since(*ts).as_secs() < LEGACY_REGULAR_CACHE_SECS);
        }
        if !self.legacy_against_budget.is_empty() {
            let today = crate::protocol::unix_ms_to_cst_date(self.now_ms());
            self.legacy_against_budget.retain(|_, b| b.day == today);
        }
        self.risk.prune(self.now_ms());
        self.risk_tiers.prune();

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
        let max_entries = ROLLUP_MAX_ENTRIES;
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
                        .get(&(d.service.clone(), d.stat_date.clone()))
                        .map(|t| t.elapsed() >= min_gap)
                        .unwrap_or(true)
            })
            .collect();
        if !due.is_empty() {
            self.sign_and_store_local_drafts(due).await;
        }
    }

    /// Checks for incoming `SignedStatsRollup`s (`ROLLUP_FORMAT_VERSION = 3`, hybrid Ed25519 + ML-DSA):
    /// Whole-batch pre-pass collects valid attached `pubkey`s hashing to `node_pubkey`.
    /// Per rollup:
    /// 1. Older/unknown rollup version (`v != 3`) is declined as unsupported without blaming the relay.
    /// 2. Only reports signed by an anchor node are kept (policy -> declined).
    /// 3. Future timestamp skew & date window guard -> declined.
    /// 4. Strict canonical entry sorting/uniqueness, shapes, & JCS SHA-256 -> hash/shape mismatch is invalid.
    /// 5. Per-segment/day & per-node/day inflation caps -> declined.
    /// 6. Key lookup (batch pre-pass or `keys` table; attached mismatch -> invalid; missing -> declined `unknown_key`).
    /// 7. Off-thread (`spawn_blocking`) Ed25519 first, then ML-DSA (`catch_unwind` + LRU) over `DOMAIN_STATS_ROLLUP_V3`.
    pub async fn verify_and_merge_rollups(
        &self,
        rollups: Vec<SignedStatsRollup>,
    ) -> Result<RollupVerifyStats> {
        let mut stats = RollupVerifyStats::default();
        if rollups.is_empty() {
            return Ok(stats);
        }
        if !self.db.is_rules_version_supported() {
            stats.rejected = rollups.len();
            stats.errors.push(
                "node software outdated for active network rules_version; upgrade bsb-mesh"
                    .to_string(),
            );
            return Ok(stats);
        }

        let trust = self.db.current_trust();
        let now_ms = self.now_ms();
        let max_skew_ms = crate::protocol::MAX_FUTURE_SKEW_MS;

        // Whole-batch pre-pass: collect valid attached public keys hashing to `node_pubkey`.
        let mut batch_keys: HashMap<String, (u8, Vec<u8>)> = HashMap::new();
        for r in &rollups {
            if parse_hex_32(&r.node_pubkey).is_ok() {
                if let Some(ref pk_b64) = r.pubkey {
                    if !pk_b64.is_empty() {
                        if let Ok((suite, pk_bytes)) = decode_pubkey_b64(pk_b64) {
                            if compute_key_id_hex(&pk_bytes) == r.node_pubkey {
                                batch_keys
                                    .entry(r.node_pubkey.clone())
                                    .or_insert((suite, pk_bytes));
                            }
                        }
                    }
                }
            }
        }

        struct RollupCandidate {
            rollup: SignedStatsRollup,
            node_id: [u8; 32],
            hash32: [u8; 32],
            suite: u8,
            pk_bytes: Vec<u8>,
            sig_bytes: Vec<u8>,
        }

        let mut candidates: Vec<RollupCandidate> = Vec::new();
        let mut seen_hashes: HashSet<String> = HashSet::new();

        for r in rollups {
            if !seen_hashes.insert(r.rollup_hash.clone()) {
                stats.duplicates += 1;
                self.metrics
                    .rollups_duplicates
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // Older/unsupported rollup format is declined without blaming the relay.
            if r.v != crate::protocol::ROLLUP_FORMAT_VERSION {
                stats.rejected += 1;
                self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .rollups_rejected_bad_structure
                    .fetch_add(1, Ordering::Relaxed);
                stats.errors.push(format!(
                    "{}: unsupported rollup format version {}",
                    r.node_pubkey, r.v
                ));
                continue;
            }
            // Only anchor nodes report.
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
            if !trust.is_anchor(&r.node_pubkey) {
                stats.rejected += 1;
                self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .rollups_rejected_untrusted_policy
                    .fetch_add(1, Ordering::Relaxed);
                stats
                    .errors
                    .push(format!("{}: reporting node is not an anchor node", r.node_pubkey));
                continue;
            }
            // Future clock skew & date window guard
            if let Err(e) = r
                .check_future_skew(now_ms, max_skew_ms)
                .and_then(|_| r.check_date_window(now_ms, 0))
            {
                stats.rejected += 1;
                self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .rollups_rejected_date_or_skew
                    .fetch_add(1, Ordering::Relaxed);
                stats.errors.push(format!("{}: {e}", r.node_pubkey));
                continue;
            }
            // Structure, shapes, canonical sorting, uniqueness & JCS SHA-256
            let hash32 = match r.verify_hash_and_structure(ROLLUP_MAX_ENTRIES) {
                Ok(h) => h,
                Err(e) => {
                    let is_bad_sig = matches!(
                        e,
                        ProtocolError::Crypto(
                            CryptoError::InvalidSigLength
                                | CryptoError::InvalidBase64Url(_)
                                | CryptoError::VerificationFailed
                                | CryptoError::KeyIdMismatch
                                | CryptoError::UnsupportedSuite(_)
                        )
                    );
                    if is_bad_sig
                        || matches!(e, ProtocolError::EventIdMismatch { .. } | ProtocolError::Crypto(_))
                    {
                        stats.invalid += 1;
                        if is_bad_sig || matches!(e, ProtocolError::Crypto(_)) {
                            stats.bad_sigs += 1;
                        }
                    }
                    stats.rejected += 1;
                    self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                    if is_bad_sig {
                        self.metrics
                            .rollups_rejected_bad_sig
                            .fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.metrics
                            .rollups_rejected_bad_structure
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    stats.errors.push(format!("{}: {e}", r.node_pubkey));
                    continue;
                }
            };
            // Decline rollups for sites not enabled on this node (policy -> 0 invalid, 0 bad_sigs).
            if !self.is_service_enabled(&r.service) {
                stats.rejected += 1;
                self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .rollups_rejected_untrusted_policy
                    .fetch_add(1, Ordering::Relaxed);
                stats.errors.push(format!(
                    "{}: service '{}' is not enabled on this node",
                    r.node_pubkey, r.service
                ));
                continue;
            }
            // Anti-inflation daily caps
            if r.max_entry_skips() > ROLLUP_MAX_SKIPS_PER_SEGMENT
                || r.total_skips() > ROLLUP_MAX_SKIPS_PER_NODE_DAY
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

            let Ok(node_id) = parse_hex_32(&r.node_pubkey) else {
                stats.invalid += 1;
                stats.rejected += 1;
                self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .rollups_rejected_bad_structure
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let Ok(sig_bytes) = decode_sig_b64(&r.sig) else {
                stats.invalid += 1;
                stats.bad_sigs += 1;
                stats.rejected += 1;
                self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .rollups_rejected_bad_sig
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            };

            let attached_key = if let Some(ref pk_b64) = r.pubkey {
                if pk_b64.is_empty() {
                    stats.invalid += 1;
                    stats.bad_sigs += 1;
                    stats.rejected += 1;
                    self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .rollups_rejected_bad_sig
                        .fetch_add(1, Ordering::Relaxed);
                    stats
                        .errors
                        .push(format!("{}: pubkey must be absent or non-empty", r.node_pubkey));
                    continue;
                }
                match decode_pubkey_b64(pk_b64) {
                    Ok(k) => Some(k),
                    Err(_) => {
                        stats.invalid += 1;
                        stats.bad_sigs += 1;
                        stats.rejected += 1;
                        self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                        self.metrics
                            .rollups_rejected_bad_sig
                            .fetch_add(1, Ordering::Relaxed);
                        stats
                            .errors
                            .push(format!("{}: malformed attached pubkey", r.node_pubkey));
                        continue;
                    }
                }
            } else {
                None
            };

            let (suite, pk_bytes) = if let Some((s, pk)) = attached_key {
                if compute_key_id(&pk) != node_id {
                    stats.invalid += 1;
                    stats.bad_sigs += 1;
                    stats.rejected += 1;
                    self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .rollups_rejected_bad_sig
                        .fetch_add(1, Ordering::Relaxed);
                    stats.errors.push(format!(
                        "{}: attached pubkey does not hash to node_pubkey",
                        r.node_pubkey
                    ));
                    continue;
                }
                (s, pk)
            } else if let Some((s, pk)) = batch_keys.get(&r.node_pubkey) {
                (*s, pk.clone())
            } else if let Some((s, pk)) = self.db.get_key(&r.node_pubkey) {
                (s, pk)
            } else {
                stats.unknown_key += 1;
                stats.rejected += 1;
                self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .rollups_rejected_bad_sig
                    .fetch_add(1, Ordering::Relaxed);
                stats
                    .errors
                    .push(format!("{}: unknown_key", r.node_pubkey));
                continue;
            };

            if Some(sig_bytes.len()) != sig_len_for_suite(suite) {
                stats.invalid += 1;
                stats.bad_sigs += 1;
                stats.rejected += 1;
                self.metrics.rollups_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .rollups_rejected_bad_sig
                    .fetch_add(1, Ordering::Relaxed);
                stats.errors.push(format!(
                    "{}: rollup signature length does not match key suite",
                    r.node_pubkey
                ));
                continue;
            }

            candidates.push(RollupCandidate {
                rollup: r,
                node_id,
                hash32,
                suite,
                pk_bytes,
                sig_bytes,
            });
        }

        if candidates.is_empty() {
            return Ok(stats);
        }

        let pq_cache = self.pq_key_cache.clone();
        let (valid_rollups, invalid_msgs, fault_msgs) = tokio::task::spawn_blocking(move || {
            let mut good: Vec<(SignedStatsRollup, u8, Vec<u8>)> =
                Vec::with_capacity(candidates.len());
            let mut invalid_msgs: Vec<String> = Vec::new();
            let mut fault_msgs: Vec<String> = Vec::new();

            for c in candidates {
                let ed_pk: &[u8; 32] = match c.pk_bytes[1..1 + ED25519_PUBKEY_LEN].try_into() {
                    Ok(v) => v,
                    Err(_) => {
                        invalid_msgs
                            .push(format!("{}: invalid ed25519 key slice", c.rollup.node_pubkey));
                        continue;
                    }
                };
                let ed_sig: &[u8; 64] = match c.sig_bytes[..ED25519_SIG_LEN].try_into() {
                    Ok(v) => v,
                    Err(_) => {
                        invalid_msgs
                            .push(format!("{}: invalid ed25519 sig slice", c.rollup.node_pubkey));
                        continue;
                    }
                };
                if verify_ed25519_half(ed_pk, DOMAIN_STATS_ROLLUP_V3, &c.hash32, ed_sig).is_err() {
                    invalid_msgs.push(format!(
                        "{}: invalid rollup ed25519 signature",
                        c.rollup.node_pubkey
                    ));
                    continue;
                }
                match verify_mldsa_half_catching_panic(
                    &pq_cache,
                    &c.node_id,
                    c.suite,
                    &c.pk_bytes[1 + ED25519_PUBKEY_LEN..],
                    DOMAIN_STATS_ROLLUP_V3,
                    &c.hash32,
                    &c.sig_bytes[ED25519_SIG_LEN..],
                ) {
                    MlDsaVerifyOutcome::Valid => good.push((c.rollup, c.suite, c.pk_bytes)),
                    MlDsaVerifyOutcome::Invalid => {
                        invalid_msgs.push(format!(
                            "{}: invalid rollup ml-dsa signature",
                            c.rollup.node_pubkey
                        ));
                    }
                    MlDsaVerifyOutcome::LibraryFault(msg) => {
                        error!(
                            "ALARM: ML-DSA verifier panicked while checking rollup {}: {}",
                            c.rollup.rollup_hash, msg
                        );
                        fault_msgs.push(format!(
                            "{}: ml-dsa verifier fault ({msg})",
                            c.rollup.node_pubkey
                        ));
                    }
                }
            }
            (good, invalid_msgs, fault_msgs)
        })
        .await
        .map_err(|e| anyhow::anyhow!("rollup signature verification task failed: {e}"))?;

        if !invalid_msgs.is_empty() {
            let n = invalid_msgs.len();
            stats.invalid += n;
            stats.bad_sigs += n;
            stats.rejected += n;
            self.metrics
                .rollups_rejected
                .fetch_add(n as u64, Ordering::Relaxed);
            self.metrics
                .rollups_rejected_bad_sig
                .fetch_add(n as u64, Ordering::Relaxed);
            stats.errors.extend(invalid_msgs);
        }
        if !fault_msgs.is_empty() {
            let n = fault_msgs.len();
            stats.rejected += n;
            self.metrics
                .rollups_rejected
                .fetch_add(n as u64, Ordering::Relaxed);
            stats.errors.extend(fault_msgs);
        }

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

    // -----------------------------------------------------------------------
    // Federated Node Scale & Contribution Census (witnessing, anti-Sybil & CRDT)
    // -----------------------------------------------------------------------

    /// Issue a stateless 60-second HMAC-SHA256 challenge bound to `(timestamp_ms, ip_key, network_id)`.
    pub fn issue_node_challenge(&self, ip_key: &str) -> String {
        let ts_ms = self.now_ms();
        let msg = format!("{ts_ms}|{ip_key}|{}", self.db.network.network_id);
        let mac = hmac_sha256(&self.challenge_secret, msg.as_bytes());
        format!("{ts_ms}.{}", hex::encode(mac))
    }

    /// Verify a stateless NAT heartbeat challenge token (`<= 60s` old, constant-time HMAC check).
    pub fn verify_node_challenge(&self, ip_key: &str, token: &str) -> bool {
        let Some((ts_str, mac_hex)) = token.split_once('.') else {
            return false;
        };
        let Ok(ts_ms) = ts_str.parse::<u64>() else {
            return false;
        };
        let Ok(got_mac) = parse_hex_32(mac_hex) else {
            return false;
        };
        let now_ms = self.now_ms();
        if ts_ms > now_ms.saturating_add(5_000) || now_ms.saturating_sub(ts_ms) > 60_000 {
            return false;
        }
        let msg = format!("{ts_ms}|{ip_key}|{}", self.db.network.network_id);
        let expected = hmac_sha256(&self.challenge_secret, msg.as_bytes());
        ct_eq_32(&expected, &got_mac)
    }

    /// Per-day, per-IP (or IPv6 `/64`) Sybil admission cap for non-anchor nodes:
    /// at most `MAX_PUBLIC_NODES_PER_IP_DAY` (2) public and `MAX_NAT_NODES_PER_IP_DAY` (1) NAT
    /// distinct non-anchor `node_pubkey`s per IP per day. Active council anchors are exempt.
    pub fn admit_census_ip_budget(
        &self,
        stat_date: &str,
        ip_key: &str,
        reachability: NodeReachability,
        node_pubkey: &str,
    ) -> bool {
        if self.db.current_trust().is_anchor(node_pubkey) {
            return true;
        }
        if self.census_ip_budget.len() > 4_096 {
            let today = stat_date.to_string();
            self.census_ip_budget.retain(|k, _| k.0 == today);
        }
        let max_cap = match reachability {
            NodeReachability::Public => MAX_PUBLIC_NODES_PER_IP_DAY,
            NodeReachability::Nat => MAX_NAT_NODES_PER_IP_DAY,
        };
        let key = (stat_date.to_string(), ip_key.to_string(), reachability.as_str());
        let mut entry = self.census_ip_budget.entry(key).or_default();
        if entry.contains(node_pubkey) {
            return true;
        }
        if entry.len() >= max_cap {
            return false;
        }
        entry.insert(node_pubkey.to_string());
        true
    }

    async fn sign_and_store_local_census_drafts(&self, drafts: Vec<LocalNodeCensusDraft>) {
        let pow_bits = 0;
        for draft in drafts {
            let kp = self.node_kp.clone();
            let now = self.now_ms();
            let stat_date = draft.stat_date;
            let rev = draft.rev;
            let entries = draft.entries;
            let signed = tokio::task::spawn_blocking(move || {
                SignedNodeCensusRollup::build_and_sign(&kp, stat_date, rev, now, entries, pow_bits)
            })
            .await;

            match signed {
                Ok(Ok(rollup)) => {
                    let date = rollup.stat_date.clone();
                    if let Err(e) = self
                        .db
                        .store_local_node_census_rollup(
                            rollup,
                            self.node_kp.suite(),
                            self.node_kp.public_key_bytes().to_vec(),
                        )
                        .await
                    {
                        warn!("failed storing signed local node census rollup: {e}");
                    } else {
                        if self.last_census_signed.len() > 400 {
                            self.last_census_signed.clear();
                        }
                        self.last_census_signed.insert(date, Instant::now());
                    }
                }
                Ok(Err(e)) => warn!("failed signing local node census rollup: {e}"),
                Err(e) => warn!("local node census rollup signing task panicked: {e}"),
            }
        }
    }

    /// Record witnessed live nodes (anchor-only) and sign an updated daily `SignedNodeCensusRollup`
    /// whenever the day's witnessed set or node metadata changed.
    pub async fn record_witnessed_nodes(
        &self,
        items: Vec<(String, NodeCensusEntry)>,
        sign_now: bool,
    ) {
        if !self.config.stats.enabled || items.is_empty() {
            return;
        }
        if !self.db.current_trust().is_anchor(&self.node_kp.pubkey_hex()) {
            return;
        }
        let _guard = self.census_lock.lock().await;
        let drafts = match self
            .db
            .upsert_local_node_witnesses(items, true, CENSUS_MAX_ENTRIES)
            .await
        {
            Ok(d) => d,
            Err(e) => {
                warn!("failed persisting local node census witnesses: {e}");
                return;
            }
        };
        if drafts.is_empty() {
            return;
        }
        let min_gap = Duration::from_secs(self.config.stats.rollup_sign_interval_secs.min(15));
        let due: Vec<LocalNodeCensusDraft> = drafts
            .into_iter()
            .filter(|d| {
                sign_now
                    || self
                        .last_census_signed
                        .get(&d.stat_date)
                        .map(|t| t.elapsed() >= min_gap)
                        .unwrap_or(true)
            })
            .collect();
        if !due.is_empty() {
            self.sign_and_store_local_census_drafts(due).await;
        }
    }

    /// Build this node's own `NodeCensusEntry` (used by anchors for self-witnessing).
    pub fn build_self_census_entry(&self) -> Option<(String, NodeCensusEntry)> {
        let node_pk = self.node_kp.pubkey_hex();
        let bridge_pk = self.bridge_kp.pubkey_hex();
        if node_pk == bridge_pk {
            return None;
        }
        let now_ms = self.now_ms();
        let today = unix_ms_to_cst_date(now_ms);
        let public_url = normalize_peer_url(&self.config.node.public_url).unwrap_or_default();
        let reachability = if public_url.is_empty() {
            NodeReachability::Nat
        } else {
            NodeReachability::Public
        };
        Some((
            today,
            NodeCensusEntry {
                node_pubkey: node_pk,
                bridge_pubkey: bridge_pk,
                suite: self.node_kp.suite(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                reachability,
                public_url,
                last_seen_ms: now_ms,
                bridge_pubkey_b64: self.bridge_kp.public_key_b64().to_string(),
                bridge_bind_sig: self.own_bridge_bind_sig.clone(),
            },
        ))
    }

    /// Anchor self-witnessing: records this anchor in its own daily census rollup.
    pub async fn witness_self_if_anchor(&self, sign_now: bool) {
        if !self.config.stats.enabled
            || !self.db.is_rules_version_supported()
            || !self.db.current_trust().is_anchor(&self.node_kp.pubkey_hex())
        {
            return;
        }
        if let Some(item) = self.build_self_census_entry() {
            self.record_witnessed_nodes(vec![item], sign_now).await;
        }
    }

    /// Sign any dirty local node witness dates that were throttled or left unsigned before a restart.
    pub async fn recover_unsigned_local_node_census(&self) {
        if !self.config.stats.enabled
            || !self.db.is_rules_version_supported()
            || !self.db.current_trust().is_anchor(&self.node_kp.pubkey_hex())
        {
            return;
        }
        let _guard = self.census_lock.lock().await;
        match self
            .db
            .recover_unsigned_local_node_census(CENSUS_MAX_ENTRIES)
            .await
        {
            Ok(drafts) if !drafts.is_empty() => {
                self.sign_and_store_local_census_drafts(drafts).await;
            }
            Ok(_) => {}
            Err(e) => warn!("failed recovering unsigned local node census rollups: {e}"),
        }
    }

    /// Verify and deterministically merge incoming anchor-signed `SignedNodeCensusRollup`s.
    pub async fn verify_and_merge_node_census_rollups(
        &self,
        rollups: Vec<SignedNodeCensusRollup>,
    ) -> Result<RollupVerifyStats> {
        let mut stats = RollupVerifyStats::default();
        if rollups.is_empty() {
            return Ok(stats);
        }
        if !self.db.is_rules_version_supported() {
            stats.rejected = rollups.len();
            stats.errors.push(
                "node software outdated for active network rules_version; upgrade bsb-mesh"
                    .to_string(),
            );
            return Ok(stats);
        }

        let trust = self.db.current_trust();
        let now_ms = self.now_ms();
        let max_skew_ms = crate::protocol::MAX_FUTURE_SKEW_MS;

        // Whole-batch pre-pass: collect valid attached pubkeys hashing to `anchor_pubkey`.
        let mut batch_keys: HashMap<String, (u8, Vec<u8>)> = HashMap::new();
        for r in &rollups {
            if parse_hex_32(&r.anchor_pubkey).is_ok() {
                if let Some(ref pk_b64) = r.pubkey {
                    if !pk_b64.is_empty() {
                        if let Ok((suite, pk_bytes)) = decode_pubkey_b64(pk_b64) {
                            if compute_key_id_hex(&pk_bytes) == r.anchor_pubkey {
                                batch_keys
                                    .entry(r.anchor_pubkey.clone())
                                    .or_insert((suite, pk_bytes));
                            }
                        }
                    }
                }
            }
        }

        struct CensusCandidate {
            rollup: SignedNodeCensusRollup,
            anchor_id: [u8; 32],
            hash32: [u8; 32],
            suite: u8,
            pk_bytes: Vec<u8>,
            sig_bytes: Vec<u8>,
        }

        let mut candidates: Vec<CensusCandidate> = Vec::new();
        let mut seen_hashes: HashSet<String> = HashSet::new();

        for r in rollups {
            if !seen_hashes.insert(r.rollup_hash.clone()) {
                stats.duplicates += 1;
                self.metrics
                    .census_rollups_duplicates
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if r.v != NODE_CENSUS_FORMAT_VERSION {
                stats.rejected += 1;
                self.metrics
                    .census_rollups_rejected
                    .fetch_add(1, Ordering::Relaxed);
                stats.errors.push(format!(
                    "{}: unsupported node census version {}",
                    r.anchor_pubkey, r.v
                ));
                continue;
            }
            if trust.is_banned(&r.anchor_pubkey) || !trust.is_anchor(&r.anchor_pubkey) {
                stats.rejected += 1;
                self.metrics
                    .census_rollups_rejected
                    .fetch_add(1, Ordering::Relaxed);
                stats.errors.push(format!(
                    "{}: node census signer is not an active anchor",
                    r.anchor_pubkey
                ));
                continue;
            }
            if let Err(e) = r
                .check_future_skew(now_ms, max_skew_ms)
                .and_then(|_| r.check_date_window(now_ms, 0))
            {
                stats.rejected += 1;
                self.metrics
                    .census_rollups_rejected
                    .fetch_add(1, Ordering::Relaxed);
                stats.errors.push(format!("{}: {e}", r.anchor_pubkey));
                continue;
            }
            let hash32 = match r.validate_structure_and_hash(CENSUS_MAX_ENTRIES) {
                Ok(h) => h,
                Err(e) => {
                    if matches!(
                        e,
                        ProtocolError::EventIdMismatch { .. } | ProtocolError::Crypto(_)
                    ) {
                        stats.invalid += 1;
                        if matches!(e, ProtocolError::Crypto(_)) {
                            stats.bad_sigs += 1;
                        }
                    }
                    stats.rejected += 1;
                    self.metrics
                        .census_rollups_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    stats.errors.push(format!("{}: {e}", r.anchor_pubkey));
                    continue;
                }
            };
            let Ok(anchor_id) = parse_hex_32(&r.anchor_pubkey) else {
                stats.invalid += 1;
                stats.rejected += 1;
                self.metrics
                    .census_rollups_rejected
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let Ok(sig_bytes) = decode_sig_b64(&r.sig) else {
                stats.invalid += 1;
                stats.bad_sigs += 1;
                stats.rejected += 1;
                self.metrics
                    .census_rollups_rejected
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            };

            let attached_key = if let Some(ref pk_b64) = r.pubkey {
                if pk_b64.is_empty() {
                    stats.invalid += 1;
                    stats.bad_sigs += 1;
                    stats.rejected += 1;
                    self.metrics
                        .census_rollups_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                match decode_pubkey_b64(pk_b64) {
                    Ok(k) => Some(k),
                    Err(_) => {
                        stats.invalid += 1;
                        stats.bad_sigs += 1;
                        stats.rejected += 1;
                        self.metrics
                            .census_rollups_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }
            } else {
                None
            };

            let (suite, pk_bytes) = if let Some((s, pk)) = attached_key {
                if compute_key_id(&pk) != anchor_id {
                    stats.invalid += 1;
                    stats.bad_sigs += 1;
                    stats.rejected += 1;
                    self.metrics
                        .census_rollups_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    stats.errors.push(format!(
                        "{}: attached pubkey does not hash to anchor_pubkey",
                        r.anchor_pubkey
                    ));
                    continue;
                }
                (s, pk)
            } else if let Some((s, pk)) = batch_keys.get(&r.anchor_pubkey) {
                (*s, pk.clone())
            } else if let Some((s, pk)) = self.db.get_key(&r.anchor_pubkey) {
                (s, pk)
            } else {
                stats.unknown_key += 1;
                stats.rejected += 1;
                self.metrics
                    .census_rollups_rejected
                    .fetch_add(1, Ordering::Relaxed);
                stats
                    .errors
                    .push(format!("{}: unknown_key", r.anchor_pubkey));
                continue;
            };

            if Some(sig_bytes.len()) != sig_len_for_suite(suite) {
                stats.invalid += 1;
                stats.bad_sigs += 1;
                stats.rejected += 1;
                self.metrics
                    .census_rollups_rejected
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            candidates.push(CensusCandidate {
                rollup: r,
                anchor_id,
                hash32,
                suite,
                pk_bytes,
                sig_bytes,
            });
        }

        if candidates.is_empty() {
            return Ok(stats);
        }

        let pq_cache = self.pq_key_cache.clone();
        let net_id_for_bind = self.db.network.network_id.clone();
        let (valid_rollups, invalid_msgs, fault_msgs) = tokio::task::spawn_blocking(move || {
            let mut good: Vec<(SignedNodeCensusRollup, u8, Vec<u8>)> =
                Vec::with_capacity(candidates.len());
            let mut invalid_msgs: Vec<String> = Vec::new();
            let mut fault_msgs: Vec<String> = Vec::new();

            for c in candidates {
                let ed_pk: &[u8; 32] = match c.pk_bytes[1..1 + ED25519_PUBKEY_LEN].try_into() {
                    Ok(v) => v,
                    Err(_) => {
                        invalid_msgs.push(format!(
                            "{}: invalid ed25519 key slice",
                            c.rollup.anchor_pubkey
                        ));
                        continue;
                    }
                };
                let ed_sig: &[u8; 64] = match c.sig_bytes[..ED25519_SIG_LEN].try_into() {
                    Ok(v) => v,
                    Err(_) => {
                        invalid_msgs.push(format!(
                            "{}: invalid ed25519 sig slice",
                            c.rollup.anchor_pubkey
                        ));
                        continue;
                    }
                };
                if verify_ed25519_half(ed_pk, DOMAIN_NODE_CENSUS_V1, &c.hash32, ed_sig).is_err() {
                    invalid_msgs.push(format!(
                        "{}: invalid node census ed25519 signature",
                        c.rollup.anchor_pubkey
                    ));
                    continue;
                }
                match verify_mldsa_half_catching_panic(
                    &pq_cache,
                    &c.anchor_id,
                    c.suite,
                    &c.pk_bytes[1 + ED25519_PUBKEY_LEN..],
                    DOMAIN_NODE_CENSUS_V1,
                    &c.hash32,
                    &c.sig_bytes[ED25519_SIG_LEN..],
                ) {
                    MlDsaVerifyOutcome::Valid => {
                        let mut bad_bind: Option<String> = None;
                        for entry in &c.rollup.entries {
                            if !entry.bridge_pubkey_b64.is_empty()
                                || !entry.bridge_bind_sig.is_empty()
                            {
                                if let Err(e) = crate::protocol::verify_node_bridge_bind(
                                    &entry.bridge_pubkey_b64,
                                    &entry.bridge_pubkey,
                                    &net_id_for_bind,
                                    &entry.node_pubkey,
                                    &entry.bridge_bind_sig,
                                ) {
                                    bad_bind = Some(format!(
                                        "{}: invalid bridge_bind_sig for node {}: {e}",
                                        c.rollup.anchor_pubkey, entry.node_pubkey
                                    ));
                                    break;
                                }
                            }
                        }
                        if let Some(msg) = bad_bind {
                            invalid_msgs.push(msg);
                        } else {
                            good.push((c.rollup, c.suite, c.pk_bytes));
                        }
                    }
                    MlDsaVerifyOutcome::Invalid => {
                        invalid_msgs.push(format!(
                            "{}: invalid node census ml-dsa signature",
                            c.rollup.anchor_pubkey
                        ));
                    }
                    MlDsaVerifyOutcome::LibraryFault(msg) => {
                        error!(
                            "ALARM: ML-DSA verifier panicked while checking node census rollup {}: {}",
                            c.rollup.rollup_hash, msg
                        );
                        fault_msgs.push(format!(
                            "{}: ml-dsa verifier fault ({msg})",
                            c.rollup.anchor_pubkey
                        ));
                    }
                }
            }
            (good, invalid_msgs, fault_msgs)
        })
        .await
        .map_err(|e| anyhow::anyhow!("node census signature verification task failed: {e}"))?;

        if !invalid_msgs.is_empty() {
            let n = invalid_msgs.len();
            stats.invalid += n;
            stats.bad_sigs += n;
            stats.rejected += n;
            self.metrics
                .census_rollups_rejected
                .fetch_add(n as u64, Ordering::Relaxed);
            stats.errors.extend(invalid_msgs);
        }
        if !fault_msgs.is_empty() {
            let n = fault_msgs.len();
            stats.rejected += n;
            self.metrics
                .census_rollups_rejected
                .fetch_add(n as u64, Ordering::Relaxed);
            stats.errors.extend(fault_msgs);
        }

        if valid_rollups.is_empty() {
            return Ok(stats);
        }

        let outcome = self.db.merge_node_census_rollups(valid_rollups).await?;
        stats.accepted = outcome.accepted;
        stats.duplicates += outcome.duplicates;
        stats.equivocations = outcome.equivocations;
        self.metrics
            .census_rollups_accepted
            .fetch_add(outcome.accepted as u64, Ordering::Relaxed);
        self.metrics
            .census_rollups_duplicates
            .fetch_add(outcome.duplicates as u64, Ordering::Relaxed);
        if outcome.equivocations > 0 {
            self.metrics
                .census_equivocations_detected
                .fetch_add(outcome.equivocations as u64, Ordering::Relaxed);
        }
        Ok(stats)
    }

    /// Verify and merge a locally originated batch of `SignedDisplayProfile` records (both
    /// `Pubkey` self-signed and `LegacyUser` Lamport hash-chain proved). Locally, an unvouched
    /// community node may store `LegacyUser` profiles signed by its own `bridge_kp`/`node_kp`
    /// so `POST /api/setUsername` works out of the box without propagating untrusted signers.
    pub async fn verify_and_merge_display_profiles(
        &self,
        profiles: Vec<SignedDisplayProfile>,
    ) -> Result<RollupVerifyStats> {
        self.verify_and_merge_display_profiles_inner(profiles, true)
            .await
    }

    /// Verify and merge a remotely received batch of `SignedDisplayProfile` records (from
    /// `POST /fed/v1/profiles` or peer sync). Remote `LegacyUser` profiles MUST be signed by a
    /// currently trusted key (`trust.is_trusted(&signer_pubkey)`), closing third-party
    /// `lamport_proof` swap/replay attacks and untrusted spam.
    pub async fn verify_and_merge_remote_display_profiles(
        &self,
        profiles: Vec<SignedDisplayProfile>,
    ) -> Result<RollupVerifyStats> {
        self.verify_and_merge_display_profiles_inner(profiles, false)
            .await
    }

    async fn verify_and_merge_display_profiles_inner(
        &self,
        profiles: Vec<SignedDisplayProfile>,
        allow_local_unvouched_legacy: bool,
    ) -> Result<RollupVerifyStats> {
        let mut stats = RollupVerifyStats::default();
        if profiles.is_empty() {
            return Ok(stats);
        }
        if !self.db.is_rules_version_supported() {
            stats.rejected = profiles.len();
            stats.errors.push(
                "node software outdated for active network rules_version; upgrade bsb-mesh"
                    .to_string(),
            );
            return Ok(stats);
        }

        let trust = self.db.current_trust();
        let own_bridge_pk = self.bridge_kp.pubkey_hex();
        let own_node_pk = self.node_kp.pubkey_hex();
        let now_ms = self.now_ms();
        let req_pow = self.profile_pow_bits();

        // Pre-pass: salvage valid attached pubkeys hashing to `signer_pubkey`.
        let mut batch_keys: HashMap<String, (u8, Vec<u8>)> = HashMap::new();
        for p in &profiles {
            if parse_hex_32(&p.signer_pubkey).is_ok() {
                if let Some(ref pk_b64) = p.pubkey {
                    if !pk_b64.is_empty() {
                        if let Ok((suite, pk_bytes)) = decode_pubkey_b64(pk_b64) {
                            if compute_key_id_hex(&pk_bytes) == p.signer_pubkey {
                                batch_keys
                                    .entry(p.signer_pubkey.clone())
                                    .or_insert((suite, pk_bytes));
                            }
                        }
                    }
                }
            }
        }

        struct ProfileCandidate {
            profile: SignedDisplayProfile,
            signer_id: [u8; 32],
            hash32: [u8; 32],
            suite: u8,
            pk_bytes: Vec<u8>,
            sig_bytes: Vec<u8>,
        }

        let mut candidates: Vec<ProfileCandidate> = Vec::new();
        let mut seen_hashes: HashSet<String> = HashSet::new();

        for p in profiles {
            if !seen_hashes.insert(p.profile_hash.clone()) {
                stats.duplicates += 1;
                continue;
            }
            if p.v != DISPLAY_PROFILE_FORMAT_VERSION {
                stats.rejected += 1;
                stats.errors.push(format!(
                    "{}: unsupported display profile version {}",
                    p.subject_id, p.v
                ));
                continue;
            }
            if trust.is_banned(&p.signer_pubkey) {
                stats.rejected += 1;
                stats.errors.push(format!(
                    "{}: signer {} is banned",
                    p.subject_id, p.signer_pubkey
                ));
                continue;
            }
            match p.subject_kind {
                ProfileSubjectKind::Pubkey if trust.is_banned(&p.subject_id) => {
                    stats.rejected += 1;
                    stats
                        .errors
                        .push(format!("{}: subject pubkey is banned", p.subject_id));
                    continue;
                }
                ProfileSubjectKind::LegacyUser if trust.is_legacy_user_banned(&p.subject_id) => {
                    stats.rejected += 1;
                    stats
                        .errors
                        .push(format!("{}: legacy user is banned", p.subject_id));
                    continue;
                }
                ProfileSubjectKind::LegacyUser => {
                    let trusted = trust.is_trusted(&p.signer_pubkey);
                    let local_ok = allow_local_unvouched_legacy
                        && (p.signer_pubkey == own_bridge_pk || p.signer_pubkey == own_node_pk);
                    if !trusted && !local_ok {
                        stats.rejected += 1;
                        stats.errors.push(format!(
                            "{}: legacy_user profile signer {} is not a trusted anchor or vouched bridge",
                            p.subject_id, p.signer_pubkey
                        ));
                        continue;
                    }
                }
                _ => {}
            }

            let hash32 = match p.validate_structure_and_pow(now_ms, req_pow) {
                Ok(h) => h,
                Err(e) => {
                    if matches!(
                        e,
                        ProtocolError::EventIdMismatch { .. }
                            | ProtocolError::Crypto(_)
                            | ProtocolError::InvalidPayload(_, _)
                    ) {
                        stats.invalid += 1;
                        if matches!(e, ProtocolError::Crypto(_)) {
                            stats.bad_sigs += 1;
                        }
                    }
                    stats.rejected += 1;
                    stats.errors.push(format!("{}: {e}", p.subject_id));
                    continue;
                }
            };
            let Ok(signer_id) = parse_hex_32(&p.signer_pubkey) else {
                stats.invalid += 1;
                stats.rejected += 1;
                continue;
            };
            let Ok(sig_bytes) = decode_sig_b64(&p.sig) else {
                stats.invalid += 1;
                stats.bad_sigs += 1;
                stats.rejected += 1;
                continue;
            };

            let attached_key = if let Some(ref pk_b64) = p.pubkey {
                if pk_b64.is_empty() {
                    stats.invalid += 1;
                    stats.bad_sigs += 1;
                    stats.rejected += 1;
                    continue;
                }
                match decode_pubkey_b64(pk_b64) {
                    Ok(k) => Some(k),
                    Err(_) => {
                        stats.invalid += 1;
                        stats.bad_sigs += 1;
                        stats.rejected += 1;
                        continue;
                    }
                }
            } else {
                None
            };

            let (suite, pk_bytes) = if let Some((s, pk)) = attached_key {
                if compute_key_id(&pk) != signer_id {
                    stats.invalid += 1;
                    stats.bad_sigs += 1;
                    stats.rejected += 1;
                    stats.errors.push(format!(
                        "{}: attached pubkey does not hash to signer_pubkey",
                        p.signer_pubkey
                    ));
                    continue;
                }
                (s, pk)
            } else if let Some((s, pk)) = batch_keys.get(&p.signer_pubkey) {
                (*s, pk.clone())
            } else if let Some((s, pk)) = self.db.get_key(&p.signer_pubkey) {
                (s, pk)
            } else {
                stats.unknown_key += 1;
                stats.rejected += 1;
                stats
                    .errors
                    .push(format!("{}: unknown_key", p.signer_pubkey));
                continue;
            };

            if Some(sig_bytes.len()) != sig_len_for_suite(suite) {
                stats.invalid += 1;
                stats.bad_sigs += 1;
                stats.rejected += 1;
                continue;
            }

            candidates.push(ProfileCandidate {
                profile: p,
                signer_id,
                hash32,
                suite,
                pk_bytes,
                sig_bytes,
            });
        }

        if candidates.is_empty() {
            return Ok(stats);
        }

        let pq_cache = self.pq_key_cache.clone();
        let (valid_profiles, invalid_msgs, fault_msgs) = tokio::task::spawn_blocking(move || {
            let mut good: Vec<(SignedDisplayProfile, u8, Vec<u8>)> =
                Vec::with_capacity(candidates.len());
            let mut invalid_msgs: Vec<String> = Vec::new();
            let mut fault_msgs: Vec<String> = Vec::new();

            for c in candidates {
                let ed_pk: &[u8; 32] = match c.pk_bytes[1..1 + ED25519_PUBKEY_LEN].try_into() {
                    Ok(v) => v,
                    Err(_) => {
                        invalid_msgs.push(format!(
                            "{}: invalid ed25519 key slice",
                            c.profile.signer_pubkey
                        ));
                        continue;
                    }
                };
                let ed_sig: &[u8; 64] = match c.sig_bytes[..ED25519_SIG_LEN].try_into() {
                    Ok(v) => v,
                    Err(_) => {
                        invalid_msgs.push(format!(
                            "{}: invalid ed25519 sig slice",
                            c.profile.signer_pubkey
                        ));
                        continue;
                    }
                };
                if verify_ed25519_half(ed_pk, DOMAIN_DISPLAY_PROFILE_V1, &c.hash32, ed_sig)
                    .is_err()
                {
                    invalid_msgs.push(format!(
                        "{}: invalid display profile ed25519 signature",
                        c.profile.signer_pubkey
                    ));
                    continue;
                }
                match verify_mldsa_half_catching_panic(
                    &pq_cache,
                    &c.signer_id,
                    c.suite,
                    &c.pk_bytes[1 + ED25519_PUBKEY_LEN..],
                    DOMAIN_DISPLAY_PROFILE_V1,
                    &c.hash32,
                    &c.sig_bytes[ED25519_SIG_LEN..],
                ) {
                    MlDsaVerifyOutcome::Valid => good.push((c.profile, c.suite, c.pk_bytes)),
                    MlDsaVerifyOutcome::Invalid => {
                        invalid_msgs.push(format!(
                            "{}: invalid display profile ml-dsa signature",
                            c.profile.signer_pubkey
                        ));
                    }
                    MlDsaVerifyOutcome::LibraryFault(msg) => {
                        error!(
                            "ALARM: ML-DSA verifier panicked while checking display profile {}: {}",
                            c.profile.profile_hash, msg
                        );
                        fault_msgs.push(format!(
                            "{}: ml-dsa verifier fault ({msg})",
                            c.profile.signer_pubkey
                        ));
                    }
                }
            }
            (good, invalid_msgs, fault_msgs)
        })
        .await
        .map_err(|e| anyhow::anyhow!("display profile signature verification task failed: {e}"))?;

        if !invalid_msgs.is_empty() {
            let n = invalid_msgs.len();
            stats.invalid += n;
            stats.bad_sigs += n;
            stats.rejected += n;
            stats.errors.extend(invalid_msgs);
        }
        if !fault_msgs.is_empty() {
            let n = fault_msgs.len();
            stats.rejected += n;
            stats.errors.extend(fault_msgs);
        }

        if valid_profiles.is_empty() {
            return Ok(stats);
        }

        let outcome = self.db.merge_display_profiles(valid_profiles).await?;
        stats.accepted = outcome.accepted;
        stats.duplicates += outcome.duplicates;
        Ok(stats)
    }

    /// Proof-of-work every signed statement must carry: as much as a submission. (Anybody can make
    /// keys, and each may have one row per kind.)
    pub fn statement_pow_bits(&self) -> u32 {
        self.db.network.submit_pow_bits
    }

    /// Verify statements from a peer or a client (one JSON value each) and store them. A kind or
    /// version this software does not know is passed over. Only what cannot be right whoever looks
    /// at it (wrong hash or signature) counts as `invalid`, i.e. against the one who sent it.
    pub async fn verify_and_merge_statements(
        &self,
        items: Vec<serde_json::Value>,
    ) -> Result<StatementIngest> {
        self.verify_and_merge_statements_from(items, false).await
    }

    /// `at_door`: the statements were posted by a client (not handed on by a peer), so this
    /// node's door policy is asked how many a newcomer may make in a day (`[risk]`).
    pub async fn verify_and_merge_statements_from(
        &self,
        items: Vec<serde_json::Value>,
        at_door: bool,
    ) -> Result<StatementIngest> {
        let mut out = StatementIngest::default();
        let now_ms = self.now_ms();
        let pow_bits = self.statement_pow_bits();
        let network = self.db.network.network_id.clone();

        let mut candidates: Vec<(SignedStatement, [u8; 32])> = Vec::new();
        for item in items {
            let st: SignedStatement = match serde_json::from_value(item) {
                Ok(st) => st,
                Err(e) => {
                    out.skipped += 1;
                    out.errors.push(format!("not a statement: {e}"));
                    continue;
                }
            };
            if !st.is_known() {
                out.skipped += 1;
                out.errors.push(format!("unknown kind or version: v{} {:.32}", st.v, st.kind));
                continue;
            }
            match st.validate(&network, now_ms, pow_bits) {
                Ok((_, hash32)) => candidates.push((st, hash32)),
                Err(e @ (ProtocolError::EventIdMismatch { .. } | ProtocolError::Crypto(_))) => {
                    out.invalid += 1;
                    out.errors.push(e.to_string());
                }
                Err(e) => {
                    out.declined += 1;
                    out.errors.push(e.to_string());
                }
            }
        }

        // What would not change anything need not have its signature checked.
        let keys: Vec<(String, String)> =
            candidates.iter().map(|(s, _)| (s.kind.clone(), s.signer.clone())).collect();
        let stored: Vec<Option<(u32, u64, String)>> = self
            .db
            .reader
            .with_db(move |conn| {
                keys.iter()
                    .map(|(kind, signer)| {
                        let Some(kind) = StatementKind::parse(kind) else { return Ok(None) };
                        Ok(db_statements::load_statement(conn, kind, signer)?
                            .map(|s| (s.rev, s.updated_at, s.hash)))
                    })
                    .collect()
            })
            .await?;
        let mut fresh = Vec::new();
        for ((st, hash32), cur) in candidates.into_iter().zip(stored) {
            match cur {
                Some((rev, at, hash)) if !st.wins_over(rev, at, &hash) => out.duplicates += 1,
                _ => fresh.push((st, hash32)),
            }
        }
        if fresh.is_empty() {
            return Ok(out);
        }
        let (good, broken) = tokio::task::spawn_blocking(move || {
            let mut good = Vec::with_capacity(fresh.len());
            let mut broken = Vec::new();
            for (st, hash32) in fresh {
                match st.verify_signature(&hash32) {
                    Ok(()) => good.push(st),
                    Err(e) => broken.push(format!("{}: {e}", st.hash)),
                }
            }
            (good, broken)
        })
        .await
        .map_err(|e| anyhow::anyhow!("statement verification task failed: {e}"))?;
        out.invalid += broken.len();
        out.errors.extend(broken);
        let good = if at_door && self.risk.mode() != crate::risk::RiskMode::Off {
            let mut kept = Vec::with_capacity(good.len());
            for st in good {
                let tier = self.risk_tier_of_key(&st.signer).await?;
                let req = crate::risk::Request {
                    ident: &st.signer,
                    tier,
                    addr: None,
                    action: crate::risk::Action::Statement,
                    n: 1,
                };
                match self.risk.check(&req, now_ms) {
                    Some(refusal) => {
                        out.declined += 1;
                        out.rate_limited += 1;
                        out.retry_after_secs = out.retry_after_secs.max(refusal.retry_after_secs);
                        out.errors.push(format!(
                            "{}: {} ({})",
                            st.hash,
                            refusal.rule.message(),
                            refusal.rule.name()
                        ));
                    }
                    None => kept.push(st),
                }
            }
            kept
        } else {
            good
        };
        if !good.is_empty() {
            let merged = self.db.merge_statements(good).await?;
            out.accepted += merged.accepted;
            out.duplicates += merged.duplicates;
            if merged.accepted > 0 {
                self.forget_shown_introductions();
            }
        }
        Ok(out)
    }

    /// Kept answers that show what keys say about themselves are out of date after a new
    /// statement. (The sums in them are not, and what those take long for is kept separately.)
    fn forget_shown_introductions(&self) {
        const SHOWN_IN: [&str; 3] = ["user:", "nodeStats:", "internal:network_db_snapshot:"];
        self.stats_cache.retain(|key, _| !SHOWN_IN.iter().any(|p| key.starts_with(p)));
    }

    /// Sign a statement with this node's key, store it and pass it on. Returns it and whether it
    /// is new (`false`: the same was said already; `renew` signs it again all the same).
    pub async fn publish_own_statement(
        &self,
        body: StatementBody,
        expires_at: Option<u64>,
        renew: bool,
    ) -> Result<(SignedStatement, bool)> {
        let me = self.node_kp.pubkey_hex();
        let kind = body.kind();
        let current = self
            .db
            .reader
            .with_db(move |conn| db_statements::load_statement(conn, kind, &me))
            .await?;
        if let Some(cur) = current.as_ref().filter(|_| !renew) {
            if cur.body().as_ref() == Some(&body) && cur.expires_at == expires_at {
                return Ok((cur.clone(), false));
            }
        }
        let rev = current.as_ref().map(|c| c.rev).unwrap_or(0).saturating_add(1);
        let updated_at =
            self.now_ms().max(current.as_ref().map(|c| c.updated_at + 1).unwrap_or(0));
        let kp = self.node_kp.clone();
        let network = self.db.network.network_id.clone();
        let pow_bits = self.statement_pow_bits();
        let pow_time = RequestTimer::start(RequestPart::ServerPow);
        let st = tokio::task::spawn_blocking(move || {
            let _pow_time = pow_time;
            SignedStatement::build_and_sign(
                &kp, &network, &body, rev, updated_at, expires_at, pow_bits,
            )
        })
        .await
        .map_err(|e| anyhow::anyhow!("statement signing task failed: {e}"))??;
        self.db.merge_statements(vec![st.clone()]).await?;
        self.forget_shown_introductions();
        crate::federation::broadcast_statements(self, vec![serde_json::to_value(&st)?]);
        Ok((st, true))
    }

    /// Sign and store a new mutable display name for this node's own `node_kp` (`""` clears it).
    /// Returns `(node_pubkey, normalized_name, rev, unchanged)`.
    pub async fn publish_own_node_name(
        &self,
        raw_name: &str,
    ) -> Result<(String, String, u32, bool)> {
        let norm = normalize_display_name(raw_name)?;
        let node_pk = self.node_kp.pubkey_hex();
        let trust = self.db.current_trust();
        let pk_q = node_pk.clone();
        let existing = self
            .db
            .reader
            .with_db(move |conn| {
                db_profiles::query_subject_profile_state(
                    conn,
                    &trust,
                    ProfileSubjectKind::Pubkey,
                    &pk_q,
                )
            })
            .await?;

        let cur_rev = match existing {
            Some((r, ref cur_name)) if cur_name == &norm => {
                return Ok((node_pk, norm, r, true));
            }
            None if norm.is_empty() => {
                return Ok((node_pk, norm, 0, true));
            }
            Some((r, _)) => r,
            None => 0,
        };
        let next_rev = cur_rev.saturating_add(1);
        let kp = self.node_kp.clone();
        let now_ms = self.now_ms();
        let pow_bits = self.profile_pow_bits();
        let norm_c = norm.clone();
        let pow_time = RequestTimer::start(RequestPart::ServerPow);
        let prof = tokio::task::spawn_blocking(move || {
            let _pow_time = pow_time;
            SignedDisplayProfile::build_and_sign_pubkey(&kp, &norm_c, next_rev, now_ms, pow_bits)
        })
        .await
        .map_err(|e| anyhow::anyhow!("node profile signing task panicked: {e}"))??;

        let merge = self
            .db
            .merge_display_profiles(vec![(
                prof.clone(),
                self.node_kp.suite(),
                self.node_kp.public_key_bytes().to_vec(),
            )])
            .await?;
        if merge.accepted > 0 {
            let st = self.clone();
            tokio::spawn(async move {
                crate::federation::broadcast_display_profile(&st, prof).await;
            });
        }
        Ok((node_pk, norm, next_rev, false))
    }
}

#[cfg(test)]
mod recent_lookups_tests {
    use super::*;

    #[test]
    fn the_average_is_of_the_last_five_minutes() {
        let t = LocalTrafficMetrics::default();
        let at = |minute: u64| minute * 60_000 + 30_000;
        let ms = Duration::from_millis;
        assert_eq!(
            t.recent_lookups(at(100)),
            RecentLookups { minutes: 5, count: 0, avg_ms: 0.0, avg_queue_ms: 0.0 }
        );
        t.record_lookup(ms(900), ms(600), at(100));
        t.record_lookup(ms(1), Duration::ZERO, at(103));
        t.record_lookup(Duration::from_micros(340), Duration::ZERO, at(104));
        let all = t.recent_lookups(at(104));
        assert_eq!((all.count, all.avg_ms, all.avg_queue_ms), (3, 300.4, 200.0));
        // A minute later the first one is history.
        let later = t.recent_lookups(at(105));
        assert_eq!((later.count, later.avg_ms, later.avg_queue_ms), (2, 0.7, 0.0));
        // An hour later the same counters are used again, and start from nothing.
        t.record_lookup(ms(10), ms(4), at(164));
        let again = t.recent_lookups(at(164));
        assert_eq!((again.count, again.avg_ms, again.avg_queue_ms), (1, 10.0, 4.0));
        // Other requests of the same minute are not lookups.
        t.record_http(TrafficRouteCategory::StatsAndUiRead, 200, 10, 1300, at(164));
        assert_eq!(t.recent_lookups(at(164)), again);
        // The first minutes of all.
        let fresh = LocalTrafficMetrics::default();
        fresh.record_lookup(ms(2), ms(1), at(0));
        assert_eq!(fresh.recent_lookups(at(1)).count, 1);
    }
}

#[cfg(test)]
mod extension_clients_tests {
    use super::*;

    /// Only the extension's mark counts, only known words are kept, and versions are capped.
    #[test]
    fn the_extension_mark_is_counted_by_known_words_only() {
        let c = ExtensionClients::default();
        c.record("application/json;client=bsb-mesh-extension;v=0.8.1;ch=cws;platform=chrome;os=windows");
        c.record("application/json; client=bsb-mesh-extension; v=0.8.0; ch=amo; platform=firefox; os=linux");
        c.record("application/json;client=bsb-mesh-extension;v=0.8.1;ch=somewhere;platform=netscape;os=beos");
        c.record("application/json;client=bsb-mesh-extension;v=<script>;ch=dev");
        c.record("application/json;client=bsb-mesh-extension-fake;v=9.9.9;ch=cws");
        c.record("application/json, text/plain, */*");
        let v = c.view();
        assert_eq!(v.requests, 4);
        let map = |pairs: &[(&str, u64)]| pairs.iter().map(|(k, n)| (k.to_string(), *n)).collect::<BTreeMap<_, _>>();
        assert_eq!(v.channels, map(&[("amo", 1), ("cws", 1), ("dev", 1), ("other", 1)]));
        assert_eq!(v.platforms, map(&[("chrome", 1), ("firefox", 1), ("other", 2)]));
        assert_eq!(v.systems, map(&[("linux", 1), ("other", 2), ("windows", 1)]));
        assert_eq!(v.versions, map(&[("0.8.0", 1), ("0.8.1", 2), ("other", 1)]));
        assert!(v.managers.is_empty(), "none of them came from the userscript");
        assert!(serde_json::to_value(&v).unwrap().get("managers").is_none());

        // The userscript names the script manager that runs it; a test build of it is still `dev`.
        let scripts = ExtensionClients::default();
        for mark in [
            "ch=userscript;platform=safari;os=macos;via=userscripts",
            "ch=userscript;platform=chrome;os=windows;via=tampermonkey",
            "ch=userscript;platform=firefox;os=linux;via=<b>new</b>",
            "ch=dev;platform=chrome;os=linux;via=violentmonkey",
            "ch=cws;platform=chrome;os=linux",
        ] {
            scripts.record(&format!("application/json;client=bsb-mesh-extension;v=0.9.0;{mark}"));
        }
        let v = scripts.view();
        assert_eq!(v.requests, 5);
        assert_eq!(v.channels, map(&[("cws", 1), ("dev", 1), ("userscript", 3)]));
        assert_eq!(v.managers, map(&[("other", 1), ("tampermonkey", 1), ("userscripts", 1), ("violentmonkey", 1)]));

        let many = ExtensionClients::default();
        for i in 0..(EXT_MAX_VERSIONS + 5) {
            many.record(&format!("application/json;client=bsb-mesh-extension;v=1.0.{i};ch=cws"));
        }
        let v = many.view();
        assert_eq!(v.versions.len(), EXT_MAX_VERSIONS + 1);
        assert_eq!(v.versions["other"], 5);
    }
}
