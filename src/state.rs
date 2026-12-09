use crate::config::Config;
use crate::crypto::{
    parse_hex_32, parse_hex_64, verify_domain_batch, NodeKeyPair, DOMAIN_EVENT_V1,
};
use crate::db::{repo, DbHandle};
use crate::protocol::{now_unix_ms, EventKind, EventOrigin, SignedEvent};
use anyhow::Result;
use dashmap::DashMap;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tracing::warn;
use url::Url;

/// Simple in-memory per-key token bucket for IP rate limiting (Ingress & Egress protection).
pub struct RateLimiter {
    buckets: DashMap<String, (f64, Instant)>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: DashMap::new(),
        }
    }

    pub fn allow(&self, key: &str, max_per_min: u32) -> bool {
        if max_per_min == 0 {
            return true;
        }
        let cap = max_per_min as f64;
        let refill_per_sec = cap / 60.0;
        let now = Instant::now();
        let mut entry = self
            .buckets
            .entry(key.to_string())
            .or_insert((cap, now));
        let elapsed = now.duration_since(entry.1).as_secs_f64();
        entry.0 = (entry.0 + elapsed * refill_per_sec).min(cap);
        entry.1 = now;
        if entry.0 >= 1.0 {
            entry.0 -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Sliding-window untrusted ingest rate monitor for Adaptive PoW surge defense.
pub struct SurgeMonitor {
    window_start_sec: AtomicU64,
    window_count: AtomicU64,
}

impl SurgeMonitor {
    pub fn new() -> Self {
        Self {
            window_start_sec: AtomicU64::new(0),
            window_count: AtomicU64::new(0),
        }
    }

    pub fn record_and_check_surge(&self, threshold_per_sec: u32) -> bool {
        if threshold_per_sec == 0 {
            return false;
        }
        let now_sec = now_unix_ms() / 1000;
        let prev = self.window_start_sec.load(Ordering::Relaxed);
        if now_sec != prev {
            self.window_start_sec.store(now_sec, Ordering::Relaxed);
            self.window_count.store(1, Ordering::Relaxed);
            return false;
        }
        let c = self.window_count.fetch_add(1, Ordering::Relaxed) + 1;
        c > threshold_per_sec as u64
    }

    pub fn is_currently_surging(&self, threshold_per_sec: u32) -> bool {
        if threshold_per_sec == 0 {
            return false;
        }
        let now_sec = now_unix_ms() / 1000;
        let prev = self.window_start_sec.load(Ordering::Relaxed);
        if now_sec != prev {
            return false;
        }
        self.window_count.load(Ordering::Relaxed) > threshold_per_sec as u64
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
    pub rtt_ms: Option<u64>,
}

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
            rtt_ms: None,
        }
    }

    pub fn health_state(&self) -> &'static str {
        if self.bad_score >= 10 {
            "quarantined"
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
            if let Some(worst_key) = guard
                .values()
                .filter(|p| !p.pinned && (p.bad_score > 0 || p.fail_count >= 3))
                .max_by_key(|p| (p.bad_score, p.fail_count))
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
            .filter(|p| p.bad_score < 10 && p.next_try_ms <= now_ms)
            .cloned()
            .collect()
    }

    pub fn list_all(&self) -> Vec<PeerEntry> {
        self.peers.read().unwrap().values().cloned().collect()
    }

    pub fn healthy_urls(&self, limit: usize) -> Vec<String> {
        let guard = self.peers.read().unwrap();
        let mut list: Vec<&PeerEntry> = guard
            .values()
            .filter(|p| p.bad_score < 5 && p.fail_count < 3)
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

    pub fn penalize(&self, url: &str, penalty: u32) -> u32 {
        if let Some(p) = self.peers.write().unwrap().get_mut(url) {
            p.bad_score = p.bad_score.saturating_add(penalty);
            if p.bad_score >= 10 {
                // Quarantine for 30 minutes
                p.next_try_ms = now_unix_ms().saturating_add(1_800_000);
            }
            return p.bad_score;
        }
        0
    }
}

pub fn normalize_peer_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let u = Url::parse(trimmed).ok()?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return None;
    }
    u.host_str()?;
    Some(trimmed.to_string())
}

/// SSRF defense: block loopback, RFC1918 private, link-local / cloud metadata, and CGNAT hosts.
pub fn is_allowed_peer_url(raw: &str, reject_private: bool) -> bool {
    let Ok(u) = Url::parse(raw) else {
        return false;
    };
    if u.scheme() != "http" && u.scheme() != "https" {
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
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

#[derive(Debug, Default)]
pub struct BatchVerifyStats {
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: usize,
    pub new_event_ids: Vec<String>,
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
    pub surge_monitor: Arc<SurgeMonitor>,
    pub view_buffer: Arc<DashMap<String, u64>>,
    pub peers: Arc<PeerRegistry>,
    pub status_requests: Arc<AtomicU64>,
    pub metrics: Arc<NodeMetrics>,
    pub trust_source_status: Arc<DashMap<String, TrustSourceRuntimeStatus>>,
}

impl AppState {
    pub fn build(cfg: Config) -> Result<Self> {
        let node_kp = NodeKeyPair::load_or_create(&cfg.node.node_key_path)?;
        let bridge_kp = NodeKeyPair::load_or_create(&cfg.node.bridge_key_path)?;
        let db = DbHandle::open(&cfg, node_kp.pubkey_hex())?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(4))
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
            surge_monitor: Arc::new(SurgeMonitor::new()),
            view_buffer: Arc::new(DashMap::new()),
            peers,
            status_requests: Arc::new(AtomicU64::new(0)),
            metrics: Arc::new(NodeMetrics::default()),
            trust_source_status,
        })
    }

    pub fn required_pow_bits(&self, kind: EventKind, author: &str, surge: bool) -> u32 {
        let trust = self.db.current_trust();
        if trust.is_trusted(author) || author == self.node_kp.pubkey_hex() {
            return 0;
        }
        let base = match kind {
            EventKind::SegmentSubmit | EventKind::SegmentCidMigrate | EventKind::TrustAttest => {
                self.config.pow.submit_bits
            }
            EventKind::SegmentVote => self.config.pow.vote_bits,
        };
        if base == 0 {
            return 0;
        }
        if surge {
            base.saturating_add(4)
        } else {
            base
        }
    }

    /// 5-layer Ingress funnel:
    /// 1. In-memory event_id dedup
    /// 2. Future timestamp skew check
    /// 3. In-memory banned pubkey & remote bridge policy filter
    /// 4. Canonical JCS SHA-256 + payload validation + PoW + daily untrusted author quota
    /// 5. Batch Ed25519 verification (`verify_batch`, with per-item fallback on failure)
    pub async fn verify_and_ingest_batch(
        &self,
        events: Vec<SignedEvent>,
        from_remote: bool,
    ) -> Result<BatchVerifyStats> {
        let mut stats = BatchVerifyStats::default();
        if events.is_empty() {
            return Ok(stats);
        }

        let trust = self.db.current_trust();
        let now_ms = now_unix_ms();
        let max_skew_ms = self.config.pow.max_future_skew_secs * 1000;
        let accept_remote_bridges = self.config.legacy_bridge.accept_remote_bridges;

        let mut candidates: Vec<(SignedEvent, [u8; 32], [u8; 32], [u8; 64])> = Vec::new();
        let mut seen_in_batch: HashSet<String> = HashSet::new();
        let mut daily_counts_cache: HashMap<(String, &'static str), u32> = HashMap::new();

        for ev in events {
            // Layer 1: O(1) dedup
            if self.db.has_event(&ev.event_id) || !seen_in_batch.insert(ev.event_id.clone()) {
                stats.duplicates += 1;
                self.metrics.ingress_duplicates.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // Layer 2: Future clock skew defense
            if let Err(e) = ev.check_future_skew(now_ms, max_skew_ms) {
                stats.rejected += 1;
                self.metrics.ingress_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics.rejected_future_skew.fetch_add(1, Ordering::Relaxed);
                stats.errors.push(format!("{}: {e}", ev.event_id));
                continue;
            }
            // Layer 3: Memory banned pubkey & remote bridge policy
            if trust.is_banned(&ev.author) {
                stats.rejected += 1;
                self.metrics.ingress_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics.rejected_banned_author.fetch_add(1, Ordering::Relaxed);
                stats.errors.push(format!("{}: author banned", ev.event_id));
                continue;
            }
            if from_remote && ev.origin == EventOrigin::Bridge && !accept_remote_bridges {
                stats.rejected += 1;
                self.metrics.ingress_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics.rejected_bridge_policy.fetch_add(1, Ordering::Relaxed);
                stats
                    .errors
                    .push(format!("{}: remote bridge events disabled", ev.event_id));
                continue;
            }
            // Layer 4: Canonical JCS SHA-256 + payload schema + PoW + daily untrusted quota
            let (hash32, _parsed) = match ev.verify_hash_and_payload() {
                Ok(ok) => ok,
                Err(e) => {
                    stats.rejected += 1;
                    self.metrics.ingress_rejected.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .rejected_bad_payload_or_hash
                        .fetch_add(1, Ordering::Relaxed);
                    stats.errors.push(format!("{}: {e}", ev.event_id));
                    continue;
                }
            };

            let is_trusted_or_local_bridge = trust.is_trusted(&ev.author)
                || ev.author == self.node_kp.pubkey_hex()
                || (!from_remote && ev.author == self.bridge_kp.pubkey_hex());
            let surge = if !is_trusted_or_local_bridge {
                self.surge_monitor
                    .record_and_check_surge(self.config.pow.adaptive_surge_per_sec)
            } else {
                false
            };
            let req_pow = if is_trusted_or_local_bridge {
                0
            } else {
                self.required_pow_bits(ev.kind, &ev.author, surge)
            };
            if let Err(e) = ev.check_pow(&hash32, req_pow) {
                stats.rejected += 1;
                self.metrics.ingress_rejected.fetch_add(1, Ordering::Relaxed);
                self.metrics.rejected_low_pow.fetch_add(1, Ordering::Relaxed);
                stats.errors.push(format!("{}: {e}", ev.event_id));
                continue;
            }

            // Daily quota per untrusted native author
            if !is_trusted_or_local_bridge && ev.origin == EventOrigin::Native {
                let limit = match ev.kind {
                    EventKind::SegmentSubmit => self.config.pow.max_daily_submits_per_untrusted,
                    EventKind::SegmentVote => self.config.pow.max_daily_votes_per_untrusted,
                    _ => self.config.pow.max_daily_submits_per_untrusted,
                };
                if limit > 0 {
                    let key = (ev.author.clone(), ev.kind.as_str());
                    let cur = if let Some(&c) = daily_counts_cache.get(&key) {
                        c
                    } else {
                        let a = ev.author.clone();
                        let k = ev.kind;
                        let since = now_ms.saturating_sub(86_400_000);
                        let c = self
                            .db
                            .reader
                            .with_conn(move |conn| {
                                repo::count_recent_events_by_author(conn, &a, k, since)
                            })
                            .await
                            .unwrap_or(0);
                        daily_counts_cache.insert(key.clone(), c);
                        c
                    };
                    if cur >= limit {
                        stats.rejected += 1;
                        self.metrics.ingress_rejected.fetch_add(1, Ordering::Relaxed);
                        self.metrics.rejected_quota.fetch_add(1, Ordering::Relaxed);
                        stats.errors.push(format!(
                            "{}: untrusted author exceeded daily quota ({limit})",
                            ev.event_id
                        ));
                        continue;
                    }
                    *daily_counts_cache.entry(key).or_insert(0) += 1;
                }
            }

            let pk32 = match parse_hex_32(&ev.author) {
                Ok(v) => v,
                Err(_) => {
                    stats.rejected += 1;
                    self.metrics.ingress_rejected.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .rejected_bad_payload_or_hash
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            let sig64 = match parse_hex_64(&ev.sig) {
                Ok(v) => v,
                Err(_) => {
                    stats.rejected += 1;
                    self.metrics.ingress_rejected.fetch_add(1, Ordering::Relaxed);
                    self.metrics.rejected_bad_sig.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            candidates.push((ev, pk32, hash32, sig64));
        }

        if candidates.is_empty() {
            return Ok(stats);
        }

        // Layer 5: Fast Ed25519 batch verification (fallback to per-item if any signature is bad)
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
                        stats.rejected += 1;
                        self.metrics.ingress_rejected.fetch_add(1, Ordering::Relaxed);
                        self.metrics.rejected_bad_sig.fetch_add(1, Ordering::Relaxed);
                        stats
                            .errors
                            .push(format!("{}: invalid ed25519 signature", ev.event_id));
                    }
                }
                good
            };

        if valid_events.is_empty() {
            return Ok(stats);
        }

        let outcome = self.db.ingest_events(valid_events).await?;
        stats.accepted = outcome.inserted;
        stats.duplicates += outcome.duplicates;
        self.metrics
            .ingress_accepted
            .fetch_add(outcome.inserted as u64, Ordering::Relaxed);
        self.metrics
            .ingress_duplicates
            .fetch_add(outcome.duplicates as u64, Ordering::Relaxed);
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

    pub fn record_view(&self, uuid: &str) {
        if uuid.is_empty() || uuid.len() > 128 {
            return;
        }
        *self.view_buffer.entry(uuid.to_string()).or_insert(0) += 1;
    }

    pub async fn flush_view_buffer(&self) {
        let keys: Vec<String> = self.view_buffer.iter().map(|e| e.key().clone()).collect();
        let mut drained = Vec::new();
        for k in keys {
            if let Some((id, count)) = self.view_buffer.remove(&k) {
                if count > 0 {
                    drained.push((id, count));
                }
            }
        }
        if !drained.is_empty() {
            if let Err(e) = self.db.flush_views(drained).await {
                warn!("failed flushing async view counts: {e}");
            }
        }
    }
}
