use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub node: NodeConfig,
    #[serde(default)]
    pub bsb_api: BsbApiConfig,
    #[serde(default)]
    pub legacy_bridge: LegacyBridgeConfig,
    #[serde(default)]
    pub pow: PowConfig,
    #[serde(default)]
    pub votes: VotesConfig,
    #[serde(default)]
    pub federation: FederationConfig,
    #[serde(default)]
    pub stats: StatsConfig,
    #[serde(default)]
    pub trust_sources: Vec<TrustSourceConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            node: NodeConfig::default(),
            bsb_api: BsbApiConfig::default(),
            legacy_bridge: LegacyBridgeConfig::default(),
            pow: PowConfig::default(),
            votes: VotesConfig::default(),
            federation: FederationConfig::default(),
            stats: StatsConfig::default(),
            trust_sources: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default)]
    pub public_url: String,
    #[serde(default = "default_db_path")]
    pub db_path: PathBuf,
    #[serde(default = "default_node_key_path")]
    pub node_key_path: PathBuf,
    #[serde(default = "default_bridge_key_path")]
    pub bridge_key_path: PathBuf,
    #[serde(default = "default_read_pool_size")]
    pub read_pool_size: usize,
    /// Trusted reverse-proxy IPs or CIDRs (e.g. "127.0.0.1", "10.0.0.0/8").
    /// Empty by default: CF-Connecting-IP / X-Forwarded-For headers are ONLY trusted
    /// when the direct TCP peer IP matches an entry in this list.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Optional extra allowed browser Origin values for cross-origin write endpoints.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Header that carries the real client IP when the direct TCP peer is a trusted proxy, e.g.
    /// "cf-connecting-ip" or "x-real-ip". Empty (default): use `X-Forwarded-For`, read from the
    /// right and skipping trusted proxies (the left-most entries are client-controlled).
    #[serde(default)]
    pub client_ip_header: String,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            public_url: String::new(),
            db_path: default_db_path(),
            node_key_path: default_node_key_path(),
            bridge_key_path: default_bridge_key_path(),
            read_pool_size: default_read_pool_size(),
            trusted_proxies: Vec::new(),
            allowed_origins: Vec::new(),
            client_ip_header: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BsbApiConfig {
    #[serde(default = "default_empty_status")]
    pub empty_status: u16,
    #[serde(default = "default_cache_max_age")]
    pub cache_max_age_secs: u64,
    #[serde(default = "default_swr")]
    pub stale_while_revalidate_secs: u64,
    #[serde(default = "default_view_flush")]
    pub view_flush_interval_secs: u64,
}

impl Default for BsbApiConfig {
    fn default() -> Self {
        Self {
            empty_status: default_empty_status(),
            cache_max_age_secs: default_cache_max_age(),
            stale_while_revalidate_secs: default_swr(),
            view_flush_interval_secs: default_view_flush(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyBridgeConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_bridge_submits_per_min")]
    pub max_submits_per_ip_per_min: u32,
    #[serde(default = "default_bridge_votes_per_min")]
    pub max_votes_per_ip_per_min: u32,
    #[serde(default = "default_bridge_weight")]
    pub untrusted_bridge_vote_weight: f64,
    #[serde(default = "default_true")]
    pub accept_remote_bridges: bool,
    /// Cap concurrent CPU-bound PoW mining tasks for legacy bridge writes.
    #[serde(default = "default_bridge_pow_concurrency")]
    pub max_pow_concurrency: usize,
    /// How long a bridge write may wait for a PoW slot before answering 503.
    #[serde(default = "default_bridge_pow_wait")]
    pub pow_wait_timeout_secs: u64,
    /// Mainline voting rules for bridge users: a vote only counts if the user already has a visible
    /// submission in the same category, and only one user per client IP may vote on a segment.
    #[serde(default = "default_true")]
    pub enforce_mainline_vote_rules: bool,
}

impl Default for LegacyBridgeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_submits_per_ip_per_min: default_bridge_submits_per_min(),
            max_votes_per_ip_per_min: default_bridge_votes_per_min(),
            untrusted_bridge_vote_weight: default_bridge_weight(),
            accept_remote_bridges: true,
            max_pow_concurrency: default_bridge_pow_concurrency(),
            pow_wait_timeout_secs: default_bridge_pow_wait(),
            enforce_mainline_vote_rules: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowConfig {
    #[serde(default = "default_submit_bits")]
    pub submit_bits: u32,
    #[serde(default = "default_vote_bits")]
    pub vote_bits: u32,
    #[serde(default = "default_adaptive_surge")]
    pub adaptive_surge_per_sec: u32,
    #[serde(default = "default_max_daily_submits")]
    pub max_daily_submits_per_untrusted: u32,
    #[serde(default = "default_max_daily_votes")]
    pub max_daily_votes_per_untrusted: u32,
    #[serde(default = "default_future_skew")]
    pub max_future_skew_secs: u64,
}

impl Default for PowConfig {
    fn default() -> Self {
        Self {
            submit_bits: default_submit_bits(),
            vote_bits: default_vote_bits(),
            adaptive_surge_per_sec: default_adaptive_surge(),
            max_daily_submits_per_untrusted: default_max_daily_submits(),
            max_daily_votes_per_untrusted: default_max_daily_votes(),
            max_future_skew_secs: default_future_skew(),
        }
    }
}

/// How much votes from identities nobody vouches for may move a segment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VotesConfig {
    /// Cap (in votes) on the combined net effect of this node's own bridge users on one segment.
    /// A segment stops being served at -2, so the default lets a local crowd hide a segment.
    #[serde(default = "default_local_bridge_cap")]
    pub local_bridge_cap: f64,
    /// Cap (in votes) on the combined net effect of all other untrusted voters (unknown signing keys,
    /// untrusted remote bridges) on one segment. Keys are free to create, so with the default of 1.0
    /// such voters can nudge a score but can never hide a segment or change its category by themselves.
    #[serde(default = "default_untrusted_remote_cap")]
    pub untrusted_remote_cap: f64,
}

impl Default for VotesConfig {
    fn default() -> Self {
        Self {
            local_bridge_cap: default_local_bridge_cap(),
            untrusted_remote_cap: default_untrusted_remote_cap(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub pinned_peers: Vec<String>,
    #[serde(default = "default_true")]
    pub enable_peer_discovery: bool,
    #[serde(default = "default_max_dynamic_peers")]
    pub max_dynamic_peers: usize,
    #[serde(default = "default_true")]
    pub reject_private_peers: bool,
    #[serde(default = "default_sync_interval")]
    pub sync_interval_secs: u64,
    #[serde(default = "default_reconcile_interval")]
    pub reconcile_interval_secs: u64,
    #[serde(default = "default_max_outbound_pulls")]
    pub max_outbound_pulls_per_ip_per_min: u32,
    /// Only exchange data with peers that imported the same genesis snapshot.
    #[serde(default = "default_true")]
    pub require_genesis_match: bool,
    /// Upper bound for one peer's share of a sync round; a slow peer cannot hold up the others.
    #[serde(default = "default_peer_round_timeout")]
    pub peer_round_timeout_secs: u64,
}

impl Default for FederationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            pinned_peers: Vec::new(),
            enable_peer_discovery: true,
            max_dynamic_peers: default_max_dynamic_peers(),
            reject_private_peers: true,
            sync_interval_secs: default_sync_interval(),
            reconcile_interval_secs: default_reconcile_interval(),
            max_outbound_pulls_per_ip_per_min: default_max_outbound_pulls(),
            require_genesis_match: true,
            peer_round_timeout_secs: default_peer_round_timeout(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsConfig {
    /// Enable daily skip/view collection and federated CRDT rollup syncing.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional explicit Asia/Shanghai start date ("YYYY-MM-DD"). Auto-initialized if empty.
    #[serde(default)]
    pub collection_started_date: String,
    /// When true (default), only count rollups from self + trusted Web-of-Trust pubkeys.
    /// When false, untrusted non-banned peers are also counted subject to PoW and daily caps; anyone
    /// can then put numbers on the leaderboards up to those caps.
    #[serde(default = "default_true")]
    pub trusted_nodes_only: bool,
    /// Required PoW leading-zero bits for rollups authored by non-trusted reporting nodes.
    #[serde(default = "default_rollup_pow_bits")]
    pub untrusted_rollup_pow_bits: u32,
    /// Hard cap on skips a single untrusted node may report for one segment in one day.
    #[serde(default = "default_max_untrusted_seg_skips")]
    pub max_untrusted_skips_per_segment_per_day: u64,
    /// Hard cap on total skips a single untrusted node may report across all segments in one day.
    #[serde(default = "default_max_untrusted_total_skips")]
    pub max_untrusted_total_skips_per_day: u64,
    /// Aggregate daily cap across ALL untrusted nodes combined (Sybil fleet budget when trusted_nodes_only=false).
    #[serde(default = "default_max_global_untrusted_skips")]
    pub max_global_untrusted_skips_per_day: u64,
    /// Sanity cap on skips a single trusted node may report for one segment in one day.
    #[serde(default = "default_max_trusted_seg_skips")]
    pub max_trusted_skips_per_segment_per_day: u64,
    /// Sanity cap on total skips a single trusted node may report across all segments in one day.
    #[serde(default = "default_max_trusted_total_skips")]
    pub max_trusted_total_skips_per_day: u64,
    /// Maximum distinct segment entries allowed in a single SignedStatsRollup.
    #[serde(default = "default_max_rollup_entries")]
    pub max_entries_per_rollup: usize,
    /// Maximum age (Asia/Shanghai days) accepted for incoming rollups.
    #[serde(default = "default_max_rollup_age_days")]
    pub max_rollup_age_days: u32,
    /// Periodic rollup sync interval across peers (seconds).
    #[serde(default = "default_rollup_sync_interval")]
    pub rollup_sync_interval_secs: u64,
    /// Minimum time between two signed rollups for the same day. Counters are still written to the
    /// local database on every flush; only signing and publishing are spaced out.
    #[serde(default = "default_rollup_sign_interval")]
    pub rollup_sign_interval_secs: u64,
    /// Local client anti-spam: max POST /api/viewedVideoSponsorTime requests per IP per minute.
    #[serde(default = "default_max_views_per_ip_per_min")]
    pub max_views_per_ip_per_min: u32,
    /// Local client anti-spam: cooldown window (seconds) to deduplicate repeated (IP, UUID) skip pings.
    #[serde(default = "default_view_dedup_window")]
    pub view_dedup_window_secs: u64,
}

impl Default for StatsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            collection_started_date: String::new(),
            trusted_nodes_only: true,
            untrusted_rollup_pow_bits: default_rollup_pow_bits(),
            max_untrusted_skips_per_segment_per_day: default_max_untrusted_seg_skips(),
            max_untrusted_total_skips_per_day: default_max_untrusted_total_skips(),
            max_global_untrusted_skips_per_day: default_max_global_untrusted_skips(),
            max_trusted_skips_per_segment_per_day: default_max_trusted_seg_skips(),
            max_trusted_total_skips_per_day: default_max_trusted_total_skips(),
            max_entries_per_rollup: default_max_rollup_entries(),
            max_rollup_age_days: default_max_rollup_age_days(),
            rollup_sync_interval_secs: default_rollup_sync_interval(),
            rollup_sign_interval_secs: default_rollup_sign_interval(),
            max_views_per_ip_per_min: default_max_views_per_ip_per_min(),
            view_dedup_window_secs: default_view_dedup_window(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustSourceConfig {
    pub name: String,
    pub url: String,
    pub pubkey: String,
    #[serde(default = "default_trust_weight")]
    pub weight: f64,
    #[serde(default = "default_trust_poll")]
    pub poll_interval_secs: u64,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let cfg: Config = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config {}", path.display()))?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let text = toml::to_string_pretty(self)?;
        std::fs::write(path, text)?;
        Ok(())
    }
}

fn default_listen() -> String {
    "127.0.0.1:9876".to_string()
}
fn default_db_path() -> PathBuf {
    PathBuf::from("./data/bsb-mesh.db")
}
fn default_node_key_path() -> PathBuf {
    PathBuf::from("./data/node.key")
}
fn default_bridge_key_path() -> PathBuf {
    PathBuf::from("./data/bridge.key")
}
fn default_read_pool_size() -> usize {
    8
}
fn default_empty_status() -> u16 {
    200
}
fn default_cache_max_age() -> u64 {
    15
}
fn default_swr() -> u64 {
    60
}
fn default_view_flush() -> u64 {
    30
}
fn default_true() -> bool {
    true
}
fn default_bridge_submits_per_min() -> u32 {
    6
}
fn default_bridge_votes_per_min() -> u32 {
    30
}
fn default_bridge_weight() -> f64 {
    0.3
}
fn default_bridge_pow_concurrency() -> usize {
    4
}
fn default_bridge_pow_wait() -> u64 {
    10
}
fn default_local_bridge_cap() -> f64 {
    2.0
}
fn default_untrusted_remote_cap() -> f64 {
    1.0
}
fn default_peer_round_timeout() -> u64 {
    60
}
fn default_rollup_sign_interval() -> u64 {
    300
}
fn default_submit_bits() -> u32 {
    18
}
fn default_vote_bits() -> u32 {
    14
}
fn default_adaptive_surge() -> u32 {
    50
}
fn default_max_daily_submits() -> u32 {
    50
}
fn default_max_daily_votes() -> u32 {
    200
}
fn default_future_skew() -> u64 {
    300
}
fn default_max_dynamic_peers() -> usize {
    32
}
fn default_sync_interval() -> u64 {
    15
}
fn default_reconcile_interval() -> u64 {
    300
}
fn default_max_outbound_pulls() -> u32 {
    60
}
fn default_trust_weight() -> f64 {
    2.0
}
fn default_trust_poll() -> u64 {
    300
}
fn default_rollup_pow_bits() -> u32 {
    18
}
fn default_max_untrusted_seg_skips() -> u64 {
    500
}
fn default_max_untrusted_total_skips() -> u64 {
    5_000
}
fn default_max_global_untrusted_skips() -> u64 {
    25_000
}
fn default_max_trusted_seg_skips() -> u64 {
    50_000
}
fn default_max_trusted_total_skips() -> u64 {
    500_000
}
fn default_max_rollup_entries() -> usize {
    2_000
}
fn default_max_rollup_age_days() -> u32 {
    30
}
fn default_rollup_sync_interval() -> u64 {
    30
}
fn default_max_views_per_ip_per_min() -> u32 {
    60
}
fn default_view_dedup_window() -> u64 {
    300
}
