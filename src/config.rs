use crate::network::NetworkConfig;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// The network definition: must be identical on every node of one network.
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub node: NodeConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub bsb_api: BsbApiConfig,
    #[serde(default)]
    pub legacy_bridge: LegacyBridgeConfig,
    #[serde(default)]
    pub pow: PowConfig,
    #[serde(default)]
    pub federation: FederationConfig,
    #[serde(default)]
    pub stats: StatsConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub settlement: SettlementConfig,
    #[serde(default)]
    pub risk: RiskConfig,
    #[serde(default)]
    pub clients: ClientsConfig,
    /// The file this configuration was read from, when the node serves (`None` in tests and in
    /// one-off commands). Only `[clients]` is read from it again while the node runs.
    #[serde(skip, default)]
    pub config_path: Option<PathBuf>,
    /// Simulated wall-clock offset in milliseconds (0 in production; shared across nodes/restarts in tests).
    #[serde(skip, default)]
    pub clock_offset_ms: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Skip pre-download disk/RAM preflight checks during P2P genesis bootstrap (`--skip-preflight`).
    #[serde(skip, default)]
    pub skip_preflight: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            network: NetworkConfig::default(),
            node: NodeConfig::default(),
            storage: StorageConfig::default(),
            bsb_api: BsbApiConfig::default(),
            legacy_bridge: LegacyBridgeConfig::default(),
            pow: PowConfig::default(),
            federation: FederationConfig::default(),
            stats: StatsConfig::default(),
            logging: LoggingConfig::default(),
            settlement: SettlementConfig::default(),
            risk: RiskConfig::default(),
            clients: ClientsConfig::default(),
            config_path: None,
            clock_offset_ms: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            skip_preflight: false,
        }
    }
}

/// The page of this node's web console that tells visitors where to get a client of the network
/// (the browser extension): `/install`, fed by `GET /api/clients` (`src/clients.rs`).
///
/// This section alone is read from the file again while the node runs, so that an address can
/// be written in on the day a store listing goes live, with no restart. An address left empty
/// is the one built into this program; `"none"` offers nothing in that place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientsConfig {
    /// `false`: no such page on this node, and no way to it in the console.
    #[serde(default = "default_true")]
    pub show: bool,
    /// The extension's listing in the Chrome Web Store,
    #[serde(default)]
    pub chrome_store: String,
    /// among Microsoft Edge Add-ons,
    #[serde(default)]
    pub edge_store: String,
    /// and among the add-ons for Firefox.
    #[serde(default)]
    pub firefox_store: String,
    /// Where the packages for installing by hand are (the newest release).
    #[serde(default)]
    pub releases: String,
    /// A page that shows step by step how to install such a package.
    #[serde(default)]
    pub guide: String,
}

impl Default for ClientsConfig {
    fn default() -> Self {
        Self {
            show: true,
            chrome_store: String::new(),
            edge_store: String::new(),
            firefox_store: String::new(),
            releases: String::new(),
            guide: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Optional human-readable display name for this node (mutable presentation alias only;
    /// core protocol identity remains `node_pubkey`). Auto-signed & published on boot when set.
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Address of THIS node: peers connect to it and check that this node's key answers there.
    /// It must not lead to any other node.
    #[serde(default)]
    pub public_url: String,
    /// Address clients are sent to. Unset: the same as `public_url`. Several nodes may name one
    /// shared address (load balancing). Empty string: this node does not serve clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_url: Option<String>,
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
    /// Bearer token for local/automated node write endpoints (`/api/node/*`).
    /// Always enforced via constant-time `Authorization: Bearer <token>` (no unauthenticated
    /// loopback bypass). Auto-populated by `bsb-mesh init` / `join`; when empty in an existing
    /// config, the node auto-generates a `0600` `<node_key_dir>/local_api.token` sidecar.
    #[serde(default)]
    pub local_api_token: String,
    /// Video sites hosted by this community node (must contain at least 1 supported built-in site,
    /// default `["Bilibili"]`). Active anchor nodes and nodes proposed as anchors during the
    /// council notice period automatically expand to host all built-in sites.
    #[serde(default = "default_enabled_services")]
    pub enabled_services: Vec<String>,
}

impl NodeConfig {
    /// Where clients reach this node: `service_url`, or `public_url` when that is not set. Empty
    /// when this node does not serve clients (or has no usable address).
    pub fn effective_service_url(&self) -> String {
        let raw = self.service_url.as_deref().unwrap_or(&self.public_url);
        crate::state::normalize_peer_url(raw).unwrap_or_default()
    }

    /// Normalize and validate `[node] enabled_services`, enforcing `>= 1` supported built-in site.
    pub fn validated_enabled_services(&self) -> Result<BTreeSet<String>> {
        let mut out = BTreeSet::new();
        for raw in &self.enabled_services {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(site) = crate::sites::lookup_site(trimmed) else {
                bail!(
                    "[node] enabled_services contains unsupported site '{raw}' (supported: {})",
                    crate::sites::supported_service_names().join(", ")
                );
            };
            out.insert(site.name.to_string());
        }
        if out.is_empty() {
            bail!(
                "[node] enabled_services must select at least 1 supported site (supported: {})",
                crate::sites::supported_service_names().join(", ")
            );
        }
        Ok(out)
    }
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            listen: default_listen(),
            public_url: String::new(),
            service_url: None,
            db_path: default_db_path(),
            node_key_path: default_node_key_path(),
            bridge_key_path: default_bridge_key_path(),
            read_pool_size: default_read_pool_size(),
            trusted_proxies: Vec::new(),
            allowed_origins: Vec::new(),
            client_ip_header: String::new(),
            local_api_token: String::new(),
            enabled_services: default_enabled_services(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    /// Storage backend engine: "sqlite" (default, single-file WAL) or "postgres" (MVCC pool).
    #[serde(default = "default_storage_backend")]
    pub backend: String,
    /// Database connection URL when `backend = "postgres"`, e.g.
    /// `"postgres://bsb:secret@127.0.0.1:5432/bsb_mesh"`. Ignored for `"sqlite"` (uses `[node] db_path`).
    #[serde(default)]
    pub url: String,
    /// Maximum pooled read connections. `0` (default) chooses automatically:
    /// `[node] read_pool_size` on SQLite, or `16` on PostgreSQL.
    #[serde(default)]
    pub max_connections: usize,
    /// Build a covering partial index (`idx_seg_prefix_cover`) for `hash_prefix4` segment/label
    /// queries so mechanical HDD storage nodes serve cold 4-hex prefix lookups in 1 sequential
    /// index scan instead of hundreds of random table seeks. Default `false` (saves ~2.2 GiB on SSDs).
    #[serde(default)]
    pub hdd_covering_index: bool,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            backend: default_storage_backend(),
            url: String::new(),
            max_connections: 0,
            hdd_covering_index: false,
        }
    }
}

impl Config {
    pub fn storage_backend_kind(&self) -> Result<crate::db::backend::StorageBackendKind> {
        crate::db::backend::StorageBackendKind::parse(&self.storage.backend)
    }

    pub fn effective_max_connections(&self) -> usize {
        if self.storage.max_connections > 0 {
            return self.storage.max_connections.max(2);
        }
        match self.storage_backend_kind() {
            Ok(crate::db::backend::StorageBackendKind::Postgres) => 16,
            _ => self.node.read_pool_size.max(2),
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
    /// Optional path to a static JSON file served at `GET /api/ota` (empty = disabled, returns 503).
    #[serde(default)]
    pub ota_file: String,
    /// Optional in-process LRU response cache size in MiB for `/api/skipSegments` and
    /// `/api/skipSegments/{prefix}` (stores pre-compressed gzip + raw JSON, invalidated immediately
    /// per 4-hex prefix bucket on segment/vote/trust updates). `0` (default) disables the cache.
    #[serde(default)]
    pub segment_cache_mb: usize,
}

impl Default for BsbApiConfig {
    fn default() -> Self {
        Self {
            empty_status: default_empty_status(),
            cache_max_age_secs: default_cache_max_age(),
            stale_while_revalidate_secs: default_swr(),
            view_flush_interval_secs: default_view_flush(),
            ota_file: String::new(),
            segment_cache_mb: 0,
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
    /// Where this node's bridge belongs to an anchor node's unit, its users' votes count in
    /// full, so its door is careful with them:
    /// - a vote against a segment (a downvote, a vote for another category) is taken only from a
    ///   regular contributor: a user with at least 5 segments in service that are each at least
    ///   7 days old (VIPs and the segment's own submitter aside), at most 20 such votes a day
    ///   per user and 3 a day against the segments of one author;
    /// - while rule set 8 is in force, no vote is taken from a user who already has one on the
    ///   same segment through another anchor node's bridge: one person would stand behind two
    ///   units (rule set 9 counts a legacy user once in all).
    #[serde(default = "default_true")]
    pub guard_votes: bool,
}

impl Default for LegacyBridgeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_submits_per_ip_per_min: default_bridge_submits_per_min(),
            max_votes_per_ip_per_min: default_bridge_votes_per_min(),
            max_pow_concurrency: default_bridge_pow_concurrency(),
            pow_wait_timeout_secs: default_bridge_pow_wait(),
            enforce_mainline_vote_rules: true,
            guard_votes: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowConfig {
    /// While more than this many direct posts per second arrive, direct posts must carry 4 more
    /// proof-of-work bits than the network asks for. 0 disables the uplift.
    #[serde(default = "default_adaptive_surge")]
    pub adaptive_surge_per_sec: u32,
    #[serde(default = "default_max_daily_submits")]
    pub max_daily_submits_per_untrusted: u32,
    #[serde(default = "default_max_daily_votes")]
    pub max_daily_votes_per_untrusted: u32,
}

impl Default for PowConfig {
    fn default() -> Self {
        Self {
            adaptive_surge_per_sec: default_adaptive_surge(),
            max_daily_submits_per_untrusted: default_max_daily_submits(),
            max_daily_votes_per_untrusted: default_max_daily_votes(),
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
    /// Only exchange data with peers of the same network (same genesis data, same genesis keys
    /// and starting anchor nodes, same rules). Switching this off mixes records of different networks and is only meant
    /// for experiments.
    #[serde(default = "default_true")]
    pub require_same_network: bool,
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
            require_same_network: true,
            peer_round_timeout_secs: default_peer_round_timeout(),
        }
    }
}

/// An anchor node's daily settlement (rule set 9): for which keys it signs that they are
/// regular contributors (`src/settlement.rs`). Used by anchor nodes only. Each anchor node
/// judges by its own settings; more than half of them decide.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettlementConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// The hour of the day (Asia/Shanghai) after which the settlement runs.
    #[serde(default = "default_settlement_hour")]
    pub hour_cst: u32,
    /// Segments of its own a key needs in service ...
    #[serde(default = "default_settlement_min_segments")]
    pub min_segments: u32,
    /// ... that this node received at least this many days ago.
    #[serde(default = "default_settlement_min_age_days")]
    pub min_age_days: u32,
    /// A key is held back when on one day this node received more votes signed by it than this,
    #[serde(default = "default_settlement_max_votes")]
    pub max_votes_per_day: u32,
    /// or more votes against segments (downvotes, votes for another category) than this,
    #[serde(default = "default_settlement_max_against")]
    pub max_against_per_day: u32,
    /// within this many days.
    #[serde(default = "default_settlement_hold_days")]
    pub hold_days: u32,
    /// A node that just started settles only after this long, so that it has caught up first.
    #[serde(default = "default_settlement_min_uptime")]
    pub min_uptime_secs: u64,
}

impl Default for SettlementConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            hour_cst: default_settlement_hour(),
            min_segments: default_settlement_min_segments(),
            min_age_days: default_settlement_min_age_days(),
            max_votes_per_day: default_settlement_max_votes(),
            max_against_per_day: default_settlement_max_against(),
            hold_days: default_settlement_hold_days(),
            min_uptime_secs: default_settlement_min_uptime(),
        }
    }
}

/// How this node's door treats those who come through it (`src/risk.rs`). A node's own
/// policy, not a rule of the network: records another node stored are taken from it whatever is
/// set here. Everything is counted in memory, by this node's clock; a limit of 0 switches that
/// limit off. A newcomer is anybody who is not a regular contributor (5 segments in service,
/// each at least 7 days old), not a VIP of the genesis data and not a key of a unit.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RiskConfig {
    /// `off`: nothing is counted. `observe`: everything is counted and what would be refused is
    /// logged and shown under `/metrics`, but nothing is refused. `enforce`: it is refused
    /// (`429` with `Retry-After`).
    pub mode: crate::risk::RiskMode,
    /// A newcomer's segments in 10 minutes, and in a day (Asia/Shanghai).
    pub new_submits_per_10min: u32,
    pub new_submits_per_day: u32,
    /// A newcomer's votes in a day.
    pub new_votes_per_day: u32,
    /// A newcomer's name, introduction and picture changes in a day.
    pub new_statements_per_day: u32,
    /// A regular contributor's segments in a day,
    pub regular_submits_per_day: u32,
    /// votes in a day,
    pub regular_votes_per_day: u32,
    /// of those, votes against segments (downvotes, votes for another category),
    pub regular_against_per_day: u32,
    /// and of those, against the segments of one author.
    pub regular_against_per_author_per_day: u32,
    /// A key of a unit (an anchor node, a bot it answers for) is not limited. This is the stop
    /// for a key that was stolen: segments in a day, far above what any of them submits.
    pub trusted_submits_per_day: u32,
    /// All newcomers behind one address together: segments in 10 minutes, and in a day,
    pub addr_new_submits_per_10min: u32,
    pub addr_new_submits_per_day: u32,
    /// and how many different newcomers one address may bring in a day.
    pub addr_new_identities_per_day: u32,
    /// An address refused this often in 10 minutes is watched for `addr_watch_secs`: the limits
    /// of newcomers behind it are halved. (Addresses are kept in memory only, never stored or
    /// passed on; IPv6 by /64.)
    pub addr_watch_refusals: u32,
    pub addr_watch_secs: u64,
    /// Segments by newcomers one video takes in a day.
    pub video_new_submits_per_day: u32,
    /// All newcomers of this node together in 10 minutes: never fewer than this are let through,
    pub surge_floor_per_10min: u32,
    /// and otherwise this many times what the busiest 10 minutes of the last 7 days were like
    /// (their 99th percentile).
    pub surge_multiple: u32,
    /// A segment or vote posted directly with a date further back than this is refused: the
    /// date is written by the author.
    pub max_past_skew_secs: u64,
    /// What peers bring that this node's operator did not pin (`[federation] pinned_peers`):
    /// records of authors this node does not know (no key of a unit, no regular contributor).
    /// The same three modes as `mode`, with a switch of its own: under `enforce` such a record
    /// is not taken beyond the limits below, and stays with the peer until a pinned peer has
    /// it, or until tomorrow. Records of known authors and everything from pinned peers are
    /// always taken.
    pub sync_mode: crate::risk::RiskMode,
    /// From one unpinned peer in a day, and from all of them together.
    pub sync_new_records_per_peer_per_day: u32,
    pub sync_new_records_per_day: u32,
}

impl Default for RiskConfig {
    fn default() -> Self {
        Self {
            mode: crate::risk::RiskMode::Observe,
            new_submits_per_10min: 10,
            new_submits_per_day: 50,
            new_votes_per_day: 30,
            new_statements_per_day: 5,
            regular_submits_per_day: 300,
            regular_votes_per_day: 100,
            regular_against_per_day: 20,
            regular_against_per_author_per_day: 3,
            trusted_submits_per_day: 50_000,
            addr_new_submits_per_10min: 20,
            addr_new_submits_per_day: 150,
            addr_new_identities_per_day: 10,
            addr_watch_refusals: 20,
            addr_watch_secs: 3600,
            video_new_submits_per_day: 10,
            surge_floor_per_10min: 100,
            surge_multiple: 3,
            max_past_skew_secs: 1800,
            sync_mode: crate::risk::RiskMode::Observe,
            sync_new_records_per_peer_per_day: 300,
            sync_new_records_per_day: 2000,
        }
    }
}

fn default_settlement_hour() -> u32 {
    5
}
fn default_settlement_min_segments() -> u32 {
    5
}
fn default_settlement_min_age_days() -> u32 {
    7
}
fn default_settlement_max_votes() -> u32 {
    100
}
fn default_settlement_max_against() -> u32 {
    20
}
fn default_settlement_hold_days() -> u32 {
    30
}
fn default_settlement_min_uptime() -> u64 {
    1800
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsConfig {
    /// Enable daily skip/view collection and federated CRDT rollup syncing.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional explicit Asia/Shanghai start date ("YYYY-MM-DD") of this node's own collecting,
    /// shown in this node's telemetry only. Auto-initialized if empty. (The first day the
    /// statistics pages show is worked out from the counted reports and is the same on every
    /// node, see `db::stats::collection_started_date`.)
    #[serde(default)]
    pub collection_started_date: String,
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
            rollup_sync_interval_secs: default_rollup_sync_interval(),
            rollup_sign_interval_secs: default_rollup_sign_interval(),
            max_views_per_ip_per_min: default_max_views_per_ip_per_min(),
            view_dedup_window_secs: default_view_dedup_window(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    /// Structured audit & slow-request log line format on stdout: "text" (default) or "json".
    #[serde(default = "default_log_format")]
    pub format: String,
    /// Enable zero-PII audit & slow-request capture (200-slot memory ring + bounded stdout drain).
    #[serde(default = "default_true")]
    pub audit_enabled: bool,
    /// Threshold in milliseconds above which an HTTP request is logged as slow (`0` disables).
    #[serde(default = "default_slow_request_ms")]
    pub slow_request_ms: u64,
    /// Hard global cap on emitted audit/HTTP log lines per 60-second window (`<= 20` by default).
    #[serde(default = "default_max_log_lines_per_min")]
    pub max_lines_per_min: u32,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            format: default_log_format(),
            audit_enabled: true,
            slow_request_ms: default_slow_request_ms(),
            max_lines_per_min: default_max_log_lines_per_min(),
        }
    }
}

/// Settings of earlier versions that no longer do anything, found in a config file. Each of them
/// used to let one node compute results differently from the others; the network definition in
/// `[network]` replaced them.
pub fn removed_settings_in(raw: &str) -> Vec<String> {
    let Ok(doc) = raw.parse::<toml::Table>() else {
        return Vec::new();
    };
    let has = |section: &str, key: &str| {
        doc.get(section)
            .and_then(|v| v.as_table())
            .map(|t| t.contains_key(key))
            .unwrap_or(false)
    };
    let mut out = Vec::new();
    let has_trust_sources = doc
        .get("trust_sources")
        .and_then(|v| v.as_array())
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    if has_trust_sources {
        out.push(
            "[[trust_sources]] is ignored: subscribed trust lists were replaced by the \
             anchor nodes' attestations in the shared log (see `[network] seed_keys` and `bsb-mesh sign-attest`)"
                .to_string(),
        );
    }
    if doc.contains_key("votes") {
        out.push("[votes] is ignored: vote weights are part of the network definition (`[network]`)".to_string());
    }
    for (section, key, instead) in [
        ("network", "endorsements_required", "nothing (anchor nodes are named by the network definition and its genesis keys, see docs/ANCHORS.md)"),
        ("network", "endorsement_ttl_days", "nothing (see docs/ANCHORS.md)"),
        ("pow", "submit_bits", "`[network] submit_pow_bits`"),
        ("pow", "vote_bits", "`[network] vote_pow_bits`"),
        ("legacy_bridge", "untrusted_bridge_vote_weight", "`[network] bridge_crowd_vote_milli`"),
        ("legacy_bridge", "accept_remote_bridges", "nothing (every valid record is kept; weights decide)"),
        ("pow", "max_future_skew_secs", "a fixed protocol rule (5 minutes)"),
        ("federation", "require_genesis_match", "`require_same_network` (on unless switched off under that name)"),
        ("stats", "trusted_nodes_only", "nothing (only anchor nodes' reports are counted, on every node)"),
        ("stats", "untrusted_rollup_pow_bits", "nothing"),
        ("stats", "max_untrusted_skips_per_segment_per_day", "nothing"),
        ("stats", "max_untrusted_total_skips_per_day", "nothing"),
        ("stats", "max_global_untrusted_skips_per_day", "nothing"),
        ("stats", "max_trusted_skips_per_segment_per_day", "a fixed network rule"),
        ("stats", "max_trusted_total_skips_per_day", "a fixed network rule"),
        ("stats", "max_entries_per_rollup", "a fixed network rule"),
        ("stats", "max_rollup_age_days", "a fixed network rule"),
    ] {
        if has(section, key) {
            out.push(format!("[{section}] {key} is ignored: replaced by {instead}"));
        }
    }
    out
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let cfg: Config = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config {}", path.display()))?;
        let removed = removed_settings_in(&raw);
        if !removed.is_empty() {
            // One line: a config written by an older `init` contains every old key.
            tracing::warn!(
                "{}: {} setting(s) of older versions no longer do anything, because every node of \
                 a network now computes by the same rules (see README.md \"One Result per Network\" / README.zh-CN.md \"全网统一一个结果\"):\n  - {}",
                path.display(),
                removed.len(),
                removed.join("\n  - ")
            );
        }
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let text = toml::to_string_pretty(self)?;
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let secret = !self.node.local_api_token.trim().is_empty();
            let before = std::fs::metadata(path).ok().map(|m| m.permissions().mode());
            let mut opts = std::fs::OpenOptions::new();
            opts.create(true).write(true).truncate(true);
            if secret {
                opts.mode(0o600);
            }
            let mut f = opts.open(path)?;
            f.write_all(text.as_bytes())?;
            if secret {
                // The group keeps what it had: an installed service reads its config through it
                // (root:bsb-mesh 0640) and could not start again after a save that took it away.
                let mode = before.map_or(0o600, |m| 0o600 | (m & 0o060));
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
            }
        }
        #[cfg(not(unix))]
        {
            std::fs::write(path, text)?;
        }
        Ok(())
    }
}

/// Generate a fresh 256-bit CSPRNG hex token for `/api/node/*` authentication.
pub fn generate_local_api_token_hex() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Default sidecar token path (`<node_key_parent>/local_api.token`) used when `[node] local_api_token`
/// is left empty in an existing `config.toml`.
pub fn local_api_token_path_for(node_key_path: &Path) -> PathBuf {
    match node_key_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join("local_api.token"),
        _ => PathBuf::from("local_api.token"),
    }
}

use std::sync::OnceLock;

/// Detect total usable host RAM in MiB (Linux `/proc/meminfo` + cgroup v2 `memory.max`,
/// or macOS `sysctl hw.memsize`). Returns `None` on platforms where detection is omitted.
pub fn detect_host_ram_mb() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let meminfo_mb = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|text| {
                text.lines().find_map(|line| {
                    let rest = line.strip_prefix("MemTotal:")?;
                    let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
                    Some(kb / 1024)
                })
            });
        let cgroup_mb = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
            .ok()
            .and_then(|text| text.trim().parse::<u64>().ok())
            .filter(|&bytes| bytes > 0 && bytes < (1u64 << 50))
            .map(|bytes| bytes / (1024 * 1024));
        match (meminfo_mb, cgroup_mb) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&bytes| bytes > 0)
            .map(|bytes| bytes / (1024 * 1024))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// Total usable RAM in MiB detected on Linux hosts (minimum of `/proc/meminfo` and cgroup limit).
pub fn host_total_ram_mib() -> Option<u64> {
    static TOTAL_MB: OnceLock<Option<u64>> = OnceLock::new();
    *TOTAL_MB.get_or_init(detect_host_ram_mb)
}

/// True on constrained hosts (<= 2 GiB RAM) where SQLite mmap/cache and default pool size should stay frugal.
pub fn is_low_memory_host() -> bool {
    static LOW_MEM: OnceLock<bool> = OnceLock::new();
    *LOW_MEM.get_or_init(|| host_total_ram_mib().is_some_and(|mb| mb <= 2048))
}

fn default_listen() -> String {
    "127.0.0.1:9876".to_string()
}
fn default_enabled_services() -> Vec<String> {
    vec![crate::sites::DEFAULT_SITE.to_string()]
}
fn default_db_path() -> PathBuf {
    PathBuf::from("./data/bsb-mesh.db")
}
fn default_storage_backend() -> String {
    "sqlite".to_string()
}
fn default_node_key_path() -> PathBuf {
    PathBuf::from("./data/node.key")
}
fn default_bridge_key_path() -> PathBuf {
    PathBuf::from("./data/bridge.key")
}
fn default_read_pool_size() -> usize {
    if is_low_memory_host() {
        4
    } else {
        8
    }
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
    60
}
fn default_bridge_votes_per_min() -> u32 {
    120
}
fn default_bridge_pow_concurrency() -> usize {
    4
}
fn default_bridge_pow_wait() -> u64 {
    10
}
fn default_peer_round_timeout() -> u64 {
    60
}
fn default_rollup_sign_interval() -> u64 {
    300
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
fn default_rollup_sync_interval() -> u64 {
    30
}
fn default_max_views_per_ip_per_min() -> u32 {
    120
}
fn default_view_dedup_window() -> u64 {
    300
}
fn default_log_format() -> String {
    "text".to_string()
}
fn default_slow_request_ms() -> u64 {
    1000
}
fn default_max_log_lines_per_min() -> u32 {
    20
}
