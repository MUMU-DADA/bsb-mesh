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
    pub federation: FederationConfig,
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
            federation: FederationConfig::default(),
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
}

impl Default for LegacyBridgeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_submits_per_ip_per_min: default_bridge_submits_per_min(),
            max_votes_per_ip_per_min: default_bridge_votes_per_min(),
            untrusted_bridge_vote_weight: default_bridge_weight(),
            accept_remote_bridges: true,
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
