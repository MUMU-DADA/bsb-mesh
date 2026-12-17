//! One-command network onboarding, node setup overrides, and Linux `systemd` service management.
//!
//! Shared by `bsb-mesh join` (`up` / `install-service`), `bsb-mesh serve` (auto-init on missing
//! config), `bsb-mesh init` (`--mainnet` / `--enable`), and `bsb-mesh uninstall-service`.

use crate::config::Config;
use crate::council::ChainStore;
use crate::crypto::NodeKeyPair;
use crate::network::{NetworkConfig, NetworkFile, NetworkParams};
use crate::protocol::normalize_display_name;
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const DEFAULT_SYSTEMD_CONFIG: &str = "/etc/bsb-mesh/config.toml";
pub const DEFAULT_SYSTEMD_DATA_DIR: &str = "/var/lib/bsb-mesh";
pub const DEFAULT_SYSTEMD_BIN: &str = "/usr/local/bin/bsb-mesh";
pub const DEFAULT_SYSTEMD_UNIT_DIR: &str = "/etc/systemd/system";
pub const DEFAULT_SERVICE_NAME: &str = "bsb-mesh";
pub const DEFAULT_SERVICE_USER: &str = "bsb-mesh";

/// Optional CLI node customization overrides shared across `join`, `init`, and `serve`.
#[derive(Debug, Clone, Default)]
pub struct NodeOverrides {
    pub listen: Option<String>,
    pub name: Option<String>,
    pub public_url: Option<String>,
    pub services: Option<Vec<String>>,
    pub extra_peers: Vec<String>,
    pub cache_mb: Option<usize>,
    pub hdd_index: Option<bool>,
    pub trusted_proxies: Option<Vec<String>>,
    pub client_ip_header: Option<String>,
}

/// Which network a joining command targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinTarget {
    /// Require the compiled-in `networks/mainnet.toml` (fail if it is still a blank template).
    BuiltinMainnet,
    /// Join the network described by an explicit TOML network file.
    NetworkFile(PathBuf),
    /// Stay in the network that the existing config names.
    AsConfigured,
}

/// Result of preparing/updating a node config and identity keys to join a network.
#[derive(Debug, Clone)]
pub struct JoinOutcome {
    pub cfg: Config,
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub node_pubkey: String,
    pub bridge_pubkey: String,
    pub network_file: NetworkFile,
    pub network_desc: String,
    pub network_id: Option<String>,
    pub created_config: bool,
    pub updated_config: bool,
}

/// Parameters for installing/enabling a Linux `systemd` background service.
#[derive(Debug, Clone)]
pub struct SystemdInstallRequest {
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub target: JoinTarget,
    pub overrides: NodeOverrides,
    pub force_config: bool,
    pub service_name: String,
    pub service_user: String,
    pub install_bin: PathBuf,
    pub unit_dir: PathBuf,
    pub source_exe: PathBuf,
}

/// Result of staging or installing a `systemd` service.
#[derive(Debug, Clone)]
pub struct SystemdInstallOutcome {
    pub join: JoinOutcome,
    pub service_name: String,
    pub service_user: String,
    pub service_group: String,
    pub install_bin: PathBuf,
    pub unit_path: PathBuf,
    pub unit_content: String,
    /// Where a different unit file that was there before is kept.
    pub old_unit: Option<PathBuf>,
    pub restarted_existing: bool,
    /// The node ended right after its start: the last lines of its log.
    pub ended_at_once: Option<String>,
}

/// Validate and apply explicit CLI overrides onto `cfg`.
/// Returns `Ok(true)` if any field in `cfg` was modified.
pub fn apply_node_overrides(cfg: &mut Config, ov: &NodeOverrides) -> Result<bool> {
    let mut changed = false;

    if let Some(raw_listen) = &ov.listen {
        let trimmed = raw_listen.trim();
        let _: SocketAddr = trimmed
            .parse()
            .with_context(|| format!("invalid --listen socket address '{trimmed}'"))?;
        if cfg.node.listen != trimmed {
            cfg.node.listen = trimmed.to_string();
            changed = true;
        }
    }

    if let Some(raw_name) = &ov.name {
        let norm = normalize_display_name(raw_name)
            .map_err(|e| anyhow::anyhow!("invalid --name: {e}"))?;
        if cfg.node.name != norm {
            cfg.node.name = norm;
            changed = true;
        }
    }

    if let Some(raw_url) = &ov.public_url {
        let trimmed = raw_url.trim().trim_end_matches('/');
        let normalized = if trimmed.is_empty() {
            String::new()
        } else {
            validate_http_url("--public-url", trimmed)?
        };
        if cfg.node.public_url != normalized {
            cfg.node.public_url = normalized;
            changed = true;
        }
    }

    if let Some(raw_services) = &ov.services {
        let mut selected = BTreeSet::new();
        for item in raw_services {
            let tok = item.trim();
            if tok.is_empty() {
                continue;
            }
            if tok.eq_ignore_ascii_case("all") {
                for name in crate::sites::supported_service_names() {
                    selected.insert(name.to_string());
                }
            } else if let Some(site) = crate::sites::lookup_site(tok) {
                selected.insert(site.name.to_string());
            } else {
                bail!(
                    "unsupported --services entry '{tok}' (supported: {}, all)",
                    crate::sites::supported_service_names().join(", ")
                );
            }
        }
        if selected.is_empty() {
            bail!(
                "--services must select at least 1 supported site (supported: {}, all)",
                crate::sites::supported_service_names().join(", ")
            );
        }
        // Preserve deterministic canonical built-in order (e.g. ["Bilibili", "YouTube"]).
        let ordered: Vec<String> = crate::sites::BUILTIN_SITES
            .iter()
            .filter(|s| selected.contains(s.name))
            .map(|s| s.name.to_string())
            .collect();
        if cfg.node.enabled_services != ordered {
            cfg.node.enabled_services = ordered;
            changed = true;
        }
        cfg.node.validated_enabled_services()?;
    }

    for raw_peer in &ov.extra_peers {
        let trimmed = raw_peer.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        let normalized = validate_http_url("--peer", trimmed)?;
        let already = cfg
            .federation
            .pinned_peers
            .iter()
            .any(|p| p.trim().trim_end_matches('/').eq_ignore_ascii_case(&normalized));
        if !already {
            cfg.federation.pinned_peers.push(normalized);
            changed = true;
        }
    }

    if let Some(mb) = ov.cache_mb {
        if cfg.bsb_api.segment_cache_mb != mb {
            cfg.bsb_api.segment_cache_mb = mb;
            changed = true;
        }
    }

    if let Some(flag) = ov.hdd_index {
        if cfg.storage.hdd_covering_index != flag {
            cfg.storage.hdd_covering_index = flag;
            changed = true;
        }
    }

    if let Some(proxies) = &ov.trusted_proxies {
        if &cfg.node.trusted_proxies != proxies {
            cfg.node.trusted_proxies = proxies.clone();
            changed = true;
        }
    }

    if let Some(hdr) = &ov.client_ip_header {
        let trimmed = hdr.trim().to_string();
        if cfg.node.client_ip_header != trimmed {
            cfg.node.client_ip_header = trimmed;
            changed = true;
        }
    }

    Ok(changed)
}

fn validate_http_url(flag: &str, raw: &str) -> Result<String> {
    let parsed = url::Url::parse(raw)
        .with_context(|| format!("invalid {flag} URL '{raw}' (expected http:// or https://)"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => bail!("invalid {flag} URL '{raw}': unsupported scheme '{other}' (expected http or https)"),
    }
    if parsed.host_str().is_none() {
        bail!("invalid {flag} URL '{raw}': missing host");
    }
    Ok(raw.trim_end_matches('/').to_string())
}

/// Resolve a `JoinTarget` against the compiled-in `builtin_mainnet` definition.
pub fn resolve_join_network_file(
    target: &JoinTarget,
    builtin_mainnet: Option<NetworkFile>,
) -> Result<(NetworkFile, String)> {
    match target {
        JoinTarget::NetworkFile(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
            let file = NetworkFile::parse(&text)
                .map_err(|e| anyhow::anyhow!("{} is not a network file: {e}", path.display()))?;
            if file.network.genesis_keys.is_empty() && file.network.seed_keys.is_empty() {
                bail!(
                    "{} names neither a genesis key nor an anchor node: there is nothing to join",
                    path.display()
                );
            }
            Ok((file, format!("the network described in {}", path.display())))
        }
        JoinTarget::BuiltinMainnet => match builtin_mainnet {
            Some(file) => Ok((file, "the main network".to_string())),
            None => bail!(
                "this build of bsb-mesh has an empty built-in networks/mainnet.toml template; \
                 pass '--network-file <FILE>' to join an existing network, or run \
                 'bsb-mesh init --new-network' to start a private network"
            ),
        },
        JoinTarget::AsConfigured => bail!("there is no config yet that names a network"),
    }
}

/// Compare two `[network]` configurations using canonical `NetworkParams` normalization.
pub fn same_network_definition(a: &NetworkConfig, b: &NetworkConfig) -> Result<bool> {
    let resolve_cfg = |c: &NetworkConfig| -> Result<NetworkParams> {
        let pinned = c.genesis_hash.trim().to_ascii_lowercase();
        let genesis = if pinned.is_empty() {
            "none".to_string()
        } else {
            pinned
        };
        NetworkParams::resolve(c, &genesis)
    };
    let pa = resolve_cfg(a)?;
    let pb = resolve_cfg(b)?;
    Ok(pa.network_id == pb.network_id
        && pa.genesis_hash == pb.genesis_hash
        && pa.genesis_hashes == pb.genesis_hashes)
}

/// Convert a relative path into an absolute lexical path (without requiring the path to exist).
pub fn absolutize_path(path: &Path) -> Result<PathBuf> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("failed to determine current working directory")?
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    Ok(out)
}

/// Prepare or idempotently update `config.toml` and node/bridge keys to join a network.
#[allow(clippy::too_many_arguments)]
pub fn prepare_join_config(
    config_path: &Path,
    data_dir: &Path,
    target: &JoinTarget,
    builtin_mainnet: Option<NetworkFile>,
    overrides: &NodeOverrides,
    default_init_listen: Option<&str>,
    force_config: bool,
    absolutize: bool,
) -> Result<JoinOutcome> {
    let config_path = if absolutize {
        absolutize_path(config_path)?
    } else {
        config_path.to_path_buf()
    };
    let data_dir = if absolutize {
        absolutize_path(data_dir)?
    } else {
        data_dir.to_path_buf()
    };

    let (net_file, network_desc) = if *target == JoinTarget::AsConfigured && config_path.exists() && !force_config {
        let c = Config::load(&config_path)?;
        let file = NetworkFile {
            name: String::new(),
            bootstrap_peers: c.federation.pinned_peers,
            genesis_data: String::new(),
            network: c.network,
        };
        (file, "the network of its config".to_string())
    } else {
        resolve_join_network_file(target, builtin_mainnet)?
    };
    let network_id = if !net_file.network.genesis_hash.trim().is_empty()
        || !net_file.network.genesis_hashes.is_empty()
    {
        Some(net_file.network_id()?)
    } else {
        None
    };

    if !config_path.exists() || force_config {
        let mut cfg = Config::default();
        cfg.network = net_file.network.clone();
        cfg.federation.pinned_peers = net_file.bootstrap_peers.clone();
        cfg.node.db_path = data_dir.join("bsb-mesh.db");
        cfg.node.node_key_path = data_dir.join("node.key");
        cfg.node.bridge_key_path = data_dir.join("bridge.key");
        if cfg.node.local_api_token.trim().is_empty() {
            cfg.node.local_api_token = crate::config::generate_local_api_token_hex();
        }
        if overrides.listen.is_none() {
            if let Some(dl) = default_init_listen.map(str::trim).filter(|s| !s.is_empty()) {
                let _: SocketAddr = dl
                    .parse()
                    .with_context(|| format!("invalid default listen address '{dl}'"))?;
                cfg.node.listen = dl.to_string();
            }
        }
        apply_node_overrides(&mut cfg, overrides)?;

        let node_kp = NodeKeyPair::load_or_create(&cfg.node.node_key_path)?;
        let bridge_kp = NodeKeyPair::load_or_create(&cfg.node.bridge_key_path)?;

        // Remove any stale creator chain file left over from an earlier `--new-network` init.
        let chain_path = ChainStore::path_for(&cfg.node.db_path);
        if matches!(ChainStore::read_file(&chain_path), Ok(Some(c)) if c.network_id.is_empty()) {
            std::fs::remove_file(&chain_path)?;
        }

        cfg.save(&config_path)?;
        Ok(JoinOutcome {
            cfg,
            config_path,
            data_dir,
            node_pubkey: node_kp.pubkey_hex(),
            bridge_pubkey: bridge_kp.pubkey_hex(),
            network_file: net_file,
            network_desc,
            network_id,
            created_config: true,
            updated_config: false,
        })
    } else {
        let mut cfg = Config::load(&config_path)?;
        if !same_network_definition(&cfg.network, &net_file.network)? {
            bail!(
                "existing config {} belongs to a different network than {network_desc}; \
                 pass '--force-config' to overwrite [network], or choose a different --config path",
                config_path.display()
            );
        }
        let mut updated = false;
        if cfg.federation.pinned_peers.is_empty() && !net_file.bootstrap_peers.is_empty() {
            cfg.federation.pinned_peers = net_file.bootstrap_peers.clone();
            updated = true;
        }
        if apply_node_overrides(&mut cfg, overrides)? {
            updated = true;
        }
        if absolutize {
            if !cfg.node.db_path.is_absolute() {
                cfg.node.db_path = absolutize_path(&cfg.node.db_path)?;
                updated = true;
            }
            if !cfg.node.node_key_path.is_absolute() {
                cfg.node.node_key_path = absolutize_path(&cfg.node.node_key_path)?;
                updated = true;
            }
            if !cfg.node.bridge_key_path.is_absolute() {
                cfg.node.bridge_key_path = absolutize_path(&cfg.node.bridge_key_path)?;
                updated = true;
            }
        }
        let node_kp = NodeKeyPair::load_or_create(&cfg.node.node_key_path)?;
        let bridge_kp = NodeKeyPair::load_or_create(&cfg.node.bridge_key_path)?;
        if updated {
            cfg.save(&config_path)?;
        }
        Ok(JoinOutcome {
            cfg,
            config_path,
            data_dir,
            node_pubkey: node_kp.pubkey_hex(),
            bridge_pubkey: bridge_kp.pubkey_hex(),
            network_file: net_file,
            network_desc,
            network_id,
            created_config: false,
            updated_config: updated,
        })
    }
}

/// Apply container / built-in Cloudflare Tunnel environment defaults onto `cfg` for `bsb-mesh serve`:
/// - `public_url_env` (`BSB_PUBLIC_URL`): when non-empty and `--public-url` was not passed on CLI,
///   validates and sets `cfg.node.public_url`.
/// - `node_name_env` (`BSB_NODE_NAME`): when non-empty and `--name` was not passed on CLI,
///   normalizes and sets `cfg.node.name` when currently empty.
/// - `tunnel_active` (`BSB_TUNNEL_ACTIVE=1` or non-empty `CLOUDFLARE_TUNNEL_TOKEN`): adds loopback
///   CIDRs `"127.0.0.1/32"` and `"::1/128"` to `cfg.node.trusted_proxies` (if not already present)
///   and sets `cfg.node.client_ip_header = "cf-connecting-ip"` when `client_ip_header` is empty
///   and was not overridden on CLI.
pub fn apply_container_tunnel_env_from_values(
    cfg: &mut Config,
    cli_overrides: &NodeOverrides,
    public_url_env: Option<&str>,
    node_name_env: Option<&str>,
    tunnel_active: bool,
) -> Result<bool> {
    let mut changed = false;

    if cli_overrides.public_url.is_none() {
        if let Some(raw_url) = public_url_env.map(str::trim).filter(|s| !s.is_empty()) {
            let norm = validate_http_url("BSB_PUBLIC_URL", raw_url)?;
            if cfg.node.public_url != norm {
                cfg.node.public_url = norm;
                changed = true;
            }
        }
    }

    if cli_overrides.name.is_none() && cfg.node.name.trim().is_empty() {
        if let Some(raw_name) = node_name_env.map(str::trim).filter(|s| !s.is_empty()) {
            let norm = normalize_display_name(raw_name)
                .map_err(|e| anyhow::anyhow!("invalid BSB_NODE_NAME: {e}"))?;
            if cfg.node.name != norm {
                cfg.node.name = norm;
                changed = true;
            }
        }
    }

    if tunnel_active {
        if cli_overrides.trusted_proxies.is_none() {
            let has_v4_loopback = cfg.node.trusted_proxies.iter().any(|p| {
                let t = p.trim();
                t == "127.0.0.1" || t == "127.0.0.1/32" || t == "127.0.0.0/8"
            });
            if !has_v4_loopback {
                cfg.node.trusted_proxies.push("127.0.0.1/32".to_string());
                changed = true;
            }
            let has_v6_loopback = cfg.node.trusted_proxies.iter().any(|p| {
                let t = p.trim();
                t.eq_ignore_ascii_case("::1") || t.eq_ignore_ascii_case("::1/128")
            });
            if !has_v6_loopback {
                cfg.node.trusted_proxies.push("::1/128".to_string());
                changed = true;
            }
        }
        if cli_overrides.client_ip_header.is_none() && cfg.node.client_ip_header.trim().is_empty() {
            cfg.node.client_ip_header = "cf-connecting-ip".to_string();
            changed = true;
        }
    }

    Ok(changed)
}

fn read_container_tunnel_env() -> (Option<String>, Option<String>, bool) {
    let pub_url = std::env::var("BSB_PUBLIC_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let node_name = std::env::var("BSB_NODE_NAME")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let tunnel_active = std::env::var("BSB_TUNNEL_ACTIVE")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"))
        || std::env::var("CLOUDFLARE_TUNNEL_TOKEN")
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
    (pub_url, node_name, tunnel_active)
}

/// Resolve an existing config for `bsb-mesh serve`, or auto-initialize it to join the target
/// network when missing (unless `no_auto_init` is true).
/// Returns `(cfg, auto_initialized)`.
#[allow(clippy::too_many_arguments)]
pub fn resolve_or_init_serve_config(
    config_path: &Path,
    data_dir_opt: Option<&Path>,
    explicit_target: Option<&JoinTarget>,
    builtin_mainnet: Option<NetworkFile>,
    overrides: &NodeOverrides,
    no_auto_init: bool,
    save_overrides: bool,
) -> Result<(Config, bool)> {
    let (env_pub_url, env_node_name, tunnel_active) = read_container_tunnel_env();

    if config_path.exists() {
        let mut cfg = Config::load(config_path)?;
        if let Some(target) = explicit_target {
            let (net_file, desc) = resolve_join_network_file(target, builtin_mainnet)?;
            if !same_network_definition(&cfg.network, &net_file.network)? {
                bail!(
                    "existing config {} belongs to a different network than {desc}",
                    config_path.display()
                );
            }
        }
        let cli_changed = apply_node_overrides(&mut cfg, overrides)?;
        let env_changed = apply_container_tunnel_env_from_values(
            &mut cfg,
            overrides,
            env_pub_url.as_deref(),
            env_node_name.as_deref(),
            tunnel_active,
        )?;
        if (cli_changed && save_overrides) || env_changed {
            cfg.save(config_path)?;
        }
        return Ok((cfg, false));
    }

    if no_auto_init {
        return Err(Config::load(config_path).unwrap_err());
    }

    let data_dir = if let Some(d) = data_dir_opt {
        d.to_path_buf()
    } else if let Ok(env_dir) = std::env::var("BSB_INIT_DATA_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            PathBuf::from(trimmed)
        } else if config_path == Path::new("/data/config.toml") {
            PathBuf::from("/data")
        } else {
            PathBuf::from("./data")
        }
    } else if config_path == Path::new("/data/config.toml") {
        PathBuf::from("/data")
    } else {
        PathBuf::from("./data")
    };

    let default_init_listen = std::env::var("BSB_INIT_LISTEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let target = explicit_target
        .cloned()
        .unwrap_or(JoinTarget::BuiltinMainnet);

    let mut outcome = prepare_join_config(
        config_path,
        &data_dir,
        &target,
        builtin_mainnet,
        overrides,
        default_init_listen.as_deref(),
        false,
        false,
    )?;
    if apply_container_tunnel_env_from_values(
        &mut outcome.cfg,
        overrides,
        env_pub_url.as_deref(),
        env_node_name.as_deref(),
        tunnel_active,
    )? {
        outcome.cfg.save(config_path)?;
    }
    Ok((outcome.cfg, true))
}

/// Validate and normalize a systemd service unit base name (strips optional `.service` suffix).
pub fn normalize_service_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let base = trimmed.strip_suffix(".service").unwrap_or(trimmed);
    if base.is_empty() {
        bail!("--service-name must not be empty");
    }
    if base.contains("..") || base.contains('/') || base.contains('\\') {
        bail!("invalid --service-name '{raw}': must not contain path separators or '..'");
    }
    if !base
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@'))
    {
        bail!(
            "invalid --service-name '{raw}': only ASCII letters, digits, '_', '-', '.', '@' are allowed"
        );
    }
    Ok(base.to_string())
}

/// Validate a Unix service user/group name for safe systemd unit rendering.
pub fn validate_service_user(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("--service-user must not be empty");
    }
    if trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        bail!(
            "invalid --service-user '{raw}': only ASCII letters, digits, '_', '-', '.' are allowed"
        );
    }
    Ok(trimmed.to_string())
}

/// Guard against placing files under `/root` when running the systemd unit as a non-root user.
pub fn check_service_user_path_access(service_user: &str, path: &Path) -> Result<()> {
    if service_user == "root" {
        return Ok(());
    }
    if path == Path::new("/root") || path.starts_with("/root/") {
        bail!(
            "service user '{}' cannot traverse '{}' under /root; use default '{}' / '{}' or another accessible directory",
            service_user,
            path.display(),
            DEFAULT_SYSTEMD_CONFIG,
            DEFAULT_SYSTEMD_DATA_DIR
        );
    }
    Ok(())
}

/// A path as it is written in a systemd unit, where `%` begins a placeholder.
fn systemd_path(path: &Path) -> Result<String> {
    let s = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("path '{}' is not valid UTF-8", path.display()))?;
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("path '{}' contains control characters", path.display());
    }
    Ok(s.replace('%', "%%"))
}

/// Quote a path for the systemd directives that take a list of words (`ExecStart`,
/// `ReadWritePaths`, `Environment`). `WorkingDirectory` is not one of them: it takes the whole line
/// as the path, and with quotes around it the unit is refused.
pub fn systemd_quote_path(path: &Path) -> Result<String> {
    Ok(quoted_word(&systemd_path(path)?))
}

fn quoted_word(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Render a hardened `systemd` `.service` unit file for `bsb-mesh`.
pub fn render_systemd_unit(
    service_name: &str,
    service_user: &str,
    service_group: &str,
    install_bin: &Path,
    config_path: &Path,
    data_dir: &Path,
    cfg: &Config,
) -> Result<String> {
    let svc = normalize_service_name(service_name)?;
    let user = validate_service_user(service_user)?;
    let group = validate_service_user(service_group)?;

    let install_bin = absolutize_path(install_bin)?;
    let config_path = absolutize_path(config_path)?;
    let data_dir = absolutize_path(data_dir)?;

    check_service_user_path_access(&user, &install_bin)?;
    check_service_user_path_access(&user, &config_path)?;
    check_service_user_path_access(&user, &data_dir)?;

    let mut rw_dirs = BTreeSet::new();
    rw_dirs.insert(data_dir.clone());
    for file_path in [&cfg.node.db_path, &cfg.node.node_key_path, &cfg.node.bridge_key_path] {
        let abs = absolutize_path(file_path)?;
        if let Some(parent) = abs.parent() {
            if !parent.as_os_str().is_empty() {
                check_service_user_path_access(&user, parent)?;
                rw_dirs.insert(parent.to_path_buf());
            }
        }
    }

    let quoted_bin = systemd_quote_path(&install_bin)?;
    let quoted_cfg = systemd_quote_path(&config_path)?;
    let plain_data = systemd_path(&data_dir)?;
    let tmpdir_env = quoted_word(&format!("SQLITE_TMPDIR={plain_data}"));

    let mut quoted_rw = Vec::with_capacity(rw_dirs.len());
    for dir in &rw_dirs {
        quoted_rw.push(systemd_quote_path(dir)?);
    }

    Ok(format!(
        "[Unit]\n\
         Description=bsb-mesh decentralized SponsorBlock node ({svc})\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         User={user}\n\
         Group={group}\n\
         WorkingDirectory={plain_data}\n\
         Environment=\"RUST_LOG=bsb_mesh=info,tower_http=info\"\n\
         Environment={tmpdir_env}\n\
         ExecStart={quoted_bin} serve --config {quoted_cfg}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         LimitNOFILE=65535\n\
         NoNewPrivileges=true\n\
         PrivateTmp=true\n\
         ProtectSystem=strict\n\
         ReadWritePaths={}\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        quoted_rw.join(" "),
    ))
}

/// Preview the rendered `systemd` unit without requiring root privileges or touching disk.
pub fn preview_systemd_unit(
    config_path: &Path,
    data_dir: &Path,
    target: &JoinTarget,
    builtin_mainnet: Option<NetworkFile>,
    overrides: &NodeOverrides,
    service_name: &str,
    service_user: &str,
    install_bin: &Path,
) -> Result<(String, NetworkFile, Option<String>)> {
    let config_path = absolutize_path(config_path)?;
    let data_dir = absolutize_path(data_dir)?;
    let (net_file, _) = resolve_join_network_file(target, builtin_mainnet)?;
    let network_id = if !net_file.network.genesis_hash.trim().is_empty()
        || !net_file.network.genesis_hashes.is_empty()
    {
        Some(net_file.network_id()?)
    } else {
        None
    };

    let mut cfg = Config::default();
    cfg.network = net_file.network.clone();
    cfg.federation.pinned_peers = net_file.bootstrap_peers.clone();
    cfg.node.db_path = data_dir.join("bsb-mesh.db");
    cfg.node.node_key_path = data_dir.join("node.key");
    cfg.node.bridge_key_path = data_dir.join("bridge.key");
    apply_node_overrides(&mut cfg, overrides)?;

    let unit = render_systemd_unit(
        service_name,
        service_user,
        service_user,
        install_bin,
        &config_path,
        &data_dir,
        &cfg,
    )?;
    Ok((unit, net_file, network_id))
}

/// The file of the running program. If it was replaced or deleted since the start (a new version put
/// in its place while the TUI was open), Linux still gives access to what is running.
pub fn own_program() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let running = Path::new("/proc/self/exe");
    Ok(if exe.exists() || !running.exists() { exe } else { running.to_path_buf() })
}

/// Atomically install `src_exe` onto `dest_bin` with mode `0755`, avoiding `ETXTBSY` when
/// replacing a running binary and skipping self-copy when both resolve to the same inode.
pub fn atomic_install_binary(src_exe: &Path, dest_bin: &Path) -> Result<()> {
    if let Some(parent) = dest_bin.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create binary directory {}", parent.display())
            })?;
        }
    }
    if dest_bin.exists() {
        if let (Ok(a), Ok(b)) = (std::fs::canonicalize(src_exe), std::fs::canonicalize(dest_bin)) {
            if a == b {
                set_unix_mode(dest_bin, 0o755)?;
                return Ok(());
            }
        }
    }

    let parent = dest_bin
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = dest_bin
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("bsb-mesh");
    let tmp_path = parent.join(format!(".{fname}.tmp.{}", std::process::id()));

    let res = (|| -> Result<()> {
        std::fs::copy(src_exe, &tmp_path).with_context(|| {
            format!(
                "failed to copy binary {} -> {}",
                src_exe.display(),
                tmp_path.display()
            )
        })?;
        set_unix_mode(&tmp_path, 0o755)?;
        let f = std::fs::OpenOptions::new().read(true).open(&tmp_path)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, dest_bin).with_context(|| {
            format!(
                "failed to atomically replace binary {}",
                dest_bin.display()
            )
        })?;
        Ok(())
    })();

    if res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    res
}

fn atomic_write_file(dest: &Path, content: &str, mode: u32) -> Result<()> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unit");
    let tmp_path = parent.join(format!(".{fname}.tmp.{}", std::process::id()));

    let res = (|| -> Result<()> {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp_path)
            .with_context(|| format!("failed to create {}", tmp_path.display()))?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        drop(f);
        set_unix_mode(&tmp_path, mode)?;
        std::fs::rename(&tmp_path, dest)
            .with_context(|| format!("failed to move {} -> {}", tmp_path.display(), dest.display()))?;
        Ok(())
    })();

    if res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    res
}

#[cfg(unix)]
fn set_unix_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("failed to set mode {:o} on {}", mode, path.display()))
}

#[cfg(not(unix))]
fn set_unix_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

/// Directories that a node never has for itself. Its data directory is handed over to the service
/// user with everything in it, which must not happen to somebody's home or to `/var/lib`.
fn is_shared_place(dir: &Path) -> bool {
    const TOP: [&str; 19] = [
        "bin", "boot", "dev", "etc", "home", "lib", "lib64", "media", "mnt", "opt", "proc", "root",
        "run", "sbin", "srv", "sys", "tmp", "usr", "var",
    ];
    const IN_VAR: [&str; 10] =
        ["backups", "cache", "db", "lib", "log", "mail", "opt", "spool", "tmp", "www"];
    let parts: Vec<&str> = dir
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p.to_str().unwrap_or("")),
            _ => None,
        })
        .collect();
    match parts[..] {
        [] => true,
        [top] => TOP.contains(&top),
        ["home" | "usr", _] => true,
        ["var", one] => IN_VAR.contains(&one),
        _ => false,
    }
}

/// Refuse, before anything is written, what `install_and_enable_systemd` must not hand over.
fn check_own_directories(config_path: &Path, data_dir: &Path) -> Result<()> {
    let mut dirs = vec![data_dir.to_path_buf()];
    if config_path.exists() {
        let node = Config::load(config_path)?.node;
        for file in [&node.db_path, &node.node_key_path, &node.bridge_key_path] {
            dirs.extend(absolutize_path(file)?.parent().map(Path::to_path_buf));
        }
    }
    if let Some(dir) = dirs.iter().find(|d| is_shared_place(d)) {
        bail!(
            "the node's files are in {}, which also holds other things; move them to a directory of \
             their own (and change the paths in {}) before making it a service",
            dir.display(),
            config_path.display()
        );
    }
    Ok(())
}

/// Stage the installed binary, config + keys, and `.service` unit file on disk without invoking
/// `useradd`, `chown`, or `systemctl`. Used by `install_and_enable_systemd` and by rootless tests.
pub fn stage_systemd_files(
    req: &SystemdInstallRequest,
    builtin_mainnet: Option<NetworkFile>,
    service_group: &str,
) -> Result<SystemdInstallOutcome> {
    let svc = normalize_service_name(&req.service_name)?;
    let user = validate_service_user(&req.service_user)?;
    let group = validate_service_user(service_group)?;

    let install_bin = absolutize_path(&req.install_bin)?;
    let config_path = absolutize_path(&req.config_path)?;
    let data_dir = absolutize_path(&req.data_dir)?;
    let unit_dir = absolutize_path(&req.unit_dir)?;

    check_service_user_path_access(&user, &install_bin)?;
    check_service_user_path_access(&user, &config_path)?;
    check_service_user_path_access(&user, &data_dir)?;
    if !req.force_config {
        check_own_directories(&config_path, &data_dir)?;
    } else if is_shared_place(&data_dir) {
        bail!("{} cannot be the data directory of a service: it also holds other things", data_dir.display());
    }

    let join = prepare_join_config(
        &config_path,
        &data_dir,
        &req.target,
        builtin_mainnet,
        &req.overrides,
        None,
        req.force_config,
        true,
    )?;

    atomic_install_binary(&req.source_exe, &install_bin)?;

    let unit_content = render_systemd_unit(
        &svc,
        &user,
        &group,
        &install_bin,
        &join.config_path,
        &join.data_dir,
        &join.cfg,
    )?;
    let unit_path = unit_dir.join(format!("{svc}.service"));
    // Somebody may have added limits or variables by hand, which must not be lost.
    let old_unit = match std::fs::read_to_string(&unit_path) {
        Ok(old) if old != unit_content => {
            let kept = unit_dir.join(format!("{svc}.service.old"));
            atomic_write_file(&kept, &old, 0o644)?;
            Some(kept)
        }
        _ => None,
    };
    atomic_write_file(&unit_path, &unit_content, 0o644)?;

    Ok(SystemdInstallOutcome {
        join,
        service_name: svc,
        service_user: user,
        service_group: group,
        install_bin,
        unit_path,
        unit_content,
        old_unit,
        restarted_existing: false,
        ended_at_once: None,
    })
}

fn check_linux_systemd_root() -> Result<()> {
    if !cfg!(target_os = "linux") || !Path::new("/run/systemd/system").exists() {
        bail!(
            "systemd is not running on this host; pass '--foreground' to join and run directly \
             in this terminal (or use Docker 'docker compose up -d' / '--print-unit')"
        );
    }
    let out = Command::new("id")
        .arg("-u")
        .output()
        .context("failed to execute 'id -u' to check privileges")?;
    let uid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || uid != "0" {
        bail!(
            "installing and enabling the systemd service requires root privileges: \
             re-run with 'sudo bsb-mesh join ...', or pass '--foreground' to run without systemd"
        );
    }
    Ok(())
}

fn ensure_system_user(service_user: &str, data_dir: &Path) -> Result<String> {
    if service_user == "root" {
        return Ok("root".to_string());
    }
    let exists = Command::new("id")
        .args(["-u", service_user])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if !exists {
        let nologin = if Path::new("/usr/sbin/nologin").exists() {
            "/usr/sbin/nologin"
        } else if Path::new("/sbin/nologin").exists() {
            "/sbin/nologin"
        } else {
            "/bin/false"
        };
        let home_str = data_dir.to_string_lossy().to_string();
        let created = Command::new("useradd")
            .args([
                "--system",
                "--user-group",
                "--no-create-home",
                "--home-dir",
                &home_str,
                "--shell",
                nologin,
                service_user,
            ])
            .output();

        let ok = match created {
            Ok(o) if o.status.success() => true,
            _ => {
                // Fallback for BusyBox / Alpine `adduser`
                Command::new("adduser")
                    .args(["-S", "-D", "-H", "-h", &home_str, "-s", nologin, service_user])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
            }
        };
        if !ok {
            bail!(
                "failed to create system user '{service_user}' (tried useradd and adduser); \
                 create it manually or pass '--service-user <existing-user>'"
            );
        }
    }

    let grp_out = Command::new("id")
        .args(["-gn", service_user])
        .output()
        .with_context(|| format!("failed to query primary group for user '{service_user}'"))?;
    if !grp_out.status.success() {
        bail!("failed to query primary group for user '{service_user}'");
    }
    let grp = String::from_utf8_lossy(&grp_out.stdout).trim().to_string();
    if grp.is_empty() {
        Ok(service_user.to_string())
    } else {
        Ok(grp)
    }
}

fn run_checked_cmd(program: &str, args: &[&str]) -> Result<()> {
    let out = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to execute '{program} {}'", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        bail!("'{program} {}' failed: {detail}", args.join(" "));
    }
    Ok(())
}

/// Full Linux `systemd` installation: create system user, stage files, fix ownership/permissions,
/// reload systemd, enable on boot, and start (or restart if already running).
pub fn install_and_enable_systemd(
    req: &SystemdInstallRequest,
    builtin_mainnet: Option<NetworkFile>,
) -> Result<SystemdInstallOutcome> {
    check_linux_systemd_root()?;
    let user = validate_service_user(&req.service_user)?;
    let data_dir = absolutize_path(&req.data_dir)?;
    let service_group = ensure_system_user(&user, &data_dir)?;

    let mut outcome = stage_systemd_files(req, builtin_mainnet, &service_group)?;

    // Secure directory & file modes and ownership.
    std::fs::create_dir_all(&outcome.join.data_dir)?;
    set_unix_mode(&outcome.join.data_dir, 0o750)?;
    if outcome.join.cfg.node.node_key_path.exists() {
        set_unix_mode(&outcome.join.cfg.node.node_key_path, 0o600)?;
    }
    if outcome.join.cfg.node.bridge_key_path.exists() {
        set_unix_mode(&outcome.join.cfg.node.bridge_key_path, 0o600)?;
    }
    if let Some(cfg_parent) = outcome.join.config_path.parent() {
        if !cfg_parent.as_os_str().is_empty() && !is_shared_place(cfg_parent) {
            let _ = set_unix_mode(cfg_parent, 0o755);
        }
    }
    set_unix_mode(&outcome.join.config_path, 0o640)?;

    let owner_spec = format!("{}:{}", outcome.service_user, outcome.service_group);
    let data_dir_str = outcome.join.data_dir.to_string_lossy().to_string();
    run_checked_cmd("chown", &["-R", &owner_spec, &data_dir_str])?;

    for extra_path in [
        &outcome.join.cfg.node.db_path,
        &outcome.join.cfg.node.node_key_path,
        &outcome.join.cfg.node.bridge_key_path,
    ] {
        if let Some(p) = extra_path.parent() {
            if p != outcome.join.data_dir && p.exists() {
                let ps = p.to_string_lossy().to_string();
                let _ = run_checked_cmd("chown", &["-R", &owner_spec, &ps]);
            }
        }
    }

    let cfg_owner = format!("root:{}", outcome.service_group);
    let cfg_str = outcome.join.config_path.to_string_lossy().to_string();
    run_checked_cmd("chown", &[&cfg_owner, &cfg_str])?;

    let unit_name = format!("{}.service", outcome.service_name);
    run_checked_cmd("systemctl", &["daemon-reload"])?;
    run_checked_cmd("systemctl", &["enable", &unit_name])?;

    let already_active = Command::new("systemctl")
        .args(["is-active", "--quiet", &unit_name])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if already_active {
        run_checked_cmd("systemctl", &["restart", &unit_name])?;
        outcome.restarted_existing = true;
    } else {
        run_checked_cmd("systemctl", &["start", &unit_name])?;
        outcome.restarted_existing = false;
    }
    outcome.ended_at_once = ended_at_once(&unit_name);

    Ok(outcome)
}

/// What the log of a program that ended says about the reason: from its last error on, or its last
/// lines, without colours.
fn last_words(log: &str) -> String {
    let mut plain = String::with_capacity(log.len());
    let mut rest = log.chars();
    while let Some(c) = rest.next() {
        match c {
            // (A colour: ESC [ ... m)
            '\x1b' => drop(rest.by_ref().find(|c| c.is_ascii_alphabetic())),
            '\n' => plain.push('\n'),
            c if c.is_control() => plain.push(' '),
            c => plain.push(c),
        }
    }
    let lines: Vec<&str> = plain.lines().filter(|l| !l.trim().is_empty()).collect();
    let from = lines
        .iter()
        .rposition(|l| l.starts_with("Error: ") || l.starts_with("thread '"))
        .unwrap_or(lines.len().saturating_sub(4));
    lines[from..].iter().take(8).copied().collect::<Vec<_>>().join("\n")
}

/// Starting a service only means that the program was launched. Watch it for a few seconds; if it
/// ended again (a port in use, a config that does not work), return the last lines of its log.
pub fn ended_at_once(unit_name: &str) -> Option<String> {
    const WATCHED: Duration = Duration::from_secs(5);
    let since = Instant::now();
    while since.elapsed() < WATCHED {
        let out = Command::new("systemctl").args(["show", "-p", "ActiveState", unit_name]).output().ok()?;
        // ("activating" is the pause before systemd tries again.)
        if !String::from_utf8_lossy(&out.stdout).trim().ends_with("=active") {
            // (Not with `-u`, which adds what systemd itself says.)
            let of_unit = format!("_SYSTEMD_UNIT={unit_name}");
            let log = Command::new("journalctl")
                .args([&of_unit, "-n", "40", "-o", "cat", "--no-pager", "-q"])
                .output()
                .map(|o| last_words(&String::from_utf8_lossy(&o.stdout)));
            return Some(log.unwrap_or_default());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    None
}

/// Parameters for removing the `systemd` service unit (and optionally binary/data).
#[derive(Debug, Clone)]
pub struct SystemdUninstallRequest {
    pub service_name: String,
    pub unit_dir: PathBuf,
    pub install_bin: PathBuf,
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub remove_bin: bool,
    pub purge_data: bool,
    pub skip_systemctl: bool,
}

/// Stop/disable the `systemd` service, remove its unit file, and optionally delete binary/data.
pub fn uninstall_systemd_service(req: &SystemdUninstallRequest) -> Result<Vec<String>> {
    let svc = normalize_service_name(&req.service_name)?;
    if !req.skip_systemctl {
        check_linux_systemd_root()?;
    }

    let mut actions = Vec::new();
    let unit_name = format!("{svc}.service");
    let unit_path = req.unit_dir.join(&unit_name);

    if !req.skip_systemctl {
        let _ = Command::new("systemctl")
            .args(["disable", "--now", &unit_name])
            // (Its words would land right across the TUI.)
            .output();
        actions.push(format!("stopped and disabled {unit_name}"));
    }

    if unit_path.exists() {
        std::fs::remove_file(&unit_path)
            .with_context(|| format!("failed to remove {}", unit_path.display()))?;
        actions.push(format!("removed {}", unit_path.display()));
    }

    if !req.skip_systemctl {
        run_checked_cmd("systemctl", &["daemon-reload"])?;
    }

    if req.remove_bin && req.install_bin.exists() {
        std::fs::remove_file(&req.install_bin)
            .with_context(|| format!("failed to remove {}", req.install_bin.display()))?;
        actions.push(format!("removed binary {}", req.install_bin.display()));
    }

    if req.purge_data {
        if req.config_path.exists() {
            std::fs::remove_file(&req.config_path)
                .with_context(|| format!("failed to remove {}", req.config_path.display()))?;
            actions.push(format!("removed config {}", req.config_path.display()));
        }
        if req.data_dir.exists() {
            std::fs::remove_dir_all(&req.data_dir)
                .with_context(|| format!("failed to remove {}", req.data_dir.display()))?;
            actions.push(format!("removed data directory {}", req.data_dir.display()));
        }
    }

    Ok(actions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn sample_mainnet_file() -> NetworkFile {
        let mut genesis_hashes = BTreeMap::new();
        genesis_hashes.insert("Bilibili".to_string(), "1".repeat(64));
        genesis_hashes.insert("YouTube".to_string(), "2".repeat(64));
        NetworkFile {
            name: "bsb-mesh-mainnet-sim".to_string(),
            bootstrap_peers: vec![
                "https://anchor1.example.com".to_string(),
                "https://anchor2.example.com".to_string(),
            ],
            genesis_data: String::new(),
            network: NetworkConfig {
                genesis_hash: String::new(),
                genesis_hashes,
                genesis_keys: vec!["a".repeat(64)],
                genesis_keys_required: 1,
                seed_keys: vec!["b".repeat(64)],
                ..NetworkConfig::default()
            },
        }
    }

    #[test]
    fn node_overrides_validate_and_normalize_all_fields() {
        let mut cfg = Config::default();
        cfg.federation.pinned_peers = vec!["https://anchor1.example.com/".to_string()];

        let ov = NodeOverrides {
            listen: Some("[::]:9876".to_string()),
            name: Some("  东京社区节点  ".to_string()),
            public_url: Some("https://node.example.com/".to_string()),
            services: Some(vec!["youtube".to_string(), "bilibili".to_string()]),
            extra_peers: vec![
                "https://anchor1.example.com".to_string(),
                "https://anchor2.example.com/".to_string(),
            ],
            cache_mb: Some(64),
            hdd_index: Some(true),
            ..Default::default()
        };
        assert!(apply_node_overrides(&mut cfg, &ov).unwrap());
        assert_eq!(cfg.node.listen, "[::]:9876");
        assert_eq!(cfg.node.name, "东京社区节点");
        assert_eq!(cfg.node.public_url, "https://node.example.com");
        // Canonical built-in order regardless of CLI argument order
        assert_eq!(cfg.node.enabled_services, vec!["Bilibili", "YouTube"]);
        // Deduplicated case/slash-insensitively
        assert_eq!(
            cfg.federation.pinned_peers,
            vec![
                "https://anchor1.example.com/".to_string(),
                "https://anchor2.example.com".to_string(),
            ]
        );
        assert_eq!(cfg.bsb_api.segment_cache_mb, 64);
        assert!(cfg.storage.hdd_covering_index);

        // Second application with identical overrides is a no-op
        assert!(!apply_node_overrides(&mut cfg, &ov).unwrap());

        // `--services all` expands to all built-in sites
        let all_ov = NodeOverrides {
            services: Some(vec!["ALL".to_string()]),
            hdd_index: Some(false),
            ..Default::default()
        };
        assert!(apply_node_overrides(&mut cfg, &all_ov).unwrap());
        assert_eq!(cfg.node.enabled_services, vec!["Bilibili", "YouTube"]);
        assert!(!cfg.storage.hdd_covering_index);

        // Invalid inputs rejected immediately
        assert!(apply_node_overrides(
            &mut cfg,
            &NodeOverrides {
                listen: Some("not-a-sock".into()),
                ..Default::default()
            }
        )
        .is_err());
        assert!(apply_node_overrides(
            &mut cfg,
            &NodeOverrides {
                name: Some("bad\nname".into()),
                ..Default::default()
            }
        )
        .is_err());
        assert!(apply_node_overrides(
            &mut cfg,
            &NodeOverrides {
                services: Some(vec!["Twitch".into()]),
                ..Default::default()
            }
        )
        .is_err());
        assert!(apply_node_overrides(
            &mut cfg,
            &NodeOverrides {
                public_url: Some("ftp://bad.example".into()),
                ..Default::default()
            }
        )
        .is_err());
    }

    #[test]
    fn systemd_unit_rendering_quotes_paths_includes_sqlite_tmpdir_and_guards_root() {
        let mut cfg = Config::default();
        cfg.node.db_path = PathBuf::from("/mnt/big disk/db/bsb-mesh.db");
        cfg.node.node_key_path = PathBuf::from("/var/lib/bsb mesh/node.key");
        cfg.node.bridge_key_path = PathBuf::from("/var/lib/bsb mesh/bridge.key");

        let unit = render_systemd_unit(
            "bsb-mesh.service",
            "bsb-mesh",
            "bsb-mesh",
            Path::new("/usr/local/bin/bsb-mesh"),
            Path::new("/etc/bsb mesh/config.toml"),
            Path::new("/var/lib/bsb mesh"),
            &cfg,
        )
        .unwrap();

        assert!(unit.contains("Description=bsb-mesh decentralized SponsorBlock node (bsb-mesh)"));
        assert!(unit.contains("Environment=\"SQLITE_TMPDIR=/var/lib/bsb mesh\""));
        assert!(unit.contains("\nWorkingDirectory=/var/lib/bsb mesh\n"));
        assert!(unit.contains("ExecStart=\"/usr/local/bin/bsb-mesh\" serve --config \"/etc/bsb mesh/config.toml\""));
        assert!(unit.contains("ProtectSystem=strict"));
        assert!(unit.contains("ReadWritePaths=\"/mnt/big disk/db\" \"/var/lib/bsb mesh\""));

        // Reject traversal / invalid service names and `/root` paths for non-root service user
        assert!(normalize_service_name("../evil").is_err());
        assert!(normalize_service_name("bad name").is_err());
        assert!(validate_service_user("bad user").is_err());
        assert!(check_service_user_path_access("bsb-mesh", Path::new("/root/data")).is_err());
        assert!(check_service_user_path_access("root", Path::new("/root/data")).is_ok());
    }

    #[test]
    fn the_reason_is_found_in_the_log() {
        let log = "\x1b[2m2026-12-17T16:18:30Z\x1b[0m \x1b[32m INFO\x1b[0m Starting\n\
                   Error: cannot listen on 127.0.0.1:9876\n\nCaused by:\n    Address already in use\n";
        assert_eq!(
            last_words(log),
            "Error: cannot listen on 127.0.0.1:9876\nCaused by:\n    Address already in use"
        );
        assert_eq!(last_words("\x1b[32m INFO\x1b[0m a\nb\tc"), " INFO a\nb c");
        assert_eq!(last_words(""), "");
    }

    #[test]
    fn what_others_use_too_is_never_handed_over() {
        for dir in ["/", "/mnt", "/home/me", "/var/lib", "/usr/local", "/srv"] {
            assert!(is_shared_place(Path::new(dir)), "{dir}");
        }
        for dir in ["/var/lib/bsb-mesh", "/data", "/mnt/disk", "/opt/bsb-mesh", "/home/me/data", "/var/bsb"] {
            assert!(!is_shared_place(Path::new(dir)), "{dir}");
        }
        // A database right in somebody's home, named by a config that is there already.
        let path = std::env::temp_dir().join(format!("bsb_mesh_home_db_{}.toml", std::process::id()));
        let mut cfg = Config::default();
        cfg.node.db_path = "/home/me/bsb-mesh.db".into();
        cfg.node.node_key_path = "/home/me/data/node.key".into();
        cfg.node.bridge_key_path = "/home/me/data/bridge.key".into();
        cfg.save(&path).unwrap();
        let own = Path::new("/var/lib/bsb-mesh");
        assert!(check_own_directories(&path, own).unwrap_err().to_string().contains("/home/me,"));
        cfg.node.db_path = "/home/me/data/bsb-mesh.db".into();
        cfg.save(&path).unwrap();
        check_own_directories(&path, own).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_saved_config_stays_readable_for_the_service() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("bsb_mesh_config_mode_{}.toml", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let mut cfg = Config::default();
        cfg.node.local_api_token = "t".into();
        cfg.save(&path).unwrap();
        assert_eq!(mode(), 0o600, "a new file is for its owner only");
        // As the installation leaves it (root:bsb-mesh).
        set_unix_mode(&path, 0o640).unwrap();
        cfg.save(&path).unwrap();
        assert_eq!(mode(), 0o640);
        set_unix_mode(&path, 0o644).unwrap();
        cfg.save(&path).unwrap();
        assert_eq!(mode(), 0o640, "never for everybody");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn blank_vs_filled_builtin_mainnet_behavior() {
        // Blank mainnet template must refuse BuiltinMainnet cleanly
        let err = resolve_join_network_file(&JoinTarget::BuiltinMainnet, None).unwrap_err();
        assert!(err.to_string().contains("empty built-in networks/mainnet.toml"));

        // Filled-in mainnet template succeeds and initializes config via resolve_or_init_serve_config
        let sim = sample_mainnet_file();
        let tmp = std::env::temp_dir().join(format!(
            "bsb_mesh_onboarding_unit_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let cfg_path = tmp.join("config.toml");
        let data_dir = tmp.join("data");

        let (cfg, auto_inited) = resolve_or_init_serve_config(
            &cfg_path,
            Some(&data_dir),
            None,
            Some(sim.clone()),
            &NodeOverrides {
                name: Some("零参数主网节点".to_string()),
                ..Default::default()
            },
            false,
            false,
        )
        .unwrap();

        assert!(auto_inited);
        assert!(cfg_path.exists());
        assert!(data_dir.join("node.key").exists());
        assert!(data_dir.join("bridge.key").exists());
        assert_eq!(cfg.node.name, "零参数主网节点");
        assert_eq!(cfg.federation.pinned_peers, sim.bootstrap_peers);
        assert_eq!(cfg.network.genesis_hashes, sim.network.genesis_hashes);

        // Second call loads existing config without re-initializing
        let (cfg2, auto_inited2) = resolve_or_init_serve_config(
            &cfg_path,
            Some(&data_dir),
            None,
            None,
            &NodeOverrides::default(),
            false,
            false,
        )
        .unwrap();
        assert!(!auto_inited2);
        assert_eq!(cfg2.node.name, "零参数主网节点");

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
