//! Full-screen interactive command-line TUI console for `bsb-mesh`.
//!
//! Automatically launches when `bsb-mesh` is invoked with no subcommand on an interactive TTY,
//! or explicitly via `bsb-mesh tui` (`ui` / `console` / `setup`).
//!
//! Combines:
//! - Beginner-friendly deployment & configuration wizard with live network data-footprint probing
//!   and local hardware preflight assessment (preventing doomed downloads on small VPS hosts).
//! - Real-time 4-tab terminal monitor reading the node's local HTTP JSON endpoints (`/fed/v1/network`,
//!   `/api/localMonitor`, `/fed/v1/council`) and live P2P bootstrap disk progress.

use crate::config::{local_api_token_path_for, Config};
use crate::db::genesis::inspect_bootstrap_staging_progress;
use crate::i18n::{active_locale, detect_tui_locale, save_tui_locale_pref, set_active_locale, Locale};
use crate::network::{main_network, NetworkFile};
use crate::onboarding::{
    self, JoinTarget, NodeOverrides, SystemdInstallRequest, SystemdUninstallRequest,
    DEFAULT_SERVICE_NAME, DEFAULT_SERVICE_USER, DEFAULT_SYSTEMD_BIN, DEFAULT_SYSTEMD_CONFIG,
    DEFAULT_SYSTEMD_DATA_DIR, DEFAULT_SYSTEMD_UNIT_DIR,
};
use crate::preflight::{
    self, detect_host_specs, evaluate_preflight_with_locale, format_bytes,
    format_duration_range_with_locale, probe_network_footprint_with_locale,
    reference_mainnet_probe, HostSpecs, NetworkFootprintProbe, PreflightReport, PreflightVerdict,
    ProbeSource,
};
use crate::protocol::normalize_display_name;
use crate::state::local_connect_url_for_listen;
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Gauge, List, ListItem, Paragraph, Row, Sparkline, Table, Tabs,
    Wrap,
};
use ratatui::{Frame, Terminal};
use serde_json::Value;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Overview = 0,
    PeersTraffic = 1,
    Council = 2,
    Setup = 3,
}

impl ActiveTab {
    fn from_index(i: usize) -> Self {
        match i % 4 {
            0 => Self::Overview,
            1 => Self::PeersTraffic,
            2 => Self::Council,
            _ => Self::Setup,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeployMode {
    Systemd,
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyPreset {
    Cloudflare,
    NginxCaddy,
    Direct,
}

impl ProxyPreset {
    fn next(self) -> Self {
        match self {
            Self::Cloudflare => Self::NginxCaddy,
            Self::NginxCaddy => Self::Direct,
            Self::Direct => Self::Cloudflare,
        }
    }

    fn label(self, lang: Locale) -> &'static str {
        match (self, lang) {
            (Self::Cloudflare, Locale::En) => {
                "Cloudflare Proxy/Tunnel (trust loopback + cf-connecting-ip)"
            }
            (Self::Cloudflare, Locale::ZhCn) => {
                "Cloudflare 橙色云/Tunnel (信任回环 + cf-connecting-ip)"
            }
            (Self::NginxCaddy, Locale::En) => {
                "Nginx / Caddy Reverse Proxy (trust loopback + x-forwarded-for)"
            }
            (Self::NginxCaddy, Locale::ZhCn) => {
                "Nginx / Caddy 反代 (信任回环 + x-forwarded-for)"
            }
            (Self::Direct, Locale::En) => "Direct / Do not trust proxy forwarding headers",
            (Self::Direct, Locale::ZhCn) => "纯直连 / 不信任代理转发头",
        }
    }

    fn to_config_values(self) -> (Vec<String>, String) {
        match self {
            Self::Cloudflare => (
                vec!["127.0.0.1/32".into(), "::1/128".into()],
                "cf-connecting-ip".into(),
            ),
            Self::NginxCaddy => (
                vec!["127.0.0.1/32".into(), "::1/128".into()],
                "x-forwarded-for".into(),
            ),
            Self::Direct => (Vec::new(), String::new()),
        }
    }

    fn detect(trusted_proxies: &[String], header: &str) -> Self {
        let h = header.trim().to_ascii_lowercase();
        if h == "cf-connecting-ip" {
            Self::Cloudflare
        } else if !trusted_proxies.is_empty() || h == "x-forwarded-for" || h == "x-real-ip" {
            Self::NginxCaddy
        } else {
            Self::Direct
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WizardField {
    NetworkSource,
    DeployMode,
    NodeName,
    SiteBilibili,
    SiteYouTube,
    ListenAddr,
    ProxyPreset,
    PublicUrl,
    CacheMb,
    HddIndex,
    ActionReprobe,
    ActionDeploy,
    ActionLiveRename,
    ActionRestartSvc,
    ActionStopSvc,
    ActionUninstallSvc,
}

const WIZARD_FIELDS: &[WizardField] = &[
    WizardField::NetworkSource,
    WizardField::DeployMode,
    WizardField::NodeName,
    WizardField::SiteBilibili,
    WizardField::SiteYouTube,
    WizardField::ListenAddr,
    WizardField::ProxyPreset,
    WizardField::PublicUrl,
    WizardField::CacheMb,
    WizardField::HddIndex,
    WizardField::ActionReprobe,
    WizardField::ActionDeploy,
    WizardField::ActionLiveRename,
    WizardField::ActionRestartSvc,
    WizardField::ActionStopSvc,
    WizardField::ActionUninstallSvc,
];

#[derive(Debug, Clone)]
pub struct WizardState {
    pub use_builtin_mainnet: bool,
    pub builtin_mainnet_available: bool,
    pub network_file_path: String,
    pub deploy_mode: DeployMode,
    pub systemd_available: bool,
    pub is_root: bool,
    pub node_name: String,
    pub enable_bilibili: bool,
    pub enable_youtube: bool,
    pub listen_addr: String,
    pub proxy_preset: ProxyPreset,
    pub public_url: String,
    pub cache_mb: usize,
    pub hdd_index: bool,
    pub selected_idx: usize,
}

impl WizardState {
    pub fn selected_services(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.enable_bilibili {
            out.push("Bilibili".to_string());
        }
        if self.enable_youtube {
            out.push("YouTube".to_string());
        }
        if out.is_empty() {
            out.push("Bilibili".to_string());
        }
        out
    }

    pub fn target_paths(&self, existing_config: Option<&Path>) -> (PathBuf, PathBuf) {
        if let Some(cfg_p) = existing_config {
            if let Ok(c) = Config::load(cfg_p) {
                let dd = c
                    .node
                    .db_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("./data"));
                return (cfg_p.to_path_buf(), dd);
            }
        }
        match self.deploy_mode {
            DeployMode::Systemd => (
                PathBuf::from(DEFAULT_SYSTEMD_CONFIG),
                PathBuf::from(DEFAULT_SYSTEMD_DATA_DIR),
            ),
            DeployMode::Local => (PathBuf::from("config.toml"), PathBuf::from("./data")),
        }
    }

    pub fn join_target(&self) -> JoinTarget {
        if self.use_builtin_mainnet && self.builtin_mainnet_available {
            JoinTarget::BuiltinMainnet
        } else {
            JoinTarget::NetworkFile(PathBuf::from(self.network_file_path.trim()))
        }
    }
}

#[derive(Debug, Clone)]
pub enum ModalState {
    None,
    TextInput {
        title: String,
        hint: String,
        target: InputTarget,
        buffer: String,
    },
    PreflightBlocked {
        report: Box<PreflightReport>,
    },
    Confirm {
        title: String,
        body: String,
        action: ConfirmAction,
    },
    Message {
        title: String,
        body: String,
        is_error: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputTarget {
    NetworkFilePath,
    NodeName,
    ListenAddr,
    PublicUrl,
    LiveRename,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmAction {
    RestartService,
    StopService,
    UninstallService,
}

#[derive(Debug, Clone, Default)]
pub struct TelemetrySnapshot {
    pub online: bool,
    pub last_error: Option<String>,
    pub network_json: Option<Value>,
    pub monitor_json: Option<Value>,
    pub council_json: Option<Value>,
    pub live_rps: Option<f64>,
    pub live_bps: Option<f64>,
    pub prev_sample: Option<(u64, u64, u64)>, // (now_ms, total_requests, total_bytes_out)
    pub bootstrap_active: bool,
    pub bootstrap_staging_bytes: u64,
    pub systemd_active: bool,
    pub updated_label: String,
}

pub struct TuiApp {
    pub lang: Locale,
    pub tab: ActiveTab,
    pub config_path: Option<PathBuf>,
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
    pub base_url: String,
    pub telemetry: TelemetrySnapshot,
    pub wizard: WizardState,
    pub host_specs: HostSpecs,
    pub probe: Option<NetworkFootprintProbe>,
    pub probing: bool,
    pub preflight: Option<PreflightReport>,
    pub peers_scroll: usize,
    pub resolutions_scroll: usize,
    pub modal: ModalState,
    pub status_banner: Option<String>,
    pub should_quit: bool,
}

enum WorkerCmd {
    RefreshTelemetry {
        base_url: String,
        db_path: PathBuf,
    },
    RunProbe {
        use_builtin: bool,
        network_file_path: String,
        config_path: Option<PathBuf>,
        lang: Locale,
    },
}

enum WorkerEvent {
    Telemetry {
        online: bool,
        last_error: Option<String>,
        network_json: Option<Value>,
        monitor_json: Option<Value>,
        council_json: Option<Value>,
        bootstrap_active: bool,
        bootstrap_staging_bytes: u64,
        systemd_active: bool,
        updated_label: String,
    },
    ProbeResult(NetworkFootprintProbe),
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
    }
}

fn detect_existing_config(explicit: Option<PathBuf>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p);
    }
    let cwd_cfg = PathBuf::from("config.toml");
    if cwd_cfg.exists() {
        return Some(cwd_cfg);
    }
    let sys_cfg = PathBuf::from(DEFAULT_SYSTEMD_CONFIG);
    if sys_cfg.exists() {
        return Some(sys_cfg);
    }
    None
}

fn is_systemd_host() -> bool {
    cfg!(target_os = "linux") && Path::new("/run/systemd/system").exists()
}

fn is_root_user() -> bool {
    #[cfg(unix)]
    {
        #[allow(unsafe_code)]
        // SAFETY: `geteuid()` is a pure, thread-safe POSIX syscall with no pointer arguments.
        unsafe {
            libc::geteuid() == 0
        }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn is_systemd_service_active(service_name: &str) -> bool {
    if !is_systemd_host() {
        return false;
    }
    Command::new("systemctl")
        .args(["is-active", "--quiet", &format!("{service_name}.service")])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

impl TuiApp {
    pub fn new(explicit_config: Option<PathBuf>, url_override: Option<String>) -> Self {
        Self::new_with_locale(explicit_config, url_override, active_locale())
    }

    pub fn new_with_locale(
        explicit_config: Option<PathBuf>,
        url_override: Option<String>,
        lang: Locale,
    ) -> Self {
        let detected_cfg = detect_existing_config(explicit_config);
        let loaded_cfg = detected_cfg.as_ref().and_then(|p| Config::load(p).ok());
        let builtin_avail = main_network().ok().flatten().is_some();
        let systemd_available = is_systemd_host();
        let is_root = is_root_user();

        let default_mode = if let Some(ref p) = detected_cfg {
            if p == Path::new(DEFAULT_SYSTEMD_CONFIG) && systemd_available {
                DeployMode::Systemd
            } else {
                DeployMode::Local
            }
        } else if systemd_available {
            DeployMode::Systemd
        } else {
            DeployMode::Local
        };

        let (data_dir, db_path) = if let Some(ref c) = loaded_cfg {
            let dd = c
                .node
                .db_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("./data"));
            (dd, c.node.db_path.clone())
        } else if default_mode == DeployMode::Systemd {
            let dd = PathBuf::from(DEFAULT_SYSTEMD_DATA_DIR);
            (dd.clone(), dd.join("bsb-mesh.db"))
        } else {
            let dd = PathBuf::from("./data");
            (dd.clone(), dd.join("bsb-mesh.db"))
        };

        let base_url = if let Some(u) = url_override {
            u.trim_end_matches('/').to_string()
        } else if let Some(ref c) = loaded_cfg {
            local_connect_url_for_listen(&c.node.listen)
        } else {
            "http://127.0.0.1:9876".to_string()
        };

        let host_specs = detect_host_specs(&data_dir, &db_path);
        let default_cache_mb = if let Some(ref c) = loaded_cfg {
            c.bsb_api.segment_cache_mb
        } else if host_specs
            .total_ram_bytes
            .is_some_and(|r| r >= 2 * preflight::GIB)
        {
            32
        } else {
            0
        };

        let default_net_file = if Path::new("networks/testnet.toml").exists() {
            "networks/testnet.toml".to_string()
        } else {
            String::new()
        };

        let wizard = WizardState {
            use_builtin_mainnet: builtin_avail,
            builtin_mainnet_available: builtin_avail,
            network_file_path: default_net_file,
            deploy_mode: default_mode,
            systemd_available,
            is_root,
            node_name: loaded_cfg
                .as_ref()
                .map(|c| c.node.name.clone())
                .unwrap_or_default(),
            enable_bilibili: loaded_cfg
                .as_ref()
                .map(|c| {
                    c.node
                        .enabled_services
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case("Bilibili"))
                })
                .unwrap_or(true),
            enable_youtube: loaded_cfg
                .as_ref()
                .map(|c| {
                    c.node
                        .enabled_services
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case("YouTube"))
                })
                .unwrap_or(false),
            listen_addr: loaded_cfg
                .as_ref()
                .map(|c| c.node.listen.clone())
                .unwrap_or_else(|| "127.0.0.1:9876".to_string()),
            proxy_preset: loaded_cfg
                .as_ref()
                .map(|c| ProxyPreset::detect(&c.node.trusted_proxies, &c.node.client_ip_header))
                .unwrap_or(ProxyPreset::Cloudflare),
            public_url: loaded_cfg
                .as_ref()
                .map(|c| c.node.public_url.clone())
                .unwrap_or_default(),
            cache_mb: default_cache_mb,
            hdd_index: loaded_cfg
                .as_ref()
                .map(|c| c.storage.hdd_covering_index)
                .unwrap_or(false),
            selected_idx: 0,
        };

        // Start on Tab 4 (Setup Wizard) if no existing config is found; otherwise Tab 1 (Overview).
        let initial_tab = if loaded_cfg.is_some() {
            ActiveTab::Overview
        } else {
            ActiveTab::Setup
        };

        let mut app = Self {
            lang,
            tab: initial_tab,
            config_path: detected_cfg,
            data_dir,
            db_path,
            base_url,
            telemetry: TelemetrySnapshot::default(),
            wizard,
            host_specs,
            probe: None,
            probing: false,
            preflight: None,
            peers_scroll: 0,
            resolutions_scroll: 0,
            modal: ModalState::None,
            status_banner: None,
            should_quit: false,
        };
        app.recompute_preflight();
        app
    }

    pub fn recompute_preflight(&mut self) {
        let (_, dd) = self.wizard.target_paths(self.config_path.as_deref());
        let db = dd.join("bsb-mesh.db");
        self.host_specs = detect_host_specs(&dd, &db);
        if let Some(ref probe) = self.probe {
            let selected = self.wizard.selected_services();
            let is_anchor = self
                .telemetry
                .network_json
                .as_ref()
                .and_then(|v| v["trust"]["self_is_anchor"].as_bool())
                .unwrap_or(false);
            self.preflight = Some(evaluate_preflight_with_locale(
                &self.host_specs,
                probe,
                &selected,
                is_anchor,
                self.wizard.hdd_index,
                self.wizard.cache_mb,
                self.lang,
            ));
        }
    }

    fn apply_worker_event(&mut self, ev: WorkerEvent) {
        match ev {
            WorkerEvent::Telemetry {
                online,
                last_error,
                network_json,
                monitor_json,
                council_json,
                bootstrap_active,
                bootstrap_staging_bytes,
                systemd_active,
                updated_label,
            } => {
                if let Some(ref mon) = monitor_json {
                    let now_ms = mon["now_ms"].as_u64().unwrap_or(0);
                    let req = mon["traffic"]["total_requests"].as_u64().unwrap_or(0);
                    let out = mon["traffic"]["total_bytes_out"].as_u64().unwrap_or(0);
                    let up = mon["uptime_secs"].as_u64().unwrap_or(0);
                    if let Some((p_ms, p_req, p_out)) = self.telemetry.prev_sample {
                        if now_ms > p_ms && req >= p_req {
                            let dt = (now_ms - p_ms) as f64 / 1000.0;
                            self.telemetry.live_rps = Some((req - p_req) as f64 / dt);
                            self.telemetry.live_bps =
                                Some(out.saturating_sub(p_out) as f64 / dt);
                        }
                    } else if up > 0 {
                        self.telemetry.live_rps = Some(req as f64 / up as f64);
                        self.telemetry.live_bps = Some(out as f64 / up as f64);
                    }
                    self.telemetry.prev_sample = Some((now_ms, req, out));
                }
                self.telemetry.online = online;
                self.telemetry.last_error = last_error;
                if network_json.is_some() {
                    self.telemetry.network_json = network_json;
                }
                if monitor_json.is_some() {
                    self.telemetry.monitor_json = monitor_json;
                }
                if council_json.is_some() {
                    self.telemetry.council_json = council_json;
                }
                self.telemetry.bootstrap_active = bootstrap_active;
                self.telemetry.bootstrap_staging_bytes = bootstrap_staging_bytes;
                self.telemetry.systemd_active = systemd_active;
                self.telemetry.updated_label = updated_label;
            }
            WorkerEvent::ProbeResult(p) => {
                self.probing = false;
                self.probe = Some(p);
                self.recompute_preflight();
            }
        }
    }

    fn trigger_probe(&mut self, tx: &mpsc::UnboundedSender<WorkerCmd>) {
        self.probing = true;
        let _ = tx.send(WorkerCmd::RunProbe {
            use_builtin: self.wizard.use_builtin_mainnet && self.wizard.builtin_mainnet_available,
            network_file_path: self.wizard.network_file_path.clone(),
            config_path: self.config_path.clone(),
            lang: self.lang,
        });
    }

    fn trigger_telemetry(&self, tx: &mpsc::UnboundedSender<WorkerCmd>) {
        let _ = tx.send(WorkerCmd::RefreshTelemetry {
            base_url: self.base_url.clone(),
            db_path: self.db_path.clone(),
        });
    }

    fn execute_deploy(&mut self, force_preflight: bool, tx: &mpsc::UnboundedSender<WorkerCmd>) {
        if !force_preflight {
            self.recompute_preflight();
            if let Some(ref rep) = self.preflight {
                if rep.verdict == PreflightVerdict::Fail {
                    self.modal = ModalState::PreflightBlocked {
                        report: Box::new(rep.clone()),
                    };
                    return;
                }
            }
        }

        let (trusted_proxies, client_ip_header) = self.wizard.proxy_preset.to_config_values();
        let overrides = NodeOverrides {
            listen: Some(self.wizard.listen_addr.clone()),
            name: Some(self.wizard.node_name.clone()),
            public_url: Some(self.wizard.public_url.clone()),
            services: Some(self.wizard.selected_services()),
            extra_peers: Vec::new(),
            cache_mb: Some(self.wizard.cache_mb),
            hdd_index: Some(self.wizard.hdd_index),
            trusted_proxies: Some(trusted_proxies),
            client_ip_header: Some(client_ip_header),
        };

        let lang = self.lang;
        let builtin = match main_network() {
            Ok(b) => b,
            Err(e) => {
                self.modal = ModalState::Message {
                    title: lang
                        .pick("Failed to read built-in mainnet", "读取内置主网失败")
                        .into(),
                    body: format!("{e:#}"),
                    is_error: true,
                };
                return;
            }
        };

        // If an existing config already exists and the user is updating it without switching networks,
        // update it directly in-place (preserving network definition & keys).
        let (cfg_path, data_dir) = self.wizard.target_paths(self.config_path.as_deref());
        let target = self.wizard.join_target();

        let res: Result<String> = (|| match self.wizard.deploy_mode {
            DeployMode::Systemd => {
                let exe = std::env::current_exe()?;
                let req = SystemdInstallRequest {
                    config_path: cfg_path.clone(),
                    data_dir: data_dir.clone(),
                    target,
                    overrides,
                    force_config: false,
                    service_name: DEFAULT_SERVICE_NAME.to_string(),
                    service_user: DEFAULT_SERVICE_USER.to_string(),
                    install_bin: PathBuf::from(DEFAULT_SYSTEMD_BIN),
                    unit_dir: PathBuf::from(DEFAULT_SYSTEMD_UNIT_DIR),
                    source_exe: exe,
                };
                let outcome = onboarding::install_and_enable_systemd(&req, builtin)?;
                self.config_path = Some(outcome.join.config_path.clone());
                self.data_dir = outcome.join.data_dir.clone();
                self.db_path = outcome.join.cfg.node.db_path.clone();
                self.base_url = local_connect_url_for_listen(&outcome.join.cfg.node.listen);
                let msg = match lang {
                    Locale::En => format!(
                        "systemd service `{}.service` {} and enabled at boot!\n\
                         Config : {}\n\
                         Data   : {}\n\
                         Pubkey : {}\n\n\
                         P2P genesis bootstrap is now running in the background. Switch to [1 Overview] to watch progress, or press q anytime to exit (the background service keeps running).",
                        outcome.service_name,
                        if outcome.restarted_existing { "restarted" } else { "started" },
                        outcome.join.config_path.display(),
                        outcome.join.data_dir.display(),
                        outcome.join.node_pubkey,
                    ),
                    Locale::ZhCn => format!(
                        "systemd 后台服务 `{}.service` 已{}并设为开机自启！\n\
                         配置: {}\n\
                         数据: {}\n\
                         节点公钥: {}\n\n\
                         后台正在自动完成 P2P 创世同步与上线，您可以切到 [1 实时总览] 观察进度，或随时按 q 退出终端（不影响后台运行）。",
                        outcome.service_name,
                        if outcome.restarted_existing { "热重启更新" } else { "启动" },
                        outcome.join.config_path.display(),
                        outcome.join.data_dir.display(),
                        outcome.join.node_pubkey,
                    ),
                };
                Ok(msg)
            }
            DeployMode::Local => {
                if cfg_path.exists()
                    && !self.wizard.use_builtin_mainnet
                    && self.wizard.network_file_path.trim().is_empty()
                {
                    let mut cfg = Config::load(&cfg_path)?;
                    onboarding::apply_node_overrides(&mut cfg, &overrides)?;
                    cfg.save(&cfg_path)?;
                    self.config_path = Some(cfg_path.clone());
                    self.db_path = cfg.node.db_path.clone();
                    self.base_url = local_connect_url_for_listen(&cfg.node.listen);
                    let msg = match lang {
                        Locale::En => format!(
                            "Updated local config: {}.\nIf the node is running, restart `bsb-mesh serve --config {}` to apply.",
                            cfg_path.display(),
                            cfg_path.display()
                        ),
                        Locale::ZhCn => format!(
                            "已更新本地配置：{}。\n如节点正在运行，重启 `bsb-mesh serve --config {}` 后生效。",
                            cfg_path.display(),
                            cfg_path.display()
                        ),
                    };
                    Ok(msg)
                } else {
                    let outcome = onboarding::prepare_join_config(
                        &cfg_path,
                        &data_dir,
                        &target,
                        builtin,
                        &overrides,
                        None,
                        false,
                        false,
                    )?;
                    self.config_path = Some(outcome.config_path.clone());
                    self.data_dir = outcome.data_dir.clone();
                    self.db_path = outcome.cfg.node.db_path.clone();
                    self.base_url = local_connect_url_for_listen(&outcome.cfg.node.listen);
                    let msg = match lang {
                        Locale::En => format!(
                            "Generated and verified local node config and hybrid PQ keys!\n\
                             Config : {}\n\
                             Data   : {}\n\
                             Pubkey : {}\n\n\
                             After exiting this console, start the node with:\n  bsb-mesh serve --config {}",
                            outcome.config_path.display(),
                            outcome.data_dir.display(),
                            outcome.node_pubkey,
                            outcome.config_path.display(),
                        ),
                        Locale::ZhCn => format!(
                            "已生成并校验本地节点配置与抗量子密钥！\n\
                             配置: {}\n\
                             数据: {}\n\
                             节点公钥: {}\n\n\
                             退出控制台后执行以下命令即可启动节点：\n  bsb-mesh serve --config {}",
                            outcome.config_path.display(),
                            outcome.data_dir.display(),
                            outcome.node_pubkey,
                            outcome.config_path.display(),
                        ),
                    };
                    Ok(msg)
                }
            }
        })();

        match res {
            Ok(msg) => {
                self.recompute_preflight();
                self.trigger_telemetry(tx);
                self.tab = ActiveTab::Overview;
                self.modal = ModalState::Message {
                    title: lang
                        .pick("Deployment & Configuration Complete", "部署与配置完成")
                        .into(),
                    body: msg,
                    is_error: false,
                };
            }
            Err(e) => {
                self.modal = ModalState::Message {
                    title: lang
                        .pick("Deployment / Configuration Failed", "部署/配置失败")
                        .into(),
                    body: format!("{e:#}"),
                    is_error: true,
                };
            }
        }
    }

    async fn execute_live_rename(&mut self, new_name: String, tx: &mpsc::UnboundedSender<WorkerCmd>) {
        let lang = self.lang;
        let norm = match normalize_display_name(&new_name) {
            Ok(n) => n,
            Err(e) => {
                self.modal = ModalState::Message {
                    title: lang.pick("Invalid Display Name", "名称格式无效").into(),
                    body: format!("{e}"),
                    is_error: true,
                };
                return;
            }
        };
        let token = self
            .config_path
            .as_ref()
            .and_then(|p| Config::load(p).ok())
            .map(|c| {
                if !c.node.local_api_token.trim().is_empty() {
                    c.node.local_api_token.trim().to_string()
                } else {
                    let sidecar = local_api_token_path_for(&c.node.node_key_path);
                    std::fs::read_to_string(sidecar)
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default()
                }
            })
            .unwrap_or_default();
        if token.is_empty() {
            self.modal = ModalState::Message {
                title: lang.pick("Local API Token Not Found", "未找到本机鉴权令牌").into(),
                body: lang
                    .pick(
                        "Ensure config.toml is loaded (with local_api_token or local_api.token).",
                        "请先确认已加载 config.toml（含 local_api_token 或 local_api.token）。",
                    )
                    .into(),
                is_error: true,
            };
            return;
        }
        let client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                self.modal = ModalState::Message {
                    title: lang.pick("HTTP Client Error", "请求客户端错误").into(),
                    body: format!("{e}"),
                    is_error: true,
                };
                return;
            }
        };
        let url = format!("{}/api/node/profile", self.base_url);
        let res = client
            .post(&url)
            .bearer_auth(&token)
            .json(&serde_json::json!({ "name": norm }))
            .send()
            .await;
        match res {
            Ok(resp) if resp.status().is_success() => {
                self.wizard.node_name = norm.clone();
                if let Some(ref cfg_p) = self.config_path {
                    if let Ok(mut cfg) = Config::load(cfg_p) {
                        cfg.node.name = norm.clone();
                        let _ = cfg.save(cfg_p);
                    }
                }
                self.trigger_telemetry(tx);
                self.modal = ModalState::Message {
                    title: lang.pick("Node Display Name Updated", "节点名称已更新").into(),
                    body: if norm.is_empty() {
                        lang.pick(
                            "Cleared node display name and broadcast to the network.",
                            "已清空节点展示名称并广播全网。",
                        )
                        .into()
                    } else {
                        match lang {
                            Locale::En => format!(
                                "Updated running node display name to \"{norm}\" and broadcast to the network!"
                            ),
                            Locale::ZhCn => {
                                format!("已将运行中节点名称更新为「{norm}」并签发广播全网！")
                            }
                        }
                    },
                    is_error: false,
                };
            }
            Ok(resp) => {
                let st = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                self.modal = ModalState::Message {
                    title: match lang {
                        Locale::En => format!("Live Rename Failed ({st})"),
                        Locale::ZhCn => format!("在线改名失败 ({st})"),
                    },
                    body: txt,
                    is_error: true,
                };
            }
            Err(e) => {
                self.modal = ModalState::Message {
                    title: lang.pick("Cannot Connect to Local Node", "无法连接本机节点").into(),
                    body: match lang {
                        Locale::En => format!(
                            "Verify the node is running and listening on {}: {e}",
                            self.base_url
                        ),
                        Locale::ZhCn => {
                            format!("请确认节点已启动并监听 {}：{e}", self.base_url)
                        }
                    },
                    is_error: true,
                };
            }
        }
    }

    fn execute_confirm_action(&mut self, action: ConfirmAction, tx: &mpsc::UnboundedSender<WorkerCmd>) {
        let lang = self.lang;
        if !self.wizard.systemd_available {
            self.modal = ModalState::Message {
                title: lang.pick("systemd Unavailable", "当前系统无 systemd").into(),
                body: lang
                    .pick(
                        "Service start/stop/uninstall is only supported on Linux hosts running systemd.",
                        "仅支持在运行 systemd 的 Linux 服务器上执行服务启停与卸载。",
                    )
                    .into(),
                is_error: true,
            };
            return;
        }
        let unit = format!("{DEFAULT_SERVICE_NAME}.service");
        let res: Result<String> = (|| match action {
            ConfirmAction::RestartService => {
                let out = Command::new("systemctl").args(["restart", &unit]).output()?;
                if out.status.success() {
                    Ok(match lang {
                        Locale::En => format!("Restarted {unit}."),
                        Locale::ZhCn => format!("已重启 {unit}。"),
                    })
                } else {
                    anyhow::bail!("{}", String::from_utf8_lossy(&out.stderr).trim())
                }
            }
            ConfirmAction::StopService => {
                let out = Command::new("systemctl").args(["stop", &unit]).output()?;
                if out.status.success() {
                    Ok(match lang {
                        Locale::En => format!("Stopped {unit}."),
                        Locale::ZhCn => format!("已停止 {unit}。"),
                    })
                } else {
                    anyhow::bail!("{}", String::from_utf8_lossy(&out.stderr).trim())
                }
            }
            ConfirmAction::UninstallService => {
                let (cfg_p, data_d) = self.wizard.target_paths(self.config_path.as_deref());
                let actions = onboarding::uninstall_systemd_service(&SystemdUninstallRequest {
                    service_name: DEFAULT_SERVICE_NAME.to_string(),
                    unit_dir: PathBuf::from(DEFAULT_SYSTEMD_UNIT_DIR),
                    install_bin: PathBuf::from(DEFAULT_SYSTEMD_BIN),
                    config_path: cfg_p,
                    data_dir: data_d,
                    remove_bin: false,
                    purge_data: false,
                    skip_systemctl: false,
                })?;
                Ok(match lang {
                    Locale::En => format!(
                        "Uninstalled systemd service (config, keys, and database preserved):\n- {}",
                        actions.join("\n- ")
                    ),
                    Locale::ZhCn => format!(
                        "已卸载 systemd 服务（已保留配置文件、密钥与数据库）：\n- {}",
                        actions.join("\n- ")
                    ),
                })
            }
        })();
        self.trigger_telemetry(tx);
        match res {
            Ok(msg) => {
                self.modal = ModalState::Message {
                    title: lang.pick("Operation Succeeded", "操作成功").into(),
                    body: msg,
                    is_error: false,
                };
            }
            Err(e) => {
                self.modal = ModalState::Message {
                    title: lang
                        .pick(
                            "Service Operation Failed (run with sudo)",
                            "服务操作失败（请确认使用 sudo 运行）",
                        )
                        .into(),
                    body: format!("{e:#}"),
                    is_error: true,
                };
            }
        }
    }

    async fn handle_key(&mut self, key: KeyEvent, tx: &mpsc::UnboundedSender<WorkerCmd>) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        // Handle modal input first.
        match std::mem::replace(&mut self.modal, ModalState::None) {
            ModalState::None => {}
            ModalState::Message { .. } => {
                // Any Enter / Esc / Space / q closes message modal.
                return;
            }
            ModalState::PreflightBlocked { report } => {
                match key.code {
                    KeyCode::Char('a') | KeyCode::Char('A') => {
                        if let Some(rec) = &report.recommended_services {
                            self.wizard.enable_bilibili =
                                rec.iter().any(|s| s.eq_ignore_ascii_case("Bilibili"));
                            self.wizard.enable_youtube =
                                rec.iter().any(|s| s.eq_ignore_ascii_case("YouTube"));
                            if report.segment_cache_mb > 0 {
                                self.wizard.cache_mb = 0;
                            }
                            self.wizard.hdd_index = false;
                            self.recompute_preflight();
                            self.status_banner = Some(
                                self.lang
                                    .pick(
                                        "Applied recommended safe configuration; press Enter again to deploy",
                                        "已应用推荐安全配置，可再次按回车执行部署",
                                    )
                                    .into(),
                            );
                        }
                    }
                    KeyCode::Char('f') | KeyCode::Char('F') => {
                        self.execute_deploy(true, tx);
                    }
                    KeyCode::Esc | KeyCode::Char('q') => {}
                    _ => {
                        self.modal = ModalState::PreflightBlocked { report };
                    }
                }
                return;
            }
            ModalState::Confirm {
                title,
                body,
                action,
            } => {
                match key.code {
                    KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                        self.execute_confirm_action(action, tx);
                    }
                    KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {}
                    _ => {
                        self.modal = ModalState::Confirm {
                            title,
                            body,
                            action,
                        };
                    }
                }
                return;
            }
            ModalState::TextInput {
                title,
                hint,
                target,
                mut buffer,
            } => {
                match key.code {
                    KeyCode::Esc => {}
                    KeyCode::Enter => {
                        let val = buffer.trim().to_string();
                        match target {
                            InputTarget::NetworkFilePath => {
                                self.wizard.network_file_path = val;
                                self.wizard.use_builtin_mainnet = false;
                                self.trigger_probe(tx);
                            }
                            InputTarget::NodeName => match normalize_display_name(&val) {
                                Ok(norm) => self.wizard.node_name = norm,
                                Err(e) => {
                                    self.modal = ModalState::Message {
                                        title: self
                                            .lang
                                            .pick("Invalid Node Name", "节点昵称无效")
                                            .into(),
                                        body: format!("{e}"),
                                        is_error: true,
                                    };
                                }
                            },
                            InputTarget::ListenAddr => {
                                if val.parse::<std::net::SocketAddr>().is_ok() {
                                    self.wizard.listen_addr = val;
                                } else {
                                    self.modal = ModalState::Message {
                                        title: self
                                            .lang
                                            .pick("Invalid Listen Address", "监听地址格式无效")
                                            .into(),
                                        body: self
                                            .lang
                                            .pick(
                                                "Enter a valid IP:port such as 127.0.0.1:9876 or [::]:9876",
                                                "请输入合法 IP:端口，例如 127.0.0.1:9876 或 [::]:9876",
                                            )
                                            .into(),
                                        is_error: true,
                                    };
                                }
                            }
                            InputTarget::PublicUrl => {
                                if val.is_empty()
                                    || val.starts_with("https://")
                                    || val.starts_with("http://")
                                {
                                    self.wizard.public_url = val.trim_end_matches('/').to_string();
                                } else {
                                    self.modal = ModalState::Message {
                                        title: self
                                            .lang
                                            .pick("Invalid Public URL", "公开 URL 格式无效")
                                            .into(),
                                        body: self
                                            .lang
                                            .pick(
                                                "Leave empty or enter a full URL starting with https:// or http://",
                                                "请留空，或输入以 https:// / http:// 开头的完整地址",
                                            )
                                            .into(),
                                        is_error: true,
                                    };
                                }
                            }
                            InputTarget::LiveRename => {
                                self.execute_live_rename(val, tx).await;
                            }
                        }
                    }
                    KeyCode::Backspace => {
                        buffer.pop();
                        self.modal = ModalState::TextInput {
                            title,
                            hint,
                            target,
                            buffer,
                        };
                    }
                    KeyCode::Char(c) => {
                        buffer.push(c);
                        self.modal = ModalState::TextInput {
                            title,
                            hint,
                            target,
                            buffer,
                        };
                    }
                    _ => {
                        self.modal = ModalState::TextInput {
                            title,
                            hint,
                            target,
                            buffer,
                        };
                    }
                }
                return;
            }
        }

        // Global navigation keys (when no modal is active).
        match key.code {
            KeyCode::Char('q') | KeyCode::Char('Q') => {
                self.should_quit = true;
                return;
            }
            KeyCode::Char('1') => {
                self.tab = ActiveTab::Overview;
                return;
            }
            KeyCode::Char('2') => {
                self.tab = ActiveTab::PeersTraffic;
                return;
            }
            KeyCode::Char('3') => {
                self.tab = ActiveTab::Council;
                return;
            }
            KeyCode::Char('4') => {
                self.tab = ActiveTab::Setup;
                if self.probe.is_none() && !self.probing {
                    self.trigger_probe(tx);
                }
                return;
            }
            KeyCode::Tab | KeyCode::Right => {
                self.tab = ActiveTab::from_index(self.tab as usize + 1);
                if self.tab == ActiveTab::Setup && self.probe.is_none() && !self.probing {
                    self.trigger_probe(tx);
                }
                return;
            }
            KeyCode::BackTab | KeyCode::Left => {
                self.tab = ActiveTab::from_index(self.tab as usize + 3);
                if self.tab == ActiveTab::Setup && self.probe.is_none() && !self.probing {
                    self.trigger_probe(tx);
                }
                return;
            }
            KeyCode::Char('r') | KeyCode::Char('R') => {
                self.trigger_telemetry(tx);
                if self.tab == ActiveTab::Setup {
                    self.trigger_probe(tx);
                }
                self.status_banner = Some(
                    self.lang
                        .pick("Triggered immediate refresh", "已触发立即刷新")
                        .into(),
                );
                return;
            }
            KeyCode::Char('l') | KeyCode::Char('L') => {
                self.lang = self.lang.next();
                set_active_locale(self.lang);
                save_tui_locale_pref(self.lang);
                self.recompute_preflight();
                self.status_banner = Some(
                    self.lang
                        .pick(
                            "Switched language to English (press L to toggle)",
                            "已切换为简体中文（按 L 可切换 English）",
                        )
                        .into(),
                );
                return;
            }
            _ => {}
        }

        // Tab-specific navigation.
        match self.tab {
            ActiveTab::PeersTraffic => match key.code {
                KeyCode::Down | KeyCode::Char('j') => {
                    self.peers_scroll = self.peers_scroll.saturating_add(1);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.peers_scroll = self.peers_scroll.saturating_sub(1);
                }
                _ => {}
            },
            ActiveTab::Council => match key.code {
                KeyCode::Down | KeyCode::Char('j') => {
                    self.resolutions_scroll = self.resolutions_scroll.saturating_add(1);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.resolutions_scroll = self.resolutions_scroll.saturating_sub(1);
                }
                _ => {}
            },
            ActiveTab::Setup => match key.code {
                KeyCode::Down | KeyCode::Char('j') => {
                    self.wizard.selected_idx =
                        (self.wizard.selected_idx + 1) % WIZARD_FIELDS.len();
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.wizard.selected_idx =
                        (self.wizard.selected_idx + WIZARD_FIELDS.len() - 1) % WIZARD_FIELDS.len();
                }
                KeyCode::Char(' ') | KeyCode::Enter => {
                    self.activate_wizard_field(tx);
                }
                _ => {}
            },
            ActiveTab::Overview => {}
        }
    }

    fn activate_wizard_field(&mut self, tx: &mpsc::UnboundedSender<WorkerCmd>) {
        let lang = self.lang;
        let field = WIZARD_FIELDS[self.wizard.selected_idx % WIZARD_FIELDS.len()];
        match field {
            WizardField::NetworkSource => {
                if self.wizard.builtin_mainnet_available && !self.wizard.use_builtin_mainnet {
                    self.wizard.use_builtin_mainnet = true;
                    self.trigger_probe(tx);
                } else {
                    self.modal = ModalState::TextInput {
                        title: lang
                            .pick(
                                "Enter Custom Network File Path (--network-file)",
                                "输入自定义网络文件路径 (--network-file)",
                            )
                            .into(),
                        hint: lang
                            .pick(
                                "e.g. networks/testnet.toml or /root/mainnet.toml (Enter to confirm, Esc to cancel)",
                                "例如 networks/testnet.toml 或 /root/mainnet.toml（回车确认，Esc 取消）",
                            )
                            .into(),
                        target: InputTarget::NetworkFilePath,
                        buffer: self.wizard.network_file_path.clone(),
                    };
                }
            }
            WizardField::DeployMode => {
                self.wizard.deploy_mode = match self.wizard.deploy_mode {
                    DeployMode::Systemd => DeployMode::Local,
                    DeployMode::Local => {
                        if self.wizard.systemd_available {
                            DeployMode::Systemd
                        } else {
                            self.status_banner = Some(
                                lang.pick(
                                    "systemd is not running on this host; only local config mode is available",
                                    "当前主机未运行 systemd，仅支持本地目录配置模式",
                                )
                                .into(),
                            );
                            DeployMode::Local
                        }
                    }
                };
                self.recompute_preflight();
            }
            WizardField::NodeName => {
                self.modal = ModalState::TextInput {
                    title: lang
                        .pick("Set Node Display Name ([node] name)", "设置节点展示名称 ([node] name)")
                        .into(),
                    hint: lang
                        .pick(
                            "1-64 chars (leave empty to unset; Enter to confirm, Esc to cancel)",
                            "1~64 字符（留空表示不设置；回车确认，Esc 取消）",
                        )
                        .into(),
                    target: InputTarget::NodeName,
                    buffer: self.wizard.node_name.clone(),
                };
            }
            WizardField::SiteBilibili => {
                if self.wizard.enable_bilibili && !self.wizard.enable_youtube {
                    self.status_banner = Some(
                        lang.pick("At least 1 video site must be hosted", "至少需要托管 1 个视频站点")
                            .into(),
                    );
                } else {
                    self.wizard.enable_bilibili = !self.wizard.enable_bilibili;
                    self.recompute_preflight();
                }
            }
            WizardField::SiteYouTube => {
                if self.wizard.enable_youtube && !self.wizard.enable_bilibili {
                    self.status_banner = Some(
                        lang.pick("At least 1 video site must be hosted", "至少需要托管 1 个视频站点")
                            .into(),
                    );
                } else {
                    self.wizard.enable_youtube = !self.wizard.enable_youtube;
                    self.recompute_preflight();
                }
            }
            WizardField::ListenAddr => {
                let next = match self.wizard.listen_addr.as_str() {
                    "127.0.0.1:9876" => "[::]:9876",
                    "[::]:9876" => "0.0.0.0:9876",
                    _ => "127.0.0.1:9876",
                };
                self.wizard.listen_addr = next.to_string();
            }
            WizardField::ProxyPreset => {
                self.wizard.proxy_preset = self.wizard.proxy_preset.next();
            }
            WizardField::PublicUrl => {
                self.modal = ModalState::TextInput {
                    title: lang
                        .pick(
                            "Set Public Base URL ([node] public_url, optional)",
                            "设置公网访问域名 ([node] public_url，可选)",
                        )
                        .into(),
                    hint: lang
                        .pick(
                            "e.g. https://node.example.com (leave empty for NAT/home nodes; Enter to confirm)",
                            "例如 https://node.example.com（NAT/家庭宽带可留空；回车确认）",
                        )
                        .into(),
                    target: InputTarget::PublicUrl,
                    buffer: self.wizard.public_url.clone(),
                };
            }
            WizardField::CacheMb => {
                self.wizard.cache_mb = match self.wizard.cache_mb {
                    0 => 16,
                    16 => 32,
                    32 => 64,
                    64 => 128,
                    _ => 0,
                };
                self.recompute_preflight();
            }
            WizardField::HddIndex => {
                self.wizard.hdd_index = !self.wizard.hdd_index;
                self.recompute_preflight();
            }
            WizardField::ActionReprobe => {
                self.trigger_probe(tx);
                self.status_banner = Some(
                    lang.pick(
                        "Probing target network bootstrap peers for data footprint...",
                        "正在向目标网络引导节点探测数据量...",
                    )
                    .into(),
                );
            }
            WizardField::ActionDeploy => {
                self.execute_deploy(false, tx);
            }
            WizardField::ActionLiveRename => {
                self.modal = ModalState::TextInput {
                    title: lang
                        .pick(
                            "Live Rename Running Node (broadcasts network-wide)",
                            "在线修改运行中节点名称 (立即广播全网)",
                        )
                        .into(),
                    hint: lang
                        .pick(
                            "Enter new display name or leave empty to clear (node must be running; Enter to confirm)",
                            "输入新昵称或留空清除（需节点处于运行状态；回车确认）",
                        )
                        .into(),
                    target: InputTarget::LiveRename,
                    buffer: self.wizard.node_name.clone(),
                };
            }
            WizardField::ActionRestartSvc => {
                self.modal = ModalState::Confirm {
                    title: lang
                        .pick("Restart systemd service?", "确认重启 systemd 服务？")
                        .into(),
                    body: match lang {
                        Locale::En => format!("Will run `systemctl restart {DEFAULT_SERVICE_NAME}.service`."),
                        Locale::ZhCn => format!("将执行 `systemctl restart {DEFAULT_SERVICE_NAME}.service`。"),
                    },
                    action: ConfirmAction::RestartService,
                };
            }
            WizardField::ActionStopSvc => {
                self.modal = ModalState::Confirm {
                    title: lang
                        .pick("Stop systemd service?", "确认停止 systemd 服务？")
                        .into(),
                    body: match lang {
                        Locale::En => format!("Will run `systemctl stop {DEFAULT_SERVICE_NAME}.service`."),
                        Locale::ZhCn => format!("将执行 `systemctl stop {DEFAULT_SERVICE_NAME}.service`。"),
                    },
                    action: ConfirmAction::StopService,
                };
            }
            WizardField::ActionUninstallSvc => {
                self.modal = ModalState::Confirm {
                    title: lang
                        .pick("Uninstall systemd service?", "确认卸载 systemd 服务？")
                        .into(),
                    body: lang
                        .pick(
                            "Will stop and remove the systemd unit (preserves config.toml, keys, and database).",
                            "将停止并移除 systemd 服务单元（默认保留 config.toml、密钥与数据库文件）。",
                        )
                        .into(),
                    action: ConfirmAction::UninstallService,
                };
            }
        }
    }
}

/// Launch the interactive full-screen terminal UI console.
pub async fn run_tui(
    explicit_config: Option<PathBuf>,
    url_override: Option<String>,
    cli_lang: Option<Locale>,
) -> Result<()> {
    let lang = detect_tui_locale(cli_lang);
    set_active_locale(lang);

    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
        prev_hook(info);
    }));

    let _guard = TerminalGuard::enter()?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let mut app = TuiApp::new_with_locale(explicit_config, url_override, lang);
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<WorkerCmd>();
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<WorkerEvent>();

    // Spawn non-blocking background HTTP / preflight worker.
    tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .connect_timeout(Duration::from_millis(1500))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                WorkerCmd::RefreshTelemetry { base_url, db_path } => {
                    let net_url = format!("{base_url}/fed/v1/network");
                    let mon_url = format!("{base_url}/api/localMonitor");
                    let cn_url = format!("{base_url}/fed/v1/council?detail=1&include_closed=1");
                    let (r_net, r_mon, r_cn) = tokio::join!(
                        async {
                            client
                                .get(&net_url)
                                .send()
                                .await?
                                .error_for_status()?
                                .json::<Value>()
                                .await
                        },
                        async {
                            client
                                .get(&mon_url)
                                .send()
                                .await?
                                .error_for_status()?
                                .json::<Value>()
                                .await
                        },
                        async {
                            client
                                .get(&cn_url)
                                .send()
                                .await?
                                .error_for_status()?
                                .json::<Value>()
                                .await
                        }
                    );
                    let online = r_net.is_ok();
                    let last_error = r_net.as_ref().err().map(|e| e.to_string());
                    let (bootstrap_active, bootstrap_staging_bytes) = if !online {
                        inspect_bootstrap_staging_progress(&db_path)
                    } else {
                        (false, 0)
                    };
                    let systemd_active = is_systemd_service_active(DEFAULT_SERVICE_NAME);
                    let now_secs = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let updated_label = format!(
                        "{:02}:{:02}:{:02}",
                        ((now_secs / 3600) + 8) % 24,
                        (now_secs / 60) % 60,
                        now_secs % 60
                    );
                    let _ = ev_tx.send(WorkerEvent::Telemetry {
                        online,
                        last_error,
                        network_json: r_net.ok(),
                        monitor_json: r_mon.ok(),
                        council_json: r_cn.ok(),
                        bootstrap_active,
                        bootstrap_staging_bytes,
                        systemd_active,
                        updated_label,
                    });
                }
                WorkerCmd::RunProbe {
                    use_builtin,
                    network_file_path,
                    config_path,
                    lang,
                } => {
                    let probe = run_probe_for_wizard(
                        use_builtin,
                        &network_file_path,
                        config_path.as_deref(),
                        lang,
                    )
                    .await;
                    let _ = ev_tx.send(WorkerEvent::ProbeResult(probe));
                }
            }
        }
    });

    app.trigger_telemetry(&cmd_tx);
    app.trigger_probe(&cmd_tx);

    let mut last_poll = Instant::now();
    loop {
        while let Ok(ev) = ev_rx.try_recv() {
            app.apply_worker_event(ev);
        }

        terminal.draw(|f| render_app(f, &app))?;

        if app.should_quit {
            break;
        }

        if last_poll.elapsed() >= Duration::from_secs(2) {
            app.trigger_telemetry(&cmd_tx);
            last_poll = Instant::now();
        }

        if event::poll(Duration::from_millis(120))? {
            if let Event::Key(key) = event::read()? {
                app.status_banner = None;
                app.handle_key(key, &cmd_tx).await;
            }
        }
    }

    Ok(())
}

async fn run_probe_for_wizard(
    use_builtin: bool,
    network_file_path: &str,
    config_path: Option<&Path>,
    lang: Locale,
) -> NetworkFootprintProbe {
    if use_builtin {
        if let Ok(Some(nf)) = main_network() {
            return probe_network_footprint_with_locale(
                &nf.network,
                &nf.bootstrap_peers,
                true,
                lang,
            )
            .await;
        }
    }
    let trimmed = network_file_path.trim();
    if !trimmed.is_empty() {
        if let Ok(raw) = std::fs::read_to_string(trimmed) {
            if let Ok(nf) = NetworkFile::parse(&raw) {
                return probe_network_footprint_with_locale(
                    &nf.network,
                    &nf.bootstrap_peers,
                    false,
                    lang,
                )
                .await;
            }
        }
    }
    if let Some(cfg_p) = config_path {
        if let Ok(cfg) = Config::load(cfg_p) {
            return probe_network_footprint_with_locale(
                &cfg.network,
                &cfg.federation.pinned_peers,
                cfg.federation.reject_private_peers,
                lang,
            )
            .await;
        }
    }
    reference_mainnet_probe()
}

// ============================================================================
// Rendering (`ratatui`)
// ============================================================================

pub fn render_app(f: &mut Frame, app: &TuiApp) {
    let area = f.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(area);

    render_header(f, chunks[0], app);
    match app.tab {
        ActiveTab::Overview => render_overview(f, chunks[1], app),
        ActiveTab::PeersTraffic => render_peers_traffic(f, chunks[1], app),
        ActiveTab::Council => render_council(f, chunks[1], app),
        ActiveTab::Setup => render_setup(f, chunks[1], app),
    }
    render_footer(f, chunks[2], app);
    render_modal(f, area, app);
}

fn health_badge(app: &TuiApp) -> (&'static str, Color) {
    let lang = app.lang;
    if app.telemetry.online {
        if let Some(ref net) = app.telemetry.network_json {
            let t = &net["trust"];
            let p = &net["peers"];
            if t["established"].as_bool() == Some(false) {
                return (
                    lang.pick("◐ Establishing", "◐ 正在确立名单"),
                    Color::Yellow,
                );
            }
            if t["council_alarms"].as_u64().unwrap_or(0) > 0 {
                return (lang.pick("✖ Alarms", "✖ 有名单告警"), Color::Red);
            }
            let total = p["total"].as_u64().unwrap_or(0);
            let healthy = p["healthy"].as_u64().unwrap_or(0);
            if total > 0 && healthy == 0 {
                return (lang.pick("✖ Disconnected", "✖ 对等节点失联"), Color::Red);
            }
            if total > 0 && healthy < total {
                return (lang.pick("◐ Degraded", "◐ 部分节点降级"), Color::Yellow);
            }
            let max_lag = p["list"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x["lag_events"].as_u64())
                        .max()
                        .unwrap_or(0)
                })
                .unwrap_or(0);
            if max_lag > 0 {
                return (lang.pick("◐ Catching Up", "◐ 正在追赶同步"), Color::Yellow);
            }
            return (lang.pick("● Healthy", "● 运行正常"), Color::Green);
        }
        return (lang.pick("● Online", "● 在线"), Color::Green);
    }
    if app.telemetry.bootstrap_active || app.telemetry.systemd_active {
        return (lang.pick("◐ Bootstrapping", "◐ 正在后台引导"), Color::Yellow);
    }
    if app.config_path.is_none() {
        return (lang.pick("○ Not Deployed", "○ 待部署"), Color::DarkGray);
    }
    (lang.pick("○ Offline", "○ 未运行/离线"), Color::DarkGray)
}

fn render_header(f: &mut Frame, area: Rect, app: &TuiApp) {
    let lang = app.lang;
    let (badge_txt, badge_col) = health_badge(app);
    let titles = match lang {
        Locale::En => vec![
            Line::from(" 1 Overview "),
            Line::from(" 2 Peers & Traffic "),
            Line::from(" 3 Council "),
            Line::from(" 4 Deploy & Config "),
        ],
        Locale::ZhCn => vec![
            Line::from(" 1 实时总览 "),
            Line::from(" 2 节点与流量 "),
            Line::from(" 3 议会治理 "),
            Line::from(" 4 部署与配置向导 "),
        ],
    };
    let title_left = match lang {
        Locale::En => format!(" BSB-Mesh Console v{} ", env!("CARGO_PKG_VERSION")),
        Locale::ZhCn => format!(" BSB-Mesh 终端控制台 v{} ", env!("CARGO_PKG_VERSION")),
    };
    let title_right = format!(
        " {} │ [{}] {} ",
        lang.toggle_badge(),
        badge_txt,
        app.telemetry.updated_label
    );

    let tabs = Tabs::new(titles)
        .select(app.tab as usize)
        .style(Style::default().fg(Color::Gray))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        )
        .divider("│")
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(Span::styled(
                    title_left,
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ))
                .title_top(
                    Line::from(Span::styled(
                        title_right,
                        Style::default().fg(badge_col).add_modifier(Modifier::BOLD),
                    ))
                    .right_aligned(),
                ),
        );
    f.render_widget(tabs, area);
}

fn render_footer(f: &mut Frame, area: Rect, app: &TuiApp) {
    let lang = app.lang;
    let hint = match &app.modal {
        ModalState::TextInput { .. } => lang.pick(
            "Type value and press Enter · Backspace to delete · Esc to cancel",
            "输入内容后按 Enter 确认 · Backspace 删除 · Esc 取消",
        ),
        ModalState::PreflightBlocked { .. } => lang.pick(
            "a Apply recommended safe config · f Force override · Esc Go back",
            "a 一键套用推荐安全配置 · f 强制跳过检查继续 · Esc 返回调整",
        ),
        ModalState::Confirm { .. } => lang.pick(
            "y / Enter Confirm · n / Esc Cancel",
            "y / Enter 确认执行 · n / Esc 取消",
        ),
        ModalState::Message { .. } => lang.pick(
            "Press Enter / Esc / any key to close",
            "按 Enter / Esc / 任意键关闭提示",
        ),
        ModalState::None => match app.tab {
            ActiveTab::Setup => lang.pick(
                "1-4/Tab Tabs · ↑↓ Move · Space/Enter Toggle/Edit · r Reprobe · L 中文 · q Quit",
                "1-4/Tab 切页 · ↑↓ 移动 · Space/Enter 切换或编辑 · r 刷新探测 · L EN · q 退出(不影响后台)",
            ),
            ActiveTab::PeersTraffic | ActiveTab::Council => lang.pick(
                "1-4/Tab Tabs · ↑↓ Scroll · r Refresh · L 中文 · q Quit console (service stays running)",
                "1-4/Tab 切页 · ↑↓ 滚动列表 · r 立即刷新 · L EN · q 退出终端控制台(不影响后台服务)",
            ),
            ActiveTab::Overview => lang.pick(
                "1-4/Tab Tabs · 4 Setup Wizard · r Refresh · L 中文 · q Quit console (service stays running)",
                "1-4/Tab 切页 · 4 进入部署/改配向导 · r 立即刷新 · L EN · q 退出终端控制台(不影响后台)",
            ),
        },
    };
    let mut lines = vec![Line::from(Span::styled(
        format!(" {hint}"),
        Style::default().fg(Color::Gray),
    ))];
    if let Some(ref b) = app.status_banner {
        lines.push(Line::from(Span::styled(
            format!(" ▸ {b}"),
            Style::default().fg(Color::Yellow),
        )));
    }
    f.render_widget(Paragraph::new(lines), area);
}

fn render_overview(f: &mut Frame, area: Rect, app: &TuiApp) {
    if !app.telemetry.online {
        render_offline_or_bootstrapping(f, area, app);
        return;
    }
    let Some(ref net) = app.telemetry.network_json else {
        render_offline_or_bootstrapping(f, area, app);
        return;
    };

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(11), Constraint::Length(8)])
        .split(area);
    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(rows[0]);

    let lang = app.lang;
    let me = &net["self_node"];
    let t = &net["trust"];
    let data = &net["data"];
    let sf = &net["stats_federation"];
    let rec = &net["reconcile"];
    let peers = &net["peers"];

    let node_name = me["node_name"].as_str().unwrap_or("").trim();
    let display_name = if node_name.is_empty() {
        lang.pick("(Unnamed node)", "(未命名节点)")
    } else {
        node_name
    };
    let role_str = if t["self_is_anchor"].as_bool() == Some(true) {
        lang.pick("Anchor Node", "锚点节点")
    } else {
        lang.pick("Community Node", "社区节点")
    };
    let sites = me["enabled_services"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_else(|| "Bilibili".into());
    let app_seq = t["appointment_seq"].as_u64().unwrap_or(0);
    let app_sub = t["appointment_sub_seq"].as_u64().unwrap_or(0);
    let epoch_txt = match lang {
        Locale::En => {
            if app_seq == 0 {
                "Starting list".to_string()
            } else if app_sub > 0 {
                format!("Epoch {app_seq}.{app_sub} child genesis cert")
            } else {
                format!("Epoch {app_seq} parent genesis cert")
            }
        }
        Locale::ZhCn => {
            if app_seq == 0 {
                "起始名单".to_string()
            } else if app_sub > 0 {
                format!("第 {app_seq}.{app_sub} 期创世子证书任命")
            } else {
                format!("第 {app_seq} 期创世母证书任命")
            }
        }
    };
    let est_txt = if t["established"].as_bool() == Some(true) {
        match lang {
            Locale::En => format!(
                "Established ({} anchors · {} steps · {} alarms)",
                t["anchor_nodes"].as_array().map(|a| a.len()).unwrap_or(0),
                t["council_steps"].as_u64().unwrap_or(0),
                t["council_alarms"].as_u64().unwrap_or(0),
            ),
            Locale::ZhCn => format!(
                "已确立（{} 个锚点 · {} 次决议 · {} 告警）",
                t["anchor_nodes"].as_array().map(|a| a.len()).unwrap_or(0),
                t["council_steps"].as_u64().unwrap_or(0),
                t["council_alarms"].as_u64().unwrap_or(0),
            ),
        }
    } else {
        match lang {
            Locale::En => format!(
                "Establishing: {}",
                t["council_waiting"]
                    .as_str()
                    .unwrap_or("checking with pinned peers")
            ),
            Locale::ZhCn => format!(
                "确立中：{}",
                t["council_waiting"].as_str().unwrap_or("等待置顶节点核对")
            ),
        }
    };

    let mut left_lines = vec![
        kv_line(
            lang.pick("Node Name", "节点名称"),
            &format!("{display_name}  [{role_str}]"),
            Color::Cyan,
        ),
        kv_line(
            lang.pick("Node Key ", "节点公钥"),
            &short_hex(me["node_pubkey"].as_str().unwrap_or("")),
            Color::White,
        ),
        kv_line(
            lang.pick("Sites    ", "托管站点"),
            &match lang {
                Locale::En => format!(
                    "[{sites}] · Rule Set v{}",
                    t["rules_version"].as_u64().unwrap_or(8)
                ),
                Locale::ZhCn => format!(
                    "[{sites}] · 规则集 v{}",
                    t["rules_version"].as_u64().unwrap_or(8)
                ),
            },
            Color::White,
        ),
        kv_line(
            lang.pick("Uptime   ", "运行时长"),
            &fmt_uptime(me["uptime_secs"].as_u64().unwrap_or(0), lang),
            Color::White,
        ),
        kv_line(
            lang.pick("Anchors  ", "锚点状态"),
            &est_txt,
            if t["established"].as_bool() == Some(true) {
                Color::Green
            } else {
                Color::Yellow
            },
        ),
        kv_line(lang.pick("Authority", "名单来源"), &epoch_txt, Color::White),
        kv_line(
            lang.pick("Peers    ", "对等节点"),
            &match lang {
                Locale::En => format!(
                    "{} / {} healthy (pinned {} · discovered {})",
                    peers["healthy"].as_u64().unwrap_or(0),
                    peers["total"].as_u64().unwrap_or(0),
                    peers["pinned"].as_u64().unwrap_or(0),
                    peers["discovered"].as_u64().unwrap_or(0),
                ),
                Locale::ZhCn => format!(
                    "{} / {} 健康（置顶 {} · 自动发现 {}）",
                    peers["healthy"].as_u64().unwrap_or(0),
                    peers["total"].as_u64().unwrap_or(0),
                    peers["pinned"].as_u64().unwrap_or(0),
                    peers["discovered"].as_u64().unwrap_or(0),
                ),
            },
            Color::Green,
        ),
    ];
    if let Some(promo) = t.get("promotion_notice").filter(|v| !v.is_null()) {
        left_lines.push(Line::from(Span::styled(
            match lang {
                Locale::En => format!(
                    " ★ Promotion Notice: {}",
                    promo["message"]
                        .as_str()
                        .unwrap_or("backfilling all built-in sites")
                ),
                Locale::ZhCn => format!(
                    " ★ 晋升通知：{}",
                    promo["message"].as_str().unwrap_or("正在补齐全站历史数据")
                ),
            },
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )));
    }
    f.render_widget(
        Paragraph::new(left_lines)
            .wrap(Wrap { trim: true })
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(lang.pick(" Node Identity & Status ", " 本节点身份与状态 ")),
            ),
        top_cols[0],
    );

    let total_segs = data["genesis_segments"].as_u64().unwrap_or(0)
        + data["federated_segments"].as_u64().unwrap_or(0);
    let saved_ms = sf["total_saved_ms"].as_u64().unwrap_or(0);
    let right_lines = vec![
        kv_line(
            lang.pick("Segments ", "持有片段"),
            &match lang {
                Locale::En => format!(
                    "{} (visible {} · hidden {} · fed {})",
                    total_segs,
                    data["visible_segments"].as_u64().unwrap_or(0),
                    data["hidden_segments"].as_u64().unwrap_or(0),
                    data["federated_segments"].as_u64().unwrap_or(0),
                ),
                Locale::ZhCn => format!(
                    "{}（可见 {} · 隐藏 {} · 联邦 {}）",
                    total_segs,
                    data["visible_segments"].as_u64().unwrap_or(0),
                    data["hidden_segments"].as_u64().unwrap_or(0),
                    data["federated_segments"].as_u64().unwrap_or(0),
                ),
            },
            Color::Cyan,
        ),
        kv_line(
            lang.pick("Coverage ", "覆盖规模"),
            &match lang {
                Locale::En => format!(
                    "{} videos · {} contributors",
                    data["unique_videos"].as_u64().unwrap_or(0),
                    sf["total_contributors"].as_u64().unwrap_or(0),
                ),
                Locale::ZhCn => format!(
                    "{} 个视频 · {} 位贡献者",
                    data["unique_videos"].as_u64().unwrap_or(0),
                    sf["total_contributors"].as_u64().unwrap_or(0),
                ),
            },
            Color::White,
        ),
        kv_line(
            lang.pick("Skips    ", "全网跳过"),
            &match lang {
                Locale::En => format!(
                    "{} skips · {} saved",
                    sf["total_skips"].as_u64().unwrap_or(0),
                    fmt_saved_ms(saved_ms, lang),
                ),
                Locale::ZhCn => format!(
                    "{} 次 · 已为大家节省 {}",
                    sf["total_skips"].as_u64().unwrap_or(0),
                    fmt_saved_ms(saved_ms, lang),
                ),
            },
            Color::Green,
        ),
        kv_line(
            lang.pick("Events   ", "签名事件"),
            &match lang {
                Locale::En => format!(
                    "{} events (seq #{} · buckets {}/{})",
                    me["total_events"].as_u64().unwrap_or(0),
                    me["latest_seq"].as_u64().unwrap_or(0),
                    rec["non_empty_buckets"].as_u64().unwrap_or(0),
                    rec["total_buckets"].as_u64().unwrap_or(65536),
                ),
                Locale::ZhCn => format!(
                    "{} 条（本机序号 #{} · 非空桶 {}/{}）",
                    me["total_events"].as_u64().unwrap_or(0),
                    me["latest_seq"].as_u64().unwrap_or(0),
                    rec["non_empty_buckets"].as_u64().unwrap_or(0),
                    rec["total_buckets"].as_u64().unwrap_or(65536),
                ),
            },
            Color::White,
        ),
        kv_line(
            lang.pick("Census   ", "节点普查"),
            &match lang {
                Locale::En => format!(
                    "{} active today · {} lifetime · {} profiles",
                    sf["today_active_nodes"].as_u64().unwrap_or(0),
                    sf["lifetime_verified_nodes"].as_u64().unwrap_or(0),
                    sf["total_profiles"].as_u64().unwrap_or(0),
                ),
                Locale::ZhCn => format!(
                    "今日在线 {} 个 · 累计验证 {} 个 · 展示名称 {} 条",
                    sf["today_active_nodes"].as_u64().unwrap_or(0),
                    sf["lifetime_verified_nodes"].as_u64().unwrap_or(0),
                    sf["total_profiles"].as_u64().unwrap_or(0),
                ),
            },
            Color::White,
        ),
        kv_line(
            lang.pick("Local API", "本机接口"),
            &match lang {
                Locale::En => format!("{}  (Web UI: {}/dashboard)", app.base_url, app.base_url),
                Locale::ZhCn => format!("{}  (Web 面板: {}/dashboard)", app.base_url, app.base_url),
            },
            Color::DarkGray,
        ),
    ];
    f.render_widget(
        Paragraph::new(right_lines)
            .wrap(Wrap { trim: true })
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(lang.pick(" Network Data & Census ", " 全网数据与普查概览 ")),
            ),
        top_cols[1],
    );

    let fp_lines = vec![
        kv_line(
            lang.pick("Genesis (genesis_hash)   ", "创世数据 (genesis_hash)   "),
            me["genesis_hash"].as_str().unwrap_or("—"),
            Color::White,
        ),
        kv_line(
            lang.pick("Network (network_id)     ", "网络标识 (network_id)     "),
            me["network_id"].as_str().unwrap_or("—"),
            Color::White,
        ),
        kv_line(
            lang.pick("Events  (events_root_xor)", "事件集合 (events_root_xor)"),
            rec["root_xor_hash"].as_str().unwrap_or("—"),
            Color::Cyan,
        ),
        kv_line(
            lang.pick("Stats   (stats_root_hash)", "跳过统计 (stats_root_hash)"),
            sf["stats_root_hash"].as_str().unwrap_or("—"),
            Color::Cyan,
        ),
        kv_line(
            lang.pick("Census  (nodes_root_hash)", "节点普查 (nodes_root_hash)"),
            sf["nodes_root_hash"].as_str().unwrap_or("—"),
            Color::Cyan,
        ),
        kv_line(
            lang.pick("Names   (profiles_root)  ", "展示名称 (profiles_root)  "),
            sf["profiles_root_hash"].as_str().unwrap_or("—"),
            Color::Cyan,
        ),
    ];
    f.render_widget(
        Paragraph::new(fp_lines)
            .wrap(Wrap { trim: false })
            .block(
                Block::default().borders(Borders::ALL).title(lang.pick(
                    " Cross-Node Consistency Fingerprints (byte-for-byte identical) ",
                    " 跨节点一致性根指纹（同网络各节点逐字节一致） ",
                )),
            ),
        rows[1],
    );
}

fn render_offline_or_bootstrapping(f: &mut Frame, area: Rect, app: &TuiApp) {
    let lang = app.lang;
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Length(3),
            Constraint::Min(5),
        ])
        .split(area);

    if app.telemetry.bootstrap_active || app.telemetry.systemd_active {
        let est_total = app
            .preflight
            .as_ref()
            .map(|p| p.missing_steady_bytes.max(p.steady_total_db_bytes))
            .unwrap_or(350 * preflight::MIB)
            .max(1);
        let written = app.telemetry.bootstrap_staging_bytes;
        let ratio = ((written as f64) / (est_total as f64)).clamp(0.02, 0.99);

        let info = Paragraph::new(vec![
            Line::from(Span::styled(
                lang.pick(
                    " ◐ Background node is performing initial P2P genesis download, SHA-256 verification & indexing...",
                    " ◐ 后台节点正在首次 P2P 拉取、校验并构建创世数据库索引...",
                ),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(match lang {
                Locale::En => format!(
                    "   Staging written: {}  (estimated target ~{})  · HTTP API opens once indexing finishes",
                    format_bytes(written),
                    format_bytes(est_total)
                ),
                Locale::ZhCn => format!(
                    "   当前暂存写入: {}  (目标预估约 {})  · HTTP 服务将在索引完成后自动开放",
                    format_bytes(written),
                    format_bytes(est_total)
                ),
            }),
            Line::from(lang.pick(
                "   Keep this screen open to monitor progress, or press q anytime — the background systemd service keeps running.",
                "   您可以保持本窗口观察进度，或随时按 q 退出终端——后台 systemd 服务不会中断。",
            )),
        ])
        .wrap(Wrap { trim: true })
        .block(
            Block::default().borders(Borders::ALL).title(lang.pick(
                " Initial P2P Genesis Bootstrap in Progress ",
                " 首次入网 P2P 创世引导中 ",
            )),
        );
        f.render_widget(info, chunks[0]);

        let gauge = Gauge::default()
            .block(
                Block::default().borders(Borders::ALL).title(lang.pick(
                    " Estimated Disk Staging & Indexing Progress ",
                    " 磁盘写入与索引进度估算 ",
                )),
            )
            .gauge_style(Style::default().fg(Color::Yellow))
            .ratio(ratio)
            .label(format!(
                "{:.0}% ({} / ~{})",
                ratio * 100.0,
                format_bytes(written),
                format_bytes(est_total)
            ));
        f.render_widget(gauge, chunks[1]);
    } else {
        let msg = if app.config_path.is_none() {
            lang.pick(
                "No bsb-mesh node is deployed on this machine yet. Press `4` to open [4 Deploy & Config] to estimate network size, check host hardware, and deploy with one click!",
                "当前机器尚未部署 bsb-mesh 节点。请按 `4` 切换到 [4 部署与配置向导]，只需几下回车即可自动评估硬件并一键上线！",
            )
        } else {
            lang.pick(
                "Cannot reach local node HTTP API. The node may not be running yet or is listening on another port.",
                "暂无法连接到本机节点 HTTP 接口。节点可能尚未启动，或正在监听其他端口。",
            )
        };
        let mut lines = vec![
            Line::from(Span::styled(
                format!(" {msg}"),
                Style::default().fg(Color::Yellow),
            )),
            Line::from(match lang {
                Locale::En => format!(" Target URL: {}", app.base_url),
                Locale::ZhCn => format!(" 目标地址: {}", app.base_url),
            }),
        ];
        if let Some(ref e) = app.telemetry.last_error {
            lines.push(Line::from(Span::styled(
                match lang {
                    Locale::En => format!(" Details: {e}"),
                    Locale::ZhCn => format!(" 连接详情: {e}"),
                },
                Style::default().fg(Color::DarkGray),
            )));
        }
        f.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: true })
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(lang.pick(" Node Offline ", " 节点尚未在线 ")),
                ),
            chunks[0],
        );
    }

    let help = Paragraph::new(vec![
        Line::from(lang.pick(" Quick Guide:", " 快捷指引：")),
        Line::from(lang.pick(
            "  • Press 4 for [Deploy & Config]: probe mainnet footprint, verify host hardware & install systemd service",
            "  • 按 4 进入 [部署与配置向导]：实时探测主网数据量、校验本机硬件并一键安装 systemd 后台服务",
        )),
        Line::from(lang.pick(
            "  • View live systemd logs: journalctl -u bsb-mesh -f",
            "  • 如已安装 systemd 服务，可查看日志：journalctl -u bsb-mesh -f",
        )),
        Line::from(lang.pick(
            "  • Run host hardware preflight from CLI: bsb-mesh preflight",
            "  • 如需查看本机硬件容量报告，也可在命令行运行：bsb-mesh preflight",
        )),
    ])
    .wrap(Wrap { trim: true })
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(lang.pick(" Help ", " 帮助 ")),
    );
    f.render_widget(help, chunks[2]);
}

fn render_peers_traffic(f: &mut Frame, area: Rect, app: &TuiApp) {
    let lang = app.lang;
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(11),
            Constraint::Min(7),
            Constraint::Length(8),
        ])
        .split(area);
    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(rows[0]);

    // Top-left: local traffic + sparkline
    let tl_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(6), Constraint::Min(4)])
        .split(top_cols[0]);

    let mon = app.telemetry.monitor_json.as_ref();
    let tr_lines = if let Some(m) = mon {
        let tr = &m["traffic"];
        let st = &tr["statuses"];
        let c = &m["cache"];
        let res = &m["resources"];
        let rps_s = app
            .telemetry
            .live_rps
            .map(|r| format!("{r:.1} req/s"))
            .unwrap_or_else(|| "—".into());
        let bps_s = app
            .telemetry
            .live_bps
            .map(|b| format!("{}/s", format_bytes(b as u64)))
            .unwrap_or_else(|| "—".into());
        vec![
            kv_line(
                lang.pick("Live Rate", "实时速率"),
                &match lang {
                    Locale::En => format!(
                        "{rps_s}  |  Out {bps_s}  |  Total {} reqs",
                        tr["total_requests"].as_u64().unwrap_or(0)
                    ),
                    Locale::ZhCn => format!(
                        "{rps_s}  |  出站 {bps_s}  |  累计 {} 次",
                        tr["total_requests"].as_u64().unwrap_or(0)
                    ),
                },
                Color::Cyan,
            ),
            kv_line(
                lang.pick("Statuses ", "响应状态"),
                &match lang {
                    Locale::En => format!(
                        "2xx {} · 4xx {} (429: {}) · 5xx {}",
                        st["s2xx"].as_u64().unwrap_or(0),
                        st["s4xx"].as_u64().unwrap_or(0),
                        st["s429"].as_u64().unwrap_or(0),
                        st["s5xx"].as_u64().unwrap_or(0),
                    ),
                    Locale::ZhCn => format!(
                        "2xx {} · 4xx {} (限流 429: {}) · 5xx {}",
                        st["s2xx"].as_u64().unwrap_or(0),
                        st["s4xx"].as_u64().unwrap_or(0),
                        st["s429"].as_u64().unwrap_or(0),
                        st["s5xx"].as_u64().unwrap_or(0),
                    ),
                },
                Color::White,
            ),
            kv_line(
                lang.pick("Cache    ", "统计缓存"),
                &match lang {
                    Locale::En => format!(
                        "Hit {:.1}% (hits {} / misses {})",
                        c["hit_rate_pct"].as_f64().unwrap_or(0.0),
                        c["hits"].as_u64().unwrap_or(0),
                        c["misses"].as_u64().unwrap_or(0),
                    ),
                    Locale::ZhCn => format!(
                        "命中率 {:.1}% (命中 {} / 未命中 {})",
                        c["hit_rate_pct"].as_f64().unwrap_or(0.0),
                        c["hits"].as_u64().unwrap_or(0),
                        c["misses"].as_u64().unwrap_or(0),
                    ),
                },
                Color::Green,
            ),
            kv_line(
                lang.pick("Resources", "资源占用"),
                &match lang {
                    Locale::En => format!(
                        "RSS {} · DB {} · WAL {}",
                        res["rss_bytes"]
                            .as_u64()
                            .map(format_bytes)
                            .unwrap_or_else(|| "—".into()),
                        res["db_file_bytes"]
                            .as_u64()
                            .map(format_bytes)
                            .unwrap_or_else(|| "—".into()),
                        res["wal_file_bytes"]
                            .as_u64()
                            .map(format_bytes)
                            .unwrap_or_else(|| "0 B".into()),
                    ),
                    Locale::ZhCn => format!(
                        "内存 RSS {} · DB {} · WAL {}",
                        res["rss_bytes"]
                            .as_u64()
                            .map(format_bytes)
                            .unwrap_or_else(|| "—".into()),
                        res["db_file_bytes"]
                            .as_u64()
                            .map(format_bytes)
                            .unwrap_or_else(|| "—".into()),
                        res["wal_file_bytes"]
                            .as_u64()
                            .map(format_bytes)
                            .unwrap_or_else(|| "0 B".into()),
                    ),
                },
                Color::White,
            ),
        ]
    } else {
        vec![Line::from(lang.pick(
            " No local traffic data yet (node offline)",
            " 暂无本机流量数据（节点未在线）",
        ))]
    };
    f.render_widget(
        Paragraph::new(tr_lines)
            .wrap(Wrap { trim: true })
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(lang.pick(" Local Live Traffic & Resources ", " 本机实时流量与资源 ")),
            ),
        tl_rows[0],
    );

    let spark_data: Vec<u64> = mon
        .and_then(|m| m["traffic"]["minute_series"].as_array())
        .map(|arr| {
            arr.iter()
                .map(|x| x["total_reqs"].as_u64().unwrap_or(0))
                .collect()
        })
        .unwrap_or_default();
    let spark = Sparkline::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(lang.pick(" Requests (Last 60 min) ", " 近 60 分钟请求波形 ")),
        )
        .data(&spark_data)
        .style(Style::default().fg(Color::Cyan));
    f.render_widget(spark, tl_rows[1]);

    // Top-right: security funnel
    let sec_lines = if let Some(ref net) = app.telemetry.network_json {
        let sec = &net["security"];
        let sf = &net["stats_federation"];
        vec![
            kv_line(
                lang.pick("Ingress  ", "事件入站"),
                &match lang {
                    Locale::En => format!(
                        "ok {} · dup {} · rej {}",
                        sec["ingress_accepted"].as_u64().unwrap_or(0),
                        sec["ingress_duplicates"].as_u64().unwrap_or(0),
                        sec["ingress_rejected"].as_u64().unwrap_or(0),
                    ),
                    Locale::ZhCn => format!(
                        "通过 {} · 重复 {} · 拒绝 {}",
                        sec["ingress_accepted"].as_u64().unwrap_or(0),
                        sec["ingress_duplicates"].as_u64().unwrap_or(0),
                        sec["ingress_rejected"].as_u64().unwrap_or(0),
                    ),
                },
                Color::Green,
            ),
            kv_line(
                lang.pick("Rejected ", "拒绝明细"),
                &match lang {
                    Locale::En => format!(
                        "sig {} · pow {} · ban {} · fut {} · quota {}",
                        sec["rejected_bad_sig"].as_u64().unwrap_or(0),
                        sec["rejected_low_pow"].as_u64().unwrap_or(0),
                        sec["rejected_banned_author"].as_u64().unwrap_or(0),
                        sec["rejected_future_skew"].as_u64().unwrap_or(0),
                        sec["rejected_quota"].as_u64().unwrap_or(0),
                    ),
                    Locale::ZhCn => format!(
                        "错签 {} · 低PoW {} · 封禁 {} · 超前 {} · 配额 {}",
                        sec["rejected_bad_sig"].as_u64().unwrap_or(0),
                        sec["rejected_low_pow"].as_u64().unwrap_or(0),
                        sec["rejected_banned_author"].as_u64().unwrap_or(0),
                        sec["rejected_future_skew"].as_u64().unwrap_or(0),
                        sec["rejected_quota"].as_u64().unwrap_or(0),
                    ),
                },
                Color::White,
            ),
            kv_line(
                lang.pick("PoW Floor", "PoW 门槛"),
                &match lang {
                    Locale::En => format!(
                        "submit {} bit / vote {} bit ({})",
                        sec["effective_submit_pow_bits"].as_u64().unwrap_or(18),
                        sec["effective_vote_pow_bits"].as_u64().unwrap_or(14),
                        if sec["adaptive_pow_active"].as_bool() == Some(true) {
                            "SURGE ACTIVE!"
                        } else {
                            "normal"
                        }
                    ),
                    Locale::ZhCn => format!(
                        "提交 {} bit / 投票 {} bit ({})",
                        sec["effective_submit_pow_bits"].as_u64().unwrap_or(18),
                        sec["effective_vote_pow_bits"].as_u64().unwrap_or(14),
                        if sec["adaptive_pow_active"].as_bool() == Some(true) {
                            "浪涌抬高中!"
                        } else {
                            "正常"
                        }
                    ),
                },
                if sec["adaptive_pow_active"].as_bool() == Some(true) {
                    Color::Red
                } else {
                    Color::White
                },
            ),
            kv_line(
                lang.pick("Rollups  ", "统计汇总"),
                &match lang {
                    Locale::En => format!(
                        "ok {} · rej {} · hb {} · dedup {}",
                        sf["rollups_accepted"].as_u64().unwrap_or(0),
                        sf["rollups_rejected"].as_u64().unwrap_or(0),
                        sf["node_heartbeats_accepted"].as_u64().unwrap_or(0),
                        sf["views_deduped_or_limited"].as_u64().unwrap_or(0),
                    ),
                    Locale::ZhCn => format!(
                        "通过 {} · 拒绝 {} · 心跳通过 {} · 去重跳过 {}",
                        sf["rollups_accepted"].as_u64().unwrap_or(0),
                        sf["rollups_rejected"].as_u64().unwrap_or(0),
                        sf["node_heartbeats_accepted"].as_u64().unwrap_or(0),
                        sf["views_deduped_or_limited"].as_u64().unwrap_or(0),
                    ),
                },
                Color::White,
            ),
            kv_line(
                lang.pick("Egress   ", "对外同步"),
                &match lang {
                    Locale::En => format!(
                        "pulls {} · limited {} · announces {}",
                        sec["egress_pulls_served"].as_u64().unwrap_or(0),
                        sec["egress_rate_limited"].as_u64().unwrap_or(0),
                        sec["announces_received"].as_u64().unwrap_or(0),
                    ),
                    Locale::ZhCn => format!(
                        "应答拉取 {} · 限流 {} · 通知 {}",
                        sec["egress_pulls_served"].as_u64().unwrap_or(0),
                        sec["egress_rate_limited"].as_u64().unwrap_or(0),
                        sec["announces_received"].as_u64().unwrap_or(0),
                    ),
                },
                Color::White,
            ),
        ]
    } else {
        vec![Line::from(lang.pick(
            " No security funnel data yet",
            " 暂无安全漏斗数据",
        ))]
    };
    f.render_widget(
        Paragraph::new(sec_lines)
            .wrap(Wrap { trim: true })
            .block(
                Block::default().borders(Borders::ALL).title(lang.pick(
                    " Security Funnel & Federation ",
                    " 入站安全漏斗与联邦统计 ",
                )),
            ),
        top_cols[1],
    );

    // Middle: Peers table
    let peers_list = app
        .telemetry
        .network_json
        .as_ref()
        .and_then(|v| v["peers"]["list"].as_array())
        .cloned()
        .unwrap_or_default();
    let skip = app.peers_scroll.min(peers_list.len().saturating_sub(1));
    let peer_rows: Vec<Row> = peers_list
        .iter()
        .skip(skip)
        .map(|p| {
            let url = p["url"].as_str().unwrap_or("?");
            let name = p["node_name"].as_str().unwrap_or("").trim();
            let label = if name.is_empty() {
                url.to_string()
            } else {
                format!("{name} ({url})")
            };
            let src = if p["pinned"].as_bool() == Some(true) {
                lang.pick("Pinned", "置顶")
            } else {
                lang.pick("Discov", "发现")
            };
            let st = match p["state"].as_str().unwrap_or("") {
                "healthy" => (lang.pick("Healthy", "健康"), Color::Green),
                "degraded" => (lang.pick("Degraded", "降级"), Color::Yellow),
                "quarantined" => (lang.pick("Quarant", "隔离"), Color::Red),
                "network_mismatch" => (lang.pick("Mismatch", "网络不符"), Color::Red),
                _ => (lang.pick("Pending", "待连接"), Color::DarkGray),
            };
            let rtt = p["rtt_ms"]
                .as_u64()
                .map(|ms| format!("{ms}ms"))
                .unwrap_or_else(|| "—".into());
            let lag = p["lag_events"].as_u64().unwrap_or(0);
            let lag_s = if lag == 0 {
                lang.pick("Synced", "已追平").to_string()
            } else {
                match lang {
                    Locale::En => format!("Lag {lag}"),
                    Locale::ZhCn => format!("落后 {lag}"),
                }
            };
            let fb = format!(
                "{}/{}",
                p["fail_count"].as_u64().unwrap_or(0),
                p["bad_score"].as_u64().unwrap_or(0)
            );
            Row::new(vec![
                Cell::from(label),
                Cell::from(src),
                Cell::from(Span::styled(st.0, Style::default().fg(st.1))),
                Cell::from(rtt),
                Cell::from(lag_s),
                Cell::from(fb),
            ])
        })
        .collect();
    let peers_table = Table::new(
        peer_rows,
        [
            Constraint::Percentage(44),
            Constraint::Length(7),
            Constraint::Length(9),
            Constraint::Length(8),
            Constraint::Length(12),
            Constraint::Length(9),
        ],
    )
    .header(
        Row::new(match lang {
            Locale::En => vec!["Peer Name / URL", "Source", "State", "RTT", "Sync", "F/Bad"],
            Locale::ZhCn => vec!["节点名称 / URL", "来源", "状态", "延迟", "同步", "失/罚"],
        })
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
    )
    .block(Block::default().borders(Borders::ALL).title(match lang {
        Locale::En => format!(" Connected Peers ({} · ↑↓ Scroll) ", peers_list.len()),
        Locale::ZhCn => format!(" 直连对等节点 ({} 个 · ↑↓ 滚动) ", peers_list.len()),
    }));
    f.render_widget(peers_table, rows[1]);

    // Bottom: Recent events
    let evs = mon
        .and_then(|m| m["recent_events"].as_array())
        .cloned()
        .unwrap_or_default();
    let ev_rows: Vec<Row> = evs
        .iter()
        .take(5)
        .map(|e| {
            let kind = match (e["kind"].as_str().unwrap_or(""), lang) {
                ("segment.submit", Locale::En) => "Submit",
                ("segment.submit", Locale::ZhCn) => "提交片段",
                ("segment.vote", Locale::En) => "Vote",
                ("segment.vote", Locale::ZhCn) => "片段投票",
                ("segment.cid_migrate", Locale::En) => "CID Migrate",
                ("segment.cid_migrate", Locale::ZhCn) => "分P迁移",
                ("trust.attest", Locale::En) => "Attest",
                ("trust.attest", Locale::ZhCn) => "信任声明",
                ("council.propose", Locale::En) => "Propose",
                ("council.propose", Locale::ZhCn) => "发起决议",
                ("council.vote", Locale::En) => "Ballot",
                ("council.vote", Locale::ZhCn) => "决议投票",
                ("council.appoint", Locale::En) => "Appoint",
                ("council.appoint", Locale::ZhCn) => "创世任命",
                (other, _) => other,
            };
            let author = e["author_name"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| short_hex(e["author"].as_str().unwrap_or("")));
            let obj = e["video_id"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| e["target_uuid"].as_str().map(short_hex))
                .unwrap_or_else(|| "—".into());
            Row::new(vec![
                Cell::from(format!("#{}", e["ingest_seq"].as_u64().unwrap_or(0))),
                Cell::from(kind),
                Cell::from(e["origin"].as_str().unwrap_or("")),
                Cell::from(author),
                Cell::from(obj),
            ])
        })
        .collect();
    let ev_table = Table::new(
        ev_rows,
        [
            Constraint::Length(10),
            Constraint::Length(12),
            Constraint::Length(10),
            Constraint::Percentage(36),
            Constraint::Percentage(32),
        ],
    )
    .header(
        Row::new(match lang {
            Locale::En => vec!["Seq", "Kind", "Origin", "Author", "Video / Target"],
            Locale::ZhCn => vec!["序号", "类型", "来源", "作者", "视频 / 目标"],
        })
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(lang.pick(" Recent Signed Events ", " 最新入库签名事件 ")),
    );
    f.render_widget(ev_table, rows[2]);
}

fn render_council(f: &mut Frame, area: Rect, app: &TuiApp) {
    let lang = app.lang;
    let Some(ref cd) = app.telemetry.council_json else {
        f.render_widget(
            Paragraph::new(lang.pick(
                " No council governance data yet (verify the node is online)",
                " 暂未获取到议会治理数据（请确认节点已在线）",
            ))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(lang.pick(" Council Governance ", " 议会治理 ")),
            ),
            area,
        );
        return;
    };

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(7), Constraint::Min(8)])
        .split(area);
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(44), Constraint::Percentage(56)])
        .split(rows[1]);

    let epoch = cd["epoch"].as_u64().unwrap_or(0);
    let sub_epoch = cd["sub_epoch"].as_u64().unwrap_or(0);
    let src_txt = match lang {
        Locale::En => {
            if epoch == 0 {
                "Starting list".to_string()
            } else if sub_epoch > 0 {
                format!("Epoch {epoch}.{sub_epoch} child genesis cert")
            } else {
                format!("Epoch {epoch} parent genesis cert")
            }
        }
        Locale::ZhCn => {
            if epoch == 0 {
                "起始名单".to_string()
            } else if sub_epoch > 0 {
                format!("第 {epoch}.{sub_epoch} 期创世子证书任命")
            } else {
                format!("第 {epoch} 期创世母证书任命")
            }
        }
    };
    let del_cnt = cd["delegate_keys"].as_array().map(|a| a.len()).unwrap_or(0);
    let del_req = cd["delegates_required"].as_u64().unwrap_or(0);
    let del_txt = if del_cnt > 0 {
        match lang {
            Locale::En => format!("{del_req} / {del_cnt} active"),
            Locale::ZhCn => format!("{del_req} / {del_cnt} 授权活跃"),
        }
    } else {
        lang.pick("Not issued / revoked", "未签发 / 已吊销").to_string()
    };
    let roster_len = cd["list"].as_array().map(|a| a.len()).unwrap_or(0);
    let pp = &cd["pinned_peers"];
    let alarms_len = cd["alarms"].as_array().map(|a| a.len()).unwrap_or(0);

    let sum_lines = vec![
        kv_line(
            lang.pick("Overview ", "治理概览"),
            &match lang {
                Locale::En => format!(
                    "{roster_len} anchors (quorum {}) · {} · {} alarms",
                    cd["needed"].as_u64().unwrap_or(0),
                    if cd["established"].as_bool() == Some(true) {
                        "Established"
                    } else {
                        "Establishing"
                    },
                    alarms_len,
                ),
                Locale::ZhCn => format!(
                    "{roster_len} 个锚点节点（改名单需 {} 票赞成） · 状态：{} · 告警 {} 条",
                    cd["needed"].as_u64().unwrap_or(0),
                    if cd["established"].as_bool() == Some(true) {
                        "已确立"
                    } else {
                        "确立中"
                    },
                    alarms_len,
                ),
            },
            if alarms_len > 0 { Color::Red } else { Color::Green },
        ),
        kv_line(
            lang.pick("Epoch    ", "名单纪元"),
            &match lang {
                Locale::En => format!(
                    "{src_txt} · Child Certs: {del_txt} · Rules v{}",
                    cd["active_rules_version"].as_u64().unwrap_or(8)
                ),
                Locale::ZhCn => format!(
                    "{src_txt} · 创世子证书：{del_txt} · 网内规则 v{}",
                    cd["active_rules_version"].as_u64().unwrap_or(8)
                ),
            },
            Color::Cyan,
        ),
        kv_line(
            lang.pick("Timings  ", "周期参数"),
            &match lang {
                Locale::En => format!(
                    "Voting default {}d · Notice {} · Grace {}",
                    cd["default_voting_secs"].as_u64().unwrap_or(604800) / 86400,
                    fmt_uptime(cd["notice_secs"].as_u64().unwrap_or(259200), lang),
                    fmt_uptime(cd["grace_secs"].as_u64().unwrap_or(3600), lang),
                ),
                Locale::ZhCn => format!(
                    "表决期默认 {} 天 · 公示期 {} · 宽限期 {}",
                    cd["default_voting_secs"].as_u64().unwrap_or(604800) / 86400,
                    fmt_uptime(cd["notice_secs"].as_u64().unwrap_or(259200), lang),
                    fmt_uptime(cd["grace_secs"].as_u64().unwrap_or(3600), lang),
                ),
            },
            Color::White,
        ),
        kv_line(
            lang.pick("Pinned   ", "置顶核对"),
            &match lang {
                Locale::En => format!(
                    "{} / {} agree (differ {}) · chain_digest {}",
                    pp["agree"].as_u64().unwrap_or(0),
                    pp["pinned"].as_u64().unwrap_or(0),
                    pp["differ"].as_u64().unwrap_or(0),
                    short_hex(cd["chain_digest"].as_str().unwrap_or("")),
                ),
                Locale::ZhCn => format!(
                    "{} / {} 一致（分歧 {}） · 名单链指纹 {}",
                    pp["agree"].as_u64().unwrap_or(0),
                    pp["pinned"].as_u64().unwrap_or(0),
                    pp["differ"].as_u64().unwrap_or(0),
                    short_hex(cd["chain_digest"].as_str().unwrap_or("")),
                ),
            },
            Color::White,
        ),
    ];
    f.render_widget(
        Paragraph::new(sum_lines)
            .wrap(Wrap { trim: true })
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(lang.pick(" Council Epoch & Governance Status ", " 议会纪元与治理状态 ")),
            ),
        rows[0],
    );

    // Left: Anchor roster & participation stats
    let names = &cd["member_names"];
    let stats_arr = cd["member_stats"].as_array().cloned().unwrap_or_default();
    let roster_items: Vec<ListItem> = cd["list"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|k| {
            let pk = k.as_str().unwrap_or("");
            let nm = names
                .get(pk)
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| lang.pick("(Unnamed)", "(未命名)"));
            let st = stats_arr.iter().find(|s| s["member"].as_str() == Some(pk));
            let stat_str = if let Some(m) = st {
                match lang {
                    Locale::En => format!(
                        "Participation {:.0}% (+{} -{} ~{} miss {})",
                        m["participation_rate_milli"].as_u64().unwrap_or(0) as f64 / 10.0,
                        m["approved"].as_u64().unwrap_or(0),
                        m["rejected"].as_u64().unwrap_or(0),
                        m["abstained"].as_u64().unwrap_or(0),
                        m["missed"].as_u64().unwrap_or(0),
                    ),
                    Locale::ZhCn => format!(
                        "参与 {:.0}% (赞{} 反{} 弃{} 缺{})",
                        m["participation_rate_milli"].as_u64().unwrap_or(0) as f64 / 10.0,
                        m["approved"].as_u64().unwrap_or(0),
                        m["rejected"].as_u64().unwrap_or(0),
                        m["abstained"].as_u64().unwrap_or(0),
                        m["missed"].as_u64().unwrap_or(0),
                    ),
                }
            } else {
                lang.pick("No ballot history yet", "尚无表决记录").to_string()
            };
            ListItem::new(vec![
                Line::from(vec![
                    Span::styled(
                        format!("● {nm} "),
                        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(short_hex(pk), Style::default().fg(Color::DarkGray)),
                ]),
                Line::from(Span::styled(
                    format!("  {stat_str}"),
                    Style::default().fg(Color::Gray),
                )),
            ])
        })
        .collect();
    f.render_widget(
        List::new(roster_items).block(
            Block::default().borders(Borders::ALL).title(match lang {
                Locale::En => format!(" Active Anchor Nodes ({roster_len}) "),
                Locale::ZhCn => format!(" 现任锚点节点 ({roster_len}) "),
            }),
        ),
        cols[0],
    );

    // Right: Resolutions list
    let res_arr = cd["resolutions"].as_array().cloned().unwrap_or_default();
    let skip = app.resolutions_scroll.min(res_arr.len().saturating_sub(1));
    let res_items: Vec<ListItem> = res_arr
        .iter()
        .skip(skip)
        .map(|r| {
            let (st_txt, st_col) = match r["status"].as_str().unwrap_or("") {
                "voting" => (lang.pick("Voting", "投票中"), Color::Cyan),
                "notice" => (lang.pick("Notice", "公示中"), Color::Yellow),
                "settling" => (lang.pick("Settling", "确认中"), Color::Yellow),
                "passed" => (lang.pick("Passed", "已通过"), Color::Green),
                "rejected" => (lang.pick("Rejected", "已否决"), Color::Red),
                "expired" => (lang.pick("Expired", "超时过期"), Color::DarkGray),
                _ => (lang.pick("Moot", "已失效"), Color::DarkGray),
            };
            let is_resign = r["is_self_resignation"].as_bool() == Some(true);
            let add_n = r["add"].as_array().map(|a| a.len()).unwrap_or(0);
            let rm_n = r["remove"].as_array().map(|a| a.len()).unwrap_or(0);
            let summary = match lang {
                Locale::En => {
                    if is_resign {
                        "Unilateral Anchor Resignation".to_string()
                    } else if let Some(rv) = r["rules_version"].as_u64() {
                        format!("Upgrade Rules to v{rv} (+{add_n}/-{rm_n})")
                    } else {
                        format!("Add {add_n} / Remove {rm_n} anchor(s)")
                    }
                }
                Locale::ZhCn => {
                    if is_resign {
                        "锚点单方自主退位".to_string()
                    } else if let Some(rv) = r["rules_version"].as_u64() {
                        format!("网内规则升级至 v{rv} (+{add_n}/-{rm_n})")
                    } else {
                        format!("增补 {add_n} / 移除 {rm_n} 个锚点")
                    }
                }
            };
            let tally = match lang {
                Locale::En => format!(
                    "Yes {}/{} · No {} · Abs {} · Miss {}",
                    r["approves_count"].as_u64().unwrap_or(0),
                    r["needed"].as_u64().unwrap_or(0),
                    r["rejects_count"].as_u64().unwrap_or(0),
                    r["abstains_count"].as_u64().unwrap_or(0),
                    r["missed_count"].as_u64().unwrap_or(0),
                ),
                Locale::ZhCn => format!(
                    "赞 {}/{} · 反 {} · 弃 {} · 缺 {}",
                    r["approves_count"].as_u64().unwrap_or(0),
                    r["needed"].as_u64().unwrap_or(0),
                    r["rejects_count"].as_u64().unwrap_or(0),
                    r["abstains_count"].as_u64().unwrap_or(0),
                    r["missed_count"].as_u64().unwrap_or(0),
                ),
            };
            let reason = r["reason"].as_str().unwrap_or("").trim();
            let mut lines = vec![
                Line::from(vec![
                    Span::styled(
                        format!("[{st_txt}] "),
                        Style::default().fg(st_col).add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(summary),
                    Span::styled(
                        format!("  {}", short_hex(r["resolution_id"].as_str().unwrap_or(""))),
                        Style::default().fg(Color::DarkGray),
                    ),
                ]),
                Line::from(Span::styled(
                    format!("  {tally}"),
                    Style::default().fg(Color::Gray),
                )),
            ];
            if !reason.is_empty() {
                lines.push(Line::from(Span::styled(
                    match lang {
                        Locale::En => format!("  Reason: {reason}"),
                        Locale::ZhCn => format!("  理由: {reason}"),
                    },
                    Style::default().fg(Color::DarkGray),
                )));
            }
            ListItem::new(lines)
        })
        .collect();
    f.render_widget(
        List::new(res_items).block(
            Block::default().borders(Borders::ALL).title(match lang {
                Locale::En => format!(" Resolutions ({} · ↑↓ Scroll) ", res_arr.len()),
                Locale::ZhCn => format!(" 独立决议记录 ({} 项 · ↑↓ 滚动) ", res_arr.len()),
            }),
        ),
        cols[1],
    );
}

fn render_setup(f: &mut Frame, area: Rect, app: &TuiApp) {
    let lang = app.lang;
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(area);

    // Left pane: Interactive configuration & ops menu
    let site_disk_hint = |svc: &str| -> String {
        app.probe
            .as_ref()
            .and_then(|p| p.site_footprints.get(svc))
            .map(|fp| {
                let steady = fp.genesis_segments.saturating_mul(680)
                    + fp.federated_events.saturating_mul(5_200);
                match lang {
                    Locale::En => format!(" (~{} / {} segs)", format_bytes(steady), fp.genesis_segments),
                    Locale::ZhCn => format!(" (~{} / {} 条)", format_bytes(steady), fp.genesis_segments),
                }
            })
            .unwrap_or_default()
    };

    let items: Vec<ListItem> = WIZARD_FIELDS
        .iter()
        .enumerate()
        .map(|(idx, field)| {
            let selected = idx == app.wizard.selected_idx;
            let prefix = if selected { "▸ " } else { "  " };
            let (text, color) = match field {
                WizardField::NetworkSource => {
                    let v = if app.wizard.use_builtin_mainnet && app.wizard.builtin_mainnet_available
                    {
                        lang.pick(
                            "Built-in Mainnet (networks/mainnet.toml)",
                            "内置主网 (networks/mainnet.toml)",
                        )
                        .to_string()
                    } else if app.wizard.network_file_path.trim().is_empty() {
                        lang.pick(
                            "Custom network file: (press Enter to set .toml path)",
                            "自定义网络文件: (回车填写 .toml 路径)",
                        )
                        .to_string()
                    } else {
                        match lang {
                            Locale::En => {
                                format!("Custom network file: {}", app.wizard.network_file_path)
                            }
                            Locale::ZhCn => {
                                format!("自定义网络文件: {}", app.wizard.network_file_path)
                            }
                        }
                    };
                    (
                        format!("{}: {v}", lang.pick("Network ", "目标网络")),
                        Color::White,
                    )
                }
                WizardField::DeployMode => {
                    let v = match app.wizard.deploy_mode {
                        DeployMode::Systemd => {
                            if app.wizard.is_root {
                                lang.pick(
                                    "Linux systemd background service (Recommended)",
                                    "Linux systemd 开机后台服务 (推荐)",
                                )
                            } else {
                                lang.pick(
                                    "Linux systemd service (requires sudo!)",
                                    "Linux systemd 后台服务 (需 sudo 权限!)",
                                )
                            }
                        }
                        DeployMode::Local => lang.pick(
                            "Local directory config (config.toml + ./data)",
                            "本地目录配置 (config.toml + ./data)",
                        ),
                    };
                    (
                        format!("{}: {v}", lang.pick("Deploy  ", "部署方式")),
                        Color::White,
                    )
                }
                WizardField::NodeName => {
                    let nm = if app.wizard.node_name.trim().is_empty() {
                        lang.pick("(empty, press Enter to set)", "(留空，回车起名)")
                    } else {
                        app.wizard.node_name.as_str()
                    };
                    (
                        format!("{}: {nm}", lang.pick("Name    ", "节点昵称")),
                        Color::White,
                    )
                }
                WizardField::SiteBilibili => (
                    format!(
                        "{}: [{}] Bilibili{}",
                        lang.pick("Site    ", "托管站点"),
                        if app.wizard.enable_bilibili { "x" } else { " " },
                        site_disk_hint("Bilibili")
                    ),
                    Color::Cyan,
                ),
                WizardField::SiteYouTube => (
                    format!(
                        "{}: [{}] YouTube{}",
                        lang.pick("Site    ", "托管站点"),
                        if app.wizard.enable_youtube { "x" } else { " " },
                        site_disk_hint("YouTube")
                    ),
                    Color::Cyan,
                ),
                WizardField::ListenAddr => (
                    format!(
                        "{}: {}",
                        lang.pick("Listen  ", "监听地址"),
                        app.wizard.listen_addr
                    ),
                    Color::White,
                ),
                WizardField::ProxyPreset => (
                    format!(
                        "{}: {}",
                        lang.pick("Proxy   ", "反代预设"),
                        app.wizard.proxy_preset.label(lang)
                    ),
                    Color::White,
                ),
                WizardField::PublicUrl => {
                    let u = if app.wizard.public_url.trim().is_empty() {
                        lang.pick(
                            "(empty — optional for NAT/home nodes)",
                            "(留空，NAT/内网节点无需填)",
                        )
                    } else {
                        app.wizard.public_url.as_str()
                    };
                    (
                        format!("{}: {u}", lang.pick("Public  ", "公开 URL")),
                        Color::White,
                    )
                }
                WizardField::CacheMb => (
                    format!(
                        "{}: {} MB (segment_cache_mb)",
                        lang.pick("RAM LRU ", "内存缓存"),
                        app.wizard.cache_mb
                    ),
                    Color::White,
                ),
                WizardField::HddIndex => (
                    format!(
                        "{}: {}",
                        lang.pick("HDD Idx ", "硬盘索引"),
                        if app.wizard.hdd_index {
                            lang.pick(
                                "ON — HDD covering index (+~2.2 GiB)",
                                "开启机械盘覆盖索引 (HDD 推荐，+~2.2 GiB)",
                            )
                        } else {
                            lang.pick(
                                "OFF (recommended for SSD, saves disk)",
                                "关闭 (SSD 推荐，省空间)",
                            )
                        }
                    ),
                    Color::White,
                ),
                WizardField::ActionReprobe => (
                    lang.pick(
                        "▶ Re-probe target network footprint & host hardware",
                        "▶ 重新探测目标网络数据量与硬件评估",
                    )
                    .to_string(),
                    Color::Yellow,
                ),
                WizardField::ActionDeploy => (
                    lang.pick(
                        "★ Apply config & deploy / update node now",
                        "★ 一键应用配置并部署 / 更新启动节点",
                    )
                    .to_string(),
                    Color::Green,
                ),
                WizardField::ActionLiveRename => (
                    lang.pick(
                        "✎ Live rename running node (broadcasts immediately)",
                        "✎ 在线修改运行中节点昵称 (免重启广播)",
                    )
                    .to_string(),
                    Color::Cyan,
                ),
                WizardField::ActionRestartSvc => (
                    lang.pick("↻ Restart systemd service", "↻ 重启 systemd 后台服务")
                        .to_string(),
                    Color::Gray,
                ),
                WizardField::ActionStopSvc => (
                    lang.pick("⏹ Stop systemd service", "⏹ 停止 systemd 后台服务")
                        .to_string(),
                    Color::Gray,
                ),
                WizardField::ActionUninstallSvc => (
                    lang.pick(
                        "✕ Uninstall systemd service (keeps config/keys/DB)",
                        "✕ 卸载 systemd 服务 (保留配置/密钥/数据库)",
                    )
                    .to_string(),
                    Color::Red,
                ),
            };
            let style = if selected {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(color)
            };
            ListItem::new(Line::from(Span::styled(format!("{prefix}{text}"), style)))
        })
        .collect();

    f.render_widget(
        List::new(items).block(
            Block::default().borders(Borders::ALL).title(lang.pick(
                " Deploy & Config Wizard (↑↓ Move · Space/Enter Act) ",
                " 部署与配置向导 (↑↓选择 · Space/Enter操作) ",
            )),
        ),
        cols[0],
    );

    // Right pane: Live host hardware & pre-join network footprint assessment
    render_preflight_card(f, cols[1], app);
}

fn render_preflight_card(f: &mut Frame, area: Rect, app: &TuiApp) {
    let lang = app.lang;
    let mut lines: Vec<Line> = Vec::new();
    let h = &app.host_specs;

    lines.push(Line::from(Span::styled(
        lang.pick("● Detected Host Hardware", "● 本机硬件实测"),
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(kv_line(
        lang.pick("  CPU / RAM ", "  CPU / 内存"),
        &match lang {
            Locale::En => format!(
                "{} cores  |  total {} (avail {})",
                h.cpu_cores,
                h.total_ram_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "unknown".into()),
                h.avail_ram_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "unknown".into()),
            ),
            Locale::ZhCn => format!(
                "{} 核  |  总额 {}（当前可用 {}）",
                h.cpu_cores,
                h.total_ram_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "未知".into()),
                h.avail_ram_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "未知".into()),
            ),
        },
        Color::White,
    ));
    lines.push(kv_line(
        lang.pick("  Target FS ", "  目标磁盘  "),
        &match lang {
            Locale::En => format!(
                "{}  free {} / {}",
                h.disk_mount_probe_path.display(),
                h.disk_avail_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "unknown".into()),
                h.disk_total_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "unknown".into()),
            ),
            Locale::ZhCn => format!(
                "{}  可用 {} / {}",
                h.disk_mount_probe_path.display(),
                h.disk_avail_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "未知".into()),
                h.disk_total_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "未知".into()),
            ),
        },
        Color::White,
    ));
    if !h.already_imported_sites.is_empty() {
        let imported: Vec<String> = h.already_imported_sites.iter().cloned().collect();
        lines.push(kv_line(
            lang.pick("  Imported  ", "  本地已有  "),
            &match lang {
                Locale::En => format!(
                    "[{}] (current DB {})",
                    imported.join(", "),
                    format_bytes(h.existing_db_bytes)
                ),
                Locale::ZhCn => format!(
                    "[{}]（当前库占 {}）",
                    imported.join(", "),
                    format_bytes(h.existing_db_bytes)
                ),
            },
            Color::Green,
        ));
    }
    lines.push(Line::from(""));

    lines.push(Line::from(Span::styled(
        lang.pick("● Target Network Footprint Estimate", "● 目标网络数据量预估"),
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )));
    if app.probing {
        lines.push(Line::from(Span::styled(
            lang.pick(
                "  ◐ Probing bootstrap peers for live per-site data volume...",
                "  ◐ 正在向目标网络引导节点探测各站点规模...",
            ),
            Style::default().fg(Color::Yellow),
        )));
    } else if let Some(ref rep) = app.preflight {
        let src_str = match (&rep.probe.source, lang) {
            (ProbeSource::LiveManifest { peer }, Locale::En) => format!("Live probe ({peer})"),
            (ProbeSource::LiveManifest { peer }, Locale::ZhCn) => format!("实时探测 ({peer})"),
            (ProbeSource::LiveOverviewFallback { peer }, Locale::En) => {
                format!("Live legacy v8 ({peer})")
            }
            (ProbeSource::LiveOverviewFallback { peer }, Locale::ZhCn) => {
                format!("实时探测旧版 v8 ({peer})")
            }
            (ProbeSource::OfflineBaseline { .. }, Locale::En) => {
                "Offline conservative baseline".to_string()
            }
            (ProbeSource::OfflineBaseline { .. }, Locale::ZhCn) => "离线基线保守估算".to_string(),
            (ProbeSource::ReferenceProfile, Locale::En) => {
                "Mainnet reference profile".to_string()
            }
            (ProbeSource::ReferenceProfile, Locale::ZhCn) => "标准主网参考模型".to_string(),
        };
        lines.push(kv_line(
            lang.pick("  Source    ", "  探测来源  "),
            &src_str,
            Color::Gray,
        ));
        for s in &rep.sites {
            let tag = if s.already_imported {
                lang.pick(" [imported]", " [已导入]")
            } else {
                ""
            };
            lines.push(Line::from(match lang {
                Locale::En => format!(
                    "  • {:8}: {} genesis / {} fed · dl {} · disk {}{tag}",
                    s.service,
                    s.genesis_segments,
                    s.federated_events,
                    format_bytes(s.wire_download_bytes),
                    format_bytes(s.steady_db_bytes),
                ),
                Locale::ZhCn => format!(
                    "  • {:8}: {} 条创世 / {} 条增量 · 下载 {} · 落盘 {}{tag}",
                    s.service,
                    s.genesis_segments,
                    s.federated_events,
                    format_bytes(s.wire_download_bytes),
                    format_bytes(s.steady_db_bytes),
                ),
            }));
        }
        lines.push(kv_line(
            lang.pick("  Download  ", "  预计下载  "),
            &format_bytes(rep.total_wire_download_bytes),
            Color::White,
        ));
        lines.push(kv_line(
            lang.pick("  Steady DB ", "  稳态占盘  "),
            &format_bytes(rep.steady_total_db_bytes),
            Color::White,
        ));
        lines.push(kv_line(
            lang.pick("  Peak Free ", "  引导峰值  "),
            &match lang {
                Locale::En => format!(
                    "{} (incl. staging & sort temp)",
                    format_bytes(rep.required_free_disk_bytes)
                ),
                Locale::ZhCn => format!(
                    "{}（含暂存与排序余量）",
                    format_bytes(rep.required_free_disk_bytes)
                ),
            },
            if rep.verdict == PreflightVerdict::Fail {
                Color::Red
            } else {
                Color::Yellow
            },
        ));
        lines.push(kv_line(
            lang.pick("  Est. RAM  ", "  稳态内存  "),
            &match lang {
                Locale::En => format!(
                    "~{}  · init sync ~{}",
                    format_bytes(rep.steady_ram_bytes),
                    format_duration_range_with_locale(
                        rep.estimated_bootstrap_secs_min,
                        rep.estimated_bootstrap_secs_max,
                        lang,
                    ),
                ),
                Locale::ZhCn => format!(
                    "约 {}  · 首次同步约 {}",
                    format_bytes(rep.steady_ram_bytes),
                    format_duration_range_with_locale(
                        rep.estimated_bootstrap_secs_min,
                        rep.estimated_bootstrap_secs_max,
                        lang,
                    ),
                ),
            },
            Color::White,
        ));
        lines.push(Line::from(""));

        let (v_txt, v_col) = match rep.verdict {
            PreflightVerdict::Pass => (
                lang.pick(
                    "PASS: Host disk & RAM are plenty for smooth operation",
                    "✅ 评估通过：本机性能与空间充裕，可流畅部署",
                ),
                Color::Green,
            ),
            PreflightVerdict::Warn => (
                lang.pick(
                    "WARN: Deployable with headroom/performance notices",
                    "⚠ 可部署（存在性能或余量提醒）",
                ),
                Color::Yellow,
            ),
            PreflightVerdict::Fail => (
                lang.pick(
                    "FAIL: Insufficient resources — deployment blocked early",
                    "✖ 资源不足：已拦截部署，避免白白下载后跑不起来",
                ),
                Color::Red,
            ),
        };
        lines.push(Line::from(Span::styled(
            format!(" {v_txt}"),
            Style::default().fg(v_col).add_modifier(Modifier::BOLD),
        )));
        for r in &rep.reasons {
            lines.push(Line::from(Span::styled(
                format!("  • {r}"),
                Style::default().fg(Color::Red),
            )));
        }
        for w in &rep.warnings {
            lines.push(Line::from(Span::styled(
                format!("  • {w}"),
                Style::default().fg(Color::Yellow),
            )));
        }
        if let Some(ref rec) = rep.recommendation {
            lines.push(Line::from(Span::styled(
                format!("  ★ {rec}"),
                Style::default().fg(Color::Green),
            )));
        }
    } else {
        lines.push(Line::from(lang.pick(
            "  Waiting for probe results...",
            "  等待探测结果...",
        )));
    }

    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(Block::default().borders(Borders::ALL).title(lang.pick(
                " Pre-Join Footprint & Host Preflight ",
                " 入网前容量预估与硬件智能评估 ",
            ))),
        area,
    );
}

fn render_modal(f: &mut Frame, area: Rect, app: &TuiApp) {
    let lang = app.lang;
    match &app.modal {
        ModalState::None => {}
        ModalState::TextInput {
            title,
            hint,
            buffer,
            ..
        } => {
            let popup = centered_rect(72, 32, area);
            f.render_widget(Clear, popup);
            let lines = vec![
                Line::from(Span::styled(hint.as_str(), Style::default().fg(Color::Gray))),
                Line::from(""),
                Line::from(Span::styled(
                    format!("> {buffer}_"),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
            ];
            f.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: true })
                    .block(
                        Block::default()
                            .borders(Borders::ALL)
                            .border_style(Style::default().fg(Color::Cyan))
                            .title(format!(" {title} ")),
                    ),
                popup,
            );
        }
        ModalState::PreflightBlocked { report } => {
            let popup = centered_rect(80, 56, area);
            f.render_widget(Clear, popup);
            let mut lines = vec![Line::from(Span::styled(
                lang.pick(
                    "Host resources are insufficient for this configuration; blocked before downloading:",
                    "本机资源不足以稳定承载当前所选配置，已阻止盲目下载：",
                ),
                Style::default()
                    .fg(Color::Red)
                    .add_modifier(Modifier::BOLD),
            ))];
            lines.push(Line::from(""));
            for r in &report.reasons {
                lines.push(Line::from(Span::styled(
                    format!("• {r}"),
                    Style::default().fg(Color::Red),
                )));
            }
            if let Some(ref rec) = report.recommendation {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    format!("★ {rec}"),
                    Style::default().fg(Color::Green),
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                lang.pick(
                    "[a] Apply recommended safe config   |   [f] Force override   |   [Esc] Go back",
                    "[a] 一键套用推荐安全配置   |   [f] 忽略警告强制部署   |   [Esc] 返回修改",
                ),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )));
            f.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: true })
                    .block(
                        Block::default()
                            .borders(Borders::ALL)
                            .border_style(Style::default().fg(Color::Red))
                            .title(lang.pick(
                                " ✖ Pre-Join Hardware Preflight Failed ",
                                " ✖ 入网硬件预检未通过 ",
                            )),
                    ),
                popup,
            );
        }
        ModalState::Confirm { title, body, .. } => {
            let popup = centered_rect(64, 30, area);
            f.render_widget(Clear, popup);
            let lines = vec![
                Line::from(body.as_str()),
                Line::from(""),
                Line::from(Span::styled(
                    lang.pick(
                        "[y / Enter] Confirm    |    [n / Esc] Cancel",
                        "[y / Enter] 确认执行    |    [n / Esc] 取消",
                    ),
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )),
            ];
            f.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: true })
                    .block(
                        Block::default()
                            .borders(Borders::ALL)
                            .border_style(Style::default().fg(Color::Yellow))
                            .title(format!(" {title} ")),
                    ),
                popup,
            );
        }
        ModalState::Message {
            title,
            body,
            is_error,
        } => {
            let popup = centered_rect(76, 48, area);
            f.render_widget(Clear, popup);
            let col = if *is_error { Color::Red } else { Color::Green };
            let mut lines: Vec<Line> = body.lines().map(|l| Line::from(l.to_string())).collect();
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                lang.pick("[Enter / Esc] Close", "[Enter / Esc] 关闭"),
                Style::default().fg(Color::Gray),
            )));
            f.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: true })
                    .block(
                        Block::default()
                            .borders(Borders::ALL)
                            .border_style(Style::default().fg(col))
                            .title(format!(" {title} ")),
                    ),
                popup,
            );
        }
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(v[1])[1]
}

fn kv_line(k: &str, v: &str, val_color: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!(" {k}: "), Style::default().fg(Color::DarkGray)),
        Span::styled(v.to_string(), Style::default().fg(val_color)),
    ])
}

fn short_hex(s: &str) -> String {
    if s.len() > 18 {
        format!("{}…{}", &s[..8], &s[s.len() - 6..])
    } else if s.is_empty() {
        "—".to_string()
    } else {
        s.to_string()
    }
}

fn fmt_uptime(secs: u64, lang: Locale) -> String {
    let d = secs / 86_400;
    let h = (secs % 86_400) / 3600;
    let m = (secs % 3600) / 60;
    match lang {
        Locale::En => {
            if d > 0 {
                format!("{d}d {h}h")
            } else if h > 0 {
                format!("{h}h {m}m")
            } else if m > 0 {
                format!("{m}m")
            } else {
                format!("{secs}s")
            }
        }
        Locale::ZhCn => {
            if d > 0 {
                format!("{d}天{h}小时")
            } else if h > 0 {
                format!("{h}小时{m}分")
            } else if m > 0 {
                format!("{m}分钟")
            } else {
                format!("{secs}秒")
            }
        }
    }
}

fn fmt_saved_ms(ms: u64, lang: Locale) -> String {
    let secs = ms as f64 / 1000.0;
    match lang {
        Locale::En => {
            if secs < 60.0 {
                format!("{:.0}s", secs)
            } else if secs < 3600.0 {
                format!("{:.1} min", secs / 60.0)
            } else if secs < 86_400.0 * 2.0 {
                format!("{:.1} hr", secs / 3600.0)
            } else if secs < 86_400.0 * 365.25 {
                format!("{:.1} days", secs / 86_400.0)
            } else {
                format!("{:.1} yrs", secs / (86_400.0 * 365.25))
            }
        }
        Locale::ZhCn => {
            if secs < 60.0 {
                format!("{:.0} 秒", secs)
            } else if secs < 3600.0 {
                format!("{:.1} 分钟", secs / 60.0)
            } else if secs < 86_400.0 * 2.0 {
                format!("{:.1} 小时", secs / 3600.0)
            } else if secs < 86_400.0 * 365.25 {
                format!("{:.1} 天", secs / 86_400.0)
            } else {
                format!("{:.1} 年", secs / (86_400.0 * 365.25))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::genesis::SiteGenesisFootprint;
    use ratatui::backend::TestBackend;
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet};

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        terminal.backend().to_string()
    }

    fn sample_app_with_data(lang: Locale) -> TuiApp {
        let mut app = TuiApp::new_with_locale(None, Some("http://127.0.0.1:9876".into()), lang);
        app.telemetry.online = true;
        app.telemetry.updated_label = "02:10:00".into();
        app.telemetry.live_rps = Some(142.5);
        app.telemetry.live_bps = Some(1_800_000.0);
        app.telemetry.network_json = Some(json!({
            "self_node": {
                "node_name": "测试社区节点",
                "node_pubkey": "a".repeat(64),
                "genesis_hash": "b".repeat(64),
                "network_id": "c".repeat(64),
                "enabled_services": ["Bilibili"],
                "uptime_secs": 3720,
                "latest_seq": 1234,
                "total_events": 1234
            },
            "trust": {
                "self_is_anchor": false,
                "established": true,
                "rules_version": 8,
                "appointment_seq": 2,
                "appointment_sub_seq": 1,
                "council_steps": 3,
                "council_alarms": 0,
                "anchor_nodes": [{"pubkey": "d".repeat(64)}]
            },
            "data": {
                "visible_segments": 480000,
                "hidden_segments": 100,
                "genesis_segments": 480000,
                "federated_segments": 500,
                "unique_videos": 200000
            },
            "stats_federation": {
                "total_skips": 99999,
                "total_saved_ms": 86_400_000u64 * 10,
                "total_contributors": 12000,
                "today_active_nodes": 6,
                "lifetime_verified_nodes": 12,
                "total_profiles": 20,
                "stats_root_hash": "1".repeat(64),
                "nodes_root_hash": "2".repeat(64),
                "profiles_root_hash": "3".repeat(64),
                "rollups_accepted": 50,
                "rollups_rejected": 0,
                "node_heartbeats_accepted": 10,
                "views_deduped_or_limited": 3
            },
            "reconcile": {
                "root_xor_hash": "4".repeat(64),
                "non_empty_buckets": 100,
                "total_buckets": 65536
            },
            "security": {
                "ingress_accepted": 100,
                "ingress_duplicates": 20,
                "ingress_rejected": 1,
                "rejected_bad_sig": 1,
                "rejected_low_pow": 0,
                "rejected_banned_author": 0,
                "rejected_future_skew": 0,
                "rejected_quota": 0,
                "effective_submit_pow_bits": 18,
                "effective_vote_pow_bits": 14,
                "adaptive_pow_active": false,
                "egress_pulls_served": 15,
                "egress_rate_limited": 0,
                "announces_received": 4
            },
            "peers": {
                "total": 2,
                "healthy": 2,
                "pinned": 2,
                "discovered": 0,
                "list": [{
                    "url": "https://node1.example.com",
                    "node_name": "锚点一号",
                    "pinned": true,
                    "state": "healthy",
                    "rtt_ms": 22,
                    "lag_events": 0,
                    "fail_count": 0,
                    "bad_score": 0
                }]
            }
        }));
        app.telemetry.monitor_json = Some(json!({
            "traffic": {
                "total_requests": 5000,
                "total_bytes_out": 20_000_000,
                "statuses": {"s2xx": 4990, "s4xx": 10, "s429": 2, "s5xx": 0},
                "minute_series": [
                    {"total_reqs": 10}, {"total_reqs": 25}, {"total_reqs": 40}, {"total_reqs": 18}
                ]
            },
            "cache": {"hit_rate_pct": 95.5, "hits": 191, "misses": 9},
            "resources": {"rss_bytes": 75_000_000, "db_file_bytes": 320_000_000, "wal_file_bytes": 4096},
            "recent_events": [{
                "ingest_seq": 10,
                "kind": "segment.submit",
                "origin": "native",
                "author": "a".repeat(64),
                "author_name": "测试社区节点",
                "video_id": "BV1Test000001"
            }]
        }));
        app.telemetry.council_json = Some(json!({
            "established": true,
            "epoch": 2,
            "sub_epoch": 1,
            "delegate_keys": ["e".repeat(64)],
            "delegates_required": 1,
            "active_rules_version": 8,
            "needed": 3,
            "default_voting_secs": 604800,
            "notice_secs": 259200,
            "grace_secs": 3600,
            "chain_digest": "f".repeat(64),
            "list": ["d".repeat(64)],
            "member_names": { "d".repeat(64): "锚点一号" },
            "member_stats": [{
                "member": "d".repeat(64),
                "participation_rate_milli": 1000,
                "approved": 2,
                "rejected": 0,
                "abstained": 0,
                "missed": 0
            }],
            "pinned_peers": {"pinned": 3, "agree": 3, "differ": 0},
            "alarms": [],
            "resolutions": [{
                "resolution_id": "9".repeat(64),
                "status": "voting",
                "is_self_resignation": false,
                "add": ["8".repeat(64)],
                "remove": [],
                "approves_count": 2,
                "needed": 3,
                "rejects_count": 0,
                "abstains_count": 0,
                "missed_count": 0,
                "reason": "接纳新锚点"
            }]
        }));
        app
    }

    #[test]
    fn renders_all_four_tabs_and_modals_cleanly_at_100x30_and_80x24() {
        for lang in [Locale::En, Locale::ZhCn] {
            for (w, h) in [(100, 30), (80, 24)] {
                let mut app = sample_app_with_data(lang);
                let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();

                // Tab 1: Overview online
                app.tab = ActiveTab::Overview;
                term.clear().unwrap();
                term.draw(|f| render_app(f, &app)).unwrap();
                let t1 = buffer_text(&term);
                assert!(
                    t1.contains(lang.pick("BSB-Mesh Console", "BSB-Mesh 终端控制台")),
                    "t1 ({lang:?} {w}x{h}):\n{t1}"
                );
                assert!(t1.contains("测试社区节点"), "t1 ({lang:?} {w}x{h}):\n{t1}");
                assert!(
                    t1.contains(lang.pick("child genesis cert", "创世子证书任命")),
                    "t1 ({lang:?} {w}x{h}):\n{t1}"
                );

                // Tab 1: Bootstrapping offline progress
                app.telemetry.online = false;
                app.telemetry.bootstrap_active = true;
                app.telemetry.bootstrap_staging_bytes = 128 * preflight::MIB;
                term.clear().unwrap();
                term.draw(|f| render_app(f, &app)).unwrap();
                let t1_boot = buffer_text(&term);
                assert!(
                    t1_boot.contains(lang.pick(
                        "Initial P2P Genesis Bootstrap in Progress",
                        "首次入网 P2P 创世引导中"
                    )),
                    "t1_boot ({lang:?} {w}x{h}):\n{t1_boot}"
                );
                app.telemetry.online = true;
                app.telemetry.bootstrap_active = false;

                // Tab 2: Peers & traffic
                app.tab = ActiveTab::PeersTraffic;
                term.clear().unwrap();
                term.draw(|f| render_app(f, &app)).unwrap();
                let t2 = buffer_text(&term);
                assert!(
                    t2.contains(lang.pick("Local Live Traffic & Resources", "本机实时流量与资源")),
                    "t2 ({lang:?} {w}x{h}):\n{t2}"
                );
                assert!(t2.contains("锚点一号"), "t2 ({lang:?} {w}x{h}):\n{t2}");

                // Tab 3: Council
                app.tab = ActiveTab::Council;
                term.clear().unwrap();
                term.draw(|f| render_app(f, &app)).unwrap();
                let t3 = buffer_text(&term);
                assert!(
                    t3.contains(lang.pick("Council Epoch & Governance Status", "议会纪元与治理状态")),
                    "t3 ({lang:?} {w}x{h}):\n{t3}"
                );
                assert!(
                    t3.contains(lang.pick("Resolutions", "独立决议记录")),
                    "t3 ({lang:?} {w}x{h}):\n{t3}"
                );

                // Tab 4: Setup wizard with Fail preflight report + blocked modal
                app.tab = ActiveTab::Setup;
                let mut pinned = BTreeSet::new();
                pinned.insert("Bilibili".into());
                pinned.insert("YouTube".into());
                let mut fps = BTreeMap::new();
                fps.insert(
                    "Bilibili".into(),
                    SiteGenesisFootprint {
                        genesis_segments: 480_801,
                        ..Default::default()
                    },
                );
                fps.insert(
                    "YouTube".into(),
                    SiteGenesisFootprint {
                        genesis_segments: 22_708_581,
                        ..Default::default()
                    },
                );
                let probe = NetworkFootprintProbe {
                    source: ProbeSource::LiveManifest {
                        peer: "https://anchor1.example.com".into(),
                    },
                    pinned_sites: pinned,
                    site_footprints: fps,
                    global_events: 100,
                    probed_peers: vec!["https://anchor1.example.com".into()],
                };
                let tiny_host = HostSpecs {
                    cpu_cores: 1,
                    total_ram_bytes: Some(960 * preflight::MIB),
                    avail_ram_bytes: Some(700 * preflight::MIB),
                    disk_mount_probe_path: PathBuf::from("/var/lib"),
                    disk_total_bytes: Some(20 * preflight::GIB),
                    disk_avail_bytes: Some(12 * preflight::GIB),
                    existing_db_bytes: 0,
                    already_imported_sites: BTreeSet::new(),
                };
                let fail_rep = evaluate_preflight_with_locale(
                    &tiny_host,
                    &probe,
                    &["Bilibili".into(), "YouTube".into()],
                    false,
                    false,
                    0,
                    lang,
                );
                assert_eq!(fail_rep.verdict, PreflightVerdict::Fail);
                app.host_specs = tiny_host;
                app.probe = Some(probe);
                app.preflight = Some(fail_rep.clone());
                term.clear().unwrap();
                term.draw(|f| render_app(f, &app)).unwrap();
                let t4 = buffer_text(&term);
                assert!(
                    t4.contains(lang.pick(
                        "Pre-Join Footprint & Host Preflight",
                        "入网前容量预估与硬件智能评估"
                    )),
                    "t4 ({lang:?} {w}x{h}):\n{t4}"
                );

                app.modal = ModalState::PreflightBlocked {
                    report: Box::new(fail_rep),
                };
                term.clear().unwrap();
                term.draw(|f| render_app(f, &app)).unwrap();
                let t4_modal = buffer_text(&term);
                assert!(
                    t4_modal.contains(lang.pick(
                        "Pre-Join Hardware Preflight Failed",
                        "入网硬件预检未通过"
                    )),
                    "t4_modal ({lang:?} {w}x{h}):\n{t4_modal}"
                );
            }
        }
    }

    #[tokio::test]
    async fn hotkey_l_toggles_tui_locale_and_relocalizes_preflight() {
        let mut app = sample_app_with_data(Locale::En);
        app.probe = Some(reference_mainnet_probe());
        app.recompute_preflight();
        let (tx, _rx) = mpsc::unbounded_channel();

        let key_l = KeyEvent::new(KeyCode::Char('l'), KeyModifiers::NONE);
        app.handle_key(key_l, &tx).await;
        assert_eq!(app.lang, Locale::ZhCn);
        assert!(app
            .status_banner
            .as_deref()
            .unwrap_or("")
            .contains("简体中文"));

        app.handle_key(key_l, &tx).await;
        assert_eq!(app.lang, Locale::En);
        assert!(app
            .status_banner
            .as_deref()
            .unwrap_or("")
            .contains("English"));
    }
}
