//! Choosing how the node is set up: the fields, the check of this machine, and the deployment.

use super::poll::{is_systemd_host, Action};
use super::theme::{flow_all, panel, ACCENT, BAD, GOOD, SOFT, WARN};
use crate::config::Config;
use crate::i18n::Locale;
use crate::network::{main_network, NetworkFile};
use crate::onboarding::{
    self, JoinTarget, NodeOverrides, SystemdInstallRequest, DEFAULT_SERVICE_NAME,
    DEFAULT_SERVICE_USER, DEFAULT_SYSTEMD_BIN, DEFAULT_SYSTEMD_CONFIG, DEFAULT_SYSTEMD_DATA_DIR,
    DEFAULT_SYSTEMD_UNIT_DIR,
};
use crate::preflight::{
    format_bytes, format_duration_range_with_locale, probe_network_footprint_with_locale,
    reference_mainnet_probe, HostSpecs, NetworkFootprintProbe, PreflightReport, PreflightVerdict,
    ProbeSource, GIB,
};
use anyhow::Result;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeployMode {
    Systemd,
    Local,
}

/// Who stands between the visitors and the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyPreset {
    Cloudflare,
    NginxCaddy,
    Direct,
    /// The config says something of its own, which is left alone.
    Own,
}

const THIS_MACHINE: [&str; 2] = ["127.0.0.1/32", "::1/128"];

impl ProxyPreset {
    pub fn next(self, own_exists: bool) -> Self {
        match self {
            Self::Cloudflare => Self::NginxCaddy,
            Self::NginxCaddy => Self::Direct,
            Self::Direct if own_exists => Self::Own,
            Self::Direct | Self::Own => Self::Cloudflare,
        }
    }

    pub fn label(self, lang: Locale) -> &'static str {
        match self {
            Self::Cloudflare => lang.pick("own Cloudflare tunnel", "自备 Cloudflare 隧道"),
            Self::NginxCaddy => lang.pick("own Nginx or Caddy", "自备 Nginx / Caddy"),
            Self::Direct => lang.pick("none (direct)", "没有，直接连节点"),
            Self::Own => lang.pick("as in the config file", "按配置文件里写的"),
        }
    }

    /// What the operator has to do: nothing of this is installed or connected here.
    pub fn your_part(self, listen: &str, lang: Locale) -> String {
        let url = crate::state::local_connect_url_for_listen(listen);
        let only_here = listen.parse::<std::net::SocketAddr>().is_ok_and(|a| a.ip().is_loopback());
        match (self, lang) {
            (Self::Cloudflare, Locale::En) => format!(
                "The tunnel is not part of this program. Install cloudflared yourself and point the \
                 tunnel to {url} in the Cloudflare dashboard."
            ),
            (Self::Cloudflare, Locale::ZhCn) => format!(
                "本程序不带隧道，也不会帮你安装。请自己装好 cloudflared，在 Cloudflare 后台把隧道指向 {url}。"
            ),
            (Self::NginxCaddy, Locale::En) => {
                format!("Nginx or Caddy is not installed here. Set it up yourself to pass requests on to {url}.")
            }
            (Self::NginxCaddy, Locale::ZhCn) => {
                format!("这里不会安装 Nginx 或 Caddy。请自己装好，把请求转发到 {url}。")
            }
            (Self::Direct, Locale::En) if only_here => {
                format!("The node only listens on this machine now ({listen}). Change \"Listen on\" to [::]:9876 to let visitors in.")
            }
            (Self::Direct, Locale::ZhCn) if only_here => {
                format!("现在只监听本机（{listen}），外面连不进来。要开放，请把监听地址改成 [::]:9876。")
            }
            _ => String::new(),
        }
    }

    fn to_config_values(self) -> Option<(Vec<String>, String)> {
        let here = || THIS_MACHINE.map(String::from).to_vec();
        match self {
            Self::Cloudflare => Some((here(), "cf-connecting-ip".into())),
            Self::NginxCaddy => Some((here(), "x-forwarded-for".into())),
            Self::Direct => Some((Vec::new(), String::new())),
            Self::Own => None,
        }
    }

    pub fn of_config(trusted_proxies: &[String], header: &str) -> Self {
        let mut found: Vec<&str> = trusted_proxies.iter().map(|s| s.trim()).collect();
        found.sort_unstable();
        let here = found == THIS_MACHINE;
        match header.trim().to_ascii_lowercase().as_str() {
            "cf-connecting-ip" if here => Self::Cloudflare,
            "x-forwarded-for" if here => Self::NginxCaddy,
            "" if found.is_empty() => Self::Direct,
            _ => Self::Own,
        }
    }
}

/// What can be chosen here and is written to the config file.
#[derive(Debug, Clone, PartialEq)]
pub struct Choices {
    pub node_name: String,
    pub enable_bilibili: bool,
    pub enable_youtube: bool,
    pub listen_addr: String,
    pub proxy_preset: ProxyPreset,
    pub public_url: String,
    pub cache_mb: usize,
    pub hdd_index: bool,
}

impl Choices {
    pub fn of_config(c: &Config) -> Self {
        let hosts = |site: &str| c.node.enabled_services.iter().any(|s| s.eq_ignore_ascii_case(site));
        Choices {
            node_name: c.node.name.clone(),
            enable_bilibili: hosts("Bilibili"),
            enable_youtube: hosts("YouTube"),
            listen_addr: c.node.listen.clone(),
            proxy_preset: ProxyPreset::of_config(&c.node.trusted_proxies, &c.node.client_ip_header),
            public_url: c.node.public_url.clone(),
            cache_mb: c.bsb_api.segment_cache_mb,
            hdd_index: c.storage.hdd_covering_index,
        }
    }

    pub fn for_new_node(host: &HostSpecs) -> Self {
        Choices {
            node_name: String::new(),
            enable_bilibili: true,
            enable_youtube: false,
            listen_addr: "127.0.0.1:9876".into(),
            proxy_preset: ProxyPreset::Cloudflare,
            public_url: String::new(),
            cache_mb: if host.total_ram_bytes.is_some_and(|r| r >= 2 * GIB) { 32 } else { 0 },
            hdd_index: false,
        }
    }

    pub fn services(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.enable_bilibili || !self.enable_youtube {
            out.push("Bilibili".to_string());
        }
        if self.enable_youtube {
            out.push("YouTube".to_string());
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct Wizard {
    pub use_builtin_mainnet: bool,
    pub builtin_mainnet_available: bool,
    pub network_file_path: String,
    pub deploy_mode: DeployMode,
    pub systemd_available: bool,
    /// The systemd service runs with exactly this config (and not one of another node).
    pub is_service: bool,
    pub is_root: bool,
    pub now: Choices,
    /// What the config file says (`None`: there is none yet).
    pub saved: Option<Choices>,
}

impl Wizard {
    pub fn new(config_path: Option<&Path>, config: Option<&Config>, host: &HostSpecs) -> Self {
        let mainnet = main_network().ok().flatten();
        let builtin = mainnet.is_some();
        // A node of another network stays in it.
        let on_mainnet = match (&mainnet, config) {
            (Some(m), Some(c)) => onboarding::same_network_definition(&c.network, &m.network).unwrap_or(false),
            _ => builtin,
        };
        let systemd_available = is_systemd_host();
        let deploy_mode = if systemd_available { DeployMode::Systemd } else { DeployMode::Local };
        let test_network = "networks/testnet.toml";
        let saved = config.map(Choices::of_config);
        Wizard {
            use_builtin_mainnet: on_mainnet,
            builtin_mainnet_available: builtin,
            network_file_path: if Path::new(test_network).exists() { test_network.into() } else { String::new() },
            deploy_mode,
            systemd_available,
            is_service: systemd_available && config_path.is_some_and(is_service_config),
            is_root: is_root_user(),
            now: saved.clone().unwrap_or_else(|| Choices::for_new_node(host)),
            saved,
        }
    }

    /// What has to be written: everything for a new config, and only what was changed here for an
    /// existing one. (The config may hold values that cannot be chosen here.)
    pub fn overrides(&self) -> NodeOverrides {
        let (now, old) = (&self.now, self.saved.as_ref());
        let changed = |same: &dyn Fn(&Choices) -> bool| !old.is_some_and(same);
        let proxy = changed(&|o| o.proxy_preset == now.proxy_preset)
            .then(|| now.proxy_preset.to_config_values())
            .flatten();
        NodeOverrides {
            listen: changed(&|o| o.listen_addr == now.listen_addr).then(|| now.listen_addr.clone()),
            name: changed(&|o| o.node_name == now.node_name).then(|| now.node_name.clone()),
            public_url: changed(&|o| o.public_url == now.public_url).then(|| now.public_url.clone()),
            services: changed(&|o| o.services() == now.services()).then(|| now.services()),
            extra_peers: Vec::new(),
            cache_mb: changed(&|o| o.cache_mb == now.cache_mb).then_some(now.cache_mb),
            hdd_index: changed(&|o| o.hdd_index == now.hdd_index).then_some(now.hdd_index),
            trusted_proxies: proxy.as_ref().map(|p| p.0.clone()),
            client_ip_header: proxy.map(|p| p.1),
        }
    }

    pub fn target_paths(&self, existing_config: Option<&Path>) -> (PathBuf, PathBuf) {
        if let Some(path) = existing_config {
            if let Ok(c) = Config::load(path) {
                return (path.to_path_buf(), data_dir_of(&c));
            }
        }
        match self.deploy_mode {
            DeployMode::Systemd => {
                (PathBuf::from(DEFAULT_SYSTEMD_CONFIG), PathBuf::from(DEFAULT_SYSTEMD_DATA_DIR))
            }
            DeployMode::Local => (PathBuf::from("config.toml"), PathBuf::from("./data")),
        }
    }

    pub fn deploy(&self, existing_config: Option<&Path>) -> Deploy {
        let (config, data_dir) = self.target_paths(existing_config);
        let builtin = self.use_builtin_mainnet && self.builtin_mainnet_available;
        Deploy {
            mode: self.deploy_mode,
            config,
            data_dir,
            target: if self.saved.is_some() {
                JoinTarget::AsConfigured
            } else if builtin {
                JoinTarget::BuiltinMainnet
            } else {
                JoinTarget::NetworkFile(PathBuf::from(self.network_file_path.trim()))
            },
            overrides: self.overrides(),
            front: self.saved.is_none().then(|| (self.now.proxy_preset, self.now.listen_addr.clone())),
        }
    }
}

/// Does the installed service start the node with this config file?
pub fn is_service_config(path: &Path) -> bool {
    let unit = Path::new(DEFAULT_SYSTEMD_UNIT_DIR).join(format!("{DEFAULT_SERVICE_NAME}.service"));
    let Ok(text) = std::fs::read_to_string(unit) else { return false };
    let wanted = onboarding::absolutize_path(path).unwrap_or_else(|_| path.to_path_buf());
    runs_with(&text, &wanted)
}

fn runs_with(unit: &str, config: &Path) -> bool {
    let (plain, quoted) = (config.display().to_string(), onboarding::systemd_quote_path(config).unwrap_or_default());
    unit.lines().filter(|l| l.trim_start().starts_with("ExecStart=")).any(|l| {
        // (As this program writes it, or as somebody wrote it by hand.)
        (!quoted.is_empty() && l.contains(&quoted))
            || l.split_whitespace().any(|w| w.trim_start_matches("--config=") == plain)
    })
}

pub fn data_dir_of(c: &Config) -> PathBuf {
    match c.node.db_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("./data"),
    }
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

/// Everything a deployment needs, so that it can run in the background.
#[derive(Debug, Clone)]
pub struct Deploy {
    mode: DeployMode,
    config: PathBuf,
    data_dir: PathBuf,
    target: JoinTarget,
    overrides: NodeOverrides,
    /// For a new node: how visitors will reach it, and where it listens.
    front: Option<(ProxyPreset, String)>,
}

impl Deploy {
    /// What is going to happen, to be confirmed.
    pub fn summary(&self, lang: Locale) -> String {
        let mut out = Vec::new();
        out.push(match (&self.target, lang) {
            (JoinTarget::AsConfigured, _) => String::new(),
            (JoinTarget::BuiltinMainnet, _) => lang.pick("Network: the main network", "网络：主网").into(),
            (JoinTarget::NetworkFile(f), Locale::En) => format!("Network: {}", f.display()),
            (JoinTarget::NetworkFile(f), Locale::ZhCn) => format!("网络：{}", f.display()),
        });
        if let Some(sites) = &self.overrides.services {
            out.push(format!("{}{}", lang.pick("Sites: ", "站点："), sites.join(lang.pick(", ", "、"))));
        }
        if let Some((front, _)) = &self.front {
            let not_by_us = match front {
                ProxyPreset::Cloudflare | ProxyPreset::NginxCaddy => lang.pick(" (not installed here)", "（这里不会安装）"),
                _ => "",
            };
            out.push(format!("{}{}{not_by_us}", lang.pick("Visitors via: ", "访客入口："), front.label(lang)));
        }
        out.push(format!("{}{}", lang.pick("Config: ", "配置："), self.config.display()));
        out.push(format!("{}{}", lang.pick("Data: ", "数据："), self.data_dir.display()));
        out.push(String::new());
        out.push(
            match self.mode {
                DeployMode::Systemd => lang.pick(
                    "This program is installed as a service and started (restarted, if it runs already).",
                    "会把本程序装成后台服务并启动（已经在运行就重启）。",
                ),
                DeployMode::Local => lang.pick(
                    "Config and keys are written; nothing is started.",
                    "只写好配置和密钥，不会启动。",
                ),
            }
            .into(),
        );
        out.join("\n").trim_start().to_string()
    }

    /// Do it; returns what to tell the user.
    pub fn run(self, lang: Locale) -> Result<Deployed> {
        match self.mode {
            DeployMode::Systemd => {
                let outcome = onboarding::install_and_enable_systemd(
                    &SystemdInstallRequest {
                        config_path: self.config,
                        data_dir: self.data_dir,
                        target: self.target,
                        overrides: self.overrides,
                        force_config: false,
                        service_name: DEFAULT_SERVICE_NAME.to_string(),
                        service_user: DEFAULT_SERVICE_USER.to_string(),
                        install_bin: PathBuf::from(DEFAULT_SYSTEMD_BIN),
                        unit_dir: PathBuf::from(DEFAULT_SYSTEMD_UNIT_DIR),
                        source_exe: onboarding::own_program()?,
                    },
                    main_network()?,
                )?;
                let (config, data, key) =
                    (&outcome.join.config_path, &outcome.join.data_dir, &outcome.join.node_pubkey);
                if let Some(log) = &outcome.ended_at_once {
                    return Ok(Deployed { text: ended_text(log, lang), config: config.clone(), runs: false });
                }
                let again = outcome.restarted_existing;
                let mut text = match lang {
                    Locale::En => format!(
                        "The service `{}` was {} and starts with the machine.\n\
                         Config: {}\nData: {}\nKey:\n{key}\n\n\
                         It now fetches its data by itself. Page 1 shows how far it is. You can quit \
                         at any time; the node keeps running.",
                        outcome.service_name,
                        if again { "restarted" } else { "started" },
                        config.display(),
                        data.display(),
                    ),
                    Locale::ZhCn => format!(
                        "后台服务 `{}` 已{}，开机会自动启动。\n\
                         配置：{}\n数据：{}\n公钥：\n{key}\n\n\
                         接下来它会自己下载数据，进度在第 1 页看。随时可以退出界面，节点照常运行。",
                        outcome.service_name,
                        if again { "重启" } else { "启动" },
                        config.display(),
                        data.display(),
                    ),
                };
                if let Some((front, listen)) = &self.front {
                    let todo = front.your_part(listen, lang);
                    if !todo.is_empty() {
                        text += lang.pick("\n\nStill to do, to be reached from outside:\n", "\n\n想让外面访问到，还要做：\n");
                        text += &todo;
                        if outcome.join.cfg.node.public_url.is_empty() {
                            text += lang.pick(
                                "\nThen enter the public URL on page 7.",
                                "\n然后在第 7 页填上公网地址。",
                            );
                        }
                    }
                }
                if let Some(old) = &outcome.old_unit {
                    text += "\n\n";
                    text += &match lang {
                        Locale::En => format!("The service file was different before. It is kept as {}.", old.display()),
                        Locale::ZhCn => format!("原来的服务文件内容不同，留了一份在 {}。", old.display()),
                    };
                }
                Ok(Deployed { text, config: config.clone(), runs: true })
            }
            DeployMode::Local => {
                let outcome = onboarding::prepare_join_config(
                    &self.config,
                    &self.data_dir,
                    &self.target,
                    main_network()?,
                    &self.overrides,
                    None,
                    false,
                    false,
                )?;
                let (config, data, key) =
                    (outcome.config_path.display(), outcome.data_dir.display(), &outcome.node_pubkey);
                let text = match lang {
                    Locale::En => format!(
                        "The config and the keys are ready.\nConfig: {config}\nData: {data}\nKey:\n{key}\n\n\
                         Start the node with:\n  bsb-mesh serve --config {config}"
                    ),
                    Locale::ZhCn => format!(
                        "配置和密钥已就绪。\n配置：{config}\n数据：{data}\n公钥：\n{key}\n\n\
                         用这条命令启动节点：\n  bsb-mesh serve --config {config}"
                    ),
                };
                Ok(Deployed { text, config: outcome.config_path.clone(), runs: true })
            }
        }
    }
}

pub struct Deployed {
    pub text: String,
    /// The config file that is in use now.
    pub config: PathBuf,
    /// False if the service was installed, but the node ended right after its start.
    pub runs: bool,
}

pub fn ended_text(log: &str, lang: Locale) -> String {
    let what = lang.pick(
        "The service was started, but the node ended again at once. It tries again every few seconds. Its last words:",
        "服务启动了，但节点马上就退出了。它每隔几秒会再试一次。最后几行日志：",
    );
    format!("{what}\n{log}")
}

pub fn failure_title(action: &Action, lang: Locale) -> String {
    match action {
        Action::Rename { .. } => lang.pick("The name was not changed", "名字没有改成"),
        Action::Statement(_) => lang.pick("Not published", "没有发布成功"),
        Action::Vote { .. } => lang.pick("The ballot was not cast", "没有投出去"),
        Action::Service(_) | Action::Uninstall { .. } => {
            lang.pick("The service did not do that", "服务操作没有成功")
        }
        Action::SaveConfig { .. } => lang.pick("The config was not saved", "配置没有保存"),
        Action::Deploy(_) => lang.pick("The deployment failed", "部署没有成功"),
        Action::Cosign => lang.pick("Nothing was seconded", "没有附议成功"),
        Action::BanList { .. } => lang.pick("The list was not signed", "清单没有签成"),
        Action::SaveSuspicious { .. } | Action::ExportChain { .. } => lang.pick("Not saved", "没有保存成功"),
        Action::Propose { .. } => lang.pick("The resolution was not proposed", "决议没有发起成功"),
        Action::Resign { .. } => lang.pick("The resignation was not sent", "退出申请没有发出"),
        Action::ImportChain { .. } => lang.pick("Not imported", "没有导入成功"),
    }
    .into()
}

pub async fn run_probe(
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

/// This machine, and what the chosen network will ask of it.
pub fn draw_check(
    f: &mut Frame,
    area: Rect,
    lang: Locale,
    host: &HostSpecs,
    probing: bool,
    preflight: Option<&PreflightReport>,
) {
    let mut lines: Vec<Line> = Vec::new();
    let h = host;

    lines.push(Line::from(Span::styled(
        lang.pick("● Detected Host Hardware", "● 本机硬件实测"),
        Style::default()
            .fg(ACCENT)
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
        Color::Reset,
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
        Color::Reset,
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
            GOOD,
        ));
    }
    lines.push(Line::from(""));

    lines.push(Line::from(Span::styled(
        lang.pick("● Target Network Footprint Estimate", "● 目标网络数据量预估"),
        Style::default()
            .fg(ACCENT)
            .add_modifier(Modifier::BOLD),
    )));
    if probing {
        lines.push(Line::from(Span::styled(
            lang.pick(
                "  ◐ Probing bootstrap peers for live per-site data volume...",
                "  ◐ 正在向目标网络引导节点探测各站点规模...",
            ),
            Style::default().fg(WARN),
        )));
    } else if let Some(rep) = preflight {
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
            SOFT,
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
            Color::Reset,
        ));
        lines.push(kv_line(
            lang.pick("  Steady DB ", "  稳态占盘  "),
            &format_bytes(rep.steady_total_db_bytes),
            Color::Reset,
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
                BAD
            } else {
                WARN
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
            Color::Reset,
        ));
        lines.push(Line::from(""));

        let (v_txt, v_col) = match rep.verdict {
            PreflightVerdict::Pass => (
                lang.pick(
                    "PASS: Host disk & RAM are plenty for smooth operation",
                    "✅ 评估通过：本机性能与空间充裕，可流畅部署",
                ),
                GOOD,
            ),
            PreflightVerdict::Warn => (
                lang.pick(
                    "WARN: Deployable with headroom/performance notices",
                    "⚠ 可部署（存在性能或余量提醒）",
                ),
                WARN,
            ),
            PreflightVerdict::Fail => (
                lang.pick(
                    "FAIL: Insufficient resources — deployment blocked early",
                    "✖ 资源不足：已拦截部署，避免白白下载后跑不起来",
                ),
                BAD,
            ),
        };
        lines.push(Line::from(Span::styled(
            format!(" {v_txt}"),
            Style::default().fg(v_col).add_modifier(Modifier::BOLD),
        )));
        for r in &rep.reasons {
            lines.push(Line::from(Span::styled(
                format!("  • {r}"),
                Style::default().fg(BAD),
            )));
        }
        for w in &rep.warnings {
            lines.push(Line::from(Span::styled(
                format!("  • {w}"),
                Style::default().fg(WARN),
            )));
        }
        if let Some(ref rec) = rep.recommendation {
            lines.push(Line::from(Span::styled(
                format!("  ★ {rec}"),
                Style::default().fg(GOOD),
            )));
        }
    } else {
        lines.push(Line::from(lang.pick(
            "  Waiting for probe results...",
            "  等待探测结果...",
        )));
    }

    let lines = flow_all(lines, area.width.saturating_sub(2), 4);
    let title = lang.pick("Will it run here?", "这台机器带得动吗");
    f.render_widget(Paragraph::new(lines).block(panel(title)), area);
}

fn kv_line(k: &str, v: &str, color: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{k}: "), Style::default().fg(SOFT)),
        Span::styled(v.to_string(), Style::default().fg(color)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        let mut c = Config::default();
        c.node.name = "old".into();
        c.node.trusted_proxies = vec!["172.16.0.0/12".into()];
        c.node.client_ip_header = "cf-connecting-ip".into();
        c.bsb_api.segment_cache_mb = 200;
        c
    }

    #[test]
    fn an_existing_config_only_gets_what_was_changed() {
        let mut c = config();
        let mut w = Wizard::new(Some(Path::new("x.toml")), Some(&c), &crate::tui::tests::host());
        assert_eq!(w.now.proxy_preset, ProxyPreset::Own);
        assert!(!onboarding::apply_node_overrides(&mut c, &w.overrides()).unwrap());

        w.now.public_url = "https://node.example.com".into();
        assert!(onboarding::apply_node_overrides(&mut c, &w.overrides()).unwrap());
        assert_eq!(c.node.public_url, "https://node.example.com");
        // Values that cannot be chosen here are still the operator's own.
        assert_eq!(c.node.trusted_proxies, ["172.16.0.0/12"]);
        assert_eq!((c.bsb_api.segment_cache_mb, c.node.name.as_str()), (200, "old"));

        w.now.proxy_preset = w.now.proxy_preset.next(true);
        onboarding::apply_node_overrides(&mut c, &w.overrides()).unwrap();
        assert_eq!(c.node.trusted_proxies, THIS_MACHINE);
    }

    #[test]
    fn a_new_config_gets_every_choice() {
        let w = Wizard::new(None, None, &crate::tui::tests::host());
        let o = w.overrides();
        assert_eq!(o.client_ip_header.as_deref(), Some("cf-connecting-ip"));
        assert_eq!(o.services, Some(vec!["Bilibili".to_string()]));
        assert!(o.listen.is_some() && o.name.is_some() && o.cache_mb.is_some() && o.hdd_index.is_some());
    }

    #[test]
    fn the_service_is_told_from_one_of_another_node() {
        let by_hand = "[Service]\nExecStart=/opt/bsb-mesh serve --config /srv/a.toml\n";
        assert!(runs_with(by_hand, Path::new("/srv/a.toml")) && !runs_with(by_hand, Path::new("/srv/b.toml")));
        let path = Path::new("/etc/bsb mesh/100%.toml");
        let ours = format!("ExecStart=\"/usr/bin/x\" serve --config {}", onboarding::systemd_quote_path(path).unwrap());
        assert!(runs_with(&ours, path) && !runs_with(&ours, Path::new("/etc/bsb")));
    }

    #[test]
    fn it_is_said_that_a_tunnel_is_not_included() {
        for lang in [Locale::En, Locale::ZhCn] {
            for p in [ProxyPreset::Cloudflare, ProxyPreset::NginxCaddy, ProxyPreset::Direct, ProxyPreset::Own] {
                // (What fits beside the name of the setting in a window of 80 columns.)
                assert!(crate::tui::theme::width(p.label(lang)) <= 21, "{}", p.label(lang));
            }
            assert!(ProxyPreset::Cloudflare.your_part("0.0.0.0:9876", lang).contains("http://127.0.0.1:9876"));
            assert!(ProxyPreset::Direct.your_part("127.0.0.1:9876", lang).contains("[::]:9876"));
            assert!(ProxyPreset::Direct.your_part("[::]:9876", lang).is_empty());
            let mut w = Wizard::new(None, None, &crate::tui::tests::host());
            let warned = |w: &Wizard| w.deploy(None).summary(lang).contains(lang.pick("not installed here", "这里不会安装"));
            assert!(warned(&w));
            w.now.proxy_preset = ProxyPreset::Direct;
            assert!(!warned(&w));
        }
    }

    #[test]
    fn presets_are_recognized() {
        for p in [ProxyPreset::Cloudflare, ProxyPreset::NginxCaddy, ProxyPreset::Direct] {
            let (proxies, header) = p.to_config_values().unwrap();
            assert_eq!(ProxyPreset::of_config(&proxies, &header), p);
        }
    }
}
