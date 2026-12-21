//! Page 5: the node's name and introduction, the service, and the config file (which is also
//! where a new node is set up).

use super::modal::{level_word, Modal, Pick};
use super::nodes::avatar;
use super::poll::{Action, ServiceOp, Work};
use super::theme::*;
use super::wizard::{self, Choices, DeployMode};
use super::{App, List};
use crate::i18n::Locale;
use crate::onboarding::DEFAULT_SERVICE_NAME;
use crate::preflight::PreflightReport;
use crate::protocol::{normalize_display_name, CouncilVoteChoice};
use crate::statements::{
    AvatarBody, MAX_ANNOUNCEMENT_DAYS, MAX_ANNOUNCEMENT_TEXT_CHARS, MAX_ANNOUNCEMENT_TITLE_CHARS,
    MAX_BIO_CHARS, MAX_LINK_BYTES,
};
use crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use serde_json::json;
use std::path::PathBuf;

/// What an input box asks for.
#[derive(Debug, Clone, PartialEq)]
pub enum Ask {
    Rename,
    Bio,
    Contact,
    Avatar,
    AnnouncementTitle,
    AnnouncementText,
    AnnouncementLink,
    AnnouncementDays,
    BallotReason { resolution_id: String, choice: CouncilVoteChoice },
    /// Page 3: a resolution of the anchor nodes, step by step.
    ProposeAdd,
    ProposeRemove { add: Vec<String> },
    ProposeReason { add: Vec<String>, remove: Vec<String> },
    RulesReason { to: u32 },
    ResignReason,
    ChainExport,
    ChainImport,
    /// Page 8.
    SuspiciousFile,
    BanListFile,
    NetworkFile,
    NewName,
    Listen,
    PublicUrl,
}

#[derive(Debug, Clone, Default)]
pub struct AnnouncementDraft {
    level: &'static str,
    title: String,
    text: String,
    link: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item {
    // Headings
    Interface,
    Node,
    Service,
    Config,
    // This program
    Language,
    Mouse,
    // The running node
    Name,
    Bio,
    Contact,
    Avatar,
    Announce,
    Withdraw,
    // The service
    Start,
    Restart,
    Stop,
    Uninstall,
    // The config file
    Network,
    Mode,
    NewName,
    Bilibili,
    YouTube,
    Listen,
    Proxy,
    PublicUrl,
    Cache,
    Hdd,
    Check,
    Save,
    Deploy,
}

impl Item {
    fn is_heading(self) -> bool {
        matches!(self, Item::Interface | Item::Node | Item::Service | Item::Config)
    }
}

/// Where the cursor starts if there is no node yet: below the two settings of the interface.
pub const FIRST_FOR_NEW_NODE: usize = 3;

fn items(app: &App) -> Vec<Item> {
    use Item::*;
    let w = &app.wizard;
    let mut out = vec![Interface, Language, Mouse];
    if app.online && app.target.token.is_some() {
        out.extend([Node, Name, Bio, Contact, Avatar]);
        if app.is_anchor() {
            out.extend([Announce, Withdraw]);
        }
    }
    if w.is_service && app.url_override.is_none() {
        out.push(Service);
        out.extend(if app.starting.service_active { &[Restart, Stop][..] } else { &[Start][..] });
        out.push(Uninstall);
    }
    out.push(Config);
    // (A config keeps its network.)
    if w.saved.is_none() {
        out.extend([Network, Mode, NewName]);
    }
    out.extend([Bilibili, YouTube, Listen, Proxy, PublicUrl, Cache, Hdd]);
    if w.saved.is_some() {
        out.push(Save);
    }
    out.push(Check);
    if w.saved.is_none() || w.systemd_available {
        out.push(Deploy);
    }
    out
}

/// The chosen line; a heading passes on to the line below it.
fn chosen_index(app: &App, items: &[Item]) -> usize {
    let at = app.setting_at.min(items.len() - 1);
    (at..items.len()).find(|i| !items[*i].is_heading()).unwrap_or(0)
}

pub fn working_text(action: &Action, lang: Locale) -> String {
    match action {
        Action::Service(ServiceOp::Stop | ServiceOp::Restart) => lang.pick(
            "The node finishes what it is doing. That can take up to half a minute.",
            "节点正在收尾，最多要半分钟左右。",
        ),
        Action::Deploy(_) => lang.pick("Setting up the node…", "正在部署…"),
        Action::Vote { .. } | Action::Propose { .. } | Action::Resign { .. } => {
            lang.pick("Signing and sending…", "正在签名并发送…")
        }
        Action::Cosign | Action::BanList { .. } => lang.pick(
            "Signing one by one (each statement costs a proof of work)…",
            "正在逐条签名（每一条都要算一次工作量证明）…",
        ),
        _ => lang.pick("Working…", "正在处理…"),
    }
    .into()
}

impl App {
    pub(super) fn on_settings_key(&mut self, code: KeyCode) {
        let items = items(self);
        let at = chosen_index(self, &items);
        match code {
            KeyCode::Enter | KeyCode::Char(' ') => self.change(items[at]),
            KeyCode::Up | KeyCode::Char('k') => {
                self.setting_at = (0..at).rev().find(|i| !items[*i].is_heading()).unwrap_or(at);
            }
            _ => self.setting_at = super::moved(at, items.len(), code),
        }
    }

    fn ask(&mut self, ask: Ask, title: &str, hint: &str, max_chars: usize, buffer: String) {
        self.modal = Modal::Input { title: title.into(), hint: hint.into(), max_chars, buffer, ask };
    }

    fn change(&mut self, item: Item) {
        let lang = self.lang;
        let one_site = lang.pick("A node hosts at least one site", "至少要托管一个站点");
        let w = &mut self.wizard.now;
        match item {
            Item::Interface | Item::Node | Item::Service | Item::Config => {}
            Item::Language => self.next_language(),
            Item::Mouse => self.toggle_mouse(),
            Item::Name => {
                let now = self.monitor.as_ref().map(|m| text(&m["node_name"])).unwrap_or_default();
                self.ask(
                    Ask::Rename,
                    lang.pick("Name of the node", "节点名字"),
                    lang.pick("Everyone sees it. Empty: no name.", "所有人都能看到。留空就是不要名字。"),
                    64,
                    now,
                );
            }
            Item::Bio => {
                let now = self.intros.get(&self.own_key()).map(|i| text(&i["bio"])).unwrap_or_default();
                self.ask(
                    Ask::Bio,
                    lang.pick("Introduction", "节点简介"),
                    lang.pick("One or two sentences about this node.", "用一两句话介绍这个节点。留空就是清掉。"),
                    MAX_BIO_CHARS,
                    now,
                );
            }
            Item::Contact => {
                let now = self.intros.get(&self.own_key()).map(|i| text(&i["contact"])).unwrap_or_default();
                self.ask(
                    Ask::Contact,
                    lang.pick("Contact of the operator", "运营者联系方式"),
                    lang.pick(
                        "An e-mail address or an https:// page, for appeals against bans or limits. Optional: empty publishes none.",
                        "邮箱或 https:// 开头的网页，供用户对封禁或限速提出申诉。可以不填：留空就是不公开。",
                    ),
                    crate::statements::MAX_LINK_BYTES,
                    now,
                );
            }
            Item::Avatar => {
                let hint = match lang {
                    Locale::En => format!(
                        "Draw it on the page {}/avatar, copy its code and paste it here. Empty: no picture.",
                        self.target.base_url
                    ),
                    Locale::ZhCn => format!(
                        "在网页 {}/avatar 画好，复制代码粘贴到这里。留空就是去掉头像。",
                        self.target.base_url
                    ),
                };
                self.ask(Ask::Avatar, lang.pick("Picture", "头像"), &hint, 1000, String::new());
            }
            Item::Announce => {
                self.modal = Modal::Choice {
                    title: lang.pick("What kind of announcement?", "哪种公告？").into(),
                    body: lang.pick("The whole network sees it.", "全网都会看到。").into(),
                    options: [('1', "info"), ('2', "maintenance"), ('3', "critical")]
                        .map(|(k, level)| (k, level_word(level, lang).0.to_string()))
                        .to_vec(),
                    pick: Pick::AnnouncementLevel,
                };
            }
            Item::Withdraw => self.confirm(
                lang.pick("Take the announcement back?", "撤回公告？"),
                lang.pick("Your announcement disappears from the whole network.", "你发布的公告会从全网消失。").into(),
                Action::Statement(json!({ "kind": "announcement", "withdraw": true })),
            ),
            Item::Start => self.ask_service(ServiceOp::Start),
            Item::Restart => self.ask_service(ServiceOp::Restart),
            Item::Stop => self.ask_service(ServiceOp::Stop),
            Item::Uninstall => {
                let (config, data_dir) = self.wizard.target_paths(self.config_path.as_deref());
                self.confirm(
                    lang.pick("Uninstall the service?", "卸载服务？"),
                    lang.pick(
                        "The node is stopped and no longer starts with the machine. Config, keys and database are kept.",
                        "节点会停止，开机也不再启动。配置、密钥和数据库都会保留。",
                    )
                    .into(),
                    Action::Uninstall { config, data_dir },
                );
            }
            Item::Network => {
                let w = &mut self.wizard;
                if w.builtin_mainnet_available && !w.use_builtin_mainnet {
                    w.use_builtin_mainnet = true;
                    self.start_probe();
                } else {
                    let now = w.network_file_path.clone();
                    self.ask(
                        Ask::NetworkFile,
                        lang.pick("Network file", "网络文件"),
                        lang.pick("Path of a .toml file describing the network.", "描述网络的 .toml 文件路径。"),
                        usize::MAX,
                        now,
                    );
                }
            }
            Item::Mode => {
                let w = &mut self.wizard;
                w.deploy_mode = match w.deploy_mode {
                    DeployMode::Local if w.systemd_available => DeployMode::Systemd,
                    _ => DeployMode::Local,
                };
                if !w.systemd_available {
                    self.banner = Some(lang.pick("This machine has no systemd", "这台机器没有 systemd").into());
                }
                self.recompute_preflight();
            }
            Item::NewName => {
                let now = w.node_name.clone();
                self.ask(
                    Ask::NewName,
                    lang.pick("Name of the node", "节点名字"),
                    lang.pick("Everyone sees it. May stay empty.", "所有人都能看到，可以留空。"),
                    64,
                    now,
                );
            }
            Item::Bilibili if w.enable_bilibili && !w.enable_youtube => self.banner = Some(one_site.into()),
            Item::YouTube if w.enable_youtube && !w.enable_bilibili => self.banner = Some(one_site.into()),
            Item::Bilibili => {
                w.enable_bilibili = !w.enable_bilibili;
                self.recompute_preflight();
            }
            Item::YouTube => {
                w.enable_youtube = !w.enable_youtube;
                self.recompute_preflight();
            }
            Item::Listen => {
                let now = w.listen_addr.clone();
                self.ask(
                    Ask::Listen,
                    lang.pick("Listen on", "监听地址"),
                    lang.pick(
                        "127.0.0.1:9876 for this machine only (behind a proxy), [::]:9876 for everyone.",
                        "127.0.0.1:9876 只给本机用（前面有反代时）；[::]:9876 对外开放。",
                    ),
                    64,
                    now,
                );
            }
            Item::Proxy => {
                let own = self.wizard.saved.as_ref().is_some_and(|s| s.proxy_preset == wizard::ProxyPreset::Own);
                let w = &mut self.wizard.now;
                w.proxy_preset = w.proxy_preset.next(own);
            }
            Item::PublicUrl => {
                let now = w.public_url.clone();
                self.ask(
                    Ask::PublicUrl,
                    lang.pick("Public address", "公网地址"),
                    lang.pick(
                        "For example https://node.example.com. Empty if the node cannot be reached from outside.",
                        "例如 https://node.example.com。外面访问不到的节点留空。",
                    ),
                    MAX_LINK_BYTES,
                    now,
                );
            }
            Item::Cache => {
                const SIZES: [usize; 6] = [0, 16, 32, 64, 128, 256];
                w.cache_mb = SIZES.into_iter().find(|s| *s > w.cache_mb).unwrap_or(0);
                self.recompute_preflight();
            }
            Item::Hdd => {
                w.hdd_index = !w.hdd_index;
                self.recompute_preflight();
            }
            Item::Check => self.start_probe(),
            Item::Save => {
                let Some(config) = self.config_path.clone() else { return };
                let changes = changes(&self.wizard.now, self.wizard.saved.as_ref(), lang);
                if changes.is_empty() {
                    self.banner = Some(lang.pick("Nothing was changed", "没有改动").into());
                    return;
                }
                let note = lang.pick("Comments in the file are lost.", "文件里手写的注释会丢失。");
                self.confirm(
                    lang.pick("Save these changes?", "保存这些改动？"),
                    format!("{}\n\n{}\n{note}", changes.join("\n"), config.display()),
                    Action::SaveConfig { config, overrides: self.wizard.overrides() },
                );
            }
            Item::Deploy => self.deploy(false),
        }
    }

    fn ask_service(&mut self, op: ServiceOp) {
        let lang = self.lang;
        let (title, body) = match op {
            ServiceOp::Start => (
                lang.pick("Start the service?", "启动服务？"),
                lang.pick("The node starts and goes on with its data.", "节点会启动，接着原来的数据继续。"),
            ),
            ServiceOp::Restart => (
                lang.pick("Restart the service?", "重启服务？"),
                lang.pick("Visitors get no answer for a short time.", "访客会有一小会儿访问不到。"),
            ),
            ServiceOp::Stop => (
                lang.pick("Stop the service?", "停止服务？"),
                lang.pick(
                    "The node no longer answers until it is started again (or the machine is).",
                    "节点不再应答，直到重新启动它（或者重启机器）。",
                ),
            ),
        };
        let command = format!("systemctl {} {DEFAULT_SERVICE_NAME}", op.verb());
        self.confirm(title, format!("{body}\n\n{command}"), Action::Service(op));
    }

    pub(super) fn on_pick(&mut self, pick: Pick, key: char) {
        match pick {
            Pick::Ballot { resolution_id } => self.on_ballot(resolution_id, key),
            Pick::AnnouncementLevel => {
                let level = match key {
                    '3' => "critical",
                    '2' => "maintenance",
                    _ => "info",
                };
                self.draft = AnnouncementDraft { level, ..AnnouncementDraft::default() };
                let lang = self.lang;
                self.ask(
                    Ask::AnnouncementTitle,
                    lang.pick("Title", "公告标题"),
                    lang.pick("One line that says it.", "一句话说清楚是什么事。"),
                    MAX_ANNOUNCEMENT_TITLE_CHARS,
                    String::new(),
                );
            }
        }
    }

    pub(super) fn on_input(&mut self, ask: Ask, value: String) {
        let lang = self.lang;
        let bad = |title: &str, why: &str| Modal::error(title, why);
        match ask {
            Ask::Rename => match normalize_display_name(&value) {
                Err(e) => self.modal = bad(lang.pick("This name does not work", "这个名字不行"), &e.to_string()),
                Ok(name) => {
                    let body = match (name.is_empty(), lang) {
                        (true, _) => lang.pick("The node will have no name.", "节点将没有名字。").into(),
                        (false, Locale::En) => format!("The node will be called \"{name}\", and all nodes are told."),
                        (false, Locale::ZhCn) => format!("节点改名为「{name}」，并告诉全网。"),
                    };
                    let action = Action::Rename { name, config: self.config_path.clone() };
                    self.confirm(lang.pick("Change the name?", "修改名字？"), body, action);
                }
            },
            Ask::Bio => {
                let body = if value.is_empty() {
                    lang.pick("The introduction is removed.", "简介会被清掉。").to_string()
                } else {
                    value.clone()
                };
                self.confirm(
                    lang.pick("Publish this introduction?", "发布这段简介？"),
                    body,
                    Action::Statement(json!({ "kind": "bio", "text": value })),
                );
            }
            Ask::Contact => {
                let contact = crate::statements::ContactBody { address: value.clone() };
                let fine = value.is_empty()
                    || crate::statements::StatementBody::Contact(contact).check_contact().is_ok();
                if !fine {
                    self.modal = bad(
                        lang.pick("This is no contact", "这不是联系方式"),
                        lang.pick(
                            "Write an e-mail address (name@example.org) or a page that starts with https://.",
                            "请写邮箱（name@example.org）或以 https:// 开头的网页地址。",
                        ),
                    );
                    return;
                }
                let body = if value.is_empty() {
                    lang.pick("The node will publish no contact.", "本节点将不公开联系方式。").to_string()
                } else {
                    match lang {
                        Locale::En => format!("{value}\n\nEveryone can see it, on every node's pages."),
                        Locale::ZhCn => format!("{value}\n\n所有人都能看到，全网各节点的页面上都会显示。"),
                    }
                };
                self.confirm(
                    lang.pick("Publish this contact?", "公开这个联系方式？"),
                    body,
                    Action::Statement(json!({ "kind": "contact", "address": value })),
                );
            }
            Ask::Avatar => {
                let (palette, pixels) = value.split_once('.').unwrap_or(("", ""));
                let picture = AvatarBody { palette: palette.into(), pixels: pixels.into() };
                if !value.is_empty() && picture.indices().is_none() {
                    self.modal = bad(
                        lang.pick("This is no picture", "这不是头像代码"),
                        lang.pick(
                            "Copy the whole code from the page /avatar.",
                            "请从 /avatar 页面复制完整的代码。有些终端一次粘贴不了太长，可以改用命令 bsb-mesh node set-avatar。",
                        ),
                    );
                    return;
                }
                self.confirm(
                    lang.pick("Publish this picture?", "发布这个头像？"),
                    if value.is_empty() {
                        lang.pick("The picture is removed.", "头像会被去掉。")
                    } else {
                        lang.pick("All nodes are told.", "会告诉全网。")
                    }
                    .into(),
                    Action::Statement(json!({ "kind": "avatar", "palette": palette, "pixels": pixels })),
                );
            }
            Ask::AnnouncementTitle => {
                if value.is_empty() {
                    self.banner = Some(lang.pick("An announcement needs a title", "公告得有标题").into());
                    return;
                }
                self.draft.title = value;
                self.ask(
                    Ask::AnnouncementText,
                    lang.pick("Text", "公告正文"),
                    lang.pick("May stay empty.", "可以留空。"),
                    MAX_ANNOUNCEMENT_TEXT_CHARS,
                    String::new(),
                );
            }
            Ask::AnnouncementText => {
                self.draft.text = value;
                self.ask(
                    Ask::AnnouncementLink,
                    lang.pick("Link", "链接"),
                    lang.pick("Starts with https://. May stay empty.", "以 https:// 开头，可以留空。"),
                    MAX_LINK_BYTES,
                    String::new(),
                );
            }
            Ask::AnnouncementLink => {
                self.draft.link = value;
                let hint = match lang {
                    Locale::En => format!("How many days it is shown, 1 to {MAX_ANNOUNCEMENT_DAYS}."),
                    Locale::ZhCn => format!("显示几天，1 到 {MAX_ANNOUNCEMENT_DAYS}。"),
                };
                self.ask(Ask::AnnouncementDays, lang.pick("Days", "显示天数"), &hint, 2, "7".into());
            }
            Ask::AnnouncementDays => {
                let Some(days) = value.parse::<u64>().ok().filter(|d| (1..=MAX_ANNOUNCEMENT_DAYS).contains(d)) else {
                    self.ask(
                        Ask::AnnouncementDays,
                        lang.pick("Days", "显示天数"),
                        &format!("1 – {MAX_ANNOUNCEMENT_DAYS}"),
                        2,
                        "7".into(),
                    );
                    return;
                };
                let d = self.draft.clone();
                let mut body = format!("[{}] {}", level_word(d.level, lang).0, d.title);
                for part in [&d.text, &d.link] {
                    if !part.is_empty() {
                        body += &format!("\n{part}");
                    }
                }
                body += &match lang {
                    Locale::En => format!("\n\nShown to the whole network for {days} day(s). It replaces your last one."),
                    Locale::ZhCn => format!("\n\n全网显示 {days} 天，会替换你上一条公告。"),
                };
                self.confirm(
                    lang.pick("Publish this?", "发布这条公告？"),
                    body,
                    Action::Statement(json!({
                        "kind": "announcement", "level": d.level, "title": d.title,
                        "text": d.text, "link": d.link, "days": days,
                    })),
                );
            }
            Ask::BallotReason { resolution_id, choice } => self.confirm_ballot(resolution_id, choice, value),
            Ask::ProposeAdd => self.on_propose_add(value),
            Ask::ProposeRemove { add } => self.on_propose_remove(add, value),
            Ask::ProposeReason { add, remove } => self.on_propose_reason(add, remove, value),
            Ask::RulesReason { to } => self.confirm_rules(to, value),
            Ask::ResignReason => self.confirm_resign(value),
            Ask::ChainExport => self.on_chain_file(false, value),
            Ask::ChainImport => self.on_chain_file(true, value),
            Ask::SuspiciousFile => {
                if value.is_empty() {
                    return;
                }
                let path = PathBuf::from(&value);
                let action = Action::SaveSuspicious { path: path.clone() };
                if path.exists() && !self.demo {
                    let body = format!("{value}\n\n{}", lang.pick("This file is there already. Write over it?", "这个文件已经有了，覆盖它？"));
                    self.confirm(lang.pick("Write over it?", "覆盖？"), body, action);
                } else {
                    self.act(action);
                }
            }
            Ask::BanListFile => {
                if value.is_empty() {
                    return;
                }
                self.modal = Modal::Working(lang.pick("Reading the list…", "正在读清单…").into());
                self.do_work(Work::BanPlan { file: value });
            }
            Ask::NetworkFile => {
                self.wizard.network_file_path = value;
                self.wizard.use_builtin_mainnet = false;
                self.start_probe();
            }
            Ask::NewName => match normalize_display_name(&value) {
                Ok(name) => self.wizard.now.node_name = name,
                Err(e) => self.modal = bad(lang.pick("This name does not work", "这个名字不行"), &e.to_string()),
            },
            Ask::Listen => match value.parse::<std::net::SocketAddr>() {
                Ok(_) => self.wizard.now.listen_addr = value,
                Err(_) => {
                    self.modal = bad(
                        lang.pick("This is no address", "地址格式不对"),
                        lang.pick("It needs an IP and a port: 127.0.0.1:9876", "要写 IP 和端口，例如 127.0.0.1:9876"),
                    );
                }
            },
            Ask::PublicUrl => {
                let url = value.trim_end_matches('/').to_string();
                let works = url::Url::parse(&url)
                    .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some());
                if url.is_empty() || works {
                    self.wizard.now.public_url = url;
                } else {
                    self.modal = bad(
                        lang.pick("This is no address", "地址格式不对"),
                        lang.pick("It starts with https:// or http://", "要以 https:// 或 http:// 开头"),
                    );
                }
            }
        }
    }

    /// Choose what the check of this machine recommends.
    pub(super) fn take_advice(&mut self, report: &PreflightReport) {
        let Some(sites) = &report.recommended_services else { return };
        let now = &mut self.wizard.now;
        now.enable_bilibili = sites.iter().any(|s| s.eq_ignore_ascii_case("Bilibili"));
        now.enable_youtube = sites.iter().any(|s| s.eq_ignore_ascii_case("YouTube"));
        now.cache_mb = 0;
        now.hdd_index = false;
        self.recompute_preflight();
        let done = "Changed. Choose \"deploy\" again.";
        self.banner = Some(self.lang.pick(done, "已改成推荐配置，再按一次部署").into());
    }
}

/// Name and value of a line of the config section.
fn value_of(item: Item, c: &Choices, lang: Locale) -> Option<(&'static str, String)> {
    let on = |b: bool| if b { lang.pick("yes", "开") } else { lang.pick("no", "关") }.to_string();
    let or_empty = |s: &str| if s.is_empty() { lang.pick("none", "无").to_string() } else { s.to_string() };
    Some(match item {
        Item::NewName => (lang.pick("Name", "名字"), or_empty(&c.node_name)),
        Item::Bilibili => ("Bilibili", on(c.enable_bilibili)),
        Item::YouTube => ("YouTube", on(c.enable_youtube)),
        Item::Listen => (lang.pick("Listen on", "监听地址"), c.listen_addr.clone()),
        Item::Proxy => (lang.pick("Visitors via", "访客入口"), c.proxy_preset.label(lang).into()),
        Item::PublicUrl => (lang.pick("Public URL", "公网地址"), or_empty(&c.public_url)),
        Item::Cache => (lang.pick("Cache", "内存缓存"), format!("{} MB", c.cache_mb)),
        Item::Hdd => (lang.pick("Hard disk", "机械硬盘"), on(c.hdd_index)),
        _ => return None,
    })
}

const CONFIG_VALUES: [Item; 8] = [
    Item::NewName,
    Item::Bilibili,
    Item::YouTube,
    Item::Listen,
    Item::Proxy,
    Item::PublicUrl,
    Item::Cache,
    Item::Hdd,
];

/// What differs from the config file, one line each.
fn changes(now: &Choices, saved: Option<&Choices>, lang: Locale) -> Vec<String> {
    let Some(saved) = saved else { return Vec::new() };
    CONFIG_VALUES
        .into_iter()
        .filter_map(|i| {
            let (name, new) = value_of(i, now, lang)?;
            let (_, old) = value_of(i, saved, lang)?;
            (new != old).then(|| format!("{name}: {old} → {new}"))
        })
        .collect()
}

pub fn draw(f: &mut Frame, area: Rect, app: &App) {
    let lang = app.lang;
    let items = items(app);
    let at = chosen_index(app, &items);
    let [left, right] =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(area);
    let block = panel(lang.pick("Settings", "设置"));
    let inner = block.inner(left);
    let fits = (inner.height as usize).max(1);
    // (The heading above the first line stays in view.)
    let first = if at + 2 <= fits { 0 } else { at + 2 - fits };
    let lines: Vec<Line> = items
        .iter()
        .enumerate()
        .skip(first.min(items.len().saturating_sub(fits)))
        .take(fits)
        .enumerate()
        .map(|(row, (i, item))| {
            if !item.is_heading() {
                app.spot_line(inner, row, List::Settings, i);
            }
            line_of(app, *item, i == at, inner.width as usize)
        })
        .collect();
    f.render_widget(Paragraph::new(lines).block(block), left);
    draw_side(f, right, app, items[at]);
}

fn line_of(app: &App, item: Item, here: bool, columns: usize) -> Line<'static> {
    let lang = app.lang;
    let w = &app.wizard;
    let intro = app.intros.get(&app.own_key());
    let none = || lang.pick("none", "无").to_string();
    let (name, value): (&str, String) = match item {
        Item::Interface => (lang.pick("This interface", "界面"), String::new()),
        Item::Language => ("语言 Language", lang.display_name().into()),
        Item::Mouse => (
            lang.pick("Mouse", "鼠标"),
            if app.mouse { lang.pick("on", "开") } else { lang.pick("off", "关") }.into(),
        ),
        Item::Node => (lang.pick("The running node", "运行中的节点"), String::new()),
        Item::Service => (lang.pick("Service", "后台服务"), String::new()),
        Item::Config if w.saved.is_some() => (lang.pick("Config file", "配置文件"), String::new()),
        Item::Config => (lang.pick("Set up a node", "部署节点"), String::new()),
        Item::Name => {
            let name = app.monitor.as_ref().map(|m| text(&m["node_name"])).filter(|n| !n.is_empty());
            (lang.pick("Name", "名字"), name.unwrap_or_else(none))
        }
        Item::Bio => {
            let bio = intro.map(|i| text(&i["bio"])).filter(|b| !b.is_empty());
            (lang.pick("Introduction", "简介"), bio.unwrap_or_else(none))
        }
        Item::Contact => {
            let contact = intro.map(|i| text(&i["contact"])).filter(|c| !c.is_empty());
            (lang.pick("Contact", "联系方式"), contact.unwrap_or_else(|| lang.pick("not published", "未公开").into()))
        }
        Item::Avatar => {
            let has = intro.is_some_and(|i| i["avatar"].is_object());
            (lang.pick("Picture", "头像"), if has { lang.pick("set", "已设置").into() } else { none() })
        }
        Item::Announce => (lang.pick("Announce something", "发布公告"), String::new()),
        Item::Withdraw => (lang.pick("Take it back", "撤回公告"), String::new()),
        Item::Start => (lang.pick("Start", "启动"), String::new()),
        Item::Restart => (lang.pick("Restart", "重启"), String::new()),
        Item::Stop => (lang.pick("Stop", "停止"), String::new()),
        Item::Uninstall => (lang.pick("Uninstall", "卸载"), String::new()),
        Item::Network => (
            lang.pick("Network", "加入网络"),
            if w.use_builtin_mainnet && w.builtin_mainnet_available {
                lang.pick("main network", "主网").into()
            } else if w.network_file_path.is_empty() {
                lang.pick("name a file", "请指定文件").into()
            } else {
                w.network_file_path.clone()
            },
        ),
        Item::Mode => (
            lang.pick("Runs as", "运行方式"),
            match w.deploy_mode {
                DeployMode::Systemd if w.is_root => lang.pick("service", "后台服务"),
                DeployMode::Systemd => lang.pick("service (needs sudo)", "后台服务（需要 sudo）"),
                DeployMode::Local => lang.pick("started by hand", "手动启动"),
            }
            .into(),
        ),
        Item::Check => (
            lang.pick("Check again", "重新评估"),
            if app.probing { lang.pick("asking…", "正在询问…").into() } else { String::new() },
        ),
        Item::Save => (lang.pick("Save the changes", "保存改动"), String::new()),
        Item::Deploy if w.is_service => {
            (lang.pick("Install this version and restart", "把服务换成这个版本"), String::new())
        }
        Item::Deploy if w.saved.is_some() => {
            (lang.pick("Run it as a service", "装成后台服务（开机自启）"), String::new())
        }
        Item::Deploy => (lang.pick("Deploy now", "开始部署"), String::new()),
        other => match value_of(other, &w.now, lang) {
            Some((name, mut value)) => {
                let site = if other == Item::Bilibili { "Bilibili" } else { "YouTube" };
                let data = app.probe.as_ref().and_then(|p| p.site_footprints.get(site));
                if let (Item::Bilibili | Item::YouTube, Some(d)) = (other, data) {
                    let bytes = d.genesis_segments.saturating_mul(680) + d.federated_events.saturating_mul(5_200);
                    value += &format!("  ≈ {}", size(bytes));
                }
                (name, value)
            }
            None => ("", String::new()),
        },
    };
    if item.is_heading() {
        return Line::from(Span::styled(format!(" {name}"), bold().fg(ACCENT)));
    }
    let changed = w.saved.as_ref().is_some_and(|s| value_of(item, &w.now, lang) != value_of(item, s, lang));
    let name = if value.is_empty() { name.to_string() } else { pad(name, 13) };
    let mark = if changed { "*" } else { " " };
    let all = pad(&format!("  {mark}{name} {value}"), columns);
    if here {
        return Line::from(Span::styled(all, chosen()));
    }
    let color = match item {
        Item::Uninstall | Item::Stop => BAD,
        Item::Save if !changes(&w.now, w.saved.as_ref(), lang).is_empty() => GOOD,
        Item::Deploy if w.saved.is_none() => GOOD,
        _ if changed => WARN,
        _ => Color::Reset,
    };
    Line::from(Span::styled(all, Style::default().fg(color)))
}

/// What belongs to the chosen line.
fn draw_side(f: &mut Frame, area: Rect, app: &App, item: Item) {
    let lang = app.lang;
    let mut lines: Vec<Line> = Vec::new();
    let title = match item {
        Item::Language => {
            lines.push(Line::from(lang.pick(" Enter changes it. So does L on any page.", " 按回车切换。在任何页面按 L 也可以。")));
            lines.push(Line::default());
            lines.push(Line::from(Span::styled(
                lang.pick(" It is remembered for the next time.", " 会记住，下次启动还是这个语言。"),
                soft(),
            )));
            lang.pick("Language", "语言")
        }
        Item::Mouse => {
            lines.push(Line::from(lang.pick(
                " On: click a line to choose it, click it again to open it; the wheel moves the cursor.",
                " 开：点一下选中，再点一下打开；滚轮上下移动。",
            )));
            lines.push(Line::default());
            lines.push(Line::from(lang.pick(
                " To mark text meanwhile hold Option (iTerm2) or Shift (Windows Terminal), or switch it off here.",
                " 开着的时候想选中文字复制：iTerm2 按住 Option，Windows 终端按住 Shift；也可以在这里关掉。",
            )));
            lang.pick("Mouse", "鼠标")
        }
        Item::Announce | Item::Withdraw => {
            let own = app.announcements.iter().find(|a| text(&a["anchor"]) == app.own_key());
            if let Some(a) = own {
                let (word, color) = level_word(a["level"].as_str().unwrap_or(""), lang);
                lines.push(Line::from(vec![
                    colored(format!(" {word}  "), color),
                    Span::styled(text(&a["title"]), bold()),
                ]));
                for part in ["text", "link"].map(|k| text(&a[k])).into_iter().filter(|t| !t.is_empty()) {
                    lines.push(Line::from(format!(" {part}")));
                }
            } else {
                lines.push(Line::from(Span::styled(
                    lang.pick(" This node has no announcement out.", " 本节点现在没有公告。"),
                    soft(),
                )));
            }
            lang.pick("Own announcement", "本节点的公告")
        }
        Item::Name | Item::Bio | Item::Contact | Item::Avatar => {
            let intro = app.intros.get(&app.own_key());
            let name = app.monitor.as_ref().map(|m| text(&m["node_name"])).unwrap_or_default();
            lines.push(Line::from(Span::styled(format!(" {name}"), bold())));
            if let Some(bio) = intro.map(|i| text(&i["bio"])).filter(|b| !b.is_empty()) {
                lines.push(Line::from(format!(" {bio}")));
            }
            if let Some(contact) = intro.map(|i| text(&i["contact"])).filter(|c| !c.is_empty()) {
                lines.push(Line::from(Span::styled(
                    format!(" {} {contact}", lang.pick("Contact:", "联系方式：")),
                    soft(),
                )));
            }
            let picture = intro
                .and_then(|i| serde_json::from_value::<AvatarBody>(i["avatar"].clone()).ok())
                .and_then(|a| avatar(&a));
            if let Some(rows) = picture {
                if area.width >= 36 && area.height as usize >= rows.len() + lines.len() + 4 {
                    lines.push(Line::default());
                    lines.extend(rows.into_iter().map(|mut r| {
                        r.spans.insert(0, Span::raw(" "));
                        r
                    }));
                }
            }
            lang.pick("Node profile", "节点资料")
        }
        Item::Start | Item::Restart | Item::Stop | Item::Uninstall => {
            let (word, color) = if app.starting.service_active {
                (lang.pick("running", "正在运行"), GOOD)
            } else {
                (lang.pick("not running", "没有运行"), WARN)
            };
            lines.push(field(lang.pick("Service", "服务"), 8, DEFAULT_SERVICE_NAME));
            lines.push(field(lang.pick("State", "状态"), 8, colored(word, color)));
            lines.push(Line::default());
            if !app.wizard.is_root {
                lines.push(Line::from(colored(
                    lang.pick(" This needs sudo: sudo bsb-mesh", " 需要用 sudo 启动本界面：sudo bsb-mesh"),
                    WARN,
                )));
            }
            lines.push(Line::from(Span::styled(" journalctl -u bsb-mesh -f", soft())));
            lang.pick("Service", "后台服务")
        }
        Item::Proxy => {
            let now = &app.wizard.now;
            let mut about = vec![lang
                .pick(
                    "What visitors pass through on their way to the node. The node only has to know it to tell them apart; with a wrong choice all of them look like one and are rate limited together.",
                    "访客经过什么连到节点。节点知道了才能认出每个访客；选错的话，所有人会被当成同一个人，一起被限流。",
                )
                .to_string()];
            about.push(now.proxy_preset.your_part(&now.listen_addr, lang));
            if now.proxy_preset == wizard::ProxyPreset::Cloudflare {
                about.push(
                    lang.pick(
                        "The official Docker image brings cloudflared along: give it CLOUDFLARE_TUNNEL_TOKEN at its start.",
                        "用官方 Docker 镜像的例外：镜像里带了 cloudflared，启动时填 CLOUDFLARE_TUNNEL_TOKEN 就行。",
                    )
                    .into(),
                );
                about.push(
                    lang.pick(
                        "Only the orange cloud, without a tunnel: choose this too if your own Nginx or Caddy stands in between. If Cloudflare connects to the node itself, its address ranges have to be in trusted_proxies in the config file.",
                        "只开橙云、不用隧道：中间有本机 Nginx / Caddy 的也选这个；Cloudflare 直接连节点的，要在配置文件的 trusted_proxies 里写上它的网段。",
                    )
                    .into(),
                );
            }
            for text in about.iter().filter(|t| !t.is_empty()) {
                lines.push(Line::from(format!(" {text}")));
                lines.push(Line::default());
            }
            if app.wizard.saved.as_ref().is_some_and(|s| s.proxy_preset != now.proxy_preset) {
                lines.push(Line::from(colored(lang.pick(" Not saved yet.", " 还没有保存。"), WARN)));
            }
            lang.pick("How visitors reach the node", "访客怎么连到节点")
        }
        _ if app.wizard.saved.is_none() || matches!(item, Item::Check | Item::Deploy) => {
            return wizard::draw_check(f, area, lang, &app.host_specs, app.probing, app.preflight.as_ref());
        }
        _ => {
            let about = match item {
                Item::Bilibili | Item::YouTube => lang.pick(
                    "A site that is switched on later is downloaded at the next start. Anchor nodes always host all sites.",
                    "新打开的站点会在下次启动时下载数据。锚点节点总是托管所有站点。",
                ),
                Item::Listen => lang.pick(
                    "Behind a proxy on this machine 127.0.0.1 is enough and safer.",
                    "前面有本机反代时，用 127.0.0.1 就够了，也更安全。",
                ),
                Item::PublicUrl => lang.pick(
                    "Other nodes and clients connect here.",
                    "其他节点和客户端通过它连过来。",
                ),
                Item::Cache => lang.pick(
                    "Keeps finished answers in memory. 0 switches it off.",
                    "把算好的结果留在内存里，0 表示不用。",
                ),
                Item::Hdd => lang.pick(
                    "A larger index that spares a spinning disk most of its jumps. Not needed on an SSD.",
                    "用更大的索引减少机械硬盘的寻道。固态硬盘不需要。",
                ),
                _ => "",
            };
            if let Some(path) = &app.config_path {
                lines.push(field(lang.pick("File", "文件"), 6, path.display().to_string()));
                lines.push(Line::default());
            }
            if !about.is_empty() {
                lines.push(Line::from(format!(" {about}")));
                lines.push(Line::default());
            }
            let changes = changes(&app.wizard.now, app.wizard.saved.as_ref(), lang);
            if changes.is_empty() {
                lines.push(Line::from(Span::styled(lang.pick(" Nothing is changed yet.", " 还没有改动。"), soft())));
            } else {
                lines.push(Line::from(colored(lang.pick(" Not saved yet:", " 还没有保存："), WARN)));
                lines.extend(changes.into_iter().map(|c| Line::from(format!("   {c}"))));
            }
            lang.pick("Config file", "配置文件")
        }
    };
    if let Some(e) = &app.config_error {
        lines.push(Line::default());
        lines.push(Line::from(colored(format!(" {}", clean(e)), WARN)));
    }
    let lines = flow_all(lines, area.width.saturating_sub(2), 1);
    f.render_widget(Paragraph::new(lines).block(panel(title)), area);
}
