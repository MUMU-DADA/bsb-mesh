//! The terminal interface of `bsb-mesh` (`bsb-mesh tui`, or just `bsb-mesh` in a terminal).
//!
//! Page 1 is made to be left open: what the node is doing right now. The others show the community
//! and its leaderboard, the peers, the council, a search, the node's log, and its settings
//! (including the first deployment). Wherever a contributor or a node is shown, its record can be
//! opened. All of it only reads what the node already offers over HTTP, plus the config file of
//! this machine.
//!
//! `poll` asks the node in the background and carries out what was confirmed; this file holds the
//! state and the keys; every page draws itself from that state.

mod chart;
mod community;
mod council;
mod demo;
mod detail;
mod guard;
mod live;
mod logs;
mod look;
mod modal;
mod monitor;
mod nodes;
mod poll;
mod search;
mod settings;
mod theme;
mod wizard;

use crate::config::{local_api_token_path_for, Config};
use crate::i18n::{
    active_locale, detect_tui_locale, save_tui_locale_pref, set_active_locale, user_lang_pref_path, Locale,
};
use crate::onboarding::{DEFAULT_SYSTEMD_CONFIG, DEFAULT_SYSTEMD_DATA_DIR};
use crate::preflight::{
    detect_host_specs, evaluate_preflight_with_locale, HostSpecs, NetworkFootprintProbe,
    PreflightReport, PreflightVerdict,
};
use crate::state::local_connect_url_for_listen;
use anyhow::Result;
use crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, KeyCode, KeyEvent,
    KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use detail::{Detail, Kind};
use live::{History, Own};
use look::Look;
use modal::Modal;
use poll::{Action, After, Event, HostNow, Starting, Target, Work};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::Rect;
use ratatui::{Frame, Terminal};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use theme::text;
use tokio::sync::mpsc::{self, UnboundedSender};
use tokio::sync::{watch, Notify};
use wizard::Wizard;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    Monitor,
    Community,
    Nodes,
    Council,
    Search,
    Logs,
    Settings,
    Guard,
}

impl Page {
    const ALL: [Page; 8] = [
        Page::Monitor,
        Page::Community,
        Page::Nodes,
        Page::Council,
        Page::Search,
        Page::Logs,
        Page::Settings,
        Page::Guard,
    ];

    fn name(self, lang: Locale) -> &'static str {
        match self {
            Page::Monitor => lang.pick("Monitor", "监视"),
            Page::Community => lang.pick("Community", "社区"),
            Page::Nodes => lang.pick("Nodes", "节点"),
            Page::Council => lang.pick("Council", "治理"),
            Page::Search => lang.pick("Search", "搜索"),
            Page::Logs => lang.pick("Log", "日志"),
            Page::Settings => lang.pick("Settings", "设置"),
            Page::Guard => lang.pick("Door", "门口"),
        }
    }

    /// The key that opens it.
    fn number(self) -> usize {
        self as usize + 1
    }

    fn step(self, by: usize) -> Self {
        Self::ALL[(self as usize + by) % Self::ALL.len()]
    }
}

/// The lists with a cursor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum List {
    Events,
    Board,
    Today,
    Peers,
    Anchors,
    Resolutions,
    Hits,
    Logs,
    Settings,
    Segments,
    Guard,
}

/// Something on the screen that can be clicked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spot {
    Page(Page),
    Line(List, usize),
    SearchBox,
}

/// Category and times of a segment, for the list of what is happening.
#[derive(Debug, Clone)]
struct SegmentNote {
    category: String,
    start: f64,
    end: f64,
}

const KEPT_SEGMENTS: usize = 2000;

/// What a peer said about its data when it was asked.
#[derive(Debug, Clone)]
enum PeerCheck {
    Asking,
    Failed(String),
    Answered(Box<Value>),
}

/// The ways to the background tasks.
struct Links {
    work: UnboundedSender<Work>,
    target: watch::Sender<Target>,
    refresh: Arc<Notify>,
}

struct App {
    lang: Locale,
    page: Page,
    links: Links,
    /// Everything comes from `demo`: no node, config or service of this machine is touched.
    demo: bool,

    // Where the node is
    url_override: Option<String>,
    config_path: Option<PathBuf>,
    /// The config exists, but could not be read.
    config_error: Option<String>,
    target: Target,

    // What is known of it
    online: bool,
    last_error: Option<String>,
    monitor: Option<Value>,
    history: History,
    network: Option<Value>,
    council: Option<Value>,
    announcements: Vec<Value>,
    host: HostNow,
    starting: Starting,
    segments: HashMap<String, SegmentNote>,
    intros: HashMap<String, Value>,
    /// Segments and keys that were asked about once already.
    asked: HashSet<String>,
    checks: HashMap<String, PeerCheck>,

    // What is on the screen
    /// The monitor page as it was when it was halted.
    frozen: Option<Box<(Option<Value>, History)>>,
    full_curve: bool,
    last_hour: bool,
    /// Number of the event the cursor is on (`None`: no cursor, the list just runs).
    event_at: Option<u64>,
    community: community::Community,
    peer_at: usize,
    resolution_at: usize,
    anchor_at: usize,
    /// The cursor is in the list of anchor nodes, not in that of the resolutions.
    on_anchors: bool,
    search: search::Search,
    /// Records that were opened, the newest on top of the page.
    details: Vec<Detail>,
    /// Where things are that can be clicked; filled in while drawing.
    spots: RefCell<Vec<(Rect, Spot)>>,
    /// Does the mouse work here (instead of marking text)?
    mouse: bool,
    /// Number of the log entry the cursor is on (`None`: the newest one).
    log_at: Option<u64>,
    log_filter: logs::Filter,
    setting_at: usize,
    modal: Modal,
    banner: Option<String>,
    draft: settings::AnnouncementDraft,
    guard: guard::Guard,
    should_quit: bool,

    // Setting a node up
    wizard: Wizard,
    host_specs: HostSpecs,
    probe: Option<NetworkFootprintProbe>,
    probing: bool,
    preflight: Option<PreflightReport>,
}

fn find_config(explicit: Option<PathBuf>) -> Option<PathBuf> {
    explicit.or_else(|| {
        ["config.toml", DEFAULT_SYSTEMD_CONFIG].into_iter().map(PathBuf::from).find(|p| p.exists())
    })
}

fn token_of(c: &Config) -> Option<String> {
    let own = c.node.local_api_token.trim();
    let token = if own.is_empty() {
        std::fs::read_to_string(local_api_token_path_for(&c.node.node_key_path)).ok()?
    } else {
        own.to_string()
    };
    Some(token.trim().to_string()).filter(|t| !t.is_empty())
}

/// Where the node of this config is reached, and whether the token may be used there.
fn target_of(config: Option<&Config>, url: Option<&str>) -> Target {
    let base_url = match (url, config) {
        (Some(u), _) => u.trim_end_matches('/').to_string(),
        (None, Some(c)) => local_connect_url_for_listen(&c.node.listen),
        (None, None) => "http://127.0.0.1:9876".into(),
    };
    let (data_dir, db_path) = match config {
        Some(c) => (wizard::data_dir_of(c), c.node.db_path.clone()),
        None => {
            let dir = PathBuf::from(if poll::is_systemd_host() { DEFAULT_SYSTEMD_DATA_DIR } else { "./data" });
            (dir.clone(), dir.join("bsb-mesh.db"))
        }
    };
    let token = config.filter(|_| poll::is_this_machine(&base_url)).and_then(token_of);
    Target { base_url, db_path, data_dir, token }
}

type Read = (Option<PathBuf>, Option<Config>, Option<String>);

fn read_config(path: Option<PathBuf>) -> Read {
    match path.as_deref().map(Config::load) {
        None => (None, None, None),
        Some(Ok(c)) => (path, Some(c), None),
        Some(Err(e)) => (path, None, Some(format!("{e:#}"))),
    }
}

impl App {
    fn new(
        (config_path, config, config_error): Read,
        url_override: Option<String>,
        lang: Locale,
        links: Links,
    ) -> Self {
        let target = target_of(config.as_ref(), url_override.as_deref());
        links.target.send_replace(target.clone());
        let host_specs = detect_host_specs(&target.data_dir, &target.db_path);
        let wizard = Wizard::new(config_path.as_deref(), config.as_ref(), &host_specs);
        // Without a node to look at, start where one is set up.
        let nothing_here = config_path.is_none() && url_override.is_none();
        App {
            lang,
            page: if nothing_here { Page::Settings } else { Page::Monitor },
            links,
            demo: false,
            url_override,
            config_path,
            config_error,
            target,
            online: false,
            last_error: None,
            monitor: None,
            history: History::default(),
            network: None,
            council: None,
            announcements: Vec::new(),
            host: HostNow::default(),
            starting: Starting::default(),
            segments: HashMap::new(),
            intros: HashMap::new(),
            asked: HashSet::new(),
            checks: HashMap::new(),
            frozen: None,
            full_curve: false,
            last_hour: false,
            event_at: None,
            community: community::Community::default(),
            peer_at: 0,
            resolution_at: 0,
            anchor_at: 0,
            on_anchors: false,
            search: search::Search::default(),
            details: Vec::new(),
            spots: RefCell::new(Vec::new()),
            mouse: true,
            log_at: None,
            log_filter: logs::Filter::All,
            // (A new node is set up below the settings of this interface.)
            setting_at: if nothing_here { settings::FIRST_FOR_NEW_NODE } else { 0 },
            modal: Modal::None,
            banner: None,
            draft: settings::AnnouncementDraft::default(),
            guard: guard::Guard::default(),
            should_quit: false,
            wizard,
            host_specs,
            probe: None,
            probing: false,
            preflight: None,
        }
    }

    /// The interface with a made-up node.
    fn new_demo(lang: Locale, links: Links) -> Self {
        let read = (Some(PathBuf::from("demo/config.toml")), Some(demo::config(lang)), None);
        let mut app = App::new(read, None, lang, links);
        app.demo = true;
        app.wizard.use_builtin_mainnet = true;
        app.wizard.systemd_available = true;
        app.wizard.deploy_mode = wizard::DeployMode::Systemd;
        (app.wizard.is_service, app.wizard.is_root) = (true, true);
        app.modal = Modal::Message {
            title: lang.pick("This is a demo", "这是演示").into(),
            body: lang
                .pick(
                    "The node and its data are made up. Try everything: voting, names, stopping the service. Nothing is really changed, and nothing is sent.\n\nEvery few minutes visitors are rate limited, a request fails, or a peer goes away, to show what that looks like.",
                    "节点和数据都是编的。可以随便按：投票、改名、停止服务，什么都不会真的改动，也不会联网。\n\n每隔几分钟会有访客被限流、请求出错或者节点断线，方便看看那是什么样子。",
                )
                .into(),
            is_error: false,
            offer_restart: false,
        };
        app
    }

    /// Read the config again after it was changed or created.
    fn reload(&mut self, path: PathBuf) {
        if self.demo {
            self.wizard.saved = Some(self.wizard.now.clone());
            return;
        }
        let (path, config, error) = read_config(Some(path));
        let is_root = self.wizard.is_root;
        self.target = target_of(config.as_ref(), self.url_override.as_deref());
        self.links.target.send_if_modified(|t| {
            let new = *t != self.target;
            *t = self.target.clone();
            new
        });
        self.links.refresh.notify_one();
        self.wizard = Wizard::new(path.as_deref(), config.as_ref(), &self.host_specs);
        self.wizard.is_root = is_root;
        (self.config_path, self.config_error) = (path, error);
        self.recompute_preflight();
    }

    /// This node's own key, once the node has answered.
    fn own_key(&self) -> String {
        self.network.as_ref().map(|n| text(&n["self_node"]["node_pubkey"])).unwrap_or_default()
    }

    fn is_anchor(&self) -> bool {
        self.network.as_ref().is_some_and(|n| n["trust"]["self_is_anchor"].as_bool() == Some(true))
    }

    fn peers(&self) -> &[Value] {
        self.network
            .as_ref()
            .and_then(|n| n["peers"]["list"].as_array())
            .map_or(&[], Vec::as_slice)
    }

    fn do_work(&self, w: Work) {
        let _ = self.links.work.send(w);
    }

    /// Carry out something that was confirmed.
    fn act(&mut self, action: Action) {
        self.modal = Modal::Working(settings::working_text(&action, self.lang));
        self.do_work(Work::Act(action, self.lang));
    }

    fn look(&self, l: Look) {
        self.do_work(Work::Look(l));
    }

    /// Once a second, whether something happened or not.
    fn on_second(&mut self) {
        if self.page == Page::Community && self.online {
            self.community_second();
        }
    }

    /// Remember that this place can be clicked.
    fn spot(&self, place: Rect, what: Spot) {
        self.spots.borrow_mut().push((place, what));
    }

    /// The same for line `row` of a list that is drawn into `area`.
    fn spot_line(&self, area: Rect, row: usize, list: List, index: usize) {
        if row < area.height as usize {
            self.spot(Rect { y: area.y + row as u16, height: 1, ..area }, Spot::Line(list, index));
        }
    }

    /// Ask what a key says about itself, once.
    fn want_intro(&mut self, key: &str) {
        if key.len() == 64 && self.asked.insert(format!("key:{key}")) {
            self.do_work(Work::Intro(key.to_string()));
        }
    }

    fn recompute_preflight(&mut self) {
        let dir = match self.demo {
            true => self.target.data_dir.clone(),
            false => self.wizard.target_paths(self.config_path.as_deref()).1,
        };
        self.host_specs = detect_host_specs(&dir, &dir.join("bsb-mesh.db"));
        self.preflight = self.probe.as_ref().map(|probe| {
            evaluate_preflight_with_locale(
                &self.host_specs,
                probe,
                &self.wizard.now.services(),
                self.is_anchor(),
                self.wizard.now.hdd_index,
                self.wizard.now.cache_mb,
                self.lang,
            )
        });
    }

    fn start_probe(&mut self) {
        self.probing = true;
        let w = &self.wizard;
        self.do_work(Work::Probe {
            use_builtin: w.use_builtin_mainnet && w.builtin_mainnet_available,
            network_file: if w.saved.is_some() { String::new() } else { w.network_file_path.clone() },
            config: self.config_path.clone(),
            lang: self.lang,
        });
    }

    fn deploy(&mut self, forced: bool) {
        let lang = self.lang;
        if let Some(e) = &self.config_error {
            let title = lang.pick("The config cannot be read", "配置文件读不了");
            self.modal = Modal::error(title, e);
            return;
        }
        if self.wizard.deploy_mode == wizard::DeployMode::Systemd && !self.wizard.is_root {
            self.modal = Modal::error(
                lang.pick("This needs sudo", "需要 sudo"),
                lang.pick(
                    "Setting up the service writes to /etc and /usr/local. Quit and start again with:\n  sudo bsb-mesh",
                    "安装服务要写系统目录。请先退出，再这样启动：\n  sudo bsb-mesh",
                ),
            );
            return;
        }
        if !forced {
            self.recompute_preflight();
            if let Some(report) = self.preflight.as_ref().filter(|r| r.verdict == PreflightVerdict::Fail) {
                self.modal = Modal::Blocked(Box::new(report.clone()));
                return;
            }
        }
        let plan = self.wizard.deploy(self.config_path.as_deref());
        if forced {
            return self.act(Action::Deploy(Box::new(plan)));
        }
        let title = lang.pick("Set the node up like this?", "这样部署？");
        self.confirm(title, plan.summary(lang), Action::Deploy(Box::new(plan)));
    }

    fn on_event(&mut self, ev: Event) {
        match ev {
            Event::Monitor { answer: Ok(m), own, .. } => {
                self.history.add_monitor(&m, &own);
                self.monitor = Some(m);
                self.online = true;
                self.last_error = None;
                self.ask_about_segments();
            }
            Event::Monitor { answer: Err(e), secs, .. } => {
                self.history.add_gap(secs);
                self.online = false;
                self.last_error = Some(e);
            }
            Event::Metrics { at_ms, text, own } => self.history.add_metrics(at_ms, &text, &own),
            Event::Network(n) => {
                self.network = Some(n);
                self.peer_at = self.peer_at.min(self.peers().len().saturating_sub(1));
                let me = self.own_key();
                self.want_intro(&me);
                if self.page == Page::Nodes {
                    self.ask_about_peer();
                }
            }
            Event::Council(c) => self.council = Some(c),
            Event::Announcements(a) => {
                self.announcements = a["announcements"].as_array().cloned().unwrap_or_default();
            }
            Event::Host(h) => self.host = h,
            Event::Starting(s) => {
                self.starting = s;
                // How far an import is can only be said when its size is known.
                if s.importing && self.probe.is_none() && !self.probing {
                    self.start_probe();
                }
            }
            Event::Segments(found) => {
                for s in found {
                    let note = SegmentNote {
                        category: text(&s["category"]),
                        start: s["startTime"].as_f64().unwrap_or(0.0),
                        end: s["endTime"].as_f64().unwrap_or(0.0),
                    };
                    self.segments.insert(text(&s["UUID"]), note);
                }
            }
            Event::Intro { key, answer } => {
                self.intros.insert(key, answer);
            }
            Event::PeerData { url, answer } => {
                let check = match answer {
                    Ok(v) => PeerCheck::Answered(Box::new(v)),
                    Err(e) => PeerCheck::Failed(theme::clean(&e)),
                };
                self.checks.insert(url, check);
            }
            Event::Seen { look, answer } => {
                let answer = answer.map_err(|e| theme::clean(&e));
                match &look {
                    Look::Today { .. } | Look::Board { .. } => self.community_seen(&look, answer),
                    Look::User { .. } | Look::Node { .. } => self.detail_seen(&look, answer),
                    Look::Find(wanted) => self.search_seen(wanted, answer),
                }
            }
            Event::Probe(found) => {
                self.probing = false;
                self.probe = Some(*found);
                self.recompute_preflight();
            }
            Event::Done(d) => self.on_done(d),
            Event::Guard(answer) => {
                self.guard.waiting = false;
                self.guard.data = Some(answer);
                let len = if self.guard.on_pending { guard::pending(self).len() } else { guard::suspicious(self).len() };
                self.guard.at = self.guard.at.min(len.saturating_sub(1));
            }
            Event::BanPlan { file, csv, answer } => self.on_ban_plan(file, csv, answer),
            Event::ListImpact { add, remove, reason, answer } => self.on_list_impact(add, remove, reason, answer),
        }
    }

    fn on_done(&mut self, mut d: poll::Done) {
        let mut offer_restart = false;
        match d.after {
            After::Nothing => {}
            After::Refresh => {
                // (The service may have been uninstalled.)
                let config = self.config_path.as_deref();
                self.wizard.is_service &= self.demo || config.is_some_and(wizard::is_service_config);
                // The introduction may be what was changed.
                self.asked.remove(&format!("key:{}", self.own_key()));
                self.links.refresh.notify_one();
                if self.page == Page::Guard {
                    self.ask_guard();
                }
            }
            After::Reload(path) => self.reload(path),
            After::ReloadAndOfferRestart(path) => {
                self.reload(path);
                offer_restart = self.wizard.is_service && self.starting.service_active;
                if !offer_restart {
                    d.body += self.lang.pick("\nIt counts once the node is restarted.", "\n重启节点后生效。");
                }
            }
        }
        self.modal = Modal::Message { title: d.title, body: d.body, is_error: d.is_error, offer_restart };
    }

    /// Category and times of the newest segments are not in the list itself.
    fn ask_about_segments(&mut self) {
        let Some(m) = &self.monitor else { return };
        if self.segments.len() > KEPT_SEGMENTS {
            // (This may be left open for weeks.)
            let shown: HashSet<String> = m["recent_events"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|e| text(&e["target_uuid"]))
                .collect();
            self.segments.retain(|id, _| shown.contains(id));
            self.asked.retain(|id| id.starts_with("key:") || shown.contains(id));
        }
        let mut wanted: Vec<String> = Vec::new();
        for e in m["recent_events"].as_array().into_iter().flatten() {
            let id = text(&e["target_uuid"]);
            let is_segment = text(&e["kind"]).starts_with("segment.");
            if is_segment && !id.is_empty() && !self.asked.contains(&id) && !wanted.contains(&id) {
                wanted.push(id);
            }
            if wanted.len() == 10 {
                break;
            }
        }
        if !wanted.is_empty() {
            self.asked.extend(wanted.iter().cloned());
            self.do_work(Work::Segments(wanted));
        }
    }

    fn ask_about_peer(&mut self) {
        if let Some(key) = self.peers().get(self.peer_at).map(|p| text(&p["node_pubkey"])) {
            self.want_intro(&key);
        }
    }

    fn open(&mut self, page: Page) {
        self.page = page;
        self.full_curve = false;
        self.details.clear();
        if page == Page::Community {
            self.ask_community();
        }
        if page == Page::Search && self.search.asked.is_none() {
            self.search.writing = true;
        }
        if page == Page::Settings && self.probe.is_none() && !self.probing {
            self.start_probe();
        }
        if page == Page::Nodes {
            self.ask_about_peer();
        }
        if page == Page::Guard {
            self.ask_guard();
        }
    }

    fn on_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        self.banner = None;
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('c') => self.should_quit = true,
                KeyCode::Char('u') if self.is_searching() => self.search.text.clear(),
                KeyCode::Char('u') => self.modal.clear_input(),
                _ => {}
            }
            return;
        }
        if !matches!(self.modal, Modal::None) {
            return self.on_modal_key(key.code);
        }
        if self.full_curve && key.code == KeyCode::Esc {
            self.full_curve = false;
            return;
        }
        if self.is_searching() && !matches!(key.code, KeyCode::Tab | KeyCode::BackTab) {
            return self.on_search_key(key.code);
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Char('Q') => self.should_quit = true,
            KeyCode::Char(c @ '1'..='8') => self.open(Page::ALL[c as usize - '1' as usize]),
            KeyCode::Char('/') => {
                self.open(Page::Search);
                self.search.write_anew();
            }
            KeyCode::Tab | KeyCode::Right => self.open(self.page.step(1)),
            KeyCode::BackTab | KeyCode::Left => self.open(self.page.step(Page::ALL.len() - 1)),
            KeyCode::Char('?') | KeyCode::Char('h') => self.modal = Modal::Help,
            KeyCode::Char('g') => self.modal = Modal::Announcements(0),
            KeyCode::Char('r') | KeyCode::Char('R') => {
                self.links.refresh.notify_one();
                if self.page == Page::Settings {
                    self.start_probe();
                }
                if self.page == Page::Guard {
                    self.ask_guard();
                }
                self.banner = Some(self.lang.pick("Asking again", "已重新读取").into());
            }
            KeyCode::Char('l') | KeyCode::Char('L') => self.next_language(),
            code if !self.details.is_empty() => self.on_detail_key(code),
            code => match self.page {
                Page::Monitor => self.on_monitor_key(code),
                Page::Community => self.on_community_key(code),
                Page::Search => self.on_search_key(code),
                Page::Nodes => self.on_nodes_key(code),
                Page::Council => self.on_council_key(code),
                Page::Logs => self.on_logs_key(code),
                Page::Settings => self.on_settings_key(code),
                Page::Guard => self.on_guard_key(code),
            },
        }
    }

    /// Do the keys go into the search box?
    fn is_searching(&self) -> bool {
        self.page == Page::Search && self.search.writing && self.details.is_empty()
    }

    fn next_language(&mut self) {
        self.lang = self.lang.next();
        set_active_locale(self.lang);
        if !self.demo {
            save_tui_locale_pref(self.lang);
        }
        self.recompute_preflight();
        self.banner = Some(self.lang.pick("English", "已切换为简体中文").into());
    }

    /// Switch the mouse on or off, for good.
    fn toggle_mouse(&mut self) {
        self.mouse = !self.mouse;
        if let (false, Some(path)) = (self.demo, mouse_pref_path()) {
            let _ = path.parent().map(std::fs::create_dir_all);
            let _ = std::fs::write(path, if self.mouse { "on\n" } else { "off\n" });
        }
    }

    fn on_mouse(&mut self, m: MouseEvent) {
        let key = match m.kind {
            MouseEventKind::ScrollDown => KeyCode::Down,
            MouseEventKind::ScrollUp => KeyCode::Up,
            MouseEventKind::Down(MouseButton::Left) => return self.on_click(m.column, m.row),
            _ => return,
        };
        // (The wheel does not turn the pages of a list, and changes nothing in a question.)
        if matches!(self.modal, Modal::None | Modal::Announcements(_)) {
            self.on_key(KeyEvent::new(key, KeyModifiers::NONE));
        }
    }

    fn on_click(&mut self, x: u16, y: u16) {
        if matches!(self.modal, Modal::Message { offer_restart: false, .. } | Modal::Help | Modal::Announcements(_)) {
            self.modal = Modal::None;
            return;
        }
        if !matches!(self.modal, Modal::None) {
            return;
        }
        // What was drawn last lies on top.
        let hit = self.spots.borrow().iter().rev().find(|(r, _)| r.contains((x, y).into())).map(|s| s.1);
        self.banner = None;
        match hit {
            Some(Spot::Page(page)) => self.open(page),
            Some(Spot::SearchBox) => self.search.writing = true,
            // The first click puts the cursor there, the next one opens it.
            Some(Spot::Line(list, index)) => {
                if self.point_at(list, index) {
                    self.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
                }
            }
            None => {}
        }
    }

    /// Put the cursor on a line. Was it there already?
    fn point_at(&mut self, list: List, index: usize) -> bool {
        let put = |at: &mut usize| std::mem::replace(at, index) == index;
        match list {
            List::Events => {
                let seq = self.shown_events().get(index).map(|e| theme::num(&e["ingest_seq"]));
                std::mem::replace(&mut self.event_at, seq) == seq
            }
            List::Board => !std::mem::take(&mut self.community.on_today) & put(&mut self.community.at),
            List::Today => {
                std::mem::replace(&mut self.community.on_today, true) & put(&mut self.community.today_at)
            }
            List::Peers => {
                let was = put(&mut self.peer_at);
                self.ask_about_peer();
                was
            }
            List::Anchors => std::mem::replace(&mut self.on_anchors, true) & put(&mut self.anchor_at),
            List::Resolutions => !std::mem::take(&mut self.on_anchors) & put(&mut self.resolution_at),
            List::Hits => !std::mem::take(&mut self.search.writing) & put(&mut self.search.at),
            List::Logs => {
                self.point_at_log(index);
                false
            }
            List::Settings => put(&mut self.setting_at),
            List::Segments => self.details.last_mut().is_some_and(|d| put(&mut d.at)),
            List::Guard => put(&mut self.guard.at),
        }
    }

    /// The events on the monitor page: the newest ones, or those of the moment it was halted.
    fn shown_events(&self) -> &[Value] {
        let m = match self.frozen.as_deref() {
            Some((m, _)) => m.as_ref(),
            None => self.monitor.as_ref(),
        };
        m.and_then(|m| m["recent_events"].as_array()).map_or(&[], Vec::as_slice)
    }

    /// The line of the cursor among the events; it stays on its event while new ones arrive.
    fn event_index(&self) -> Option<usize> {
        let (at, events) = (self.event_at?, self.shown_events());
        let last = events.len().checked_sub(1)?;
        Some(events.iter().position(|e| theme::num(&e["ingest_seq"]) <= at).unwrap_or(last))
    }

    fn on_monitor_key(&mut self, code: KeyCode) {
        let at = self.event_index();
        match code {
            KeyCode::Down | KeyCode::Up | KeyCode::PageDown | KeyCode::PageUp | KeyCode::Home | KeyCode::End
            | KeyCode::Char('j' | 'k')
                if !self.full_curve =>
            {
                let new = at.map_or(0, |at| moved(at, self.shown_events().len(), code));
                self.event_at = self.shown_events().get(new).map(|e| theme::num(&e["ingest_seq"]));
            }
            KeyCode::Esc => self.event_at = None,
            KeyCode::Enter | KeyCode::Char('v') => {
                let Some(e) = at.and_then(|i| self.shown_events().get(i)).cloned() else { return };
                let video = text(&e["video_id"]);
                if code != KeyCode::Enter {
                    return self.find(&video);
                }
                let kind = if e["actor_kind"] == "node" { Kind::Node } else { Kind::User };
                self.open_detail(kind, &text(&e["actor_id"]));
            }
            KeyCode::Char(' ') => {
                self.frozen = match self.frozen.take() {
                    Some(_) => None,
                    None => Some(Box::new((self.monitor.clone(), self.history.clone()))),
                };
            }
            KeyCode::Char('f') => self.full_curve = !self.full_curve,
            KeyCode::Char('t') => self.last_hour = !self.last_hour,
            _ => {}
        }
    }
}

/// The first line shown of a list with room for `fits` lines, so that the cursor is in sight.
fn first_shown(at: usize, fits: usize) -> usize {
    (at + 1).saturating_sub(fits)
}

fn mouse_pref_path() -> Option<PathBuf> {
    Some(user_lang_pref_path()?.with_file_name("mouse"))
}

/// Move a cursor over `len` lines.
fn moved(at: usize, len: usize, code: KeyCode) -> usize {
    let last = len.saturating_sub(1);
    match code {
        KeyCode::Down | KeyCode::Char('j') => (at + 1).min(last),
        KeyCode::Up | KeyCode::Char('k') => at.saturating_sub(1),
        KeyCode::PageDown => (at + 10).min(last),
        KeyCode::PageUp => at.saturating_sub(10),
        KeyCode::Home => 0,
        KeyCode::End => last,
        _ => at,
    }
}

fn draw(f: &mut Frame, app: &App) {
    app.spots.borrow_mut().clear();
    monitor::draw_screen(f, app);
    modal::draw(f, app);
}

struct TerminalGuard;

fn leave_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), DisableMouseCapture, DisableBracketedPaste, LeaveAlternateScreen);
}

/// Ask the terminal for clicks and the wheel only. (What comes with the library also reports every
/// movement, and over SSH each of them would be sent and answered for nothing.)
fn enable_mouse() -> io::Result<()> {
    #[cfg(unix)]
    return execute!(io::stdout(), crossterm::style::Print("\x1b[?1000h\x1b[?1006h"));
    #[cfg(not(unix))]
    execute!(io::stdout(), event::EnableMouseCapture)
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode()?;
        let guard = Self;
        execute!(io::stdout(), EnterAlternateScreen, EnableBracketedPaste)?;
        Ok(guard)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        leave_terminal();
    }
}

/// Launch the interactive full-screen terminal interface (`demo`: with a made-up node).
pub async fn run_tui(
    explicit_config: Option<PathBuf>,
    url_override: Option<String>,
    cli_lang: Option<Locale>,
    demo: bool,
) -> Result<()> {
    set_active_locale(detect_tui_locale(cli_lang));

    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        leave_terminal();
        before(info);
    }));
    let _guard = TerminalGuard::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    terminal.clear()?;

    let (work_tx, work_rx) = mpsc::unbounded_channel();
    let (event_tx, mut events) = mpsc::unbounded_channel();
    let own = Arc::new(Mutex::new(Own::default()));
    let refresh = Arc::new(Notify::new());
    let read = if demo { (None, None, None) } else { read_config(find_config(explicit_config)) };
    let (target_tx, target_rx) = watch::channel(target_of(read.1.as_ref(), url_override.as_deref()));
    let links = Links { work: work_tx, target: target_tx, refresh: refresh.clone() };
    let mut app = if demo {
        tokio::spawn(demo::run(active_locale(), work_rx, event_tx));
        App::new_demo(active_locale(), links)
    } else {
        tokio::spawn(poll::watch_node(target_rx.clone(), refresh, event_tx.clone(), own.clone()));
        tokio::spawn(poll::work(work_rx, target_rx, event_tx, own));
        App::new(read, url_override, active_locale(), links)
    };
    if app.page == Page::Settings {
        app.start_probe();
    }

    // Keys are read on a thread of their own, so that the screen is only drawn when there is
    // something new: this is meant to be left open on small machines.
    let (key_tx, mut keys) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        while let Ok(ev) = event::read() {
            if key_tx.send(ev).is_err() {
                break;
            }
        }
    });

    let mut second = tokio::time::interval(Duration::from_secs(1));
    let mut mouse = false;
    app.mouse = demo || !mouse_pref_path().and_then(|p| std::fs::read_to_string(p).ok()).is_some_and(|s| s.trim() == "off");
    while !app.should_quit {
        if app.mouse != mouse {
            mouse = app.mouse;
            match mouse {
                true => enable_mouse()?,
                false => execute!(io::stdout(), DisableMouseCapture)?,
            }
        }
        terminal.draw(|f| draw(f, &app))?;
        tokio::select! {
            Some(ev) = events.recv() => {
                app.on_event(ev);
                while let Ok(ev) = events.try_recv() {
                    app.on_event(ev);
                }
            }
            key = keys.recv() => match key {
                Some(event::Event::Key(key)) => app.on_key(key),
                Some(event::Event::Mouse(m)) => app.on_mouse(m),
                Some(event::Event::Paste(text)) if app.is_searching() => app.search.paste(&text),
                Some(event::Event::Paste(text)) => app.modal.paste(&text),
                Some(_) => {}
                // The terminal is gone.
                None => break,
            },
            _ = second.tick() => app.on_second(),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
