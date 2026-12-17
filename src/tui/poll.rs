//! The background side: asking the node again and again, and doing what was confirmed.
//!
//! Nothing here touches the screen. Everything comes back as an [`Event`], so the pages stay
//! usable while a slow node answers or the service takes its time to stop.

use super::live::Own;
use super::look::{node_fits, Look, Site, Wanted, NODE_LIST_DAYS};
use super::theme::{now_ms, num};
use super::wizard::{self, Deploy};
use crate::config::Config;
use crate::council_client;
use crate::db::genesis::inspect_bootstrap_staging_progress;
use crate::i18n::Locale;
use crate::onboarding::{
    self, NodeOverrides, SystemdUninstallRequest, DEFAULT_SERVICE_NAME, DEFAULT_SYSTEMD_BIN,
    DEFAULT_SYSTEMD_UNIT_DIR,
};
use crate::preflight::{self, NetworkFootprintProbe};
use crate::protocol::CouncilVoteChoice;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::{watch, Notify};

const EVERY: Duration = Duration::from_secs(1);
/// Rounds (seconds) between two looks at what changes less often.
const SPEEDS_EVERY: u64 = 5;
const NETWORK_EVERY: u64 = 10;
const ANNOUNCEMENTS_EVERY: u64 = 60;
/// While the node answers, whether it runs as a service is of little interest.
const SERVICE_EVERY: u64 = 60;
/// Peers asked at the same time when data is compared.
const PEERS_AT_ONCE: usize = 4;

/// The node that is watched.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub base_url: String,
    pub db_path: PathBuf,
    pub data_dir: PathBuf,
    /// Only set when `base_url` is this machine: the token must not be shown to anyone else.
    pub token: Option<String>,
}

pub fn is_this_machine(base_url: &str) -> bool {
    url::Url::parse(base_url).is_ok_and(|u| match u.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    })
}

/// How this machine is doing (known only when the node runs here).
#[derive(Debug, Clone, Copy, Default)]
pub struct HostNow {
    pub ram_total: Option<u64>,
    pub disk_total: Option<u64>,
    pub disk_free: Option<u64>,
    pub load: Option<f64>,
    pub cores: usize,
}

/// What can be seen of a node that does not answer.
#[derive(Debug, Clone, Copy, Default)]
pub struct Starting {
    pub importing: bool,
    pub staging_bytes: u64,
    pub service_active: bool,
}

/// What to do after something was done.
#[derive(Debug, Clone, PartialEq)]
pub enum After {
    Nothing,
    /// Read this config anew.
    Reload(PathBuf),
    /// The same, and it only counts once the service was restarted.
    ReloadAndOfferRestart(PathBuf),
    /// Ask the node anew at once.
    Refresh,
}

#[derive(Debug, Clone)]
pub struct Done {
    pub title: String,
    pub body: String,
    pub is_error: bool,
    pub after: After,
}

#[derive(Debug)]
pub enum Event {
    Monitor { answer: Result<Value, String>, own: Own, secs: usize },
    Metrics { at_ms: u64, text: String, own: Own },
    Network(Value),
    Council(Value),
    Announcements(Value),
    Host(HostNow),
    Starting(Starting),
    Segments(Vec<Value>),
    Intro { key: String, answer: Value },
    PeerData { url: String, answer: Result<Value, String> },
    /// The answer to a look; `null` if the node knows nothing of it.
    Seen { look: Look, answer: Result<Value, String> },
    Probe(Box<NetworkFootprintProbe>),
    Done(Done),
}

/// Things the pages ask for.
#[derive(Debug, Clone)]
pub enum Work {
    Segments(Vec<String>),
    Intro(String),
    ComparePeers(Vec<String>),
    Look(Look),
    Probe { use_builtin: bool, network_file: String, config: Option<PathBuf>, lang: Locale },
    Act(Action, Locale),
}

#[derive(Debug, Clone)]
pub enum Action {
    Rename { name: String, config: Option<PathBuf> },
    Statement(Value),
    Vote { config: PathBuf, resolution_id: String, choice: CouncilVoteChoice, reason: String },
    Service(ServiceOp),
    Uninstall { config: PathBuf, data_dir: PathBuf },
    SaveConfig { config: PathBuf, overrides: NodeOverrides },
    Deploy(Box<Deploy>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceOp {
    Start,
    Restart,
    Stop,
}

impl ServiceOp {
    pub fn verb(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Restart => "restart",
            Self::Stop => "stop",
        }
    }
}

/// Requests to the watched node, counted so that they can be taken out of its traffic.
#[derive(Clone)]
struct Node {
    target: Target,
    client: reqwest::Client,
    /// For what somebody waits for: a search on a slow disk takes its time.
    patient: reqwest::Client,
    own: Arc<Mutex<Own>>,
}

impl Node {
    fn new(target: Target, own: Arc<Mutex<Own>>) -> Self {
        let near = is_this_machine(&target.base_url);
        let client = http(near, Duration::from_secs(4));
        Node { target, client, patient: http(near, Duration::from_secs(45)), own }
    }

    fn own(&self) -> Own {
        *self.own.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn get(&self, path: &str, query: &[(&str, String)]) -> Result<reqwest::Response> {
        Ok(self.send(&self.client, path, query).await?.error_for_status()?)
    }

    /// The answer to a question somebody waits for; `null` if there is nothing of the kind.
    async fn ask(&self, path: &str, query: &[(&str, String)]) -> Result<Value> {
        let resp = self.send(&self.patient, path, query).await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(Value::Null);
        }
        let body = resp.text().await?;
        if !status.is_success() {
            bail!("{}", if body.trim().is_empty() { status.to_string() } else { body.trim().to_string() });
        }
        Ok(serde_json::from_str(&body)?)
    }

    async fn send(
        &self,
        client: &reqwest::Client,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<reqwest::Response> {
        let mut req = client.get(format!("{}{path}", self.target.base_url)).query(query);
        if let Some(t) = &self.target.token {
            req = req.bearer_auth(t);
        }
        let asked = Instant::now();
        let resp = req.send().await?;
        self.own
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .add(asked.elapsed().as_millis() as u64);
        Ok(resp)
    }

    async fn json(&self, path: &str) -> Result<Value> {
        Ok(self.get(path, &[]).await?.json().await?)
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        let Some(token) = &self.target.token else {
            bail!("the node's local token is not readable: run this with sudo");
        };
        let resp = http(true, Duration::from_secs(20))
            .post(format!("{}{path}", self.target.base_url))
            .bearer_auth(token)
            .json(body)
            .send()
            .await
            .with_context(|| format!("cannot reach {}", self.target.base_url))?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            bail!("{status}: {}", text.trim());
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
    }
}

fn http(this_machine: bool, timeout: Duration) -> reqwest::Client {
    let mut b = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(2))
        .redirect(reqwest::redirect::Policy::none());
    if this_machine {
        // A proxy from the environment cannot lead back here.
        b = b.no_proxy();
    }
    b.build().unwrap_or_default()
}

/// The first useful line of an error, without the address it repeats.
fn plain(e: &anyhow::Error) -> String {
    e.chain().last().map(|c| c.to_string()).unwrap_or_else(|| e.to_string())
}

/// Ask the node again and again until the program ends.
pub async fn watch_node(
    mut target: watch::Receiver<Target>,
    refresh: Arc<Notify>,
    events: UnboundedSender<Event>,
    own: Arc<Mutex<Own>>,
) {
    let mut node = Node::new(target.borrow_and_update().clone(), own.clone());
    let mut next = tokio::time::Instant::now();
    let (mut round, mut heard) = (0u64, Instant::now());
    let mut was_online = false;
    let mut service_active = false;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(next) => {}
            _ = refresh.notified() => round = 0,
            changed = target.changed() => {
                if changed.is_err() {
                    return;
                }
                node = Node::new(target.borrow_and_update().clone(), own.clone());
                round = 0;
            }
        }
        next = tokio::time::Instant::now() + EVERY;

        let before = node.own();
        let answer = node.json("/api/localMonitor").await;
        let online = answer.is_ok();
        let secs = heard.elapsed().as_secs_f32().round() as usize;
        heard = Instant::now();
        let gone = events
            .send(Event::Monitor { answer: answer.map_err(|e| plain(&e)), own: before, secs })
            .is_err();
        if gone {
            return;
        }
        if online && !was_online {
            round = 0;
        }
        was_online = online;
        let due = |every: u64| round % every == 0;

        if due(SPEEDS_EVERY) {
            if online {
                let own = node.own();
                if let Ok(resp) = node.get("/metrics", &[]).await {
                    if let Ok(text) = resp.text().await {
                        let _ = events.send(Event::Metrics { at_ms: now_ms(), text, own });
                    }
                }
            }
            let (t, ask_systemd) = (node.target.clone(), !online || due(SERVICE_EVERY));
            let seen = tokio::task::spawn_blocking(move || {
                let service = if ask_systemd { is_service_active() } else { service_active };
                (look_around(&t), look_for_import(&t, online), service)
            });
            if let Ok((host, (importing, staging_bytes), service)) = seen.await {
                service_active = service;
                let starting = Starting { importing, staging_bytes, service_active };
                let _ = events.send(Event::Host(host));
                let _ = events.send(Event::Starting(starting));
            }
        }
        if online && due(NETWORK_EVERY) {
            if let Ok(v) = node.json("/fed/v1/network").await {
                let me = v["self_node"]["node_pubkey"].as_str().unwrap_or("").to_string();
                let _ = events.send(Event::Network(v));
                let path = format!("/fed/v1/council?detail=1&include_closed=1&voter={me}");
                if let Ok(v) = node.json(&path).await {
                    let _ = events.send(Event::Council(v));
                }
            }
        }
        if online && due(ANNOUNCEMENTS_EVERY) {
            if let Ok(v) = node.json("/mesh/v1/announcements").await {
                let _ = events.send(Event::Announcements(v));
            }
        }
        round += 1;
    }
}

/// The first data of a node is being fetched, and so much of it is written.
fn look_for_import(t: &Target, online: bool) -> (bool, u64) {
    if online || !is_this_machine(&t.base_url) {
        return (false, 0);
    }
    inspect_bootstrap_staging_progress(&t.db_path)
}

fn look_around(t: &Target) -> HostNow {
    let mut host = HostNow::default();
    if is_this_machine(&t.base_url) {
        host.ram_total = preflight::detect_ram_bytes().0;
        (host.disk_total, host.disk_free) =
            preflight::detect_disk_bytes(&preflight::deepest_existing_ancestor(&t.data_dir));
        host.load = std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|s| s.split_whitespace().next()?.parse().ok());
        host.cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    }
    host
}

pub fn is_systemd_host() -> bool {
    cfg!(target_os = "linux") && Path::new("/run/systemd/system").exists()
}

fn is_service_active() -> bool {
    is_systemd_host()
        && Command::new("systemctl")
            .args(["is-active", "--quiet", &format!("{DEFAULT_SERVICE_NAME}.service")])
            // (Without root it may complain, right across the screen.)
            .output()
            .is_ok_and(|o| o.status.success())
}

/// Do what the pages ask for, each thing on its own.
pub async fn work(
    mut wanted: UnboundedReceiver<Work>,
    target: watch::Receiver<Target>,
    events: UnboundedSender<Event>,
    own: Arc<Mutex<Own>>,
) {
    while let Some(w) = wanted.recv().await {
        let node = Node::new(target.borrow().clone(), own.clone());
        let events = events.clone();
        tokio::spawn(async move {
            match w {
                Work::Segments(ids) => {
                    let list = json!(ids).to_string();
                    if let Ok(resp) = node.get("/api/segmentInfo", &[("UUIDs", list)]).await {
                        if let Ok(found) = resp.json().await {
                            let _ = events.send(Event::Segments(found));
                        }
                    }
                }
                Work::Intro(key) => {
                    if let Ok(answer) = node.json(&format!("/mesh/v1/statements/{key}")).await {
                        let _ = events.send(Event::Intro { key, answer });
                    }
                }
                Work::ComparePeers(urls) => compare_peers(urls, &events).await,
                Work::Look(look) => {
                    let answer = match (&look, look.question()) {
                        (Look::Find(wanted), _) => Ok(find(&node, wanted).await),
                        (_, Some((path, query))) => node.ask(path, &query).await.map_err(|e| plain(&e)),
                        (_, None) => return,
                    };
                    let _ = events.send(Event::Seen { look, answer });
                }
                Work::Probe { use_builtin, network_file, config, lang } => {
                    let found =
                        wizard::run_probe(use_builtin, &network_file, config.as_deref(), lang).await;
                    let _ = events.send(Event::Probe(Box::new(found)));
                }
                Work::Act(action, lang) => {
                    let title = wizard::failure_title(&action, lang);
                    let done = act(&node, action, lang).await.unwrap_or_else(|e| Done {
                        title,
                        body: format!("{e:#}"),
                        is_error: true,
                        after: After::Nothing,
                    });
                    let _ = events.send(Event::Done(done));
                }
            }
        });
    }
}

/// Most pages of the node list that are searched (50 nodes each).
const NODE_PAGES: u64 = 6;

/// Ask everything a search text can mean and put the answers together.
async fn find(node: &Node, wanted: &Wanted) -> Value {
    let (mut users, mut nodes, mut segments) = (Vec::new(), Vec::new(), Vec::new());
    let (mut locks, mut trouble, mut slow_names) = (Value::Null, Vec::new(), false);
    let mut note = |r: Result<Value>| {
        r.unwrap_or_else(|e| {
            trouble.push(plain(&e));
            Value::Null
        })
    };
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();

    if let Some(name) = &wanted.name {
        // (Names of one or two characters, common in Chinese, are only searched for as a whole.)
        let exact = name.chars().count() < 3;
        let q = [("username", name.clone()), ("exact", exact.to_string())];
        users = match node.ask("/api/userID", &q).await {
            Ok(v) => list(&v),
            Err(e) if e.downcast_ref::<reqwest::Error>().is_some_and(|e| e.is_timeout()) => {
                slow_names = true;
                Vec::new()
            }
            Err(e) => list(&note(Err(e))),
        };
        for page in 1..=NODE_PAGES {
            let q = [
                ("days", NODE_LIST_DAYS.to_string()),
                ("sort", "submissions".to_string()),
                ("page", page.to_string()),
                ("limit", "50".to_string()),
            ];
            let v = note(node.ask("/api/nodeStats", &q).await);
            nodes.extend(list(&v["rows"]).into_iter().filter(|n| node_fits(n, name)));
            if page >= num(&v["pagination"]["totalPages"]) {
                break;
            }
        }
    }
    if let Some((id, site)) = &wanted.video {
        let site = if *site == Site::YouTube { "YouTube" } else { "Bilibili" };
        let video = [("videoID", id.clone()), ("service", site.to_string())];
        let mut q = video.to_vec();
        // Everything there is, also what was voted down or hidden.
        q.extend([
            ("actionTypes", r#"["skip","mute","full","poi","chapter"]"#.to_string()),
            ("limit", "100".to_string()),
            ("minVotes", i32::MIN.to_string()),
            ("sortBy", "startTime".to_string()),
        ]);
        match node.ask("/api/searchSegments", &q).await {
            Ok(v) => segments = list(&v["segments"]),
            // (Perhaps it was a name after all, and this site is not hosted here.)
            Err(_) if wanted.name.is_some() => {}
            Err(e) => drop(note(Err(e))),
        }
        locks = node.ask("/api/lockCategories", &video).await.unwrap_or(Value::Null);
    }
    if let Some(id) = &wanted.id {
        segments = list(&note(node.ask("/api/segmentInfo", &[("UUID", id.clone())]).await));
        let question = |l: Look| l.question().unwrap_or_default();
        let (path, q) = question(Look::Node { id: id.clone(), days: 30, cursor: None });
        // (What is no key id is refused here, and that is no trouble.)
        let found = node.ask(path, &q).await.unwrap_or(Value::Null);
        if found["node"].is_object() {
            nodes.push(found["node"].clone());
        }
        let (path, q) = question(Look::User { id: id.clone(), cursor: None });
        let found = note(node.ask(path, &q).await);
        if !found.is_null() && !super::look::is_unknown_user(&found) {
            users.push(json!({ "userID": id, "userName": found["userName"] }));
        }
    }
    json!({
        "users": users, "nodes": nodes, "segments": segments, "locks": locks,
        "trouble": trouble.join("; "), "slow_names": slow_names,
    })
}

async fn compare_peers(urls: Vec<String>, events: &UnboundedSender<Event>) {
    let client = http(false, Duration::from_secs(12));
    for some in urls.chunks(PEERS_AT_ONCE) {
        let mut asked = tokio::task::JoinSet::new();
        for url in some.iter().cloned() {
            let (client, events) = (client.clone(), events.clone());
            asked.spawn(async move {
                let answer = async {
                    let resp = client.get(format!("{url}/fed/v1/network")).send().await?;
                    anyhow::Ok(resp.error_for_status()?.json::<Value>().await?)
                };
                let answer = answer.await.map_err(|e| plain(&e));
                let _ = events.send(Event::PeerData { url, answer });
            });
        }
        while asked.join_next().await.is_some() {}
    }
}

fn systemctl(verb: &str) -> Result<()> {
    let unit = format!("{DEFAULT_SERVICE_NAME}.service");
    // (Without the option it would ask for a password right across the screen.)
    let out = Command::new("systemctl").args(["--no-ask-password", verb, &unit]).output()?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f).await.map_err(|e| anyhow!("{e}"))?
}

async fn act(node: &Node, action: Action, lang: Locale) -> Result<Done> {
    let done = |title: &str, body: String, after: After| Done {
        title: title.to_string(),
        body,
        is_error: false,
        after,
    };
    Ok(match action {
        Action::Rename { name, config } => {
            node.post("/api/node/profile", &json!({ "name": name })).await?;
            let kept = config.clone();
            if let Some(path) = config {
                // The next start reads the name from here.
                let name = name.clone();
                blocking(move || {
                    let mut cfg = Config::load(&path)?;
                    cfg.node.name = name;
                    cfg.save(&path)
                })
                .await
                .context("the name was changed, but not written to the config file")?;
            }
            let body = match (name.is_empty(), lang) {
                (true, Locale::En) => "The node has no name any more.".into(),
                (true, Locale::ZhCn) => "节点现在没有名字了。".into(),
                (false, Locale::En) => format!("The node is now called \"{name}\"."),
                (false, Locale::ZhCn) => format!("节点现在叫「{name}」，其他节点很快会看到。"),
            };
            done(lang.pick("Name changed", "名字已修改"), body, kept.map_or(After::Refresh, After::Reload))
        }
        Action::Statement(body) => {
            let answer = node.post("/api/node/statement", &body).await?;
            let body = if answer["unchanged"].as_bool() == Some(true) {
                lang.pick("It was like this already.", "和原来一样，没有变化。")
            } else {
                lang.pick(
                    "Signed and published. Other nodes will have it within a minute or so.",
                    "已签名发布，其他节点一分钟左右就能看到。",
                )
            };
            done(lang.pick("Done", "完成"), body.into(), After::Refresh)
        }
        Action::Vote { config, resolution_id, choice, reason } => {
            let cast =
                council_client::cast_vote(&config, None, false, &resolution_id, choice, &reason).await?;
            let word = super::council::choice_word(choice, lang);
            let body = match lang {
                Locale::En => format!("Your ballot is out: {word} (revision {}).", cast.rev),
                Locale::ZhCn => format!("已投出：{word}（第 {} 版）。", cast.rev),
            };
            done(lang.pick("Voted", "投票成功"), body, After::Refresh)
        }
        Action::Service(op) => {
            let ended = blocking(move || {
                systemctl(op.verb())?;
                Ok(match op {
                    ServiceOp::Stop => None,
                    _ => onboarding::ended_at_once(&format!("{DEFAULT_SERVICE_NAME}.service")),
                })
            })
            .await?;
            if let Some(log) = ended {
                bail!("{}", wizard::ended_text(&log, lang));
            }
            let body = match op {
                ServiceOp::Start => lang.pick("The service was started.", "服务已启动。"),
                ServiceOp::Restart => lang.pick("The service was restarted.", "服务已重启。"),
                ServiceOp::Stop => lang.pick("The service was stopped.", "服务已停止。"),
            };
            done(lang.pick("Done", "完成"), body.into(), After::Refresh)
        }
        Action::Uninstall { config, data_dir } => {
            let steps = blocking(move || {
                onboarding::uninstall_systemd_service(&SystemdUninstallRequest {
                    service_name: DEFAULT_SERVICE_NAME.to_string(),
                    unit_dir: PathBuf::from(DEFAULT_SYSTEMD_UNIT_DIR),
                    install_bin: PathBuf::from(DEFAULT_SYSTEMD_BIN),
                    config_path: config,
                    data_dir,
                    remove_bin: false,
                    purge_data: false,
                    skip_systemctl: false,
                })
            })
            .await?;
            let kept = lang.pick(
                "The service is gone. Config, keys and database were kept.",
                "服务已卸载。配置、密钥和数据库都还在。",
            );
            let body = format!("{kept}\n- {}", steps.join("\n- "));
            done(lang.pick("Uninstalled", "已卸载"), body, After::Refresh)
        }
        Action::SaveConfig { config, overrides } => {
            let path = config.clone();
            let changed = blocking(move || {
                let mut cfg = Config::load(&path)?;
                let changed = onboarding::apply_node_overrides(&mut cfg, &overrides)?;
                if changed {
                    cfg.save(&path)?;
                }
                Ok(changed)
            })
            .await?;
            if changed {
                let body = match lang {
                    Locale::En => format!("Written to {}.", config.display()),
                    Locale::ZhCn => format!("已写入 {}。", config.display()),
                };
                done(lang.pick("Saved", "已保存"), body, After::ReloadAndOfferRestart(config))
            } else {
                let body = lang.pick("Nothing was changed.", "没有改动，不用保存。");
                done(lang.pick("Nothing to save", "没有改动"), body.into(), After::Nothing)
            }
        }
        Action::Deploy(d) => {
            let there = blocking(move || d.run(lang)).await?;
            let title = if there.runs {
                lang.pick("The node is set up", "部署完成")
            } else {
                lang.pick("Installed, but the node does not run", "装好了，但节点没有跑起来")
            };
            Done { is_error: !there.runs, ..done(title, there.text, After::Reload(there.config)) }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_token_stays_on_this_machine() {
        for near in ["http://127.0.0.1:9876", "http://[::1]:9876", "http://localhost:1"] {
            assert!(is_this_machine(near), "{near}");
        }
        for far in ["https://node.example.com", "http://127.0.0.1.example.com", "http://10.0.0.1:9876", "x"] {
            assert!(!is_this_machine(far), "{far}");
        }
    }
}
