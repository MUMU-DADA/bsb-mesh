//! The whole interface against sample answers: every page at many sizes, and the ways to every
//! change (each has to pass a confirmation).

use super::*;
use crate::crypto::base64url_encode;
use crate::protocol::CouncilVoteChoice;
use ratatui::backend::TestBackend;
use serde_json::json;
use tokio::sync::mpsc::UnboundedReceiver;

pub fn host() -> HostSpecs {
    HostSpecs {
        cpu_cores: 1,
        total_ram_bytes: Some(960 << 20),
        avail_ram_bytes: Some(700 << 20),
        disk_mount_probe_path: PathBuf::from("/var/lib"),
        disk_total_bytes: Some(20 << 30),
        disk_avail_bytes: Some(12 << 30),
        existing_db_bytes: 0,
        already_imported_sites: Default::default(),
    }
}

fn key(c: char) -> String {
    c.to_string().repeat(64)
}

const NOW: u64 = 1_797_500_000_000;

fn monitor(requests: u64) -> Value {
    let minutes: Vec<Value> = (0..60)
        .map(|i| json!({"minute_epoch": NOW / 60_000 - 59 + i, "total_reqs": 300 + i, "rate_limited_429": 0}))
        .collect();
    let mut events = vec![
        json!({"ingest_seq": 900, "actor_kind": "user", "actor_id": "u1", "kind": "segment.submit", "target_uuid": "seg1", "video_id": "BV1Test00001", "author_name": "小明", "received_at": NOW - 1000}),
        json!({"ingest_seq": 899, "actor_kind": "node", "actor_id": key('d'), "kind": "council.vote", "target_uuid": "res1", "author_name": "evil\u{1b}[2Jname", "received_at": NOW - 90_000_000}),
        json!({"ingest_seq": 898, "kind": "segment.vote", "target_uuid": "seg2", "video_id": "dQw4w9WgXcQ", "author_name": "", "actor_id": key('9'), "received_at": NOW - 5000}),
    ];
    events.extend((0..30).map(|i| json!({"ingest_seq": 800 - i, "kind": "segment.submit", "target_uuid": format!("old{i}"), "video_id": "BV1Test00002", "received_at": NOW - 60_000})));
    json!({
        "now_ms": NOW + requests, "uptime_secs": 273_000, "node_name": "测试节点", "version": "0.1.7",
        "traffic": {
            "total_requests": requests, "total_bytes_out": 20_000_000,
            "statuses": {"s2xx": requests, "s4xx": 0, "s429": 0, "s5xx": 0}, "minute_series": minutes
        },
        "cache": {"hit_rate_pct": 95.5, "hits": 191, "misses": 9},
        "resources": {"rss_bytes": 75_000_000, "db_file_bytes": 320_000_000, "wal_file_bytes": 4096},
        "audit_logs_visible": true,
        "recent_audit_logs": [
            {"seq": 9, "ts_ms": NOW, "last_seen_ms": NOW, "kind": "slow_request", "method": "GET", "route": "/api/skipSegments/{prefix}", "status": 200, "duration_ms": 1890, "bytes_out": 5000, "reason": "slow_request", "ua": "Mozilla/5.0", "suppressed": 3},
            {"seq": 7, "ts_ms": NOW, "last_seen_ms": NOW, "kind": "http_5xx_fault", "method": "GET", "route": "/api/status|ready", "status": 500, "duration_ms": 3, "bytes_out": 0, "reason": "internal_error", "suppressed": 0}
        ],
        "recent_events": events
    })
}

fn network(anchor: bool) -> Value {
    json!({
        "self_node": {"node_name": "测试节点", "node_pubkey": key('a'), "enabled_services": ["Bilibili"], "uptime_secs": 3720, "total_events": 1234},
        "trust": {"self_is_anchor": anchor, "established": true, "rules_version": 8, "council_alarms": 0, "anchor_nodes": [{"pubkey": key('d')}]},
        "data": {"genesis_segments": 480_000, "federated_segments": 500, "unique_videos": 200_000},
        "stats_federation": {"total_skips": 99_999, "total_saved_ms": 864_000_000u64, "today_active_nodes": 6,
            "site_stats_roots": {"Bilibili": "1"}, "nodes_root_hash": "2", "profiles_root_hash": "3"},
        "reconcile": {"site_roots_xor": {"Bilibili": "4"}, "global_root_xor": "5"},
        "peers": {"total": 3, "healthy": 1, "list": [
            {"url": "https://node1.example.com", "node_pubkey": key('d'), "node_name": "锚点一号", "state": "healthy", "rtt_ms": 22, "lag_events": 0, "last_ok_ms": NOW},
            {"url": "https://node2.example.com", "node_name": "", "state": "quarantined", "lag_events": 12, "bad_score": 40, "last_ok_ms": 0},
            {"url": "https://node3.example.com", "node_name": "三号", "state": "degraded", "lag_events": 0, "fail_count": 7, "last_ok_ms": 1}
        ]}
    })
}

fn council() -> Value {
    json!({
        "established": true, "needed": 2, "list": [key('a'), key('d')], "default_voting_secs": 604_800, "notice_secs": 259_200,
        "member_names": {key('d'): "锚点一号", key('8'): "新来的"},
        "member_stats": [{"member": key('d'), "approved": 2, "rejected": 0, "abstained": 0, "missed": 1}],
        "pinned_peers": {"pinned": 3, "agree": 3, "differ": 0}, "alarms": [],
        "resolutions": [
            {"resolution_id": key('7'), "status": "voting", "proposer": key('d'), "add": [key('8')], "remove": [], "deadline_ms": NOW + 100_000_000,
             "created_at_ms": NOW, "needed": 2, "approves_count": 1, "reason": "接纳新锚点",
             "ballots": [{"member": key('d'), "status": "approve", "reason": ""}, {"member": key('a'), "status": "pending", "reason": ""}]},
            {"resolution_id": key('6'), "status": "passed", "proposer": key('d'), "add": [], "remove": [], "rules_version": 8, "created_at_ms": NOW, "decided_at_ms": NOW, "ballots": []}
        ]
    })
}

struct Rig {
    app: App,
    work: UnboundedReceiver<Work>,
    _target: watch::Receiver<Target>,
}

impl Rig {
    /// An interface without any answer yet.
    fn new(config: Option<PathBuf>, url: Option<&str>, lang: Locale) -> Self {
        let (work_tx, work) = mpsc::unbounded_channel();
        let read = read_config(config);
        let (target, _target) = watch::channel(target_of(read.1.as_ref(), url));
        let links = Links { work: work_tx, target, refresh: Arc::new(Notify::new()) };
        Rig { app: App::new(read, url.map(String::from), lang, links), work, _target }
    }

    /// A running anchor node of which everything is known.
    fn running(lang: Locale) -> Self {
        let mut r = Rig::new(None, Some("http://127.0.0.1:9876"), lang);
        r.app.target.token = Some("t".into());
        r.app.config_path = Some("config.toml".into());
        let own = Own::default();
        for n in [100, 2100, 4100] {
            r.app.on_event(Event::Monitor { answer: Ok(monitor(n)), own, secs: 1 });
        }
        for (at_ms, n) in [(0, 10), (5000, 500)] {
            let mut s = String::new();
            for b in ["1", "5", "20", "100", "250", "1000", "5000", "+Inf"] {
                s += &format!("bsb_mesh_http_request_duration_ms_bucket{{le=\"{b}\"}} {n}\n");
            }
            r.app.on_event(Event::Metrics { at_ms, text: s, own });
        }
        r.app.on_event(Event::Network(network(true)));
        r.app.on_event(Event::Council(council()));
        r.app.on_event(Event::Host(HostNow {
            ram_total: Some(952 << 20),
            disk_total: Some(20 << 30),
            disk_free: Some(1 << 30),
            load: Some(0.3),
            cores: 1,
        }));
        r.app.on_event(Event::Segments(vec![
            json!({"UUID": "seg1", "category": "sponsor", "startTime": 12.0, "endTime": 45.5}),
        ]));
        r.asked();
        r
    }

    fn press(&mut self, keys: &[KeyCode]) -> &mut Self {
        for k in keys {
            self.app.on_key(KeyEvent::new(*k, KeyModifiers::NONE));
        }
        self
    }

    fn write(&mut self, s: &str) -> &mut Self {
        self.app.on_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        let keys: Vec<KeyCode> = s.chars().map(KeyCode::Char).chain([KeyCode::Enter]).collect();
        self.press(&keys)
    }

    /// Everything asked of the background tasks since the last look.
    fn asked(&mut self) -> Vec<Work> {
        std::iter::from_fn(|| self.work.try_recv().ok()).collect()
    }

    fn acted(&mut self) -> Vec<Action> {
        self.asked().into_iter().filter_map(|w| if let Work::Act(a, _) = w { Some(a) } else { None }).collect()
    }

    fn screen(&self, w: u16, h: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| draw(f, &self.app)).unwrap();
        term.backend().to_string()
    }

    /// Put the cursor of the settings page on the line that starts with this text.
    fn go_to(&mut self, line: &str) -> &mut Self {
        self.app.open(Page::Settings);
        self.press(&[KeyCode::Home]);
        for _ in 0..40 {
            let mut term = Terminal::new(TestBackend::new(120, 50)).unwrap();
            term.draw(|f| draw(f, &self.app)).unwrap();
            let buf = term.backend().buffer();
            let marked: String = (0..50)
                .flat_map(|y| (1..60).map(move |x| (x, y)))
                .filter(|p| buf[*p].bg == theme::chosen().bg.unwrap())
                .map(|p| buf[p].symbol().to_string())
                .collect();
            // (The second column of a wide character is a blank in the buffer.)
            let plain = |s: &str| s.replace([' ', '*'], "");
            if plain(&marked).starts_with(&plain(line)) {
                return self;
            }
            self.press(&[KeyCode::Down]);
        }
        panic!("no line '{line}':\n{}", self.screen(120, 50));
    }
}

const ENTER: KeyCode = KeyCode::Enter;
const YES: KeyCode = KeyCode::Char('y');

#[test]
fn every_page_fits_every_window() {
    for lang in [Locale::En, Locale::ZhCn] {
        let mut r = Rig::running(lang);
        r.app.announcements = vec![json!({"level": "critical", "title": "标题 title", "text": "正文", "expires_at": NOW})];
        r.app.checks.insert("https://node1.example.com".into(), PeerCheck::Answered(Box::new(network(false))));
        for page in Page::ALL {
            r.app.open(page);
            for modal in [Modal::None, Modal::Help, Modal::Announcements(3), Modal::error("x", &"长文字 ".repeat(99))] {
                r.app.modal = modal;
                for (w, h) in [(1, 1), (2, 3), (10, 5), (40, 12), (80, 24), (100, 30), (200, 60), (400, 100)] {
                    r.screen(w, h);
                }
            }
            r.app.modal = Modal::None;
            let shown = r.screen(80, 24);
            let wanted: &[&str] = match page {
                Page::Monitor => &["12:", "0:12 → 0:45", "BV1Test00001"][1..],
                Page::Community => &["UTC+8", "东八区"][(lang == Locale::ZhCn) as usize..][..1],
                Page::Search => &["YouTube"],
                Page::Nodes => &["node2.example.com"],
                Page::Council => &["✓"],
                Page::Logs => &["1890 ms", "/api/skipSegments/{prefix} ×4", "Mozilla/5.0"],
                Page::Settings => &["Bilibili"],
                // (No answer of the node yet: the page says it is asking.)
                Page::Guard => &[lang.pick("Asking", "正在向节点读取")],
            };
            for w in wanted {
                assert!(shown.contains(w), "{page:?} {lang:?} {w}\n{shown}");
            }
            assert!(!shown.contains('\u{1b}'), "{shown}");
        }
        r.app.page = Page::Monitor;
        r.press(&[KeyCode::Char('f'), KeyCode::Char('t')]);
        r.screen(80, 24);
        r.screen(3, 4);
        for starting in [
            Starting { importing: true, staging_bytes: 1 << 27, service_active: true },
            Starting { service_active: true, ..Starting::default() },
            Starting::default(),
        ] {
            r.app.on_event(Event::Monitor { answer: Err("refused".into()), own: Own::default(), secs: 2 });
            r.app.on_event(Event::Starting(starting));
            for (w, h) in [(5, 5), (80, 24)] {
                r.screen(w, h);
            }
        }
    }
}

#[test]
fn the_log_page_counts_the_extension_by_its_mark() {
    let mut r = Rig::running(Locale::ZhCn);
    let mut m = monitor(4200);
    m["extension_clients"] = json!({
        "requests": 200,
        "channels": {"cws": 150, "github": 49, "dev": 1},
        "platforms": {"chrome": 120, "edge": 80},
        "systems": {"windows": 200},
        "versions": {"0.8.1": 120, "0.8.0": 40, "0.7.2": 20, "0.7.1": 10, "0.7.0": 6, "0.6.0": 3, "other": 1}
    });
    r.app.on_event(Event::Monitor { answer: Ok(m.clone()), own: Own::default(), secs: 1 });
    r.app.open(Page::Logs);
    // (The wide characters are followed by a blank in this text.)
    let shown = r.screen(100, 30).replace(' ', "");
    for w in [
        "扩展请求（自启动以来200次）", "Chrome商店75%GitHub25%开发版<1%", "Chrome60%Edge40%", "Windows100%",
        "0.8.160%0.8.020%0.7.210%0.7.15%其他5%", "1890ms",
    ] {
        assert!(shown.contains(w), "{w}\n{shown}");
    }
    // The userscript: its share among all, and the script managers among its own requests.
    let mut with_scripts = m.clone();
    with_scripts["extension_clients"]["channels"] = json!({"cws": 150, "userscript": 50});
    with_scripts["extension_clients"]["managers"] = json!({"userscripts": 30, "tampermonkey": 15, "other": 5});
    r.app.on_event(Event::Monitor { answer: Ok(with_scripts), own: Own::default(), secs: 1 });
    let shown = r.screen(100, 30).replace(' ', "");
    for w in ["Chrome商店75%油猴脚本25%", "脚本Userscripts60%Tampermonkey30%其他10%", "0.8.160%0.8.020%", "1890ms"] {
        assert!(shown.contains(w), "{w}\n{shown}");
    }
    r.app.on_event(Event::Monitor { answer: Ok(m.clone()), own: Own::default(), secs: 1 });
    // A small window keeps the log and leaves the counts out.
    let small = r.screen(80, 19).replace(' ', "");
    assert!(small.contains("1890ms") && !small.contains("扩展请求"), "{small}");
    // None yet: one quiet line.
    m["extension_clients"] = json!({"requests": 0, "channels": {}, "platforms": {}, "systems": {}, "versions": {}});
    r.app.on_event(Event::Monitor { answer: Ok(m.clone()), own: Own::default(), secs: 1 });
    assert!(r.screen(100, 30).contains("节点启动以来还没有扩展的请求。"));
    // An older node, or no token: no panel.
    m.as_object_mut().unwrap().remove("extension_clients");
    r.app.on_event(Event::Monitor { answer: Ok(m), own: Own::default(), secs: 1 });
    assert!(!r.screen(100, 30).contains("扩展请求"));
}

#[test]
fn the_front_page_shows_what_was_agreed() {
    let r = Rig::running(Locale::ZhCn);
    // (The wide characters are followed by a blank in this text.)
    let shown = r.screen(80, 24).replace(' ', "");
    for w in [
        "测试节点●有节点连不上在线3天3小时对等1/3", "v0.1.7", "每秒请求", "现在", "最高", "99%在1毫秒内", "资源", "命中96%",
        "正在发生", "赞助", "小明", "evil[2Jname", "1监视2社区3节点4治理5搜索6日志7设置", "?按键",
    ] {
        assert!(shown.contains(w), "{w}\n{shown}");
    }
}

#[test]
fn halting_keeps_the_picture_but_not_the_node() {
    let mut r = Rig::running(Locale::En);
    r.press(&[KeyCode::Char(' ')]);
    let before = r.screen(80, 24);
    r.app.on_event(Event::Monitor { answer: Ok(monitor(99_100)), own: Own::default(), secs: 1 });
    assert_eq!(r.screen(80, 24), before);
    r.press(&[KeyCode::Char(' ')]);
    assert_ne!(r.screen(80, 24), before);
}

#[test]
fn details_of_segments_are_asked_for_once() {
    let mut r = Rig::new(None, Some("http://127.0.0.1:9876"), Locale::En);
    let mut ids = Vec::new();
    for n in 1..9 {
        r.app.on_event(Event::Monitor { answer: Ok(monitor(n)), own: Own::default(), secs: 1 });
        for w in r.asked() {
            if let Work::Segments(some) = w {
                assert!(some.len() <= 10);
                ids.extend(some);
            }
        }
    }
    // 32 segments, and not the resolution.
    assert_eq!((ids.len(), ids.iter().collect::<HashSet<_>>().len()), (32, 32));
    assert!(!ids.contains(&"res1".to_string()));
}

#[test]
fn what_is_remembered_stays_small() {
    let mut r = Rig::running(Locale::En);
    for i in 0..KEPT_SEGMENTS + 5 {
        let s = json!({"UUID": format!("gone{i}"), "category": "intro", "startTime": 1.0, "endTime": 2.0});
        r.app.on_event(Event::Segments(vec![s]));
        r.app.asked.insert(format!("gone{i}"));
    }
    r.app.on_event(Event::Monitor { answer: Ok(monitor(9000)), own: Own::default(), secs: 1 });
    assert_eq!(r.app.segments.len(), 1);
    assert!(r.app.asked.len() < 50 && r.app.asked.contains(&format!("key:{}", key('a'))));
}

#[test]
fn a_ballot_needs_three_steps_and_the_right_to_vote() {
    let mut r = Rig::running(Locale::ZhCn);
    r.press(&[KeyCode::Char('4'), KeyCode::Char('v'), KeyCode::Char('n')]);
    r.write("先看看再说");
    let shown = r.screen(80, 24).replace(' ', "");
    assert!(shown.contains("让新来的成为锚点") && shown.contains("你投：反对"), "{shown}");
    assert!(r.acted().is_empty());
    r.press(&[YES]);
    match &r.acted()[..] {
        [Action::Vote { resolution_id, choice: CouncilVoteChoice::Reject, reason, .. }] => {
            assert_eq!((resolution_id, reason.as_str()), (&key('7'), "先看看再说"));
        }
        other => panic!("{other:?}"),
    }
    // A closed resolution, and a node that is no anchor.
    r.press(&[KeyCode::Esc, KeyCode::Down, KeyCode::Char('v')]);
    assert!(matches!(r.app.modal, Modal::None) && r.app.banner.is_some());
    let mut other = network(false);
    other["self_node"]["node_pubkey"] = json!(key('b'));
    r.app.on_event(Event::Network(other));
    r.press(&[KeyCode::Up, KeyCode::Char('v')]);
    assert!(matches!(r.app.modal, Modal::None) && r.app.banner.is_some());
}

#[test]
fn what_is_published_is_confirmed_first() {
    let mut r = Rig::running(Locale::ZhCn);
    r.go_to("名字").press(&[ENTER]).write("新名字");
    assert!(r.acted().is_empty());
    r.press(&[KeyCode::Char('n')]);
    assert!(r.acted().is_empty() && matches!(r.app.modal, Modal::None));
    r.press(&[ENTER]).write("新名字").press(&[YES]);
    assert!(matches!(&r.acted()[..], [Action::Rename { name, .. }] if name == "新名字"));

    r.press(&[KeyCode::Esc]).go_to("简介").press(&[ENTER]).write("你好").press(&[YES]);
    assert!(matches!(&r.acted()[..], [Action::Statement(b)] if *b == json!({"kind": "bio", "text": "你好"})));

    // A contact is an e-mail address or an https:// page; anything else is said to be wrong first.
    r.press(&[KeyCode::Esc]).go_to("联系方式").press(&[ENTER]).write("随便写写");
    assert!(r.acted().is_empty());
    assert!(matches!(&r.app.modal, Modal::Message { is_error: true, .. }), "not a contact");
    r.press(&[KeyCode::Esc]).go_to("联系方式").press(&[ENTER]).write("ops@example.org").press(&[YES]);
    assert!(matches!(&r.acted()[..], [Action::Statement(b)]
        if *b == json!({"kind": "contact", "address": "ops@example.org"})));

    r.press(&[KeyCode::Esc]).go_to("发布公告").press(&[ENTER, KeyCode::Char('2')]);
    r.write("维护").write("今晚").write("").write("99");
    assert!(matches!(&r.app.modal, Modal::Input { .. }), "99 days are too many");
    r.write("3").press(&[YES]);
    let wanted = json!({"kind": "announcement", "level": "maintenance", "title": "维护", "text": "今晚", "link": "", "days": 3});
    assert!(matches!(&r.acted()[..], [Action::Statement(b)] if *b == wanted));

    // A picture comes from the clipboard, perhaps with a line end in it.
    let code = format!("{}.{}", "0f8".repeat(16), base64url_encode(&[0x12u8; 512]));
    r.press(&[KeyCode::Esc]).go_to("头像").press(&[ENTER]);
    r.app.modal.paste(&format!("{code}\n"));
    r.press(&[ENTER, YES]);
    assert!(matches!(&r.acted()[..], [Action::Statement(b)] if b["pixels"] == code.split_once('.').unwrap().1));
    r.press(&[KeyCode::Esc, ENTER]).write("no picture");
    assert!(matches!(&r.app.modal, Modal::Message { is_error: true, .. }));
}

#[test]
fn a_config_is_changed_in_place_and_read_again() {
    let dir = std::env::temp_dir().join(format!("bsb-tui-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    let mut c = Config::default();
    c.node.listen = "127.0.0.1:19999".into();
    c.node.local_api_token = "secret".into();
    c.node.trusted_proxies = vec!["10.1.0.0/16".into()];
    c.save(&path).unwrap();

    let mut r = Rig::new(Some(path.clone()), None, Locale::ZhCn);
    assert_eq!((r.app.page, r.app.target.base_url.as_str()), (Page::Monitor, "http://127.0.0.1:19999"));
    assert_eq!(r.app.target.token.as_deref(), Some("secret"));
    r.go_to("保存改动").press(&[ENTER]);
    assert!(matches!(r.app.modal, Modal::None), "there is nothing to save");
    r.go_to("公网地址").press(&[ENTER]).write("ftp://x");
    assert!(matches!(r.app.modal, Modal::Message { is_error: true, .. }));
    r.press(&[KeyCode::Esc, ENTER]).write("https://node.example.com/");
    r.go_to("保存改动").press(&[ENTER]);
    assert!(r.screen(100, 40).contains("https://node.example.com"));
    r.press(&[YES]);
    let acted = r.acted();
    let [Action::SaveConfig { config, overrides }] = &acted[..] else { panic!("{acted:?}") };
    let mut c = Config::load(config).unwrap();
    crate::onboarding::apply_node_overrides(&mut c, overrides).unwrap();
    c.save(config).unwrap();
    r.app.on_event(Event::Done(poll::Done {
        title: "x".into(),
        body: "y".into(),
        is_error: false,
        after: After::ReloadAndOfferRestart(path.clone()),
    }));
    let saved = r.app.wizard.saved.clone().unwrap();
    assert_eq!((saved.public_url.as_str(), &r.app.wizard.now), ("https://node.example.com", &saved));
    assert_eq!(Config::load(&path).unwrap().node.trusted_proxies, ["10.1.0.0/16"]);

    // The token is for this machine only.
    let far = Rig::new(Some(path.clone()), Some("https://node.example.com/"), Locale::En);
    assert_eq!((far.app.target.token.as_deref(), far.app.target.base_url.as_str()), (None, "https://node.example.com"));
    std::fs::write(&path, "nonsense").unwrap();
    let mut broken = Rig::new(Some(path), None, Locale::ZhCn);
    assert_eq!(broken.app.page, Page::Monitor);
    broken.app.deploy(false);
    assert!(matches!(broken.app.modal, Modal::Message { is_error: true, .. }) && broken.acted().is_empty());
    broken.app.modal = Modal::None;
    assert!(broken.screen(80, 24).contains("sudo"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_machine_that_is_too_small_is_told_before_the_download() {
    let mut r = Rig::new(None, None, Locale::ZhCn);
    assert_eq!(r.app.page, Page::Settings);
    r.app.wizard.deploy_mode = wizard::DeployMode::Local;
    let mut report = {
        r.app.on_event(Event::Probe(Box::new(crate::preflight::reference_mainnet_probe())));
        r.app.preflight.clone().unwrap()
    };
    report.verdict = PreflightVerdict::Fail;
    report.reasons = vec!["硬盘不够".into()];
    report.recommended_services = Some(vec!["Bilibili".into()]);
    r.app.wizard.now.enable_youtube = true;
    r.app.modal = Modal::Blocked(Box::new(report));
    assert!(r.screen(80, 24).replace(' ', "").contains("硬盘不够"));
    r.press(&[KeyCode::Char('a')]);
    assert_eq!(r.app.wizard.now.services(), ["Bilibili"]);
    assert!(r.acted().is_empty());
    // Without such a report the plan is shown and waits for a yes.
    r.app.preflight = None;
    r.app.probe = None;
    r.go_to("开始部署").press(&[ENTER]);
    assert!(r.screen(80, 24).contains("Bilibili") && r.acted().is_empty());
    r.press(&[YES]);
    assert!(matches!(&r.acted()[..], [Action::Deploy(_)]));
}

#[test]
fn the_log_keeps_its_line_while_new_entries_arrive() {
    let mut r = Rig::running(Locale::En);
    r.press(&[KeyCode::Char('6'), KeyCode::Down]);
    assert_eq!(r.app.log_at, Some(7));
    let mut m = monitor(5000);
    let newer = m["recent_audit_logs"][0].clone();
    m["recent_audit_logs"].as_array_mut().unwrap().insert(0, newer);
    r.app.on_event(Event::Monitor { answer: Ok(m), own: Own::default(), secs: 1 });
    assert!(r.screen(80, 24).contains("internal_error"));
    r.press(&[KeyCode::Char('f')]);
    let shown = r.screen(80, 24);
    assert!(shown.contains("1890 ms") && !shown.contains("internal_error"), "{shown}");
}

#[test]
fn texts_are_typed_and_not_taken_as_commands() {
    let mut r = Rig::running(Locale::En);
    r.go_to("Introduction").press(&[ENTER]);
    r.press(&"q12 ?g".chars().map(KeyCode::Char).collect::<Vec<_>>());
    assert!(!r.app.should_quit && r.app.page == Page::Settings);
    assert!(matches!(&r.app.modal, Modal::Input { buffer, .. } if buffer == "q12 ?g"));
    r.app.modal.paste(&"长".repeat(500));
    assert!(matches!(&r.app.modal, Modal::Input { buffer, .. } if buffer.chars().count() == 160));
    r.press(&[KeyCode::Esc, KeyCode::Char('q')]);
    assert!(r.app.should_quit);
}

/// The demo node with the interface on top, without waiting for real seconds.
struct Demo {
    r: Rig,
    stage: demo::Stage,
    now: u64,
}

impl Demo {
    fn new(lang: Locale) -> Self {
        let (work_tx, work) = mpsc::unbounded_channel();
        let (target, _target) = watch::channel(target_of(None, None));
        let links = Links { work: work_tx, target, refresh: Arc::new(Notify::new()) };
        let mut d = Demo {
            r: Rig { app: App::new_demo(lang, links), work, _target },
            stage: demo::Stage::new(lang, NOW),
            now: NOW,
        };
        assert!(matches!(d.r.app.modal, Modal::Message { .. }), "it says that it is a demo");
        d.r.press(&[KeyCode::Esc]);
        d.pass(6);
        d
    }

    fn pass(&mut self, secs: usize) {
        for _ in 0..secs {
            self.now += 1000;
            self.stage.second(self.now);
            for e in self.stage.news() {
                self.r.app.on_event(e);
            }
            for w in self.r.asked() {
                for (_, e) in self.stage.answer(w) {
                    self.r.app.on_event(e);
                }
            }
        }
    }

    fn shown(&self) -> String {
        self.r.screen(110, 34).replace(' ', "")
    }
}

#[test]
fn the_demo_shows_every_page_and_says_what_it_is() {
    for lang in [Locale::En, Locale::ZhCn] {
        let mut d = Demo::new(lang);
        for (page, wanted) in Page::ALL.into_iter().zip([
            lang.pick("sponsor", "赞助"),
            lang.pick("Leaderboard", "贡献总榜"),
            lang.pick("PlaneTree02", "梧桐二号"),
            lang.pick("Itranforthreemonths", "稳定运行了三个月"),
            lang.pick("partofthename", "写一部分就行"),
            "/api/skipSegments/{prefix}",
            lang.pick("AsmallmachineinTokyo", "东京的小机器"),
            "14/20",
        ]) {
            d.r.app.open(page);
            d.pass(1);
            let shown = d.shown();
            assert!(shown.contains(wanted), "{page:?} {wanted}\n{shown}");
            assert!(shown.contains(lang.pick("demo", "演示")), "{page:?}\n{shown}");
        }
        // The seconds at which visitors are limited and a request fails.
        d.r.app.open(Page::Monitor);
        d.pass(80);
        let shown = d.shown();
        assert!(shown.contains(lang.pick("■failed1", "■出错1")) && shown.contains(lang.pick("■ratelimited", "■限流")), "{shown}");
    }
}

#[test]
fn everything_can_be_tried_in_the_demo() {
    let mut d = Demo::new(Locale::ZhCn);
    d.r.press(&[KeyCode::Char('4'), KeyCode::Char('v'), YES]).write("欢迎").press(&[YES]);
    d.pass(2);
    d.r.press(&[KeyCode::Esc]);
    assert!(d.shown().contains("公示中") && d.shown().contains("欢迎"), "{}", d.shown());
    d.pass(62);
    assert!(d.shown().contains("锚点节点(4)"), "{}", d.shown());

    d.r.go_to("名字").press(&[ENTER]).write("新名字").press(&[YES]);
    d.pass(2);
    assert!(d.shown().contains("新名字"));
    d.r.press(&[KeyCode::Esc]).go_to("发布公告").press(&[ENTER, KeyCode::Char('3')]);
    d.r.write("试一下").write("").write("").write("1").press(&[YES]);
    d.pass(2);
    d.r.press(&[KeyCode::Esc]);
    assert!(d.shown().contains("紧急试一下"), "{}", d.shown());
    d.r.go_to("撤回公告").press(&[ENTER, YES]);
    d.pass(2);
    d.r.press(&[KeyCode::Esc]);
    assert!(!d.shown().contains("试一下"));

    d.r.go_to("内存缓存").press(&[ENTER]).go_to("保存改动").press(&[ENTER, YES]);
    d.pass(1);
    assert!(matches!(d.r.app.modal, Modal::Message { offer_restart: true, .. }));
    d.r.press(&[YES]);
    d.pass(2);
    d.r.press(&[KeyCode::Esc, KeyCode::Char('1')]);
    assert!(d.shown().contains("正在启动"), "{}", d.shown());
    d.pass(8);
    assert!(d.shown().contains("每秒请求"));
    d.r.go_to("停止").press(&[ENTER, YES]);
    d.pass(2);
    d.r.press(&[KeyCode::Esc]);
    assert!(d.shown().contains("没有运行"));
    d.r.go_to("启动").press(&[ENTER, YES]);
    d.pass(9);
    assert!(d.r.app.online && !std::path::Path::new("demo").exists());
}

fn looks(r: &mut Rig) -> Vec<Look> {
    r.asked().into_iter().filter_map(|w| if let Work::Look(l) = w { Some(l) } else { None }).collect()
}

#[test]
fn the_language_is_among_the_settings() {
    let mut r = Rig::running(Locale::ZhCn);
    r.app.demo = true; // (nothing is written to the home folder)
    r.app.open(Page::Settings);
    assert!(r.screen(80, 24).replace(' ', "").contains("语言Language简体中文"), "{}", r.screen(80, 24));
    r.go_to("语言").press(&[ENTER]);
    assert_eq!(r.app.lang, Locale::En);
    assert!(r.screen(80, 24).contains("English"));
    r.press(&[ENTER]);
    assert_eq!(r.app.lang, Locale::ZhCn);
    r.press(&[KeyCode::Down, ENTER]);
    assert!(!r.app.mouse);
}

#[test]
fn records_open_wherever_somebody_is_shown_and_lie_on_top_of_each_other() {
    let mut r = Rig::running(Locale::ZhCn);
    // The newest event: its author; then the video of it.
    r.press(&[KeyCode::Down, ENTER]);
    assert_eq!(looks(&mut r), [Look::User { id: "u1".into(), cursor: None }]);
    r.press(&[KeyCode::Esc, KeyCode::Down, ENTER]);
    assert_eq!(looks(&mut r), [Look::Node { id: key('d'), days: 30, cursor: None }]);
    assert_eq!(r.app.page, Page::Monitor);
    // New events arrive: the cursor stays on its own.
    r.press(&[KeyCode::Esc]);
    let mut m = monitor(5000);
    m["recent_events"].as_array_mut().unwrap().insert(0, json!({"ingest_seq": 901, "kind": "segment.vote"}));
    r.app.on_event(Event::Monitor { answer: Ok(m), own: Own::default(), secs: 1 });
    assert_eq!(r.app.event_index(), Some(2));
    r.press(&[KeyCode::Up, KeyCode::Char('v')]);
    assert_eq!((r.app.page, r.app.search.text.as_str()), (Page::Search, "BV1Test00001"));
    assert!(matches!(&looks(&mut r)[..], [Look::Find(w)] if w.video.is_some()));

    // Peers, anchors, and whoever proposed a resolution.
    r.press(&[KeyCode::Char('3'), ENTER]);
    r.press(&[KeyCode::Char('4'), ENTER, KeyCode::Esc, KeyCode::Char('t'), ENTER]);
    let ids: Vec<String> = looks(&mut r)
        .into_iter()
        .map(|l| if let Look::Node { id, .. } = l { id } else { panic!("{l:?}") })
        .collect();
    assert_eq!(ids, [key('d'), key('d'), key('a')]);
    // Another page closes it.
    r.press(&[KeyCode::Char('1')]);
    assert!(r.app.details.is_empty());
}

#[test]
fn a_record_has_pages_and_a_failed_look_says_so() {
    let mut r = Rig::running(Locale::ZhCn);
    r.app.open_detail(Kind::User, "u1");
    let first = Look::User { id: "u1".into(), cursor: None };
    let answer = |n: usize, next: Option<&str>| {
        let list: Vec<Value> = (0..n).map(|i| json!({"videoID": format!("BV1{i:09}"), "status": "visible", "category": "sponsor", "startTime": 1, "endTime": 2})).collect();
        json!({"userName": "小明", "hasCustomName": true, "lifetime": {"submissions": 23, "savedMs": 90_000}, "totalListedSubmissions": 23,
               "recentSubmissions": list, "hasMore": next.is_some(), "nextCursor": next})
    };
    r.asked();
    r.app.on_event(Event::Seen { look: first.clone(), answer: Err("timed out".into()) });
    assert!(r.screen(100, 30).contains("timed out"));
    r.app.on_event(Event::Seen { look: first.clone(), answer: Ok(answer(20, Some("c2"))) });
    let shown = r.screen(100, 40).replace(' ', "");
    assert!(shown.contains("小明") && shown.contains("1.5分钟") && shown.contains("第1/2页"), "{shown}");
    r.press(&[KeyCode::PageDown]);
    let second = Look::User { id: "u1".into(), cursor: Some("c2".into()) };
    assert_eq!(looks(&mut r), [second.clone()]);
    // A late answer to the first page is not mistaken for the second one.
    r.app.on_event(Event::Seen { look: first.clone(), answer: Ok(answer(5, None)) });
    assert!(r.screen(100, 40).replace(' ', "").contains("正在读取"));
    r.app.on_event(Event::Seen { look: second, answer: Ok(answer(3, None)) });
    assert!(r.screen(100, 40).replace(' ', "").contains("第2/2页"));
    r.press(&[KeyCode::End, KeyCode::PageUp]);
    assert_eq!(looks(&mut r), [first]);
}

#[test]
fn the_board_shows_who_moves_and_turns_its_pages() {
    use look::{Site, Sort, Who};
    let board = |page: usize, rows: &[(&str, u64, u64)]| {
        let rows: Vec<Value> = rows
            .iter()
            .map(|(id, rank, n)| json!({"rank": rank, "publicUserID": id, "userName": id, "hasCustomName": false, "submissions": n, "skips": 5, "savedMs": 1000}))
            .collect();
        json!({"rows": rows, "pagination": {"page": page, "totalPages": 2, "total": 4}})
    };
    let ask = |page| Look::Board { sort: Sort::Submissions, who: Who::All, site: Site::All, page };
    let mut r = Rig::running(Locale::ZhCn);
    r.press(&[KeyCode::Char('2')]);
    assert_eq!(looks(&mut r), [ask(1), Look::Today { site: Site::All }]);
    r.app.on_event(Event::Seen { look: ask(1), answer: Ok(board(1, &[("ann", 1, 9), ("bob", 2, 8)])) });
    assert!(!r.screen(80, 24).contains('▲'));
    for _ in 0..30 {
        r.app.on_second();
    }
    assert_eq!(looks(&mut r).len(), 2, "it is asked for again after a while");
    r.app.on_event(Event::Seen { look: ask(1), answer: Ok(board(1, &[("bob", 1, 11), ("ann", 2, 9)])) });
    let shown = r.screen(80, 24);
    assert!(shown.contains("▲1") && shown.contains("▼1"), "{shown}");
    // Down from the last line is the next page, and up from its first line comes back to the end.
    r.press(&[KeyCode::Down, KeyCode::Down]);
    assert_eq!(looks(&mut r)[0], ask(2));
    r.app.on_event(Event::Seen { look: ask(2), answer: Ok(board(2, &[("cid", 3, 2), ("dan", 4, 1)])) });
    r.press(&[ENTER]);
    assert_eq!(looks(&mut r), [Look::User { id: "cid".into(), cursor: None }]);
    r.press(&[KeyCode::Esc, KeyCode::Up]);
    r.app.on_event(Event::Seen { look: ask(1), answer: Ok(board(1, &[("bob", 1, 11), ("ann", 2, 9)])) });
    assert_eq!(r.app.community.at, 1);
    // Another order starts at the top, and the place of everybody is taken anew.
    r.press(&[KeyCode::Char('s')]);
    assert_eq!((r.app.community.sort, r.app.community.at), (Sort::Skips, 0));
    r.app.on_event(Event::Seen { look: ask(1), answer: Ok(board(1, &[("late", 1, 1)])) });
    assert!(!r.screen(80, 24).contains("late"), "an answer to the order before");
}

#[test]
fn the_search_box_takes_letters_until_it_is_left() {
    let mut r = Rig::running(Locale::ZhCn);
    r.press(&[KeyCode::Char('/')]);
    r.press(&"q1 小林".chars().map(KeyCode::Char).collect::<Vec<_>>());
    assert!(!r.app.should_quit && r.app.page == Page::Search);
    r.press(&[ENTER]);
    let asked = looks(&mut r);
    let [Look::Find(w)] = &asked[..] else { panic!("{asked:?}") };
    assert_eq!(w.name.as_deref(), Some("q1 小林"));
    let found = json!({
        "users": [{"userID": "u7", "userName": "小林"}, {"userID": key('d'), "userName": "锚点一号"}],
        "nodes": [{"nodePubkey": key('d'), "nodeName": "锚点一号", "role": "anchor", "publicUrl": "https://node1.example.com"}],
        "segments": [{"UUID": "seg1", "userID": "u7", "category": "sponsor", "startTime": 12.0, "endTime": 45.0, "votes": -3, "hidden": 0, "views": 77, "userAgent": "ext"}],
        "locks": {"categories": ["sponsor"], "reason": "人工核对"}, "trouble": ""
    });
    r.app.on_event(Event::Seen { look: asked[0].clone(), answer: Ok(found) });
    for (w, h) in [(80, 24), (140, 40)] {
        let shown = r.screen(w, h).replace(' ', "");
        for part in ["标注(1)", "节点(1)", "已踩下线", "已锁定：赞助", "seg1", "人工核对"] {
            assert!(shown.contains(part), "{part} {w}x{h}\n{shown}");
        }
        assert!(shown.contains("用户(1)"), "a node is not listed as a user as well\n{shown}");
    }
    // The author of the segment, then the node, then the user.
    r.press(&[ENTER, KeyCode::Esc, KeyCode::Down, ENTER, KeyCode::Esc, KeyCode::End, ENTER]);
    let ids: Vec<Look> = looks(&mut r);
    assert!(matches!(&ids[..], [Look::User { id: a, .. }, Look::Node { .. }, Look::User { id: b, .. }] if a == "u7" && b == "u7"), "{ids:?}");
    // Nothing found, and a number is a command again outside the box.
    r.press(&[KeyCode::Esc, KeyCode::Char('/'), KeyCode::Char('x')]);
    assert_eq!(r.app.search.text, "x");
    r.write("nobody");
    let asked = looks(&mut r);
    r.app.on_event(Event::Seen { look: asked[0].clone(), answer: Ok(json!({})) });
    assert!(r.screen(80, 24).replace(' ', "").contains("没有找到"));
    r.press(&[KeyCode::Char('1')]);
    assert_eq!(r.app.page, Page::Monitor);
}

#[test]
fn clicks_choose_and_open() {
    let mut r = Rig::running(Locale::ZhCn);
    let click = |r: &mut Rig, what: &str| {
        let mut term = Terminal::new(TestBackend::new(100, 34)).unwrap();
        term.draw(|f| draw(f, &r.app)).unwrap();
        let buf = term.backend().buffer();
        let row = |y: u16| (0..100).map(|x| buf[(x, y)].symbol().to_string()).collect::<Vec<_>>();
        // (A wide character is followed by a blank, so the cells are searched one by one.)
        let wanted: Vec<String> = what.chars().map(String::from).collect();
        // (The first place from above; the names of the pages are in the last line.)
        let found = (if what.starts_with(char::is_numeric) { 33..34 } else { 0..34 }).find_map(|y| {
            let cells = row(y);
            (0..100).find(|x| {
                let rest: Vec<&String> = cells[*x..].iter().filter(|c| c.trim() != "").take(wanted.len()).collect();
                cells[*x] == wanted[0] && rest.iter().zip(&wanted).all(|(a, b)| *a == b)
            }).map(|x| (x as u16, y))
        });
        let (column, row) = found.unwrap_or_else(|| panic!("no '{what}'\n{}", r.screen(100, 34)));
        let kind = MouseEventKind::Down(MouseButton::Left);
        r.app.on_mouse(MouseEvent { kind, column, row, modifiers: KeyModifiers::NONE });
    };
    click(&mut r, "3节点");
    assert_eq!(r.app.page, Page::Nodes);
    r.asked();
    click(&mut r, "node3");
    assert_eq!((r.app.peer_at, r.app.details.len()), (2, 0));
    click(&mut r, "node1");
    click(&mut r, "node1");
    assert_eq!(r.app.details.len(), 1);
    click(&mut r, "7设置");
    assert!(r.app.details.is_empty());
    click(&mut r, "公网地址");
    click(&mut r, "公网地址");
    assert!(matches!(r.app.modal, Modal::Input { .. }));
    // A click beside a question does nothing to it.
    r.app.on_click(1, 1);
    assert!(matches!(r.app.modal, Modal::Input { .. }));
}

#[test]
fn the_community_of_the_demo_can_be_walked_through() {
    let mut d = Demo::new(Locale::ZhCn);
    d.r.press(&[KeyCode::Char('2')]);
    d.pass(1);
    assert!(d.shown().contains("薄荷糖") && d.shown().contains("共67位"), "{}", d.shown());
    d.r.press(&[ENTER]);
    d.pass(1);
    assert!(d.shown().contains("提交历史") && d.shown().contains("为大家节省"), "{}", d.shown());
    d.r.press(&[KeyCode::Down, ENTER]);
    d.pass(1);
    assert!(d.r.app.page == Page::Search && d.shown().contains("选中的标注"), "{}", d.shown());
    d.r.press(&[ENTER]);
    d.pass(1);
    assert!(d.shown().contains("Esc返回"), "{}", d.shown());
    d.r.press(&[KeyCode::Esc, KeyCode::Char('/')]).write("梧桐");
    d.pass(1);
    d.r.press(&[ENTER]);
    d.pass(1);
    assert!(d.shown().contains("近30天在线") && d.shown().contains("跑在老机械硬盘上"), "{}", d.shown());
}

#[test]
fn the_community_says_whose_work_counted_today() {
    for lang in [Locale::En, Locale::ZhCn] {
        let mut d = Demo::new(lang);
        d.r.press(&[KeyCode::Char('2')]);
        d.pass(1);
        let shown = d.shown();
        assert!(
            shown.contains(lang.pick("contributors", "生效贡献者"))
                && shown.contains(lang.pick("submitted)", "人投稿）")),
            "{shown}"
        );
    }
}

fn guard_answer() -> Value {
    json!({
        "risk": {"status": {"mode": "observe", "sync_mode": "enforce", "sync_taken_today": 3,
            "rules": [{"rule": "ident_10min", "refused": 0, "would_refuse": 4}, {"rule": "duplicate", "refused": 0, "would_refuse": 0}],
            "surge_line_per_10min": 40, "surge_now": 2, "surge_windows_known": 10, "addresses_watched": 1, "identities_counted": 9}},
        "suspicious": [{"subject_type": "pubkey", "subject_id": key('5'), "recent": 20, "recent_bad": 14, "standing": 1, "first_seen_ms": NOW, "banned": false}],
        "cosign": {"pending": 1, "shown": [{"statement": {"subject_type": "pubkey", "subject_id": key('6'), "action": "ban", "reason": "刷广告"},
            "anchor_nodes_asking": [key('d')]}], "signed": 0, "left": 1},
    })
}

#[test]
fn the_door_page_counts_and_seconds_and_signs_lists() {
    let mut r = Rig::running(Locale::ZhCn);
    r.press(&[KeyCode::Char('8')]);
    assert!(r.asked().iter().any(|w| matches!(w, Work::Guard)), "the page asks the node");
    r.app.on_event(Event::Guard(Ok(guard_answer())));
    let shown = r.screen(110, 34);
    for wanted in ["只观察", "拦截", "同一个人 10 分钟内的片段", "14 / 20", "可疑"] {
        assert!(shown.contains(wanted), "{wanted}\n{shown}");
    }
    assert!(!shown.contains("重复提交"), "a limit that was never reached is left out\n{shown}");
    // The other list, and seconding it.
    r.press(&[KeyCode::Char('t')]);
    let shown = r.screen(110, 34);
    assert!(shown.contains("刷广告") && shown.contains("封禁"), "{shown}");
    r.press(&[KeyCode::Char('s')]);
    assert!(matches!(&r.app.modal, Modal::Confirm { body, .. } if body.contains("1 条")), "{:?}", r.app.modal);
    r.press(&[YES]);
    assert!(matches!(r.acted()[..], [Action::Cosign]));
    // A list of bans: what it comes to first, then signing it.
    r.app.modal = Modal::None;
    r.press(&[KeyCode::Char('b')]).write("bans.csv");
    assert!(matches!(&r.asked()[..], [Work::BanPlan { file }] if file == "bans.csv"));
    let plan = json!({"list": {"rows": 3, "new": 2, "already_said": 1, "would_take_effect": 1, "unknown": [], "invalid": ["line 4: what"]}});
    r.app.on_event(Event::BanPlan { file: "bans.csv".into(), csv: "subject_type,subject_id\n".into(), answer: Ok(plan) });
    assert!(
        matches!(&r.app.modal, Modal::Confirm { body, .. } if body.contains("要签：2 条") && body.contains("line 4: what")),
        "{:?}",
        r.app.modal
    );
    r.press(&[YES]);
    assert!(matches!(&r.acted()[..], [Action::BanList { csv }] if csv.starts_with("subject_type")));
    // The suspicious list as a table.
    r.app.modal = Modal::None;
    r.press(&[KeyCode::Char('t'), KeyCode::Char('c')]).write("/nonexistent-dir/s.csv");
    assert!(matches!(&r.acted()[..], [Action::SaveSuspicious { path }] if path.ends_with("s.csv")));
}

#[test]
fn the_door_page_is_only_for_the_nodes_own_machine_and_signing_only_for_anchor_nodes() {
    let mut r = Rig::running(Locale::ZhCn);
    r.app.target.token = None;
    r.press(&[KeyCode::Char('8')]);
    assert!(r.asked().is_empty());
    assert!(r.screen(110, 34).contains("只能在节点本机上看"), "{}", r.screen(110, 34));
    let mut r = Rig::running(Locale::ZhCn);
    r.app.on_event(Event::Network(network(false)));
    r.press(&[KeyCode::Char('8')]);
    r.app.on_event(Event::Guard(Ok(json!({"risk": guard_answer()["risk"], "suspicious": [], "cosign": null}))));
    r.press(&[KeyCode::Char('s')]);
    assert_eq!(r.app.banner.as_deref(), Some("只有锚点节点才能签这些。"));
    r.press(&[KeyCode::Char('t')]);
    assert!(r.screen(110, 34).contains("只有锚点节点才附议"), "{}", r.screen(110, 34));
    assert!(r.acted().is_empty());
}

#[test]
fn an_anchor_node_proposes_steps_down_and_keeps_its_chain_file_from_the_council_page() {
    let mut r = Rig::running(Locale::ZhCn);
    r.press(&[KeyCode::Char('4')]);
    // Somebody who is an anchor node already cannot be added.
    r.press(&[KeyCode::Char('p')]).write(&key('d'));
    assert!(matches!(&r.app.modal, Modal::Message { is_error: true, title, .. } if title == "已经是锚点"));
    r.app.modal = Modal::None;
    // Add one: the node says what that changes before anything is signed.
    r.press(&[KeyCode::Char('p')]).write(&key('8').to_uppercase()).write("").write("欢迎");
    let asked = r.asked();
    assert!(
        matches!(&asked[..], [Work::ListImpact { add, remove, reason }] if *add == [key('8')] && remove.is_empty() && reason == "欢迎"),
        "{asked:?}"
    );
    let impact = json!({"impact": {"anchors_now": 2, "anchors_then": 3, "needed_now": 2, "needed_then": 2,
        "kinds": [{"kind": "banned keys", "lost": 1, "gained": 0}]}});
    r.app.on_event(Event::ListImpact { add: vec![key('8')], remove: vec![], reason: "欢迎".into(), answer: Ok(impact) });
    assert!(
        matches!(&r.app.modal, Modal::Confirm { body, .. } if body.contains("锚点：2 → 3") && body.contains("封禁的密钥：1 条不再算数")),
        "{:?}",
        r.app.modal
    );
    r.press(&[YES]);
    assert!(matches!(&r.acted()[..], [Action::Propose { add, rules_to: None, .. }] if *add == [key('8')]));
    // A newer rule set.
    r.app.modal = Modal::None;
    r.app.council.as_mut().unwrap()["active_rules_version"] = json!(8);
    r.press(&[KeyCode::Char('u')]).write("新规则");
    r.press(&[YES]);
    let to = crate::network::MAX_SUPPORTED_RULES_VERSION;
    assert!(to > 8 && matches!(&r.acted()[..], [Action::Propose { rules_to: Some(v), .. }] if *v == to));
    // Stepping down.
    r.app.modal = Modal::None;
    r.press(&[KeyCode::Char('x')]).write("");
    assert!(matches!(&r.app.modal, Modal::Confirm { body, .. } if body.contains("锚点 2 → 1")), "{:?}", r.app.modal);
    r.press(&[YES]);
    assert!(matches!(r.acted()[..], [Action::Resign { .. }]));
    // The chain file, out and in.
    r.app.modal = Modal::None;
    r.press(&[KeyCode::Char('e')]).write("/nonexistent-dir/chain.json");
    assert!(matches!(&r.acted()[..], [Action::ExportChain { path, .. }] if path.ends_with("chain.json")));
    r.app.modal = Modal::None;
    r.press(&[KeyCode::Char('i')]).write("chain.json").press(&[YES]);
    assert!(matches!(&r.acted()[..], [Action::ImportChain { path, .. }] if path.ends_with("chain.json")));
}

#[test]
fn only_anchor_nodes_propose_and_the_last_one_cannot_step_down() {
    let mut r = Rig::running(Locale::ZhCn);
    r.press(&[KeyCode::Char('4')]);
    r.app.council.as_mut().unwrap()["list"] = json!([key('a')]);
    r.press(&[KeyCode::Char('x')]);
    assert!(r.app.banner.as_deref().is_some_and(|b| b.starts_with("最后一个锚点不能退出")));
    r.app.on_event(Event::Network(network(false)));
    for k in ['p', 'u', 'x'] {
        r.press(&[KeyCode::Char(k)]);
        assert_eq!(r.app.banner.as_deref(), Some("只有锚点节点能这样做。"), "{k}");
    }
    assert!(matches!(r.app.modal, Modal::None) && r.acted().is_empty());
}

#[test]
fn an_anchor_node_hides_a_profile_from_its_record_and_shows_it_again() {
    let mut r = Rig::running(Locale::ZhCn);
    r.app.open_detail(detail::Kind::User, &key('5'));
    r.press(&[KeyCode::Char('x')]);
    assert!(matches!(&r.app.modal, Modal::Confirm { title, .. } if title == "隐藏资料？"));
    r.press(&[YES]);
    assert!(matches!(&r.acted()[..], [Action::Statement(b)] if *b == json!({"kind": "hide", "key": key('5'), "hidden": true})));
    // Hidden by this node: the same key shows it again.
    r.app.modal = Modal::None;
    r.app.intros.insert(key('5'), json!({"bio": "", "hidden_by": [key('a')]}));
    r.press(&[KeyCode::Char('x'), YES]);
    assert!(matches!(&r.acted()[..], [Action::Statement(b)] if b["hidden"] == false));
}

#[test]
fn the_door_page_and_the_new_council_steps_can_be_tried_in_the_demo() {
    let mut d = Demo::new(Locale::ZhCn);
    d.r.press(&[KeyCode::Char('8')]);
    d.pass(1);
    assert!(d.shown().contains("14/20"), "{}", d.shown());
    d.r.press(&[KeyCode::Char('t'), KeyCode::Char('s'), YES]);
    d.pass(2);
    d.r.press(&[KeyCode::Esc]);
    d.pass(1);
    assert!(d.shown().contains("没有等本节点附议的"), "{}", d.shown());
    d.r.press(&[KeyCode::Char('4'), KeyCode::Char('p')]).write(&"37b8".repeat(16)).write("").write("试一试");
    d.pass(2);
    d.r.press(&[YES]);
    d.pass(2);
    d.r.press(&[KeyCode::Esc]);
    d.pass(1);
    assert!(d.shown().contains("试一试"), "{}", d.shown());
}
