//! `bsb-mesh tui --demo`: the interface with a made-up node, to try it without having one.
//!
//! This stands in for `poll`: it answers the same questions with the same kinds of events, but
//! opens no connection, reads no config and writes nothing. What is done here only changes the
//! made-up node.

use super::live::Own;
use super::look::{node_fits, Look, Site, Sort, Wanted, Who, PER_PAGE};
use super::poll::{Action, After, Done, Event, HostNow, ServiceOp, Starting, Work};
use super::theme::now_ms;
use crate::api::telemetry::{
    LocalMonitorCache, LocalMonitorEventDto, LocalMonitorResources, LocalMonitorResponse,
    LocalMonitorTraffic, LocalMonitorTrafficCategories, LocalMonitorTrafficStatuses,
};
use crate::config::Config;
use crate::council::{
    need, AnchorGovernanceStats, MemberBallotStatus, MemberBallotView, ResolutionStatus, ResolutionView,
};
use crate::db::node_census::{
    NodeContributionResponse, NodeDailyContribRow, NodeLeaderboardRow, NodeRecentSegment,
};
use crate::db::stats::{
    BsbCommunityStatsResponse, BsbCommunityTopSaved, BsbCommunityTopSegment, BsbCommunityTopSubmission,
    BsbCommunityTotals, BsbContributionLifetime, BsbContributionStatsResponse, BsbLeaderboardPagination,
    BsbLeaderboardResponse, BsbLeaderboardRow, BsbRecentSubmission, BsbSegmentInfoItem, BsbStatsFederationMeta,
};
use crate::i18n::Locale;
use crate::logging::AuditLogEntryDto;
use crate::preflight::reference_mainnet_probe;
use crate::protocol::{unix_ms_to_cst_date as day, CouncilVoteChoice};
use crate::state::TrafficMinutePoint;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::time::Duration;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

const PEER_URLS: [&str; 4] = [
    "https://wutong.example.com",
    "https://polaris.example.com",
    "https://router.example.net",
    "https://old-laptop.example.org",
];
/// Where the notice period of a resolution takes three days, the demo takes a minute.
const NOTICE_MS: u64 = 60_000;
const START_SECS: u64 = 5;

/// Key ids of the made-up nodes: 0 is the node itself, then the four peers.
fn key(i: usize) -> String {
    ["5c1f", "a27d", "e903", "37b8", "d46a"][i].repeat(16)
}

pub fn config(lang: Locale) -> Config {
    let mut c = Config::default();
    c.node.name = name(0, lang);
    c.node.listen = "127.0.0.1:9876".into();
    c.node.public_url = "https://sakura.example.com".into();
    c.node.local_api_token = "demo".into();
    c.node.db_path = "demo/bsb-mesh.db".into();
    c.node.trusted_proxies = vec!["127.0.0.1/32".into(), "::1/128".into()];
    c.node.client_ip_header = "cf-connecting-ip".into();
    c.bsb_api.segment_cache_mb = 32;
    c
}

fn name(i: usize, lang: Locale) -> String {
    let (en, zh) = [
        ("Sakura 01", "樱花一号"),
        ("Plane Tree 02", "梧桐二号"),
        ("Polaris", "北极星"),
        ("Router in the hallway", "路由器上的小节点"),
        ("Old laptop", "旧笔记本"),
    ][i];
    lang.pick(en, zh).into()
}

/// Somebody who contributes: submissions, skips and the time saved, in all and today.
struct Person {
    id: String,
    name: String,
    node: Option<usize>,
    base: [u64; 3],
    today: [u64; 3],
}

struct Segment {
    id: String,
    video: String,
    who: usize,
    category: &'static str,
    start: f64,
    end: f64,
    votes: i64,
    hidden: bool,
    skips: u64,
    today: u64,
    at: u64,
}

impl Segment {
    fn is_on(&self, site: Site) -> bool {
        match site {
            Site::All => true,
            Site::Bilibili => self.video.starts_with("BV"),
            Site::YouTube => !self.video.starts_with("BV"),
        }
    }

    fn status(&self) -> &'static str {
        match (self.hidden, self.votes) {
            (true, _) => "hidden",
            (_, v) if v <= -2 => "downvoted",
            _ => "visible",
        }
    }

    /// The node it came through.
    fn via(&self) -> usize {
        [0, 0, 0, 0, 1, 1, 1, 2, 2, 3][self.id.bytes().map(usize::from).sum::<usize>() % 10]
    }
}

fn on_site(n: u64, site: Site) -> u64 {
    match site {
        Site::All => n,
        Site::Bilibili => n - n / 5,
        Site::YouTube => n / 5,
    }
}

/// A page of a list, and the cursor of the next one.
fn page_of<'a>(all: &[&'a Segment], cursor: &Option<String>) -> (Vec<&'a Segment>, Option<String>) {
    let from = cursor.as_ref().and_then(|c| c.parse().ok()).unwrap_or(0).min(all.len());
    let to = (from + PER_PAGE).min(all.len());
    (all[from..to].to_vec(), (to < all.len()).then(|| to.to_string()))
}

/// The made-up node, second by second.
pub struct Stage {
    rnd: StdRng,
    lang: Locale,
    now_ms: u64,
    started_ms: u64,
    seconds: u64,
    /// Seconds until it answers (`None`: the service is stopped).
    answers_in: Option<u64>,
    debt: f64,
    requests: u64,
    bytes: u64,
    limited: u64,
    faults: u64,
    speeds: [u64; 8],
    minutes: VecDeque<TrafficMinutePoint>,
    events: VecDeque<Value>,
    people: Vec<Person>,
    /// Every segment there is, the oldest first.
    library: Vec<Segment>,
    logs: VecDeque<AuditLogEntryDto>,
    records: u64,
    name: String,
    bio: String,
    contact: String,
    avatar: Value,
    announcements: Vec<Value>,
    anchors: Vec<usize>,
    resolutions: Vec<ResolutionView>,
    /// Statements of other anchor nodes that wait for this one (page 8), until it seconds them.
    waiting: usize,
}

impl Stage {
    pub fn new(lang: Locale, now_ms: u64) -> Self {
        let mut s = Stage {
            rnd: StdRng::seed_from_u64(now_ms),
            lang,
            now_ms,
            started_ms: now_ms - (3 * 86_400 + 4 * 3600) * 1000,
            seconds: 0,
            answers_in: Some(0),
            debt: 0.0,
            requests: 2_214_000,
            bytes: 31_400_000_000,
            limited: 212,
            faults: 3,
            speeds: [0; 8],
            minutes: VecDeque::new(),
            events: VecDeque::new(),
            people: Vec::new(),
            library: Vec::new(),
            logs: VecDeque::new(),
            records: 5_173,
            name: name(0, lang),
            bio: lang.pick("A small machine in Tokyo, always on.", "东京的小机器，常年在线，欢迎使用。").into(),
            contact: String::new(),
            avatar: avatar(),
            announcements: vec![json!({
                "level": "maintenance",
                "title": lang.pick("Update on Saturday afternoon", "周六下午升级新版本"),
                "text": lang.pick(
                    "Every node restarts once. The others keep answering meanwhile.",
                    "每个节点会重启一次，期间其他节点照常服务。",
                ),
                "link": "https://example.com/news",
                "expires_at": now_ms + 2 * 86_400_000,
                "anchor": key(1),
                "anchor_name": name(1, lang),
            })],
            anchors: vec![0, 1, 2],
            resolutions: Vec::new(),
            waiting: 2,
        };
        let day = 86_400_000;
        let mut open = s.resolution(1, 1, now_ms - day);
        open.add = vec![key(3)];
        open.reason = lang.pick("It ran for three months without a break.", "稳定运行了三个月，没断过。").into();
        let mut other = s.resolution(2, 2, now_ms - 2 * day);
        other.rules_version = Some(9);
        other.reason = lang.pick("Needed for chapters.", "章节功能要用到。").into();
        let mut old = s.resolution(3, 0, now_ms - 40 * day);
        old.add = vec![key(2)];
        old.status = ResolutionStatus::Passed;
        old.decided_at_ms = Some(now_ms - 35 * day);
        old.reason = lang.pick("Welcome!", "欢迎加入！").into();
        old.ballots = [0, 1].map(|i| ballot(i, MemberBallotStatus::Approve, old.created_at_ms)).to_vec();
        s.resolutions = vec![open, other, old];
        for i in 0..60 {
            let minute_epoch = now_ms / 60_000 - 59 + i;
            let secs = if i == 59 { now_ms % 60_000 / 1000 } else { 60 };
            let total_reqs = (s.wave(i as f64 * 60.0 - 3540.0) * secs as f64) as u64;
            let limited = if i == 22 { 9 } else { 0 };
            s.minutes.push_back(TrafficMinutePoint {
                minute_epoch,
                total_reqs,
                read_reqs: total_reqs,
                write_reqs: 0,
                mesh_reqs: 0,
                fed_reqs: 0,
                rate_limited_429: limited,
                bytes_out: total_reqs * 14_000,
            });
        }
        s.settle();
        for i in (0..40).rev() {
            let at = now_ms - i * 23_000 - 4_000;
            s.happens(at);
        }
        s.log("http_429_limited", "/api/skipSegments/{prefix}", 429, 0, "rate_limited", now_ms - 2_240_000, 8);
        s.log("slow_request", "/api/skipSegments/{prefix}", 200, 1890, "slow_request", now_ms - 900_000, 0);
        s.log("sig_or_pow_rejected", "/fed/v1/events", 200, 0, "bad_signature", now_ms - 400_000, 2);
        s
    }

    /// A resolution by one anchor node, with its own ballot on it.
    fn resolution(&self, id: usize, by: usize, at: u64) -> ResolutionView {
        let ballots = self.anchors.iter().map(|i| {
            let status = if *i == by { MemberBallotStatus::Approve } else { MemberBallotStatus::Pending };
            ballot(*i, status, at)
        });
        ResolutionView {
            resolution_id: ["", "9b1e", "40fd", "c752", "6e0a", "b3f9"][id].repeat(16),
            epoch: 1,
            sub_epoch: 0,
            proposer: key(by),
            created_at_ms: at,
            voting_secs: 7 * 86_400,
            deadline_ms: at + 7 * 86_400_000,
            add: Vec::new(),
            remove: Vec::new(),
            rules_version: None,
            is_self_resignation: false,
            reason: String::new(),
            status: ResolutionStatus::Voting,
            decided_seq: None,
            decided_at_ms: None,
            first_complete_at_ms: None,
            ripe_at_ms: None,
            roster_size: self.anchors.len(),
            needed: need(self.anchors.len()),
            approves_count: 0,
            rejects_count: 0,
            abstains_count: 0,
            missed_count: 0,
            pending_count: 0,
            ballots: ballots.collect(),
        }
    }

    /// Visitors per second at a moment: hills of two sizes.
    fn wave(&self, t: f64) -> f64 {
        (9.0 + 5.0 * (t / 97.0).sin() + 2.5 * (t / 23.0).sin()).max(0.5)
    }

    #[allow(clippy::too_many_arguments)]
    fn log(&mut self, kind: &'static str, route: &'static str, status: u16, ms: u64, reason: &'static str, at: u64, again: u64) {
        self.logs.push_front(AuditLogEntryDto {
            seq: self.logs.front().map_or(1, |l| l.seq + 1),
            timestamp: String::new(),
            ts_ms: at,
            last_seen_ms: at + again * 1500,
            level: "warn",
            kind,
            method: "GET",
            route,
            status,
            duration_ms: ms,
            bytes_out: if status == 200 { 48_000 } else { 60 },
            reason,
            service: None,
            table: None,
            limit: None,
            ua: "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0".into(),
            suppressed: again,
        });
        self.logs.truncate(200);
    }

    /// The people and what they did before the demo began.
    fn settle(&mut self) {
        let names = self.lang.pick(
            "Mint,Night Breeze,K.,Cat on the road,Lin,Paper Plane,Moss,Tuesday,Salt,North Wind,Ivy,Pebble,Echo,Maple,Dusk,Orange,Quiet Harbour,Juniper,Plum,Lantern",
            "薄荷糖,夏夜微风,K.,旅行的猫,小林,纸飞机,青苔,星期二,海盐,北风,长颈鹿,小石子,回声,枫叶,黄昏,橘子,安静的港口,月光邮局,话梅,灯笼",
        );
        let names: Vec<&str> = names.split(',').collect();
        for i in 0..64usize {
            // A few did very much, most of them little.
            let share = 41_000.0 / (i as f64 + 1.6).powf(1.15);
            let mut id = String::new();
            while id.len() < 64 {
                id += &format!("{:08x}", self.rnd.gen::<u32>());
            }
            let submissions = share as u64 + self.rnd.gen_range(1..40);
            let skips = (share * self.rnd.gen_range(40.0..160.0)) as u64;
            self.people.push(Person {
                id,
                name: names.get(i).unwrap_or(&"").to_string(),
                node: None,
                base: [submissions, skips, skips * self.rnd.gen_range(21_000..48_000)],
                today: [0; 3],
            });
        }
        for (i, base) in [(0, [318, 20_100, 611_000_000]), (1, [2_870, 91_000, 2_900_000_000]), (2, [44, 3_200, 90_000_000])] {
            self.people.push(Person { id: key(i), name: String::new(), node: Some(i), base, today: [0; 3] });
        }
        for i in 0..1400u64 {
            self.submit(self.now_ms - 200 * 86_400_000 + i * 12_300_000);
        }
        for p in &mut self.people {
            p.today = [0; 3];
        }
        for i in 0..self.library.len() {
            self.library[i].today = 0;
        }
        for _ in 0..30_000 {
            self.skip();
        }
    }

    /// Somebody submits a segment; half of the time for a video that has some already.
    fn submit(&mut self, at: u64) -> usize {
        let letters = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz123456789";
        let mut word = |n: usize| -> String {
            (0..n).map(|_| letters[self.rnd.gen_range(0..letters.len())] as char).collect()
        };
        let (id, from_bilibili, youtube) = (word(64).to_lowercase(), format!("BV1{}", word(9)), word(11));
        let near = self.library.len().saturating_sub(60)..self.library.len();
        let video = if !near.is_empty() && self.rnd.gen_bool(0.5) {
            self.library[self.rnd.gen_range(near)].video.clone()
        } else if self.rnd.gen_bool(0.8) {
            from_bilibili
        } else {
            youtube
        };
        let categories = ["sponsor", "sponsor", "sponsor", "selfpromo", "intro", "outro", "interaction", "poi_highlight"];
        let start = self.rnd.gen_range(0..900) as f64;
        // (Squaring prefers the people at the top of the list.)
        let who = (self.rnd.gen::<f64>().powi(2) * self.people.len() as f64) as usize;
        let who = who.min(self.people.len() - 1);
        let votes = [0, 0, 0, 1, 1, 2, 4, 9, -1, -3][self.rnd.gen_range(0..10usize)];
        self.library.push(Segment {
            id,
            video,
            who,
            category: categories[self.rnd.gen_range(0..categories.len())],
            start,
            end: start + self.rnd.gen_range(6..95) as f64,
            votes,
            hidden: votes < -2 && self.rnd.gen_bool(0.4),
            skips: 0,
            today: 0,
            at,
        });
        self.people[who].today[0] += 1;
        self.people[who].base[0] += 1;
        self.library.len() - 1
    }

    /// A visitor skips a segment: mostly one of the newer ones.
    fn skip(&mut self) {
        let back = (self.rnd.gen::<f64>().powi(3) * self.library.len() as f64) as usize;
        let i = self.library.len() - 1 - back.min(self.library.len() - 1);
        let s = &mut self.library[i];
        if s.votes <= -2 || s.hidden {
            return;
        }
        s.skips += 1;
        s.today += 1;
        let saved = ((s.end - s.start) * 1000.0) as u64;
        let p = &mut self.people[s.who];
        for count in [&mut p.base, &mut p.today] {
            count[1] += 1;
            count[2] += saved;
        }
    }

    /// Somebody submits a segment or votes on one.
    fn happens(&mut self, at: u64) {
        let is_vote = self.rnd.gen_bool(0.35);
        let (i, who) = if is_vote {
            let back = self.rnd.gen_range(0..20);
            (self.library.len() - 1 - back, self.rnd.gen_range(0..40usize))
        } else {
            let i = self.submit(at);
            (i, self.library[i].who)
        };
        if is_vote {
            self.library[i].votes += 1;
        }
        let name = self.name_of(who);
        let (s, p) = (&self.library[i], &self.people[who]);
        self.records += 1;
        let event = LocalMonitorEventDto {
            ingest_seq: self.records,
            event_id: s.id.clone(),
            kind: if is_vote { "segment.vote" } else { "segment.submit" }.into(),
            origin: "native".into(),
            author: p.id.clone(),
            author_name: name.clone(),
            actor_kind: if p.node.is_some() { "node" } else { "user" },
            actor_id: p.id.clone(),
            actor_name: name,
            via_node_pubkey: None,
            via_node_name: None,
            created_at: at,
            received_at: at,
            video_id: Some(s.video.clone()),
            target_uuid: Some(s.id.clone()),
        };
        self.events.push_front(json!(event));
        self.events.truncate(40);
        // (It may be left open for long. The numbers of the people stay.)
        if self.library.len() > 4000 {
            self.library.drain(..1000);
        }
    }

    fn name_of(&self, who: usize) -> String {
        match self.people[who].node {
            Some(0) => self.name.clone(),
            Some(i) => name(i, self.lang),
            None => self.people[who].name.clone(),
        }
    }

    /// Let one second pass.
    pub fn second(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
        self.seconds += 1;
        match &mut self.answers_in {
            None => return,
            Some(0) => {}
            Some(left) => {
                *left -= 1;
                return;
            }
        }
        let t = self.seconds;
        self.debt += self.wave(t as f64) * self.rnd.gen_range(0.6..1.4);
        let visitors = self.debt as u64;
        self.debt -= visitors as f64;
        self.requests += visitors;
        self.bytes += visitors * 14_000;
        for _ in 0..visitors {
            let group = match self.rnd.gen_range(0..1000) {
                0..=279 => 0,
                280..=699 => 1,
                700..=869 => 2,
                870..=959 => 3,
                960..=993 => 4,
                994..=998 => 5,
                _ => 6,
            };
            self.speeds[group] += 1;
        }
        for _ in 0..visitors / 3 {
            self.skip();
        }
        // Every few minutes something goes wrong, so that it can be seen what that looks like.
        let limited = if (40..43).contains(&(t % 150)) { self.rnd.gen_range(2..7) } else { 0 };
        self.limited += limited;
        if limited > 0 && t % 150 == 40 {
            self.log("http_429_limited", "/api/skipSegments/{prefix}", 429, 0, "rate_limited", now_ms, 11);
        }
        if t % 200 == 75 {
            self.faults += 1;
            self.log("http_5xx_fault", "/api/skipSegments/{prefix}", 500, 812, "internal_error", now_ms, 0);
        }
        if t % 70 == 20 {
            let ms = self.rnd.gen_range(1010..2600);
            self.log("slow_request", "/api/videoLabels/{prefix}", 200, ms, "slow_request", now_ms, 0);
        }
        if self.rnd.gen_bool(0.16) || t == 3 {
            self.happens(now_ms);
        }
        let minute_epoch = now_ms / 60_000;
        if self.minutes.back().is_none_or(|m| m.minute_epoch != minute_epoch) {
            self.minutes.pop_front();
            self.minutes.push_back(TrafficMinutePoint {
                minute_epoch,
                total_reqs: 0,
                read_reqs: 0,
                write_reqs: 0,
                mesh_reqs: 0,
                fed_reqs: 0,
                rate_limited_429: 0,
                bytes_out: 0,
            });
        }
        if let Some(m) = self.minutes.back_mut() {
            m.total_reqs += visitors;
            m.rate_limited_429 += limited;
        }
        for r in &mut self.resolutions {
            if r.status == ResolutionStatus::Notice && r.ripe_at_ms.is_some_and(|at| at <= now_ms) {
                r.status = ResolutionStatus::Passed;
                r.decided_at_ms = Some(now_ms);
                for k in &r.add {
                    self.anchors.extend((0..5).find(|i| key(*i) == *k && !self.anchors.contains(i)));
                }
            }
        }
    }

    fn answers(&self) -> bool {
        self.answers_in == Some(0)
    }

    pub fn monitor(&self) -> Value {
        json!(LocalMonitorResponse {
            scope: "local_only",
            generated_at: String::new(),
            now_ms: self.now_ms,
            uptime_secs: (self.now_ms - self.started_ms) / 1000,
            node_pubkey: key(0),
            node_name: self.name.clone(),
            version: env!("CARGO_PKG_VERSION").into(),
            traffic: LocalMonitorTraffic {
                total_requests: self.requests,
                total_bytes_out: self.bytes,
                categories: LocalMonitorTrafficCategories {
                    bsb_prefix_reads: self.requests,
                    bsb_direct_reads: 0,
                    stats_and_ui_reads: 0,
                    bridge_submits: 0,
                    bridge_votes: 0,
                    view_pings: 0,
                    native_mesh_reads: 0,
                    native_mesh_writes: 0,
                    federation_rpc: 0,
                },
                statuses: LocalMonitorTrafficStatuses {
                    s2xx: self.requests - self.limited - self.faults,
                    s4xx: self.limited,
                    s429: self.limited,
                    s5xx: self.faults,
                },
                minute_series: self.minutes.iter().cloned().collect(),
            },
            cache: LocalMonitorCache {
                hits: 9_120,
                misses: 610,
                hit_rate_pct: 93.7,
                entries: 340,
                pending_views_buffer: 0,
            },
            resources: LocalMonitorResources {
                rss_bytes: Some((168 << 20) + (self.seconds % 600) * 40_000),
                db_file_bytes: Some(15_300_000_000),
                wal_file_bytes: Some(4 << 20),
            },
            logs_dropped_total: 0,
            audit_logs_visible: true,
            recent_audit_logs: self.logs.iter().cloned().collect(),
            extension_clients: Some(self.extension_clients()),
            recent_events: Vec::new(),
        })
        .merged("recent_events", json!(self.events))
    }

    /// Made-up shares of the extension's channels, growing with the demo's clock.
    fn extension_clients(&self) -> crate::state::ExtensionClientsView {
        let n = 400 + self.seconds * 3;
        let part = |pct: u64| n * pct / 100;
        let map = |pairs: &[(&str, u64)]| pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect();
        crate::state::ExtensionClientsView {
            requests: n,
            channels: map(&[
                ("cws", part(68)),
                ("github", part(14)),
                ("amo", part(9)),
                ("userscript", part(6)),
                ("dev", n - part(68) - part(14) - part(9) - part(6)),
            ]),
            platforms: map(&[
                ("chrome", part(61)),
                ("edge", part(23)),
                ("safari", part(5)),
                ("firefox", n - part(61) - part(23) - part(5)),
            ]),
            systems: map(&[("windows", part(70)), ("macos", part(18)), ("linux", n - part(70) - part(18))]),
            managers: map(&[("userscripts", part(5)), ("tampermonkey", part(6) - part(5))]),
            versions: map(&[("0.8.1", part(83)), ("0.8.0", n - part(83))]),
        }
    }

    pub fn metrics(&self) -> String {
        let mut out = format!("bsb_mesh_http_5xx_faults_total {}\n", self.faults);
        let mut sum = 0;
        for (i, n) in self.speeds.iter().enumerate() {
            sum += n;
            let bound = super::live::BOUNDS_MS.get(i).map_or("+Inf".into(), u64::to_string);
            out += &format!("bsb_mesh_http_request_duration_ms_bucket{{le=\"{bound}\"}} {sum}\n");
        }
        out
    }

    /// What a node (the own one, or a peer that is behind with the names) says about its data.
    fn data(&self, names: &str) -> Value {
        json!({
            "reconcile": {"site_roots_xor": {"Bilibili": "a1", "YouTube": "b2"}, "global_root_xor": "c3"},
            "stats_federation": {
                "site_stats_roots": {"Bilibili": "d4", "YouTube": "e5"}, "nodes_root_hash": "f6",
                "profiles_root_hash": names, "total_skips": 41_200 + self.requests / 90,
                "total_saved_ms": 1_730_000_000u64, "today_active_nodes": 5,
            },
        })
    }

    pub fn network(&self) -> Value {
        let away = (95..140).contains(&(self.seconds % 180));
        let peers: Vec<Value> = (1..5)
            .map(|i| {
                let gone = i == 4 || (i == 3 && away);
                json!({
                    "url": PEER_URLS[i - 1],
                    "node_pubkey": key(i),
                    "node_name": name(i, self.lang),
                    "state": if gone { "degraded" } else { "healthy" },
                    "rtt_ms": if gone { Value::Null } else { json!([0, 38, 121, 64, 0][i] + self.seconds % 5) },
                    "lag_events": if i == 4 { 37 } else { 0 },
                    "fail_count": if i == 4 { 214 } else { u64::from(gone) * 3 },
                    "bad_score": 0,
                    "last_ok_ms": match i {
                        4 => self.now_ms - 3 * 86_400_000,
                        _ if gone => self.now_ms - (self.seconds % 180 - 94) * 1000,
                        _ => self.now_ms - self.seconds % 4 * 1000,
                    },
                })
            })
            .collect();
        let healthy = peers.iter().filter(|p| p["state"] == "healthy").count();
        let anchors: Vec<Value> = self.anchors.iter().map(|i| json!({"pubkey": key(*i)})).collect();
        self.data("01")
            .merged("self_node", json!({
                "node_name": self.name, "node_pubkey": key(0), "enabled_services": ["Bilibili", "YouTube"],
                "total_events": self.records,
            }))
            .merged("trust", json!({
                "self_is_anchor": true, "established": true, "rules_version": 8, "council_alarms": 0,
                "anchor_nodes": anchors,
            }))
            .merged("data", json!({
                "genesis_segments": 23_189_382, "federated_segments": self.records, "unique_videos": 8_421_377,
            }))
            .merged("peers", json!({"total": peers.len(), "healthy": healthy, "pending": 0, "list": peers}))
    }

    pub fn council(&self) -> Value {
        let stats: Vec<AnchorGovernanceStats> = self
            .anchors
            .iter()
            .map(|i| AnchorGovernanceStats { member: key(*i), approved: 3 - i / 2, missed: i / 2, ..Default::default() })
            .collect();
        let mut names: HashMap<String, String> = (1..5).map(|i| (key(i), name(i, self.lang))).collect();
        names.insert(key(0), self.name.clone());
        let mut mine = serde_json::Map::new();
        for r in &self.resolutions {
            let own = r.ballots.iter().find(|b| b.member == key(0) && b.rev > 0);
            mine.extend(own.map(|b| (r.resolution_id.clone(), json!({"choice": b.status}))));
        }
        let resolutions: Vec<ResolutionView> = self
            .resolutions
            .iter()
            .cloned()
            .map(|mut r| {
                let count = |s| r.ballots.iter().filter(|b| b.status == s).count();
                (r.approves_count, r.rejects_count, r.abstains_count) = (
                    count(MemberBallotStatus::Approve),
                    count(MemberBallotStatus::Reject),
                    count(MemberBallotStatus::Abstain),
                );
                r
            })
            .collect();
        json!({
            "established": true,
            "needed": need(self.anchors.len()),
            "list": self.anchors.iter().map(|i| key(*i)).collect::<Vec<_>>(),
            "default_voting_secs": 7 * 86_400,
            "notice_secs": NOTICE_MS / 1000,
            "member_names": names,
            "member_stats": stats,
            "pinned_peers": {"pinned": 3, "agree": 3, "differ": 0},
            "alarms": [],
            "resolutions": resolutions,
            "voter_ballots": mine,
        })
    }

    fn vote(&mut self, id: &str, choice: CouncilVoteChoice, reason: String) {
        let now = self.now_ms;
        let Some(r) = self.resolutions.iter_mut().find(|r| r.resolution_id == id) else { return };
        let Some(b) = r.ballots.iter_mut().find(|b| b.member == key(0)) else { return };
        b.status = match choice {
            CouncilVoteChoice::Approve => MemberBallotStatus::Approve,
            CouncilVoteChoice::Reject => MemberBallotStatus::Reject,
            CouncilVoteChoice::Abstain => MemberBallotStatus::Abstain,
        };
        (b.rev, b.voted_at_ms, b.reason) = (b.rev + 1, Some(now), reason);
        let yes = r.ballots.iter().filter(|b| b.status == MemberBallotStatus::Approve).count();
        (r.status, r.ripe_at_ms) = if yes >= r.needed {
            (ResolutionStatus::Notice, Some(now + NOTICE_MS))
        } else {
            (ResolutionStatus::Voting, None)
        };
    }

    fn start(&mut self) {
        // A service that was started again counts from zero.
        (self.requests, self.bytes, self.limited, self.faults, self.speeds) = (0, 0, 0, 0, [0; 8]);
        self.started_ms = self.now_ms + START_SECS * 1000;
        self.answers_in = Some(START_SECS);
    }

    /// Do what was confirmed, to the made-up node.
    fn act(&mut self, action: Action, lang: Locale) -> Done {
        let mut after = After::Refresh;
        let body = match action {
            Action::Rename { name, .. } => {
                self.name = name;
                lang.pick("The node has its new name.", "节点换上了新名字。")
            }
            Action::Statement(b) => {
                let text = |f: &str| b[f].as_str().unwrap_or("").to_string();
                match b["kind"].as_str() {
                    Some("bio") => self.bio = text("text"),
                    Some("contact") => self.contact = text("address"),
                    Some("avatar") if text("pixels").is_empty() => self.avatar = Value::Null,
                    Some("avatar") => self.avatar = json!({"palette": b["palette"], "pixels": b["pixels"]}),
                    _ => {
                        self.announcements.retain(|a| a["anchor"] != key(0));
                        if b["withdraw"] != true {
                            let days = b["days"].as_u64().unwrap_or(7);
                            let own = json!({
                                "level": b["level"], "title": b["title"], "text": b["text"], "link": b["link"],
                                "expires_at": self.now_ms + days * 86_400_000, "anchor": key(0), "anchor_name": self.name,
                            });
                            self.announcements.insert(0, own);
                        }
                    }
                }
                lang.pick("It would be signed and published now.", "平时这时就已经签名发布了。")
            }
            Action::Vote { resolution_id, choice, reason, .. } => {
                self.vote(&resolution_id, choice, reason);
                lang.pick(
                    "Your ballot counts. (The notice period takes a minute here, not three days.)",
                    "票已经算上了。（演示里公示期只有一分钟，不是三天。）",
                )
            }
            Action::Service(ServiceOp::Stop) | Action::Uninstall { .. } => {
                self.answers_in = None;
                lang.pick("The made-up node is off. Page 5 starts it again.", "演示节点停了，在第 5 页可以再启动。")
            }
            Action::Service(_) | Action::Deploy(_) => {
                self.start();
                lang.pick("The made-up node answers in a few seconds.", "演示节点几秒后就会应答。")
            }
            Action::SaveConfig { config, .. } => {
                after = After::ReloadAndOfferRestart(config);
                lang.pick("The changes would be in the config file now.", "平时这时改动就已经写进配置文件了。")
            }
            Action::Cosign => {
                self.waiting = 0;
                lang.pick("They would be seconded now.", "平时这时就已经附议了。")
            }
            Action::BanList { .. } => lang.pick("The list would be signed now.", "平时这时清单就已经签好了。"),
            Action::SaveSuspicious { .. } | Action::ExportChain { .. } => {
                after = After::Nothing;
                lang.pick("The file would be written now.", "平时这时文件就已经写好了。")
            }
            Action::ImportChain { .. } => lang.pick("The chain file would be taken in now.", "平时这时就已经导入了。"),
            Action::Propose { add, remove, rules_to, reason, .. } => {
                let mut r = self.resolution(4, 0, self.now_ms);
                (r.add, r.remove, r.rules_version, r.reason) = (add, remove, rules_to, reason);
                self.resolutions.insert(0, r);
                lang.pick("The resolution is out; the other anchor nodes vote now.", "决议已经发出，轮到其他锚点投票了。")
            }
            Action::Resign { reason, .. } => {
                let mut r = self.resolution(5, 0, self.now_ms);
                (r.remove, r.reason, r.is_self_resignation) = (vec![key(0)], reason, true);
                (r.status, r.ripe_at_ms) = (ResolutionStatus::Notice, Some(self.now_ms + NOTICE_MS));
                self.resolutions.insert(0, r);
                lang.pick(
                    "The resignation is out. (The notice period takes a minute here.)",
                    "退出声明已经发出。（演示里公示期只有一分钟。）",
                )
            }
        };
        let note = lang.pick("Demo: nothing was really changed.", "演示：没有真的改动任何东西。");
        Done { title: lang.pick("Done", "完成").into(), body: format!("{body}\n\n{note}"), is_error: false, after }
    }

    /// What follows from something the pages ask for, and after how long.
    pub fn answer(&mut self, w: Work) -> Vec<(u64, Event)> {
        match w {
            Work::Segments(ids) => {
                let found = self.library.iter().filter(|s| ids.contains(&s.id)).map(|s| json!(self.info(s)));
                vec![(60, Event::Segments(found.collect()))]
            }
            Work::Intro(k) => {
                let answer = self.introduction(&k);
                vec![(60, Event::Intro { key: k, answer })]
            }
            Work::Look(look) => {
                let answer = Ok(self.seen(&look));
                vec![(if matches!(look, Look::Find(_)) { 500 } else { 200 }, Event::Seen { look, answer })]
            }
            Work::ComparePeers(urls) => urls
                .into_iter()
                .enumerate()
                .map(|(i, url)| {
                    let answer = match i {
                        3 => Err("connection timed out".into()),
                        2 => Ok(self.data("00")),
                        _ => Ok(self.data("01")),
                    };
                    (400 + 500 * i as u64, Event::PeerData { url, answer })
                })
                .collect(),
            Work::Probe { .. } => vec![(900, Event::Probe(Box::new(reference_mainnet_probe())))],
            Work::Guard => vec![(300, Event::Guard(Ok(self.guard())))],
            Work::BanPlan { file } => {
                let plan = json!({"rows": 3, "new": 2, "already_said": 1, "would_take_effect": 1, "unknown": [], "invalid": []});
                vec![(400, Event::BanPlan { file, csv: String::new(), answer: Ok(json!({ "list": plan })) })]
            }
            Work::ListImpact { add, remove, reason } => {
                let n = self.anchors.len();
                let then = n + add.len() - remove.len().min(n);
                let impact = json!({
                    "anchors_now": n, "anchors_then": then, "needed_now": need(n), "needed_then": need(then),
                    "kinds": [{"kind": "banned keys", "lost": 0, "gained": 1}, {"kind": "hidden segments", "lost": 0, "gained": 0}],
                });
                vec![(500, Event::ListImpact { add, remove, reason, answer: Ok(json!({ "impact": impact })) })]
            }
            Work::Act(action, lang) => {
                let takes = match action {
                    Action::Service(ServiceOp::Stop | ServiceOp::Restart) | Action::Deploy(_) => 2500,
                    _ => 600,
                };
                vec![(takes, Event::Done(self.act(action, lang)))]
            }
        }
    }

    /// What page 8 shows: the door, two suspicious contributors, two statements to second.
    fn guard(&self) -> Value {
        let lang = self.lang;
        let rules = [("ident_10min", 3, 0), ("addr_day", 1, 0), ("surge_gate", 0, 2)]
            .map(|(rule, refused, would)| json!({"rule": rule, "refused": refused, "would_refuse": would}));
        let suspect = |i: usize, bad: u32, all: u32| {
            json!({"subject_type": "pubkey", "subject_id": key(i), "recent": all, "recent_bad": bad, "standing": 1,
                   "first_seen_ms": self.now_ms - 6 * 86_400_000, "banned": false})
        };
        let ask = |i: usize, action: &str, reason: &str| {
            json!({"statement": {"subject_type": "pubkey", "subject_id": key(i), "action": action, "reason": reason, "expires_at": null},
                   "anchor_nodes_asking": [key(1)]})
        };
        let shown: Vec<Value> = [
            ask(3, "ban", lang.pick("advertising in every segment", "每个片段都在打广告")),
            ask(4, "ban", lang.pick("votes against everything", "什么都投反对票")),
        ]
        .into_iter()
        .take(self.waiting)
        .collect();
        json!({
            "risk": {"status": {"mode": "observe", "sync_mode": "observe", "sync_taken_today": 12, "rules": rules,
                                "surge_line_per_10min": 40, "surge_now": 6, "surge_windows_known": 900,
                                "addresses_watched": 2, "identities_counted": 57}},
            "suspicious": [suspect(3, 14, 20), suspect(4, 9, 12)],
            "cosign": {"pending": self.waiting, "shown": shown, "signed": 0, "left": self.waiting},
        })
    }

    fn introduction(&self, k: &str) -> Value {
        let (bio, avatar, contact) = match (0..5).find(|i| key(*i) == k) {
            Some(0) => (self.bio.clone(), self.avatar.clone(), self.contact.clone()),
            Some(1) => (
                self.lang.pick("Runs on an old hard disk, slowly but surely.", "跑在老机械硬盘上，慢但是稳。").into(),
                Value::Null,
                "https://example.org/contact".into(),
            ),
            _ => (String::new(), Value::Null, String::new()),
        };
        let mut v = json!({"bio": bio, "avatar": avatar, "deactivated": false, "hidden_by": []});
        if !contact.is_empty() {
            v["contact"] = json!(contact);
        }
        v
    }

    fn federation(&self) -> BsbStatsFederationMeta {
        BsbStatsFederationMeta {
            reporting_nodes: self.anchors.len(),
            trusted_nodes_only: true,
            stats_root_hash: String::new(),
            events_root_xor: None,
            nodes_root_hash: None,
        }
    }

    /// The answer of the node to a question of the pages.
    pub fn seen(&self, look: &Look) -> Value {
        match look {
            Look::Today { site } => self.today(*site),
            Look::Board { sort, who, site, page } => self.board(*sort, *who, *site, *page),
            Look::User { id, cursor } => self.user(id, cursor),
            Look::Node { id, days, cursor } => self.node(id, *days, cursor),
            Look::Find(wanted) => self.find(wanted),
        }
    }

    fn role(&self, who: usize) -> Option<String> {
        let i = self.people[who].node?;
        Some(if self.anchors.contains(&i) { "anchor" } else { "community" }.into())
    }

    fn board(&self, sort: Sort, who: Who, site: Site, page: usize) -> Value {
        let k = match sort {
            Sort::Submissions => 0,
            Sort::Skips => 1,
            Sort::Saved => 2,
        };
        let mut list: Vec<(usize, [u64; 3])> = (0..self.people.len())
            .filter(|i| match who {
                Who::All => true,
                Who::Users => self.people[*i].node.is_none(),
                Who::Nodes => self.people[*i].node.is_some(),
            })
            .map(|i| (i, self.people[i].base.map(|n| on_site(n, site))))
            .collect();
        list.sort_by_key(|(i, n)| (std::cmp::Reverse(n[k]), *i));
        let total = list.len();
        let rows = list.iter().enumerate().skip((page - 1) * PER_PAGE).take(PER_PAGE).map(|(rank, (i, n))| {
            let name = self.name_of(*i);
            BsbLeaderboardRow {
                rank: rank + 1,
                public_user_id: self.people[*i].id.clone(),
                has_custom_name: !name.is_empty(),
                user_name: name,
                is_node: self.people[*i].node.is_some(),
                node_role: self.role(*i),
                is_seed: false,
                submissions: n[0],
                skips: n[1],
                saved_ms: n[2],
            }
        });
        json!(BsbLeaderboardResponse {
            api_version: 1,
            generated_at: String::new(),
            sort: String::new(),
            filter: String::new(),
            rows: rows.collect(),
            pagination: BsbLeaderboardPagination {
                page,
                limit: PER_PAGE,
                total,
                total_pages: total.div_ceil(PER_PAGE),
            },
            federation: self.federation(),
        })
    }

    fn today(&self, site: Site) -> Value {
        let best = |k: usize| {
            let mut list: Vec<usize> = (0..self.people.len()).filter(|i| self.people[*i].today[k] > 0).collect();
            list.sort_by_key(|i| std::cmp::Reverse(self.people[*i].today[k]));
            list.truncate(5);
            list
        };
        let of = |i: usize, k: usize| on_site(self.people[i].today[k], site);
        let mut segments: Vec<&Segment> = self.library.iter().filter(|s| s.today > 0 && s.is_on(site)).collect();
        segments.sort_by_key(|s| std::cmp::Reverse(s.today));
        let sum = |k: usize| self.people.iter().map(|p| on_site(p.today[k], site)).sum::<u64>();
        json!(BsbCommunityStatsResponse {
            api_version: 1,
            today: day(self.now_ms),
            timezone: "Asia/Shanghai".into(),
            generated_at: String::new(),
            collection_started_at: None,
            totals: BsbCommunityTotals {
                skips: sum(1),
                saved_ms: sum(2),
                contributors: self
                    .people
                    .iter()
                    .filter(|p| on_site(p.today[0], site) + on_site(p.today[1], site) > 0)
                    .count() as u64,
                submitters_today: self.people.iter().filter(|p| on_site(p.today[0], site) > 0).count()
                    as u64,
            },
            top_segments: segments
                .iter()
                .take(5)
                .map(|s| BsbCommunityTopSegment {
                    uuid: s.id.clone(),
                    video_id: s.video.clone(),
                    cid: String::new(),
                    start_time: s.start,
                    end_time: s.end,
                    category: s.category.into(),
                    skips: s.today,
                    saved_ms: s.today * ((s.end - s.start) * 1000.0) as u64,
                    title: None,
                    part: None,
                })
                .collect(),
            top_saved: best(2)
                .into_iter()
                .map(|i| BsbCommunityTopSaved {
                    public_user_id: self.people[i].id.clone(),
                    user_name: self.name_of(i),
                    has_custom_name: !self.name_of(i).is_empty(),
                    is_node: self.people[i].node.is_some(),
                    node_role: self.role(i),
                    is_seed: false,
                    skips: of(i, 1),
                    saved_ms: of(i, 2),
                })
                .collect(),
            top_submissions: best(0)
                .into_iter()
                .map(|i| BsbCommunityTopSubmission {
                    public_user_id: self.people[i].id.clone(),
                    user_name: self.name_of(i),
                    has_custom_name: !self.name_of(i).is_empty(),
                    is_node: self.people[i].node.is_some(),
                    node_role: self.role(i),
                    is_seed: false,
                    submissions: of(i, 0),
                    videos: of(i, 0),
                })
                .collect(),
            federation: self.federation(),
        })
    }

    fn user(&self, id: &str, cursor: &Option<String>) -> Value {
        let who = self.people.iter().position(|p| p.id == id);
        let own: Vec<&Segment> = self.library.iter().rev().filter(|s| Some(s.who) == who).collect();
        let (some, next) = page_of(&own, cursor);
        let base = who.map_or([0; 3], |i| self.people[i].base);
        let name = who.map(|i| self.name_of(i)).unwrap_or_default();
        json!(BsbContributionStatsResponse {
            api_version: 1,
            has_custom_name: !name.is_empty(),
            user_name: if name.is_empty() { id.to_string() } else { name },
            is_node: who.is_some_and(|i| self.people[i].node.is_some()),
            node_role: who.and_then(|i| self.role(i)),
            is_seed: false,
            today_submissions: who.map_or(0, |i| self.people[i].today[0]),
            lifetime: BsbContributionLifetime {
                submissions: base[0],
                skip_segments: base[0],
                used_segments: base[0] * 4 / 5,
                skips: base[1],
                saved_ms: base[2],
                positive_segments: base[0] / 3,
            },
            recent_submissions: some
                .iter()
                .map(|s| BsbRecentSubmission {
                    uuid: s.id.clone(),
                    video_id: s.video.clone(),
                    cid: String::new(),
                    start_time: s.start,
                    end_time: s.end,
                    category: s.category.into(),
                    title: None,
                    part: None,
                    time_submitted: s.at as i64,
                    action_type: "skip".into(),
                    skips: s.skips,
                    status: s.status().into(),
                    positive: s.votes > 0,
                })
                .collect(),
            has_more: next.is_some(),
            next_cursor: next,
            mainnet_submissions: own.len() as u64,
            total_listed_submissions: own.len() as u64,
            genesis_capped: base[0] > own.len() as u64,
        })
        .merged("introduction", if who.is_some_and(|i| self.people[i].node.is_some()) { self.introduction(id) } else { Value::Null })
    }

    /// One line of the node list.
    fn node_row(&self, i: usize) -> NodeLeaderboardRow {
        let through: Vec<&Segment> = self.library.iter().filter(|s| s.via() == i).collect();
        let own = self.people.iter().find(|p| p.node == Some(i)).map_or(0, |p| p.base[0]);
        let days = [96, 88, 41, 93, 12][i];
        let skips = [1_204_331, 611_020, 88_213, 4_120, 37][i] + if i == 0 { self.seconds * 3 } else { 0 };
        NodeLeaderboardRow {
            rank: i + 1,
            node_pubkey: key(i),
            node_name: if i == 0 { self.name.clone() } else { name(i, self.lang) },
            bio: self.introduction(&key(i))["bio"].as_str().unwrap_or("").into(),
            role: if self.anchors.contains(&i) { "anchor" } else { "community" }.into(),
            is_anchor: self.anchors.contains(&i),
            is_seed: i < 2,
            reachability: if i == 4 { "nat" } else { "public" }.into(),
            public_url: match i {
                0 => "https://sakura.example.com".into(),
                4 => String::new(),
                _ => PEER_URLS[i - 1].into(),
            },
            version: if i == 4 { "0.1.4".into() } else { env!("CARGO_PKG_VERSION").into() },
            suite: 1,
            bound_bridges: vec![key(i).chars().rev().collect()],
            witness_anchors_today: if i == 4 { 0 } else { self.anchors.len() },
            active_days: days as usize,
            first_seen_date: day(self.now_ms - days * 86_400_000),
            last_seen_date: day(self.now_ms - if i == 4 { 3 * 86_400_000 } else { 0 }),
            valid_submissions: through.len() as u64 + own,
            bridged_submissions: through.len() as u64,
            native_submissions: own,
            votes_relayed: [8_110, 4_020, 655, 71, 2][i],
            contributors_served: [1_930, 1_004, 212, 9, 1][i],
            videos_covered: through.len() as u64 * 2 / 3,
            skips_reported: skips,
            saved_ms_reported: skips * 31_000,
            today_skips: if i == 4 { 0 } else { skips / 96 },
            today_submissions: 4 - i as u64,
        }
    }

    fn node(&self, id: &str, days: u32, cursor: &Option<String>) -> Value {
        let Some(i) = (0..5).find(|i| key(*i) == id) else { return Value::Null };
        let through: Vec<&Segment> = self.library.iter().rev().filter(|s| s.via() == i).collect();
        let (some, next) = page_of(&through, cursor);
        let row = self.node_row(i);
        let known = (row.active_days as u64).min(days as u64);
        let history = (0..known).rev().map(|back| {
            let online = !(i == 4 && back < 3) && (back * 7 + i as u64 * 5) % 23 != 4;
            NodeDailyContribRow {
                date: day(self.now_ms - back * 86_400_000),
                online,
                reachability: row.reachability.clone(),
                witness_count: if online { self.anchors.len() } else { 0 },
                submissions: 3,
                votes: 5,
                skips: 900,
                saved_ms: 27_000_000,
            }
        });
        json!(NodeContributionResponse {
            api_version: 1,
            generated_at: String::new(),
            total_active_anchors: self.anchors.len(),
            history: history.collect(),
            recent_segments: some
                .iter()
                .map(|s| NodeRecentSegment {
                    uuid: s.id.clone(),
                    video_id: s.video.clone(),
                    cid: String::new(),
                    start_time: s.start,
                    end_time: s.end,
                    category: s.category.into(),
                    action_type: "skip".into(),
                    origin: "bridge".into(),
                    time_submitted: s.at as i64,
                    skips: s.skips,
                    status: s.status().into(),
                })
                .collect(),
            has_more: next.is_some(),
            next_cursor: next,
            total_segments: through.len() as u64,
            node: row,
        })
        .merged("introduction", self.introduction(id))
    }

    fn info(&self, s: &Segment) -> BsbSegmentInfoItem {
        BsbSegmentInfoItem {
            video_id: s.video.clone(),
            cid: if s.is_on(Site::Bilibili) { "1176840213".into() } else { String::new() },
            start_time: s.start,
            end_time: s.end,
            votes: s.votes,
            locked: (s.votes >= 9) as i64,
            uuid: s.id.clone(),
            user_id: self.people[s.who].id.clone(),
            time_submitted: s.at as i64,
            views: s.skips,
            category: s.category.into(),
            action_type: if s.category == "poi_highlight" { "poi" } else { "skip" }.into(),
            service: if s.is_on(Site::Bilibili) { "Bilibili" } else { "YouTube" }.into(),
            video_duration: 1080.0,
            hidden: s.hidden as i64,
            reputation: 0.0,
            shadow_hidden: 0,
            hashed_video_id: String::new(),
            user_agent: "BilibiliSponsorBlock/0.10.4".into(),
            description: String::new(),
        }
    }

    fn find(&self, w: &Wanted) -> Value {
        let mut users: Vec<Value> = Vec::new();
        let mut nodes: Vec<Value> = Vec::new();
        let mut segments: Vec<&Segment> = Vec::new();
        let mut locks = Value::Null;
        if let Some(name) = &w.name {
            let wanted = name.to_lowercase();
            let fits = (0..self.people.len()).filter(|i| self.name_of(*i).to_lowercase().contains(&wanted));
            users.extend(fits.map(|i| json!({"userID": self.people[i].id, "userName": self.name_of(i)})));
            nodes.extend((0..5).map(|i| json!(self.node_row(i))).filter(|n| node_fits(n, name)));
        }
        if let Some((id, _)) = &w.video {
            segments.extend(self.library.iter().filter(|s| s.video == *id));
            segments.sort_by(|a, b| a.start.total_cmp(&b.start));
            let locked: Vec<&str> = segments.iter().filter(|s| s.votes >= 9).map(|s| s.category).collect();
            if !locked.is_empty() {
                locks = json!({"categories": locked, "reason": self.lang.pick("checked by hand", "人工核对过")});
            }
        }
        if let Some(id) = &w.id {
            segments.extend(self.library.iter().filter(|s| s.id == *id));
            nodes.extend((0..5).filter(|i| key(*i) == *id).map(|i| json!(self.node_row(i))));
            let found = (0..self.people.len()).filter(|i| self.people[*i].id == *id);
            users.extend(found.map(|i| json!({"userID": id, "userName": self.name_of(i)})));
        }
        let segments: Vec<BsbSegmentInfoItem> = segments.into_iter().map(|s| self.info(s)).collect();
        json!({"users": users, "nodes": nodes, "segments": segments, "locks": locks, "trouble": ""})
    }

    /// What the pages hear every second.
    pub fn news(&self) -> Vec<Event> {
        let own = Own::default();
        let mut out = vec![Event::Monitor {
            answer: if self.answers() { Ok(self.monitor()) } else { Err("Connection refused".into()) },
            own,
            secs: 1,
        }];
        out.push(Event::Starting(Starting {
            service_active: self.answers_in.is_some(),
            ..Starting::default()
        }));
        if self.answers() {
            if self.seconds.is_multiple_of(5) {
                out.push(Event::Metrics { at_ms: self.now_ms, text: self.metrics(), own });
            }
            out.push(Event::Host(HostNow {
                ram_total: Some(952 << 20),
                disk_total: Some(40 << 30),
                disk_free: Some(19 << 30),
                load: Some(0.21 + 0.1 * (self.seconds as f64 / 31.0).sin()),
                cores: 1,
            }));
            out.push(Event::Network(self.network()));
            out.push(Event::Council(self.council()));
            out.push(Event::Announcements(json!({"announcements": self.announcements})));
        }
        out
    }
}

trait Merged {
    /// The same object with one more field.
    fn merged(self, field: &str, v: Value) -> Value;
}

impl Merged for Value {
    fn merged(mut self, field: &str, v: Value) -> Value {
        self[field] = v;
        self
    }
}

fn ballot(i: usize, status: MemberBallotStatus, at: u64) -> MemberBallotView {
    let voted = status != MemberBallotStatus::Pending;
    MemberBallotView {
        member: key(i),
        status,
        rev: voted as u32,
        voted_at_ms: voted.then_some(at),
        is_proposer: false,
        reason: String::new(),
    }
}

/// A cherry blossom in the night, 32 x 32.
fn avatar() -> Value {
    let pixels: Vec<u8> = (0..32 * 32)
        .map(|i| {
            let (x, y) = (i % 32, i / 32);
            let (dx, dy) = (x as f64 - 15.5, y as f64 - 15.5);
            let (far, turn) = (dx.hypot(dy), dy.atan2(dx) + std::f64::consts::FRAC_PI_2);
            let notch = if (2.5 * turn).sin().abs() < 0.13 { 1.8 } else { 0.0 };
            let edge = 8.6 + 4.6 * (2.5 * turn).cos().abs() - notch;
            match far {
                f if f < 2.6 => 4,
                f if f < 5.0 => 3,
                f if f < 7.0 && f < edge => 2,
                f if f < edge => 1,
                _ if (x * 7 + y * 13) % 29 == 0 => 5,
                _ => 0,
            }
        })
        .collect();
    let bytes: Vec<u8> = pixels.chunks(2).map(|p| p[0] << 4 | p[1]).collect();
    json!({
        "palette": format!("112fcdf9be6afe8235{}", "000".repeat(10)),
        "pixels": crate::crypto::base64url_encode(&bytes),
    })
}

/// Play the node until the program ends.
pub async fn run(lang: Locale, mut wanted: UnboundedReceiver<Work>, events: UnboundedSender<Event>) {
    let mut stage = Stage::new(lang, now_ms());
    let mut second = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = second.tick() => {
                stage.second(now_ms());
                for e in stage.news() {
                    if events.send(e).is_err() {
                        return;
                    }
                }
            }
            w = wanted.recv() => {
                let Some(w) = w else { return };
                for (ms, e) in stage.answer(w) {
                    let events = events.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                        let _ = events.send(e);
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statements::AvatarBody;

    #[test]
    fn the_made_up_community_fits_together() {
        let s = Stage::new(Locale::ZhCn, 1_797_500_000_000);
        let board = s.seen(&Look::Board { sort: Sort::Saved, who: Who::All, site: Site::All, page: 1 });
        let rows = board["rows"].as_array().unwrap();
        assert_eq!(rows.len(), PER_PAGE);
        assert!(rows.windows(2).all(|r| r[0]["savedMs"].as_u64() >= r[1]["savedMs"].as_u64()));
        // Whoever is on the board has a record, with segments that can be looked up, all pages of them.
        let id = rows[0]["publicUserID"].as_str().unwrap().to_string();
        let (mut cursor, mut seen) = (None, 0);
        loop {
            let user = s.seen(&Look::User { id: id.clone(), cursor });
            assert_eq!(user["lifetime"]["savedMs"], rows[0]["savedMs"]);
            for x in user["recentSubmissions"].as_array().unwrap() {
                seen += 1;
                let wanted = Wanted::parse(x["videoID"].as_str().unwrap()).unwrap();
                let found = s.seen(&Look::Find(wanted));
                assert!(found["segments"].as_array().unwrap().iter().any(|f| f["UUID"] == x["uuid"] && f["userID"] == *id));
            }
            cursor = user["nextCursor"].as_str().map(String::from);
            if cursor.is_none() {
                assert_eq!(user["totalListedSubmissions"], seen);
                break;
            }
        }
        assert!(seen > PER_PAGE);
        assert!(s.seen(&Look::Node { id: key(4), days: 90, cursor: None })["node"]["nodeName"] == "旧笔记本");
        assert!(s.seen(&Look::Node { id: "x".into(), days: 30, cursor: None }).is_null());
    }

    #[test]
    fn the_made_up_node_behaves_like_one() {
        let start = 1_797_500_000_000;
        let mut s = Stage::new(Locale::En, start);
        let picture: AvatarBody = serde_json::from_value(s.avatar.clone()).unwrap();
        assert!(picture.indices().is_some() && !picture.looks_like_a_qr_code());
        let mut last = s.requests;
        for t in 1..=400 {
            s.second(start + t * 1000);
            assert!(s.requests >= last && s.minutes.len() == 60 && s.events.len() == 40 && s.library.len() <= 4000);
            last = s.requests;
        }
        assert!(s.limited > 212 && s.faults > 3 && s.logs.len() > 5);

        // A second vote in favour is enough; after the notice period the list has changed.
        let id = s.resolutions[0].resolution_id.clone();
        s.vote(&id, CouncilVoteChoice::Approve, String::new());
        assert_eq!((s.council()["resolutions"][0]["status"].as_str(), s.anchors.len()), (Some("notice"), 3));
        for t in 401..=465 {
            s.second(start + t * 1000);
        }
        assert_eq!((s.council()["resolutions"][0]["status"].as_str(), s.anchors.len()), (Some("passed"), 4));

        s.act(Action::Service(ServiceOp::Stop), Locale::En);
        s.second(start + 466_000);
        assert!(matches!(&s.news()[0], Event::Monitor { answer: Err(_), .. }));
        s.act(Action::Service(ServiceOp::Start), Locale::En);
        for t in 467..=475 {
            s.second(start + t * 1000);
        }
        assert!(matches!(&s.news()[0], Event::Monitor { answer: Ok(_), .. }) && s.requests < 400);
    }
}
