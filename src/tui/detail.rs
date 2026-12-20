//! One contributor or one node: the same record the web console opens at the side.

use super::look::{is_unknown_user, Look};
use super::monitor::category_word;
use super::nodes::avatar;
use super::theme::*;
use super::{first_shown, moved, App, List};
use crate::i18n::Locale;
use crate::statements::{AvatarBody, AVATAR_SIDE};
use crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use serde_json::Value;

/// How many records can lie on top of each other.
const DEPTH: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    User,
    Node,
}

#[derive(Debug, Clone)]
pub struct Detail {
    pub kind: Kind,
    pub id: String,
    data: Option<Value>,
    waiting: bool,
    trouble: Option<String>,
    cursor: Option<String>,
    /// The cursors of the pages before this one.
    earlier: Vec<Option<String>>,
    days: u32,
    pub at: usize,
}

impl Detail {
    fn look(&self) -> Look {
        match self.kind {
            Kind::User => Look::User { id: self.id.clone(), cursor: self.cursor.clone() },
            Kind::Node => Look::Node { id: self.id.clone(), days: self.days, cursor: self.cursor.clone() },
        }
    }

    fn segments(&self) -> &[Value] {
        let field = if self.kind == Kind::User { "recentSubmissions" } else { "recentSegments" };
        self.data.as_ref().and_then(|d| d[field].as_array()).map_or(&[], Vec::as_slice)
    }

    fn is_node(&self) -> bool {
        self.data.as_ref().is_some_and(|d| d["isNode"] == true)
    }
}

impl App {
    pub(super) fn open_detail(&mut self, kind: Kind, id: &str) {
        if id.is_empty() || self.details.len() >= DEPTH {
            return;
        }
        let d = Detail {
            kind,
            id: id.to_string(),
            data: None,
            waiting: true,
            trouble: None,
            cursor: None,
            earlier: Vec::new(),
            days: 30,
            at: 0,
        };
        let look = d.look();
        self.details.push(d);
        self.look(look);
    }

    pub(super) fn detail_seen(&mut self, look: &Look, answer: Result<Value, String>) {
        let Some(d) = self.details.iter_mut().rev().find(|d| d.look() == *look) else { return };
        d.waiting = false;
        match answer {
            Ok(v) if !v.is_null() => {
                (d.data, d.trouble) = (Some(v), None);
                d.at = d.at.min(d.segments().len().saturating_sub(1));
            }
            Ok(_) => d.trouble = None,
            Err(e) => d.trouble = Some(e),
        }
    }

    pub(super) fn on_detail_key(&mut self, code: KeyCode) {
        let Some(d) = self.details.last_mut() else { return };
        let more = d.data.as_ref().and_then(|v| v["nextCursor"].as_str().filter(|_| v["hasMore"] == true));
        let more = more.map(String::from);
        let len = d.segments().len();
        match code {
            KeyCode::Esc | KeyCode::Backspace => {
                self.details.pop();
                return;
            }
            KeyCode::Enter => {
                let video = d.segments().get(d.at).map(|s| text(&s["videoID"]));
                if let Some(v) = video {
                    self.find(&v);
                }
                return;
            }
            KeyCode::Char('n') if d.kind == Kind::User && d.is_node() => {
                let id = d.id.clone();
                return self.open_detail(Kind::Node, &id);
            }
            KeyCode::Char('u') if d.kind == Kind::Node => {
                let id = d.id.clone();
                return self.open_detail(Kind::User, &id);
            }
            KeyCode::Char('x') if d.id.len() == 64 => {
                let id = d.id.clone();
                return self.ask_hide_profile(id);
            }
            KeyCode::Char('d') if d.kind == Kind::Node => {
                d.days = if d.days == 30 { 90 } else { 30 };
                (d.cursor, d.at) = (None, 0);
                d.earlier.clear();
            }
            KeyCode::PageDown | KeyCode::Down | KeyCode::Char('j')
                if (code == KeyCode::PageDown || d.at + 1 >= len) && more.is_some() && !d.waiting =>
            {
                let old = std::mem::replace(&mut d.cursor, more);
                d.earlier.push(old);
                d.at = 0;
            }
            KeyCode::PageUp if !d.earlier.is_empty() && !d.waiting => {
                d.cursor = d.earlier.pop().flatten();
                d.at = 0;
            }
            _ => {
                d.at = moved(d.at, len, code);
                return;
            }
        }
        d.waiting = true;
        let look = d.look();
        self.look(look);
    }
}

pub fn status_word(status: &str, lang: Locale) -> (&'static str, Color) {
    match status {
        "visible" => (lang.pick("visible", "正常"), GOOD),
        "downvoted" => (lang.pick("downvoted", "已踩下线"), WARN),
        _ => (lang.pick("hidden", "已隐藏"), BAD),
    }
}

pub fn role_word(role: &str, lang: Locale) -> &'static str {
    match role {
        "anchor" => lang.pick("anchor node", "锚点节点"),
        "former_anchor" => lang.pick("former anchor node", "前锚点节点"),
        _ => lang.pick("community node", "社区节点"),
    }
}

fn reach_word(reach: &str, lang: Locale) -> &'static str {
    if reach == "public" { lang.pick("public", "公网可达") } else { lang.pick("behind NAT", "NAT 出站") }
}

/// A number with its explanation, as the tiles of the web console.
fn tile(name: &str, value: String, more: String) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!(" {} ", pad(name, 12)), soft()),
        Span::styled(pad(&value, 12), bold()),
        Span::styled(more, soft()),
    ])
}

fn intro_lines(x: &Value, lang: Locale) -> Vec<Line<'static>> {
    if !x.is_object() {
        return Vec::new();
    }
    let bio = text(&x["bio"]);
    vec![Line::from(if x["deactivated"] == true {
        colored(lang.pick(" Switched off by its owner", " 已由本人停用"), WARN)
    } else if x["hidden_by"].as_array().is_some_and(|h| !h.is_empty()) {
        Span::styled(lang.pick(" Introduction and picture were hidden by an anchor node.", " 简介和头像已被锚点节点屏蔽。"), soft())
    } else if bio.is_empty() {
        Span::styled(lang.pick(" No introduction yet", " 还没有写简介"), soft())
    } else {
        Span::raw(format!(" {bio}"))
    })]
}

fn user_lines(d: &Detail, v: &Value, lang: Locale) -> Vec<Line<'static>> {
    let life = &v["lifetime"];
    let name = text(&v["userName"]);
    let named = v["hasCustomName"] == true && !name.is_empty() && name != d.id;
    let mut out = vec![Line::from(Span::styled(
        format!(" {}", if named { name } else { short_key(&d.id) }),
        bold(),
    ))];
    out.push(Line::from(Span::styled(format!(" {}", clean(&d.id)), soft())));
    out.extend(intro_lines(&v["introduction"], lang));
    if d.is_node() {
        out.push(Line::from(vec![
            colored(format!(" {}", role_word(v["nodeRole"].as_str().unwrap_or(""), lang)), ACCENT),
            Span::styled(lang.pick("   n opens its record as a node", "   按 n 看节点记录"), soft()),
        ]));
    }
    let n = |f: &str| thousands(num(&life[f]));
    out.push(Line::default());
    out.push(tile(
        lang.pick("Submitted", "提交的片段"),
        n("submissions"),
        match lang {
            Locale::En => format!("{} used, {} today", n("usedSegments"), num(&v["todaySubmissions"])),
            Locale::ZhCn => format!("其中 {} 个被用上过，今天 {} 个", n("usedSegments"), num(&v["todaySubmissions"])),
        },
    ));
    out.push(tile(
        lang.pick("Time saved", "为大家节省"),
        time_saved(num(&life["savedMs"]), lang),
        match lang {
            Locale::En => format!("skipped {} times", n("skips")),
            Locale::ZhCn => format!("片段被跳过 {} 次", n("skips")),
        },
    ));
    if v["genesisCapped"] == true {
        out.push(Line::from(Span::styled(
            lang.pick(
                " Of the records from before the start of the network only a part is listed; the totals include all.",
                " 创世期的老数据只列出一部分，上面的总数是完整的。",
            ),
            soft(),
        )));
    }
    out
}

fn node_lines(d: &Detail, v: &Value, columns: usize, lang: Locale) -> Vec<Line<'static>> {
    let n = &v["node"];
    let name = match text(&n["nodeName"]) {
        n if n.is_empty() => short_key(&d.id),
        n => n,
    };
    let mut out = vec![
        Line::from(Span::styled(format!(" {name}"), bold())),
        Line::from(Span::styled(format!(" {}", clean(&d.id)), soft())),
    ];
    out.extend(intro_lines(&v["introduction"], lang));
    let seed = if n["isSeed"] == true { lang.pick(" (starting list)", "（起始名单）") } else { "" };
    out.push(Line::from(vec![
        colored(format!(" {}{seed}", role_word(n["role"].as_str().unwrap_or(""), lang)), ACCENT),
        Span::raw(format!(
            "   {}   v{}   {} {}",
            reach_word(n["reachability"].as_str().unwrap_or(""), lang),
            text(&n["version"]),
            lang.pick("suite", "套件"),
            num(&n["suite"])
        )),
    ]));
    let url = match text(&n["publicUrl"]) {
        u if u.is_empty() => lang.pick("no public address", "没有公开地址").into(),
        u => u,
    };
    out.push(Line::from(Span::styled(format!(" {url}"), soft())));
    out.push(Line::default());
    let w = |f: &str| thousands(num(&n[f]));
    let (first, today, anchors) =
        (text(&n["firstSeenDate"]), num(&n["witnessAnchorsToday"]), num(&v["totalActiveAnchors"]));
    out.push(tile(
        lang.pick("Days online", "在线天数"),
        w("activeDays"),
        match lang {
            Locale::En => format!("since {first}, seen by {today} of {anchors} anchors today"),
            Locale::ZhCn => format!("{first} 起，今天 {today} / {anchors} 个锚点见证"),
        },
    ));
    out.push(tile(
        lang.pick("Written", "写入的片段"),
        w("validSubmissions"),
        match lang {
            Locale::En => format!("{} bridged, {} signed", w("bridgedSubmissions"), w("nativeSubmissions")),
            Locale::ZhCn => format!("桥接转发 {}，原生签名 {}", w("bridgedSubmissions"), w("nativeSubmissions")),
        },
    ));
    out.push(tile(
        lang.pick("Skips", "上报的跳过"),
        w("skipsReported"),
        match lang {
            Locale::En => format!("{} saved", time_saved(num(&n["savedMsReported"]), lang)),
            Locale::ZhCn => format!("节省 {}", time_saved(num(&n["savedMsReported"]), lang)),
        },
    ));
    out.push(tile(
        lang.pick("Votes", "转发的投票"),
        w("votesRelayed"),
        match lang {
            Locale::En => format!("{} users, {} videos", w("contributorsServed"), w("videosCovered")),
            Locale::ZhCn => format!("服务 {} 人，{} 个视频", w("contributorsServed"), w("videosCovered")),
        },
    ));
    // One mark per day; days before the first record are only hinted at.
    let history = v["history"].as_array().map_or(&[][..], Vec::as_slice);
    let days = d.days as usize;
    let known = &history[history.len().saturating_sub(days)..];
    let marks: Vec<Span> = std::iter::repeat_n(Span::styled("·", soft()), days - known.len())
        .chain(known.iter().map(|h| match h["online"] == true {
            true => colored("▮", GOOD),
            false => colored("▯", SOFT),
        }))
        .collect();
    let title = match lang {
        Locale::En => format!(" Online, last {days} days"),
        Locale::ZhCn => format!(" 近 {days} 天在线"),
    };
    out.push(Line::from(vec![
        Span::styled(title, soft()),
        Span::styled(lang.pick("   d switches 30 / 90", "   按 d 换 30 / 90 天"), soft()),
    ]));
    for row in marks.chunks(columns.saturating_sub(2).max(1)) {
        out.push(Line::from([&[Span::raw(" ")], row].concat()));
    }
    let bridges: Vec<String> = n["boundBridges"].as_array().into_iter().flatten().map(|b| short_key(&text(b))).collect();
    if !bridges.is_empty() {
        out.push(field(lang.pick("Bridge", "绑定桥"), 12, bridges.join("  ")));
    }
    out
}

pub fn draw(f: &mut Frame, area: Rect, app: &App, d: &Detail) {
    let lang = app.lang;
    let title = match d.kind {
        Kind::User => lang.pick("Contributor", "贡献者"),
        Kind::Node => lang.pick("Node", "节点"),
    };
    let block = panel(title)
        .border_style(Style::default().fg(ACCENT))
        .title_top(Line::from(Span::styled(lang.pick(" Esc back ", " Esc 返回 "), soft())).right_aligned());
    let inner = block.inner(area);
    f.render_widget(block, area);
    let say = |f: &mut Frame, s: &str| {
        f.render_widget(Paragraph::new(flow(Line::from(Span::styled(format!(" {s}"), soft())), inner.width as usize, 1)), inner);
    };
    let Some(v) = &d.data else {
        return match &d.trouble {
            _ if d.waiting => say(f, lang.pick("reading…", "正在读取…")),
            Some(e) => say(f, &clean(e)),
            None => say(
                f,
                lang.pick(
                    "No anchor node has seen this node yet, so there is no record.",
                    "这个节点还没有被锚点节点见证过，暂时没有记录。",
                ),
            ),
        };
    };
    if d.kind == Kind::User && is_unknown_user(v) {
        return say(f, lang.pick("There is no record of this contributor.", "没有找到这个贡献者的记录。"));
    }
    let picture = serde_json::from_value::<AvatarBody>(v["introduction"]["avatar"].clone())
        .ok()
        .and_then(|a| avatar(&a))
        .filter(|p| inner.width as usize >= AVATAR_SIDE + 70 && inner.height as usize >= p.len() + 6);
    let words = inner.width as usize - picture.as_ref().map_or(0, |_| AVATAR_SIDE + 2);
    let head = match d.kind {
        Kind::User => user_lines(d, v, lang),
        Kind::Node => node_lines(d, v, words, lang),
    };
    let head = flow_all(head, words as u16, 1);
    let rows = head.len().max(picture.as_ref().map_or(0, Vec::len)) as u16;
    let [top, rest] = Layout::vertical([Constraint::Length(rows.min(inner.height)), Constraint::Min(0)]).areas(inner);
    f.render_widget(Paragraph::new(head), Rect { width: words as u16, ..top });
    if let Some(p) = picture {
        f.render_widget(Paragraph::new(p), Rect { x: top.x + words as u16 + 1, width: AVATAR_SIDE as u16, ..top });
    }
    draw_segments(f, rest, app, d, v);
}

fn draw_segments(f: &mut Frame, area: Rect, app: &App, d: &Detail, v: &Value) {
    let lang = app.lang;
    let list = d.segments();
    let own = if d.kind == Kind::User { "totalListedSubmissions" } else { "totalSegments" };
    let total = num(&v[own]).max(list.len() as u64);
    let page = d.earlier.len() + 1;
    let pages = (total as usize).div_ceil(super::look::PER_PAGE).max(1);
    let title = match (d.kind, lang) {
        (Kind::User, Locale::En) => format!("Submitted ({})", thousands(total)),
        (Kind::User, Locale::ZhCn) => format!("提交历史（{}）", thousands(total)),
        (Kind::Node, Locale::En) => format!("Written ({})", thousands(total)),
        (Kind::Node, Locale::ZhCn) => format!("写入的片段（{}）", thousands(total)),
    };
    let mut foot = match lang {
        Locale::En => format!(" page {page} / {pages} "),
        Locale::ZhCn => format!(" 第 {page} / {pages} 页 "),
    };
    if d.waiting {
        foot = lang.pick(" reading… ", " 正在读取… ").into();
    }
    let mut head = vec![Span::styled(format!(" {title}"), bold().fg(ACCENT)), Span::styled(format!("  {foot}"), soft())];
    if let Some(e) = &d.trouble {
        head.push(colored(format!(" {}", clean(e)), WARN));
    }
    let mut lines = vec![Line::from(head)];
    if list.is_empty() {
        lines.push(Line::from(Span::styled(lang.pick(" nothing yet", " 还没有记录"), soft())));
    }
    let fits = (area.height as usize).saturating_sub(1).max(1);
    let now = now_ms();
    for (i, s) in list.iter().enumerate().skip(first_shown(d.at, fits)).take(fits) {
        let or = |st: Style| if i == d.at { chosen() } else { st };
        let category = text(&s["category"]);
        let (status, color) = status_word(s["status"].as_str().unwrap_or(""), lang);
        let skips = match lang {
            Locale::En => format!("{} skips", thousands(num(&s["skips"]))),
            Locale::ZhCn => format!("跳过 {} 次", thousands(num(&s["skips"]))),
        };
        let range = video_range(
            &category,
            s["startTime"].as_f64().unwrap_or(0.0),
            s["endTime"].as_f64().unwrap_or(0.0),
            lang,
        );
        let mut spans = vec![
            Span::styled(format!(" {}", pad(&text(&s["videoID"]), 14)), or(Style::default())),
            Span::styled(pad(&category_word(&category, lang), 10), or(Style::default())),
            Span::styled(pad(&range, 16), or(Style::default())),
            Span::styled(pad(status, 10), or(Style::default().fg(color))),
            Span::styled(pad(&since(num(&s["timeSubmitted"]), now, lang), 12), or(soft())),
            Span::styled(pad(&skips, 16), or(Style::default())),
        ];
        // What does not fit into 80 columns: how it came to the node, and unusual actions.
        let mut more = Vec::new();
        if d.kind == Kind::Node {
            more.push(match s["origin"].as_str().unwrap_or("") {
                "bridge" => lang.pick("bridged", "桥接"),
                "genesis" => lang.pick("genesis", "创世"),
                _ => lang.pick("signed", "原生签名"),
            });
        }
        let action = text(&s["actionType"]);
        if !matches!(action.as_str(), "" | "skip") {
            more.push(&action);
        }
        let room = (area.width as usize).saturating_sub(79);
        spans.push(Span::styled(pad(&more.join("  "), room), or(soft())));
        app.spot_line(area, lines.len(), List::Segments, i);
        lines.push(Line::from(spans));
    }
    f.render_widget(Paragraph::new(lines), area);
}
