//! Page 5: look something up. One box for everything; what was typed says what is meant.

use super::detail::{status_word, Kind};
use super::look::{Look, Site, Wanted};
use super::monitor::category_word;
use super::theme::*;
use super::{first_shown, moved, App, List, Page};
use crate::i18n::Locale;
use crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use serde_json::Value;

const MAX_TEXT: usize = 300;

#[derive(Debug, Clone)]
pub enum Hit {
    Heading(String),
    User { id: String, name: String },
    Node(Value),
    Segment(Value),
}

#[derive(Default)]
pub struct Search {
    pub text: String,
    /// The keys go into the box.
    pub writing: bool,
    pub asked: Option<Wanted>,
    pub waiting: bool,
    trouble: Option<String>,
    pub hits: Vec<Hit>,
    pub at: usize,
    /// Categories that are locked on the video, and why.
    locks: Option<(Vec<String>, String)>,
}

impl Search {
    /// The line of the cursor: never a heading.
    fn index(&self) -> usize {
        let at = self.at.min(self.hits.len().saturating_sub(1));
        (at..self.hits.len()).find(|i| !matches!(self.hits[*i], Hit::Heading(_))).unwrap_or(0)
    }

    /// Begin another search. (Going up into the box keeps what is in it.)
    pub fn write_anew(&mut self) {
        self.text.clear();
        self.writing = true;
    }

    pub fn paste(&mut self, pasted: &str) {
        let room = MAX_TEXT.saturating_sub(self.text.chars().count());
        self.text.extend(clean(pasted).chars().take(room));
    }
}

impl App {
    /// Go to the search page and look for this.
    pub(super) fn find(&mut self, what: &str) {
        if what.is_empty() {
            return;
        }
        self.open(Page::Search);
        self.search.text = what.to_string();
        self.start_search();
    }

    fn start_search(&mut self) {
        let s = &mut self.search;
        s.writing = false;
        let Some(wanted) = Wanted::parse(&s.text) else { return };
        (s.asked, s.waiting, s.trouble) = (Some(wanted.clone()), true, None);
        s.hits.clear();
        (s.at, s.locks) = (0, None);
        self.look(Look::Find(wanted));
    }

    pub(super) fn search_seen(&mut self, wanted: &Wanted, answer: Result<Value, String>) {
        let lang = self.lang;
        let s = &mut self.search;
        if s.asked.as_ref() != Some(wanted) {
            return;
        }
        s.waiting = false;
        let v = match answer {
            Ok(v) => v,
            Err(e) => {
                s.trouble = Some(e);
                return;
            }
        };
        s.trouble = v["trouble"].as_str().map(clean).filter(|t| !t.is_empty());
        if v["slow_names"] == true {
            s.trouble = Some(
                lang.pick(
                    "Searching for users by name takes too long on this disk. After an update the node builds an index for it, which takes some minutes; then it is quick.",
                    "在这块硬盘上按名字找用户太慢，没有等到结果。节点升级后会自动建索引，要几分钟，建好就快了，过一会儿再搜。",
                )
                .into(),
            );
        }
        let list = |f: &str| v[f].as_array().cloned().unwrap_or_default();
        let (nodes, segments) = (list("nodes"), list("segments"));
        let users: Vec<Value> = list("users")
            .into_iter()
            .filter(|u| !nodes.iter().any(|n| n["nodePubkey"] == u["userID"]))
            .collect();
        let heading = |en: &str, zh: &str, n: usize| Hit::Heading(format!("{} ({n})", lang.pick(en, zh)));
        if !segments.is_empty() {
            s.hits.push(heading("Segments", "标注", segments.len()));
            s.hits.extend(segments.into_iter().map(Hit::Segment));
        }
        if !nodes.is_empty() {
            s.hits.push(heading("Nodes", "节点", nodes.len()));
            s.hits.extend(nodes.into_iter().map(Hit::Node));
        }
        if !users.is_empty() {
            s.hits.push(heading("Users", "用户", users.len()));
            s.hits.extend(users.iter().map(|u| Hit::User { id: text(&u["userID"]), name: text(&u["userName"]) }));
        }
        let locked: Vec<String> = v["locks"]["categories"].as_array().into_iter().flatten().map(text).collect();
        s.locks = (!locked.is_empty()).then(|| (locked, text(&v["locks"]["reason"])));
    }

    pub(super) fn on_search_key(&mut self, code: KeyCode) {
        let s = &mut self.search;
        if s.writing {
            match code {
                KeyCode::Esc => s.writing = false,
                KeyCode::Enter => self.start_search(),
                KeyCode::Backspace => drop(s.text.pop()),
                KeyCode::Down if !s.hits.is_empty() => s.writing = false,
                KeyCode::Char(c) if s.text.chars().count() < MAX_TEXT => s.text.push(c),
                _ => {}
            }
            return;
        }
        let at = s.index();
        match code {
            KeyCode::Char('/') => s.write_anew(),
            KeyCode::Enter if s.hits.is_empty() => s.writing = true,
            KeyCode::Enter => match s.hits[at].clone() {
                Hit::User { id, .. } => self.open_detail(Kind::User, &id),
                Hit::Node(n) => self.open_detail(Kind::Node, &text(&n["nodePubkey"])),
                Hit::Segment(x) => self.open_detail(Kind::User, &text(&x["userID"])),
                Hit::Heading(_) => {}
            },
            KeyCode::Up | KeyCode::Char('k') => {
                match (0..at).rev().find(|i| !matches!(s.hits[*i], Hit::Heading(_))) {
                    Some(i) => s.at = i,
                    // From the first line on up into the box.
                    None => s.writing = true,
                }
            }
            _ => s.at = moved(at, s.hits.len(), code),
        }
    }
}

pub fn draw(f: &mut Frame, area: Rect, app: &App) {
    let (s, lang) = (&app.search, app.lang);
    let [top, rest] = Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).areas(area);
    draw_box(f, top, app);
    let Some(asked) = &s.asked else {
        return draw_help(f, rest, app);
    };
    let chosen_segment = match s.hits.get(s.index()) {
        Some(Hit::Segment(x)) => Some(x),
        _ => None,
    };
    let (list, side) = if chosen_segment.is_none() {
        (rest, Rect::default())
    } else if rest.width >= 124 {
        let [a, b] = Layout::horizontal([Constraint::Min(0), Constraint::Length(48)]).areas(rest);
        (a, b)
    } else {
        let [a, b] =
            Layout::vertical([Constraint::Min(0), Constraint::Length(10.min(rest.height * 3 / 5))]).areas(rest);
        (a, b)
    };
    let title = match (&asked.video, s.hits.iter().filter(|h| matches!(h, Hit::Segment(_))).count()) {
        (Some((id, site)), n) if n > 0 => {
            let site = if *site == Site::Bilibili { lang.pick("Bilibili", "哔哩哔哩") } else { "YouTube" };
            format!("{site}  {id}")
        }
        _ => lang.pick("Found", "找到的").to_string(),
    };
    let room = (list.width as usize).saturating_sub(width(&title) + 8);
    let mut block = panel(title);
    if let Some((locked, _)) = &s.locks {
        let words: Vec<String> = locked.iter().map(|c| category_word(c, lang)).collect();
        let note = format!(" {} {} ", lang.pick("locked:", "已锁定："), words.join(lang.pick(", ", "、")));
        let note = match (width(&note) <= room, lang) {
            (true, _) => note,
            (false, Locale::En) => format!(" {} categories locked ", locked.len()),
            (false, Locale::ZhCn) => format!(" 锁定了 {} 个类别 ", locked.len()),
        };
        block = block.title_top(Line::from(colored(note, WARN)).right_aligned());
    }
    let inner = block.inner(list);
    let mut lines = Vec::new();
    if s.waiting {
        lines.push(Line::from(Span::styled(lang.pick(" looking…", " 正在查找…"), soft())));
    } else if s.hits.is_empty() && s.trouble.is_none() {
        lines.push(Line::from(Span::styled(lang.pick(" Nothing was found.", " 没有找到。"), soft())));
    }
    if let Some(t) = &s.trouble {
        lines.extend(flow(Line::from(colored(format!(" {t}"), WARN)), inner.width as usize, 1));
    }
    let above = lines.len();
    let fits = (inner.height as usize).saturating_sub(above).max(1);
    let at = s.index();
    for (i, hit) in s.hits.iter().enumerate().skip(first_shown(at, fits)).take(fits) {
        if !matches!(hit, Hit::Heading(_)) {
            app.spot_line(inner, lines.len(), List::Hits, i);
        }
        lines.push(hit_line(hit, i == at && !s.writing, inner.width as usize, lang));
    }
    f.render_widget(Paragraph::new(lines).block(block), list);
    if let Some(x) = chosen_segment {
        draw_segment(f, side, x, s, lang);
    }
}

fn draw_box(f: &mut Frame, area: Rect, app: &App) {
    let (s, lang) = (&app.search, app.lang);
    let color = if s.writing { ACCENT } else { FRAME };
    let block = panel(lang.pick("Search", "搜索")).border_style(Style::default().fg(color));
    let inner = block.inner(area);
    f.render_widget(block, area);
    // Of a long text the end is shown, where it is being written.
    let room = (inner.width as usize).saturating_sub(5);
    let mut shown = s.text.as_str();
    while width(shown) > room {
        shown = &shown[shown.chars().next().map_or(0, char::len_utf8)..];
    }
    let mut line = vec![colored(" › ", ACCENT), Span::styled(shown.to_string(), bold())];
    if s.writing {
        line.push(colored("▏", ACCENT));
    }
    if s.text.is_empty() {
        line.push(Span::styled(lang.pick("a name, a video, a key", "名字、视频、公钥"), soft()));
    }
    f.render_widget(Line::from(line), inner);
    app.spot(area, super::Spot::SearchBox);
}

fn draw_help(f: &mut Frame, area: Rect, app: &App) {
    let lang = app.lang;
    let rows = [
        (lang.pick("a name", "名字"), lang.pick("users and nodes (part of the name is enough)", "找用户和节点，写一部分就行")),
        (lang.pick("a video", "视频"), lang.pick("all its segments, hidden ones too: BV…, a YouTube id, or the link", "列出全部标注，包括已隐藏的：BV 号、YouTube 视频号，或者直接贴链接")),
        (lang.pick("an id", "编号"), lang.pick("a node's key, a user, or a segment, in full", "节点公钥、用户编号、片段编号，要完整的")),
        (lang.pick("an address", "地址"), lang.pick("part of a node's address", "节点网址的一部分")),
    ];
    let lines = rows.into_iter().map(|(what, how)| field(what, 12, how)).collect();
    let lines = flow_all(lines, area.width.saturating_sub(2), 14);
    f.render_widget(Paragraph::new(lines).block(panel(lang.pick("What can be looked up", "可以查什么"))), area);
}

/// How a segment stands: one word and its colour.
fn standing(x: &Value, lang: Locale) -> (&'static str, Color) {
    if num(&x["shadowHidden"]) > 0 {
        (lang.pick("author hidden", "作者被屏蔽"), BAD)
    } else if num(&x["hidden"]) > 0 {
        status_word("hidden", lang)
    } else if x["votes"].as_i64().unwrap_or(0) <= -2 {
        status_word("downvoted", lang)
    } else if num(&x["locked"]) > 0 {
        (lang.pick("locked", "已锁定"), ACCENT)
    } else {
        status_word("visible", lang)
    }
}

fn signed(n: i64) -> String {
    if n == 0 { "0".into() } else { format!("{n:+}") }
}

fn range_of(x: &Value, lang: Locale) -> String {
    let at = |f: &str| x[f].as_f64().unwrap_or(0.0);
    video_range(x["category"].as_str().unwrap_or(""), at("startTime"), at("endTime"), lang)
}

fn hit_line(hit: &Hit, here: bool, columns: usize, lang: Locale) -> Line<'static> {
    let or = |s: Style| if here { chosen() } else { s };
    let plain = Style::default();
    match hit {
        Hit::Heading(t) => Line::from(Span::styled(format!(" {t}"), bold().fg(ACCENT))),
        Hit::User { id, name } => Line::from(vec![
            Span::styled(format!("  {}", pad(name, 30)), or(plain)),
            Span::styled(pad(&short_key(id), columns.saturating_sub(32)), or(soft())),
        ]),
        Hit::Node(n) => {
            let name = match text(&n["nodeName"]) {
                t if t.is_empty() => short_key(&text(&n["nodePubkey"])),
                t => t,
            };
            let url = match text(&n["publicUrl"]) {
                u if u.is_empty() => lang.pick("no public address", "没有公开地址").into(),
                u => u,
            };
            let role = super::detail::role_word(n["role"].as_str().unwrap_or(""), lang);
            Line::from(vec![
                Span::styled(format!("  {}", pad(&name, 30)), or(plain)),
                Span::styled(pad(role, 16), or(plain.fg(ACCENT))),
                Span::styled(pad(&url, columns.saturating_sub(48)), or(soft())),
            ])
        }
        Hit::Segment(x) => {
            let (word, color) = standing(x, lang);
            let votes = x["votes"].as_i64().unwrap_or(0);
            let skips = thousands(num(&x["views"]));
            let last = match lang {
                Locale::En => format!("{} votes  {skips} skips", signed(votes)),
                Locale::ZhCn => format!("{} 票  跳过 {skips} 次", signed(votes)),
            };
            Line::from(vec![
                Span::styled(format!("  {}", pad(&range_of(x, lang), 18)), or(plain)),
                Span::styled(pad(&category_word(&text(&x["category"]), lang), 12), or(plain)),
                Span::styled(pad(word, 14), or(plain.fg(color))),
                Span::styled(pad(&last, columns.saturating_sub(46)), or(plain)),
            ])
        }
    }
}

/// Everything the node knows of one segment.
fn draw_segment(f: &mut Frame, area: Rect, x: &Value, s: &Search, lang: Locale) {
    let block = panel(lang.pick("Chosen segment", "选中的标注"));
    let inner = block.inner(area);
    let w = 8;
    let (word, color) = standing(x, lang);
    let yes = |b: bool| if b { lang.pick("yes", "是") } else { lang.pick("no", "否") };
    let mut lines = vec![
        Line::from(vec![
            Span::styled(format!(" {}  {}", category_word(&text(&x["category"]), lang), range_of(x, lang)), bold()),
            colored(format!("  {word}"), color),
        ]),
        field(lang.pick("Author", "提交者"), w, format!("{}   {}", short_key(&text(&x["userID"])), lang.pick("Enter opens it", "回车看详情"))),
        field(
            lang.pick("Votes", "票数"),
            w,
            match lang {
                Locale::En => format!("{}, locked: {}", signed(x["votes"].as_i64().unwrap_or(0)), yes(num(&x["locked"]) > 0)),
                Locale::ZhCn => format!("{}，锁定：{}", signed(x["votes"].as_i64().unwrap_or(0)), yes(num(&x["locked"]) > 0)),
            },
        ),
        field(lang.pick("Skips", "被跳过"), w, thousands(num(&x["views"]))),
        field(lang.pick("Sent in", "提交于"), w, since(num(&x["timeSubmitted"]), now_ms(), lang)),
        field(
            lang.pick("Kind", "动作"),
            w,
            format!("{}   {}", text(&x["actionType"]), text(&x["service"])),
        ),
    ];
    let cid = text(&x["cid"]);
    if !cid.is_empty() {
        lines.push(field(lang.pick("Part", "分P cid"), w, cid));
    }
    let about = text(&x["description"]);
    if !about.is_empty() {
        lines.push(field(lang.pick("Text", "说明"), w, about));
    }
    let locked = s.locks.as_ref().filter(|(l, _)| l.contains(&text(&x["category"])));
    if let Some((_, why)) = locked {
        let why = if why.is_empty() { lang.pick("no reason given", "没有写理由") } else { why };
        lines.push(field(lang.pick("Locked", "锁定"), w, colored(why.to_string(), WARN)));
    }
    lines.push(field(lang.pick("Id", "编号"), w, text(&x["UUID"])));
    lines.push(field(lang.pick("Sent by", "客户端"), w, text(&x["userAgent"])));
    let lines = flow_all(lines, inner.width, w + 2);
    f.render_widget(Paragraph::new(lines).block(block), area);
}
