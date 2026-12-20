//! Page 2: today's numbers and the all-time leaderboard, as on the web console.

use super::detail::Kind;
use super::look::{Choice, Look, Site, Sort, Who};
use super::monitor::category_word;
use super::theme::*;
use super::{first_shown, moved, App, List};
use crate::i18n::Locale;
use crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use serde_json::Value;
use std::collections::HashMap;

/// Seconds between two looks while the page is open (the node computes them anew every 2 minutes).
const EVERY: u32 = 30;
/// Seconds for which a number that has changed is lit up.
const LIT: u32 = 6;
/// From this width on both lists stand side by side.
const WIDE: u16 = 116;

pub struct Community {
    pub sort: Sort,
    pub who: Who,
    pub site: Site,
    pub page: usize,
    board: Option<Value>,
    today: Option<Value>,
    waiting: bool,
    trouble: Option<String>,
    pub at: usize,
    pub today_at: usize,
    pub on_today: bool,
    age: u32,
    /// The place everybody had when this list was opened, to show who moves.
    first_ranks: HashMap<String, u64>,
    /// The numbers of the look before this one, to light up what changed.
    before: HashMap<String, [u64; 3]>,
    /// The cursor came from the page after this one.
    to_the_end: bool,
}

impl Default for Community {
    fn default() -> Self {
        Community {
            sort: Sort::Submissions,
            who: Who::All,
            site: Site::All,
            page: 1,
            board: None,
            today: None,
            waiting: false,
            trouble: None,
            at: 0,
            today_at: 0,
            on_today: false,
            age: 0,
            first_ranks: HashMap::new(),
            before: HashMap::new(),
            to_the_end: false,
        }
    }
}

fn rows(v: &Option<Value>, field: &str) -> Vec<Value> {
    v.as_ref().and_then(|v| v[field].as_array()).cloned().unwrap_or_default()
}

fn numbers(r: &Value) -> [u64; 3] {
    [num(&r["submissions"]), num(&r["skips"]), num(&r["savedMs"])]
}

/// The name of a contributor, or the short form of the id.
pub fn name_of(r: &Value) -> String {
    let (id, name) = (text(&r["publicUserID"]), text(&r["userName"]));
    if r["hasCustomName"] == true && !name.is_empty() && name != id {
        name
    } else {
        short_key(&id)
    }
}

/// A line of today's lists.
enum Today {
    Heading(&'static str),
    Saved(Value),
    Submitted(Value),
    Segment(Value),
}

impl Community {
    fn look(&self) -> Look {
        Look::Board { sort: self.sort, who: self.who, site: self.site, page: self.page }
    }

    fn pages(&self) -> usize {
        self.board.as_ref().map_or(1, |b| num(&b["pagination"]["totalPages"]).max(1) as usize)
    }

    fn today_rows(&self, lang: Locale) -> Vec<Today> {
        let mut out = Vec::new();
        let groups: [(&str, &str, fn(Value) -> Today); 3] = [
            ("topSaved", lang.pick("Top time saved today", "今日省时榜"), Today::Saved),
            ("topSubmissions", lang.pick("Top submitters today", "今日提交榜"), Today::Submitted),
            ("topSegments", lang.pick("Top segments today", "今日热门片段"), Today::Segment),
        ];
        for (field, title, row) in groups {
            let some = rows(&self.today, field);
            if !some.is_empty() {
                out.push(Today::Heading(title));
                out.extend(some.into_iter().map(row));
            }
        }
        out
    }
}

/// The line the cursor is on: never a heading.
fn today_index(rows: &[Today], at: usize) -> usize {
    let at = at.min(rows.len().saturating_sub(1));
    (at..rows.len()).find(|i| !matches!(rows[*i], Today::Heading(_))).unwrap_or(0)
}

impl App {
    pub(super) fn ask_community(&mut self) {
        let c = &mut self.community;
        (c.waiting, c.age) = (true, 0);
        let (board, today) = (c.look(), Look::Today { site: c.site });
        self.look(board);
        self.look(today);
    }

    /// Another order, group or site: start at the top again.
    fn other_board(&mut self) {
        let c = &mut self.community;
        (c.page, c.at, c.to_the_end) = (1, 0, false);
        c.first_ranks.clear();
        c.before.clear();
        self.ask_community();
    }

    pub(super) fn community_second(&mut self) {
        self.community.age += 1;
        if self.community.age >= EVERY {
            self.ask_community();
        }
    }

    pub(super) fn community_seen(&mut self, look: &Look, answer: Result<Value, String>) {
        let c = &mut self.community;
        match look {
            Look::Today { site } if *site == c.site => {
                if let Ok(v) = answer {
                    c.today = Some(v);
                }
            }
            Look::Board { .. } if *look == c.look() => {
                c.waiting = false;
                match answer {
                    Err(e) => c.trouble = Some(e),
                    Ok(v) => {
                        c.trouble = None;
                        let old = rows(&c.board, "rows");
                        c.before.extend(old.iter().map(|r| (text(&r["publicUserID"]), numbers(r))));
                        c.board = Some(v);
                        let new = rows(&c.board, "rows");
                        for r in &new {
                            c.first_ranks.entry(text(&r["publicUserID"])).or_insert(num(&r["rank"]));
                        }
                        let last = new.len().saturating_sub(1);
                        c.at = if std::mem::take(&mut c.to_the_end) { last } else { c.at.min(last) };
                    }
                }
            }
            _ => {}
        }
    }

    fn turn_board(&mut self, forward: bool, at_end: bool) {
        let c = &mut self.community;
        let page = if forward { (c.page + 1).min(c.pages()) } else { c.page.saturating_sub(1).max(1) };
        if page != c.page && !c.waiting {
            (c.page, c.at, c.to_the_end) = (page, 0, at_end);
            self.ask_community();
        }
    }

    pub(super) fn on_community_key(&mut self, code: KeyCode) {
        let lang = self.lang;
        let c = &mut self.community;
        match code {
            KeyCode::Char('s') => c.sort = c.sort.next(),
            KeyCode::Char('f') => c.who = c.who.next(),
            KeyCode::Char('w') => c.site = c.site.next(),
            KeyCode::Char('t') => {
                c.on_today = !c.on_today;
                return;
            }
            KeyCode::Enter => return self.enter_community(),
            _ if c.on_today => {
                let rows = c.today_rows(lang);
                let at = today_index(&rows, c.today_at);
                c.today_at = match code {
                    KeyCode::Up | KeyCode::Char('k') => {
                        (0..at).rev().find(|i| !matches!(rows[*i], Today::Heading(_))).unwrap_or(at)
                    }
                    _ => moved(at, rows.len(), code),
                };
                return;
            }
            _ => {
                let len = rows(&c.board, "rows").len();
                return match code {
                    KeyCode::PageDown => self.turn_board(true, false),
                    KeyCode::PageUp => self.turn_board(false, false),
                    KeyCode::Down | KeyCode::Char('j') if c.at + 1 >= len => self.turn_board(true, false),
                    KeyCode::Up | KeyCode::Char('k') if c.at == 0 => self.turn_board(false, true),
                    _ => c.at = moved(c.at, len, code),
                };
            }
        }
        self.other_board();
    }

    fn enter_community(&mut self) {
        let c = &self.community;
        if !c.on_today {
            if let Some(r) = rows(&c.board, "rows").get(c.at) {
                self.open_detail(Kind::User, &text(&r["publicUserID"]));
            }
            return;
        }
        let mut today = c.today_rows(self.lang);
        if today.is_empty() {
            return;
        }
        match today.swap_remove(today_index(&today, c.today_at)) {
            Today::Saved(r) | Today::Submitted(r) => self.open_detail(Kind::User, &text(&r["publicUserID"])),
            Today::Segment(s) => self.find(&text(&s["videoID"])),
            Today::Heading(_) => {}
        }
    }
}

/// The values of a setting next to each other, with the one in force marked.
fn choices<C: Choice>(now: C, key: &str, lang: Locale) -> Vec<Span<'static>> {
    let mut out = vec![Span::styled(format!(" {key} "), bold().fg(ACCENT))];
    for c in C::ALL {
        let style = if *c == now { title_style().add_modifier(Modifier::UNDERLINED) } else { soft() };
        out.push(Span::styled(c.word(lang), style));
        out.push(Span::raw(" "));
    }
    out
}

pub fn draw(f: &mut Frame, area: Rect, app: &App) {
    let c = &app.community;
    let lang = app.lang;
    let [top, rest] = Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).areas(area);
    let day = c.today.as_ref().map(|t| text(&t["today"])).unwrap_or_default();
    let block = panel(lang.pick("Today", "今天"))
        .title_top(Line::from(Span::styled(format!(" {day} {} ", lang.pick("UTC+8", "北京时间")), soft())).right_aligned());
    let inner = block.inner(top);
    f.render_widget(block, top);
    if let Some(t) = c.today.as_ref().map(|t| &t["totals"]) {
        let thirds = Layout::horizontal([Constraint::Ratio(1, 3); 3]).split(inner);
        // The people whose work counted today (their segments were skipped, or they submitted),
        // and of them those who submitted (a node that does not say leaves that part out).
        let mut contributors = thousands(num(&t["contributors"]));
        if t["submittersToday"].is_u64() {
            let s = thousands(num(&t["submittersToday"]));
            contributors += &match lang {
                Locale::En => format!(" ({s} submitted)"),
                Locale::ZhCn => format!("（{s} 人投稿）"),
            };
        }
        for (place, (name, value)) in thirds.iter().zip([
            (lang.pick("skips", "跳过"), thousands(num(&t["skips"]))),
            (lang.pick("time saved", "为大家节省"), time_saved(num(&t["savedMs"]), lang)),
            (lang.pick("contributors", "生效贡献者"), contributors),
        ]) {
            let line = Line::from(vec![Span::styled(format!(" {name}  "), soft()), Span::styled(value, bold())]);
            f.render_widget(line, *place);
        }
    }
    if rest.width >= WIDE {
        let [left, right] = Layout::horizontal([Constraint::Min(0), Constraint::Length(46)]).areas(rest);
        draw_board(f, left, app, !c.on_today);
        draw_today(f, right, app, c.on_today);
    } else if c.on_today {
        draw_today(f, rest, app, true);
    } else {
        draw_board(f, rest, app, true);
    }
}

fn draw_board(f: &mut Frame, area: Rect, app: &App, here: bool) {
    let (c, lang) = (&app.community, app.lang);
    let title = lang.pick("Leaderboard", "贡献总榜");
    let mut settings = choices(c.sort, "s", lang);
    settings.extend(choices(c.who, "f", lang));
    settings.extend(choices(c.site, "w", lang));
    let settings = Line::from(settings);
    let pages = c.board.as_ref().map(|b| &b["pagination"]);
    let total = pages.map_or(0, |p| num(&p["total"]));
    let foot = match (c.waiting && c.board.is_none(), lang) {
        (true, _) => lang.pick(" reading… ", " 正在读取… ").to_string(),
        (_, Locale::En) => format!(" page {} / {}, {} in all, PgUp PgDn ", c.page, c.pages(), thousands(total)),
        (_, Locale::ZhCn) => format!(" 第 {} / {} 页，共 {} 位   PgUp PgDn 翻页 ", c.page, c.pages(), thousands(total)),
    };
    let mut block = panel(title).title_bottom(Line::from(Span::styled(foot, soft())).right_aligned());
    if settings.width() + width(title) + 5 <= area.width as usize {
        block = block.title_top(settings.right_aligned());
    }
    let inner = block.inner(area);
    let rows = rows(&c.board, "rows");
    // Rank, movement, name, and the three numbers.
    let columns = [13usize, 13, 14];
    let name_width = (inner.width as usize).saturating_sub(6 + 5 + 1 + columns.iter().sum::<usize>());
    let sorted = [Sort::Submissions, Sort::Skips, Sort::Saved].iter().position(|s| *s == c.sort).unwrap_or(0);
    let mut head = vec![Span::styled(format!("{}{}", pad_left("#", 5), pad("", 6)), soft())];
    head.push(Span::styled(pad(lang.pick("Contributor", "贡献者"), name_width), soft()));
    for (i, name) in [lang.pick("Submitted", "提交片段"), lang.pick("Skips", "被跳过"), lang.pick("Time saved", "为大家节省")]
        .into_iter()
        .enumerate()
    {
        head.push(Span::styled(pad_left(name, columns[i]), if i == sorted { bold() } else { soft() }));
    }
    let mut lines = vec![Line::from(head)];
    if rows.is_empty() && !c.waiting {
        let why = match &c.trouble {
            Some(e) => clean(e),
            None if c.who == Who::Nodes => {
                lang.pick("No node submitted segments as itself yet.", "还没有节点以自己的身份提交过片段。").into()
            }
            None => lang.pick("Nobody here yet.", "这个范围里还没有贡献者。").into(),
        };
        lines.push(Line::from(Span::styled(format!(" {why}"), soft())));
    }
    let fits = (inner.height as usize).saturating_sub(1).max(1);
    let first = first_shown(c.at, fits);
    for (i, r) in rows.iter().enumerate().skip(first).take(fits) {
        let chosen_here = here && i == c.at;
        let or = |s: Style| if chosen_here { chosen() } else { s };
        let (id, rank) = (text(&r["publicUserID"]), num(&r["rank"]));
        let (arrow, color) = match c.first_ranks.get(&id) {
            Some(old) if *old > rank => (format!("▲{}", old - rank), GOOD),
            Some(old) if *old < rank => (format!("▼{}", rank - old), BAD),
            _ => (String::new(), SOFT),
        };
        let mut name = name_of(r);
        if r["isNode"] == true {
            name = format!("{name}  {}", if r["nodeRole"] == "anchor" { lang.pick("anchor", "锚点") } else { lang.pick("node", "节点") });
        }
        let values = numbers(r);
        let words = [thousands(values[0]), thousands(values[1]), time_saved(values[2], lang)];
        let old = c.before.get(&id);
        let mut spans = vec![
            Span::styled(pad_left(&rank.to_string(), 5), or(if rank <= 3 { bold() } else { soft() })),
            Span::styled(format!(" {}", pad(&arrow, 5)), or(Style::default().fg(color))),
            Span::styled(pad(&name, name_width), or(Style::default())),
        ];
        for k in 0..3 {
            let style = match c.age < LIT && old.is_some_and(|o| o[k] != values[k]) {
                true => Style::default().fg(RAMP[3]),
                false if k == sorted => Style::default(),
                false => soft(),
            };
            let style = if k == sorted { style.add_modifier(Modifier::BOLD) } else { style };
            spans.push(Span::styled(pad_left(&words[k], columns[k]), or(style)));
        }
        app.spot_line(inner, lines.len(), List::Board, i);
        lines.push(Line::from(spans));
    }
    f.render_widget(Paragraph::new(lines).block(block), area);
}

fn draw_today(f: &mut Frame, area: Rect, app: &App, here: bool) {
    let (c, lang) = (&app.community, app.lang);
    let block = panel(lang.pick("Today's best", "今日榜单"));
    let inner = block.inner(area);
    let rows = c.today_rows(lang);
    let at = today_index(&rows, c.today_at);
    let mut lines = Vec::new();
    if rows.is_empty() {
        let none = lang.pick(" No skips were reported today yet.", " 今天还没有跳过记录。");
        lines.push(Line::from(Span::styled(none, soft())));
    }
    let fits = (inner.height as usize).max(1);
    let mut place = 0;
    let first = first_shown(at, fits);
    for (i, row) in rows.iter().enumerate() {
        place += 1;
        let (who, value) = match row {
            Today::Heading(title) => {
                place = 0;
                if i >= first && lines.len() < fits {
                    lines.push(Line::from(Span::styled(format!(" {title}"), bold().fg(ACCENT))));
                }
                continue;
            }
            Today::Saved(r) => (name_of(r), time_saved(num(&r["savedMs"]), lang)),
            Today::Submitted(r) => (
                name_of(r),
                match lang {
                    Locale::En => format!("{} segments", thousands(num(&r["submissions"]))),
                    Locale::ZhCn => format!("{} 个片段", thousands(num(&r["submissions"]))),
                },
            ),
            Today::Segment(s) => (
                format!("{}  {}", text(&s["videoID"]), category_word(&text(&s["category"]), lang)),
                match lang {
                    Locale::En => format!("{} skips", thousands(num(&s["skips"]))),
                    Locale::ZhCn => format!("{} 次", thousands(num(&s["skips"]))),
                },
            ),
        };
        if i < first || lines.len() >= fits {
            continue;
        }
        let or = |s: Style| if here && i == at { chosen() } else { s };
        let room = (inner.width as usize).saturating_sub(5 + width(&value) + 2);
        app.spot_line(inner, lines.len(), List::Today, i);
        lines.push(Line::from(vec![
            Span::styled(format!("{} ", pad_left(&place.to_string(), 4)), or(soft())),
            Span::styled(pad(&who, room), or(Style::default())),
            Span::styled(format!(" {value} "), or(bold())),
        ]));
    }
    f.render_widget(Paragraph::new(lines).block(block), area);
}
