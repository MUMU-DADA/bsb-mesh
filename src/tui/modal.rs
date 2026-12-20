//! Windows over the pages: questions, messages, help.

use super::poll::{Action, ServiceOp};
use super::settings::Ask;
use super::theme::*;
use super::App;
use crate::i18n::Locale;
use crate::preflight::PreflightReport;
use crossterm::event::KeyCode;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Padding, Paragraph};
use ratatui::Frame;

/// What a choice with letters is about.
#[derive(Debug, Clone, PartialEq)]
pub enum Pick {
    Ballot { resolution_id: String },
    AnnouncementLevel,
}

#[derive(Debug, Clone)]
pub enum Modal {
    None,
    Input { title: String, hint: String, max_chars: usize, buffer: String, ask: Ask },
    Choice { title: String, body: String, options: Vec<(char, String)>, pick: Pick },
    Confirm { title: String, body: String, action: Box<Action> },
    Blocked(Box<PreflightReport>),
    Working(String),
    Message { title: String, body: String, is_error: bool, offer_restart: bool },
    Help,
    /// What the anchors announce, scrolled down by so many lines.
    Announcements(u16),
}

impl Modal {
    pub fn error(title: &str, body: &str) -> Self {
        Modal::Message { title: title.into(), body: body.into(), is_error: true, offer_restart: false }
    }

    pub fn clear_input(&mut self) {
        if let Modal::Input { buffer, .. } = self {
            buffer.clear();
        }
    }

    pub fn paste(&mut self, pasted: &str) {
        if let Modal::Input { buffer, max_chars, .. } = self {
            let room = max_chars.saturating_sub(buffer.chars().count());
            buffer.extend(clean(pasted).chars().take(room));
        }
    }
}

impl App {
    pub(super) fn confirm(&mut self, title: &str, body: String, action: Action) {
        self.modal = Modal::Confirm { title: title.into(), body, action: Box::new(action) };
    }

    pub(super) fn on_modal_key(&mut self, code: KeyCode) {
        let stay = match std::mem::replace(&mut self.modal, Modal::None) {
            Modal::None => return,
            Modal::Input { title, hint, max_chars, mut buffer, ask } => {
                match code {
                    KeyCode::Esc => return,
                    KeyCode::Enter => return self.on_input(ask, buffer.trim().to_string()),
                    KeyCode::Backspace => drop(buffer.pop()),
                    KeyCode::Char(c) if buffer.chars().count() < max_chars => buffer.push(c),
                    _ => {}
                }
                Modal::Input { title, hint, max_chars, buffer, ask }
            }
            Modal::Choice { title, body, options, pick } => {
                match code {
                    KeyCode::Esc | KeyCode::Char('q') => return,
                    KeyCode::Char(c) if options.iter().any(|o| o.0 == c.to_ascii_lowercase()) => {
                        return self.on_pick(pick, c.to_ascii_lowercase());
                    }
                    _ => Modal::Choice { title, body, options, pick },
                }
            }
            Modal::Confirm { title, body, action } => match code {
                KeyCode::Char('y' | 'Y') | KeyCode::Enter => return self.act(*action),
                KeyCode::Char('n' | 'N' | 'q') | KeyCode::Esc => return,
                _ => Modal::Confirm { title, body, action },
            },
            Modal::Blocked(report) => match code {
                KeyCode::Char('a' | 'A') => return self.take_advice(&report),
                KeyCode::Char('f' | 'F') => return self.deploy(true),
                KeyCode::Esc | KeyCode::Char('q') => return,
                _ => Modal::Blocked(report),
            },
            // (What is being done goes on, and its result opens a window of its own.)
            Modal::Working(text) if code != KeyCode::Esc => Modal::Working(text),
            Modal::Message { offer_restart: true, .. } if matches!(code, KeyCode::Char('y' | 'Y')) => {
                return self.act(Action::Service(ServiceOp::Restart));
            }
            Modal::Message { title, body, is_error, offer_restart: true }
                if !matches!(code, KeyCode::Esc | KeyCode::Char('n' | 'N' | 'q') | KeyCode::Enter) =>
            {
                Modal::Message { title, body, is_error, offer_restart: true }
            }
            Modal::Announcements(at) => match code {
                KeyCode::Down | KeyCode::Char('j') => Modal::Announcements(at.saturating_add(1)),
                KeyCode::Up | KeyCode::Char('k') => Modal::Announcements(at.saturating_sub(1)),
                _ => return,
            },
            Modal::Working(_) | Modal::Message { .. } | Modal::Help => return,
        };
        self.modal = stay;
    }
}

fn keys_line(keys: &str) -> Line<'static> {
    Line::from(Span::styled(keys.to_string(), Style::default().fg(ACCENT)))
}

/// Draw a window just large enough for its lines (a longer
/// text than fits is scrolled).
fn window(f: &mut Frame, title: &str, color: Color, w: u16, lines: Vec<Line<'static>>, scroll: u16) {
    let area = f.area();
    let w = w.min(area.width.saturating_sub(2)).max(1);
    let lines = flow_all(lines, w.saturating_sub(4), 0);
    let place = centered(area, w, (lines.len() as u16).saturating_add(2));
    let scroll = scroll.min((lines.len() as u16).saturating_sub(place.height.saturating_sub(2)));
    f.render_widget(Clear, place);
    let block = panel(title).border_style(Style::default().fg(color)).padding(Padding::horizontal(1));
    f.render_widget(Paragraph::new(lines).scroll((scroll, 0)).block(block), place);
}

fn lines_of(body: &str) -> Vec<Line<'static>> {
    body.lines().map(|l| Line::from(l.to_string())).collect()
}

pub fn draw(f: &mut Frame, app: &App) {
    let lang = app.lang;
    match &app.modal {
        Modal::None => {}
        Modal::Input { title, hint, max_chars, buffer, .. } => {
            let w = 72u16.min(f.area().width.saturating_sub(2));
            // Of a long text the end is shown, where it is being written.
            let room = (w as usize).saturating_sub(8) * 4;
            let mut shown = buffer.as_str();
            while width(shown) > room {
                shown = &shown[shown.chars().next().map_or(0, char::len_utf8)..];
            }
            let cut = if shown.len() < buffer.len() { "…" } else { "" };
            let mut lines = lines_of(hint);
            for l in &mut lines {
                *l = std::mem::take(l).style(soft());
            }
            lines.push(Line::default());
            lines.push(Line::from(vec![
                colored("› ", ACCENT),
                Span::styled(format!("{cut}{shown}"), bold()),
                colored("▏", ACCENT),
            ]));
            lines.push(Line::default());
            let used = match *max_chars {
                usize::MAX => String::new(),
                max => format!("{}/{max}   ", buffer.chars().count()),
            };
            lines.push(keys_line(&format!(
                "{used}{}",
                lang.pick("Enter ok   Ctrl+U clear   Esc cancel", "回车 确定   Ctrl+U 清空   Esc 取消")
            )));
            window(f, title, ACCENT, w, lines, 0);
        }
        Modal::Choice { title, body, options, .. } => {
            let mut lines = lines_of(body);
            lines.push(Line::default());
            for (key, label) in options {
                lines.push(Line::from(vec![
                    Span::styled(format!(" {key} "), chosen()),
                    Span::raw(format!("  {label}")),
                ]));
            }
            lines.push(Line::default());
            lines.push(keys_line(lang.pick("Esc cancel", "Esc 取消")));
            window(f, title, ACCENT, 70, lines, 0);
        }
        Modal::Confirm { title, body, .. } => {
            let mut lines = lines_of(body);
            lines.push(Line::default());
            lines.push(keys_line(lang.pick("y yes   n no", "y 确定   n 取消")));
            window(f, title, WARN, 68, lines, 0);
        }
        Modal::Blocked(report) => {
            let mut lines = vec![
                Line::from(lang.pick(
                    "This machine is too small for what was chosen. Nothing was downloaded.",
                    "这台机器带不动现在选的配置，所以还没有开始下载。",
                )),
                Line::default(),
            ];
            lines.extend(report.reasons.iter().map(|r| Line::from(colored(format!("• {r}"), BAD))));
            lines.extend(report.recommendation.iter().map(|r| Line::from(colored(format!("→ {r}"), GOOD))));
            lines.push(Line::default());
            lines.push(keys_line(lang.pick(
                "a take the advice   f do it anyway   Esc back",
                "a 用推荐的配置   f 仍然部署   Esc 返回",
            )));
            window(f, lang.pick("It will not run here", "带不动"), BAD, 76, lines, 0);
        }
        Modal::Working(text) => {
            window(f, lang.pick("One moment", "请稍等"), ACCENT, 56, lines_of(text), 0);
        }
        Modal::Message { title, body, is_error, offer_restart } => {
            let mut lines = lines_of(body);
            lines.push(Line::default());
            if *offer_restart {
                lines.push(Line::from(lang.pick(
                    "It counts once the service was restarted. Restart it now?",
                    "重启服务后才会生效。现在重启吗？",
                )));
                lines.push(keys_line(lang.pick("y restart   n later", "y 重启   n 以后再说")));
            } else {
                lines.push(keys_line(lang.pick("any key to close", "按任意键关闭")));
            }
            window(f, title, if *is_error { BAD } else { GOOD }, 72, lines, 0);
        }
        Modal::Help => {
            let keys = help(lang);
            let w = keys.iter().map(|k| width(k.0)).max().unwrap_or(0);
            let lines = keys
                .into_iter()
                .map(|(key, what)| match key {
                    "" => Line::from(Span::styled(what, bold())),
                    key => Line::from(vec![colored(format!(" {}  ", pad(key, w)), ACCENT), Span::raw(what)]),
                })
                .collect();
            window(f, lang.pick("Keys", "按键"), ACCENT, 66, lines, 0);
        }
        Modal::Announcements(at) => {
            let mut lines = Vec::new();
            for a in &app.announcements {
                let (word, color) = level_word(&text(&a["level"]), lang);
                lines.push(Line::from(vec![
                    colored(format!("[{word}] "), color),
                    Span::styled(text(&a["title"]), bold()),
                ]));
                lines.extend(a["text"].as_str().unwrap_or("").lines().map(|l| Line::from(clean(l))));
                let link = text(&a["link"]);
                if !link.is_empty() {
                    lines.push(Line::from(colored(link, ACCENT)));
                }
                let who = match text(&a["anchor_name"]) {
                    n if n.is_empty() => short_key(&text(&a["anchor"])),
                    n => n,
                };
                let left = span_words(num(&a["expires_at"]).saturating_sub(now_ms()) / 1000, lang);
                lines.push(Line::from(Span::styled(
                    match lang {
                        Locale::En => format!("{who}, shown for another {left}"),
                        Locale::ZhCn => format!("{who} 发布，还会显示 {left}"),
                    },
                    soft(),
                )));
                lines.push(Line::default());
            }
            if lines.is_empty() {
                lines.push(Line::from(lang.pick("There is no announcement.", "现在没有公告。")));
                lines.push(Line::default());
            }
            lines.push(keys_line(lang.pick("↑↓ scroll   any other key to close", "↑↓ 滚动   其他键关闭")));
            window(f, lang.pick("Announcements", "主网公告"), ACCENT, 76, lines, *at);
        }
    }
}

pub fn level_word(level: &str, lang: Locale) -> (&'static str, Color) {
    match level {
        "critical" => (lang.pick("critical", "紧急"), BAD),
        "maintenance" => (lang.pick("maintenance", "维护"), WARN),
        _ => (lang.pick("notice", "通知"), ACCENT),
    }
}

fn help(lang: Locale) -> Vec<(&'static str, &'static str)> {
    let p = |en, zh| lang.pick(en, zh);
    vec![
        ("", p("Everywhere", "任何页面")),
        ("1-8 Tab ←→", p("change the page", "切换页面")),
        ("/", p("search: users, nodes, videos", "搜索：用户、节点、视频")),
        (p("Enter", "回车"), p("open the record of the chosen user or node", "看选中的用户或节点的详情")),
        ("g", p("announcements of the network", "看主网公告")),
        ("r L", p("ask the node again at once; 中文", "立刻重新读取；English")),
        ("q", p("quit (the node keeps running)", "退出界面（节点照常运行）")),
        ("", p("Monitor", "监视")),
        (p("Space", "空格"), p("halt, go on", "暂停、继续")),
        ("f", p("only the curve", "只看曲线")),
        ("t", p("live, last hour", "实时、最近一小时")),
        ("", p("Community", "社区")),
        ("s f w", p("order, users or nodes, site", "换排序、用户或节点、站点")),
        ("t", p("leaderboard, today", "总榜、今日榜单")),
        ("", p("Nodes, council, log", "节点、治理、日志")),
        ("c", p("nodes: compare the data of all peers", "节点页：和所有节点核对数据")),
        ("v", p("council: vote on the chosen resolution", "治理页：给选中的决议投票")),
        ("p u x", p("council: propose, newer rule set, step down", "治理页：发起决议、改用新规则、退出锚点")),
        ("e i", p("council: write out, take in the chain file", "治理页：导出、导入名单链档案")),
        ("f", p("log: show only one kind", "日志页：只看某一类")),
        ("", p("Door (page 8, on the node's machine)", "门口（第 8 页，在节点本机上）")),
        ("t", p("suspicious, waiting to be seconded", "可疑清单、等附议的")),
        ("s b", p("second them all, sign a list of bans", "全部附议、按清单批量封禁")),
        ("c", p("save the suspicious list as a table", "把可疑清单存成表格")),
        ("x", p("in a record: hide the profile (anchor nodes)", "详情里：隐藏资料（锚点节点）")),
    ]
}
