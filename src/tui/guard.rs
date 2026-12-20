//! Page 8: what this node's door counted (`[risk]`), and what an anchor node does about those who
//! break the rules: the contributors most of whose newest segments were voted out, the bans and
//! hidings other anchor nodes signed that wait for this one to second them, and a whole list of
//! bans to sign. All of it is asked of the node itself with its own token (`/api/node/*`), so it is
//! only there on the node's machine.

use super::detail::Kind;
use super::modal::Modal;
use super::poll::{Action, Work};
use super::settings::Ask;
use super::theme::*;
use super::{first_shown, moved, App, List};
use crate::i18n::Locale;
use crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use serde_json::Value;

#[derive(Debug, Default)]
pub struct Guard {
    /// `{risk, suspicious, cosign}` as the node answered (`cosign` is `null` where the node may
    /// not second anything); the reason when it could not be asked.
    pub data: Option<Result<Value, String>>,
    pub waiting: bool,
    /// The list below shows the statements waiting to be seconded, not the suspicious ones.
    pub on_pending: bool,
    pub at: usize,
}

fn data(app: &App) -> Option<&Value> {
    app.guard.data.as_ref().and_then(|d| d.as_ref().ok())
}

pub fn suspicious(app: &App) -> &[Value] {
    data(app).and_then(|d| d["suspicious"].as_array()).map_or(&[], Vec::as_slice)
}

pub fn pending(app: &App) -> &[Value] {
    data(app).and_then(|d| d["cosign"]["shown"].as_array()).map_or(&[], Vec::as_slice)
}

fn listed(app: &App) -> &[Value] {
    if app.guard.on_pending {
        pending(app)
    } else {
        suspicious(app)
    }
}

/// A plain word for a limit of the door (`crate::risk::Rule::name`).
pub fn rule_word(rule: &str, lang: Locale) -> &str {
    let p = |en, zh| lang.pick(en, zh);
    match rule {
        "ident_10min" => p("segments of one person in 10 min", "同一个人 10 分钟内的片段"),
        "ident_day_submits" => p("segments of one person a day", "同一个人每天的片段"),
        "ident_day_votes" => p("votes of one person a day", "同一个人每天的投票"),
        "ident_day_against" => p("votes against, one person a day", "同一个人每天的反对票"),
        "ident_day_against_author" => p("votes against one author a day", "每天反对同一作者的票"),
        "ident_day_statements" => p("profile changes a day", "每天改资料的次数"),
        "addr_10min" => p("segments of one address in 10 min", "同一地址 10 分钟内的片段"),
        "addr_day" => p("segments of one address a day", "同一地址每天的片段"),
        "addr_identities" => p("new people at one address a day", "同一地址每天的新人"),
        "video_day" => p("new segments of one video a day", "同一视频每天的新片段"),
        "surge_gate" => p("too many newcomers at once", "新人一下子来得太多"),
        "trusted_cap" => p("far above a key's usual volume", "远超这把密钥平时的量"),
        "stale_date" => p("dated too far back", "日期太早"),
        "duplicate" => p("submitted already", "重复提交"),
        "sync_peer_day" => p("unknown authors from one peer a day", "每个节点每天带来的生人"),
        "sync_day" => p("unknown authors from peers a day", "所有节点每天带来的生人"),
        other => other,
    }
}

fn mode_word(mode: &str, lang: Locale) -> (&'static str, ratatui::style::Color) {
    match mode {
        "enforce" => (lang.pick("enforcing", "拦截"), GOOD),
        "observe" => (lang.pick("observing", "只观察"), WARN),
        _ => (lang.pick("off", "关闭"), SOFT),
    }
}

fn action_word(action: &str, lang: Locale) -> &'static str {
    match action {
        "ban" => lang.pick("ban", "封禁"),
        "hide" => lang.pick("hide", "隐藏"),
        "lock" => lang.pick("lock", "锁定"),
        "revoke" => lang.pick("take back", "撤回"),
        _ => lang.pick("other", "其他"),
    }
}

fn subject_word(kind: &str, lang: Locale) -> &'static str {
    match kind {
        "pubkey" => lang.pick("key", "密钥"),
        "legacy_user" => lang.pick("old user", "老用户"),
        "segment" => lang.pick("segment", "片段"),
        _ => lang.pick("other", "其他"),
    }
}

/// A file name with today's date, in the folder the interface was started in.
pub fn dated_file(stem: &str, ext: &str) -> String {
    format!("{stem}-{}.{ext}", crate::protocol::unix_ms_to_cst_date(now_ms()))
}

impl App {
    /// Can this page ask the node (its own token is known here, or the node is made up)?
    pub(super) fn guard_reachable(&self) -> bool {
        self.demo || self.target.token.is_some()
    }

    /// Ask the node for what this page shows.
    pub(super) fn ask_guard(&mut self) {
        if self.guard_reachable() && !self.guard.waiting {
            self.guard.waiting = true;
            self.do_work(Work::Guard);
        }
    }

    pub(super) fn on_guard_key(&mut self, code: KeyCode) {
        let lang = self.lang;
        if !self.guard_reachable() {
            return;
        }
        let only_anchor = lang.pick("Only an anchor node signs these.", "只有锚点节点才能签这些。");
        match code {
            KeyCode::Char('t') => {
                self.guard.on_pending = !self.guard.on_pending;
                self.guard.at = 0;
            }
            KeyCode::Enter => {
                let chosen = listed(self).get(self.guard.at).cloned().unwrap_or(Value::Null);
                let who = if self.guard.on_pending { &chosen["statement"] } else { &chosen };
                let id = text(&who["subject_id"]);
                if text(&who["subject_type"]) == "pubkey" && id.len() == 64 {
                    self.open_detail(Kind::User, &id);
                } else {
                    self.banner = Some(lang.pick("No record to open for this one.", "这一项没有可以打开的详情。").into());
                }
            }
            KeyCode::Char('c') => self.modal = Modal::Input {
                title: lang.pick("Save the suspicious list as a table", "把可疑清单存成表格").into(),
                hint: lang
                    .pick(
                        "A CSV file that `b` (and `bsb-mesh node ban-list`) reads. Look it through and cut it down before you sign it.",
                        "存成 CSV 文件，按 b（或命令 bsb-mesh node ban-list）可以读回来。签之前先看一遍、删掉不该封的。",
                    )
                    .into(),
                max_chars: 200,
                buffer: dated_file("bsb-mesh-suspicious", "csv"),
                ask: Ask::SuspiciousFile,
            },
            KeyCode::Char('b') if !self.is_anchor() => self.banner = Some(only_anchor.into()),
            KeyCode::Char('b') => self.modal = Modal::Input {
                title: lang.pick("Sign a list of bans", "按清单批量封禁").into(),
                hint: lang
                    .pick(
                        "A CSV file with the columns subject_type, subject_id and optionally action, reason, expires_days. You see what it comes to before anything is signed.",
                        "CSV 文件，列为 subject_type、subject_id，可选 action、reason、expires_days。签之前会先告诉你这份清单会签出什么。",
                    )
                    .into(),
                max_chars: 200,
                buffer: String::new(),
                ask: Ask::BanListFile,
            },
            KeyCode::Char('s') if !self.is_anchor() => self.banner = Some(only_anchor.into()),
            KeyCode::Char('s') => {
                let waiting = data(self).map_or(0, |d| num(&d["cosign"]["pending"]));
                if waiting == 0 {
                    self.banner = Some(lang.pick("Nothing waits to be seconded.", "没有等着附议的。").into());
                    return;
                }
                let body = match lang {
                    Locale::En => format!(
                        "Second the {waiting} ban(s) and hiding(s) other anchor nodes signed that are not in force yet?\n\nEach one is signed with this node's key and sent to the whole network. Look through the list first (t)."
                    ),
                    Locale::ZhCn => format!(
                        "其他锚点签了、还没生效的封禁和隐藏共 {waiting} 条，全部附议？\n\n每一条都会用本节点的密钥签名，发给全网。附议前先按 t 看一遍清单。"
                    ),
                };
                self.confirm(lang.pick("Second them?", "全部附议？"), body, Action::Cosign);
            }
            _ => self.guard.at = moved(self.guard.at, listed(self).len(), code),
        }
    }

    /// Hide what a key says about itself (introduction and picture) everywhere, or show it again:
    /// a statement of this anchor node (`node hide-profile`). One anchor node's word is enough.
    pub(super) fn ask_hide_profile(&mut self, key: String) {
        let lang = self.lang;
        if !self.is_anchor() {
            self.banner = Some(lang.pick("Only anchor nodes hide profiles.", "只有锚点节点能隐藏别人的资料。").into());
            return;
        }
        let me = self.own_key();
        if key == me {
            self.banner = Some(lang.pick("This is this node itself.", "这是本节点自己。").into());
            return;
        }
        let hidden_now = self
            .intros
            .get(&key)
            .is_some_and(|i| i["hidden_by"].as_array().is_some_and(|by| by.iter().any(|k| k.as_str() == Some(me.as_str()))));
        let who = short_key(&key);
        let (title, body) = if hidden_now {
            (
                lang.pick("Show the profile again?", "重新显示资料？"),
                match lang {
                    Locale::En => format!("This node no longer hides the introduction and picture of {who}. (Another anchor node may still hide them.)"),
                    Locale::ZhCn => format!("本节点不再隐藏 {who} 的简介和头像。（如果别的锚点也隐藏了，它们仍然不显示。）"),
                },
            )
        } else {
            (
                lang.pick("Hide the profile?", "隐藏资料？"),
                match lang {
                    Locale::En => format!("The introduction and picture of {who} are no longer shown anywhere on the network: for a profile that breaks the rules. Its segments and votes are not touched.\n\nIt is signed with this node's key and sent to the whole network; it can be undone here."),
                    Locale::ZhCn => format!("{who} 的简介和头像在全网都不再显示，用于违规的资料。它的片段和投票不受影响。\n\n会用本节点的密钥签名，发给全网；之后可以在这里撤销。"),
                },
            )
        };
        let statement = serde_json::json!({ "kind": "hide", "key": key, "hidden": !hidden_now });
        self.confirm(title, body, Action::Statement(statement));
    }

    /// What a list of bans comes to (the node's dry run), before anything is signed.
    pub(super) fn on_ban_plan(&mut self, file: String, csv: String, answer: Result<Value, String>) {
        let lang = self.lang;
        let plan = match answer {
            Err(e) => return self.modal = Modal::error(lang.pick("The list was not read", "清单没有读成"), &e),
            Ok(v) => v["list"].clone(),
        };
        let (new, invalid, unknown) =
            (num(&plan["new"]), plan["invalid"].as_array().map_or(0, Vec::len), plan["unknown"].as_array().map_or(0, Vec::len));
        let mut body = match lang {
            Locale::En => format!(
                "{file}: {} row(s).\n\nTo sign: {new}  (of them in force at once: {})\nSaid so already: {}\nNot known to this node, left out: {unknown}\nRows that cannot be read: {invalid}",
                num(&plan["rows"]),
                num(&plan["would_take_effect"]),
                num(&plan["already_said"]),
            ),
            Locale::ZhCn => format!(
                "{file}：共 {} 行。\n\n要签：{new} 条（签完马上生效的：{} 条）\n以前已经签过：{} 条\n本节点没有记录、不签：{unknown} 条\n读不懂的行：{invalid} 行",
                num(&plan["rows"]),
                num(&plan["would_take_effect"]),
                num(&plan["already_said"]),
            ),
        };
        for line in plan["invalid"].as_array().into_iter().flatten().take(5) {
            body += &format!("\n  {}", text(line));
        }
        if new == 0 {
            return self.modal = Modal::Message {
                title: lang.pick("Nothing to sign", "没有要签的").into(),
                body,
                is_error: false,
                offer_restart: false,
            };
        }
        body += lang.pick(
            "\n\nEach statement is signed with this node's key and sent to the whole network.",
            "\n\n每一条都会用本节点的密钥签名，发给全网。",
        );
        self.confirm(lang.pick("Sign this list?", "签这份清单？"), body, Action::BanList { csv });
    }
}

pub fn draw(f: &mut Frame, area: Rect, app: &App) {
    let lang = app.lang;
    if !app.guard_reachable() {
        let why = lang.pick(
            " This page is only there on the node's own machine: it needs the node's own token. Start `bsb-mesh tui` there, as the user the node runs as (or with sudo).",
            " 这一页只能在节点本机上看：要用节点自己的接口密钥。请在节点那台机器上，用运行节点的用户（或 sudo）启动 bsb-mesh tui。",
        );
        f.render_widget(Paragraph::new(Span::styled(why, soft())).wrap(ratatui::widgets::Wrap { trim: true }).block(panel(lang.pick("Door and moderation", "门口与管理"))), area);
        return;
    }
    let d = match &app.guard.data {
        None => {
            let wait = lang.pick(" Asking the node…", " 正在向节点读取…");
            f.render_widget(Paragraph::new(Span::styled(wait, soft())).block(panel(lang.pick("Door and moderation", "门口与管理"))), area);
            return;
        }
        Some(Err(e)) => {
            let line = Line::from(vec![colored(lang.pick(" Could not ask the node: ", " 读取失败："), BAD), Span::raw(e.clone())]);
            f.render_widget(Paragraph::new(line).wrap(ratatui::widgets::Wrap { trim: true }).block(panel(lang.pick("Door and moderation", "门口与管理"))), area);
            return;
        }
        Some(Ok(d)) => d,
    };
    let counted: Vec<&Value> = d["risk"]["status"]["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| num(&r["refused"]) + num(&r["would_refuse"]) > 0)
        .collect();
    let door_rows = (counted.len().max(1) as u16 + 5).min(area.height.saturating_sub(6).max(4)).min(area.height);
    let [door, list] = Layout::vertical([Constraint::Length(door_rows), Constraint::Min(0)]).areas(area);
    draw_door(f, door, app, d, &counted);
    draw_list(f, list, app, d);
}

fn draw_door(f: &mut Frame, area: Rect, app: &App, d: &Value, counted: &[&Value]) {
    let lang = app.lang;
    let st = &d["risk"]["status"];
    let (mode, mode_color) = mode_word(&text(&st["mode"]), lang);
    let (sync, sync_color) = mode_word(&text(&st["sync_mode"]), lang);
    let mut lines = vec![
        Line::from(vec![
            Span::styled(lang.pick(" Door: ", " 门口："), soft()),
            colored(mode, mode_color),
            Span::styled(lang.pick("   records from peers: ", "   同步来的记录："), soft()),
            colored(sync, sync_color),
            Span::styled(lang.pick("   unknown authors taken today: ", "   今天收下的生人记录："), soft()),
            Span::raw(num(&st["sync_taken_today"]).to_string()),
        ]),
        Line::from(vec![
            Span::styled(lang.pick(" Newcomers in these 10 minutes: ", " 这 10 分钟的新人："), soft()),
            Span::raw(format!("{} / {}", num(&st["surge_now"]), num(&st["surge_line_per_10min"]))),
            Span::styled(lang.pick("   people counted today: ", "   今天记了数的人："), soft()),
            Span::raw(num(&st["identities_counted"]).to_string()),
            Span::styled(lang.pick("   addresses watched: ", "   盯着的地址："), soft()),
            Span::raw(num(&st["addresses_watched"]).to_string()),
        ]),
    ];
    let w = 36usize;
    lines.push(Line::from(Span::styled(
        format!(" {}{:>10}{:>14}", pad(lang.pick("Limit", "限制"), w), lang.pick("refused", "拦下"), lang.pick("would refuse", "本会拦下")),
        soft(),
    )));
    if counted.is_empty() {
        lines.push(Line::from(Span::styled(lang.pick(" No limit was reached yet.", " 还没有碰到任何限制。"), soft())));
    }
    for r in counted {
        let refused = num(&r["refused"]);
        lines.push(Line::from(vec![
            Span::raw(format!(" {}", pad(rule_word(&text(&r["rule"]), lang), w))),
            Span::styled(format!("{refused:>10}"), if refused > 0 { Style::default().fg(WARN) } else { Style::default() }),
            Span::raw(format!("{:>14}", num(&r["would_refuse"]))),
        ]));
    }
    let title = lang.pick("Door: what this node counted since it started", "门口：本节点启动以来的计数");
    f.render_widget(Paragraph::new(lines).block(panel(title)), area);
}

fn draw_list(f: &mut Frame, area: Rect, app: &App, d: &Value) {
    let lang = app.lang;
    let on_pending = app.guard.on_pending;
    let rows = listed(app);
    let title = if on_pending {
        let waiting = num(&d["cosign"]["pending"]);
        format!("{} ({waiting})", lang.pick("Waiting to be seconded by this node", "等本节点附议的"))
    } else {
        format!("{} ({})", lang.pick("Suspicious: most of their newest segments voted out", "可疑：最新的片段大多被投下去了"), rows.len())
    };
    let block = panel(title);
    let inner = block.inner(area);
    let empty = if on_pending && d["cosign"].is_null() {
        Some(lang.pick(" Only anchor nodes second statements.", " 只有锚点节点才附议。"))
    } else if rows.is_empty() {
        Some(if on_pending {
            lang.pick(" Nothing waits for this node.", " 没有等本节点附议的。")
        } else {
            lang.pick(" Nobody looks suspicious by this node's records.", " 按本节点的记录，没有可疑的人。")
        })
    } else {
        None
    };
    if let Some(none) = empty {
        f.render_widget(Paragraph::new(Span::styled(none, soft())).block(block), area);
        return;
    }
    let widths: &[usize] = if on_pending { &[20, 8, 7, 9] } else { &[20, 8, 14, 9, 12] };
    let head: Vec<&str> = if on_pending {
        vec![lang.pick("Who or what", "对象"), lang.pick("Kind", "类型"), lang.pick("Do", "动作"), lang.pick("Asked by", "已签锚点"), lang.pick("Reason", "理由")]
    } else {
        vec![
            lang.pick("Who", "身份"),
            lang.pick("Kind", "类型"),
            lang.pick("Voted out", "被投下去"),
            lang.pick("In use", "在用"),
            lang.pick("First seen", "第一次见"),
            lang.pick("Banned", "已封禁"),
        ]
    };
    let line = |cells: Vec<String>, style: Style| {
        let mut spans = vec![Span::raw(" ")];
        for (i, cell) in cells.iter().enumerate() {
            let w = widths.get(i).copied().unwrap_or_else(|| (inner.width as usize).saturating_sub(2 + widths.iter().sum::<usize>()));
            spans.push(Span::styled(format!("{} ", pad(cell, w.saturating_sub(1).max(1))), style));
        }
        Line::from(spans)
    };
    let mut lines = vec![line(head.into_iter().map(String::from).collect(), soft())];
    let fits = (inner.height as usize).saturating_sub(1).max(1);
    for (i, r) in rows.iter().enumerate().skip(first_shown(app.guard.at, fits)).take(fits) {
        let cells = if on_pending {
            let s = &r["statement"];
            vec![
                short_key(&text(&s["subject_id"])),
                subject_word(&text(&s["subject_type"]), lang).into(),
                action_word(&text(&s["action"]), lang).into(),
                r["anchor_nodes_asking"].as_array().map_or(0, Vec::len).to_string(),
                text(&s["reason"]),
            ]
        } else {
            vec![
                short_key(&text(&r["subject_id"])),
                subject_word(&text(&r["subject_type"]), lang).into(),
                format!("{} / {}", num(&r["recent_bad"]), num(&r["recent"])),
                num(&r["standing"]).to_string(),
                crate::protocol::unix_ms_to_cst_date(num(&r["first_seen_ms"])),
                if r["banned"] == true { lang.pick("yes", "是").into() } else { String::new() },
            ]
        };
        let style = if i == app.guard.at { chosen() } else { Style::default() };
        app.spot_line(inner, lines.len(), List::Guard, i);
        lines.push(line(cells, style));
    }
    f.render_widget(Paragraph::new(lines).block(block), area);
}
