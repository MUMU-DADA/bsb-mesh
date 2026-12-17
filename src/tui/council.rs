//! Page 3: the anchor nodes, their resolutions, and this node's ballot.

use super::detail::Kind;
use super::modal::{Modal, Pick};
use super::poll::Action;
use super::settings::Ask;
use super::theme::*;
use super::{first_shown, moved, App, List};
use crate::i18n::Locale;
use crate::protocol::CouncilVoteChoice;
use crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use serde_json::Value;

pub fn choice_word(c: CouncilVoteChoice, lang: Locale) -> &'static str {
    match c {
        CouncilVoteChoice::Approve => lang.pick("approve", "赞成"),
        CouncilVoteChoice::Reject => lang.pick("reject", "反对"),
        CouncilVoteChoice::Abstain => lang.pick("abstain", "弃权"),
    }
}

fn resolutions(app: &App) -> &[Value] {
    app.council.as_ref().and_then(|c| c["resolutions"].as_array()).map_or(&[], Vec::as_slice)
}

fn anchors(app: &App) -> Vec<String> {
    let list = app.council.as_ref().and_then(|c| c["list"].as_array());
    list.into_iter().flatten().map(text).collect()
}

fn is_open(r: &Value) -> bool {
    matches!(r["status"].as_str(), Some("voting" | "notice" | "settling"))
}

/// May this node vote on the chosen resolution?
pub fn can_vote(app: &App) -> bool {
    let me = app.own_key();
    let Some(r) = resolutions(app).get(app.resolution_at) else { return false };
    let own_exit = r["is_self_resignation"].as_bool() == Some(true) && text(&r["proposer"]) != me;
    let on_list = app.council.as_ref().is_some_and(|c| {
        c["list"].as_array().is_some_and(|l| l.iter().any(|k| k.as_str() == Some(me.as_str())))
    });
    is_open(r) && on_list && !own_exit
}

impl App {
    pub(super) fn on_council_key(&mut self, code: KeyCode) {
        let lang = self.lang;
        match code {
            KeyCode::Char('v') => {}
            KeyCode::Char('t') => return self.on_anchors = !self.on_anchors,
            KeyCode::Enter => {
                let who = if self.on_anchors {
                    anchors(self).get(self.anchor_at).cloned()
                } else {
                    resolutions(self).get(self.resolution_at).map(|r| text(&r["proposer"]))
                };
                return self.open_detail(Kind::Node, &who.unwrap_or_default());
            }
            _ if self.on_anchors => return self.anchor_at = moved(self.anchor_at, anchors(self).len(), code),
            _ => return self.resolution_at = moved(self.resolution_at, resolutions(self).len(), code),
        }
        let Some(r) = resolutions(self).get(self.resolution_at) else { return };
        if !can_vote(self) {
            let why = if is_open(r) {
                lang.pick("Only anchor nodes vote.", "只有锚点节点能投票。")
            } else {
                lang.pick("This resolution is closed.", "这个决议已经结束了。")
            };
            self.banner = Some(why.into());
            return;
        }
        if self.config_path.is_none() {
            let title = lang.pick("No config file", "没有配置文件");
            let body = lang.pick(
                "A ballot is signed with this node's key, which is found through its config file.",
                "投票要用本节点的密钥签名，得先知道配置文件在哪。",
            );
            self.modal = Modal::error(title, body);
            return;
        }
        self.modal = Modal::Choice {
            title: lang.pick("Your ballot", "投票").into(),
            body: describe(self, r).join("\n"),
            options: vec![
                ('y', choice_word(CouncilVoteChoice::Approve, lang).into()),
                ('n', choice_word(CouncilVoteChoice::Reject, lang).into()),
                ('a', choice_word(CouncilVoteChoice::Abstain, lang).into()),
            ],
            pick: Pick::Ballot { resolution_id: text(&r["resolution_id"]) },
        };
    }

    pub(super) fn on_ballot(&mut self, resolution_id: String, key: char) {
        let choice = match key {
            'y' => CouncilVoteChoice::Approve,
            'n' => CouncilVoteChoice::Reject,
            _ => CouncilVoteChoice::Abstain,
        };
        self.modal = Modal::Input {
            title: format!("{}{}", self.lang.pick("Reason to ", "理由："), choice_word(choice, self.lang)),
            hint: self.lang.pick("Everyone can read it. May stay empty.", "所有人都能看到，可以留空。").into(),
            // (At most 256 bytes are allowed, and a Chinese character takes three.)
            max_chars: 80,
            buffer: String::new(),
            ask: Ask::BallotReason { resolution_id, choice },
        };
    }

    pub(super) fn confirm_ballot(&mut self, resolution_id: String, choice: CouncilVoteChoice, reason: String) {
        let Some(config) = self.config_path.clone() else { return };
        let what = resolutions(self)
            .iter()
            .find(|r| text(&r["resolution_id"]) == resolution_id)
            .map(|r| describe(self, r).join("\n"))
            .unwrap_or_default();
        let mut body = format!("{what}\n\n{}{}", self.lang.pick("Your ballot: ", "你投："), choice_word(choice, self.lang));
        if !reason.is_empty() {
            body += &format!("\n{}{reason}", self.lang.pick("Reason: ", "理由："));
        }
        body += self.lang.pick(
            "\n\nIt is signed with this node's key and sent to the whole network.",
            "\n\n会用本节点的密钥签名，发给全网。截止前可以改投。",
        );
        let title = self.lang.pick("Cast this ballot?", "确定这样投？");
        self.confirm(title, body, Action::Vote { config, resolution_id, choice, reason });
    }
}

fn name_of(app: &App, key: &str) -> String {
    let names = app.council.as_ref().map(|c| &c["member_names"]);
    match names.map(|n| text(&n[key])) {
        Some(n) if !n.is_empty() => n,
        _ => short_key(key),
    }
}

/// What a resolution would change, one line each.
fn describe(app: &App, r: &Value) -> Vec<String> {
    let lang = app.lang;
    let keys = |f: &str| -> Vec<String> {
        r[f].as_array().into_iter().flatten().map(|k| name_of(app, k.as_str().unwrap_or(""))).collect()
    };
    if r["is_self_resignation"].as_bool() == Some(true) {
        let who = name_of(app, &text(&r["proposer"]));
        return vec![match lang {
            Locale::En => format!("{who} steps down as an anchor node"),
            Locale::ZhCn => format!("{who} 主动退出锚点"),
        }];
    }
    let mut out = Vec::new();
    for who in keys("add") {
        out.push(match lang {
            Locale::En => format!("add {who} as an anchor node"),
            Locale::ZhCn => format!("让 {who} 成为锚点"),
        });
    }
    for who in keys("remove") {
        out.push(match lang {
            Locale::En => format!("remove {who} from the anchor nodes"),
            Locale::ZhCn => format!("把 {who} 移出锚点"),
        });
    }
    if let Some(v) = r["rules_version"].as_u64() {
        out.push(match lang {
            Locale::En => format!("switch the network to rules v{v}"),
            Locale::ZhCn => format!("全网改用规则 v{v}"),
        });
    }
    out
}

fn status_word(status: &str, lang: Locale) -> (&'static str, Color) {
    match status {
        "voting" => (lang.pick("voting", "投票中"), ACCENT),
        "notice" => (lang.pick("notice", "公示中"), WARN),
        "settling" => (lang.pick("settling", "确认中"), WARN),
        "passed" => (lang.pick("passed", "已通过"), GOOD),
        "rejected" => (lang.pick("rejected", "已否决"), BAD),
        "expired" => (lang.pick("expired", "已过期"), SOFT),
        _ => (lang.pick("void", "已失效"), SOFT),
    }
}

/// How long is left, or when it was decided.
fn timing(r: &Value, lang: Locale) -> String {
    let now = now_ms();
    let left = |ms: u64| span_words(ms.saturating_sub(now) / 1000, lang);
    match (r["status"].as_str().unwrap_or(""), lang) {
        ("voting", Locale::En) => format!("{} left to vote", left(num(&r["deadline_ms"]))),
        ("voting", Locale::ZhCn) => format!("还能投 {}", left(num(&r["deadline_ms"]))),
        ("notice", Locale::En) => format!("in force in {}", left(num(&r["ripe_at_ms"]))),
        ("notice", Locale::ZhCn) => format!("{}后生效", left(num(&r["ripe_at_ms"]))),
        _ => match r["decided_at_ms"].as_u64() {
            Some(at) => ago(at, now, lang),
            None => ago(num(&r["created_at_ms"]), now, lang),
        },
    }
}

pub fn draw(f: &mut Frame, area: Rect, app: &App) {
    let lang = app.lang;
    let Some(c) = &app.council else {
        let wait = lang.pick(" reading…", " 正在读取…");
        f.render_widget(Paragraph::new(Span::styled(wait, soft())).block(panel(lang.pick("Council", "治理"))), area);
        return;
    };
    let mut notes = Vec::new();
    if c["established"].as_bool() != Some(true) {
        let why = text(&c["waiting"]);
        notes.push(colored(format!(" {} {why}", lang.pick("The anchor list is still being checked.", "锚点名单还在核对。")), WARN));
    }
    for a in c["alarms"].as_array().into_iter().flatten() {
        let what = match a["kind"].as_str().unwrap_or("") {
            "unsupported_rules_upgrade" => {
                lang.pick("The network uses newer rules: update this node.", "全网已经用上更新的规则，请升级本节点。").into()
            }
            "" => clean(&a.to_string()),
            kind => kind.replace('_', " "),
        };
        notes.push(colored(format!(" {} {what}", lang.pick("Alarm:", "告警：")), BAD));
    }
    let differ = num(&c["pinned_peers"]["differ"]);
    if differ > 0 {
        notes.push(colored(
            match lang {
                Locale::En => format!(" {differ} pinned peer(s) decided differently from this node."),
                Locale::ZhCn => format!(" 有 {differ} 个置顶节点的名单和本节点不同。"),
            },
            BAD,
        ));
    }
    let [top, rest] = Layout::vertical([Constraint::Length(notes.len() as u16), Constraint::Min(0)]).areas(area);
    f.render_widget(Paragraph::new(notes.into_iter().map(Line::from).collect::<Vec<_>>()), top);
    let left = (rest.width * 2 / 5).min(46);
    let [anchors, right] = Layout::horizontal([Constraint::Length(left), Constraint::Min(0)]).areas(rest);
    draw_anchors(f, anchors, app, c);
    let count = resolutions(app).len() as u16;
    let list = (count + 2).clamp(3, (right.height * 2 / 5).max(3));
    let [list, one] = Layout::vertical([Constraint::Length(list), Constraint::Min(0)]).areas(right);
    draw_list(f, list, app);
    draw_one(f, one, app, c);
}

fn draw_anchors(f: &mut Frame, area: Rect, app: &App, c: &Value) {
    let lang = app.lang;
    let me = app.own_key();
    let list = anchors(app);
    let block = panel(format!("{} ({})", lang.pick("Anchor nodes", "锚点节点"), list.len()));
    let inner = block.inner(area);
    let stats = c["member_stats"].as_array();
    let mut lines = vec![
        Line::from(Span::styled(
            match lang {
                Locale::En => format!(" {} of {} must agree", num(&c["needed"]), list.len()),
                Locale::ZhCn => format!(" 改动需要 {} / {} 赞成", num(&c["needed"]), list.len()),
            },
            soft(),
        )),
        Line::default(),
    ];
    for (i, key) in list.iter().enumerate() {
        let name = format!("{} ", name_of(app, key));
        let style = if app.on_anchors && i == app.anchor_at { chosen() } else { bold() };
        app.spot_line(inner, lines.len(), List::Anchors, i);
        let mut head = vec![Span::raw(" "), Span::styled(fit(&name, inner.width.saturating_sub(1) as usize), style)];
        if *key == me {
            head.push(colored(lang.pick("  this node", "  本节点"), ACCENT));
        }
        lines.push(Line::from(head));
        let s = stats.and_then(|s| s.iter().find(|s| s["member"].as_str() == Some(key)));
        let voted = s.map(|s| num(&s["approved"]) + num(&s["rejected"]) + num(&s["abstained"])).unwrap_or(0);
        let missed = s.map_or(0, |s| num(&s["missed"]));
        lines.push(Line::from(Span::styled(
            match lang {
                Locale::En => format!("   voted {voted}, missed {missed}"),
                Locale::ZhCn => format!("   投过 {voted} 次，缺席 {missed} 次"),
            },
            soft(),
        )));
        if area.width >= 40 {
            lines.push(Line::from(Span::styled(format!("   {}", short_key(key)), soft())));
        }
    }
    let days = |f: &str| span_words(num(&c[f]), lang);
    lines.push(Line::default());
    lines.push(field(lang.pick("Voting", "投票期"), 8, days("default_voting_secs")));
    lines.push(field(lang.pick("Notice", "公示期"), 8, days("notice_secs")));
    f.render_widget(Paragraph::new(lines).block(block), area);
}

fn draw_list(f: &mut Frame, area: Rect, app: &App) {
    let lang = app.lang;
    let all = resolutions(app);
    let block = panel(format!("{} ({})", lang.pick("Resolutions", "决议"), all.len()));
    let inner = block.inner(area);
    let mut lines = Vec::new();
    if all.is_empty() {
        lines.push(Line::from(Span::styled(lang.pick(" There was none so far.", " 还没有过决议。"), soft())));
    }
    let fits = (inner.height as usize).max(1);
    let first = first_shown(app.resolution_at, fits);
    let time_width = all.iter().map(|r| width(&timing(r, lang))).max().unwrap_or(0);
    let time_width = (time_width + 1).min(inner.width as usize / 2);
    for (i, r) in all.iter().enumerate().skip(first).take(fits) {
        let (word, color) = status_word(r["status"].as_str().unwrap_or(""), lang);
        let here = i == app.resolution_at && !app.on_anchors;
        app.spot_line(inner, lines.len(), List::Resolutions, i);
        let or = |s: Style| if here { chosen() } else { s };
        let room = (inner.width as usize).saturating_sub(10 + time_width + 2);
        let what = describe(app, r).join(lang.pick("; ", "；"));
        lines.push(Line::from(vec![
            Span::styled(format!(" {}", pad(word, 9)), or(Style::default().fg(color))),
            Span::styled(pad(&what, room), or(Style::default())),
            Span::styled(format!("  {}", pad(&timing(r, lang), time_width)), or(soft())),
        ]));
    }
    f.render_widget(Paragraph::new(lines).block(block), area);
}

fn draw_one(f: &mut Frame, area: Rect, app: &App, c: &Value) {
    let lang = app.lang;
    let block = panel(lang.pick("Chosen resolution", "选中的决议"));
    let Some(r) = resolutions(app).get(app.resolution_at) else {
        f.render_widget(block, area);
        return;
    };
    let id = text(&r["resolution_id"]);
    let (word, color) = status_word(r["status"].as_str().unwrap_or(""), lang);
    let mut lines = vec![Line::from(vec![
        Span::styled(format!(" {word}"), bold().fg(color)),
        Span::raw(format!("   {}", timing(r, lang))),
    ])];
    lines.extend(describe(app, r).into_iter().map(|d| Line::from(format!(" {d}"))));
    let reason = text(&r["reason"]);
    if !reason.is_empty() {
        lines.push(field(lang.pick("Reason", "理由"), 8, reason));
    }
    lines.push(field(lang.pick("By", "发起人"), 8, name_of(app, &text(&r["proposer"]))));
    lines.push(field(
        lang.pick("Approve", "赞成"),
        8,
        format!("{} / {}", num(&r["approves_count"]), num(&r["needed"])),
    ));
    lines.push(Line::default());
    for b in r["ballots"].as_array().into_iter().flatten() {
        let (word, color) = match b["status"].as_str().unwrap_or("") {
            "approve" => (lang.pick("✓ approve", "✓ 赞成"), GOOD),
            "reject" => (lang.pick("✗ reject", "✗ 反对"), BAD),
            "abstain" => (lang.pick("– abstain", "– 弃权"), SOFT),
            "missed" => (lang.pick("  missed", "  缺席"), SOFT),
            _ => (lang.pick("  not yet", "  还没投"), SOFT),
        };
        let mut spans = vec![
            colored(format!(" {} ", pad(word, 11)), color),
            Span::raw(name_of(app, &text(&b["member"]))),
        ];
        let why = text(&b["reason"]);
        if !why.is_empty() {
            spans.push(Span::styled(format!("  {why}"), soft()));
        }
        lines.push(Line::from(spans));
    }
    if can_vote(app) {
        let mine = match c["voter_ballots"][&id]["choice"].as_str() {
            Some(_) => lang.pick(" v changes your ballot", " 按 v 可以改投"),
            None => lang.pick(" v casts your ballot", " 按 v 投票"),
        };
        lines.push(Line::from(colored(mine, ACCENT)));
    }
    let lines = flow_all(lines, block.inner(area).width, 1);
    f.render_widget(Paragraph::new(lines).block(block), area);
}
