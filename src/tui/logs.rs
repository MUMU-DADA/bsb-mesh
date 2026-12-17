//! Page 4: slow requests, errors and refusals, from the list the node keeps in memory.

use super::theme::*;
use super::{first_shown, moved, App, List};
use crate::i18n::Locale;
use crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    All,
    Slow,
    Failed,
    Limited,
    Other,
}

impl Filter {
    const ALL: [Filter; 5] = [Filter::All, Filter::Slow, Filter::Failed, Filter::Limited, Filter::Other];

    fn word(self, lang: Locale) -> &'static str {
        match self {
            Filter::All => lang.pick("all", "全部"),
            Filter::Slow => lang.pick("slow", "慢请求"),
            Filter::Failed => lang.pick("failed", "出错"),
            Filter::Limited => lang.pick("rate limited", "限流"),
            Filter::Other => lang.pick("other", "其他"),
        }
    }

    fn of(kind: &str) -> Self {
        match kind {
            "slow_request" => Filter::Slow,
            "http_5xx_fault" | "http_503_gate" | "genesis_chunk_error" => Filter::Failed,
            "http_429_limited" => Filter::Limited,
            _ => Filter::Other,
        }
    }
}

fn kind_word(kind: &str, lang: Locale) -> (&'static str, Color) {
    match kind {
        "slow_request" => (lang.pick("slow", "慢"), WARN),
        "http_5xx_fault" => (lang.pick("failed", "出错"), BAD),
        "http_503_gate" => (lang.pick("not ready", "暂不可用"), WARN),
        "http_429_limited" => (lang.pick("rate limited", "限流"), WARN),
        "node_auth_rejected" => (lang.pick("wrong token", "令牌不对"), BAD),
        "sig_or_pow_rejected" => (lang.pick("bad record", "数据不合规"), WARN),
        "peer_quarantined" => (lang.pick("peer set aside", "隔离节点"), BAD),
        "governance_transition" => (lang.pick("anchor list", "名单变动"), ACCENT),
        "genesis_manifest" | "genesis_chunk_start" => (lang.pick("sends data", "新节点下载"), ACCENT),
        "genesis_chunk_error" => (lang.pick("download", "下载中断"), WARN),
        _ => (lang.pick("other", "其他"), SOFT),
    }
}

fn entries(app: &App) -> Vec<&Value> {
    app.monitor
        .iter()
        .flat_map(|m| m["recent_audit_logs"].as_array().into_iter().flatten())
        .filter(|e| {
            app.log_filter == Filter::All || Filter::of(e["kind"].as_str().unwrap_or("")) == app.log_filter
        })
        .collect()
}

/// The line of the cursor. It stays on its entry while new ones arrive above it.
fn position(list: &[&Value], at: Option<u64>) -> usize {
    at.and_then(|seq| list.iter().position(|e| num(&e["seq"]) <= seq)).unwrap_or(0)
}

impl App {
    pub(super) fn on_logs_key(&mut self, code: KeyCode) {
        if code == KeyCode::Char('f') {
            let i = Filter::ALL.iter().position(|f| *f == self.log_filter).unwrap_or(0);
            self.log_filter = Filter::ALL[(i + 1) % Filter::ALL.len()];
            self.log_at = None;
            return;
        }
        let list = entries(self);
        let new = moved(position(&list, self.log_at), list.len(), code);
        self.point_at_log(new);
    }

    pub(super) fn point_at_log(&mut self, index: usize) {
        let seq = entries(self).get(index).map(|e| num(&e["seq"]));
        self.log_at = seq.filter(|_| index > 0);
    }
}

pub fn draw(f: &mut Frame, area: Rect, app: &App) {
    let lang = app.lang;
    let visible = app.monitor.as_ref().is_some_and(|m| m["audit_logs_visible"].as_bool() == Some(true));
    if !visible {
        let why = if !super::poll::is_this_machine(&app.target.base_url) {
            lang.pick(
                "The log is only shown on the machine the node runs on: it names visitors' programs.",
                "日志里有访客的客户端信息，所以只能在节点所在的机器上看。",
            )
        } else if app.config_error.is_some() {
            lang.pick(
                "The log needs the node's local token, and its config file is not readable. Start again with sudo.",
                "看日志要用到节点的本机令牌，但配置文件读不了。请用 sudo 重新启动本界面。",
            )
        } else {
            lang.pick(
                "The log needs the node's local token, which was not found. Start this in the folder of config.toml, with sudo if needed, or name the file: bsb-mesh tui --config FILE",
                "看日志要用到节点的本机令牌，但没有找到。请在 config.toml 所在的目录启动本界面（可能需要 sudo），或指定文件：bsb-mesh tui --config 文件",
            )
        };
        let p = Paragraph::new(flow(Line::from(format!(" {why}")), area.width.saturating_sub(2) as usize, 1));
        f.render_widget(p.block(panel(lang.pick("Log", "日志"))), area);
        return;
    }
    let list = entries(app);
    let at = position(&list, app.log_at);
    let [top, one] = Layout::vertical([Constraint::Min(0), Constraint::Length(6)]).areas(area);

    let mut filters = vec![Span::raw(" ")];
    for which in Filter::ALL {
        let style = if which == app.log_filter { bold().fg(ACCENT).add_modifier(Modifier::UNDERLINED) } else { soft() };
        filters.push(Span::styled(which.word(lang), style));
        filters.push(Span::raw("  "));
    }
    let block = panel(format!("{} ({})", lang.pick("Log", "日志"), list.len()))
        .title_top(Line::from(filters).right_aligned());
    let inner = block.inner(top);
    let fits = (inner.height as usize).max(1);
    let first = first_shown(at, fits);
    let mut lines = Vec::new();
    for (i, e) in list.iter().enumerate().skip(first).take(fits) {
        let (word, color) = kind_word(e["kind"].as_str().unwrap_or(""), lang);
        app.spot_line(inner, lines.len(), List::Logs, i);
        let or = |s: Style| if i == at { chosen() } else { s };
        let took = num(&e["duration_ms"]);
        let status = num(&e["status"]);
        let more = match num(&e["suppressed"]) {
            0 => String::new(),
            n => format!(" ×{}", n + 1),
        };
        let room = (inner.width as usize).saturating_sub(1 + 10 + 15 + 5 + 10);
        lines.push(Line::from(vec![
            Span::styled(format!(" {}", pad(&clock(num(&e["ts_ms"])), 10)), or(soft())),
            Span::styled(pad(word, 15), or(Style::default().fg(color))),
            Span::styled(pad(&if status > 0 { status.to_string() } else { "–".into() }, 5), or(Style::default())),
            Span::styled(
                pad(&if took > 0 { format!("{took} ms") } else { "–".into() }, 10),
                or(Style::default()),
            ),
            Span::styled(pad(&format!("{}{more}", text(&e["route"])), room), or(Style::default())),
        ]));
    }
    if lines.is_empty() {
        let none = lang.pick(" Nothing of this kind since the node was started.", " 节点启动以来没有这类记录。");
        lines.push(Line::from(Span::styled(none, soft())));
    }
    f.render_widget(Paragraph::new(lines).block(block), top);

    let block = panel(lang.pick("Details", "详情"));
    let Some(e) = list.get(at) else {
        f.render_widget(block, one);
        return;
    };
    let w = 8;
    let mut what = format!("{} {}", text(&e["method"]), text(&e["route"]));
    for key in ["service", "table", "limit"] {
        match &e[key] {
            Value::Null => {}
            v => what += &format!("  {key} {}", v.as_str().map(clean).unwrap_or_else(|| v.to_string())),
        }
    }
    let again = num(&e["suppressed"]);
    let reason = text(&e["reason"]);
    let lines = vec![
        field(lang.pick("Request", "请求"), w, what),
        field(
            lang.pick("Reason", "原因"),
            w,
            if again == 0 {
                reason
            } else {
                let last = clock(num(&e["last_seen_ms"]));
                match lang {
                    Locale::En => format!("{reason}   {again} more until {last}"),
                    Locale::ZhCn => format!("{reason}   到 {last} 又有 {again} 次"),
                }
            },
        ),
        field(lang.pick("Sent", "发出"), w, size(num(&e["bytes_out"]))),
        field(lang.pick("Program", "客户端"), w, text(&e["ua"])),
    ];
    f.render_widget(Paragraph::new(lines).block(block), one);
}
