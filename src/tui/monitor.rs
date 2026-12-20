//! Page 1, and the lines at the top and bottom of every page.

use super::chart::{bar, curve, scale_top, smooth, Dot};
use super::live::{bound_of_99, minutes, History, BOUNDS_MS};
use super::modal::{level_word, Modal};
use super::theme::*;
use super::{community, council, detail, first_shown, logs, nodes, search, settings, App, List, Page, Spot};
use crate::i18n::Locale;
use crate::preflight::{format_bytes, MIB};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Gauge, Paragraph};
use ratatui::Frame;
use serde_json::Value;

pub fn draw_screen(f: &mut Frame, app: &App) {
    let notice = app.announcements.first().filter(|_| !app.full_curve);
    let [top, note, page, bottom] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(notice.is_some() as u16),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(f.area());
    draw_top(f, top, app);
    if let Some(a) = notice {
        let (word, color) = level_word(&text(&a["level"]), app.lang);
        let more = app.lang.pick("g reads it", "按 g 看全文");
        let room = (note.width as usize).saturating_sub(width(word) + width(more) + 8);
        f.render_widget(
            Line::from(vec![
                Span::styled(format!(" {word} "), Style::default().fg(Color::Indexed(16)).bg(color)),
                Span::raw(format!(" {}  ", fit(&text(&a["title"]), room))),
                Span::styled(more, soft()),
            ]),
            note,
        );
    }
    match app.page {
        Page::Settings => settings::draw(f, page, app),
        _ if !app.online || app.monitor.is_none() => draw_silent(f, page, app),
        _ if !app.details.is_empty() => {
            if let Some(d) = app.details.last() {
                detail::draw(f, page, app, d);
            }
        }
        Page::Monitor => draw_monitor(f, page, app),
        Page::Community => community::draw(f, page, app),
        Page::Search => search::draw(f, page, app),
        Page::Nodes => nodes::draw(f, page, app),
        Page::Council => council::draw(f, page, app),
        Page::Logs => logs::draw(f, page, app),
        Page::Guard => super::guard::draw(f, page, app),
    }
    draw_bottom(f, bottom, app);
}

fn condition(app: &App) -> (&'static str, Color) {
    let lang = app.lang;
    if !app.online {
        return if app.starting.importing || app.starting.service_active {
            (lang.pick("◐ starting", "◐ 正在启动"), WARN)
        } else if app.config_path.is_none() && app.url_override.is_none() {
            (lang.pick("○ no node here yet", "○ 还没有部署"), SOFT)
        } else {
            (lang.pick("○ not running", "○ 没有运行"), BAD)
        };
    }
    let Some(net) = &app.network else { return (lang.pick("● running", "● 在运行"), GOOD) };
    let (trust, peers) = (&net["trust"], &net["peers"]);
    let (all, healthy, pending) = (num(&peers["total"]), num(&peers["healthy"]), num(&peers["pending"]));
    let behind = app.peers().iter().map(|p| num(&p["lag_events"])).max().unwrap_or(0);
    if num(&trust["council_alarms"]) > 0 {
        (lang.pick("● council alarm", "● 名单有告警"), BAD)
    } else if trust["established"].as_bool() == Some(false) {
        (lang.pick("◐ checking the anchor list", "◐ 正在核对锚点名单"), WARN)
    } else if pending > 0 && healthy + pending >= all {
        (lang.pick("◐ calling its peers", "◐ 正在联系其他节点"), WARN)
    } else if all > 0 && healthy == 0 {
        (lang.pick("● no peer answers", "● 对等节点都连不上"), BAD)
    } else if healthy < all {
        (lang.pick("● a peer is missing", "● 有节点连不上"), WARN)
    } else if behind > 0 {
        (lang.pick("◐ catching up", "◐ 正在追赶数据"), WARN)
    } else {
        (lang.pick("● all well", "● 正常"), GOOD)
    }
}

fn draw_top(f: &mut Frame, area: Rect, app: &App) {
    let lang = app.lang;
    let m = app.monitor.as_ref();
    let name = m.map(|m| text(&m["node_name"])).filter(|n| !n.is_empty()).unwrap_or("bsb-mesh".into());
    let (word, color) = condition(app);
    let mut left = vec![
        Span::styled(format!(" {}  ", fit(&name, 24)), bold()),
        Span::styled(word, Style::default().fg(color)),
    ];
    if let (true, Some(m)) = (app.online, m) {
        let up = span_words(num(&m["uptime_secs"]), lang);
        left.push(Span::raw(format!("   {} {up}", lang.pick("up", "在线"))));
        if let Some(p) = app.network.as_ref().map(|n| &n["peers"]) {
            left.push(Span::raw(format!(
                "   {} {}/{}",
                lang.pick("peers", "对等"),
                num(&p["healthy"]),
                num(&p["total"])
            )));
        }
    }
    let version = m.map(|m| text(&m["version"])).unwrap_or(env!("CARGO_PKG_VERSION").into());
    let mut right = vec![Span::styled(format!("v{version} "), soft())];
    if app.demo {
        let mark = Style::default().fg(Color::Indexed(16)).bg(WARN);
        right.insert(0, Span::styled(lang.pick(" demo ", " 演示 "), mark));
        right.insert(1, Span::raw("  "));
    }
    if app.frozen.is_some() && app.page == Page::Monitor {
        right.insert(0, colored(lang.pick("halted   ", "已暂停   "), WARN));
    }
    f.render_widget(Line::from(left), area);
    f.render_widget(Line::from(right).right_aligned(), area);
}

fn draw_bottom(f: &mut Frame, area: Rect, app: &App) {
    let lang = app.lang;
    let names = Page::ALL.map(|p| format!("{} {}", p.number(), p.name(lang)));
    let wanted = names.iter().map(|n| width(n) + 2).sum::<usize>() + 1;
    // In a narrow window the names move together.
    let gap = if wanted + 16 > area.width as usize { " " } else { "  " };
    let mut tabs = vec![Span::raw(" ")];
    let mut x = area.x + 1;
    for (page, name) in Page::ALL.into_iter().zip(names) {
        let here = page == app.page;
        let style = if here { bold().fg(ACCENT).add_modifier(Modifier::UNDERLINED) } else { soft() };
        let w = width(&name) as u16;
        app.spot(Rect { x, width: w, ..area }, Spot::Page(page));
        x += w + gap.len() as u16;
        tabs.push(Span::styled(name, style));
        tabs.push(Span::raw(gap));
    }
    let tabs = Line::from(tabs);
    let right = if let Some(b) = &app.banner {
        Line::from(colored(format!("{b} "), ACCENT))
    } else if matches!(app.modal, Modal::None) {
        let enter = lang.pick("Enter", "回车");
        let mut hints: Vec<(&str, &str)> = match app.page {
            _ if !app.details.is_empty() && app.is_anchor() => vec![
                ("Esc", lang.pick("back", "返回")),
                (enter, lang.pick("the video", "查这个视频")),
                ("x", lang.pick("hide profile", "隐藏资料")),
            ],
            _ if !app.details.is_empty() => {
                vec![("Esc", lang.pick("back", "返回")), (enter, lang.pick("the video", "查这个视频"))]
            }
            Page::Monitor if app.event_at.is_some() => vec![
                (enter, lang.pick("who", "看是谁")),
                ("v", lang.pick("the video", "查这个视频")),
                ("Esc", lang.pick("let go", "取消选择")),
            ],
            Page::Community => vec![
                (enter, lang.pick("record", "详情")),
                ("t", if app.community.on_today { lang.pick("all time", "总榜") } else { lang.pick("today", "今日榜单") }),
            ],
            Page::Search if app.search.writing => {
                vec![(enter, lang.pick("look", "查找")), ("Esc", lang.pick("leave the box", "离开输入框"))]
            }
            Page::Search => vec![(enter, lang.pick("record", "详情")), ("/", lang.pick("search", "重新搜"))],
            Page::Monitor => vec![
                (lang.pick("Space", "空格"), lang.pick("halt", if app.frozen.is_some() { "继续" } else { "暂停" })),
                ("f", lang.pick("curve", "曲线")),
                ("t", if app.last_hour { lang.pick("live", "实时") } else { lang.pick("hour", "一小时") }),
                ("↑↓", lang.pick("events", "选动态")),
            ],
            Page::Nodes => vec![(enter, lang.pick("record", "详情")), ("c", lang.pick("compare data", "核对数据"))],
            Page::Council if council::can_vote(app) => vec![
                ("v", lang.pick("vote", "投票")),
                ("p", lang.pick("propose", "发起决议")),
                (enter, lang.pick("record", "详情")),
                ("t", lang.pick("other list", "换列表")),
            ],
            Page::Council if app.is_anchor() => vec![
                ("p", lang.pick("propose", "发起决议")),
                (enter, lang.pick("record", "详情")),
                ("t", lang.pick("other list", "换列表")),
            ],
            Page::Council => vec![(enter, lang.pick("record", "详情")), ("t", lang.pick("other list", "换列表"))],
            Page::Guard if app.is_anchor() => vec![
                ("t", lang.pick("other list", "换列表")),
                ("s", lang.pick("second", "附议")),
                ("b", lang.pick("ban list", "批量封禁")),
                ("c", lang.pick("save table", "存表格")),
            ],
            Page::Guard => vec![("t", lang.pick("other list", "换列表")), ("c", lang.pick("save table", "存表格"))],
            Page::Logs => vec![("f", lang.pick("filter", "筛选"))],
            Page::Settings => vec![(lang.pick("Enter", "回车"), lang.pick("change", "修改"))],
        };
        // (While something is typed these two are only letters.)
        if !app.is_searching() {
            hints.push(("q", lang.pick("quit", "退出")));
            hints.push(("?", lang.pick("keys", "按键")));
        }
        let room = (area.width as usize).saturating_sub(tabs.width() + 1);
        let long = |h: &[(&str, &str)]| h.iter().map(|(k, w)| width(k) + width(w) + 3).sum::<usize>();
        while hints.len() > 1 && long(&hints) > room {
            // The help stays to the last, then comes what belongs to the page.
            hints.remove(hints.len() - 2);
        }
        let spans = hints.into_iter().flat_map(|(k, w)| {
            [Span::styled(k, bold()), Span::styled(format!(" {w}  "), soft())]
        });
        Line::from(spans.collect::<Vec<_>>())
    } else {
        Line::default()
    };
    f.render_widget(tabs, area);
    let w = (right.width() as u16).min(area.width);
    f.render_widget(right, Rect { x: area.x + area.width - w, width: w, ..area });
}

/// The page for a node that does not answer: what is going on, and what can be done.
fn draw_silent(f: &mut Frame, area: Rect, app: &App) {
    let lang = app.lang;
    if app.starting.importing {
        let [info, gauge, _] =
            Layout::vertical([Constraint::Length(6), Constraint::Length(3), Constraint::Min(0)]).areas(area);
        let whole = app
            .preflight
            .as_ref()
            .map_or(350 * MIB, |p| p.missing_steady_bytes.max(p.steady_total_db_bytes))
            .max(1);
        let done = app.starting.staging_bytes;
        let share = (done as f64 / whole as f64).clamp(0.02, 0.99);
        let words = lang.pick(
            "The node is fetching its data from the network, checks it and builds its tables. It answers visitors as soon as that is done. You can leave this open or quit; the node goes on.",
            "节点正在从网络下载数据、逐条校验并建立索引，做完就会自动开始服务。可以开着看进度，也可以退出，节点会继续。",
        );
        f.render_widget(
            Paragraph::new(flow(Line::from(words.to_string()), info.width.saturating_sub(2) as usize, 0))
                .block(panel(lang.pick("First start", "第一次启动"))),
            info,
        );
        f.render_widget(
            Gauge::default()
                .block(panel(lang.pick("Written so far (estimate)", "已写入（估计）")))
                .gauge_style(Style::default().fg(ACCENT))
                .ratio(share)
                .label(format!("{:.0}%   {} / {}", share * 100.0, format_bytes(done), format_bytes(whole))),
            gauge,
        );
        return;
    }
    let mut lines = vec![Line::default()];
    let mut say = |s: String| lines.push(Line::from(format!(" {s}")));
    if app.starting.service_active {
        say(lang.pick("The service is running, but does not answer yet.", "服务在运行，但还没有应答。").into());
        say(lang.pick(
            "After a start this can take a few minutes. What it is doing: journalctl -u bsb-mesh -f",
            "刚启动时可能要几分钟。想看它在做什么：journalctl -u bsb-mesh -f",
        ).into());
    } else if app.config_path.is_none() && app.url_override.is_none() {
        say(lang.pick("There is no node on this machine yet.", "这台机器上还没有节点。").into());
        let key = Page::Settings.number();
        say(match lang {
            Locale::En => format!("Press {key} to set one up."),
            Locale::ZhCn => format!("按 {key} 去部署一个。"),
        });
    } else {
        say(lang.pick("The node does not answer.", "节点没有应答。").into());
        let key = Page::Settings.number();
        say(if app.wizard.is_service && app.url_override.is_none() {
            match lang {
                Locale::En => format!("Press {key} to start the service."),
                Locale::ZhCn => format!("按 {key} 可以启动服务。"),
            }
        } else {
            let config = app.config_path.as_ref().map_or("config.toml".into(), |p| p.display().to_string());
            match lang {
                Locale::En => format!("Is it started? bsb-mesh serve --config {config}"),
                Locale::ZhCn => format!("它启动了吗？ bsb-mesh serve --config {config}"),
            }
        });
    }
    lines.push(Line::default());
    lines.push(field(lang.pick("Address", "地址"), 8, app.target.base_url.clone()));
    if let Some(e) = &app.last_error {
        lines.push(field(lang.pick("Answer", "原因"), 8, clean(e)));
    }
    if let Some(e) = &app.config_error {
        lines.push(field(lang.pick("Config", "配置"), 8, colored(clean(e), WARN)));
        lines.push(field("", 8, lang.pick("Start again with sudo to read it.", "用 sudo 重新启动本界面就能读到。")));
    }
    let lines = flow_all(lines, area.width.saturating_sub(2), 1);
    f.render_widget(Paragraph::new(lines).block(panel(lang.pick("No answer", "没有应答"))), area);
}

fn draw_monitor(f: &mut Frame, area: Rect, app: &App) {
    let (monitor, history) = match app.frozen.as_deref() {
        Some((m, h)) => (m.as_ref(), h),
        None => (app.monitor.as_ref(), &app.history),
    };
    let Some(m) = monitor else { return };
    if app.full_curve {
        return draw_curve(f, area, app, m, history);
    }
    // The curve takes what the others do not need, up to half of the page.
    let middle = if area.height >= 30 { 8 } else { 6 };
    let curve_rows = (area.height / 2).max(7).min(area.height.saturating_sub(middle));
    let [a, b, c] = Layout::vertical([
        Constraint::Length(curve_rows),
        Constraint::Length(middle),
        Constraint::Min(0),
    ])
    .areas(area);
    let [speed, machine] =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(b);
    draw_curve(f, a, app, m, history);
    draw_speed(f, speed, history, app.lang);
    draw_machine(f, machine, app, m);
    draw_events(f, c, app, m);
}

/// The last hour from the node's own minutes, stretched over `columns` dots.
fn hour(m: &Value, columns: usize) -> Vec<Option<Dot>> {
    let minutes = minutes(m);
    (0..columns).filter_map(|i| minutes.get(i * minutes.len() / columns).copied()).collect()
}

fn per_second(v: f32) -> String {
    if v < 99.95 { format!("{v:.1}") } else { format!("{v:.0}") }
}

fn draw_curve(f: &mut Frame, area: Rect, app: &App, m: &Value, history: &History) {
    let lang = app.lang;
    let scale_width = 5;
    let columns = (area.width.saturating_sub(3 + scale_width) as usize) * 2;
    let dots = if app.last_hour { hour(m, columns) } else { smooth(&history.newest(columns)) };
    let max = dots.iter().flatten().map(|d| d.value).fold(0.0, f32::max);
    let top = scale_top(max);

    let now = history.rate_now().map_or("–".into(), per_second);
    let numbers = Line::from(vec![
        Span::styled(format!(" {} ", lang.pick("now", "现在")), soft()),
        Span::styled(now, title_style()),
        Span::styled(format!("   {} ", lang.pick("highest", "最高")), soft()),
        Span::styled(format!("{} ", per_second(max)), title_style()),
    ])
    .right_aligned();
    let from = if app.last_hour {
        lang.pick("1 hour ago", "1 小时前").to_string()
    } else {
        let t = span_words(columns as u64, lang);
        match lang {
            Locale::En => format!("{t} ago"),
            Locale::ZhCn => format!("{t}前"),
        }
    };
    let mut block = panel(lang.pick("Requests per second", "每秒请求"))
        .title_top(numbers)
        .title_bottom(Line::from(Span::styled(format!(" {from} "), soft())))
        .title_bottom(Line::from(Span::styled(lang.pick(" now ", " 现在 "), soft())).right_aligned());
    let limited: u32 = match app.last_hour {
        true => m["traffic"]["minute_series"].as_array().into_iter().flatten().map(|p| num(&p["rate_limited_429"]) as u32).sum(),
        false => dots.iter().flatten().map(|d| d.limited).sum(),
    };
    let failed: u32 = dots.iter().flatten().map(|d| d.failed).sum();
    let mut trouble = Vec::new();
    if failed > 0 {
        trouble.push(colored(format!(" ■ {} {failed} ", lang.pick("failed", "出错")), BAD));
    }
    if limited > 0 {
        trouble.push(colored(format!(" ■ {} {limited} ", lang.pick("rate limited", "限流")), WARN));
    }
    if !trouble.is_empty() {
        block = block.title_bottom(Line::from(trouble).centered());
    }
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.height == 0 || inner.width <= scale_width {
        return;
    }
    let scale = |row: u16, v: f32| {
        let s = if v >= 10.0 || v.fract() == 0.0 { format!("{v:.0}") } else { format!("{v:.1}") };
        (Rect { y: inner.y + row, height: 1, width: scale_width - 1, ..inner }, s)
    };
    let mut labels = vec![scale(0, top), scale(inner.height - 1, 0.0)];
    if inner.height >= 9 {
        labels.push(scale(inner.height / 2, top / 2.0));
    }
    for (place, s) in labels {
        f.render_widget(Line::from(Span::styled(s, soft())).right_aligned(), place);
    }
    let plot = Rect { x: inner.x + scale_width, width: inner.width - scale_width, ..inner };
    curve(f.buffer_mut(), plot, &dots, top);
    if dots.iter().flatten().next().is_none() {
        let wait = lang.pick("collecting…", "正在收集…");
        f.render_widget(Line::from(Span::styled(wait, soft())).centered(), Rect { y: plot.y + plot.height / 2, height: 1, ..plot });
    }
}

fn duration_word(ms: u64, lang: Locale) -> String {
    match (ms < 1000, lang) {
        (true, Locale::En) => format!("{ms} ms"),
        (true, Locale::ZhCn) => format!("{ms} 毫秒"),
        (false, Locale::En) => format!("{} s", ms / 1000),
        (false, Locale::ZhCn) => format!("{} 秒", ms / 1000),
    }
}

/// How many answers were how fast, over the last minutes.
fn draw_speed(f: &mut Frame, area: Rect, history: &History, lang: Locale) {
    let speeds = history.speeds();
    let title = lang.pick("Answer times", "响应时间");
    let window = lang.pick(" last 5 minutes ", " 最近 5 分钟 ");
    let mut block =
        panel(title).title_bottom(Line::from(Span::styled(window, soft())).right_aligned());
    let Some(groups) = speeds else {
        let wait = lang.pick("  no visitor yet", "  还没有访客");
        f.render_widget(Paragraph::new(Span::styled(wait, soft())).block(block), area);
        return;
    };
    let (word, color) = match bound_of_99(&groups) {
        Some(b) => (
            match lang {
                Locale::En => format!(" 99% in {} ", duration_word(b, lang)),
                Locale::ZhCn => format!(" 99% 在 {}内 ", duration_word(b, lang)),
            },
            if b <= 250 { Color::Reset } else { WARN },
        ),
        None => (lang.pick(" 1% over 5 s ", " 1% 超过 5 秒 ").into(), BAD),
    };
    if width(&word) + width(title) + 6 <= area.width as usize {
        block = block.title_top(Line::from(Span::styled(word, title_style().fg(color))).right_aligned());
    }
    let inner = block.inner(area);
    // Upper ends of the groups shown: fewer rows join neighbours.
    let ends: &[usize] = if inner.height >= 6 { &[1, 2, 3, 4, 5, 7] } else { &[2, 3, 5, 7] };
    let all = groups.iter().sum::<u64>() as f64;
    let mut from = 0;
    let mut lines = Vec::new();
    for &end in ends {
        let n: u64 = groups[from..=end].iter().sum();
        let name = match BOUNDS_MS.get(end) {
            Some(b) => format!("≤ {}", duration_word(*b, lang)),
            None => match lang {
                Locale::En => format!("> {}", duration_word(BOUNDS_MS[from - 1], lang)),
                Locale::ZhCn => format!("> {}", duration_word(BOUNDS_MS[from - 1], lang)),
            },
        };
        let color = match end {
            0..=4 => RAMP[2],
            5 => WARN,
            _ => BAD,
        };
        let share = n as f64 / all;
        let percent = match share * 100.0 {
            p if n > 0 && p < 0.1 => "<0.1%".into(),
            p if p < 10.0 && n > 0 => format!("{p:.1}%"),
            p => format!("{p:.0}%"),
        };
        let room = (inner.width as usize).saturating_sub(12 + 8);
        let mut spans = vec![Span::styled(format!(" {}", pad(&name, 11)), soft())];
        spans.extend(bar(room, share, color));
        spans.push(Span::raw(format!(" {percent:>6}")));
        lines.push(Line::from(spans));
        from = end + 1;
    }
    f.render_widget(Paragraph::new(lines).block(block), area);
}

/// Memory, load, cache and disk.
fn draw_machine(f: &mut Frame, area: Rect, app: &App, m: &Value) {
    let lang = app.lang;
    let block = panel(lang.pick("This machine", "资源"));
    let inner = block.inner(area);
    let (res, host) = (&m["resources"], &app.host);
    let share = |part: u64, whole: Option<u64>| whole.filter(|w| *w > 0).map(|w| part as f64 / w as f64);
    let judged = |s: Option<f64>| match s {
        Some(s) if s >= 0.95 => BAD,
        Some(s) if s >= 0.85 => WARN,
        _ => RAMP[2],
    };
    let of = |whole: Option<u64>| whole.map_or(String::new(), |w| format!(" / {}", size(w)));

    let rss = num(&res["rss_bytes"]);
    let memory = share(rss, host.ram_total);
    let used = host.disk_total.zip(host.disk_free).map(|(all, free)| all.saturating_sub(free));
    let disk = used.and_then(|u| share(u, host.disk_total));
    let hit = m["cache"]["hit_rate_pct"].as_f64().unwrap_or(0.0);
    let asked = num(&m["cache"]["hits"]) + num(&m["cache"]["misses"]);
    let load = host.load.map(|l| l / host.cores.max(1) as f64);
    let db = num(&res["db_file_bytes"]);

    let mut rows: Vec<(&str, Option<f64>, Color, String)> = vec![
        (lang.pick("Memory", "内存"), memory, judged(memory), format!("{}{}", size(rss), of(host.ram_total))),
        (
            lang.pick("Load", "负载"),
            load,
            judged(load.map(|l| l * 0.85)),
            host.load.map_or("–".into(), |l| format!("{l:.2} / {}", host.cores)),
        ),
        (
            lang.pick("Cache", "缓存"),
            (asked > 0).then_some(hit / 100.0),
            RAMP[2],
            if asked > 0 { format!("{} {hit:.0}%", lang.pick("hits", "命中")) } else { "–".into() },
        ),
        (
            lang.pick("Disk", "硬盘"),
            disk,
            judged(disk),
            match used {
                Some(u) => format!("{}{}", size(u), of(host.disk_total)),
                None => size(db),
            },
        ),
    ];
    if inner.height >= 6 {
        rows.push((lang.pick("Database", "数据库"), share(db, host.disk_total), RAMP[2], size(db)));
        let bytes = num(&m["traffic"]["total_bytes_out"]);
        rows.push((lang.pick("Sent", "已发出"), None, RAMP[2], size(bytes)));
    }
    let name_width = if inner.height >= 6 { 9 } else { 7 };
    let value_width = rows.iter().map(|r| width(&r.3)).max().unwrap_or(0);
    let room = (inner.width as usize).saturating_sub(name_width + value_width + 3);
    let lines: Vec<Line> = rows
        .into_iter()
        .map(|(name, share, color, value)| {
            let mut spans = vec![Span::styled(format!(" {}", pad(name, name_width)), soft())];
            match share {
                Some(s) => spans.extend(bar(room, s, color)),
                None => spans.push(Span::raw(" ".repeat(room))),
            }
            let gap = value_width - width(&value);
            spans.push(Span::raw(format!(" {}{value}", " ".repeat(gap))));
            Line::from(spans)
        })
        .collect();
    f.render_widget(Paragraph::new(lines).block(block), area);
}

fn kind_word(kind: &str, lang: Locale) -> &'static str {
    match kind {
        "segment.submit" => lang.pick("segment", "片段"),
        "segment.vote" => lang.pick("vote", "投票"),
        "segment.cid_migrate" => lang.pick("moved", "迁移"),
        "trust.attest" => lang.pick("decision", "裁定"),
        "council.propose" => lang.pick("motion", "决议"),
        "council.vote" => lang.pick("ballot", "表决"),
        "council.appoint" => lang.pick("appoint", "任命"),
        _ => lang.pick("other", "其他"),
    }
}

pub fn category_word(category: &str, lang: Locale) -> String {
    let (en, zh) = match category {
        "sponsor" => ("sponsor", "赞助"),
        "selfpromo" => ("self promo", "自我推广"),
        "exclusive_access" => ("early access", "抢先体验"),
        "interaction" => ("reminder", "互动提醒"),
        "intro" => ("intro", "开场"),
        "outro" => ("outro", "结尾"),
        "preview" => ("preview", "回顾"),
        "filler" => ("filler", "闲聊"),
        "music_offtopic" => ("no music", "非音乐"),
        "poi_highlight" => ("highlight", "精彩时刻"),
        "padding" => ("padding", "填充"),
        "jumpscare" => ("jumpscare", "惊吓"),
        "aigc_voiceover" => ("AI voice", "AI 配音"),
        "aigc_script" => ("AI script", "AI 文案"),
        "aigc_video" => ("AI video", "AI 视频"),
        "aigc_overall" => ("AI made", "AI 制作"),
        "chapter" => ("chapter", "章节"),
        "hook" => ("hook", "钩子"),
        other => return other.to_string(),
    };
    lang.pick(en, zh).into()
}

/// The newest signed events; a fresh one lights up and fades.
fn draw_events(f: &mut Frame, area: Rect, app: &App, m: &Value) {
    let lang = app.lang;
    let block = panel(lang.pick("Happening now", "正在发生"));
    let inner = block.inner(area);
    let now = num(&m["now_ms"]);
    let mut lines = Vec::new();
    let (chosen_at, fits) = (app.event_index(), inner.height as usize);
    let first = chosen_at.map_or(0, |at| first_shown(at, fits.max(1)));
    let events = m["recent_events"].as_array().into_iter().flatten();
    for (i, e) in events.enumerate().skip(first).take(fits) {
        let at = num(&e["received_at"]);
        let age = now.saturating_sub(at) / 1000;
        let (main, quiet) = match age {
            0..=3 => (bold().fg(RAMP[4]), Style::default().fg(RAMP[4])),
            4..=9 => (Style::default().fg(RAMP[3]), Style::default().fg(RAMP[2])),
            _ => (Style::default(), soft()),
        };
        let (main, quiet) = if chosen_at == Some(i) { (chosen(), chosen()) } else { (main, quiet) };
        app.spot_line(inner, lines.len(), List::Events, i);
        let kind = text(&e["kind"]);
        let note = app.segments.get(&text(&e["target_uuid"]));
        let (category, times) = match note {
            Some(n) => (category_word(&n.category, lang), video_range(&n.category, n.start, n.end, lang)),
            None => (String::new(), String::new()),
        };
        // Whatever is older than a day needs its age rather than a time of day.
        let when = if age < 86_400 { clock(at) } else { ago(at, now, lang) };
        let who = [&e["actor_name"], &e["author_name"], &e["via_node_name"]]
            .into_iter()
            .map(text)
            .find(|n| !n.is_empty())
            .unwrap_or_else(|| short_key(&text(&e["actor_id"])));
        let before = 1 + 10 + 9 + 14 + 14 + 18;
        lines.push(Line::from(vec![
            Span::styled(format!(" {}", pad(&when, 10)), quiet),
            Span::styled(pad(kind_word(&kind, lang), 9), main),
            Span::styled(pad(&text(&e["video_id"]), 14), main),
            Span::styled(pad(&category, 14), main),
            Span::styled(pad(&times, 18), main),
            Span::styled(pad(&who, (inner.width as usize).saturating_sub(before)), quiet),
        ]));
    }
    if lines.is_empty() {
        lines.push(Line::from(Span::styled(lang.pick(" quiet so far", " 还没有新动静"), soft())));
    }
    f.render_widget(Paragraph::new(lines).block(block), area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_hour_starts_where_the_node_started() {
        let minutes: Vec<Value> =
            (41..=100).map(|m| json!({"minute_epoch": m, "total_reqs": 120, "rate_limited_429": 0})).collect();
        let m = json!({"now_ms": 100 * 60_000 + 30_000, "uptime_secs": 10 * 60, "traffic": {"minute_series": minutes}});
        let dots = hour(&m, 120);
        assert_eq!(dots.len(), 120);
        // Nothing before the start, two per second after it, and the open minute counts its 30 s.
        assert!(dots[..98].iter().all(Option::is_none));
        assert!(dots[98..118].iter().all(|d| d.unwrap().value == 2.0));
        assert_eq!(dots[119].unwrap().value, 4.0);
        assert!(hour(&json!({}), 10).is_empty());
    }
}
