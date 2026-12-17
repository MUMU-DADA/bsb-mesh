//! Page 2: the peers, why one is not connected, and whether all hold the same data.

use super::detail::Kind;
use super::poll::Work;
use super::theme::*;
use super::{first_shown, moved, App, List, PeerCheck};
use crate::i18n::Locale;
use crate::statements::{AvatarBody, AVATAR_SIDE};
use crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use serde_json::Value;

impl App {
    pub(super) fn on_nodes_key(&mut self, code: KeyCode) {
        if code == KeyCode::Char('c') {
            let urls: Vec<String> = self.peers().iter().map(|p| text(&p["url"])).collect();
            if urls.is_empty() {
                return;
            }
            self.checks = urls.iter().map(|u| (u.clone(), PeerCheck::Asking)).collect();
            // (Our own numbers are asked for anew as well, so that both are of the same moment.)
            self.links.refresh.notify_one();
            self.do_work(Work::ComparePeers(urls));
            return;
        }
        if code == KeyCode::Enter {
            if let Some(p) = self.peers().get(self.peer_at) {
                let key = text(&p["node_pubkey"]);
                self.open_detail(Kind::Node, &key);
            }
            return;
        }
        self.peer_at = moved(self.peer_at, self.peers().len(), code);
        self.ask_about_peer();
    }
}

fn state_word(state: &str, lang: Locale) -> (&'static str, Color) {
    match state {
        "healthy" => (lang.pick("● connected", "● 正常"), GOOD),
        "degraded" => (lang.pick("● not reached", "● 连不上"), WARN),
        "quarantined" => (lang.pick("● set aside", "● 已隔离"), BAD),
        "network_mismatch" => (lang.pick("● other network", "● 网络不同"), BAD),
        _ => (lang.pick("○ not yet", "○ 还没联系"), SOFT),
    }
}

/// Why a peer is in the state it is in, in a sentence.
fn explanation(p: &Value, lang: Locale) -> String {
    let fails = num(&p["fail_count"]);
    match (p["state"].as_str().unwrap_or(""), lang) {
        ("healthy", _) => lang.pick("Both nodes exchange their data all the time.", "两边在持续互相同步。").into(),
        ("degraded", Locale::En) => {
            format!("The last {fails} attempts failed. This node keeps trying, with growing pauses.")
        }
        ("degraded", Locale::ZhCn) => {
            format!("最近 {fails} 次都没联系上。本节点会自动重试，间隔逐渐拉长。")
        }
        ("quarantined", Locale::En) => format!(
            "It sent records that break the rules (penalty {}). This node ignores it for a while and then tries again.",
            num(&p["bad_score"])
        ),
        ("quarantined", Locale::ZhCn) => format!(
            "它发来了不合规则的数据（扣分 {}），本节点暂时不理它，到时间会自动再试。",
            num(&p["bad_score"])
        ),
        ("network_mismatch", _) => lang
            .pick(
                "It belongs to another network or works with another definition, so nothing is exchanged.",
                "它属于另一个网络，或者网络定义不同，所以不会互相同步。",
            )
            .into(),
        _ => lang.pick("This node has not reached it yet.", "本节点还没有联系上过它。").into(),
    }
}

/// The sets of records two nodes should hold in common, and whether they do.
pub fn compare(own: &Value, peer: &Value, lang: Locale) -> Vec<(&'static str, bool)> {
    let mut out = Vec::new();
    let mut add = |name, a: &Value, b: &Value| {
        if a.is_string() && b.is_string() {
            out.push((name, a == b));
        }
    };
    let shared = |field: &Value, other: &Value| -> Option<bool> {
        let (a, b) = (field.as_object()?, other.as_object()?);
        let sites: Vec<&String> = a.keys().filter(|k| b.contains_key(*k)).collect();
        (!sites.is_empty()).then(|| sites.iter().all(|s| a[*s] == b[*s]))
    };
    // Nodes may host different sites: only what both have is compared.
    let events = shared(&own["reconcile"]["site_roots_xor"], &peer["reconcile"]["site_roots_xor"]);
    let stats = shared(
        &own["stats_federation"]["site_stats_roots"],
        &peer["stats_federation"]["site_stats_roots"],
    );
    let (a, b) = (&own["stats_federation"], &peer["stats_federation"]);
    add(lang.pick("council records", "治理记录"), &own["reconcile"]["global_root_xor"], &peer["reconcile"]["global_root_xor"]);
    add(lang.pick("nodes seen", "节点普查"), &a["nodes_root_hash"], &b["nodes_root_hash"]);
    add(lang.pick("names", "名字"), &a["profiles_root_hash"], &b["profiles_root_hash"]);
    if let Some(same) = stats {
        out.insert(0, (lang.pick("skip counts", "跳过统计"), same));
    }
    if let Some(same) = events {
        out.insert(0, (lang.pick("segments, votes", "片段和投票"), same));
    }
    out
}

fn check_word(app: &App, url: &str) -> (String, Color) {
    let lang = app.lang;
    match (app.checks.get(url), &app.network) {
        (Some(PeerCheck::Asking), _) => (lang.pick("asking…", "核对中…").into(), SOFT),
        (Some(PeerCheck::Failed(_)), _) => (lang.pick("no answer", "没有应答").into(), WARN),
        (Some(PeerCheck::Answered(peer)), Some(own)) => {
            let found = compare(own, peer, lang);
            let same = found.iter().filter(|f| f.1).count();
            match found.len() {
                0 => ("–".into(), SOFT),
                n if n == same => (lang.pick("same", "一致").into(), GOOD),
                n => (format!("{} {same}/{n}", lang.pick("same", "一致")), WARN),
            }
        }
        _ => ("–".into(), SOFT),
    }
}

pub fn draw(f: &mut Frame, area: Rect, app: &App) {
    // The list gets what it needs, as long as the details below keep their 12 rows.
    let above = (app.peers().len() as u16 + 3).min(area.height.saturating_sub(12).max(5)).min(area.height);
    let [list, rest] = Layout::vertical([Constraint::Length(above), Constraint::Min(0)]).areas(area);
    let [one, own] =
        Layout::horizontal([Constraint::Percentage(54), Constraint::Percentage(46)]).areas(rest);
    draw_list(f, list, app);
    draw_one(f, one, app);
    draw_own(f, own, app);
}

fn draw_list(f: &mut Frame, area: Rect, app: &App) {
    let lang = app.lang;
    let peers = app.peers();
    let block = panel(format!("{} ({})", lang.pick("Peers", "对等节点"), peers.len()));
    let inner = block.inner(area);
    if peers.is_empty() {
        let none = lang.pick(" This node knows no other node yet.", " 本节点还不认识别的节点。");
        f.render_widget(Paragraph::new(Span::styled(none, soft())).block(block), area);
        return;
    }
    let now = now_ms();
    // Columns: name, state, time of an answer, missing records, data, last contact, address.
    let widths = [18usize, 15, 9, 9, 11, 14];
    let row = |cells: [String; 6], url: String, styles: [Style; 7]| {
        let mut spans = vec![Span::raw(" ")];
        for ((cell, w), style) in cells.iter().zip(widths).zip(styles) {
            spans.push(Span::styled(format!("{} ", pad(cell, w - 1)), style));
        }
        let left = (inner.width as usize).saturating_sub(2 + widths.iter().sum::<usize>());
        spans.push(Span::styled(pad(&url, left), styles[6]));
        Line::from(spans)
    };
    let head = [
        lang.pick("Name", "名字"),
        lang.pick("State", "状态"),
        lang.pick("Delay", "延迟"),
        lang.pick("Behind", "落后"),
        lang.pick("Data", "数据"),
        lang.pick("Last contact", "上次联系"),
    ];
    let mut lines = vec![row(head.map(String::from), lang.pick("Address", "地址").into(), [soft(); 7])];
    let fits = (inner.height as usize).saturating_sub(1).max(1);
    let first = first_shown(app.peer_at, fits);
    for (i, p) in peers.iter().enumerate().skip(first).take(fits) {
        let url = text(&p["url"]);
        let address = url.split_once("://").map_or(url.as_str(), |u| u.1).to_string();
        let name = match text(&p["node_name"]) {
            n if n.is_empty() => address.clone(),
            n => n,
        };
        let (state, state_color) = state_word(p["state"].as_str().unwrap_or(""), lang);
        let (data, data_color) = check_word(app, &url);
        let behind = num(&p["lag_events"]);
        let cells = [
            name,
            state.into(),
            p["rtt_ms"].as_u64().map_or("–".into(), |ms| format!("{ms} ms")),
            if behind == 0 { "–".into() } else { behind.to_string() },
            data,
            ago(num(&p["last_ok_ms"]), now, lang),
        ];
        let plain = Style::default();
        let mut styles = [plain, plain.fg(state_color), plain, plain, plain.fg(data_color), plain, soft()];
        if behind > 0 {
            styles[3] = plain.fg(WARN);
        }
        if i == app.peer_at {
            styles = [chosen(); 7];
        }
        app.spot_line(inner, lines.len(), List::Peers, i);
        lines.push(row(cells, address, styles));
    }
    f.render_widget(Paragraph::new(lines).block(block), area);
}

fn draw_one(f: &mut Frame, area: Rect, app: &App) {
    let lang = app.lang;
    let Some(p) = app.peers().get(app.peer_at) else {
        f.render_widget(panel(lang.pick("Chosen node", "选中的节点")), area);
        return;
    };
    let key = text(&p["node_pubkey"]);
    let block = panel(match text(&p["node_name"]) {
        n if n.is_empty() => lang.pick("Chosen node", "选中的节点").into(),
        n => n,
    });
    let inner = block.inner(area);
    let intro = app.intros.get(&key);
    let mut lines = Vec::new();
    let w = 8;
    let (_, color) = state_word(p["state"].as_str().unwrap_or(""), lang);
    lines.push(Line::from(vec![Span::raw(" "), colored(explanation(p, lang), color)]));
    let anchors = app.network.as_ref().and_then(|n| n["trust"]["anchor_nodes"].as_array());
    let anchor = anchors.is_some_and(|a| a.iter().any(|a| text(&a["pubkey"]) == key));
    lines.push(field(
        lang.pick("Role", "身份"),
        w,
        if anchor { lang.pick("anchor node", "锚点节点") } else { lang.pick("community node", "社区节点") },
    ));
    lines.push(field(lang.pick("Address", "地址"), w, text(&p["url"])));
    lines.push(field(lang.pick("Key", "公钥"), w, short_key(&key)));
    if let Some(bio) = intro.map(|i| text(&i["bio"])).filter(|b| !b.is_empty()) {
        lines.push(field(lang.pick("Says", "简介"), w, bio));
    }
    match (app.checks.get(&text(&p["url"])), &app.network) {
        (Some(PeerCheck::Answered(peer)), Some(own)) => {
            for (name, same) in compare(own, peer, lang) {
                let (word, color) =
                    if same { (lang.pick("same", "一致"), GOOD) } else { (lang.pick("differs", "不同"), WARN) };
                lines.push(field(name, 16, colored(word, color)));
            }
            lines.push(Line::from(Span::styled(
                lang.pick(
                    " New records take a moment to arrive everywhere.",
                    " 刚产生的数据要一会儿才会传到，几秒的差别是正常的。",
                ),
                soft(),
            )));
        }
        (Some(PeerCheck::Failed(e)), _) => {
            lines.push(field(lang.pick("Data", "数据"), w, colored(e.clone(), WARN)));
        }
        (Some(PeerCheck::Asking), _) => lines.push(field(lang.pick("Data", "数据"), w, lang.pick("asking…", "核对中…"))),
        _ => lines.push(field(lang.pick("Data", "数据"), w, lang.pick("c compares it", "按 c 核对"))),
    }
    let picture = intro
        .and_then(|i| serde_json::from_value::<AvatarBody>(i["avatar"].clone()).ok())
        .and_then(|a| avatar(&a))
        .filter(|a| inner.width as usize >= AVATAR_SIDE + 34 && inner.height as usize >= a.len());
    f.render_widget(block, area);
    let side = if picture.is_some() { AVATAR_SIDE as u16 + 1 } else { 0 };
    let [words, right] = Layout::horizontal([Constraint::Min(0), Constraint::Length(side)]).areas(inner);
    f.render_widget(Paragraph::new(flow_all(lines, words.width, 1)), words);
    if let Some(picture) = picture {
        f.render_widget(Paragraph::new(picture), right);
    }
}

fn draw_own(f: &mut Frame, area: Rect, app: &App) {
    let lang = app.lang;
    let block = panel(lang.pick("This node", "本节点"));
    let Some(n) = &app.network else {
        f.render_widget(block, area);
        return;
    };
    let (me, data, stats, trust) = (&n["self_node"], &n["data"], &n["stats_federation"], &n["trust"]);
    let sites: Vec<String> = me["enabled_services"].as_array().into_iter().flatten().map(text).collect();
    let w = 8;
    let role = if app.is_anchor() {
        lang.pick("anchor node", "锚点节点")
    } else {
        lang.pick("community node", "社区节点")
    };
    let mut lines = vec![
        field(lang.pick("Role", "身份"), w, role),
        field(lang.pick("Key", "公钥"), w, short_key(&app.own_key())),
        field(lang.pick("Sites", "站点"), w, sites.join(lang.pick(", ", "、"))),
        field(
            lang.pick("Segments", "片段"),
            w,
            thousands(num(&data["genesis_segments"]) + num(&data["federated_segments"])),
        ),
        field(lang.pick("Videos", "视频"), w, thousands(num(&data["unique_videos"]))),
        field(lang.pick("Records", "签名记录"), w, thousands(num(&me["total_events"]))),
        field(
            lang.pick("Skipped", "全网跳过"),
            w,
            format!(
                "{}{}",
                thousands(num(&stats["total_skips"])),
                match lang {
                    Locale::En => format!(", {} saved", time_saved(num(&stats["total_saved_ms"]), lang)),
                    Locale::ZhCn => format!(" 次，省下 {}", time_saved(num(&stats["total_saved_ms"]), lang)),
                }
            ),
        ),
        field(
            lang.pick("Network", "全网节点"),
            w,
            match lang {
                Locale::En => format!("{} active today", num(&stats["today_active_nodes"])),
                Locale::ZhCn => format!("今天在线 {} 个", num(&stats["today_active_nodes"])),
            },
        ),
        field(lang.pick("Rules", "规则版本"), w, format!("v{}", num(&trust["rules_version"]))),
    ];
    if let Some(p) = trust["promotion_notice"]["message"].as_str() {
        lines.insert(0, Line::from(colored(format!(" {}", clean(p)), WARN)));
    }
    let lines = flow_all(lines, block.inner(area).width, 1);
    f.render_widget(Paragraph::new(lines).block(block), area);
}

/// Nearest entry in the fixed 256-colour table.
fn color_256(r: u8, g: u8, b: u8) -> Color {
    const STEPS: [u8; 6] = [0, 95, 135, 175, 215, 255];
    let step = |v: u8| (0..6).min_by_key(|i| STEPS[*i as usize].abs_diff(v)).unwrap_or(0);
    let off = |x: u8, y: u8| (x as i32 - y as i32).pow(2);
    let (i, j, k) = (step(r), step(g), step(b));
    let cube = off(r, STEPS[i as usize]) + off(g, STEPS[j as usize]) + off(b, STEPS[k as usize]);
    let mean = ((r as u16 + g as u16 + b as u16) / 3) as u8;
    let shade = (mean.saturating_sub(3) / 10).min(23);
    let grey = 8 + 10 * shade;
    if off(r, grey) + off(g, grey) + off(b, grey) < cube {
        Color::Indexed(232 + shade)
    } else {
        Color::Indexed(16 + 36 * i + 6 * j + k)
    }
}

/// The nearest of the 256 fixed colours, or the exact one where the terminal says it can.
fn color_of(r: u8, g: u8, b: u8) -> Color {
    let exact = std::env::var("COLORTERM").is_ok_and(|v| matches!(v.as_str(), "truecolor" | "24bit"));
    if exact {
        Color::Rgb(r, g, b)
    } else {
        color_256(r, g, b)
    }
}

/// A picture as text: every character holds two pixels, one above the other.
pub fn avatar(a: &AvatarBody) -> Option<Vec<Line<'static>>> {
    let pixels = a.indices()?;
    let palette: Vec<Color> = a
        .palette
        .as_bytes()
        .chunks(3)
        .map(|c| {
            let v = |b: u8| (b as char).to_digit(16).unwrap_or(0) as u8 * 17;
            color_of(v(c[0]), v(c[1]), v(c[2]))
        })
        .collect();
    let at = |x: usize, y: usize| palette[pixels[y * AVATAR_SIDE + x] as usize];
    Some(
        (0..AVATAR_SIDE / 2)
            .map(|row| {
                let spans = (0..AVATAR_SIDE).map(|x| {
                    Span::styled("▀", Style::default().fg(at(x, row * 2)).bg(at(x, row * 2 + 1)))
                });
                Line::from(spans.collect::<Vec<_>>())
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_sites_both_nodes_host_are_compared() {
        let node = |yt: Option<&str>, names: &str| {
            let mut sites = json!({"Bilibili": "aa"});
            if let Some(v) = yt {
                sites["YouTube"] = json!(v);
            }
            json!({
                "reconcile": {"site_roots_xor": sites, "global_root_xor": "g"},
                "stats_federation": {"site_stats_roots": {"Bilibili": "s"}, "nodes_root_hash": "n", "profiles_root_hash": names}
            })
        };
        let zh = Locale::ZhCn;
        assert!(compare(&node(Some("yy"), "p"), &node(None, "p"), zh).iter().all(|c| c.1));
        let found = compare(&node(Some("yy"), "p"), &node(Some("zz"), "q"), zh);
        let differ: Vec<_> = found.iter().filter(|c| !c.1).map(|c| c.0).collect();
        assert_eq!((found.len(), differ), (5, vec!["片段和投票", "名字"]));
        // An older node without these fields is no difference.
        assert!(compare(&node(None, "p"), &json!({}), zh).is_empty());
    }

    #[test]
    fn pictures_have_sixteen_rows_and_bad_ones_none() {
        use crate::crypto::base64url_encode;
        let a = AvatarBody { palette: "f00".repeat(16), pixels: base64url_encode(&[0u8; 512]) };
        let drawn = avatar(&a).unwrap();
        assert_eq!((drawn.len(), drawn[0].width()), (16, 32));
        assert!(avatar(&AvatarBody::none()).is_none());
        assert_eq!(color_256(255, 0, 0), Color::Indexed(196));
        assert_eq!(color_256(128, 128, 128), Color::Indexed(244));
    }
}
