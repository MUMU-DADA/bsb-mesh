//! Page 3: the anchor nodes, their resolutions, and this node's ballot.

use super::detail::Kind;
use super::modal::{Modal, Pick};
use super::poll::{Action, Work};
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

/// A kind of statement in `/api/node/list-impact` (`moderation::list_impact`).
fn impact_word(kind: &str, lang: Locale) -> &str {
    match kind {
        "banned keys" => lang.pick("banned keys", "封禁的密钥"),
        "banned legacy users" => lang.pick("banned old users", "封禁的老用户"),
        "hidden segments" => lang.pick("hidden segments", "隐藏的片段"),
        "locked categories" => lang.pick("locked categories", "锁定的分类"),
        "regular keys" => lang.pick("regular contributors", "老用户身份"),
        "keys of units (bridges, bots)" => lang.pick("keys of units (bridges, bots)", "单元的密钥（桥、机器人）"),
        other => other,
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
            KeyCode::Char(c @ ('p' | 'u' | 'x' | 'e' | 'i')) => return self.on_council_act(c),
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

    /// Propose (`p`), move to a newer rule set (`u`), step down (`x`), write out (`e`) or take in
    /// (`i`) this node's chain file. What needs the anchor list is checked again when it is signed.
    fn on_council_act(&mut self, key: char) {
        let lang = self.lang;
        let Some(_) = self.config_path else {
            let body = lang.pick(
                "This is done with this node's key, which is found through its config file.",
                "这要用本节点的密钥，得先知道配置文件在哪。",
            );
            return self.modal = Modal::error(lang.pick("No config file", "没有配置文件"), body);
        };
        let input = |title: &str, hint: &str, max_chars: usize, buffer: String, ask: Ask| Modal::Input {
            title: title.into(),
            hint: hint.into(),
            max_chars,
            buffer,
            ask,
        };
        if matches!(key, 'p' | 'u' | 'x') && !self.is_anchor() {
            self.banner = Some(lang.pick("Only anchor nodes do this.", "只有锚点节点能这样做。").into());
            return;
        }
        self.modal = match key {
            'p' => input(
                lang.pick("New resolution: anchor nodes to add", "发起决议：要加入的锚点"),
                lang.pick(
                    "Node keys (64 hex characters), several separated by commas. Empty if none is added.",
                    "节点公钥（64 位十六进制），多个用逗号隔开。不加入就留空。",
                ),
                700,
                String::new(),
                Ask::ProposeAdd,
            ),
            'u' => {
                let now = self.council.as_ref().map_or(0, |c| num(&c["active_rules_version"])) as u32;
                let max = crate::network::MAX_SUPPORTED_RULES_VERSION;
                if now == 0 || max <= now {
                    let why = match lang {
                        Locale::En => format!("Rule set {now} is in force; this program knows none newer."),
                        Locale::ZhCn => format!("现在生效的是第 {now} 套规则，这个程序不认识更新的。"),
                    };
                    self.banner = Some(why);
                    return;
                }
                let title = match lang {
                    Locale::En => format!("Move the network to rule set {max}: why"),
                    Locale::ZhCn => format!("提议全网改用第 {max} 套规则：理由"),
                };
                input(&title, lang.pick("Everyone can read it.", "所有人都能看到。"), 160, String::new(), Ask::RulesReason { to: max })
            }
            'x' => {
                if anchors(self).len() <= 1 {
                    self.banner = Some(
                        lang.pick(
                            "The last anchor node cannot step down: propose a new one and remove this one instead.",
                            "最后一个锚点不能退出：请发起决议，加入新锚点并移出本节点。",
                        )
                        .into(),
                    );
                    return;
                }
                input(
                    lang.pick("Step down as an anchor node: why", "退出锚点：理由"),
                    lang.pick("Everyone can read it. May stay empty.", "所有人都能看到，可以留空。"),
                    160,
                    String::new(),
                    Ask::ResignReason,
                )
            }
            'e' => input(
                lang.pick("Write this node's chain file out", "导出本节点的名单链档案"),
                lang.pick(
                    "The decided steps of the anchor list, to keep or to give to a new node (`i` takes it in).",
                    "锚点名单每一步定案的记录，可以留作备份，或交给新节点（按 i 导入）。",
                ),
                200,
                super::guard::dated_file("bsb-mesh-council", "json"),
                Ask::ChainExport,
            ),
            _ => input(
                lang.pick("Take in a chain file", "导入名单链档案"),
                lang.pick(
                    "A file written by `e` (or `bsb-mesh council export`). Every step is checked against this network's rules.",
                    "按 e（或命令 bsb-mesh council export）导出的文件。每一步都会按本网络的规则核对。",
                ),
                200,
                String::new(),
                Ask::ChainImport,
            ),
        };
    }

    /// Node keys as typed: separated by commas or spaces.
    fn typed_keys(&mut self, value: &str) -> Option<Vec<String>> {
        let raws: Vec<String> =
            value.split(|c: char| c == ',' || c == '，' || c.is_whitespace()).filter(|k| !k.is_empty()).map(String::from).collect();
        match crate::council_client::parse_node_keys(&raws) {
            Ok(keys) => Some(keys),
            Err(e) => {
                self.modal = Modal::error(self.lang.pick("Not a node key", "不是节点公钥"), &e.to_string());
                None
            }
        }
    }

    pub(super) fn on_propose_add(&mut self, value: String) {
        let lang = self.lang;
        let Some(add) = self.typed_keys(&value) else { return };
        let list = anchors(self);
        if let Some(k) = add.iter().find(|k| list.contains(k)) {
            let body = format!("{}{}", short_key(k), lang.pick(" is an anchor node already.", " 已经是锚点了。"));
            return self.modal = Modal::error(lang.pick("Already an anchor node", "已经是锚点"), &body);
        }
        self.modal = Modal::Input {
            title: lang.pick("New resolution: anchor nodes to remove", "发起决议：要移出的锚点").into(),
            hint: lang.pick("Node keys, several separated by commas. Empty if none is removed.", "节点公钥，多个用逗号隔开。不移出就留空。").into(),
            max_chars: 700,
            buffer: String::new(),
            ask: Ask::ProposeRemove { add },
        };
    }

    pub(super) fn on_propose_remove(&mut self, add: Vec<String>, value: String) {
        let lang = self.lang;
        let Some(remove) = self.typed_keys(&value) else { return };
        let list = anchors(self);
        if let Some(k) = remove.iter().find(|k| !list.contains(k)) {
            let body = format!("{}{}", short_key(k), lang.pick(" is no anchor node.", " 不是锚点。"));
            return self.modal = Modal::error(lang.pick("Not an anchor node", "不是锚点"), &body);
        }
        if add.is_empty() && remove.is_empty() {
            let body = lang.pick("Nothing would change.", "什么都没变。");
            return self.modal = Modal::error(lang.pick("No change", "没有变动"), body);
        }
        if add.iter().any(|k| remove.contains(k)) {
            let body = lang.pick("The same key cannot be added and removed.", "同一个公钥不能既加入又移出。");
            return self.modal = Modal::error(lang.pick("Both ways", "前后矛盾"), body);
        }
        self.modal = Modal::Input {
            title: lang.pick("New resolution: why", "发起决议：理由").into(),
            hint: lang.pick("Everyone can read it.", "所有人都能看到。").into(),
            // (At most 512 bytes are allowed, and a Chinese character takes three.)
            max_chars: 160,
            buffer: String::new(),
            ask: Ask::ProposeReason { add, remove },
        };
    }

    pub(super) fn on_propose_reason(&mut self, add: Vec<String>, remove: Vec<String>, reason: String) {
        self.modal = Modal::Working(self.lang.pick("Working out what it would change…", "正在计算这个变动的影响…").into());
        self.do_work(Work::ListImpact { add, remove, reason });
    }

    /// The node said what the change of the anchor list would change: confirm it.
    pub(super) fn on_list_impact(&mut self, add: Vec<String>, remove: Vec<String>, reason: String, answer: Result<Value, String>) {
        let lang = self.lang;
        let Some(config) = self.config_path.clone() else { return };
        let impact = match answer {
            Ok(v) => v["impact"].clone(),
            Err(e) => return self.modal = Modal::error(lang.pick("Not possible", "不能这样改"), &e),
        };
        let mut lines = Vec::new();
        for (sign, keys) in [("+", &add), ("−", &remove)] {
            for k in keys {
                lines.push(format!("{sign} {}  {}", name_of(self, k), short_key(k)));
            }
        }
        lines.push(match lang {
            Locale::En => format!(
                "\nAnchor nodes: {} → {}; for a statement to count: {} → {} of them",
                num(&impact["anchors_now"]),
                num(&impact["anchors_then"]),
                num(&impact["needed_now"]),
                num(&impact["needed_then"])
            ),
            Locale::ZhCn => format!(
                "\n锚点：{} → {} 个；一条裁定要几个锚点签才算数：{} → {}",
                num(&impact["anchors_now"]),
                num(&impact["anchors_then"]),
                num(&impact["needed_now"]),
                num(&impact["needed_then"])
            ),
        });
        let changed: Vec<&Value> = impact["kinds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|k| num(&k["lost"]) + num(&k["gained"]) > 0)
            .collect();
        if changed.is_empty() {
            lines.push(lang.pick("What counts stays the same.", "生效的裁定都不受影响。").into());
        } else {
            lines.push(lang.pick("What counts would change:", "会受影响的裁定：").into());
        }
        for k in changed {
            let kind = text(&k["kind"]);
            let what = impact_word(&kind, lang);
            lines.push(match lang {
                Locale::En => format!("  {what}: {} stop counting, {} start", num(&k["lost"]), num(&k["gained"])),
                Locale::ZhCn => format!("  {what}：{} 条不再算数，{} 条开始算数", num(&k["lost"]), num(&k["gained"])),
            });
        }
        if !reason.is_empty() {
            lines.push(format!("\n{}{reason}", lang.pick("Why: ", "理由：")));
        }
        let days = self.council.as_ref().map_or(0, |c| num(&c["default_voting_secs"]));
        lines.push(match lang {
            Locale::En => format!(
                "\nThe other anchor nodes have {} to vote; this node counts as one approval. It is signed with this node's key and sent to the whole network.",
                span_words(days, lang)
            ),
            Locale::ZhCn => format!(
                "\n其他锚点有 {} 投票，本节点算 1 票赞成。会用本节点的密钥签名，发给全网。",
                span_words(days, lang)
            ),
        });
        let action = Action::Propose { config, add, remove, rules_to: None, reason };
        self.confirm(lang.pick("Propose this?", "发起这个决议？"), lines.join("\n"), action);
    }

    pub(super) fn confirm_rules(&mut self, to: u32, reason: String) {
        let lang = self.lang;
        let Some(config) = self.config_path.clone() else { return };
        let now = self.council.as_ref().map_or(0, |c| num(&c["active_rules_version"]));
        let mut body = match lang {
            Locale::En => format!(
                "The whole network moves from rule set {now} to rule set {to} once the resolution passes and its notice period is over.\n\nEvery anchor node has to run a program that knows rule set {to}: one that does not refuses writes from then on. Check the versions of all anchor nodes (page 3) first."
            ),
            Locale::ZhCn => format!(
                "决议通过、公示期结束后，全网从第 {now} 套规则改用第 {to} 套。\n\n所有锚点的程序都要支持第 {to} 套：不支持的节点从那时起会拒绝写入。发起前先在第 3 页核对各锚点的版本。"
            ),
        };
        if !reason.is_empty() {
            body += &format!("\n\n{}{reason}", lang.pick("Why: ", "理由："));
        }
        let action = Action::Propose { config, add: Vec::new(), remove: Vec::new(), rules_to: Some(to), reason };
        self.confirm(lang.pick("Propose the new rule set?", "提议改用新规则？"), body, action);
    }

    pub(super) fn confirm_resign(&mut self, reason: String) {
        let lang = self.lang;
        let Some(config) = self.config_path.clone() else { return };
        let n = anchors(self).len();
        let notice = self.council.as_ref().map_or(0, |c| num(&c["notice_secs"]));
        let mut body = match lang {
            Locale::En => format!(
                "This node stops being an anchor node: {n} → {} anchor nodes. No vote is needed; it takes effect when the notice period of {} is over, and can be taken back until then (vote against it on this page).\n\nAfterwards the statements this node signed stop counting, and the skip counts and census it reported are dropped.",
                n - 1,
                span_words(notice, lang)
            ),
            Locale::ZhCn => format!(
                "本节点不再做锚点：锚点 {n} → {} 个。不需要别人投票，公示期 {} 结束后生效，在那之前可以撤回（在这一页对它投反对票）。\n\n生效后，本节点以前签的管理声明不再算数，以前上报的跳过统计和节点普查汇总也会被清掉。",
                n - 1,
                span_words(notice, lang)
            ),
        };
        if !reason.is_empty() {
            body += &format!("\n\n{}{reason}", lang.pick("Why: ", "理由："));
        }
        self.confirm(lang.pick("Step down?", "确定退出锚点？"), body, Action::Resign { config, reason });
    }

    pub(super) fn on_chain_file(&mut self, import: bool, value: String) {
        let lang = self.lang;
        let Some(config) = self.config_path.clone() else { return };
        if value.is_empty() {
            return;
        }
        let path = std::path::PathBuf::from(&value);
        if import {
            let body = match lang {
                Locale::En => format!("Take in {value}? Every step in it is checked against this network's rules; one that does not fit is refused."),
                Locale::ZhCn => format!("导入 {value}？里面的每一步都会按本网络的规则核对，对不上的会被拒绝。"),
            };
            self.confirm(lang.pick("Take it in?", "导入？"), body, Action::ImportChain { config, path });
        } else if path.exists() && !self.demo {
            let body = format!("{value}\n\n{}", lang.pick("This file is there already. Write over it?", "这个文件已经有了，覆盖它？"));
            self.confirm(lang.pick("Write over it?", "覆盖？"), body, Action::ExportChain { config, path });
        } else {
            self.act(Action::ExportChain { config, path });
        }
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
