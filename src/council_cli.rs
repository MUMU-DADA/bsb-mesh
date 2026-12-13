//! The `bsb-mesh council` commands (rule set 8, docs/ANCHORS.md section 3):
//! independent council resolutions (`council.propose`), unilateral self-resignation (`resign`),
//! per-resolution ballots (`council.vote`), full resolution audit inspection (`list`, `show`,
//! `stats`), and chain maintenance (`adopt`, `establish`, `export`, `import`).

use anyhow::{anyhow, bail, Context, Result};
use bsb_mesh::config::Config;
use bsb_mesh::council::{
    self, short, Agreement, Alarm, AnchorGovernanceStats, ChainState, ChainStore, CouncilRules,
    GovernanceTotals, MemberBallotStatus, PeerReport, ResolutionStatus, ResolutionView,
    VoterBallotInfo,
};
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db;
use bsb_mesh::federation::FedIngestResponse;
use bsb_mesh::i18n::{active_locale, Locale};
use bsb_mesh::network::NetworkParams;
use bsb_mesh::protocol::{
    self, now_unix_ms, CouncilProposePayload, CouncilVoteChoice, CouncilVotePayload, EventKind,
    EventOrigin, SignedEvent,
};
use bsb_mesh::trust::MembershipRules;
use clap::{Args, Subcommand, ValueEnum};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliVoteChoice {
    Approve,
    Reject,
    Abstain,
}

impl From<CliVoteChoice> for CouncilVoteChoice {
    fn from(v: CliVoteChoice) -> Self {
        match v {
            CliVoteChoice::Approve => CouncilVoteChoice::Approve,
            CliVoteChoice::Reject => CouncilVoteChoice::Reject,
            CliVoteChoice::Abstain => CouncilVoteChoice::Abstain,
        }
    }
}

#[derive(Subcommand)]
pub enum CouncilCommand {
    /// Show current anchor list, open/notice resolutions, recent history, alarms, and pinned-peer agreement
    Status {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        #[arg(short, long)]
        url: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Create an independent council resolution (`council.propose`) to add/remove anchor nodes
    Propose {
        #[command(flatten)]
        at: SignArgs,
        /// Node key ids to add, comma-separated
        #[arg(long, value_delimiter = ',')]
        add: Vec<String>,
        /// Node key ids to remove, comma-separated
        #[arg(long, value_delimiter = ',')]
        remove: Vec<String>,
        /// Optional in-network rules version upgrade (`> current active_rules_version`, preserves `network_id`)
        #[arg(long)]
        upgrade_rules_to: Option<u32>,
        /// Human-readable motivation / summary (max 512 bytes)
        #[arg(long, default_value = "")]
        reason: String,
        /// Custom voting window in days (default: 7 days; mainnet bounds: 3..=30 days)
        #[arg(long, conflicts_with_all = ["voting_hours", "voting_secs"])]
        voting_days: Option<u64>,
        /// Custom voting window in hours
        #[arg(long, conflicts_with_all = ["voting_days", "voting_secs"])]
        voting_hours: Option<u64>,
        /// Custom voting window in seconds
        #[arg(long, conflicts_with_all = ["voting_days", "voting_hours"])]
        voting_secs: Option<u64>,
    },
    /// Unilaterally step down as an anchor node (enters notice period immediately; forbidden if last anchor)
    Resign {
        #[command(flatten)]
        at: SignArgs,
        /// Human-readable reason for stepping down (max 512 bytes)
        #[arg(long, default_value = "")]
        reason: String,
        /// Confirm unilateral resignation (aborts with a warning unless --yes is passed)
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Cast or update an explicit ballot (`approve` | `reject` | `abstain`) on a specific resolution
    Vote {
        #[command(flatten)]
        at: SignArgs,
        /// Target resolution id (or unambiguous hex prefix)
        #[arg(long, alias = "proposal")]
        resolution: String,
        /// Ballot choice: approve | reject | abstain
        #[arg(long, value_enum)]
        choice: CliVoteChoice,
        /// Optional vote rationale (max 256 bytes)
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Convenience alias for `council vote --choice approve`
    Sign {
        #[command(flatten)]
        at: SignArgs,
        #[arg(long, alias = "resolution")]
        proposal: String,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Convenience alias for `council vote --choice reject`
    Veto {
        #[command(flatten)]
        at: SignArgs,
        #[arg(long, alias = "resolution")]
        proposal: String,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// List independent resolutions (active by default; pass `--all` for complete history)
    List {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        #[arg(short, long)]
        url: Option<String>,
        #[arg(long, default_value_t = false)]
        all: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Inspect full audit details and every anchor's ballot for one resolution
    Show {
        /// Target resolution id (or unambiguous hex prefix)
        resolution: String,
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        #[arg(short, long)]
        url: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Show per-anchor governance participation statistics (proposals, approve/reject/abstain/missed)
    Stats {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        #[arg(short, long)]
        url: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Adopt finalized history steps from one named node (checked against local records)
    Adopt {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        #[arg(long)]
        from: String,
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Declare that nothing has been decided in the current epoch (refused if epoch records exist)
    Establish {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Write this node's chain file out for backup
    Export {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Replace this node's chain file with a backup written by `council export`
    Import {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        file: PathBuf,
    },
}

#[derive(Args)]
pub struct SignArgs {
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,
    #[arg(short, long)]
    url: Option<String>,
    /// Allow signing even when publishing through another node or when pinned peers currently differ
    #[arg(long, default_value_t = false)]
    force: bool,
}

pub async fn run(cmd: CouncilCommand) -> Result<()> {
    match cmd {
        CouncilCommand::Status { config, url, json } => status(&node_url(&config, url)?, json).await,
        CouncilCommand::Propose {
            at,
            add,
            remove,
            upgrade_rules_to,
            reason,
            voting_days,
            voting_hours,
            voting_secs,
        } => {
            if add.is_empty() && remove.is_empty() && upgrade_rules_to.is_none() {
                bail!("give at least one --add, --remove node key, or --upgrade-rules-to <version>");
            }
            let custom_secs = voting_secs
                .or_else(|| voting_hours.map(|h| h.saturating_mul(3600)))
                .or_else(|| voting_days.map(|d| d.saturating_mul(86_400)));
            propose(at, add, remove, upgrade_rules_to, reason, custom_secs).await
        }
        CouncilCommand::Resign { at, reason, yes } => resign(at, reason, yes).await,
        CouncilCommand::Vote { at, resolution, choice, reason } => {
            vote(at, resolution, choice.into(), reason).await
        }
        CouncilCommand::Sign { at, proposal, reason } => {
            vote(at, proposal, CouncilVoteChoice::Approve, reason).await
        }
        CouncilCommand::Veto { at, proposal, reason } => {
            vote(at, proposal, CouncilVoteChoice::Reject, reason).await
        }
        CouncilCommand::List { config, url, all, json } => {
            list_resolutions(&node_url(&config, url)?, all, json).await
        }
        CouncilCommand::Show { resolution, config, url, json } => {
            show_resolution(&node_url(&config, url)?, &resolution, json).await
        }
        CouncilCommand::Stats { config, url, json } => {
            show_stats(&node_url(&config, url)?, json).await
        }
        CouncilCommand::Adopt { config, from, yes } => adopt(&config, &from, yes).await,
        CouncilCommand::Establish { config, yes } => establish(&config, yes),
        CouncilCommand::Export { config, out } => export(&config, out.as_deref()),
        CouncilCommand::Import { config, file } => import(&config, &file),
    }
}

fn node_url(config: &Path, url: Option<String>) -> Result<String> {
    if let Some(u) = url {
        return Ok(u.trim_end_matches('/').to_string());
    }
    let cfg = Config::load(config)?;
    Ok(bsb_mesh::state::local_connect_url_for_listen(&cfg.node.listen))
}

fn http() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .connect_timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

fn local(config: &Path) -> Result<(CouncilRules, Box<dyn db::backend::DbConn + Send>, PathBuf)> {
    db::backend::run_outside_tokio(|| {
        let cfg = Config::load(config)?;
        let Some(conn) = db::backend::open_cli_conn(&cfg)? else {
            bail!(
                "database {} does not exist yet: start the node once first",
                cfg.node.db_path.display()
            );
        };
        let genesis = db::genesis::read_or_compute_genesis_fingerprint_readonly(conn.as_ref())?;
        let net = NetworkParams::resolve(&cfg.network, &genesis)?;
        let rules = MembershipRules::from_network(&net).council;
        let path = ChainStore::path_for(&cfg.node.db_path);
        Ok((rules, conn, path))
    })
}

fn local_rules(config: &Path) -> Result<CouncilRules> {
    let cfg = Config::load(config)?;
    let genesis = if let Some(found) = db::genesis::read_genesis_fingerprint_for_config(&cfg)? {
        found
    } else if !cfg.network.genesis_hash.trim().is_empty() {
        cfg.network.genesis_hash.trim().to_ascii_lowercase()
    } else if !cfg.network.genesis_hashes.is_empty() {
        "none".to_string()
    } else {
        bail!(
            "database {} does not exist yet: start the node once first, or pin [network] genesis_hash",
            cfg.node.db_path.display()
        );
    };
    let net = NetworkParams::resolve(&cfg.network, &genesis)?;
    Ok(MembershipRules::from_network(&net).council)
}

#[derive(Debug, Deserialize)]
struct StatusResponse {
    network_id: String,
    established: bool,
    epoch: u64,
    #[serde(default)]
    sub_epoch: u64,
    #[serde(default)]
    delegate_keys: Vec<String>,
    #[serde(default)]
    delegates_required: u32,
    #[serde(default)]
    decided: Vec<council::StepReport>,
    #[serde(default)]
    notice_secs: u64,
    #[serde(default)]
    grace_secs: u64,
    #[serde(default)]
    default_voting_secs: u64,
    #[serde(default)]
    min_voting_secs: u64,
    #[serde(default)]
    max_voting_secs: u64,
    #[serde(default)]
    now_ms: u64,
    #[serde(default)]
    list: Vec<String>,
    #[serde(default)]
    needed: usize,
    #[serde(default)]
    anchors_in_force: Vec<String>,
    #[serde(default)]
    active_rules_version: u32,
    #[serde(default)]
    chain_digest: String,
    #[serde(default)]
    resolutions: Vec<ResolutionView>,
    #[serde(default)]
    resolutions_total: usize,
    #[serde(default)]
    member_stats: Vec<AnchorGovernanceStats>,
    #[serde(default)]
    totals: GovernanceTotals,
    #[serde(default)]
    voter_ballots: BTreeMap<String, VoterBallotInfo>,
    #[serde(default)]
    node_pubkey: String,
    #[serde(default)]
    on_its_own: bool,
    #[serde(default)]
    fresh: Vec<u64>,
    #[serde(default)]
    alarms: Vec<Alarm>,
    #[serde(default)]
    pinned_peers: Agreement,
    #[serde(default)]
    waiting: Option<String>,
}

async fn fetch_status(
    client: &reqwest::Client,
    base: &str,
    voter: Option<&str>,
    resolution: Option<&str>,
    include_closed: bool,
) -> Result<(StatusResponse, serde_json::Value)> {
    let mut url = format!("{base}/fed/v1/council?detail=1");
    if include_closed {
        url.push_str("&include_closed=1");
    }
    if let Some(k) = voter {
        url.push_str(&format!("&voter={k}"));
    }
    if let Some(p) = resolution {
        url.push_str(&format!("&resolution={p}"));
    }
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("cannot reach {base}: is the node running?"))?;
    if !resp.status().is_success() {
        bail!("{base} returned {}", resp.status());
    }
    let raw: serde_json::Value = resp.json().await?;
    let parsed: StatusResponse = serde_json::from_value(raw.clone())?;
    Ok((parsed, raw))
}

fn fmt_epoch(epoch: u64, sub_epoch: u64) -> String {
    if sub_epoch > 0 {
        format!("{epoch}.{sub_epoch}")
    } else {
        epoch.to_string()
    }
}

fn span(ms: u64) -> String {
    let s = ms / 1000;
    match active_locale() {
        Locale::En => match s {
            0..=119 => format!("{s} s"),
            120..=7199 => format!("{} min", s / 60),
            7200..=172_799 => format!("{} h {} min", s / 3600, s % 3600 / 60),
            _ => format!("{} d {} h", s / 86_400, s % 86_400 / 3600),
        },
        Locale::ZhCn => match s {
            0..=119 => format!("{s} 秒"),
            120..=7199 => format!("{} 分钟", s / 60),
            7200..=172_799 => format!("{} 小时 {} 分", s / 3600, s % 3600 / 60),
            _ => format!("{} 天 {} 小时", s / 86_400, s % 86_400 / 3600),
        },
    }
}

fn status_str(s: ResolutionStatus) -> &'static str {
    let loc = active_locale();
    match s {
        ResolutionStatus::Voting => loc.pick("VOTING", "投票中"),
        ResolutionStatus::Notice => loc.pick("NOTICE", "公示中"),
        ResolutionStatus::Settling => loc.pick("SETTLING", "确认中"),
        ResolutionStatus::Passed => loc.pick("PASSED", "已通过"),
        ResolutionStatus::Rejected => loc.pick("REJECTED", "已否决"),
        ResolutionStatus::Expired => loc.pick("EXPIRED", "已过期"),
        ResolutionStatus::Moot => loc.pick("MOOT", "已失效"),
    }
}

fn ballot_str(b: MemberBallotStatus) -> &'static str {
    let loc = active_locale();
    match b {
        MemberBallotStatus::Approve => loc.pick("approve", "赞成"),
        MemberBallotStatus::Reject => loc.pick("reject", "反对"),
        MemberBallotStatus::Abstain => loc.pick("abstain", "弃权"),
        MemberBallotStatus::Pending => loc.pick("pending", "未投"),
        MemberBallotStatus::Missed => loc.pick("MISSED (no vote)", "缺席（未投票）"),
    }
}

fn print_resolution_summary(r: &ResolutionView, now_ms: u64) {
    let loc = active_locale();
    let timing = match (r.status, loc) {
        (ResolutionStatus::Voting, Locale::En) => {
            format!("voting ends in {}", span(r.deadline_ms.saturating_sub(now_ms)))
        }
        (ResolutionStatus::Voting, Locale::ZhCn) => {
            format!("距表决截止 {}", span(r.deadline_ms.saturating_sub(now_ms)))
        }
        (ResolutionStatus::Notice, Locale::En) => format!(
            "notice ends in {}",
            span(r.ripe_at_ms.unwrap_or(0).saturating_sub(now_ms))
        ),
        (ResolutionStatus::Notice, Locale::ZhCn) => format!(
            "距公示结束 {}",
            span(r.ripe_at_ms.unwrap_or(0).saturating_sub(now_ms))
        ),
        (ResolutionStatus::Settling, Locale::En) => {
            format!("step {} confirming", r.decided_seq.unwrap_or(0))
        }
        (ResolutionStatus::Settling, Locale::ZhCn) => {
            format!("第 {} 步确认中", r.decided_seq.unwrap_or(0))
        }
        (ResolutionStatus::Passed, Locale::En) => {
            format!("step {} final", r.decided_seq.unwrap_or(0))
        }
        (ResolutionStatus::Passed, Locale::ZhCn) => {
            format!("第 {} 步已定案", r.decided_seq.unwrap_or(0))
        }
        (_, Locale::En) => format!("window {}", span(r.voting_secs.saturating_mul(1000))),
        (_, Locale::ZhCn) => format!("表决窗 {}", span(r.voting_secs.saturating_mul(1000))),
    };
    let kind_tag = if r.is_self_resignation {
        loc.pick(" [SELF-RESIGN]", " [单方退位]")
    } else {
        ""
    };
    match loc {
        Locale::En => println!(
            "  {}  [{:8}]{kind_tag}  approve {}/{}  reject {}  abstain {}  missed {}  ({timing})",
            short(&r.resolution_id),
            status_str(r.status),
            r.approves_count,
            r.needed,
            r.rejects_count,
            r.abstains_count,
            r.missed_count,
        ),
        Locale::ZhCn => println!(
            "  {}  [{}]{kind_tag}  赞成 {}/{}  反对 {}  弃权 {}  缺席 {}  ({timing})",
            short(&r.resolution_id),
            status_str(r.status),
            r.approves_count,
            r.needed,
            r.rejects_count,
            r.abstains_count,
            r.missed_count,
        ),
    }
    for k in &r.add {
        println!("      + {k}");
    }
    for k in &r.remove {
        println!("      - {k}");
    }
    if !r.reason.is_empty() {
        println!("      {}: {}", loc.pick("reason", "理由"), r.reason);
    }
}

async fn status(url: &str, json: bool) -> Result<()> {
    let base = url.trim_end_matches('/');
    let (st, raw) = fetch_status(&http()?, base, None, None, false).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&raw)?);
        return Ok(());
    }
    let loc = active_locale();
    let final_cnt = st.decided.iter().filter(|d| d.is_final).count();
    match loc {
        Locale::En => {
            println!("Network          : {}", st.network_id);
            println!(
                "Anchor list      : {}, {} finalized resolution(s) since",
                if st.epoch == 0 {
                    "the definition's own list".to_string()
                } else if st.sub_epoch == 0 {
                    format!("parent appointment no. {} by the genesis key(s)", st.epoch)
                } else {
                    format!(
                        "child appointment no. {}.{} by the authorized delegate key(s)",
                        st.epoch, st.sub_epoch
                    )
                },
                final_cnt
            );
            if !st.delegate_keys.is_empty() {
                println!(
                    "Child delegates  : {}/{} required ({})",
                    st.delegates_required.max(1),
                    st.delegate_keys.len(),
                    st.delegate_keys
                        .iter()
                        .map(|k| format!("{}…", short(k)))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            if !st.established {
                println!(
                    "\nThis node is NOT ESTABLISHED: it applies no anchor list yet.\n  {}",
                    st.waiting.as_deref().unwrap_or("waiting for its pinned peers")
                );
                let a = &st.pinned_peers;
                println!(
                    "Pinned peers     : {} configured, {} answered. Use `bsb-mesh council adopt --from URL` if needed.",
                    a.pinned, a.answered
                );
                return Ok(());
            }
            println!("Anchor nodes in force ({}):", st.anchors_in_force.len());
            for k in &st.anchors_in_force {
                println!("  {k}");
            }
            if !st.fresh.is_empty() {
                println!(
                    "Confirming (not in force yet, grace {}): step(s) {:?}",
                    span(st.grace_secs * 1000),
                    st.fresh
                );
            }
            println!(
                "\nVoting rules     : need {}/{} approvals; voting window default {} (allowed {} .. {}); notice {}",
                st.needed,
                st.list.len(),
                span(st.default_voting_secs * 1000),
                span(st.min_voting_secs * 1000),
                span(st.max_voting_secs * 1000),
                span(st.notice_secs * 1000),
            );
            let open: Vec<&ResolutionView> = st.resolutions.iter().filter(|r| r.status.is_open()).collect();
            println!(
                "\nOpen resolutions ({} active / {} total in epoch):",
                open.len(),
                st.totals.total_resolutions
            );
            if open.is_empty() {
                println!("  none");
            } else {
                for r in open {
                    print_resolution_summary(r, st.now_ms);
                }
            }
            if let Some(w) = &st.waiting {
                println!("Waiting          : {w}");
            }
            let a = &st.pinned_peers;
            if a.pinned > 0 {
                println!(
                    "Pinned peers     : {} configured, {} answered, {} agree, {} differ, {} in another epoch",
                    a.pinned, a.answered, a.agree, a.differ, a.elsewhere
                );
            } else if st.on_its_own {
                println!("Pinned peers     : none (solo / only anchor node; pin peers once a second anchor is added).");
            } else {
                println!("Pinned peers     : NONE — this node does NOT follow anchor changes until pinned peers are configured.");
            }
            if !st.alarms.is_empty() {
                println!("\nALARMS ({}):", st.alarms.len());
                for al in &st.alarms {
                    println!(
                        "  epoch {} step {} [{}]: resolution {}",
                        fmt_epoch(al.epoch, al.sub_epoch),
                        al.seq,
                        al.kind,
                        short(&al.resolution_id)
                    );
                }
            }
            println!("\nChain digest     : {}", st.chain_digest);
        }
        Locale::ZhCn => {
            println!("网络标识     : {}", st.network_id);
            println!(
                "锚点名单来源 : {}，此后已定案 {} 次决议变更",
                if st.epoch == 0 {
                    "网络定义起始名单".to_string()
                } else if st.sub_epoch == 0 {
                    format!("第 {} 期创世母证书任命", st.epoch)
                } else {
                    format!("第 {}.{} 期创世子证书任命", st.epoch, st.sub_epoch)
                },
                final_cnt
            );
            if !st.delegate_keys.is_empty() {
                println!(
                    "创世子证书   : 需 {}/{} 签发 ({})",
                    st.delegates_required.max(1),
                    st.delegate_keys.len(),
                    st.delegate_keys
                        .iter()
                        .map(|k| format!("{}…", short(k)))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            if !st.established {
                println!(
                    "\n当前节点尚未确立名单（暂不生效任何锚点名单）：\n  {}",
                    st.waiting.as_deref().unwrap_or("正在等待置顶节点核对")
                );
                let a = &st.pinned_peers;
                println!(
                    "置顶节点核对 : 已配置 {} 个，已应答 {} 个。必要时可执行 `bsb-mesh council adopt --from URL`。",
                    a.pinned, a.answered
                );
                return Ok(());
            }
            println!("当前生效锚点节点 ({} 个):", st.anchors_in_force.len());
            for k in &st.anchors_in_force {
                println!("  {k}");
            }
            if !st.fresh.is_empty() {
                println!(
                    "确认宽限中（尚未生效，宽限期 {}）: 第 {:?} 步",
                    span(st.grace_secs * 1000),
                    st.fresh
                );
            }
            println!(
                "\n表决规则     : 需 {}/{} 票赞成；默认表决期 {}（允许 {} .. {}）；公示期 {}",
                st.needed,
                st.list.len(),
                span(st.default_voting_secs * 1000),
                span(st.min_voting_secs * 1000),
                span(st.max_voting_secs * 1000),
                span(st.notice_secs * 1000),
            );
            let open: Vec<&ResolutionView> = st.resolutions.iter().filter(|r| r.status.is_open()).collect();
            println!(
                "\n进行中的决议（{} 项活跃 / 本纪元共 {} 项）:",
                open.len(),
                st.totals.total_resolutions
            );
            if open.is_empty() {
                println!("  无");
            } else {
                for r in open {
                    print_resolution_summary(r, st.now_ms);
                }
            }
            if let Some(w) = &st.waiting {
                println!("等待状态     : {w}");
            }
            let a = &st.pinned_peers;
            if a.pinned > 0 {
                println!(
                    "置顶节点核对 : 已配置 {} 个，应答 {}，一致 {}，分歧 {}，其他纪元 {}",
                    a.pinned, a.answered, a.agree, a.differ, a.elsewhere
                );
            } else if st.on_its_own {
                println!("置顶节点核对 : 无（当前仅本节点一个锚点；增补第二个锚点后请配置置顶节点）。");
            } else {
                println!("置顶节点核对 : 未配置 — 在配置置顶节点之前，本节点不会跟进锚点名单变更。");
            }
            if !st.alarms.is_empty() {
                println!("\n告警 ({} 条):", st.alarms.len());
                for al in &st.alarms {
                    println!(
                        "  纪元 {} 第 {} 步 [{}]: 决议 {}",
                        fmt_epoch(al.epoch, al.sub_epoch),
                        al.seq,
                        al.kind,
                        short(&al.resolution_id)
                    );
                }
            }
            println!("\n名单链指纹   : {}", st.chain_digest);
        }
    }
    Ok(())
}

async fn list_resolutions(url: &str, all: bool, json: bool) -> Result<()> {
    let base = url.trim_end_matches('/');
    let (st, raw) = fetch_status(&http()?, base, None, None, all).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&raw["resolutions"])?);
        return Ok(());
    }
    let items: Vec<&ResolutionView> = st
        .resolutions
        .iter()
        .filter(|r| all || r.status.is_open())
        .collect();
    match active_locale() {
        Locale::En => println!(
            "Resolutions (showing {} of {}; passed={}, rejected={}, expired={}, voting={}, notice={}, settling={}):",
            items.len(),
            st.resolutions_total,
            st.totals.passed,
            st.totals.rejected,
            st.totals.expired,
            st.totals.voting,
            st.totals.notice,
            st.totals.settling,
        ),
        Locale::ZhCn => println!(
            "独立决议列表（显示 {} / {} 项；已通过={}，已否决={}，已过期={}，投票中={}，公示中={}，确认中={}）:",
            items.len(),
            st.resolutions_total,
            st.totals.passed,
            st.totals.rejected,
            st.totals.expired,
            st.totals.voting,
            st.totals.notice,
            st.totals.settling,
        ),
    }
    if items.is_empty() {
        println!(
            "  {}",
            active_locale().pick(
                "(none; pass --all to view closed history)",
                "（无；加 --all 可查看已结束的历史决议）"
            )
        );
        return Ok(());
    }
    for r in items {
        print_resolution_summary(r, st.now_ms);
    }
    Ok(())
}

async fn show_resolution(url: &str, prefix: &str, json: bool) -> Result<()> {
    let base = url.trim_end_matches('/');
    let wanted = prefix.trim().to_ascii_lowercase();
    if wanted.is_empty() || !wanted.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("'{prefix}' is not a valid hex resolution id or prefix");
    }
    let (st, _) = fetch_status(&http()?, base, None, Some(&wanted), true).await?;
    let hits: Vec<&ResolutionView> = st
        .resolutions
        .iter()
        .filter(|r| r.resolution_id.starts_with(&wanted))
        .collect();
    let r = match hits.as_slice() {
        [one] => *one,
        [] => bail!("no resolution starts with '{wanted}' (`bsb-mesh council list --all`)"),
        _ => bail!("several resolutions start with '{wanted}': give more hex characters"),
    };
    if json {
        println!("{}", serde_json::to_string_pretty(r)?);
        return Ok(());
    }
    let loc = active_locale();
    match loc {
        Locale::En => {
            println!("Resolution   : {}", r.resolution_id);
            println!("Epoch        : {}", fmt_epoch(r.epoch, r.sub_epoch));
            println!("Status       : {}", status_str(r.status));
            if r.is_self_resignation {
                println!("Type         : unilateral self-resignation (notice period only; no other anchor votes required)");
            }
            println!("Proposer     : {}", r.proposer);
            println!("Voting window: {}", span(r.voting_secs * 1000));
            if !r.reason.is_empty() {
                println!("Reason       : {}", r.reason);
            }
            if !r.add.is_empty() {
                println!("Add          :");
                for k in &r.add {
                    println!("  + {k}");
                }
            }
            if !r.remove.is_empty() {
                println!("Remove       :");
                for k in &r.remove {
                    println!("  - {k}");
                }
            }
            println!(
                "Tally        : approve {}/{} (roster {}), reject {}, abstain {}, missed {}, pending {}",
                r.approves_count,
                r.needed,
                r.roster_size,
                r.rejects_count,
                r.abstains_count,
                r.missed_count,
                r.pending_count,
            );
            println!("Ballots:");
        }
        Locale::ZhCn => {
            println!("决议编号   : {}", r.resolution_id);
            println!("所属纪元   : {}", fmt_epoch(r.epoch, r.sub_epoch));
            println!("当前状态   : {}", status_str(r.status));
            if r.is_self_resignation {
                println!("决议类型   : 锚点单方自主退位（仅走公示期，无需其他锚点投票）");
            }
            println!("发起锚点   : {}", r.proposer);
            println!("表决窗口   : {}", span(r.voting_secs * 1000));
            if !r.reason.is_empty() {
                println!("决议理由   : {}", r.reason);
            }
            if !r.add.is_empty() {
                println!("增补锚点   :");
                for k in &r.add {
                    println!("  + {k}");
                }
            }
            if !r.remove.is_empty() {
                println!("移除锚点   :");
                for k in &r.remove {
                    println!("  - {k}");
                }
            }
            println!(
                "票数统计   : 赞成 {}/{}（当时名单 {} 人），反对 {}，弃权 {}，缺席 {}，未投 {}",
                r.approves_count,
                r.needed,
                r.roster_size,
                r.rejects_count,
                r.abstains_count,
                r.missed_count,
                r.pending_count,
            );
            println!("逐人投票明细:");
        }
    }
    for b in &r.ballots {
        let tag = if b.is_proposer {
            loc.pick(" [proposer]", " [发起人]")
        } else {
            ""
        };
        let why = if b.reason.is_empty() {
            String::new()
        } else {
            format!(" — {}", b.reason)
        };
        println!(
            "  {}  {:17}  rev={}{tag}{why}",
            short(&b.member),
            ballot_str(b.status),
            b.rev
        );
    }
    Ok(())
}

async fn show_stats(url: &str, json: bool) -> Result<()> {
    let base = url.trim_end_matches('/');
    let (st, raw) = fetch_status(&http()?, base, None, None, true).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&raw["member_stats"])?);
        return Ok(());
    }
    let loc = active_locale();
    match loc {
        Locale::En => {
            println!(
                "Council Governance Statistics (epoch {}, {} total resolutions: {} passed, {} rejected, {} expired, {} open):",
                fmt_epoch(st.epoch, st.sub_epoch),
                st.totals.total_resolutions,
                st.totals.passed,
                st.totals.rejected,
                st.totals.expired,
                st.totals.voting + st.totals.notice + st.totals.settling,
            );
            println!(
                "{:<16} {:<8} {:>5} {:>7} {:>7} {:>7} {:>7} {:>10}",
                "ANCHOR", "STATE", "PROP", "APPROVE", "REJECT", "ABSTAIN", "MISSED", "PARTICIP."
            );
        }
        Locale::ZhCn => {
            println!(
                "议会治理参与率统计（纪元 {}，共 {} 项决议：已通过 {}，已否决 {}，已过期 {}，进行中 {}）:",
                fmt_epoch(st.epoch, st.sub_epoch),
                st.totals.total_resolutions,
                st.totals.passed,
                st.totals.rejected,
                st.totals.expired,
                st.totals.voting + st.totals.notice + st.totals.settling,
            );
            println!(
                "{:<16} {:<8} {:>5} {:>6} {:>6} {:>6} {:>6} {:>9}",
                "锚点公钥", "状态", "发起", "赞成", "反对", "弃权", "缺席", "参与率"
            );
        }
    }
    for m in &st.member_stats {
        let state_label = if m.currently_active {
            loc.pick("active", "现任")
        } else {
            loc.pick("former", "曾任")
        };
        println!(
            "{:<16} {:<8} {:>5} {:>7} {:>7} {:>7} {:>7} {:>8.1}%",
            format!("{}…", short(&m.member)),
            state_label,
            m.proposals_created,
            m.approved,
            m.rejected,
            m.abstained,
            m.missed,
            m.participation_rate_milli as f64 / 10.0,
        );
    }
    Ok(())
}

fn check_signing_preconditions(
    st: &StatusResponse,
    rules: &CouncilRules,
    base: &str,
    me: &str,
    force: bool,
) -> Result<()> {
    if st.network_id != rules.network_id {
        bail!(
            "the node at {base} is on network {}, this config describes network {}",
            short(&st.network_id),
            short(&rules.network_id)
        );
    }
    if !st.established {
        bail!(
            "the node at {base} is not established ({})",
            st.waiting.as_deref().unwrap_or("waiting for its pinned peers")
        );
    }
    if !st.list.contains(&me.to_string()) {
        bail!("this node's key {me} is not on the current anchor list");
    }
    if st.node_pubkey != me && !force {
        bail!(
            "the node at {base} is not this key's own node (its key is {}). Sign through your own node, or pass --force",
            if st.node_pubkey.is_empty() { "unknown".to_string() } else { short(&st.node_pubkey) }
        );
    }
    if st.pinned_peers.differ > 0 && !force {
        bail!(
            "one of this node's pinned peers decided a step differently from this node: inspect `bsb-mesh council status` first, or pass --force"
        );
    }
    Ok(())
}

async fn post_event(client: &reqwest::Client, base: &str, ev: &SignedEvent) -> Result<FedIngestResponse> {
    let resp = client
        .post(format!("{base}/fed/v1/events"))
        .json(&serde_json::json!({ "events": [ev] }))
        .send()
        .await
        .with_context(|| format!("could not publish to {base}"))?;
    let status = resp.status();
    let body: FedIngestResponse = resp
        .json()
        .await
        .map_err(|e| anyhow!("{base} returned {status} (not JSON: {e})"))?;
    if body.accepted == 0 && body.duplicates == 0 {
        bail!("{base} refused the record ({status}): {}", body.errors.join("; "));
    }
    Ok(body)
}

async fn propose(
    at: SignArgs,
    add_raw: Vec<String>,
    remove_raw: Vec<String>,
    upgrade_rules_to: Option<u32>,
    reason: String,
    custom_voting_secs: Option<u64>,
) -> Result<()> {
    let cfg = Config::load(&at.config)?;
    let kp = NodeKeyPair::load(&cfg.node.node_key_path)
        .with_context(|| format!("cannot read this node's key {}", cfg.node.node_key_path.display()))?;
    let me = kp.pubkey_hex();
    let base = match &at.url {
        Some(url) => url.trim_end_matches('/').to_string(),
        None => bsb_mesh::state::local_connect_url_for_listen(&cfg.node.listen),
    };
    let client = http()?;
    let (st, _) = fetch_status(&client, &base, Some(&me), None, false).await?;
    let rules = local_rules(&at.config)?;
    check_signing_preconditions(&st, &rules, &base, &me, at.force)?;

    let parse_keys = |raws: Vec<String>| -> Result<Vec<String>> {
        let mut set = BTreeSet::new();
        for raw in raws {
            let k = raw.trim().to_ascii_lowercase();
            if k.len() != 64 || bsb_mesh::crypto::parse_hex_32(&k).is_err() {
                bail!("'{raw}' is not a 64-character hex node key");
            }
            set.insert(k);
        }
        Ok(set.into_iter().collect())
    };
    let add = parse_keys(add_raw)?;
    let remove = parse_keys(remove_raw)?;
    if add.iter().any(|k| remove.contains(k)) {
        bail!("--add and --remove cannot contain the same key");
    }
    let cur_rv = st.active_rules_version.max(bsb_mesh::network::RULES_VERSION);
    let Some((resulting, next_rv)) =
        council::apply_transition(&st.list, cur_rv, &add, &remove, upgrade_rules_to)
    else {
        bail!("those --add/--remove/--upgrade-rules-to arguments produce no valid transition from the current council state");
    };
    let voting_secs = custom_voting_secs.unwrap_or_else(|| rules.default_voting_secs());
    if voting_secs < rules.min_voting_secs() || voting_secs > rules.max_voting_secs() {
        bail!(
            "voting window {} is outside this network's allowed bounds ({} .. {})",
            span(voting_secs * 1000),
            span(rules.min_voting_secs() * 1000),
            span(rules.max_voting_secs() * 1000),
        );
    }

    let payload = serde_json::to_value(CouncilProposePayload {
        network: st.network_id.clone(),
        epoch: st.epoch,
        sub_epoch: st.sub_epoch,
        add: add.clone(),
        remove: remove.clone(),
        rules_version: upgrade_rules_to,
        reason: reason.clone(),
        voting_secs,
    })?;
    let ev = SignedEvent::build_and_sign(
        &kp,
        EventOrigin::Native,
        EventKind::CouncilPropose,
        payload,
        now_unix_ms(),
        cfg.network.submit_pow_bits,
    )?;
    post_event(&client, &base, &ev).await?;

    let is_self_resign = council::is_self_resignation(&me, &add, &remove, upgrade_rules_to);
    let loc = active_locale();
    match loc {
        Locale::En => {
            println!(
                "{}",
                if is_self_resign {
                    "Published unilateral self-resignation (enters notice period immediately):"
                } else {
                    "Published independent council resolution:"
                }
            );
            println!("  Resolution ID : {}", ev.event_id);
            println!("  Epoch         : {}", fmt_epoch(st.epoch, st.sub_epoch));
            if is_self_resign {
                println!(
                    "  Notice period : {} (1/1 self-approved; other anchors do not need to vote)",
                    span(rules.notice_ms())
                );
                println!(
                    "  Cancel before : `bsb-mesh council veto --proposal {}` before the notice period ends",
                    short(&ev.event_id)
                );
            } else {
                println!(
                    "  Voting window : {} (proposer counts as 1/{} approvals)",
                    span(voting_secs * 1000),
                    st.needed
                );
            }
            for k in &add {
                println!("  + {k}");
            }
            for k in &remove {
                println!("  - {k}");
            }
            if next_rv > cur_rv {
                println!("  Rules upgrade : v{cur_rv} -> v{next_rv}");
            }
            if !reason.is_empty() {
                println!("  Reason        : {reason}");
            }
            if st.list.as_slice() == std::slice::from_ref(&me) && resulting.len() > 1 {
                println!(
                    "\nNote: once this resolution takes effect, this node will no longer be the only anchor \
                     node. Add the other anchor nodes to `[federation] pinned_peers`."
                );
            }
        }
        Locale::ZhCn => {
            println!(
                "{}",
                if is_self_resign {
                    "已发布锚点单方自主退位声明（立即进入公示期）:"
                } else {
                    "已发布独立议会决议:"
                }
            );
            println!("  决议编号   : {}", ev.event_id);
            println!("  所属纪元   : {}", fmt_epoch(st.epoch, st.sub_epoch));
            if is_self_resign {
                println!(
                    "  公示期     : {}（本人 1/1 确认，无需其他锚点投票）",
                    span(rules.notice_ms())
                );
                println!(
                    "  撤销方式   : 公示期结束前可执行 `bsb-mesh council veto --proposal {}` 取消退位",
                    short(&ev.event_id)
                );
            } else {
                println!(
                    "  表决窗口   : {}（发起人已自动计为 1/{} 票赞成）",
                    span(voting_secs * 1000),
                    st.needed
                );
            }
            for k in &add {
                println!("  + {k}");
            }
            for k in &remove {
                println!("  - {k}");
            }
            if next_rv > cur_rv {
                println!("  规则升级   : v{cur_rv} -> v{next_rv}");
            }
            if !reason.is_empty() {
                println!("  决议理由   : {reason}");
            }
            if st.list.as_slice() == std::slice::from_ref(&me) && resulting.len() > 1 {
                println!(
                    "\n提示：该决议生效后，本节点将不再是唯一的锚点节点。请将其他锚点节点加入 `[federation] pinned_peers`。"
                );
            }
        }
    }
    Ok(())
}

async fn resign(at: SignArgs, reason: String, yes: bool) -> Result<()> {
    let cfg = Config::load(&at.config)?;
    let kp = NodeKeyPair::load(&cfg.node.node_key_path)
        .with_context(|| format!("cannot read this node's key {}", cfg.node.node_key_path.display()))?;
    let me = kp.pubkey_hex();
    let base = match &at.url {
        Some(url) => url.trim_end_matches('/').to_string(),
        None => bsb_mesh::state::local_connect_url_for_listen(&cfg.node.listen),
    };
    let client = http()?;
    let (st, _) = fetch_status(&client, &base, Some(&me), None, false).await?;
    let rules = local_rules(&at.config)?;
    check_signing_preconditions(&st, &rules, &base, &me, at.force)?;

    if st.list.len() <= 1 {
        bail!(
            "cannot resign: this node ({}) is the last remaining anchor node (at least 1 anchor must remain). \
             Use `bsb-mesh council propose --add <new-anchor> --remove {me}` to hand over authority instead.",
            short(&me)
        );
    }

    if !yes {
        match active_locale() {
            Locale::En => {
                println!("Unilateral anchor self-resignation preview:");
                println!("  Anchor key    : {me}");
                println!("  Current roster: {} -> {} anchor(s)", st.list.len(), st.list.len() - 1);
                println!("  Notice period : {}", span(rules.notice_ms()));
                if !reason.is_empty() {
                    println!("  Reason        : {reason}");
                }
                println!(
                    "\nWarning: once the notice period finishes and this step finalizes, this node will stop \
                     being an anchor; its past moderation attestations will lose weight and its historical \
                     skip/census rollups will be excluded and purged."
                );
            }
            Locale::ZhCn => {
                println!("锚点单方自主退位预览:");
                println!("  锚点公钥   : {me}");
                println!("  名单变动   : {} -> {} 个锚点节点", st.list.len(), st.list.len() - 1);
                println!("  公示期     : {}", span(rules.notice_ms()));
                if !reason.is_empty() {
                    println!("  退位理由   : {reason}");
                }
                println!(
                    "\n警告：公示期结束并定案后，本节点将不再是锚点节点；此前签发的管理声明将失去权重，历史上报的跳过与节点普查汇总也将溯源清零。"
                );
            }
        }
        bail!("re-run with `--yes` to sign and publish this unilateral resignation");
    }

    let voting_secs = rules.min_voting_secs();
    let payload = serde_json::to_value(CouncilProposePayload {
        network: st.network_id.clone(),
        epoch: st.epoch,
        sub_epoch: st.sub_epoch,
        add: Vec::new(),
        remove: vec![me.clone()],
        rules_version: None,
        reason: reason.clone(),
        voting_secs,
    })?;
    let ev = SignedEvent::build_and_sign(
        &kp,
        EventOrigin::Native,
        EventKind::CouncilPropose,
        payload,
        now_unix_ms(),
        cfg.network.submit_pow_bits,
    )?;
    post_event(&client, &base, &ev).await?;

    match active_locale() {
        Locale::En => {
            println!("Published unilateral self-resignation:");
            println!("  Resolution ID : {}", ev.event_id);
            println!("  Epoch         : {}", fmt_epoch(st.epoch, st.sub_epoch));
            println!("  Removing self : {me}");
            println!(
                "  Notice period : {} (enters notice immediately; no other anchor votes required)",
                span(rules.notice_ms())
            );
            if !reason.is_empty() {
                println!("  Reason        : {reason}");
            }
            println!(
                "  To cancel     : run `bsb-mesh council veto --proposal {}` before the notice period ends",
                short(&ev.event_id)
            );
        }
        Locale::ZhCn => {
            println!("已发布锚点单方自主退位声明:");
            println!("  决议编号   : {}", ev.event_id);
            println!("  所属纪元   : {}", fmt_epoch(st.epoch, st.sub_epoch));
            println!("  退出节点   : {me}");
            println!(
                "  公示期     : {}（立即进入公示期，无需其他锚点投票）",
                span(rules.notice_ms())
            );
            if !reason.is_empty() {
                println!("  退位理由   : {reason}");
            }
            println!(
                "  撤销方式   : 公示期结束前可执行 `bsb-mesh council veto --proposal {}` 取消退位",
                short(&ev.event_id)
            );
        }
    }
    Ok(())
}

async fn vote(at: SignArgs, res_prefix: String, choice: CouncilVoteChoice, reason: String) -> Result<()> {
    let cfg = Config::load(&at.config)?;
    let kp = NodeKeyPair::load(&cfg.node.node_key_path)
        .with_context(|| format!("cannot read this node's key {}", cfg.node.node_key_path.display()))?;
    let me = kp.pubkey_hex();
    let base = match &at.url {
        Some(url) => url.trim_end_matches('/').to_string(),
        None => bsb_mesh::state::local_connect_url_for_listen(&cfg.node.listen),
    };
    let wanted = res_prefix.trim().to_ascii_lowercase();
    if wanted.is_empty() || !wanted.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("'{res_prefix}' is not a valid hex resolution id or prefix");
    }
    let client = http()?;
    let (st, _) = fetch_status(&client, &base, Some(&me), Some(&wanted), true).await?;
    let rules = local_rules(&at.config)?;
    check_signing_preconditions(&st, &rules, &base, &me, at.force)?;

    let hits: Vec<&ResolutionView> = st
        .resolutions
        .iter()
        .filter(|r| r.resolution_id.starts_with(&wanted))
        .collect();
    let res = match hits.as_slice() {
        [one] => *one,
        [] => bail!("no resolution starts with '{wanted}' (`bsb-mesh council list`)"),
        _ => bail!("several resolutions start with '{wanted}': give more hex characters"),
    };
    if !res.status.is_open() {
        bail!(
            "resolution {} is already closed ({}): cannot vote on it",
            short(&res.resolution_id),
            status_str(res.status)
        );
    }
    if res.is_self_resignation && res.proposer != me {
        bail!(
            "resolution {} is a unilateral self-resignation by {}: only the resigning anchor may withdraw or update it during the notice period",
            short(&res.resolution_id),
            short(&res.proposer)
        );
    }
    if choice == CouncilVoteChoice::Approve && st.now_ms > res.deadline_ms {
        bail!(
            "resolution {} is past its voting deadline: new approvals are no longer accepted (reject/abstain retraction is still allowed before finalization)",
            short(&res.resolution_id)
        );
    }
    let prev = st.voter_ballots.get(&res.resolution_id);
    if let Some(p) = prev {
        if p.choice == choice && !at.force {
            bail!(
                "your current ballot on {} is already {:?} (rev {}); pass --force to re-sign",
                short(&res.resolution_id),
                choice,
                p.effective_rev
            );
        }
    }
    let next_rev = prev.map(|p| p.explicit_rev + 1).unwrap_or(1);
    if next_rev > protocol::MAX_VOTE_REV {
        bail!("maximum vote revision ({}) reached for this resolution", protocol::MAX_VOTE_REV);
    }

    let payload = serde_json::to_value(CouncilVotePayload {
        network: st.network_id.clone(),
        resolution_id: res.resolution_id.clone(),
        choice,
        rev: next_rev,
        reason: reason.clone(),
    })?;
    let ev = SignedEvent::build_and_sign(
        &kp,
        EventOrigin::Native,
        EventKind::CouncilVote,
        payload,
        now_unix_ms(),
        cfg.network.vote_pow_bits,
    )?;
    post_event(&client, &base, &ev).await?;

    match active_locale() {
        Locale::En => println!(
            "Published ballot {:?} (rev {next_rev}) on resolution {} ({base}).",
            choice,
            short(&res.resolution_id)
        ),
        Locale::ZhCn => {
            let choice_zh = match choice {
                CouncilVoteChoice::Approve => "赞成",
                CouncilVoteChoice::Reject => "反对",
                CouncilVoteChoice::Abstain => "弃权",
            };
            println!(
                "已发布对决议 {} 的「{choice_zh}」表决票（rev {next_rev}，推送至 {base}）。",
                short(&res.resolution_id)
            );
        }
    }
    Ok(())
}

async fn adopt(config: &Path, from: &str, yes: bool) -> Result<()> {
    let (rules, conn, path) = local(config)?;
    let from = from.trim_end_matches('/');
    let resp = http()?
        .get(format!("{from}/fed/v1/council"))
        .send()
        .await
        .with_context(|| format!("cannot reach {from}"))?;
    if !resp.status().is_success() {
        bail!("{from} returned {}", resp.status());
    }
    let report: PeerReport = resp.json().await?;
    let events = db::backend::run_outside_tokio(move || db::repo::load_all_council_records(conn.as_ref()))?;
    let now = now_unix_ms();

    let mut preview = ChainStore::read_file(&path)?.unwrap_or_else(|| ChainState::new(&rules, false, now));
    let out = preview.adopt_from(&rules, &events, &report, now)?;
    if !out.replaced.is_empty() && !yes {
        bail!(
            "this would replace step(s) {:?} that were final on this node. Compare `bsb-mesh council status` \
             on both nodes, and pass --yes if you mean to take {from}'s history.",
            out.replaced
        );
    }
    let updated_chain = ChainStore::update_file(&path, |existing| {
        let mut chain = existing.unwrap_or_else(|| ChainState::new(&rules, false, now));
        let _done = chain.adopt_from(&rules, &events, &report, now)?;
        Ok((chain.clone(), chain))
    })?;
    if let Ok(cfg) = Config::load(config) {
        let _ = db::mirror_council_chain_for_config(&cfg, &updated_chain);
    }
    match active_locale() {
        Locale::En => {
            println!(
                "Adopted {} finalized resolution(s) from {from} ({} anchor node(s) in force; chain digest {}).",
                out.taken,
                preview.applied_list().len(),
                short(&preview.digest()),
            );
            if let Some(why) = out.stopped {
                println!("Stopped before the end of {from}'s report: {why}.");
            }
            println!("A running node picks this up on its next sweep (or immediately on restart).");
        }
        Locale::ZhCn => {
            println!(
                "已从 {from} 采纳 {} 步定案决议（当前生效锚点 {} 个；名单链指纹 {}）。",
                out.taken,
                preview.applied_list().len(),
                short(&preview.digest()),
            );
            if let Some(why) = out.stopped {
                println!("在 {from} 报告末尾之前停止：{why}。");
            }
            println!("运行中的节点会在下一轮扫描时自动加载（或重启后立即生效）。");
        }
    }
    Ok(())
}

fn establish(config: &Path, yes: bool) -> Result<()> {
    let (rules, conn, path) = local(config)?;
    let events = db::backend::run_outside_tokio(move || db::repo::load_all_council_records(conn.as_ref()))?;
    if !council::nothing_signed_in_epoch(&rules, &events) {
        bail!(
            "this database already holds resolutions proposed by anchor nodes in the current epoch. \
             Use `bsb-mesh council adopt --from URL` instead."
        );
    }
    if !yes {
        bail!("pass --yes to declare that nothing has been decided yet in this epoch");
    }
    let now = now_unix_ms();
    let chain = ChainStore::update_file(&path, |existing| {
        let mut c = existing
            .filter(|c| c.network_id == rules.network_id)
            .unwrap_or_else(|| ChainState::new(&rules, true, now));
        c.establish();
        Ok((c.clone(), c))
    })?;
    if let Ok(cfg) = Config::load(config) {
        let _ = db::mirror_council_chain_for_config(&cfg, &chain);
    }
    match active_locale() {
        Locale::En => println!(
            "Established chain at epoch {} ({} anchor node(s); digest {}).",
            fmt_epoch(chain.epoch, chain.sub_epoch),
            chain.applied_list().len(),
            short(&chain.digest()),
        ),
        Locale::ZhCn => println!(
            "已在纪元 {} 确立本机名单链（{} 个锚点节点；指纹 {}）。",
            fmt_epoch(chain.epoch, chain.sub_epoch),
            chain.applied_list().len(),
            short(&chain.digest()),
        ),
    }
    Ok(())
}

fn export(config: &Path, out: Option<&Path>) -> Result<()> {
    let (_rules, _conn, path) = local(config)?;
    let chain = ChainStore::read_file(&path)?
        .ok_or_else(|| anyhow!("no chain file at {} yet", path.display()))?;
    let text = serde_json::to_string_pretty(&chain)?;
    if let Some(p) = out {
        std::fs::write(p, &text)?;
        match active_locale() {
            Locale::En => println!(
                "Exported chain to {} (digest {}).",
                p.display(),
                short(&chain.digest())
            ),
            Locale::ZhCn => println!(
                "已导出名单链档案至 {}（指纹 {}）。",
                p.display(),
                short(&chain.digest())
            ),
        }
    } else {
        println!("{text}");
    }
    Ok(())
}

fn import(config: &Path, file: &Path) -> Result<()> {
    let (rules, _conn, path) = local(config)?;
    let raw = std::fs::read_to_string(file)
        .with_context(|| format!("cannot read {}", file.display()))?;
    let incoming: ChainState = serde_json::from_str(&raw)
        .with_context(|| format!("{} is not a valid chain file", file.display()))?;
    let now = now_unix_ms();
    let chain = ChainStore::update_file(&path, |existing| {
        let mut c = existing.unwrap_or_else(|| ChainState::new(&rules, false, now));
        c.import(&rules, incoming, now)?;
        Ok((c.clone(), c))
    })?;
    if let Ok(cfg) = Config::load(config) {
        let _ = db::mirror_council_chain_for_config(&cfg, &chain);
    }
    match active_locale() {
        Locale::En => println!(
            "Imported chain from {} ({} finalized step(s); digest {}).",
            file.display(),
            chain.final_steps(),
            short(&chain.digest()),
        ),
        Locale::ZhCn => println!(
            "已从 {} 导入名单链档案（{} 步定案记录；指纹 {}）。",
            file.display(),
            chain.final_steps(),
            short(&chain.digest()),
        ),
    }
    Ok(())
}
