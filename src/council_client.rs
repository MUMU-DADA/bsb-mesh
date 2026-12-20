//! Talking to a node about the council (docs/ANCHORS.md): what it reports, and signing this
//! node's ballot. Shared by the `bsb-mesh council` commands and the terminal interface.

use crate::config::Config;
use crate::council::{
    self, short, Agreement, Alarm, AnchorGovernanceStats, CouncilRules, GovernanceTotals,
    ResolutionStatus, ResolutionView, VoterBallotInfo,
};
use crate::crypto::NodeKeyPair;
use crate::db;
use crate::federation::FedIngestResponse;
use crate::i18n::active_locale;
use crate::network::NetworkParams;
use crate::protocol::{
    self, now_unix_ms, CouncilProposePayload, CouncilVoteChoice, CouncilVotePayload, EventKind, EventOrigin,
    SignedEvent,
};
use crate::trust::MembershipRules;
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub fn http() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .connect_timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

pub fn local_rules(config: &Path) -> Result<CouncilRules> {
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
pub struct StatusResponse {
    pub network_id: String,
    pub established: bool,
    pub epoch: u64,
    #[serde(default)]
    pub sub_epoch: u64,
    #[serde(default)]
    pub delegate_keys: Vec<String>,
    #[serde(default)]
    pub delegates_required: u32,
    #[serde(default)]
    pub decided: Vec<council::StepReport>,
    #[serde(default)]
    pub notice_secs: u64,
    #[serde(default)]
    pub grace_secs: u64,
    #[serde(default)]
    pub default_voting_secs: u64,
    #[serde(default)]
    pub min_voting_secs: u64,
    #[serde(default)]
    pub max_voting_secs: u64,
    #[serde(default)]
    pub now_ms: u64,
    #[serde(default)]
    pub list: Vec<String>,
    #[serde(default)]
    pub needed: usize,
    #[serde(default)]
    pub anchors_in_force: Vec<String>,
    #[serde(default)]
    pub active_rules_version: u32,
    #[serde(default)]
    pub chain_digest: String,
    #[serde(default)]
    pub resolutions: Vec<ResolutionView>,
    #[serde(default)]
    pub resolutions_total: usize,
    #[serde(default)]
    pub member_stats: Vec<AnchorGovernanceStats>,
    #[serde(default)]
    pub totals: GovernanceTotals,
    #[serde(default)]
    pub voter_ballots: BTreeMap<String, VoterBallotInfo>,
    #[serde(default)]
    pub node_pubkey: String,
    #[serde(default)]
    pub on_its_own: bool,
    #[serde(default)]
    pub fresh: Vec<u64>,
    #[serde(default)]
    pub alarms: Vec<Alarm>,
    #[serde(default)]
    pub pinned_peers: Agreement,
    #[serde(default)]
    pub waiting: Option<String>,
}

pub async fn fetch_status(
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

pub fn status_str(s: ResolutionStatus) -> &'static str {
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

pub fn check_signing_preconditions(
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

pub async fn post_event(client: &reqwest::Client, base: &str, ev: &SignedEvent) -> Result<FedIngestResponse> {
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

/// A ballot that was signed and accepted.
#[derive(Debug, Clone)]
pub struct CastVote {
    pub resolution_id: String,
    pub rev: u32,
    /// The node it was published through.
    pub base: String,
}

/// Sign this node's ballot on one resolution and publish it. Every check is made here, so the
/// command and the terminal interface cannot come to differ.
///
/// `force` allows signing through another node, while pinned peers differ, or the same ballot again.
pub async fn cast_vote(
    config: &Path,
    url: Option<&str>,
    force: bool,
    res_prefix: &str,
    choice: CouncilVoteChoice,
    reason: &str,
) -> Result<CastVote> {
    let cfg = Config::load(config)?;
    let kp = NodeKeyPair::load(&cfg.node.node_key_path)
        .with_context(|| format!("cannot read this node's key {}", cfg.node.node_key_path.display()))?;
    let me = kp.pubkey_hex();
    let base = match url {
        Some(url) => url.trim_end_matches('/').to_string(),
        None => crate::state::local_connect_url_for_listen(&cfg.node.listen),
    };
    let wanted = res_prefix.trim().to_ascii_lowercase();
    if wanted.is_empty() || !wanted.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("'{res_prefix}' is not a valid hex resolution id or prefix");
    }
    let client = http()?;
    let (st, _) = fetch_status(&client, &base, Some(&me), Some(&wanted), true).await?;
    let rules = local_rules(config)?;
    check_signing_preconditions(&st, &rules, &base, &me, force)?;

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
        if p.choice == choice && !force {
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
        reason: reason.to_string(),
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
    Ok(CastVote { resolution_id: res.resolution_id.clone(), rev: next_rev, base })
}

/// A length of time as people say it (`3 d 0 h`, `45 min`), in the language in use.
pub fn span(ms: u64) -> String {
    let s = ms / 1000;
    match active_locale() {
        crate::i18n::Locale::En => match s {
            0..=119 => format!("{s} s"),
            120..=7199 => format!("{} min", s / 60),
            7200..=172_799 => format!("{} h {} min", s / 3600, s % 3600 / 60),
            _ => format!("{} d {} h", s / 86_400, s % 86_400 / 3600),
        },
        crate::i18n::Locale::ZhCn => match s {
            0..=119 => format!("{s} 秒"),
            120..=7199 => format!("{} 分钟", s / 60),
            7200..=172_799 => format!("{} 小时 {} 分", s / 3600, s % 3600 / 60),
            _ => format!("{} 天 {} 小时", s / 86_400, s % 86_400 / 3600),
        },
    }
}

/// A resolution this node signed and published ([`propose`], [`resign`]).
#[derive(Debug, Clone)]
pub struct Proposed {
    pub resolution_id: String,
    pub epoch: u64,
    pub sub_epoch: u64,
    /// This node's key.
    pub me: String,
    pub add: Vec<String>,
    pub remove: Vec<String>,
    /// The rule set in force now, and after the resolution (the same when it changes none).
    pub rules_now: u32,
    pub rules_then: u32,
    pub voting_secs: u64,
    /// Approvals needed; the proposer counts as one.
    pub needed: usize,
    pub notice_ms: u64,
    pub is_self_resignation: bool,
    /// The anchor nodes now (a resignation shows how many there are before and after it).
    pub anchors_now: usize,
    /// This node is the only anchor node now and will not be after the resolution.
    pub no_longer_alone: bool,
    /// The node it was published through.
    pub base: String,
}

/// What signing needs: this node's key, the node to publish through and what it reports.
struct Signer {
    cfg: Config,
    kp: NodeKeyPair,
    me: String,
    base: String,
    client: reqwest::Client,
    st: StatusResponse,
    rules: CouncilRules,
}

async fn signer(config: &Path, url: Option<&str>, force: bool) -> Result<Signer> {
    let cfg = Config::load(config)?;
    let kp = NodeKeyPair::load(&cfg.node.node_key_path)
        .with_context(|| format!("cannot read this node's key {}", cfg.node.node_key_path.display()))?;
    let me = kp.pubkey_hex();
    let base = match url {
        Some(url) => url.trim_end_matches('/').to_string(),
        None => crate::state::local_connect_url_for_listen(&cfg.node.listen),
    };
    let client = http()?;
    let (st, _) = fetch_status(&client, &base, Some(&me), None, false).await?;
    let rules = local_rules(config)?;
    check_signing_preconditions(&st, &rules, &base, &me, force)?;
    Ok(Signer { cfg, kp, me, base, client, st, rules })
}

/// Node keys as given (64 hex characters each, any case, any order), sorted and without repeats.
pub fn parse_node_keys(raws: &[String]) -> Result<Vec<String>> {
    let mut set = BTreeSet::new();
    for raw in raws {
        let k = raw.trim().to_ascii_lowercase();
        if k.len() != 64 || crate::crypto::parse_hex_32(&k).is_err() {
            bail!("'{raw}' is not a 64-character hex node key");
        }
        set.insert(k);
    }
    Ok(set.into_iter().collect())
}

/// Sign and publish a resolution of the anchor nodes: anchor nodes to add or remove, a newer
/// rule set to move to, or both. Every check is made here, so the command and the terminal
/// interface cannot come to differ.
#[allow(clippy::too_many_arguments)]
pub async fn propose(
    config: &Path,
    url: Option<&str>,
    force: bool,
    add_raw: &[String],
    remove_raw: &[String],
    upgrade_rules_to: Option<u32>,
    reason: &str,
    custom_voting_secs: Option<u64>,
) -> Result<Proposed> {
    if add_raw.is_empty() && remove_raw.is_empty() && upgrade_rules_to.is_none() {
        bail!("give at least one --add, --remove node key, or --upgrade-rules-to <version>");
    }
    let Signer { cfg, kp, me, base, client, st, rules } = signer(config, url, force).await?;
    let add = parse_node_keys(add_raw)?;
    let remove = parse_node_keys(remove_raw)?;
    if add.iter().any(|k| remove.contains(k)) {
        bail!("--add and --remove cannot contain the same key");
    }
    let cur_rv = st.active_rules_version.max(crate::network::RULES_VERSION);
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
        reason: reason.to_string(),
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
    Ok(Proposed {
        resolution_id: ev.event_id,
        epoch: st.epoch,
        sub_epoch: st.sub_epoch,
        is_self_resignation: council::is_self_resignation(&me, &add, &remove, upgrade_rules_to),
        no_longer_alone: st.list.as_slice() == std::slice::from_ref(&me) && resulting.len() > 1,
        me,
        add,
        remove,
        rules_now: cur_rv,
        rules_then: next_rv,
        voting_secs,
        needed: st.needed,
        notice_ms: rules.notice_ms(),
        anchors_now: st.list.len(),
        base,
    })
}

/// What a resignation of this node would be, checked as [`resign`] checks it, without signing.
#[derive(Debug, Clone)]
pub struct ResignPreview {
    pub me: String,
    pub anchors_now: usize,
    pub notice_ms: u64,
}

async fn resign_checked(config: &Path, url: Option<&str>, force: bool) -> Result<(Signer, ResignPreview)> {
    let s = signer(config, url, force).await?;
    if s.st.list.len() <= 1 {
        bail!(
            "cannot resign: this node ({}) is the last remaining anchor node (at least 1 anchor must remain). \
             Use `bsb-mesh council propose --add <new-anchor> --remove {}` to hand over authority instead.",
            short(&s.me),
            s.me
        );
    }
    let preview = ResignPreview { me: s.me.clone(), anchors_now: s.st.list.len(), notice_ms: s.rules.notice_ms() };
    Ok((s, preview))
}

/// Check that this node may step down, and say what that would be.
pub async fn resign_preview(config: &Path, url: Option<&str>, force: bool) -> Result<ResignPreview> {
    Ok(resign_checked(config, url, force).await?.1)
}

/// Sign and publish this anchor node's own resignation: it enters the notice period at once, and
/// no other anchor node has to vote.
pub async fn resign(config: &Path, url: Option<&str>, force: bool, reason: &str) -> Result<Proposed> {
    let (Signer { cfg, kp, me, base, client, st, rules }, _) = resign_checked(config, url, force).await?;
    let voting_secs = rules.min_voting_secs();
    let remove = vec![me.clone()];
    let payload = serde_json::to_value(CouncilProposePayload {
        network: st.network_id.clone(),
        epoch: st.epoch,
        sub_epoch: st.sub_epoch,
        add: Vec::new(),
        remove: remove.clone(),
        rules_version: None,
        reason: reason.to_string(),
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
    let rules_now = st.active_rules_version.max(crate::network::RULES_VERSION);
    Ok(Proposed {
        resolution_id: ev.event_id,
        epoch: st.epoch,
        sub_epoch: st.sub_epoch,
        me,
        add: Vec::new(),
        remove,
        rules_now,
        rules_then: rules_now,
        voting_secs,
        needed: st.needed,
        notice_ms: rules.notice_ms(),
        is_self_resignation: true,
        anchors_now: st.list.len(),
        no_longer_alone: false,
        base,
    })
}

/// The council rules of this network and where this node keeps its chain file.
fn chain_place(config: &Path) -> Result<(CouncilRules, std::path::PathBuf)> {
    db::backend::run_outside_tokio(|| {
        let cfg = Config::load(config)?;
        let Some(conn) = db::backend::open_cli_conn(&cfg)? else {
            bail!("database {} does not exist yet: start the node once first", cfg.node.db_path.display());
        };
        let genesis = db::genesis::read_or_compute_genesis_fingerprint_readonly(conn.as_ref())?;
        let net = NetworkParams::resolve(&cfg.network, &genesis)?;
        let rules = MembershipRules::from_network(&net).council;
        Ok((rules, council::ChainStore::path_for(&cfg.node.db_path)))
    })
}

/// This node's chain file (the decided steps of its anchor list), as the text `import_chain`
/// reads, and its fingerprint.
pub fn export_chain(config: &Path) -> Result<(String, String)> {
    let (_rules, path) = chain_place(config)?;
    let chain = council::ChainStore::read_file(&path)?
        .ok_or_else(|| anyhow!("no chain file at {} yet", path.display()))?;
    Ok((serde_json::to_string_pretty(&chain)?, chain.digest()))
}

/// Take in a chain file written by [`export_chain`] (checked step by step against this network's
/// rules). Returns the number of decided steps and the new fingerprint.
pub fn import_chain(config: &Path, file: &Path) -> Result<(usize, String)> {
    let (rules, path) = chain_place(config)?;
    let raw = std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
    let incoming: council::ChainState =
        serde_json::from_str(&raw).with_context(|| format!("{} is not a valid chain file", file.display()))?;
    let now = now_unix_ms();
    let chain = council::ChainStore::update_file(&path, |existing| {
        let mut c = existing.unwrap_or_else(|| council::ChainState::new(&rules, false, now));
        c.import(&rules, incoming, now)?;
        Ok((c.clone(), c))
    })?;
    if let Ok(cfg) = Config::load(config) {
        let _ = db::mirror_council_chain_for_config(&cfg, &chain);
    }
    Ok((chain.final_steps(), chain.digest()))
}
