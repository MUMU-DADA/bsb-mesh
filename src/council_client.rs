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
    self, now_unix_ms, CouncilVoteChoice, CouncilVotePayload, EventKind, EventOrigin, SignedEvent,
};
use crate::trust::MembershipRules;
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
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
