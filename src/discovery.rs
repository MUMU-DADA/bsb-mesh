//! Where clients can be sent.
//!
//! A node has two addresses: `public_url` belongs to this one node (peers check that its key
//! answers there), `service_url` is where clients go and may be shared by several nodes. Each
//! node says where it serves clients in a signed statement (kind `service`). Every node then
//! looks for itself whether something usable answers there, and only hands out addresses that
//! did (`GET /mesh/v1/nodes`). A client starts at any address it knows, takes the list and moves
//! on when one fails.
//!
//! Nothing here enters the network's results.

use crate::db::{
    node_census as db_census, profiles as db_profiles, statements as db_statements,
};
use crate::federation::read_json_bounded;
use crate::protocol::unix_ms_to_cst_date;
use crate::state::{is_allowed_peer_url, AppState};
use crate::statements::{ServiceBody, StatementBody, StatementKind, SERVICE_RENEW_MS};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;
use std::time::{Duration, Instant};
use tracing::debug;

/// Seconds between two rounds of looking.
pub const ROUND_SECS: u64 = 300;
/// An address is handed out for this long after it last answered.
const LISTED_FOR_MS: u64 = 3 * ROUND_SECS * 1000;
/// Most addresses looked at, and how many at a time.
const MAX_ADDRESSES: usize = 64;
const PROBES_AT_ONCE: usize = 4;
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_PROBE_BYTES: usize = 256 * 1024;
/// Longest pause before an address that keeps failing is tried again.
const MAX_PAUSE_MS: u64 = 6 * 3600 * 1000;

#[derive(Debug, Clone, Default)]
struct Seen {
    nodes: BTreeSet<String>,
    last_ok_ms: u64,
    next_try_ms: u64,
    fails: u32,
    version: String,
    /// The newest rule set the program at this address can follow; 0: it did not say.
    rules_max: u32,
    sites: Vec<String>,
}

#[derive(Debug, Default)]
pub struct ServiceDirectory {
    seen: RwLock<BTreeMap<String, Seen>>,
}

/// What is read of the answer of `GET /mesh/v1/network`.
#[derive(Debug, Deserialize)]
struct ProbeAnswer {
    network_id: String,
    node_pubkey: String,
    established: bool,
    rules_supported: bool,
    #[serde(default)]
    version: String,
    /// (Programs up to 0.1.7 do not say.)
    #[serde(default)]
    max_supported_rules_version: u32,
    #[serde(default)]
    enabled_services: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ServiceNode {
    pub node_pubkey: String,
    pub name: String,
    pub is_anchor: bool,
    /// How to reach whoever runs the node (an e-mail address or an `https://` page), when its
    /// operator published one: the anchor nodes' are where to appeal against a ban.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub contact: String,
}

#[derive(Debug, Serialize)]
pub struct ServiceAddress {
    pub url: String,
    /// An anchor node names this address. (A community node may answer whatever it likes: send
    /// people only to addresses with `by_anchor` unless they chose otherwise.)
    pub by_anchor: bool,
    /// The nodes that say they serve clients there.
    pub nodes: Vec<ServiceNode>,
    pub sites: Vec<String>,
    pub version: String,
    /// The newest rule set the program at this address can follow, as it says itself; `0` when
    /// it does not say (a program from before this was reported). Before the anchor nodes put
    /// a new rule set in force, every address should show at least that number here.
    pub max_supported_rules_version: u32,
    pub last_ok_ms: u64,
}

/// Say where this node serves clients, if that is new or was last said a while ago.
pub async fn publish_own_service(state: &AppState) -> Result<bool> {
    let url = state.config.node.effective_service_url();
    let me = state.node_kp.pubkey_hex();
    let current = state
        .db
        .reader
        .with_db(move |conn| db_statements::load_statement(conn, StatementKind::Service, &me))
        .await?;
    let body = StatementBody::Service(ServiceBody { url: url.clone() });
    let renew = match &current {
        None if url.is_empty() => return Ok(false),
        Some(cur) if cur.body().as_ref() == Some(&body) => {
            // (An address taken back need not be repeated.)
            if url.is_empty() || state.now_ms() < cur.updated_at.saturating_add(SERVICE_RENEW_MS) {
                return Ok(false);
            }
            true
        }
        _ => false,
    };
    Ok(state.publish_own_statement(body, None, renew).await?.1)
}

/// The addresses worth looking at: those named by anchor nodes, or by nodes an anchor node has
/// seen at work since yesterday. (Anybody can make a key and name any address; being seen takes
/// running a node, and is limited per IP address.)
async fn named_addresses(state: &AppState) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let trust = state.db.current_trust();
    let now_ms = state.now_ms();
    let since = unix_ms_to_cst_date(now_ms.saturating_sub(86_400_000));
    let me = state.node_kp.pubkey_hex();
    let reject_private = state.config.federation.reject_private_peers;
    state
        .db
        .reader
        .with_db(move |conn| {
            let at_work = db_census::recently_witnessed_nodes(conn, &trust, &since)?;
            let mut named: Vec<(bool, String, BTreeSet<String>)> = Vec::new();
            for (url, nodes) in db_statements::announced_services(conn, &trust, now_ms)? {
                let nodes: BTreeSet<String> = nodes
                    .into_iter()
                    .filter(|n| *n == me || trust.is_anchor(n) || at_work.contains(n))
                    .collect();
                if !nodes.is_empty() && is_allowed_peer_url(&url, reject_private) {
                    let by_anchor = nodes.iter().any(|n| trust.is_anchor(n));
                    named.push((by_anchor, url, nodes));
                }
            }
            named.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            named.truncate(MAX_ADDRESSES);
            Ok(named.into_iter().map(|(_, url, nodes)| (url, nodes)).collect())
        })
        .await
}

async fn probe(state: &AppState, url: &str, nodes: &BTreeSet<String>) -> Result<ProbeAnswer> {
    let resp = state
        .http
        .get(format!("{url}/mesh/v1/network"))
        .timeout(PROBE_TIMEOUT)
        .send()
        .await?
        .error_for_status()?;
    let a: ProbeAnswer = read_json_bounded(resp, MAX_PROBE_BYTES).await?;
    anyhow::ensure!(a.network_id == state.db.network.network_id, "another network");
    anyhow::ensure!(a.established && a.rules_supported, "not ready to serve");
    anyhow::ensure!(nodes.contains(&a.node_pubkey), "a node answers that does not name this address");
    Ok(a)
}

/// One round: look at every address that is due.
pub async fn refresh(state: &AppState) -> Result<()> {
    let named = named_addresses(state).await?;
    let now_ms = state.now_ms();
    let due: Vec<(String, BTreeSet<String>)> = {
        let mut seen = state.services.seen.write().unwrap();
        seen.retain(|url, _| named.contains_key(url));
        for (url, nodes) in &named {
            seen.entry(url.clone()).or_default().nodes = nodes.clone();
        }
        named
            .into_iter()
            .filter(|(url, _)| seen.get(url).is_some_and(|s| s.next_try_ms <= now_ms))
            .collect()
    };
    for chunk in due.chunks(PROBES_AT_ONCE) {
        let mut set = tokio::task::JoinSet::new();
        for (url, nodes) in chunk.iter().cloned() {
            let st = state.clone();
            set.spawn(async move {
                let t0 = Instant::now();
                let res = probe(&st, &url, &nodes).await;
                (url, res, t0.elapsed())
            });
        }
        while let Some(Ok((url, res, took))) = set.join_next().await {
            let now_ms = state.now_ms();
            let mut seen = state.services.seen.write().unwrap();
            let Some(s) = seen.get_mut(&url) else { continue };
            match res {
                Ok(a) => {
                    s.last_ok_ms = now_ms;
                    s.next_try_ms = 0;
                    s.fails = 0;
                    s.version = a.version.chars().filter(|c| c.is_ascii_graphic()).take(32).collect();
                    s.rules_max = a.max_supported_rules_version;
                    s.sites = a
                        .enabled_services
                        .iter()
                        .filter_map(|n| crate::sites::lookup_site_exact(n))
                        .map(|site| site.name.to_string())
                        .collect();
                }
                Err(e) => {
                    debug!("service address {url} is not usable ({took:?}): {e}");
                    s.fails = s.fails.saturating_add(1);
                    // The first failure is looked at again next round; after that ever later.
                    let pause = (ROUND_SECS * 1000) << s.fails.saturating_sub(1).min(8);
                    if s.fails > 1 {
                        s.next_try_ms = now_ms.saturating_add(pause.min(MAX_PAUSE_MS));
                    }
                }
            }
        }
    }
    Ok(())
}

/// The addresses that answered lately: anchor nodes' first, then by address.
pub async fn listing(state: &AppState) -> Result<Vec<ServiceAddress>> {
    let now_ms = state.now_ms();
    let seen: Vec<(String, Seen)> = state
        .services
        .seen
        .read()
        .unwrap()
        .iter()
        .filter(|(_, s)| s.last_ok_ms > 0 && s.last_ok_ms.saturating_add(LISTED_FOR_MS) >= now_ms)
        .map(|(url, s)| (url.clone(), s.clone()))
        .collect();
    let trust = state.db.current_trust();
    let keys: Vec<String> = seen.iter().flat_map(|(_, s)| s.nodes.iter().cloned()).collect();
    let trust_q = trust.clone();
    let (names, contacts) = state
        .db
        .reader
        .with_db(move |conn| {
            let names =
                db_profiles::load_display_profiles_for_subjects(conn, &trust_q, None, &keys, &[])?;
            let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
            let contacts = db_statements::contacts_of(conn, &trust_q, &refs)?;
            Ok((names, contacts))
        })
        .await?;
    let mut out: Vec<ServiceAddress> = seen
        .into_iter()
        .map(|(url, s)| ServiceAddress {
            url,
            by_anchor: s.nodes.iter().any(|n| trust.is_anchor(n)),
            nodes: s
                .nodes
                .into_iter()
                .filter(|n| !trust.is_banned(n))
                .map(|n| ServiceNode {
                    name: names.resolve_node_name(&n),
                    is_anchor: trust.is_anchor(&n),
                    contact: contacts.get(&n).cloned().unwrap_or_default(),
                    node_pubkey: n,
                })
                .collect(),
            sites: s.sites,
            version: s.version,
            max_supported_rules_version: s.rules_max,
            last_ok_ms: s.last_ok_ms,
        })
        .filter(|a| !a.nodes.is_empty())
        .collect();
    out.sort_by_key(|a| (!a.by_anchor, a.url.clone()));
    Ok(out)
}
