use crate::db::{repo, stats as db_stats, IngestSource};
use crate::protocol::{
    day_index_to_cst_date, now_unix_ms, unix_ms_to_cst_day_index, ReconcileBucket, SignedEvent,
    SignedStatsRollup,
};
use crate::state::AppState;
use crate::trust::fetch_signed_trust_list;
use anyhow::Result;
use rand::seq::SliceRandom;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tracing::{debug, info, warn};

const MAX_RECONCILE_DEPTH: usize = 4;
const MAX_RECONCILE_REQUESTS: usize = 64;
const LEAF_PULL_THRESHOLD: u32 = 128;
const MAX_FAST_SYNC_PAGES: usize = 8;
const MAX_ROLLUP_SYNC_PAGES: usize = 8;
const ROLLUP_RESCAN_MIN_GAP_MS: u64 = 30 * 60 * 1000;
const MAX_OUTBOUND_JSON_BYTES: usize = 2 * 1024 * 1024; // 2 MB Gzip-bomb cap

async fn read_json_bounded<T: DeserializeOwned>(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<T> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            anyhow::bail!("remote peer response exceeded max size ({max_bytes} bytes)");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&buf)?)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedInfoResponse {
    pub protocol: String,
    pub node_pubkey: String,
    pub bridge_pubkey: String,
    pub genesis_hash: String,
    pub event_count: u64,
    pub latest_seq: u64,
    pub known_peers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedEventsPage {
    pub events: Vec<SignedEvent>,
    pub last_seq: u64,
    /// More matching events exist beyond this page (pages are capped by bytes as well as count).
    #[serde(default)]
    pub has_more: bool,
    /// For `prefix` paging: pass this as `after_id` to get the next page (the last row the server
    /// looked at, whether or not it could be returned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_after_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedAnnounceRequest {
    pub node_pubkey: String,
    #[serde(default)]
    pub public_url: String,
    pub latest_seq: u64,
    #[serde(default)]
    pub event_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedIngestResponse {
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedStatsRollupsPage {
    pub stats_root_hash: String,
    pub rollups: Vec<SignedStatsRollup>,
    /// `recv_seq` of the last rollup row covered by this page (cursor for the next request).
    #[serde(default)]
    pub last_seq: u64,
    /// Highest `recv_seq` the serving node has; lower than the caller's cursor means it was rebuilt.
    #[serde(default)]
    pub latest_seq: u64,
    #[serde(default)]
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedRollupIngestResponse {
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: usize,
    pub equivocations: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

pub fn spawn_background_loops(state: AppState) {
    // 1. Periodic async view counter flush + startup crash recovery for unsigned local rollups
    {
        let st = state.clone();
        let interval = Duration::from_secs(st.config.bsb_api.view_flush_interval_secs.max(5));
        tokio::spawn(async move {
            st.recover_unsigned_local_rollups().await;
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                st.flush_view_buffer_periodic().await;
            }
        });
    }

    // 1a. Sign whatever the periodic flush left unsigned (signing is spaced out per day)
    {
        let st = state.clone();
        let every = Duration::from_secs(st.config.stats.rollup_sign_interval_secs.max(30));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(every);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                st.recover_unsigned_local_rollups().await;
            }
        });
    }

    // 1b. Independent 60s expiry sweep for local/external TrustAttest `expires_at` rules
    {
        let st = state.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if let Ok(remat) = st.db.refresh_trust_expiry().await {
                    if remat > 0 {
                        info!("Expired trust rules refreshed; rematerialized {} segments", remat);
                    }
                }
            }
        });
    }

    // 2. Trust source polling loop (persisted locally; survives upstream 404/outage)
    if !state.config.trust_sources.is_empty() {
        let st = state.clone();
        tokio::spawn(async move {
            // Immediate pull on startup
            poll_all_trust_sources(&st).await;
            let min_poll = st
                .config
                .trust_sources
                .iter()
                .map(|s| s.poll_interval_secs)
                .min()
                .unwrap_or(300)
                .max(5);
            let mut ticker = tokio::time::interval(Duration::from_secs(min_poll));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                poll_all_trust_sources(&st).await;
            }
        });
    }

    if !state.config.federation.enabled {
        return;
    }

    // 3. Fast-path incremental cursor sync loop
    {
        let st = state.clone();
        let interval = Duration::from_secs(st.config.federation.sync_interval_secs.max(2));
        tokio::spawn(async move {
            // Brief startup jitter
            tokio::time::sleep(Duration::from_millis(500)).await;
            loop {
                sync_all_peers_fast(&st).await;
                tokio::time::sleep(interval).await;
            }
        });
    }

    // 4. Slow-path 65,536-bucket prefix-split reconciliation loop (partition healing & offline catchup)
    {
        let st = state.clone();
        let interval = Duration::from_secs(st.config.federation.reconcile_interval_secs.max(10));
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            loop {
                reconcile_all_peers(&st).await;
                tokio::time::sleep(interval).await;
            }
        });
    }

    // 5. Federated CRDT stats rollup sync loop (Byzantine-resistant network-wide skips & savedMs)
    if state.config.stats.enabled {
        let st = state.clone();
        let interval = Duration::from_secs(st.config.stats.rollup_sync_interval_secs.max(5));
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(4)).await;
            loop {
                sync_all_peers_stats_rollups(&st).await;
                tokio::time::sleep(interval).await;
            }
        });
    }
}

pub async fn poll_all_trust_sources(state: &AppState) {
    let active_names: HashSet<String> = state
        .config
        .trust_sources
        .iter()
        .map(|s| s.name.clone())
        .collect();
    let _ = state.db.sync_configured_trust_sources(active_names).await;

    for src in &state.config.trust_sources {
        match fetch_signed_trust_list(&state.http, src).await {
            Ok(list) => {
                let rules_count = list.rules.len();
                let list_updated_at = list.updated_at;
                match state
                    .db
                    .update_trust_source(src.name.clone(), src.weight, list)
                    .await
                {
                    Ok(remat) => {
                        state.trust_source_status.insert(
                            src.name.clone(),
                            crate::state::TrustSourceRuntimeStatus {
                                name: src.name.clone(),
                                url: src.url.clone(),
                                pubkey: src.pubkey.clone(),
                                weight: src.weight,
                                rules_count,
                                list_updated_at,
                                last_fetch_ok_ms: now_unix_ms(),
                                last_fetch_error: None,
                                using_cached_snapshot: false,
                            },
                        );
                        info!(
                            "Trust source '{}' refreshed (weight={}); rematerialized {} dirty segments",
                            src.name, src.weight, remat
                        );
                    }
                    Err(e) => warn!("Failed applying trust source '{}': {e}", src.name),
                }
            }
            Err(e) => {
                // Keep last persisted verified snapshot on network/404 failure!
                let err_msg = e.to_string();
                state
                    .trust_source_status
                    .entry(src.name.clone())
                    .and_modify(|st| {
                        st.last_fetch_error = Some(err_msg.clone());
                        st.using_cached_snapshot = st.last_fetch_ok_ms > 0;
                    })
                    .or_insert_with(|| crate::state::TrustSourceRuntimeStatus {
                        name: src.name.clone(),
                        url: src.url.clone(),
                        pubkey: src.pubkey.clone(),
                        weight: src.weight,
                        rules_count: 0,
                        list_updated_at: 0,
                        last_fetch_ok_ms: 0,
                        last_fetch_error: Some(err_msg),
                        using_cached_snapshot: false,
                    });
                warn!(
                    "Failed fetching trust source '{}' ({}): {e} — keeping persisted snapshot",
                    src.name, src.url
                );
            }
        }
    }
}

/// Run `job` for every given peer concurrently, each bounded by the per-peer round timeout, so one
/// slow or stalling peer can no longer delay everybody else's sync.
///
/// `affects_health`: whether success/failure of this job feeds the peer's reachability backoff.
/// (A peer that cannot serve statistics must not be backed off for event sync.)
async fn run_for_peers<F, Fut>(
    state: &AppState,
    peers: Vec<String>,
    what: &'static str,
    affects_health: bool,
    job: F,
) where
    F: Fn(AppState, String) -> Fut,
    Fut: std::future::Future<Output = Result<usize>> + Send + 'static,
{
    let round = Duration::from_secs(state.config.federation.peer_round_timeout_secs.max(5));
    let mut set = tokio::task::JoinSet::new();
    for url in peers {
        let st = state.clone();
        let fut = job(state.clone(), url.clone());
        set.spawn(async move {
            match tokio::time::timeout(round, fut).await {
                Ok(Ok(n)) => {
                    if affects_health {
                        st.peers.mark_ok(&url);
                    }
                    if n > 0 {
                        debug!("{what} with {url}: {n} new");
                    }
                }
                Ok(Err(e)) => {
                    let fails = if affects_health { st.peers.mark_fail(&url) } else { 0 };
                    debug!("{what} failed for {url} (fail #{fails}): {e}");
                }
                Err(_) => {
                    let fails = if affects_health { st.peers.mark_fail(&url) } else { 0 };
                    debug!("{what} timed out for {url} (fail #{fails})");
                }
            }
        });
    }
    while set.join_next().await.is_some() {}
}

pub async fn sync_all_peers_fast(state: &AppState) {
    let peers = state
        .peers
        .list_active_due(now_unix_ms())
        .into_iter()
        .map(|p| p.url)
        .collect();
    run_for_peers(state, peers, "fast sync", true, |st, url| async move {
        sync_one_peer_fast(&st, &url).await
    })
    .await;
}

/// Peers we exchange data with: reachable, not quarantined, and on the same genesis snapshot.
fn data_peer_urls(state: &AppState) -> Vec<String> {
    state
        .peers
        .list_active_due(now_unix_ms())
        .into_iter()
        // `node_pubkey` is set by the first successful `/fed/v1/info` exchange, which is also
        // where the genesis snapshot is compared.
        .filter(|p| !p.genesis_mismatch && p.node_pubkey.is_some())
        .map(|p| p.url)
        .collect()
}

/// Only provable misbehaviour counts against a peer: it relayed events whose hash or signature does
/// not verify. Events this node merely declined (ban, quota, proof-of-work level, clock, bridge
/// policy) say nothing about the peer and never stop the cursor.
fn penalize_if_invalid(state: &AppState, peer_url: &str, invalid: usize) {
    if invalid > 0 {
        let penalty = if invalid >= 10 { 3 } else { 2 };
        let bs = state.peers.penalize(peer_url, penalty);
        warn!(
            "Peer {} relayed {} events with a bad hash or signature (bad_score={})",
            peer_url, invalid, bs
        );
    }
}

pub async fn sync_one_peer_fast(state: &AppState, peer_url: &str) -> Result<usize> {
    // 1. Fetch peer info for peer discovery, RTT measurement & genesis check (bounded to 2 MB)
    let t0 = std::time::Instant::now();
    let info_url = format!("{peer_url}/fed/v1/info");
    let info_resp = state.http.get(&info_url).send().await?.error_for_status()?;
    let info: FedInfoResponse = read_json_bounded(info_resp, MAX_OUTBOUND_JSON_BYTES).await?;
    let rtt_ms = t0.elapsed().as_millis() as u64;

    if info.node_pubkey == state.node_kp.pubkey_hex() {
        return Ok(0);
    }

    if state.config.federation.enable_peer_discovery {
        for discovered in info.known_peers.iter().take(32) {
            state.peers.add_discovered(discovered);
        }
    }

    // 2. Load persisted cursor; reset to 0 if remote rebuilt its DB (`latest_seq < cursor`)
    //    or rotated its `node_pubkey`.
    let purl = peer_url.to_string();
    let (stored_pk, mut cursor, _fails, _stored_bad) = state
        .db
        .reader
        .with_conn(move |conn| repo::load_peer_cursor(conn, &purl))
        .await?;

    // Nodes that imported different genesis snapshots would show different results for the same
    // segment IDs without any hint to the user, so by default they do not exchange data.
    let genesis_mismatch = state.config.federation.require_genesis_match
        && info.genesis_hash != *state.db.genesis_hash;
    state.peers.set_genesis_mismatch(peer_url, genesis_mismatch);
    if genesis_mismatch {
        debug!(
            "Peer {} has a different genesis snapshot ({} vs ours {}); not syncing",
            peer_url, info.genesis_hash, state.db.genesis_hash
        );
        state.peers.record_handshake_telemetry(
            peer_url,
            info.node_pubkey,
            info.genesis_hash,
            info.event_count,
            info.latest_seq,
            cursor,
            rtt_ms,
        );
        return Ok(0);
    }

    if info.latest_seq < cursor || (!stored_pk.is_empty() && stored_pk != info.node_pubkey) {
        info!(
            "Peer {} sequence/pubkey reset detected (cursor={} -> remote latest_seq={}); resetting cursor to 0",
            peer_url, cursor, info.latest_seq
        );
        cursor = 0;
    }

    if info.latest_seq <= cursor {
        state.peers.record_handshake_telemetry(
            peer_url,
            info.node_pubkey,
            info.genesis_hash,
            info.event_count,
            info.latest_seq,
            cursor,
            rtt_ms,
        );
        return Ok(0);
    }

    let mut total_accepted = 0usize;
    let mut round_fetched = 0usize;
    let mut round_useful = 0usize;
    for _ in 0..MAX_FAST_SYNC_PAGES {
        let url = format!("{peer_url}/fed/v1/events?since_seq={cursor}&limit=500");
        let resp = state.http.get(&url).send().await?.error_for_status()?;
        let page: FedEventsPage = read_json_bounded(resp, MAX_OUTBOUND_JSON_BYTES).await?;

        let fetched_len = page.events.len();
        if fetched_len > 0 {
            let res = state
                .verify_and_ingest_batch(page.events, IngestSource::PeerPull)
                .await?;
            total_accepted += res.accepted;
            round_fetched += fetched_len;
            round_useful += res.accepted + res.duplicates;
            penalize_if_invalid(state, peer_url, res.invalid);
        }

        // The cursor always moves past what was offered, whatever this node decided to keep, and
        // is saved after every page: if this round is cut short (per-peer time limit, shutdown),
        // the next one continues from here instead of downloading the same pages again.
        if page.last_seq > cursor {
            cursor = page.last_seq;
            state
                .db
                .update_peer_cursor(
                    peer_url.to_string(),
                    info.node_pubkey.clone(),
                    cursor,
                    0,
                    state.peers.current_bad_score(peer_url),
                )
                .await?;
        } else {
            break;
        }
        if !(page.has_more || fetched_len >= 500) {
            break;
        }
    }

    state.peers.record_handshake_telemetry(
        peer_url,
        info.node_pubkey,
        info.genesis_hash,
        info.event_count,
        info.latest_seq,
        cursor,
        rtt_ms,
    );
    // Nothing in a whole page or more was of any use to this node. That is not an offence, but it
    // is not worth fetching every few seconds either: report it as a failed round so the ordinary
    // exponential backoff applies (the cursor has already moved on).
    if round_fetched >= 500 && round_useful == 0 {
        anyhow::bail!("peer served {round_fetched} events, none of which this node keeps");
    }
    Ok(total_accepted)
}

pub async fn reconcile_all_peers(state: &AppState) {
    let peers = data_peer_urls(state);
    run_for_peers(state, peers, "bucket-split reconcile", true, |st, url| async move {
        let n = reconcile_with_peer(&st, &url).await?;
        if n > 0 {
            info!("Bucket-split reconcile with {} healed {} missing events", url, n);
        }
        Ok(n)
    })
    .await;
}

fn is_valid_child_bucket_prefix(parent: &str, child: &str) -> bool {
    if parent.len() == 4 {
        return child == parent;
    }
    child.len() == parent.len() + 1
        && child.starts_with(parent)
        && child
            .as_bytes()
            .last()
            .map(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            .unwrap_or(false)
}

/// Adaptive 16-way BFS bucket-split set reconciliation against a remote peer.
/// Uses trailing 2-byte buckets (immune to leading-zero PoW collapse), strict remote bucket validation,
/// and paginated `after_id` leaf pulls bounded by `MAX_RECONCILE_REQUESTS`.
///
/// Buckets are visited in a different random order every round. Some buckets differ for good
/// (events one side declines to store); with a fixed order those would use up the request budget
/// first on every round and the buckets behind them would never be reached.
pub async fn reconcile_with_peer(state: &AppState, peer_url: &str) -> Result<usize> {
    let mut queue: VecDeque<String> = VecDeque::new();
    queue.push_back(String::new());
    let mut requests_used = 0usize;
    let mut total_accepted = 0usize;

    while let Some(prefix) = queue.pop_front() {
        if requests_used >= MAX_RECONCILE_REQUESTS {
            break;
        }
        requests_used += 1;

        let url = format!("{peer_url}/fed/v1/reconcile?prefix={prefix}");
        let resp = state.http.get(&url).send().await?.error_for_status()?;
        let mut remote_buckets: Vec<ReconcileBucket> =
            read_json_bounded(resp, MAX_OUTBOUND_JSON_BYTES).await?;

        if remote_buckets.len() > 16 {
            let bs = state.peers.penalize(peer_url, 3);
            warn!(
                "Peer {} returned oversized reconcile bucket list (len={}, bad_score={})",
                peer_url,
                remote_buckets.len(),
                bs
            );
            break;
        }
        remote_buckets.shuffle(&mut rand::thread_rng());

        let local_buckets = state
            .db
            .reconcile_index
            .read()
            .unwrap()
            .query_children(&prefix)?;

        let mut seen_children = HashSet::new();
        for rb in remote_buckets {
            if !is_valid_child_bucket_prefix(&prefix, &rb.prefix)
                || !seen_children.insert(rb.prefix.clone())
            {
                let bs = state.peers.penalize(peer_url, 3);
                warn!(
                    "Peer {} returned invalid/duplicate bucket prefix '{}' under '{}' (bad_score={})",
                    peer_url, rb.prefix, prefix, bs
                );
                return Ok(total_accepted);
            }

            let lb = local_buckets.iter().find(|b| b.prefix == rb.prefix);
            let same = lb
                .map(|l| l.count == rb.count && l.xor_hash == rb.xor_hash)
                .unwrap_or(false);
            if same || rb.count == 0 {
                continue;
            }
            let local_cnt = lb.map(|l| l.count).unwrap_or(0);
            let depth = rb.prefix.len();

            if depth >= MAX_RECONCILE_DEPTH || rb.count.saturating_add(local_cnt) <= LEAF_PULL_THRESHOLD {
                // Paginate leaf bucket pulls using `after_id` so large buckets still converge
                let mut after_id: Option<String> = None;
                let mut pulled_any_in_leaf = false;
                loop {
                    if requests_used >= MAX_RECONCILE_REQUESTS {
                        break;
                    }
                    requests_used += 1;
                    let ev_url = match &after_id {
                        Some(aid) => format!(
                            "{peer_url}/fed/v1/events?prefix={}&after_id={aid}&limit=500",
                            rb.prefix
                        ),
                        None => format!("{peer_url}/fed/v1/events?prefix={}&limit=500", rb.prefix),
                    };
                    let resp = state.http.get(&ev_url).send().await?.error_for_status()?;
                    let page: FedEventsPage =
                        read_json_bounded(resp, MAX_OUTBOUND_JSON_BYTES).await?;

                    if page.events.is_empty() {
                        // Rows the peer could not decode: step over them and keep going.
                        if page.has_more
                            && page.next_after_id.is_some()
                            && page.next_after_id != after_id
                        {
                            after_id = page.next_after_id;
                            continue;
                        }
                        if !pulled_any_in_leaf && rb.count > 0 {
                            let bs = state.peers.penalize(peer_url, 3);
                            warn!(
                                "Peer {} returned fraudulent empty leaf for bucket '{}' (claimed count={}, bad_score={})",
                                peer_url, rb.prefix, rb.count, bs
                            );
                            return Ok(total_accepted);
                        }
                        break;
                    }
                    pulled_any_in_leaf = true;
                    let page_len = page.events.len();
                    let has_more = page.has_more || page_len >= 500;
                    let last_id = page
                        .next_after_id
                        .clone()
                        .or_else(|| page.events.last().map(|e| e.event_id.clone()));

                    let res = state
                        .verify_and_ingest_batch(page.events, IngestSource::PeerPull)
                        .await?;
                    total_accepted += res.accepted;
                    if res.invalid > 0 {
                        penalize_if_invalid(state, peer_url, res.invalid);
                        return Ok(total_accepted);
                    }
                    if !has_more {
                        break;
                    }
                    match last_id {
                        Some(id) if after_id.as_deref() != Some(id.as_str()) => {
                            after_id = Some(id);
                        }
                        _ => break,
                    }
                }
            } else {
                queue.push_back(rb.prefix);
            }
        }
    }
    Ok(total_accepted)
}

/// Lightweight announce push: sends at most 64 event_ids so peers fetch only missing IDs.
pub async fn broadcast_announce(state: &AppState, latest_seq: u64, event_ids: Vec<String>) {
    let ids: Vec<String> = event_ids.into_iter().take(64).collect();
    if ids.is_empty() {
        return;
    }
    let payload = FedAnnounceRequest {
        node_pubkey: state.node_kp.pubkey_hex(),
        public_url: state.config.node.public_url.clone(),
        latest_seq,
        event_ids: ids,
    };
    for url in data_peer_urls(state) {
        let url = format!("{url}/fed/v1/announce");
        let http = state.http.clone();
        let body = payload.clone();
        tokio::spawn(async move {
            let _ = http.post(&url).json(&body).send().await;
        });
    }
}

/// An announce is unauthenticated, so before an unknown URL becomes a peer it has to answer
/// `/fed/v1/info` as a node that claims the announced public key. This keeps third parties from
/// pointing our sync loops at arbitrary web servers.
pub async fn handshake_and_add_peer(state: &AppState, peer_url: &str, claimed_pubkey: &str) -> bool {
    let info_url = format!("{peer_url}/fed/v1/info");
    let Ok(resp) = state.http.get(&info_url).send().await else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }
    let Ok(info) = read_json_bounded::<FedInfoResponse>(resp, MAX_OUTBOUND_JSON_BYTES).await else {
        return false;
    };
    if info.protocol != "bsb-mesh/v1"
        || info.node_pubkey != claimed_pubkey
        || info.node_pubkey == state.node_kp.pubkey_hex()
    {
        return false;
    }
    if state.config.federation.require_genesis_match
        && info.genesis_hash != *state.db.genesis_hash
    {
        return false;
    }
    state.peers.add_discovered(peer_url);
    true
}

/// Trigger immediate targeted pull of specific missing event_ids from an announcing peer.
pub async fn pull_specific_events(state: AppState, peer_url: String, missing_ids: Vec<String>) {
    if missing_ids.is_empty() {
        return;
    }
    let csv_ids = missing_ids
        .into_iter()
        .take(64)
        .collect::<Vec<_>>()
        .join(",");
    let url = format!("{peer_url}/fed/v1/events?ids={csv_ids}");
    if let Ok(resp) = state.http.get(&url).send().await {
        if !resp.status().is_success() {
            return;
        }
        if let Ok(page) = read_json_bounded::<FedEventsPage>(resp, MAX_OUTBOUND_JSON_BYTES).await {
            if let Ok(res) = state
                .verify_and_ingest_batch(page.events, IngestSource::PeerPull)
                .await
            {
                penalize_if_invalid(&state, &peer_url, res.invalid);
                if res.accepted > 0 {
                    debug!("Pulled {} announced events from {}", res.accepted, peer_url);
                }
            }
        }
    }
}

pub async fn sync_all_peers_stats_rollups(state: &AppState) {
    let peers = data_peer_urls(state);
    run_for_peers(state, peers, "stats rollup sync", false, |st, url| async move {
        sync_one_peer_stats_rollups(&st, &url).await
    })
    .await;
}

/// Pull signed daily stats rollups from a peer, page by page along the peer's `recv_seq` cursor,
/// run the Byzantine defense funnel, and merge deterministically via LWW-CRDT.
pub async fn sync_one_peer_stats_rollups(state: &AppState, peer_url: &str) -> Result<usize> {
    let age = state.config.stats.max_rollup_age_days.max(1) as i64;
    let since_idx = unix_ms_to_cst_day_index(now_unix_ms()) - age;
    let since_date = day_index_to_cst_date(since_idx);
    let mut cursor = state.peers.rollup_cursor(peer_url);
    let mut total_accepted = 0usize;
    let mut caught_up = false;

    for page_no in 0..MAX_ROLLUP_SYNC_PAGES {
        let url =
            format!("{peer_url}/fed/v1/stats/rollups?since_date={since_date}&since_seq={cursor}");
        let resp = state.http.get(&url).send().await?.error_for_status()?;
        let page: FedStatsRollupsPage = read_json_bounded(resp, MAX_OUTBOUND_JSON_BYTES).await?;

        if page.latest_seq < cursor {
            // The peer rebuilt its database: start over from the beginning.
            cursor = 0;
            state.peers.set_rollup_cursor(peer_url, 0);
            continue;
        }

        if page_no == 0 && !page.stats_root_hash.is_empty() {
            let policy = state.stats_policy();
            let local_root = state
                .db
                .reader
                .with_conn(move |conn| db_stats::query_stats_root_hash(conn, &policy))
                .await?;
            if page.stats_root_hash == local_root {
                return Ok(0);
            }
        }

        if !page.rollups.is_empty() {
            let res = state.verify_and_merge_rollups(page.rollups).await?;
            total_accepted += res.accepted;
            if res.invalid > 0 {
                let bs = state.peers.penalize(peer_url, 2);
                warn!(
                    "Peer {} relayed {} stats rollups with a bad hash or signature (bad_score={})",
                    peer_url, res.invalid, bs
                );
            }
            // Two different rollups with the same revision are the *authoring* node's doing; the
            // peer that relays one of them is not at fault and is not penalized.
            if res.equivocations > 0 {
                debug!(
                    "{} equivocating stats rollups seen via {} (author-side, relay not penalized)",
                    res.equivocations, peer_url
                );
            }
        }

        if page.last_seq > cursor {
            cursor = page.last_seq;
            state.peers.set_rollup_cursor(peer_url, cursor);
        }
        if !page.has_more {
            caught_up = true;
            break;
        }
    }

    // The cursor has passed everything the peer has, this pass brought nothing, and yet the two
    // sides do not agree (otherwise the root-hash shortcut above would have returned). What this
    // node accepts can change after the cursor moved on (a trust list arrived, a node became
    // trusted, a clock was fixed), so every so often the window is read again from the start.
    // Duplicates are free, and the rewind is rate-limited per peer.
    if caught_up && total_accepted == 0 && state.peers.rewind_rollup_cursor(peer_url, ROLLUP_RESCAN_MIN_GAP_MS) {
        debug!("Stats roots still differ with {peer_url}; next round re-reads its rollup window");
    }
    Ok(total_accepted)
}

pub fn build_fed_info(state: &AppState) -> FedInfoResponse {
    FedInfoResponse {
        protocol: "bsb-mesh/v1".to_string(),
        node_pubkey: state.node_kp.pubkey_hex(),
        bridge_pubkey: state.bridge_kp.pubkey_hex(),
        genesis_hash: state.db.genesis_hash.as_ref().clone(),
        event_count: state.db.reconcile_index.read().unwrap().total_count(),
        latest_seq: state.db.latest_seq.load(Ordering::Relaxed),
        known_peers: state.peers.healthy_urls(16),
    }
}
