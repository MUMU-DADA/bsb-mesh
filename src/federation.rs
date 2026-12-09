use crate::db::{repo, stats as db_stats};
use crate::protocol::{
    day_index_to_cst_date, now_unix_ms, unix_ms_to_cst_day_index, ReconcileBucket, SignedEvent,
    SignedStatsRollup,
};
use crate::state::AppState;
use crate::trust::fetch_signed_trust_list;
use anyhow::Result;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tracing::{debug, info, warn};

const MAX_RECONCILE_DEPTH: usize = 4;
const MAX_RECONCILE_REQUESTS: usize = 64;
const LEAF_PULL_THRESHOLD: u32 = 128;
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
                st.flush_view_buffer().await;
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

pub async fn sync_all_peers_fast(state: &AppState) {
    let peers = state.peers.list_active_due(now_unix_ms());
    for peer in peers {
        if let Err(e) = sync_one_peer_fast(state, &peer.url).await {
            let fails = state.peers.mark_fail(&peer.url);
            debug!("Fast sync failed for {} (fail #{}): {e}", peer.url, fails);
        } else {
            state.peers.mark_ok(&peer.url);
        }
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
        for discovered in &info.known_peers {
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
    for _ in 0..4 {
        let url = format!("{peer_url}/fed/v1/events?since_seq={cursor}&limit=500");
        let resp = state.http.get(&url).send().await?.error_for_status()?;
        let page: FedEventsPage = read_json_bounded(resp, MAX_OUTBOUND_JSON_BYTES).await?;

        if page.events.is_empty() {
            break;
        }
        let fetched_len = page.events.len();
        let res = state.verify_and_ingest_batch(page.events, true).await?;
        total_accepted += res.accepted;

        // Penalize ANY rejected events (prevents "1 dup + 499 forged" penalty bypass!)
        if res.rejected > 0 {
            let penalty = if res.rejected >= 10 { 3 } else { 2 };
            let bs = state.peers.penalize(peer_url, penalty);
            warn!(
                "Peer {} sent {} rejected events (bad_score={})",
                peer_url, res.rejected, bs
            );
            let _ = state
                .db
                .update_peer_cursor(peer_url.to_string(), info.node_pubkey.clone(), cursor, 0, bs)
                .await;
            break;
        }

        if page.last_seq > cursor {
            cursor = page.last_seq;
        } else {
            break;
        }
        if fetched_len < 500 {
            break;
        }
    }

    let latest_bad = state.peers.current_bad_score(peer_url);
    state
        .db
        .update_peer_cursor(
            peer_url.to_string(),
            info.node_pubkey.clone(),
            cursor,
            0,
            latest_bad,
        )
        .await?;
    state.peers.record_handshake_telemetry(
        peer_url,
        info.node_pubkey,
        info.genesis_hash,
        info.event_count,
        info.latest_seq,
        cursor,
        rtt_ms,
    );
    Ok(total_accepted)
}

pub async fn reconcile_all_peers(state: &AppState) {
    let peers = state.peers.list_active_due(now_unix_ms());
    for peer in peers {
        match reconcile_with_peer(state, &peer.url).await {
            Ok(n) => {
                state.peers.mark_ok(&peer.url);
                if n > 0 {
                    info!("Bucket-split reconcile with {} healed {} missing events", peer.url, n);
                }
            }
            Err(e) => {
                let fails = state.peers.mark_fail(&peer.url);
                debug!("Reconcile failed for {} (fail #{}): {e}", peer.url, fails);
            }
        }
    }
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
        let remote_buckets: Vec<ReconcileBucket> =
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

            if depth >= MAX_RECONCILE_DEPTH || (rb.count + local_cnt) <= LEAF_PULL_THRESHOLD {
                // Paginate leaf bucket pulls using `after_id` so buckets > 500 events still converge 100%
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
                    let last_id = page.events.last().map(|e| e.event_id.clone());

                    let res = state.verify_and_ingest_batch(page.events, true).await?;
                    total_accepted += res.accepted;
                    if res.rejected > 0 {
                        state.peers.penalize(peer_url, 3);
                        return Ok(total_accepted);
                    }
                    if page_len < 500 {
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
    let peers = state.peers.list_active_due(now_unix_ms());
    for peer in peers {
        let url = format!("{}/fed/v1/announce", peer.url);
        let http = state.http.clone();
        let body = payload.clone();
        tokio::spawn(async move {
            let _ = http.post(&url).json(&body).send().await;
        });
    }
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
    match state.http.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(page) = read_json_bounded::<FedEventsPage>(resp, MAX_OUTBOUND_JSON_BYTES).await {
                if let Ok(res) = state.verify_and_ingest_batch(page.events, true).await {
                    if res.rejected > 0 {
                        state.peers.penalize(&peer_url, 2);
                    }
                    if res.accepted > 0 {
                        debug!("Pulled {} announced events from {}", res.accepted, peer_url);
                    }
                }
            }
        }
        _ => {
            let _ = sync_one_peer_fast(&state, &peer_url).await;
        }
    }
}

pub async fn sync_all_peers_stats_rollups(state: &AppState) {
    let peers = state.peers.list_active_due(now_unix_ms());
    for peer in peers {
        match sync_one_peer_stats_rollups(state, &peer.url).await {
            Ok(n) => {
                if n > 0 {
                    debug!("Synced {} signed stats rollups from {}", n, peer.url);
                }
            }
            Err(e) => {
                debug!("Stats rollup sync failed for {}: {e}", peer.url);
            }
        }
    }
}

/// Pull signed daily stats rollups from a peer (using incremental `since_updated_at` when available),
/// run the 6-layer Byzantine defense funnel, and merge deterministically via LWW-CRDT.
pub async fn sync_one_peer_stats_rollups(state: &AppState, peer_url: &str) -> Result<usize> {
    let age = state.config.stats.max_rollup_age_days.max(1) as i64;
    let since_idx = unix_ms_to_cst_day_index(now_unix_ms()) - age;
    let since_date = day_index_to_cst_date(since_idx);
    let last_upd = state.peers.last_rollup_sync_ms(peer_url);

    let url = if last_upd > 0 {
        format!("{peer_url}/fed/v1/stats/rollups?since_date={since_date}&since_updated_at={last_upd}")
    } else {
        format!("{peer_url}/fed/v1/stats/rollups?since_date={since_date}")
    };

    let resp = state.http.get(&url).send().await?.error_for_status()?;
    let mut page: FedStatsRollupsPage = read_json_bounded(resp, MAX_OUTBOUND_JSON_BYTES).await?;

    let policy = state.stats_policy();
    let local_summary = state
        .db
        .reader
        .with_conn(move |conn| db_stats::query_stats_rollup_summary(conn, &policy))
        .await?;
    if !page.stats_root_hash.is_empty() && page.stats_root_hash == local_summary.stats_root_hash {
        return Ok(0);
    }

    // If incremental pull returned empty yet root hashes still diverge (e.g., trust policy change or missed peer),
    // fall back once to full active-window pull.
    if page.rollups.is_empty() && last_upd > 0 {
        let full_url = format!("{peer_url}/fed/v1/stats/rollups?since_date={since_date}");
        let resp2 = state.http.get(&full_url).send().await?.error_for_status()?;
        page = read_json_bounded(resp2, MAX_OUTBOUND_JSON_BYTES).await?;
    }

    if page.rollups.is_empty() {
        return Ok(0);
    }

    let max_seen_upd = page
        .rollups
        .iter()
        .map(|r| r.updated_at)
        .max()
        .unwrap_or(0);

    let res = state.verify_and_merge_rollups(page.rollups).await?;
    if res.rejected > 0 {
        let bs = state.peers.penalize(peer_url, 2);
        warn!(
            "Peer {} served {} rejected stats rollups (bad_score={})",
            peer_url, res.rejected, bs
        );
    } else if max_seen_upd > 0 {
        state.peers.set_last_rollup_sync_ms(peer_url, max_seen_upd);
    }
    if res.equivocations > 0 {
        let bs = state.peers.penalize(peer_url, 2);
        warn!(
            "Peer {} served {} equivocating/shrinking stats rollups (bad_score={})",
            peer_url, res.equivocations, bs
        );
    }
    Ok(res.accepted)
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
