use crate::api::bsb::{check_write_origin, client_ip_key};
use crate::db::backend::DbConnExt;
use crate::db::{
    node_census as db_census, profiles as db_profiles, repo, stats as db_stats, IngestSource,
};
use crate::federation::{
    build_fed_info_presence, build_fed_info_with_challenge, handshake_and_add_peer,
    probe_peer_live_witness, pull_specific_events, FedAnnounceRequest, FedEventsPage,
    FedIngestResponse, FedNodeCensusPage, FedNodeChallengeResponse, FedProfilesPage,
    FedRollupIngestResponse, FedStatsRollupsPage, ProbeWitnessOutcome,
};
use crate::logging::{AuditInput, AuditKind, AuditReason, AuditRouteTemplate};
use crate::protocol::{
    day_index_to_cst_date, parse_cst_date, unix_ms_to_cst_date, unix_ms_to_cst_day_index,
    EventKind, NodeCensusEntry, NodeHeartbeatProof, NodeReachability, ProtocolError, SignedEvent,
    SignedNodeCensusRollup, SignedStatsRollup,
};
use crate::state::{
    is_allowed_peer_url, normalize_peer_url, AppState, MAX_BAD_SIGS_PER_IP_PER_MIN,
};
use axum::{
    extract::{ConnectInfo, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use tracing::error;

#[derive(Debug, Deserialize)]
pub struct FedInfoQuery {
    pub challenge: Option<String>,
    pub target_url: Option<String>,
}

pub async fn get_fed_info(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<FedInfoQuery>,
) -> Response {
    let Some(challenge) = q.challenge.filter(|s| !s.is_empty()) else {
        return Json(build_fed_info_presence(&state)).into_response();
    };
    if challenge.len() < 16
        || challenge.len() > 64
        || !challenge
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return (
            StatusCode::BAD_REQUEST,
            "challenge must be 16..=64 lowercase hex characters",
        )
            .into_response();
    }
    let bound_target_url = if let Some(raw_target) = q.target_url.filter(|s| !s.is_empty()) {
        let Some(norm_target) = normalize_peer_url(&raw_target) else {
            return (StatusCode::BAD_REQUEST, "invalid target_url").into_response();
        };
        let Some(own_public) = normalize_peer_url(&state.config.node.public_url) else {
            return (
                StatusCode::BAD_REQUEST,
                "target_url requested on node without configured public_url",
            )
                .into_response();
        };
        if norm_target != own_public {
            return (
                StatusCode::BAD_REQUEST,
                "target_url does not match this node's configured public_url",
            )
                .into_response();
        }
        Some(norm_target)
    } else {
        None
    };
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state.fed_challenge_limiter.allow(&ip_key, 60) {
        state
            .metrics
            .fed_ingress_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "challenge signing rate limit exceeded",
        )
            .into_response();
    }
    match build_fed_info_with_challenge(&state, challenge, bound_target_url).await {
        Ok(info) => Json(info).into_response(),
        Err(e) => {
            error!("get_fed_info challenge signing error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ReconcileQuery {
    #[serde(default)]
    pub prefix: String,
    pub scope: Option<String>,
}

fn canonicalize_scope(raw: &str) -> Result<&'static str, String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case(crate::sites::GLOBAL_SCOPE) {
        return Ok(crate::sites::GLOBAL_SCOPE);
    }
    crate::sites::lookup_site(trimmed)
        .map(|s| s.name)
        .ok_or_else(|| {
            format!(
                "invalid scope '{trimmed}' (expected global or one of: {})",
                crate::sites::supported_service_names().join(", ")
            )
        })
}

fn parse_scopes_filter(
    single: Option<&str>,
    csv: Option<&str>,
) -> Result<Option<Vec<String>>, String> {
    let mut out: Vec<String> = Vec::new();
    for raw in [single, csv].into_iter().flatten() {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let canon = canonicalize_scope(trimmed)?;
            if !out.iter().any(|x| x == canon) {
                out.push(canon.to_string());
            }
        }
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

fn parse_services_filter(
    single: Option<&str>,
    csv: Option<&str>,
) -> Result<Option<Vec<String>>, String> {
    let mut out: Vec<String> = Vec::new();
    for raw in [single, csv].into_iter().flatten() {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(site) = crate::sites::lookup_site(trimmed) else {
                return Err(format!(
                    "unsupported service '{trimmed}' (supported: {})",
                    crate::sites::supported_service_names().join(", ")
                ));
            };
            if !out.iter().any(|x| x == site.name) {
                out.push(site.name.to_string());
            }
        }
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

/// Zero-DB-I/O in-memory 65,536-bucket 16-way prefix-split reconciliation endpoint.
/// Supports optional `?scope=global|<Site>` for per-scope multi-site reconciliation.
pub async fn get_fed_reconcile(
    State(state): State<AppState>,
    Query(q): Query<ReconcileQuery>,
) -> Response {
    state
        .metrics
        .reconcile_queries_served
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let scope_opt = match q.scope.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => match canonicalize_scope(raw) {
            Ok(sc) => Some(sc),
            Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
        },
        None => None,
    };
    let res = {
        let idx = state.db.reconcile_index.read().unwrap();
        match scope_opt {
            Some(sc) => idx.query_children_scoped(Some(sc), &q.prefix),
            None => idx.query_children(&q.prefix),
        }
    };
    match res {
        Ok(buckets) => Json(buckets).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct FedEventsQuery {
    pub since_seq: Option<u64>,
    pub prefix: Option<String>,
    pub after_id: Option<String>,
    pub ids: Option<String>,
    pub scope: Option<String>,
    pub scopes: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    500
}

pub async fn get_fed_events(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<FedEventsQuery>,
) -> Response {
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state.fed_egress_limiter.allow(
        &ip_key,
        state.config.federation.max_outbound_pulls_per_ip_per_min,
    ) {
        state
            .metrics
            .egress_rate_limited
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return (StatusCode::TOO_MANY_REQUESTS, "Federation egress rate limit exceeded")
            .into_response();
    }
    state
        .metrics
        .egress_pulls_served
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    let limit = q.limit.clamp(1, 500);

    if let Some(ids_csv) = q.ids {
        let ids: Vec<String> = ids_csv
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s.len() == 64)
            .take(100)
            .collect();
        let res = state
            .db
            .reader
            .with_db(move |conn| repo::query_events_by_ids(conn, &ids))
            .await;
        return match res {
            Ok(events) => Json(FedEventsPage {
                events,
                last_seq: 0,
                has_more: false,
                next_after_id: None,
            })
            .into_response(),
            Err(e) => {
                error!("get_fed_events(ids) db error: {e}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
            }
        };
    }

    let scopes_opt = match parse_scopes_filter(q.scope.as_deref(), q.scopes.as_deref()) {
        Ok(s) => s,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };

    if let Some(prefix) = q.prefix {
        let prefix = prefix.to_ascii_lowercase();
        if prefix.is_empty()
            || prefix.len() > 4
            || !prefix.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return (StatusCode::BAD_REQUEST, "invalid bucket hex prefix (1..=4 hex chars)")
                .into_response();
        }
        let bucket_scope = scopes_opt.as_ref().and_then(|v| v.first().cloned());
        let after_id = q.after_id;
        let res = state
            .db
            .reader
            .with_db(move |conn| {
                repo::query_events_by_bucket_scoped(
                    conn,
                    bucket_scope.as_deref(),
                    &prefix,
                    after_id.as_deref(),
                    limit,
                )
            })
            .await;
        return match res {
            Ok(page) => Json(FedEventsPage {
                events: page.events,
                last_seq: 0,
                has_more: page.has_more,
                next_after_id: page.last_id,
            })
            .into_response(),
            Err(e) => {
                error!("get_fed_events(bucket) db error: {e}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
            }
        };
    }

    let since = q.since_seq.unwrap_or(0);
    let res = state
        .db
        .reader
        .with_db(move |conn| {
            repo::query_events_since_seq_scoped(conn, since, scopes_opt.as_deref(), limit)
        })
        .await;
    match res {
        Ok(page) => Json(FedEventsPage {
            events: page.events,
            last_seq: page.last_seq,
            has_more: page.has_more,
            next_after_id: None,
        })
        .into_response(),
        Err(e) => {
            error!("get_fed_events(seq) db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum IngestEventsPayload {
    Single(SignedEvent),
    Batch { events: Vec<SignedEvent> },
    Array(Vec<SignedEvent>),
}

/// Zero-trust batch ingestion endpoint for both native decentralized clients and federation peers.
/// Enforces max 25 events per call (combined with 512 KB body limit middleware, `docs/SIGNATURES.md` §6)
/// and per-IP bad-signature rate limiting (`docs/SIGNATURES.md` §5).
pub async fn post_fed_events(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<IngestEventsPayload>,
) -> Response {
    if let Some(busy) = crate::api::bsb::refused_while_paused(&state) {
        return busy;
    }
    if !check_write_origin(&state, &headers) {
        return (StatusCode::FORBIDDEN, "cross-origin write forbidden").into_response();
    }
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state
        .bad_sig_ip_limiter
        .has_budget(&ip_key, MAX_BAD_SIGS_PER_IP_PER_MIN)
    {
        state
            .metrics
            .fed_ingress_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many invalid signatures from this address",
        )
            .into_response();
    }
    let events = match payload {
        IngestEventsPayload::Single(e) => vec![e],
        IngestEventsPayload::Batch { events } => events,
        IngestEventsPayload::Array(events) => events,
    };
    if events.is_empty() || events.len() > 25 {
        return (
            StatusCode::BAD_REQUEST,
            "Batch must contain between 1 and 25 signed events",
        )
            .into_response();
    }
    if !state.db.is_rules_version_supported()
        && events.iter().any(|e| {
            !matches!(
                e.kind,
                EventKind::CouncilAppoint | EventKind::CouncilPropose | EventKind::CouncilVote
            )
        })
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(axum::http::header::RETRY_AFTER, "60")],
            "node software outdated for active network rules_version; upgrade bsb-mesh",
        )
            .into_response();
    }

    match state
        .verify_and_ingest_batch_from(events, IngestSource::DirectPost, Some(&ip_key))
        .await
    {
        Ok(stats) => {
            if stats.bad_sigs > 0 {
                state.bad_sig_ip_limiter.charge_n(
                    &ip_key,
                    stats.bad_sigs as u32,
                    MAX_BAD_SIGS_PER_IP_PER_MIN,
                );
            }
            // Nothing taken, and this node's door (`[risk]`) is why: `429`, come back later.
            let held = stats.accepted == 0 && stats.duplicates == 0 && stats.rate_limited > 0;
            let retry = stats.retry_after_secs;
            let body = Json(FedIngestResponse {
                accepted: stats.accepted,
                duplicates: stats.duplicates,
                rejected: stats.rejected,
                errors: stats.errors,
                retry_after_secs: if held { retry } else { 0 },
            });
            if held {
                crate::api::bsb::too_many(body, retry)
            } else if stats.accepted > 0 || stats.duplicates > 0 {
                (StatusCode::OK, body).into_response()
            } else {
                (StatusCode::BAD_REQUEST, body).into_response()
            }
        }
        Err(e) => {
            error!("post_fed_events error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Signed lightweight announce endpoint: signature-verified, rate-limited (30/IP/min), debounced
/// per peer (>= 5s), and concurrency-capped to prevent SSRF reflection floods.
pub async fn post_fed_announce(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<FedAnnounceRequest>,
) -> impl IntoResponse {
    if !check_write_origin(&state, &headers) {
        return StatusCode::FORBIDDEN;
    }
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state.fed_announce_limiter.allow(&ip_key, 30) {
        state
            .metrics
            .fed_ingress_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return StatusCode::TOO_MANY_REQUESTS;
    }
    if !state
        .bad_sig_ip_limiter
        .has_budget(&ip_key, MAX_BAD_SIGS_PER_IP_PER_MIN)
    {
        return StatusCode::TOO_MANY_REQUESTS;
    }
    let now_ms = state.now_ms();
    let req_verify = req.clone();
    match tokio::task::spawn_blocking(move || req_verify.verify_signature(now_ms)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            if matches!(e, ProtocolError::Crypto(_)) {
                state
                    .bad_sig_ip_limiter
                    .charge_n(&ip_key, 1, MAX_BAD_SIGS_PER_IP_PER_MIN);
            }
            return StatusCode::BAD_REQUEST;
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR,
    }
    state
        .metrics
        .announces_received
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if req.node_pubkey == state.node_kp.pubkey_hex() {
        return StatusCode::OK;
    }
    let missing: Vec<String> = req
        .event_ids
        .into_iter()
        .take(64)
        .filter(|id| id.len() == 64 && !state.db.has_event(id))
        .collect();

    let Some(norm) = crate::state::normalize_peer_url(&req.public_url) else {
        return StatusCode::ACCEPTED;
    };
    if !crate::state::is_allowed_peer_url(&norm, state.config.federation.reject_private_peers) {
        return StatusCode::ACCEPTED;
    }
    let existing = state.peers.list_all().into_iter().find(|p| p.url == norm);
    // "Known" means it already answered the handshake (so it was checked to be on this network).
    // A configured peer that was not reached yet goes through the handshake like a new one.
    let known = existing.as_ref().map(|p| p.node_pubkey.is_some()).unwrap_or(false);
    // A peer we are deliberately not exchanging data with stays that way, whatever it announces.
    if existing
        .as_ref()
        .map(|p| p.network_mismatch || p.is_quarantined(now_ms))
        .unwrap_or(false)
    {
        return StatusCode::ACCEPTED;
    }
    // Never let a third-party signer trigger pulls or consume debounce budget for a known peer URL.
    if known
        && existing
            .as_ref()
            .and_then(|p| p.node_pubkey.as_deref())
            != Some(req.node_pubkey.as_str())
    {
        return StatusCode::ACCEPTED;
    }
    let may_add = state.config.federation.enable_peer_discovery;
    if (known && missing.is_empty()) || (!known && !may_add) {
        return StatusCode::ACCEPTED;
    }
    // Debounce pulls per verified peer (or per `(url, claimed_key)` probe for unknown URLs) to >= 5s.
    let debounce_key = if known {
        norm.clone()
    } else {
        format!("probe:{norm}:{}", req.node_pubkey)
    };
    if !state.peers.allow_announce_pull(&debounce_key, now_ms, 5_000) {
        return StatusCode::ACCEPTED;
    }
    if let Ok(permit) = state.announce_pull_sem.clone().try_acquire_owned() {
        let st = state.clone();
        let claimed = req.node_pubkey;
        tokio::spawn(async move {
            let _permit = permit;
            if !known && !handshake_and_add_peer(&st, &norm, &claimed).await {
                return;
            }
            if !missing.is_empty() {
                pull_specific_events(st, norm, missing).await;
            }
        });
    }
    StatusCode::ACCEPTED
}

/// The network definition this node works under, and who it computes to carry authority: the
/// anchor nodes in force (and the appointment that named them) and the keys in their units.
/// Two nodes of one network that hold the same records give the same answer here; comparing the
/// answers is how anyone can check that they do.
pub async fn get_fed_network_definition(State(state): State<AppState>) -> Response {
    let net = &state.db.network;
    let trust = state.db.current_trust();
    // anchor node -> the keys (bridges) that form a unit with it.
    let mut units: std::collections::BTreeMap<&str, Vec<&str>> =
        trust.anchors.iter().map(|a| (a.as_str(), Vec::new())).collect();
    for (key, anchor) in &trust.unit_of {
        if key != anchor {
            if let Some(list) = units.get_mut(anchor.as_str()) {
                list.push(key);
            }
        }
    }
    for list in units.values_mut() {
        list.sort();
    }
    let sorted = |set: &std::collections::HashSet<String>| {
        let mut v: Vec<&String> = set.iter().collect();
        v.sort();
        v.into_iter().take(2000).cloned().collect::<Vec<String>>()
    };
    Json(serde_json::json!({
        "network_id": net.network_id,
        "rules_version": crate::network::RULES_VERSION,
        "active_rules_version": trust.active_rules_version,
        "max_supported_rules_version": crate::network::MAX_SUPPORTED_RULES_VERSION,
        "genesis_hash": net.genesis_hash,
        "genesis_hashes": net.genesis_hashes,
        "supported_services": crate::sites::supported_service_names(),
        "enabled_services": state.effective_enabled_services(),
        "genesis_keys": net.genesis_keys,
        "genesis_keys_required": net.genesis_keys_required,
        "seed_keys": net.seed_keys,
        "council_notice_secs": net.council_notice_secs,
        // The appointment by the genesis key(s) (or authorized child delegate key(s)) the list
        // goes back to (0: the definition's own list), and the steps the anchor nodes have taken since.
        "appointment_seq": trust.council.epoch,
        "appointment_sub_seq": trust.council.sub_epoch,
        "appointment_signers": trust.council.signers.iter().cloned().collect::<Vec<_>>(),
        "delegate_keys": trust.council.delegate_keys,
        "delegates_required": trust.council.delegates_required,
        "council_steps": trust.council.steps,
        "council": council_summary(&state, state.now_ms()),
        "anchors": trust.anchors.iter().cloned().collect::<Vec<_>>(),
        "submit_pow_bits": net.submit_pow_bits,
        "vote_pow_bits": net.vote_pow_bits,
        "bridge_crowd_vote_milli": net.bridge_crowd_vote_milli,
        "crowd_cap_milli": net.crowd_cap_milli,
        "units": units,
        "banned_pubkeys": sorted(&trust.banned_pubkeys),
        "banned_legacy_users": trust.banned_legacy_users.len(),
        "hidden_segments": trust.hidden_segments.len(),
        "locked_categories": trust.locked_video_categories.len(),
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct FedCouncilQuery {
    pub detail: Option<u8>,
    /// With `detail`: also report this key's current ballot/rev per resolution (`signer` accepted as alias).
    #[serde(alias = "signer")]
    pub voter: Option<String>,
    /// With `detail`: prioritize resolutions whose id starts with this prefix (`proposal` accepted as alias).
    #[serde(alias = "proposal")]
    pub resolution: Option<String>,
    /// With `detail`: include larger closed history list (up to 256 instead of 64).
    pub include_closed: Option<u8>,
}

/// Default resolutions listed for `?detail=1`.
const MAX_LISTED_RESOLUTIONS: usize = 64;
/// Maximum resolutions listed when `?include_closed=1`.
const MAX_LISTED_RESOLUTIONS_ALL: usize = 256;

/// How this node's anchor list came about, in short: enough to compare two nodes and to see
/// that something is pending or wrong. `/fed/v1/council` has the detail.
fn council_summary(state: &AppState, now_ms: u64) -> serde_json::Value {
    let m = &state.db.membership;
    let chain = m.chain.chain();
    let notice_ms = m.council.notice_ms();
    serde_json::json!({
        "established": chain.established,
        "epoch": chain.epoch,
        "sub_epoch": chain.sub_epoch,
        "epoch_start": chain.epoch_start,
        "delegate_keys": chain.delegate_keys,
        "delegates_required": chain.delegates_required,
        "active_rules_version": chain.applied_rules_version(),
        "max_supported_rules_version": crate::network::MAX_SUPPORTED_RULES_VERSION,
        "step_in_progress": chain.step_in_progress(),
        "chain_digest": chain.digest(),
        "pending": chain.pending.iter().map(|(id, first)| serde_json::json!({
            "resolution_id": id,
            "first_complete_at_ms": first,
            "ripe_at_ms": first.saturating_add(notice_ms),
        })).collect::<Vec<_>>(),
        "alarms": chain.alarms,
        "pinned_peers": m.chain.agreement(now_ms),
        "waiting": m.chain.waiting(),
    })
}

/// `GET /fed/v1/council`: this node's chain (`PeerReport`), rule parameters, and with `?detail=1`
/// the full independent resolution views and per-anchor governance participation statistics.
pub async fn get_fed_council(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<FedCouncilQuery>,
) -> Response {
    let m = state.db.membership.clone();
    let now_ms = state.now_ms();
    let chain = m.chain.chain();
    let report = chain.report(&m.council, now_ms);
    let (step, list) = (chain.step_in_progress(), chain.tip_list());
    let notice_ms = m.council.notice_ms();
    let mut body = serde_json::to_value(&report).unwrap_or_default();
    let mut extra = serde_json::json!({
        "sub_epoch": chain.sub_epoch,
        "delegate_keys": chain.delegate_keys,
        "delegates_required": chain.delegates_required,
        "notice_secs": m.council.notice_secs,
        "grace_secs": m.council.grace_ms() / 1000,
        "default_voting_secs": m.council.default_voting_secs(),
        "min_voting_secs": m.council.min_voting_secs(),
        "max_voting_secs": m.council.max_voting_secs(),
        "now_ms": now_ms,
        "step_in_progress": step,
        "list": list,
        "needed": crate::council::need(list.len()),
        "anchors_in_force": chain.applied_list(),
        "active_rules_version": chain.applied_rules_version(),
        "max_supported_rules_version": crate::network::MAX_SUPPORTED_RULES_VERSION,
        "chain_digest": chain.digest(),
        "pending": chain.pending.iter().map(|(id, first)| serde_json::json!({
            "resolution_id": id,
            "first_complete_at_ms": first,
            "ripe_at_ms": first.saturating_add(notice_ms),
        })).collect::<Vec<_>>(),
        "node_pubkey": state.node_kp.pubkey_hex(),
        "on_its_own": chain.on_its_own(&m.chain.view(now_ms)),
        "fresh": chain.decided.iter().filter(|s| !s.is_final).map(|s| s.seq).collect::<Vec<_>>(),
        "alarms": chain.alarms,
        "pinned_peers": m.chain.agreement(now_ms),
        "waiting": m.chain.waiting(),
    });
    if q.detail.unwrap_or(0) != 0 {
        let ip_key = client_ip_key(&state, &headers, addr);
        if !state
            .fed_egress_limiter
            .allow(&ip_key, state.config.federation.max_outbound_pulls_per_ip_per_min)
        {
            return (StatusCode::TOO_MANY_REQUESTS, "Federation egress rate limit exceeded").into_response();
        }
        let rules = m.council.clone();
        let chain_for_db = chain.clone();
        let voter = q
            .voter
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let voter_for_db = voter.clone();
        let found = state
            .db
            .reader
            .with_db(move |conn| {
                let events = repo::load_council_history(conn, &rules, &chain_for_db)?;
                Ok(crate::council::inspect_governance(
                    &rules,
                    &chain_for_db,
                    &events,
                    now_ms,
                    voter_for_db.as_deref(),
                ))
            })
            .await;
        let mut overview = match found {
            Ok(ov) => ov,
            Err(e) => {
                error!("could not read council governance history: {e:#}");
                return (StatusCode::INTERNAL_SERVER_ERROR, "could not read council governance history")
                    .into_response();
            }
        };
        let asked = q
            .resolution
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        if let Some(ref prefix) = asked {
            overview.resolutions.sort_by_key(|r| !r.resolution_id.starts_with(prefix.as_str()));
        }
        let cap = if q.include_closed.unwrap_or(0) != 0 {
            MAX_LISTED_RESOLUTIONS_ALL
        } else {
            MAX_LISTED_RESOLUTIONS
        };
        let mut listed: Vec<&crate::council::ResolutionView> =
            overview.resolutions.iter().take(cap).collect();
        // Anti-crowding-out: ensure every current anchor's newest open resolution stays visible
        // regardless of how many dummy resolutions other members propose.
        for member in &list {
            if !listed.iter().any(|r| r.proposer == *member && r.status.is_open()) {
                if let Some(r) = overview
                    .resolutions
                    .iter()
                    .find(|r| r.proposer == *member && r.status.is_open())
                {
                    listed.push(r);
                }
            }
        }
        if let Some(e) = extra.as_object_mut() {
            e.insert("resolutions_total".into(), serde_json::json!(overview.resolutions_total));
            e.insert("resolutions".into(), serde_json::json!(listed));
            e.insert("member_stats".into(), serde_json::json!(overview.member_stats));
            e.insert("totals".into(), serde_json::json!(overview.totals));
            if voter.is_some() {
                e.insert("voter_ballots".into(), serde_json::json!(overview.voter_ballots));
            }
        }
    }
    let trust_for_names = state.db.current_trust();
    let mut name_pks: Vec<String> = list.clone();
    name_pks.extend(chain.delegate_keys.iter().cloned());
    if let Some(arr) = extra.get("resolutions").and_then(|v| v.as_array()) {
        for r in arr {
            if let Some(k) = r.get("proposer").and_then(|v| v.as_str()) {
                name_pks.push(k.to_string());
            }
            for field in ["add", "remove"] {
                if let Some(ks) = r.get(field).and_then(|v| v.as_array()) {
                    for k in ks.iter().filter_map(|v| v.as_str()) {
                        name_pks.push(k.to_string());
                    }
                }
            }
            if let Some(bs) = r.get("ballots").and_then(|v| v.as_array()) {
                for b in bs {
                    if let Some(k) = b.get("member").and_then(|v| v.as_str()) {
                        name_pks.push(k.to_string());
                    }
                }
            }
        }
    }
    let query_pks = name_pks.clone();
    if let Ok(profile_map) = state
        .db
        .reader
        .with_db(move |conn| {
            db_profiles::load_display_profiles_for_subjects(
                conn,
                &trust_for_names,
                None,
                &query_pks,
                &[],
            )
        })
        .await
    {
        let mut member_names = std::collections::BTreeMap::<String, String>::new();
        for pk in &name_pks {
            let n = profile_map.resolve_node_name(pk);
            if !n.is_empty() {
                member_names.insert(pk.clone(), n);
            }
        }
        if let Some(e) = extra.as_object_mut() {
            e.insert("member_names".into(), serde_json::json!(member_names));
        }
    }
    if let (Some(b), Some(e)) = (body.as_object_mut(), extra.as_object()) {
        b.extend(e.clone());
    }
    Json(body).into_response()
}

#[derive(Debug, Deserialize)]
pub struct FedRollupsQuery {
    pub since_date: Option<String>,
    /// Resume after this `recv_seq` (from the previous page's `last_seq`).
    pub since_seq: Option<u64>,
    pub service: Option<String>,
    pub services: Option<String>,
    #[serde(default = "default_rollup_limit")]
    pub limit: usize,
    /// Optional client root hash for conditional 0-row short-circuit when views & roots match.
    #[serde(default)]
    pub if_none_match_root: Option<String>,
    /// Expected `anchors_digest` accompanying `if_none_match_root`.
    #[serde(default)]
    pub expect_view: Option<String>,
}

fn default_rollup_limit() -> usize {
    200
}

/// Export policy-eligible signed stats rollups (`since_date` in `Asia/Shanghai` `YYYY-MM-DD`), one
/// byte-capped page at a time along the local `recv_seq` cursor. Rate-limited by `fed_egress_limiter`.
pub async fn get_fed_stats_rollups(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<FedRollupsQuery>,
) -> Response {
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state.fed_egress_limiter.allow(
        &ip_key,
        state.config.federation.max_outbound_pulls_per_ip_per_min,
    ) {
        state
            .metrics
            .egress_rate_limited
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Federation egress rate limit exceeded",
        )
            .into_response();
    }

    let since_date = match q.since_date {
        Some(ref d) if parse_cst_date(d).is_some() => d.clone(),
        Some(_) => {
            return (
                StatusCode::BAD_REQUEST,
                "invalid since_date (expected YYYY-MM-DD)",
            )
                .into_response();
        }
        None => {
            let idx = unix_ms_to_cst_day_index(state.now_ms()) - 14;
            day_index_to_cst_date(idx)
        }
    };
    let services_opt = match parse_services_filter(q.service.as_deref(), q.services.as_deref()) {
        Ok(s) => s,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };
    let since_seq = q.since_seq.unwrap_or(0);
    let limit = q.limit.clamp(1, 500);
    let if_none_match_root = q.if_none_match_root;
    let expect_view = q.expect_view;
    let policy = state.stats_policy();
    let anchors_digest = policy.trust.members_digest();
    let anchors_for_snap = anchors_digest.clone();
    let enabled_services = state.effective_enabled_services();

    let res = state
        .db
        .reader
        .with_db(move |conn| {
            conn.with_read_snapshot(|tx| {
                if let (Some(ref client_root), Some(ref client_view)) =
                    (&if_none_match_root, &expect_view)
                {
                    if client_view == &anchors_for_snap {
                        let stats_root_hash = db_stats::query_stats_root_hash_for_services(
                            tx,
                            &policy,
                            services_opt.as_deref(),
                        )?;
                        if &stats_root_hash == client_root {
                            let latest_seq = db_stats::query_stats_rollups_latest_seq(tx)?;
                            let site_stats_roots =
                                db_stats::query_site_stats_roots(tx, &policy, &enabled_services)?;
                            return Ok((
                                db_stats::RollupPage {
                                    stats_root_hash,
                                    rollups: Vec::new(),
                                    last_seq: latest_seq,
                                    latest_seq,
                                    has_more: false,
                                },
                                site_stats_roots,
                            ));
                        }
                    }
                }
                let page = db_stats::query_eligible_rollups_page_for_services(
                    tx,
                    &since_date,
                    since_seq,
                    &policy,
                    services_opt.as_deref(),
                    limit,
                )?;
                let site_stats_roots =
                    db_stats::query_site_stats_roots(tx, &policy, &enabled_services)?;
                Ok((page, site_stats_roots))
            })
        })
        .await;

    match res {
        Ok((page, site_stats_roots)) => Json(FedStatsRollupsPage {
            stats_root_hash: page.stats_root_hash,
            site_stats_roots,
            rollups: page.rollups,
            last_seq: page.last_seq,
            latest_seq: page.latest_seq,
            has_more: page.has_more,
            anchors_digest,
            snapshot_atomic: true,
        })
        .into_response(),
        Err(e) => {
            error!("get_fed_stats_rollups db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum IngestRollupsPayload {
    Single(SignedStatsRollup),
    Batch { rollups: Vec<SignedStatsRollup> },
    Array(Vec<SignedStatsRollup>),
}

/// Zero-trust batch ingestion for `SignedStatsRollup`s (max 25 per request, 512 KB limit).
pub async fn post_fed_stats_rollups(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<IngestRollupsPayload>,
) -> Response {
    if !state.db.is_rules_version_supported() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(axum::http::header::RETRY_AFTER, "60")],
            "node software outdated for active network rules_version; upgrade bsb-mesh",
        )
            .into_response();
    }
    if !check_write_origin(&state, &headers) {
        return (StatusCode::FORBIDDEN, "cross-origin write forbidden").into_response();
    }
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state
        .bad_sig_ip_limiter
        .has_budget(&ip_key, MAX_BAD_SIGS_PER_IP_PER_MIN)
    {
        state
            .metrics
            .fed_ingress_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many invalid signatures from this address",
        )
            .into_response();
    }
    let rollups = match payload {
        IngestRollupsPayload::Single(r) => vec![r],
        IngestRollupsPayload::Batch { rollups } => rollups,
        IngestRollupsPayload::Array(rollups) => rollups,
    };
    if rollups.is_empty() || rollups.len() > 25 {
        return (
            StatusCode::BAD_REQUEST,
            "Batch must contain between 1 and 25 signed stats rollups",
        )
            .into_response();
    }

    match state.verify_and_merge_rollups(rollups).await {
        Ok(stats) => {
            if stats.bad_sigs > 0 {
                state.bad_sig_ip_limiter.charge_n(
                    &ip_key,
                    stats.bad_sigs as u32,
                    MAX_BAD_SIGS_PER_IP_PER_MIN,
                );
            }
            let status = if stats.accepted > 0 || stats.duplicates > 0 {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            };
            (
                status,
                Json(FedRollupIngestResponse {
                    accepted: stats.accepted,
                    duplicates: stats.duplicates,
                    rejected: stats.rejected,
                    equivocations: stats.equivocations,
                    errors: stats.errors,
                }),
            )
                .into_response()
        }
        Err(e) => {
            error!("post_fed_stats_rollups error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Stateless 60s HMAC challenge for community nodes behind NAT submitting daily heartbeats.
pub async fn get_fed_node_challenge(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state.fed_challenge_limiter.allow(&ip_key, 30) {
        state
            .metrics
            .fed_ingress_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "node challenge rate limit exceeded",
        )
            .into_response();
    }
    let is_anchor = state
        .db
        .current_trust()
        .is_anchor(&state.node_kp.pubkey_hex());
    Json(FedNodeChallengeResponse {
        challenge_token: state.issue_node_challenge(&ip_key),
        expires_in_secs: 60,
        network_id: state.db.network.network_id.clone(),
        genesis_hash: state.db.genesis_hash.as_ref().clone(),
        required_pow_bits: state.db.network.submit_pow_bits,
        is_anchor,
    })
    .into_response()
}

/// Receive a bilaterally-signed PoW `NodeHeartbeatProof` from a community node.
/// Anchors actively challenge-probe declared `public_url`s (marking `public`) or verify the
/// stateless 60s HMAC challenge (marking `nat`) under strict per-IP/IPv6-`/64` daily admission caps.
pub async fn post_fed_node_heartbeat(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(proof): Json<NodeHeartbeatProof>,
) -> Response {
    if !check_write_origin(&state, &headers) {
        return (StatusCode::FORBIDDEN, "cross-origin write forbidden").into_response();
    }
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state.fed_heartbeat_limiter.allow(&ip_key, 20) {
        state
            .metrics
            .node_heartbeats_rejected
            .fetch_add(1, Ordering::Relaxed);
        state
            .metrics
            .fed_ingress_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "node heartbeat rate limit exceeded",
        )
            .into_response();
    }
    if !state
        .bad_sig_ip_limiter
        .has_budget(&ip_key, MAX_BAD_SIGS_PER_IP_PER_MIN)
    {
        state
            .metrics
            .node_heartbeats_rejected
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many invalid signatures from this address",
        )
            .into_response();
    }

    let trust = state.db.current_trust();
    if !state.config.stats.enabled || !trust.is_anchor(&state.node_kp.pubkey_hex()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "accepted": false,
                "reason": "this node is not an active anchor"
            })),
        )
            .into_response();
    }
    if trust.is_banned(&proof.node_pubkey) || trust.is_banned(&proof.bridge_pubkey) {
        state
            .metrics
            .node_heartbeats_rejected
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "accepted": false,
                "reason": "node_pubkey or bridge_pubkey is banned"
            })),
        )
            .into_response();
    }

    let net_id = state.db.network.network_id.clone();
    let expected_gen_hash = if state
        .db
        .network
        .accepts_peer_genesis_hash(&state.db.genesis_hash, &proof.genesis_hash)
    {
        proof.genesis_hash.clone()
    } else {
        state.db.genesis_hash.as_ref().clone()
    };
    let now_ms = state.now_ms();
    let required_pow = state.db.network.submit_pow_bits;
    let proof_clone = proof.clone();
    let verify_res = tokio::task::spawn_blocking(move || {
        proof_clone.validate_and_verify(&net_id, &expected_gen_hash, now_ms, required_pow)
    })
    .await;

    let suite = match verify_res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            if matches!(e, ProtocolError::Crypto(_)) {
                state
                    .bad_sig_ip_limiter
                    .charge_n(&ip_key, 1, MAX_BAD_SIGS_PER_IP_PER_MIN);
            }
            state
                .metrics
                .node_heartbeats_rejected
                .fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "accepted": false,
                    "reason": e.to_string()
                })),
            )
                .into_response();
        }
        Err(e) => {
            error!("post_fed_node_heartbeat verify task failed: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };

    // If caller declared a `public_url`, actively challenge-probe it to verify `public` reachability.
    if !proof.public_url.is_empty() {
        if let Some(norm) = normalize_peer_url(&proof.public_url) {
            if is_allowed_peer_url(&norm, state.config.federation.reject_private_peers) {
                match probe_peer_live_witness(&state, &norm).await {
                    ProbeWitnessOutcome::Witnessed(stat_date, entry)
                        if entry.node_pubkey == proof.node_pubkey
                            && entry.bridge_pubkey == proof.bridge_pubkey =>
                    {
                        if state.config.federation.enable_peer_discovery {
                            state.peers.add_discovered(&norm);
                        }
                        state
                            .record_witnessed_nodes(vec![(stat_date.clone(), entry)], true)
                            .await;
                        state
                            .metrics
                            .node_heartbeats_accepted
                            .fetch_add(1, Ordering::Relaxed);
                        return (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "accepted": true,
                                "reachability": "public",
                                "stat_date": stat_date
                            })),
                        )
                            .into_response();
                    }
                    ProbeWitnessOutcome::IpCapExceeded => {
                        state
                            .metrics
                            .node_heartbeats_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        state
                            .metrics
                            .fed_ingress_rate_limited
                            .fetch_add(1, Ordering::Relaxed);
                        return (
                            StatusCode::TOO_MANY_REQUESTS,
                            Json(serde_json::json!({
                                "accepted": false,
                                "reason": "daily public node admission cap reached for this IP"
                            })),
                        )
                            .into_response();
                    }
                    ProbeWitnessOutcome::Witnessed(_, _) | ProbeWitnessOutcome::NotVerified(_) => {
                        // Fall back to NAT verification only if a valid challenge_token is attached.
                    }
                }
            }
        }
    }

    // NAT reachability path: requires a fresh stateless HMAC challenge bound to caller's IP.
    if proof.challenge_token.is_empty()
        || !state.verify_node_challenge(&ip_key, &proof.challenge_token)
    {
        state
            .metrics
            .node_heartbeats_rejected
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "accepted": false,
                "reason": "public probe did not verify and challenge_token is missing or expired"
            })),
        )
            .into_response();
    }

    let today = unix_ms_to_cst_date(now_ms);
    let subnet_key = crate::api::bsb::census_subnet_key_for_ip(
        crate::api::bsb::resolve_client_ip(&state, &headers, addr),
    );
    if !state.admit_census_ip_budget(
        &today,
        &subnet_key,
        NodeReachability::Nat,
        &proof.node_pubkey,
    ) {
        state
            .metrics
            .node_heartbeats_rejected
            .fetch_add(1, Ordering::Relaxed);
        state
            .metrics
            .fed_ingress_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "accepted": false,
                "reason": "daily NAT node admission cap reached for this subnet"
            })),
        )
            .into_response();
    }

    let entry = NodeCensusEntry {
        node_pubkey: proof.node_pubkey,
        bridge_pubkey: proof.bridge_pubkey,
        suite,
        version: proof.version,
        reachability: NodeReachability::Nat,
        public_url: String::new(),
        last_seen_ms: now_ms,
        bridge_pubkey_b64: proof.bridge_pubkey_b64,
        bridge_bind_sig: proof.bridge_sig,
    };
    state
        .record_witnessed_nodes(vec![(today.clone(), entry)], true)
        .await;
    state
        .metrics
        .node_heartbeats_accepted
        .fetch_add(1, Ordering::Relaxed);
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "accepted": true,
            "reachability": "nat",
            "stat_date": today
        })),
    )
        .into_response()
}

/// Export policy-eligible anchor-signed daily node census rollups along the local `recv_seq` cursor.
pub async fn get_fed_node_census_rollups(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<FedRollupsQuery>,
) -> Response {
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state.fed_egress_limiter.allow(
        &ip_key,
        state.config.federation.max_outbound_pulls_per_ip_per_min,
    ) {
        state
            .metrics
            .egress_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Federation egress rate limit exceeded",
        )
            .into_response();
    }

    let since_date = match q.since_date {
        Some(ref d) if parse_cst_date(d).is_some() => d.clone(),
        Some(_) => {
            return (
                StatusCode::BAD_REQUEST,
                "invalid since_date (expected YYYY-MM-DD)",
            )
                .into_response();
        }
        None => {
            let idx = unix_ms_to_cst_day_index(state.now_ms()) - 14;
            day_index_to_cst_date(idx)
        }
    };
    let since_seq = q.since_seq.unwrap_or(0);
    let limit = q.limit.clamp(1, 500);
    let if_none_match_root = q.if_none_match_root;
    let expect_view = q.expect_view;
    let policy = state.stats_policy();
    let anchors_digest = policy.trust.members_digest();
    let anchors_for_snap = anchors_digest.clone();

    let res = state
        .db
        .reader
        .with_db(move |conn| {
            conn.with_read_snapshot(|tx| {
                if let (Some(ref client_root), Some(ref client_view)) =
                    (&if_none_match_root, &expect_view)
                {
                    if client_view == &anchors_for_snap {
                        let nodes_root_hash = db_census::query_nodes_root_hash(tx, &policy)?;
                        if &nodes_root_hash == client_root {
                            let latest_seq = db_census::query_node_census_latest_seq(tx)?;
                            return Ok(db_census::NodeCensusRollupPage {
                                nodes_root_hash,
                                rollups: Vec::new(),
                                last_seq: latest_seq,
                                latest_seq,
                                has_more: false,
                            });
                        }
                    }
                }
                db_census::query_eligible_node_census_page(
                    tx,
                    &since_date,
                    since_seq,
                    &policy,
                    limit,
                )
            })
        })
        .await;

    match res {
        Ok(page) => Json(FedNodeCensusPage {
            nodes_root_hash: page.nodes_root_hash,
            rollups: page.rollups,
            last_seq: page.last_seq,
            latest_seq: page.latest_seq,
            has_more: page.has_more,
            anchors_digest,
            snapshot_atomic: true,
        })
        .into_response(),
        Err(e) => {
            error!("get_fed_node_census_rollups db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum IngestNodeCensusPayload {
    Single(SignedNodeCensusRollup),
    Batch { rollups: Vec<SignedNodeCensusRollup> },
    Array(Vec<SignedNodeCensusRollup>),
}

/// Zero-trust batch ingestion for anchor-signed `SignedNodeCensusRollup`s (max 25 per request).
pub async fn post_fed_node_census_rollups(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<IngestNodeCensusPayload>,
) -> Response {
    if !state.db.is_rules_version_supported() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(axum::http::header::RETRY_AFTER, "60")],
            "node software outdated for active network rules_version; upgrade bsb-mesh",
        )
            .into_response();
    }
    if !check_write_origin(&state, &headers) {
        return (StatusCode::FORBIDDEN, "cross-origin write forbidden").into_response();
    }
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state
        .bad_sig_ip_limiter
        .has_budget(&ip_key, MAX_BAD_SIGS_PER_IP_PER_MIN)
    {
        state
            .metrics
            .fed_ingress_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many invalid signatures from this address",
        )
            .into_response();
    }
    let rollups = match payload {
        IngestNodeCensusPayload::Single(r) => vec![r],
        IngestNodeCensusPayload::Batch { rollups } => rollups,
        IngestNodeCensusPayload::Array(rollups) => rollups,
    };
    if rollups.is_empty() || rollups.len() > 25 {
        return (
            StatusCode::BAD_REQUEST,
            "Batch must contain between 1 and 25 signed node census rollups",
        )
            .into_response();
    }

    match state.verify_and_merge_node_census_rollups(rollups).await {
        Ok(stats) => {
            if stats.bad_sigs > 0 {
                state.bad_sig_ip_limiter.charge_n(
                    &ip_key,
                    stats.bad_sigs as u32,
                    MAX_BAD_SIGS_PER_IP_PER_MIN,
                );
            }
            let status = if stats.accepted > 0 || stats.duplicates > 0 {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            };
            (
                status,
                Json(FedRollupIngestResponse {
                    accepted: stats.accepted,
                    duplicates: stats.duplicates,
                    rejected: stats.rejected,
                    equivocations: stats.equivocations,
                    errors: stats.errors,
                }),
            )
                .into_response()
        }
        Err(e) => {
            error!("post_fed_node_census_rollups error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct FedProfilesQuery {
    pub since_seq: Option<u64>,
    #[serde(default = "default_rollup_limit")]
    pub limit: usize,
    #[serde(default)]
    pub if_none_match_root: Option<String>,
    #[serde(default)]
    pub expect_view: Option<String>,
}

/// Export signed mutable display-name profiles along the local `recv_seq` cursor.
pub async fn get_fed_profiles(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<FedProfilesQuery>,
) -> Response {
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state.fed_egress_limiter.allow(
        &ip_key,
        state.config.federation.max_outbound_pulls_per_ip_per_min,
    ) {
        state
            .metrics
            .egress_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Federation egress rate limit exceeded",
        )
            .into_response();
    }

    let since_seq = q.since_seq.unwrap_or(0);
    let limit = q.limit.clamp(1, 500);
    let if_none_match_root = q.if_none_match_root;
    let expect_view = q.expect_view;
    let trust = state.db.current_trust();
    let trust_digest = trust.profiles_trust_digest();
    let trust_for_snap = trust_digest.clone();
    let res = state
        .db
        .reader
        .with_db(move |conn| {
            conn.with_read_snapshot(|tx| {
                let (_, root_hash) = db_profiles::query_profiles_summary(tx, &trust)?;
                if let (Some(ref client_root), Some(ref client_view)) =
                    (&if_none_match_root, &expect_view)
                {
                    if client_view == &trust_for_snap && &root_hash == client_root {
                        let latest_seq = db_profiles::query_profiles_latest_seq(tx)?;
                        return Ok((
                            root_hash,
                            db_profiles::DisplayProfilePage {
                                profiles: Vec::new(),
                                last_seq: latest_seq,
                                latest_seq,
                                has_more: false,
                            },
                        ));
                    }
                }
                let page = db_profiles::query_profiles_since_seq(tx, &trust, since_seq, limit)?;
                Ok((root_hash, page))
            })
        })
        .await;

    match res {
        Ok((profiles_root_hash, page)) => Json(FedProfilesPage {
            profiles_root_hash,
            profiles: page.profiles,
            last_seq: page.last_seq,
            latest_seq: page.latest_seq,
            has_more: page.has_more,
            trust_digest,
            snapshot_atomic: true,
        })
        .into_response(),
        Err(e) => {
            error!("get_fed_profiles db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum IngestProfilesPayload {
    Batch {
        profiles: Vec<serde_json::Value>,
    },
    Array(Vec<serde_json::Value>),
    Single(serde_json::Map<String, serde_json::Value>),
}

/// Zero-trust batch ingestion for `SignedDisplayProfile` records (max 50 per request).
/// Decodes each item individually so an unsupported future profile version/field or a single
/// malformed item does not reject valid profiles in the same batch.
pub async fn post_fed_profiles(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<IngestProfilesPayload>,
) -> Response {
    if !state.db.is_rules_version_supported() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(axum::http::header::RETRY_AFTER, "60")],
            "node software outdated for active network rules_version; upgrade bsb-mesh",
        )
            .into_response();
    }
    if !check_write_origin(&state, &headers) {
        return (StatusCode::FORBIDDEN, "cross-origin write forbidden").into_response();
    }
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state.fed_profiles_limiter.allow(&ip_key, 60) {
        state
            .metrics
            .fed_ingress_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "display profile ingest rate limit exceeded",
        )
            .into_response();
    }
    if !state
        .bad_sig_ip_limiter
        .has_budget(&ip_key, MAX_BAD_SIGS_PER_IP_PER_MIN)
    {
        state
            .metrics
            .fed_ingress_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many invalid signatures from this address",
        )
            .into_response();
    }
    let raw_items = match payload {
        IngestProfilesPayload::Batch { profiles } => profiles,
        IngestProfilesPayload::Array(profiles) => profiles,
        IngestProfilesPayload::Single(obj) => vec![serde_json::Value::Object(obj)],
    };
    if raw_items.is_empty() || raw_items.len() > 50 {
        return (
            StatusCode::BAD_REQUEST,
            "Batch must contain between 1 and 50 signed display profiles",
        )
            .into_response();
    }

    let decoded = crate::federation::decode_wire_profile_items(raw_items);
    let pre_rejected = decoded.skipped_future + decoded.malformed;
    let mut pre_errors = decoded.errors;

    match state
        .verify_and_merge_remote_display_profiles(decoded.profiles)
        .await
    {
        Ok(stats) => {
            if stats.bad_sigs > 0 {
                state.bad_sig_ip_limiter.charge_n(
                    &ip_key,
                    stats.bad_sigs as u32,
                    MAX_BAD_SIGS_PER_IP_PER_MIN,
                );
            }
            pre_errors.extend(stats.errors);
            let total_rejected = pre_rejected + stats.rejected;
            let status = if stats.accepted > 0 || stats.duplicates > 0 {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            };
            (
                status,
                Json(FedIngestResponse {
                    accepted: stats.accepted,
                    duplicates: stats.duplicates,
                    rejected: total_rejected,
                    errors: pre_errors,
                    retry_after_secs: 0,
                }),
            )
                .into_response()
        }
        Err(e) => {
            error!("post_fed_profiles error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Advertise which canonical sites have verified genesis snapshots available on this node
/// for zero-touch P2P genesis bootstrap (`GET /fed/v1/genesis/manifest`).
pub async fn get_fed_genesis_manifest(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let started = std::time::Instant::now();
    let raw_ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let network_id = state.db.network.network_id.clone();
    let genesis_hash = state.db.genesis_hash.as_ref().clone();
    let primary = state.db.genesis_primary_service.as_ref().clone();
    let enabled_vec = state.effective_enabled_services();
    let enabled: std::collections::BTreeSet<String> = enabled_vec.iter().cloned().collect();

    match state
        .db
        .reader
        .with_db(move |conn| {
            crate::db::genesis::build_genesis_manifest(
                conn,
                &network_id,
                &genesis_hash,
                &primary,
                &enabled,
            )
        })
        .await
    {
        Ok(mut manifest) => {
            if let Ok(idx) = state.db.reconcile_index.read() {
                manifest.global_events = idx
                    .scope_summary(crate::sites::GLOBAL_SCOPE)
                    .map(|s| s.0)
                    .unwrap_or(0);
                for svc in &enabled_vec {
                    let ev_cnt = idx.scope_summary(svc).map(|s| s.0).unwrap_or(0);
                    if let Some(fp) = manifest.site_footprints.get_mut(svc) {
                        fp.federated_events = ev_cnt;
                    } else if ev_cnt > 0 {
                        manifest.site_footprints.insert(
                            svc.clone(),
                            crate::db::genesis::SiteGenesisFootprint {
                                federated_events: ev_cnt,
                                ..Default::default()
                            },
                        );
                    }
                }
            }
            let body = serde_json::to_vec(&manifest).unwrap_or_default();
            let dur_ms = started.elapsed().as_millis() as u64;
            state.audit.record(AuditInput {
                kind: AuditKind::GenesisManifest,
                route: AuditRouteTemplate::FedGenesisManifest,
                method: "GET",
                status: StatusCode::OK.as_u16(),
                duration_ms: dur_ms,
                bytes_out: body.len() as u64,
                reason: "manifest_exported",
                service: None,
                table: None,
                limit: None,
                raw_user_agent: raw_ua,
            });
            (
                StatusCode::OK,
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                )],
                body,
            )
                .into_response()
        }
        Err(e) => {
            error!("get_fed_genesis_manifest error: {e}");
            let dur_ms = started.elapsed().as_millis() as u64;
            state.audit.record(AuditInput {
                kind: AuditKind::GenesisManifest,
                route: AuditRouteTemplate::FedGenesisManifest,
                method: "GET",
                status: StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
                duration_ms: dur_ms,
                bytes_out: 0,
                reason: "manifest_db_error",
                service: None,
                table: None,
                limit: None,
                raw_user_agent: raw_ua,
            });
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct FedGenesisChunkQuery {
    pub service: String,
    pub table: String,
    #[serde(default)]
    pub cursor: String,
    #[serde(default = "default_genesis_chunk_limit")]
    pub limit: usize,
}

fn default_genesis_chunk_limit() -> usize {
    100_000
}

fn static_genesis_table_name(raw: &str) -> Option<&'static str> {
    match raw {
        "vips" => Some("vips"),
        "locks" => Some("locks"),
        "usernames" => Some("usernames"),
        "segments" => Some("segments"),
        _ => None,
    }
}

/// Stream a compressed binary cursor chunk of immutable genesis rows (`GET /fed/v1/genesis/chunk`).
/// Bounded by a dedicated concurrency semaphore and per-IP rate limit so bootstrap traffic
/// never starves live `/api/skipSegments` reads.
pub async fn get_fed_genesis_chunk(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<FedGenesisChunkQuery>,
) -> Response {
    let started = std::time::Instant::now();
    let raw_ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let static_svc = crate::sites::lookup_site(&q.service)
        .map(|s| s.name)
        .unwrap_or("invalid");
    let static_tbl_opt = static_genesis_table_name(&q.table);
    let static_tbl = static_tbl_opt.unwrap_or("invalid");
    let clamped_limit = q.limit.clamp(1, 100_000);

    let ip_key = client_ip_key(&state, &headers, addr);
    if !state.fed_genesis_limiter.allow(&ip_key, 1_200) {
        state
            .metrics
            .genesis_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        state.audit.record(AuditInput {
            kind: AuditKind::GenesisChunkErrorOrLimit,
            route: AuditRouteTemplate::FedGenesisChunk,
            method: "GET",
            status: StatusCode::TOO_MANY_REQUESTS.as_u16(),
            duration_ms: started.elapsed().as_millis() as u64,
            bytes_out: 0,
            reason: "genesis_rate_limit",
            service: Some(static_svc),
            table: Some(static_tbl),
            limit: Some(clamped_limit),
            raw_user_agent: raw_ua,
        });
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            "genesis bootstrap rate limit exceeded",
        )
            .into_response();
        resp.extensions_mut()
            .insert(AuditReason("genesis_rate_limit"));
        return resp;
    }
    let Some(site) = crate::sites::lookup_site(&q.service) else {
        state.audit.record(AuditInput {
            kind: AuditKind::GenesisChunkErrorOrLimit,
            route: AuditRouteTemplate::FedGenesisChunk,
            method: "GET",
            status: StatusCode::BAD_REQUEST.as_u16(),
            duration_ms: started.elapsed().as_millis() as u64,
            bytes_out: 0,
            reason: "unsupported_service",
            service: Some("invalid"),
            table: Some(static_tbl),
            limit: Some(clamped_limit),
            raw_user_agent: raw_ua,
        });
        return (StatusCode::BAD_REQUEST, "unsupported service").into_response();
    };
    if !state.is_service_enabled(site.name) {
        state.audit.record(AuditInput {
            kind: AuditKind::GenesisChunkErrorOrLimit,
            route: AuditRouteTemplate::FedGenesisChunk,
            method: "GET",
            status: StatusCode::NOT_FOUND.as_u16(),
            duration_ms: started.elapsed().as_millis() as u64,
            bytes_out: 0,
            reason: "service_not_hosted",
            service: Some(site.name),
            table: Some(static_tbl),
            limit: Some(clamped_limit),
            raw_user_agent: raw_ua,
        });
        return (
            StatusCode::NOT_FOUND,
            "requested service genesis is not hosted on this node",
        )
            .into_response();
    }
    let Some(valid_tbl) = static_tbl_opt else {
        state.audit.record(AuditInput {
            kind: AuditKind::GenesisChunkErrorOrLimit,
            route: AuditRouteTemplate::FedGenesisChunk,
            method: "GET",
            status: StatusCode::BAD_REQUEST.as_u16(),
            duration_ms: started.elapsed().as_millis() as u64,
            bytes_out: 0,
            reason: "invalid_table",
            service: Some(site.name),
            table: Some("invalid"),
            limit: Some(clamped_limit),
            raw_user_agent: raw_ua,
        });
        return (
            StatusCode::BAD_REQUEST,
            "table must be one of: vips, locks, usernames, segments",
        )
            .into_response();
    };
    let Ok(_permit) = state.genesis_egress_sem.acquire().await else {
        return (StatusCode::SERVICE_UNAVAILABLE, "genesis export unavailable").into_response();
    };

    let is_first_chunk = q.cursor.trim().is_empty();
    let svc = site.name.to_string();
    let table = q.table;
    let cursor = q.cursor;
    let limit = clamped_limit;

    match state
        .db
        .reader
        .with_db(move |conn| {
            crate::db::genesis::export_genesis_chunk_compressed(conn, &svc, &table, &cursor, limit)
        })
        .await
    {
        Ok(bytes) => {
            let bytes_len = bytes.len() as u64;
            let dur_ms = started.elapsed().as_millis() as u64;
            state
                .metrics
                .genesis_chunks_served
                .fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .genesis_bytes_out
                .fetch_add(bytes_len, Ordering::Relaxed);
            if is_first_chunk {
                state.audit.record(AuditInput {
                    kind: AuditKind::GenesisChunkStart,
                    route: AuditRouteTemplate::FedGenesisChunk,
                    method: "GET",
                    status: StatusCode::OK.as_u16(),
                    duration_ms: dur_ms,
                    bytes_out: bytes_len,
                    reason: "first_chunk",
                    service: Some(site.name),
                    table: Some(valid_tbl),
                    limit: Some(limit),
                    raw_user_agent: raw_ua,
                });
            }
            let mut resp_headers = HeaderMap::new();
            resp_headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            resp_headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            );
            (StatusCode::OK, resp_headers, bytes).into_response()
        }
        Err(e) => {
            error!("get_fed_genesis_chunk error: {e}");
            state.audit.record(AuditInput {
                kind: AuditKind::GenesisChunkErrorOrLimit,
                route: AuditRouteTemplate::FedGenesisChunk,
                method: "GET",
                status: StatusCode::BAD_REQUEST.as_u16(),
                duration_ms: started.elapsed().as_millis() as u64,
                bytes_out: 0,
                reason: "chunk_export_error",
                service: Some(site.name),
                table: Some(valid_tbl),
                limit: Some(limit),
                raw_user_agent: raw_ua,
            });
            (StatusCode::BAD_REQUEST, format!("genesis chunk error: {e}")).into_response()
        }
    }
}
