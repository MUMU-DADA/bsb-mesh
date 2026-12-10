use crate::api::bsb::{check_write_origin, client_ip_key};
use crate::db::{repo, stats as db_stats, IngestSource};
use crate::federation::{
    build_fed_info, handshake_and_add_peer, pull_specific_events, FedAnnounceRequest,
    FedEventsPage, FedIngestResponse, FedRollupIngestResponse, FedStatsRollupsPage,
};
use crate::protocol::{
    day_index_to_cst_date, parse_cst_date, unix_ms_to_cst_day_index, SignedEvent,
    SignedStatsRollup,
};
use crate::state::{AppState, MAX_BAD_SIGS_PER_IP_PER_MIN};
use axum::{
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use std::net::SocketAddr;
use tracing::error;

pub async fn get_fed_info(State(state): State<AppState>) -> impl IntoResponse {
    Json(build_fed_info(&state))
}

#[derive(Debug, Deserialize)]
pub struct ReconcileQuery {
    #[serde(default)]
    pub prefix: String,
}

/// Zero-DB-I/O in-memory 65,536-bucket 16-way prefix-split reconciliation endpoint.
pub async fn get_fed_reconcile(
    State(state): State<AppState>,
    Query(q): Query<ReconcileQuery>,
) -> Response {
    state
        .metrics
        .reconcile_queries_served
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let res = state
        .db
        .reconcile_index
        .read()
        .unwrap()
        .query_children(&q.prefix);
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
            .with_conn(move |conn| repo::query_events_by_ids(conn, &ids))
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

    if let Some(prefix) = q.prefix {
        let prefix = prefix.to_ascii_lowercase();
        if prefix.is_empty()
            || prefix.len() > 4
            || !prefix.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return (StatusCode::BAD_REQUEST, "invalid bucket hex prefix (1..=4 hex chars)")
                .into_response();
        }
        let after_id = q.after_id;
        let res = state
            .db
            .reader
            .with_conn(move |conn| {
                repo::query_events_by_bucket(conn, &prefix, after_id.as_deref(), limit)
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
        .with_conn(move |conn| repo::query_events_since_seq(conn, since, limit))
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
    if !check_write_origin(&state, &headers) {
        return (StatusCode::FORBIDDEN, "cross-origin write forbidden").into_response();
    }
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state
        .bad_sig_ip_limiter
        .has_budget(&ip_key, MAX_BAD_SIGS_PER_IP_PER_MIN)
    {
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

    match state
        .verify_and_ingest_batch(events, IngestSource::DirectPost)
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
                    rejected: stats.rejected,
                    errors: stats.errors,
                }),
            )
                .into_response()
        }
        Err(e) => {
            error!("post_fed_events error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Lightweight announce endpoint: rate-limited & concurrency-capped to prevent SSRF reflection floods.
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
    if !state.fed_announce_limiter.allow(&ip_key, 60) {
        return StatusCode::TOO_MANY_REQUESTS;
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

    // The announce itself proves nothing about its sender. An unknown `public_url` is contacted at
    // most once per announce, has to answer the node handshake under the claimed key before it is
    // added as a peer, and only then is asked for the announced events.
    let Some(norm) = crate::state::normalize_peer_url(&req.public_url) else {
        return StatusCode::ACCEPTED;
    };
    if !crate::state::is_allowed_peer_url(&norm, state.config.federation.reject_private_peers) {
        return StatusCode::ACCEPTED;
    }
    let now_ms = state.now_ms();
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
    let may_add = state.config.federation.enable_peer_discovery;
    if (known && missing.is_empty()) || (!known && !may_add) {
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
        "genesis_hash": net.genesis_hash,
        "genesis_keys": net.genesis_keys,
        "genesis_keys_required": net.genesis_keys_required,
        "seed_keys": net.seed_keys,
        "council_notice_secs": net.council_notice_secs,
        // The appointment by the genesis key(s) the list goes back to (0: the definition's own
        // list), and the steps the anchor nodes have taken since.
        "appointment_seq": trust.council.epoch,
        "appointment_signers": trust.council.signers.iter().cloned().collect::<Vec<_>>(),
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
    /// With `detail`: also say which proposals for the step in progress this key signed.
    pub signer: Option<String>,
    /// With `detail`: list the proposals whose id starts with this first, whatever else there is.
    pub proposal: Option<String>,
}

/// Most proposals listed for the step in progress.
const MAX_LISTED_PROPOSALS: usize = 64;

/// How this node's anchor list came about, in short: enough to compare two nodes and to see
/// that something is pending or wrong. `/fed/v1/council` has the detail.
fn council_summary(state: &AppState, now_ms: u64) -> serde_json::Value {
    let m = &state.db.membership;
    let chain = m.chain.chain();
    let notice_ms = m.council.notice_ms();
    serde_json::json!({
        "established": chain.established,
        "epoch": chain.epoch,
        "epoch_start": chain.epoch_start,
        "step_in_progress": chain.step_in_progress(),
        "chain_digest": chain.digest(),
        "pending": chain.pending.iter().map(|(id, first)| serde_json::json!({
            "proposal": id,
            "first_complete_at_ms": first,
            "ripe_at_ms": first.saturating_add(notice_ms),
        })).collect::<Vec<_>>(),
        "alarms": chain.alarms,
        "pinned_peers": m.chain.agreement(now_ms),
        "waiting": m.chain.waiting(),
    })
}

/// `GET /fed/v1/council`: this node's chain (what a pinned peer's quorum is built from: epoch,
/// decided steps, the proposal that is ripe), and for people and the `council` commands the list
/// in force, the step in progress and the proposals for it with their signers.
///
/// The proposals are read from the database and only given with `?detail=1`, under the same
/// per-address limit as pulling events; without it the answer comes from memory.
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
    let (epoch, step, list) = (chain.epoch, chain.step_in_progress(), chain.tip_list());
    let notice_ms = m.council.notice_ms();
    let mut body = serde_json::to_value(&report).unwrap_or_default();
    let mut extra = serde_json::json!({
        "notice_secs": m.council.notice_secs,
        "grace_secs": m.council.grace_ms() / 1000,
        "now_ms": now_ms,
        "step_in_progress": step,
        "list": list,
        "needed": crate::council::need(list.len()),
        "anchors_in_force": chain.applied_list(),
        "chain_digest": chain.digest(),
        "pending": chain.pending.iter().map(|(id, first)| serde_json::json!({
            "proposal": id,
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
        // The proposals for the step in progress, from the records of the current members.
        let rules = m.council.clone();
        let members = list.clone();
        let wanted = crate::council::Wanted {
            epoch,
            from_seq: step,
            members: members.iter().cloned().collect(),
            ..Default::default()
        };
        let found = state
            .db
            .reader
            .with_conn(move |conn| {
                let records = repo::load_council_wanted(conn, &wanted)?;
                Ok(crate::council::proposals(&rules, &records, epoch, step, &members))
            })
            .await;
        let mut proposals = match found {
            Ok(p) => p,
            Err(e) => {
                error!("could not read the proposals for the step in progress: {e:#}");
                return (StatusCode::INTERNAL_SERVER_ERROR, "could not read the proposals").into_response();
            }
        };
        // What matters first: the one asked for by id, the pending ones, then the best-signed.
        // A member who signs many lists cannot push a pending change out of sight, nor a
        // proposal somebody wants to sign.
        let asked = q.proposal.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let is_asked = |p: &crate::council::Proposal| asked.as_deref().map(|a| p.id.starts_with(a)).unwrap_or(false);
        proposals.sort_by(|a, b| {
            (is_asked(b), chain.pending.contains_key(&b.id), b.complete, b.signers.len())
                .cmp(&(is_asked(a), chain.pending.contains_key(&a.id), a.complete, a.signers.len()))
                .then_with(|| a.id.cmp(&b.id))
        });
        let signer = q.signer.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        if let (Some(e), Some(key)) = (extra.as_object_mut(), &signer) {
            let signed: Vec<&str> =
                proposals.iter().filter(|p| p.signers.contains(key)).map(|p| p.id.as_str()).collect();
            e.insert("signed_by_signer".into(), serde_json::json!(signed));
        }
        // Listed: the first of that order, and for every member of the list the first proposal
        // it signed, so that nobody's proposal can be pushed out of sight by others signing more.
        let mut listed: Vec<&crate::council::Proposal> = proposals.iter().take(MAX_LISTED_PROPOSALS).collect();
        for member in &list {
            if !listed.iter().any(|p| p.signers.contains(member)) {
                if let Some(p) = proposals.iter().find(|p| p.signers.contains(member)) {
                    listed.push(p);
                }
            }
        }
        if let Some(e) = extra.as_object_mut() {
            e.insert("proposals_total".into(), serde_json::json!(proposals.len()));
            e.insert("proposals".into(), serde_json::json!(listed));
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
    #[serde(default = "default_rollup_limit")]
    pub limit: usize,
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
    let since_seq = q.since_seq.unwrap_or(0);
    let limit = q.limit.clamp(1, 500);
    let policy = state.stats_policy();
    let anchors_digest = policy.trust.members_digest();

    let res = state
        .db
        .reader
        .with_conn(move |conn| {
            db_stats::query_eligible_rollups_page(conn, &since_date, since_seq, &policy, limit)
        })
        .await;

    match res {
        Ok(page) => Json(FedStatsRollupsPage {
            stats_root_hash: page.stats_root_hash,
            rollups: page.rollups,
            last_seq: page.last_seq,
            latest_seq: page.latest_seq,
            has_more: page.has_more,
            anchors_digest,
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
    if !check_write_origin(&state, &headers) {
        return (StatusCode::FORBIDDEN, "cross-origin write forbidden").into_response();
    }
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state
        .bad_sig_ip_limiter
        .has_budget(&ip_key, MAX_BAD_SIGS_PER_IP_PER_MIN)
    {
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
