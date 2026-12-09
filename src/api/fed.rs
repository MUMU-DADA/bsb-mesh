use crate::api::bsb::{check_write_origin, client_ip_key};
use crate::db::{repo, stats as db_stats};
use crate::federation::{
    build_fed_info, pull_specific_events, FedAnnounceRequest, FedEventsPage, FedIngestResponse,
    FedRollupIngestResponse, FedStatsRollupsPage,
};
use crate::protocol::{
    day_index_to_cst_date, now_unix_ms, parse_cst_date, unix_ms_to_cst_day_index, SignedEvent,
    SignedStatsRollup, SignedTrustList,
};
use crate::state::AppState;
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
            Ok(events) => Json(FedEventsPage {
                events,
                last_seq: 0,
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
        Ok((events, last_seq)) => Json(FedEventsPage { events, last_seq }).into_response(),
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
/// Enforces max 100 events per call (combined with 256 KB body limit middleware).
pub async fn post_fed_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<IngestEventsPayload>,
) -> Response {
    if !check_write_origin(&state, &headers) {
        return (StatusCode::FORBIDDEN, "cross-origin write forbidden").into_response();
    }
    let events = match payload {
        IngestEventsPayload::Single(e) => vec![e],
        IngestEventsPayload::Batch { events } => events,
        IngestEventsPayload::Array(events) => events,
    };
    if events.is_empty() || events.len() > 100 {
        return (
            StatusCode::BAD_REQUEST,
            "Batch must contain between 1 and 100 signed events",
        )
            .into_response();
    }

    match state.verify_and_ingest_batch(events, true).await {
        Ok(stats) => {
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
    if state.config.federation.enable_peer_discovery && !req.public_url.is_empty() {
        state.peers.add_discovered(&req.public_url);
    }

    let missing: Vec<String> = req
        .event_ids
        .into_iter()
        .take(64)
        .filter(|id| id.len() == 64 && !state.db.has_event(id))
        .collect();

    if !missing.is_empty() && !req.public_url.is_empty() {
        if let Some(norm) = crate::state::normalize_peer_url(&req.public_url) {
            if crate::state::is_allowed_peer_url(
                &norm,
                state.config.federation.reject_private_peers,
            ) {
                if let Ok(permit) = state.announce_pull_sem.clone().try_acquire_owned() {
                    let st = state.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        pull_specific_events(st, norm, missing).await;
                    });
                }
            }
        }
    }
    StatusCode::ACCEPTED
}

/// Export this node's local `trust.attest` rules as a signed TrustList (can be subscribed by other nodes).
pub async fn get_fed_trust_list(State(state): State<AppState>) -> Response {
    let pk = state.node_kp.pubkey_hex();
    let rules = match state
        .db
        .reader
        .with_conn(move |conn| repo::load_local_trust_rules_ro(conn, &pk))
        .await
    {
        Ok(r) => r,
        Err(e) => {
            error!("get_fed_trust_list db error: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };
    match SignedTrustList::build_and_sign(&state.node_kp, now_unix_ms(), rules) {
        Ok(tl) => Json(tl).into_response(),
        Err(e) => {
            error!("get_fed_trust_list sign error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct FedRollupsQuery {
    pub since_date: Option<String>,
    pub since_updated_at: Option<u64>,
    #[serde(default = "default_rollup_limit")]
    pub limit: usize,
}

fn default_rollup_limit() -> usize {
    200
}

/// Export all policy-eligible signed stats rollups (`since_date` in `Asia/Shanghai` `YYYY-MM-DD`,
/// optional `since_updated_at` incremental watermark). Rate-limited by `fed_egress_limiter`.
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
            let idx = unix_ms_to_cst_day_index(now_unix_ms()) - 14;
            day_index_to_cst_date(idx)
        }
    };
    let since_updated_at = q.since_updated_at;
    let limit = q.limit.clamp(1, 500);
    let policy = state.stats_policy();

    let res = state
        .db
        .reader
        .with_conn(move |conn| {
            db_stats::query_eligible_rollups_since(
                conn,
                &since_date,
                since_updated_at,
                &policy,
                limit,
            )
        })
        .await;

    match res {
        Ok((stats_root_hash, rollups)) => Json(FedStatsRollupsPage {
            stats_root_hash,
            rollups,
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

/// Zero-trust batch ingestion for `SignedStatsRollup`s (max 50 per request, 256 KB limit).
pub async fn post_fed_stats_rollups(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<IngestRollupsPayload>,
) -> Response {
    if !check_write_origin(&state, &headers) {
        return (StatusCode::FORBIDDEN, "cross-origin write forbidden").into_response();
    }
    let rollups = match payload {
        IngestRollupsPayload::Single(r) => vec![r],
        IngestRollupsPayload::Batch { rollups } => rollups,
        IngestRollupsPayload::Array(rollups) => rollups,
    };
    if rollups.is_empty() || rollups.len() > 50 {
        return (
            StatusCode::BAD_REQUEST,
            "Batch must contain between 1 and 50 signed stats rollups",
        )
            .into_response();
    }

    match state.verify_and_merge_rollups(rollups).await {
        Ok(stats) => {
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
