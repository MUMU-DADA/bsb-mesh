use crate::crypto::{parse_hex_32, sha256_hex};
use crate::db::node_census::{self as db_census, NodeLeaderboardSort};
use crate::db::repo;
use crate::db::stats::{self as db_stats, LeaderboardFilter, LeaderboardSort};
use crate::state::AppState;
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use tracing::error;

const STATS_CACHE_TTL_SECS: u64 = 30;
const MAX_LEADERBOARD_PAGE: usize = 200;

fn json_bytes_response(state: &AppState, serialized: Vec<u8>) -> Response {
    let etag = format!("\"{}\"", &sha256_hex(&serialized)[..16]);
    let cc = format!(
        "public, max-age={}, stale-while-revalidate={}",
        state.config.bsb_api.cache_max_age_secs,
        state.config.bsb_api.stale_while_revalidate_secs
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&cc) {
        headers.insert(header::CACHE_CONTROL, v);
    }
    if let Ok(v) = HeaderValue::from_str(&etag) {
        headers.insert(header::ETAG, v);
    }
    (StatusCode::OK, headers, serialized).into_response()
}

#[derive(Debug, Deserialize)]
pub struct OverviewQuery {
    #[serde(default = "default_overview_days")]
    pub days: usize,
    pub service: Option<String>,
}

fn default_overview_days() -> usize {
    14
}

fn resolve_optional_stats_service(
    state: &AppState,
    raw: Option<&str>,
) -> Result<Option<&'static str>, Response> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) if s.eq_ignore_ascii_case("all") => Ok(None),
        Some(s) => crate::api::bsb::resolve_requested_service(state, Some(s)).map(|sp| Some(sp.name)),
    }
}

/// Mainline BSB compatible `GET /api/overview` (backs `/stats/overview/`).
/// Uses Singleflight + epoch-invalidated bounded cache to prevent 480k-row cache stampedes.
pub async fn get_overview(
    State(state): State<AppState>,
    Query(q): Query<OverviewQuery>,
) -> Response {
    let service_filter = match resolve_optional_stats_service(&state, q.service.as_deref()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let days = q.days.clamp(1, 90);
    let svc_key = service_filter.unwrap_or("all");
    let cache_key = format!("overview:{svc_key}:{days}");
    let allow_cache = matches!(days, 7 | 14 | 30 | 90);
    let st = state.clone();

    let res = state
        .get_or_compute_cached_json(&cache_key, STATS_CACHE_TTL_SECS, allow_cache, move || async move {
            let policy = st.stats_policy();
            let enabled = st.config.stats.enabled;
            let now_ms = st.now_ms();
            let events_root_xor = {
                let idx = st.db.reconcile_index.read().unwrap();
                match service_filter {
                    Some(svc) => idx
                        .scope_summary(svc)
                        .map(|s| s.2)
                        .unwrap_or_else(|| "0".repeat(64)),
                    None => idx.summary().2,
                }
            };

            let baseline = st.db.genesis_baseline.clone();
            let overview = st
                .db
                .reader
                .with_db(move |conn| {
                    let started_date = db_stats::collection_started_date(conn, &policy, now_ms)?;
                    db_stats::query_bsb_overview_for_service(
                        conn,
                        &policy,
                        enabled,
                        &started_date,
                        now_ms,
                        days,
                        events_root_xor,
                        baseline.as_deref(),
                        service_filter,
                    )
                })
                .await?;
            Ok(serde_json::to_vec(&overview)?)
        })
        .await;

    match res {
        Ok(bytes) => json_bytes_response(&state, bytes),
        Err(e) => {
            error!("get_overview error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct LeaderboardQuery {
    pub sort: Option<String>,
    pub filter: Option<String>,
    pub service: Option<String>,
    #[serde(default = "default_page")]
    pub page: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_page() -> usize {
    1
}

fn default_limit() -> usize {
    20
}

/// Mainline BSB compatible `GET /api/leaderboard?sort={submissions|saved|skips}&filter={all|users|nodes}&page=1&limit=20`.
pub async fn get_leaderboard(
    State(state): State<AppState>,
    Query(q): Query<LeaderboardQuery>,
) -> Response {
    let service_filter = match resolve_optional_stats_service(&state, q.service.as_deref()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let sort = match LeaderboardSort::parse(q.sort.as_deref()) {
        Ok(s) => s,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let filter = match LeaderboardFilter::parse(q.filter.as_deref()) {
        Ok(f) => f,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let page = q.page.clamp(1, MAX_LEADERBOARD_PAGE);
    let limit = q.limit.clamp(1, 50);
    // Only cache standard top pages so page-enumeration scans cannot evict hot cache entries
    let allow_cache = page <= 10 && (limit == 20 || limit == 10 || limit == 50);
    let svc_key = service_filter.unwrap_or("all");
    let cache_key = format!(
        "leaderboard:{}:{}:{}:{}:{}",
        svc_key,
        sort.as_str(),
        filter.as_str(),
        page,
        limit
    );
    let st = state.clone();

    let res = state
        .get_or_compute_cached_json(&cache_key, STATS_CACHE_TTL_SECS, allow_cache, move || async move {
            let policy = st.stats_policy();
            let now_ms = st.now_ms();
            let baseline = st.db.genesis_baseline.clone();
            let lb = st
                .db
                .reader
                .with_db(move |conn| {
                    db_stats::query_bsb_leaderboard_for_service(
                        conn,
                        &policy,
                        sort,
                        filter,
                        page,
                        limit,
                        now_ms,
                        baseline.as_deref(),
                        service_filter,
                    )
                })
                .await?;
            Ok(serde_json::to_vec(&lb)?)
        })
        .await;

    match res {
        Ok(bytes) => json_bytes_response(&state, bytes),
        Err(e) => {
            error!("get_leaderboard error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CommunityStatsQuery {
    pub service: Option<String>,
}

/// Mainline BSB compatible `GET /api/communityStats` (today's community stats in `Asia/Shanghai`).
pub async fn get_community_stats(
    State(state): State<AppState>,
    Query(q): Query<CommunityStatsQuery>,
) -> Response {
    let service_filter = match resolve_optional_stats_service(&state, q.service.as_deref()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let svc_key = service_filter.unwrap_or("all");
    let cache_key = format!("communityStats:{svc_key}");
    let st = state.clone();
    let res = state
        .get_or_compute_cached_json(&cache_key, STATS_CACHE_TTL_SECS, true, move || async move {
            let policy = st.stats_policy();
            let enabled = st.config.stats.enabled;
            let now_ms = st.now_ms();
            let baseline = st.db.genesis_baseline.clone();
            let cs = st
                .db
                .reader
                .with_db(move |conn| {
                    let started_date = db_stats::collection_started_date(conn, &policy, now_ms)?;
                    db_stats::query_bsb_community_stats_for_service(
                        conn,
                        &policy,
                        enabled,
                        &started_date,
                        now_ms,
                        baseline.as_deref(),
                        service_filter,
                    )
                })
                .await?;
            Ok(serde_json::to_vec(&cs)?)
        })
        .await;

    match res {
        Ok(bytes) => json_bytes_response(&state, bytes),
        Err(e) => {
            error!("get_community_stats error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ContributionStatsQuery {
    #[serde(rename = "publicUserID")]
    pub public_user_id: Option<String>,
}

/// Mainline BSB compatible `GET /api/contributionStats?publicUserID=<id>`.
pub async fn get_contribution_stats(
    State(state): State<AppState>,
    Query(q): Query<ContributionStatsQuery>,
) -> Response {
    let Some(uid) = q
        .public_user_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= 128)
    else {
        return (StatusCode::BAD_REQUEST, "publicUserID is required").into_response();
    };

    let cache_key = format!("user:contributionStats:{uid}");
    let st = state.clone();
    let res = state
        .get_or_compute_cached_json(&cache_key, STATS_CACHE_TTL_SECS, true, move || async move {
            let policy = st.stats_policy();
            let now_ms = st.now_ms();
            // Submissions this node's own bridge filed for the user while no anchor node answers for the bridge.
            let door_alias = repo::bridge_namespaced_id(&st.bridge_kp.pubkey_hex(), &uid);
            let cs = st
                .db
                .reader
                .with_db(move |conn| {
                    db_stats::query_bsb_contribution_stats(conn, &policy, &uid, &door_alias, now_ms)
                })
                .await?;
            Ok(serde_json::to_vec(&cs)?)
        })
        .await;

    match res {
        Ok(bytes) => json_bytes_response(&state, bytes),
        Err(e) => {
            error!("get_contribution_stats db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct NodeStatsQuery {
    #[serde(default = "default_overview_days")]
    pub days: usize,
    pub sort: Option<String>,
    #[serde(default = "default_page")]
    pub page: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

/// Network-wide verified node scale & per-node historical contribution leaderboard (`GET /api/nodeStats`).
pub async fn get_node_stats(
    State(state): State<AppState>,
    Query(q): Query<NodeStatsQuery>,
) -> Response {
    let sort = match NodeLeaderboardSort::parse(q.sort.as_deref()) {
        Ok(s) => s,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let days = q.days.clamp(1, 90);
    let page = q.page.clamp(1, MAX_LEADERBOARD_PAGE);
    let limit = q.limit.clamp(1, 50);
    let allow_cache =
        matches!(days, 7 | 14 | 30 | 90) && page <= 10 && matches!(limit, 10 | 20 | 50);
    let cache_key = format!("nodeStats:{}:{}:{}:{}", days, sort.as_str(), page, limit);
    let st = state.clone();

    let res = state
        .get_or_compute_cached_json(&cache_key, STATS_CACHE_TTL_SECS, allow_cache, move || async move {
            let policy = st.stats_policy();
            let now_ms = st.now_ms();
            let (_, _, events_root_xor) = st.db.reconcile_index.read().unwrap().summary();
            let resp = st
                .db
                .reader
                .with_db(move |conn| {
                    let stats_root_hash = db_stats::query_stats_root_hash(conn, &policy)?;
                    db_census::query_node_stats(
                        conn,
                        &policy,
                        now_ms,
                        days,
                        sort,
                        page,
                        limit,
                        events_root_xor,
                        stats_root_hash,
                    )
                })
                .await?;
            Ok(serde_json::to_vec(&resp)?)
        })
        .await;

    match res {
        Ok(bytes) => json_bytes_response(&state, bytes),
        Err(e) => {
            error!("get_node_stats error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct NodeContributionQuery {
    #[serde(rename = "nodePubkey")]
    pub node_pubkey: Option<String>,
    #[serde(default = "default_node_contrib_days")]
    pub days: usize,
}

fn default_node_contrib_days() -> usize {
    30
}

const NODE_NOT_FOUND_SENTINEL: &str = "__BSB_NODE_NOT_FOUND__";

/// Single-node daily history & recent relayed segments (`GET /api/nodeContribution?nodePubkey=<hex>&days=30`).
pub async fn get_node_contribution(
    State(state): State<AppState>,
    Query(q): Query<NodeContributionQuery>,
) -> Response {
    let Some(node_pk) = q
        .node_pubkey
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| parse_hex_32(s).is_ok())
    else {
        return (
            StatusCode::BAD_REQUEST,
            "nodePubkey must be a 64-character lowercase hex key id",
        )
            .into_response();
    };
    let days = q.days.clamp(1, 90);
    let allow_cache = matches!(days, 7 | 14 | 30 | 90);
    let cache_key = format!("user:nodeContribution:{node_pk}:{days}");
    let st = state.clone();

    let res = state
        .get_or_compute_cached_json(&cache_key, STATS_CACHE_TTL_SECS, allow_cache, move || async move {
            let policy = st.stats_policy();
            let now_ms = st.now_ms();
            let pk = node_pk.clone();
            let found = st
                .db
                .reader
                .with_db(move |conn| {
                    db_census::query_node_contribution(conn, &policy, &pk, now_ms, days)
                })
                .await?;
            match found {
                Some(resp) => Ok(serde_json::to_vec(&resp)?),
                None => Err(anyhow::anyhow!(NODE_NOT_FOUND_SENTINEL)),
            }
        })
        .await;

    match res {
        Ok(bytes) => json_bytes_response(&state, bytes),
        Err(e) if e.to_string() == NODE_NOT_FOUND_SENTINEL => {
            (StatusCode::NOT_FOUND, "node not found").into_response()
        }
        Err(e) => {
            error!("get_node_contribution error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}
