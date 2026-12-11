use crate::crypto::sha256_hex;
use crate::db::repo;
use crate::db::stats::{self as db_stats, LeaderboardSort};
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
}

fn default_overview_days() -> usize {
    14
}

/// Mainline BSB compatible `GET /api/overview` (backs `/stats/overview/`).
/// Uses Singleflight + epoch-invalidated bounded cache to prevent 480k-row cache stampedes.
pub async fn get_overview(
    State(state): State<AppState>,
    Query(q): Query<OverviewQuery>,
) -> Response {
    let days = q.days.clamp(1, 90);
    let cache_key = format!("overview:{days}");
    let allow_cache = matches!(days, 7 | 14 | 30 | 90);
    let st = state.clone();

    let res = state
        .get_or_compute_cached_json(&cache_key, STATS_CACHE_TTL_SECS, allow_cache, move || async move {
            let policy = st.stats_policy();
            let enabled = st.config.stats.enabled;
            let now_ms = st.now_ms();
            let (_, _, events_root_xor) = st.db.reconcile_index.read().unwrap().summary();

            let baseline = st.db.genesis_baseline.clone();
            let overview = st
                .db
                .reader
                .with_conn(move |conn| {
                    let started_date = db_stats::collection_started_date(conn, &policy, now_ms)?;
                    db_stats::query_bsb_overview_with_baseline(
                        conn,
                        &policy,
                        enabled,
                        &started_date,
                        now_ms,
                        days,
                        events_root_xor,
                        baseline.as_deref(),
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

/// Mainline BSB compatible `GET /api/leaderboard?sort={submissions|saved|skips}&page=1&limit=20`.
pub async fn get_leaderboard(
    State(state): State<AppState>,
    Query(q): Query<LeaderboardQuery>,
) -> Response {
    let sort = match LeaderboardSort::parse(q.sort.as_deref()) {
        Ok(s) => s,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let page = q.page.clamp(1, MAX_LEADERBOARD_PAGE);
    let limit = q.limit.clamp(1, 50);
    // Only cache standard top pages so page-enumeration scans cannot evict hot cache entries
    let allow_cache = page <= 10 && (limit == 20 || limit == 10 || limit == 50);
    let cache_key = format!("leaderboard:{}:{}:{}", sort.as_str(), page, limit);
    let st = state.clone();

    let res = state
        .get_or_compute_cached_json(&cache_key, STATS_CACHE_TTL_SECS, allow_cache, move || async move {
            let policy = st.stats_policy();
            let now_ms = st.now_ms();
            let baseline = st.db.genesis_baseline.clone();
            let lb = st
                .db
                .reader
                .with_conn(move |conn| {
                    db_stats::query_bsb_leaderboard_with_baseline(
                        conn,
                        &policy,
                        sort,
                        page,
                        limit,
                        now_ms,
                        baseline.as_deref(),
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

/// Mainline BSB compatible `GET /api/communityStats` (today's community stats in `Asia/Shanghai`).
pub async fn get_community_stats(State(state): State<AppState>) -> Response {
    let st = state.clone();
    let res = state
        .get_or_compute_cached_json("communityStats", STATS_CACHE_TTL_SECS, true, move || async move {
            let policy = st.stats_policy();
            let enabled = st.config.stats.enabled;
            let now_ms = st.now_ms();
            let baseline = st.db.genesis_baseline.clone();
            let cs = st
                .db
                .reader
                .with_conn(move |conn| {
                    let started_date = db_stats::collection_started_date(conn, &policy, now_ms)?;
                    db_stats::query_bsb_community_stats_with_baseline(
                        conn,
                        &policy,
                        enabled,
                        &started_date,
                        now_ms,
                        baseline.as_deref(),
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
                .with_conn(move |conn| {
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
