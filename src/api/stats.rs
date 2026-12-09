use crate::crypto::sha256_hex;
use crate::db::stats::{self as db_stats, LeaderboardSort};
use crate::protocol::now_unix_ms;
use crate::state::AppState;
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use std::sync::atomic::Ordering;
use std::time::Instant;

const STATS_CACHE_TTL_SECS: u64 = 15;

fn cached_json_response(state: &AppState, cache_key: &str) -> Option<Response> {
    let epoch = state.db.stats_epoch.load(Ordering::Relaxed);
    let entry = state.stats_cache.get(cache_key)?;
    let (cached_epoch, cached_at, bytes) = entry.value();
    if *cached_epoch == epoch && cached_at.elapsed().as_secs() < STATS_CACHE_TTL_SECS {
        return Some(json_bytes_response(state, bytes.clone()));
    }
    None
}

fn store_and_respond(state: &AppState, cache_key: String, bytes: Vec<u8>) -> Response {
    let epoch = state.db.stats_epoch.load(Ordering::Relaxed);
    if state.stats_cache.len() > 256 {
        state.stats_cache.clear();
    }
    state
        .stats_cache
        .insert(cache_key, (epoch, Instant::now(), bytes.clone()));
    json_bytes_response(state, bytes)
}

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
pub async fn get_overview(
    State(state): State<AppState>,
    Query(q): Query<OverviewQuery>,
) -> Response {
    let days = q.days.clamp(1, 90);
    let cache_key = format!("overview:{days}");
    if let Some(resp) = cached_json_response(&state, &cache_key) {
        return resp;
    }

    let policy = state.stats_policy();
    let enabled = state.config.stats.enabled;
    let started_date = state.db.collection_started_date();
    let now_ms = now_unix_ms();
    let (_, _, events_root_xor) = state.db.reconcile_index.read().unwrap().summary();

    let res = state
        .db
        .reader
        .with_conn(move |conn| {
            db_stats::query_bsb_overview(
                conn,
                &policy,
                enabled,
                &started_date,
                now_ms,
                days,
                events_root_xor,
            )
        })
        .await;

    match res {
        Ok(overview) => match serde_json::to_vec(&overview) {
            Ok(bytes) => store_and_respond(&state, cache_key, bytes),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        },
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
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
    let page = q.page.max(1);
    let limit = q.limit.clamp(1, 50);
    let cache_key = format!("leaderboard:{}:{}:{}", sort.as_str(), page, limit);
    if let Some(resp) = cached_json_response(&state, &cache_key) {
        return resp;
    }

    let policy = state.stats_policy();
    let now_ms = now_unix_ms();
    let res = state
        .db
        .reader
        .with_conn(move |conn| db_stats::query_bsb_leaderboard(conn, &policy, sort, page, limit, now_ms))
        .await;

    match res {
        Ok(lb) => match serde_json::to_vec(&lb) {
            Ok(bytes) => store_and_respond(&state, cache_key, bytes),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        },
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Mainline BSB compatible `GET /api/communityStats` (today's community stats in `Asia/Shanghai`).
pub async fn get_community_stats(State(state): State<AppState>) -> Response {
    let cache_key = "communityStats".to_string();
    if let Some(resp) = cached_json_response(&state, &cache_key) {
        return resp;
    }

    let policy = state.stats_policy();
    let enabled = state.config.stats.enabled;
    let started_date = state.db.collection_started_date();
    let now_ms = now_unix_ms();

    let res = state
        .db
        .reader
        .with_conn(move |conn| {
            db_stats::query_bsb_community_stats(conn, &policy, enabled, &started_date, now_ms)
        })
        .await;

    match res {
        Ok(cs) => match serde_json::to_vec(&cs) {
            Ok(bytes) => store_and_respond(&state, cache_key, bytes),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        },
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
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

    let policy = state.stats_policy();
    let now_ms = now_unix_ms();
    let res = state
        .db
        .reader
        .with_conn(move |conn| db_stats::query_bsb_contribution_stats(conn, &policy, &uid, now_ms))
        .await;

    match res {
        Ok(cs) => match serde_json::to_vec(&cs) {
            Ok(bytes) => json_bytes_response(&state, bytes),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        },
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}
