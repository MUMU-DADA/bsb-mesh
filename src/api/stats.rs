use crate::crypto::{parse_hex_32, sha256_hex};
use crate::db::node_census::{self as db_census, NodeLeaderboardSort};
use crate::db::repo;
use crate::db::statements as db_statements;
use crate::db::stats::{self as db_stats, LeaderboardFilter, LeaderboardSort};
use crate::state::AppState;
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;
use tracing::error;

const STATS_CACHE_TTL_SECS: u64 = 120;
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

            let baseline = st.db.current_genesis_baseline();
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
            let baseline = st.db.current_genesis_baseline();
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
    /// How many people each of today's boards lists: 1 to `TODAY_BOARD_MAX`, 5 when not given
    /// (what the original server and its extension expect).
    pub limit: Option<usize>,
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
    let board_len = q
        .limit
        .unwrap_or(db_stats::TODAY_BOARD_DEFAULT)
        .clamp(1, db_stats::TODAY_BOARD_MAX);
    let cache_key = format!("communityStats:{svc_key}:{board_len}");
    let st = state.clone();
    let res = state
        .get_or_compute_cached_json(&cache_key, STATS_CACHE_TTL_SECS, true, move || async move {
            let policy = st.stats_policy();
            let enabled = st.config.stats.enabled;
            let now_ms = st.now_ms();
            let baseline = st.db.current_genesis_baseline();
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
                        board_len,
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

/// What a person or node did, together with what it says about itself: the page shows both, and a
/// second request for the latter would cost another trip around the world.
#[derive(Serialize)]
struct WithIntroduction<T> {
    #[serde(flatten)]
    stats: T,
    /// `null` for users of older extensions: they have no key to sign one with.
    introduction: Option<db_statements::Introduction>,
}

#[derive(Debug, Deserialize)]
pub struct ContributionStatsQuery {
    #[serde(rename = "publicUserID")]
    pub public_user_id: Option<String>,
    pub cursor: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: usize,
    /// Sent by the other network's extension only (see `contribution_stats_for_their_extension`).
    pub year: Option<String>,
    /// `calendar`: only the calendar of `year`.
    pub fields: Option<String>,
}

/// `GET /api/contributionStats` with `year`: the "我的贡献" page of the other Bilibili network's
/// extension, in the shape it checks (`db_stats::BsbContributionCompatResponse`). The request is
/// refused as their server refuses it (BilibiliSponsorBlock/server `panels.go`): a public user ID
/// of 64 hex digits, a year from 2020 to this one, `fields` only `calendar`.
async fn contribution_stats_for_their_extension(
    state: AppState,
    public_user_id: Option<String>,
    year: String,
    fields: Option<String>,
) -> Response {
    let refuse = || {
        (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({ "error": "invalid_contribution_query" })))
            .into_response()
    };
    let this_year = crate::protocol::unix_ms_to_cst_date(state.now_ms())[..4].to_string();
    let Some(uid) = public_user_id
        .filter(|u| u.len() == 64 && u.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    else {
        return refuse();
    };
    let y = match year.parse::<i32>() {
        Ok(y) if year.len() == 4 && year.bytes().all(|b| b.is_ascii_digit()) && y >= 2020 && year <= this_year => y,
        _ => return refuse(),
    };
    let calendar_only = match fields.as_deref() {
        None => false,
        Some("calendar") => true,
        Some(_) => return refuse(),
    };
    let cache_key = format!(
        "user:contributionStatsCompat:{uid}:{y}:{}",
        if calendar_only { "calendar" } else { "all" }
    );
    let st = state.clone();
    let res = state
        .get_or_compute_cached_json(&cache_key, STATS_CACHE_TTL_SECS, true, move || async move {
            let policy = st.stats_policy();
            let now_ms = st.now_ms();
            let baseline = st.db.current_genesis_baseline();
            let rows_cap = if st.config.storage.hdd_covering_index {
                db_stats::CONTRIBUTOR_ROWS_CAP_HDD
            } else {
                db_stats::CONTRIBUTOR_ROWS_CAP
            };
            let door_alias = repo::bridge_namespaced_id(&st.bridge_kp.pubkey_hex(), &uid);
            let index = st.db.contributor_index_ready();
            let answer = st
                .db
                .reader
                .with_db(move |conn| {
                    db_stats::query_bsb_contribution_compat(
                        conn,
                        &policy,
                        &uid,
                        &door_alias,
                        now_ms,
                        y,
                        calendar_only,
                        baseline.as_deref(),
                        rows_cap,
                        index,
                    )
                })
                .await?;
            Ok(serde_json::to_vec(&answer)?)
        })
        .await;
    match res {
        Ok(bytes) => json_bytes_response(&state, bytes),
        Err(e) => {
            error!("contribution stats for the other extension: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Mainline BSB compatible `GET /api/contributionStats?publicUserID=<id>[&cursor=<ts:uuid>&limit=20]`.
/// With `year` (which only the other Bilibili network's extension sends) the answer has the shape
/// that extension checks: see [`contribution_stats_for_their_extension`].
pub async fn get_contribution_stats(
    State(state): State<AppState>,
    Query(q): Query<ContributionStatsQuery>,
) -> Response {
    if let Some(year) = q.year {
        return contribution_stats_for_their_extension(state, q.public_user_id, year, q.fields).await;
    }
    let Some(uid) = q
        .public_user_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= 128)
    else {
        return (StatusCode::BAD_REQUEST, "publicUserID is required").into_response();
    };
    let parsed_cursor = match q.cursor.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => match db_stats::parse_segment_cursor(Some(raw)) {
            Some(c) => Some(c),
            None => return (StatusCode::BAD_REQUEST, "invalid cursor").into_response(),
        },
    };
    let limit = q.limit.clamp(1, 50);
    let allow_cache = parsed_cursor.is_none() && (limit == 20 || limit == 10 || limit == 50);
    let cache_key = format!("user:contributionStats:{uid}:{limit}");
    let st = state.clone();
    let res = state
        .get_or_compute_cached_json(&cache_key, STATS_CACHE_TTL_SECS, allow_cache, move || async move {
            let policy = st.stats_policy();
            let now_ms = st.now_ms();
            let baseline = st.db.current_genesis_baseline();
            let rows_cap = if st.config.storage.hdd_covering_index {
                db_stats::CONTRIBUTOR_ROWS_CAP_HDD
            } else {
                db_stats::CONTRIBUTOR_ROWS_CAP
            };
            // Submissions this node's own bridge filed for the user while no anchor node answers for the bridge.
            let door_alias = repo::bridge_namespaced_id(&st.bridge_kp.pubkey_hex(), &uid);
            let cs = st
                .db
                .reader
                .with_db(move |conn| {
                    let stats = db_stats::query_bsb_contribution_stats_paginated(
                        conn,
                        &policy,
                        &uid,
                        &door_alias,
                        now_ms,
                        baseline.as_deref(),
                        parsed_cursor.as_ref(),
                        limit,
                        rows_cap,
                    )?;
                    let introduction =
                        db_statements::introduction_if_key(conn, &policy.trust, &uid)?;
                    Ok(WithIntroduction { stats, introduction })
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
            let epoch = st.db.stats_epoch.load(Ordering::Acquire);
            let aggregates = st.node_aggregates.clone();
            let resp = st
                .db
                .reader
                .with_db(move |conn| {
                    let stats_root_hash = db_stats::query_stats_root_hash(conn, &policy)?;
                    db_census::query_node_stats_shared(
                        conn,
                        &policy,
                        now_ms,
                        days,
                        sort,
                        page,
                        limit,
                        events_root_xor,
                        stats_root_hash,
                        Some((&aggregates, epoch)),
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
    pub cursor: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_node_contrib_days() -> usize {
    30
}

const NODE_NOT_FOUND_SENTINEL: &str = "__BSB_NODE_NOT_FOUND__";

/// Single-node daily history & cursor-paginated relayed segments (`GET /api/nodeContribution?nodePubkey=<hex>&days=30[&cursor=<ts:uuid>&limit=20]`).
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
    let parsed_cursor = match q.cursor.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => match db_stats::parse_segment_cursor(Some(raw)) {
            Some(c) => Some(c),
            None => return (StatusCode::BAD_REQUEST, "invalid cursor").into_response(),
        },
    };
    let days = q.days.clamp(1, 90);
    let limit = q.limit.clamp(1, 50);
    let allow_cache =
        parsed_cursor.is_none() && matches!(days, 7 | 14 | 30 | 90) && matches!(limit, 10 | 20 | 50);
    let cache_key = format!("user:nodeContribution:{node_pk}:{days}:{limit}");
    let st = state.clone();

    let res = state
        .get_or_compute_cached_json(&cache_key, STATS_CACHE_TTL_SECS, allow_cache, move || async move {
            let policy = st.stats_policy();
            let now_ms = st.now_ms();
            let pk = node_pk.clone();
            let epoch = st.db.stats_epoch.load(Ordering::Acquire);
            let aggregates = st.node_aggregates.clone();
            let found = st
                .db
                .reader
                .with_db(move |conn| {
                    let found = db_census::query_node_contribution_paginated(
                        conn,
                        &policy,
                        &pk,
                        now_ms,
                        days,
                        parsed_cursor.as_ref(),
                        limit,
                        Some((&aggregates, epoch)),
                    )?;
                    let Some(stats) = found else { return Ok(None) };
                    let introduction =
                        Some(db_statements::introduction_of(conn, &policy.trust, &pk)?);
                    Ok(Some(WithIntroduction { stats, introduction }))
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

const TOP_USERS_CACHE_TTL_SECS: u64 = 300;

fn parse_sb_sort_type(raw: Option<&str>) -> Option<LeaderboardSort> {
    match raw.map(str::trim) {
        Some("0") => Some(LeaderboardSort::Saved),
        Some("1") => Some(LeaderboardSort::Skips),
        Some("2") => Some(LeaderboardSort::Submissions),
        _ => None,
    }
}

fn parse_sb_bool_flag(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("true") | Some("1") | Some("yes")
    )
}

fn is_valid_category_for_service(category: &str, service_filter: Option<&str>) -> bool {
    match service_filter {
        Some(svc) => crate::sites::lookup_site(svc)
            .map(|spec| spec.categories.contains(&category))
            .unwrap_or(false),
        None => crate::sites::BUILTIN_SITES
            .iter()
            .any(|spec| spec.categories.contains(&category)),
    }
}

#[derive(Debug, Deserialize)]
pub struct TopUsersQuery {
    #[serde(rename = "sortType")]
    pub sort_type: Option<String>,
    #[serde(rename = "categoryStats")]
    pub category_stats: Option<String>,
    pub service: Option<String>,
}

/// Upstream SponsorBlock-compatible `GET /api/getTopUsers?sortType=0|1|2[&categoryStats=true][&service=...]`.
pub async fn get_top_users(
    State(state): State<AppState>,
    Query(q): Query<TopUsersQuery>,
) -> Response {
    let Some(sort) = parse_sb_sort_type(q.sort_type.as_deref()) else {
        return (StatusCode::BAD_REQUEST, "sortType must be 0, 1, or 2").into_response();
    };
    let service_filter = match resolve_optional_stats_service(&state, q.service.as_deref()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let include_cat = parse_sb_bool_flag(q.category_stats.as_deref());
    let svc_key = service_filter.unwrap_or("all");
    let cache_key = format!("sb_top_users:{svc_key}:{}:{include_cat}", sort.as_str());
    let st = state.clone();

    let res = state
        .get_or_compute_cached_json(&cache_key, TOP_USERS_CACHE_TTL_SECS, true, move || async move {
            let policy = st.stats_policy();
            let now_ms = st.now_ms();
            let baseline = st.db.current_genesis_baseline();
            let outcome = st
                .db
                .reader
                .with_db(move |conn| {
                    db_stats::query_sb_top_users_for_service(
                        conn,
                        &policy,
                        sort,
                        include_cat,
                        now_ms,
                        baseline.as_deref(),
                        service_filter,
                    )
                })
                .await?;
            match outcome {
                db_stats::TopUsersQueryOutcome::Ok(resp) => Ok(serde_json::to_vec(&resp)?),
                db_stats::TopUsersQueryOutcome::LoadShed => Ok(Vec::new()),
            }
        })
        .await;

    match res {
        Ok(bytes) if bytes.is_empty() => {
            (StatusCode::SERVICE_UNAVAILABLE, "Disabled for load reasons").into_response()
        }
        Ok(bytes) => json_bytes_response(&state, bytes),
        Err(e) => {
            error!("get_top_users error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct TopCategoryUsersQuery {
    #[serde(rename = "sortType")]
    pub sort_type: Option<String>,
    pub category: Option<String>,
    pub service: Option<String>,
}

/// Upstream SponsorBlock-compatible `GET /api/getTopCategoryUsers?sortType=0|1|2&category=<cat>[&service=...]`.
pub async fn get_top_category_users(
    State(state): State<AppState>,
    Query(q): Query<TopCategoryUsersQuery>,
) -> Response {
    let Some(sort) = parse_sb_sort_type(q.sort_type.as_deref()) else {
        return (StatusCode::BAD_REQUEST, "sortType must be 0, 1, or 2").into_response();
    };
    let service_filter = match resolve_optional_stats_service(&state, q.service.as_deref()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let category = q.category.as_deref().map(str::trim).unwrap_or("");
    if category.is_empty() || !is_valid_category_for_service(category, service_filter) {
        return (StatusCode::BAD_REQUEST, "invalid or missing category").into_response();
    }
    let svc_key = service_filter.unwrap_or("all");
    let cat_owned = category.to_string();
    let cache_key = format!("sb_top_cat:{svc_key}:{cat_owned}:{}", sort.as_str());
    let st = state.clone();

    let res = state
        .get_or_compute_cached_json(&cache_key, TOP_USERS_CACHE_TTL_SECS, true, move || async move {
            let policy = st.stats_policy();
            let baseline = st.db.current_genesis_baseline();
            let outcome = st
                .db
                .reader
                .with_db(move |conn| {
                    db_stats::query_sb_top_category_users_for_service(
                        conn,
                        &policy,
                        sort,
                        &cat_owned,
                        baseline.as_deref(),
                        service_filter,
                    )
                })
                .await?;
            match outcome {
                db_stats::TopUsersQueryOutcome::Ok(resp) => Ok(serde_json::to_vec(&resp)?),
                db_stats::TopUsersQueryOutcome::LoadShed => Ok(Vec::new()),
            }
        })
        .await;

    match res {
        Ok(bytes) if bytes.is_empty() => {
            (StatusCode::SERVICE_UNAVAILABLE, "Disabled for load reasons").into_response()
        }
        Ok(bytes) => json_bytes_response(&state, bytes),
        Err(e) => {
            error!("get_top_category_users error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Proactively warm all standard dashboard cache entries in memory so human tab switches,
/// site filters, and sort toggles hit pre-serialized RAM bytes in <1 ms instead of cold DB scans.
pub async fn warm_dashboard_caches_once(state: &AppState) {
    let _ = crate::api::telemetry::build_network_stats(state).await;

    let enabled = state.effective_enabled_services();
    let mut service_opts: Vec<Option<String>> = vec![None];
    if enabled.len() > 1 {
        for s in &enabled {
            service_opts.push(Some(s.clone()));
        }
    }

    for svc in &service_opts {
        let _ = get_overview(
            State(state.clone()),
            Query(OverviewQuery {
                days: 14,
                service: svc.clone(),
            }),
        )
        .await;
        // Warm what the console and the TUI ask for (20 a board); a client that asks for the
        // original 5 is answered from its own cache entry.
        let _ = get_community_stats(
            State(state.clone()),
            Query(CommunityStatsQuery {
                service: svc.clone(),
                limit: Some(db_stats::TODAY_BOARD_MAX),
            }),
        )
        .await;
        for sort in ["submissions", "saved", "skips"] {
            for filter in ["all", "users", "nodes"] {
                let _ = get_leaderboard(
                    State(state.clone()),
                    Query(LeaderboardQuery {
                        sort: Some(sort.to_string()),
                        filter: Some(filter.to_string()),
                        service: svc.clone(),
                        page: 1,
                        limit: 20,
                    }),
                )
                .await;
            }
        }
    }

    for sort in ["skips", "submissions", "active_days"] {
        let _ = get_node_stats(
            State(state.clone()),
            Query(NodeStatsQuery {
                days: 14,
                sort: Some(sort.to_string()),
                page: 1,
                limit: 20,
            }),
        )
        .await;
    }
}
