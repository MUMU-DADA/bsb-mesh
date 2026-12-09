use crate::crypto::sha256_hex;
use crate::db::{repo, stats as db_stats};
use crate::protocol::{
    now_unix_ms, EventKind, EventOrigin, SegmentSubmitPayload, SegmentVotePayload, SignedEvent,
    VoteType, VALID_ACTION_TYPES, VALID_CATEGORIES,
};
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, Path, Query, RawQuery, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;

pub async fn get_ready() -> impl IntoResponse {
    (StatusCode::OK, "OK")
}

pub async fn get_status(State(state): State<AppState>) -> impl IntoResponse {
    let reqs = state.status_requests.fetch_add(1, Ordering::Relaxed) + 1;
    let uptime = state.started_at.elapsed().as_secs_f64();
    let event_count = state.db.reconcile_index.read().unwrap().total_count();
    let peers = state.peers.list_all();
    let healthy_peers = peers
        .iter()
        .filter(|p| p.fail_count == 0 && p.bad_score < 5)
        .count();

    let policy = state.stats_policy();
    let summary = state
        .db
        .reader
        .with_conn(move |conn| db_stats::query_total_stats_with_policy(conn, &policy))
        .await
        .unwrap_or_else(|_| db_stats::TotalStatsSummary {
            total_events: event_count,
            ..Default::default()
        });

    Json(json!({
        "uptime": uptime,
        "protocol": "bsb-mesh/v1",
        "role": "federated-peer",
        "nodePubkey": state.node_kp.pubkey_hex(),
        "genesisHash": state.db.genesis_hash.as_ref(),
        "totalSegments": summary.segments,
        "totalEvents": summary.total_events,
        "totalViews": summary.skips,
        "totalSavedMs": summary.saved_ms,
        "contributors": summary.contributors,
        "peersTotal": peers.len(),
        "peersHealthy": healthy_peers,
        "statusRequests": reqs,
        "db": 47
    }))
}

pub async fn get_total_stats(State(state): State<AppState>) -> impl IntoResponse {
    let policy = state.stats_policy();
    let summary = state
        .db
        .reader
        .with_conn(move |conn| db_stats::query_total_stats_with_policy(conn, &policy))
        .await
        .unwrap_or_default();

    Json(json!({
        "userCount": summary.contributors,
        "activeUsers": summary.contributors,
        "apiUsers": summary.contributors,
        "viewCount": summary.skips,
        "totalSubmissions": summary.segments,
        "totalSignedEvents": summary.total_events,
        "minutesSaved": (summary.saved_ms as f64) / 60_000.0,
        "savedMs": summary.saved_ms
    }))
}

#[derive(Debug, Default)]
struct SegmentQueryFilters {
    video_id: Option<String>,
    cid: Option<String>,
    categories: Vec<String>,
    action_types: Vec<String>,
    service: String,
}

/// Parses both `?categories=["sponsor","intro"]` and repeated `?category=sponsor&category=intro`.
fn parse_raw_segment_query(raw: Option<&str>) -> Result<SegmentQueryFilters, String> {
    let mut out = SegmentQueryFilters {
        service: "Bilibili".to_string(),
        ..Default::default()
    };
    let Some(qs) = raw else {
        return Ok(out);
    };
    for (k, v) in url::form_urlencoded::parse(qs.as_bytes()) {
        match k.as_ref() {
            "videoID" => out.video_id = Some(v.into_owned()),
            "cid" => {
                if !v.is_empty() {
                    out.cid = Some(v.into_owned());
                }
            }
            "service" => {
                if !v.is_empty() {
                    out.service = v.into_owned();
                }
            }
            "category" => {
                if !v.is_empty() {
                    out.categories.push(v.into_owned());
                }
            }
            "categories" => {
                let parsed: Vec<String> = serde_json::from_str(&v)
                    .map_err(|_| "invalid JSON array for categories".to_string())?;
                out.categories.extend(parsed);
            }
            "actionType" => {
                if !v.is_empty() {
                    out.action_types.push(v.into_owned());
                }
            }
            "actionTypes" => {
                let parsed: Vec<String> = serde_json::from_str(&v)
                    .map_err(|_| "invalid JSON array for actionTypes".to_string())?;
                out.action_types.extend(parsed);
            }
            _ => {}
        }
    }
    Ok(out)
}

#[derive(Serialize)]
struct HashVideoGroup {
    #[serde(rename = "videoID")]
    video_id: String,
    hash: String,
    segments: Vec<repo::BsbSegmentDto>,
}

pub async fn get_skip_segments_by_hash(
    State(state): State<AppState>,
    Path(prefix): Path<String>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    state
        .metrics
        .bsb_queries_served
        .fetch_add(1, Ordering::Relaxed);
    let prefix = prefix.to_ascii_lowercase();
    if prefix.len() < 4
        || prefix.len() > 32
        || !prefix.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return (
            StatusCode::BAD_REQUEST,
            "Hash prefix must be 4..=32 lowercase hex characters.",
        )
            .into_response();
    }

    let filters = match parse_raw_segment_query(raw_query.as_deref()) {
        Ok(f) => f,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };

    let p_clone = prefix.clone();
    let cats = filters.categories;
    let acts = filters.action_types;
    let svc = filters.service;
    let res = state
        .db
        .reader
        .with_conn(move |conn| repo::query_by_hash_prefix(conn, &p_clone, &cats, &acts, &svc))
        .await;

    match res {
        Ok(groups) => {
            if groups.is_empty() {
                return empty_segments_response(&state);
            }
            let payload: Vec<HashVideoGroup> = groups
                .into_iter()
                .map(|(video_id, hash, segments)| HashVideoGroup {
                    video_id,
                    hash,
                    segments,
                })
                .collect();
            json_with_short_cache(&state, &payload)
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

pub async fn get_skip_segments(
    State(state): State<AppState>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    state
        .metrics
        .bsb_queries_served
        .fetch_add(1, Ordering::Relaxed);
    let filters = match parse_raw_segment_query(raw_query.as_deref()) {
        Ok(f) => f,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let Some(video_id) = filters.video_id.filter(|v| !v.is_empty()) else {
        return (StatusCode::BAD_REQUEST, "videoID not specified").into_response();
    };
    let cid = filters.cid;
    let cats = filters.categories;
    let acts = filters.action_types;
    let svc = filters.service;

    let res = state
        .db
        .reader
        .with_conn(move |conn| {
            repo::query_by_video_id(conn, &video_id, cid.as_deref(), &cats, &acts, &svc)
        })
        .await;

    match res {
        Ok(segs) => {
            if segs.is_empty() {
                return empty_segments_response(&state);
            }
            json_with_short_cache(&state, &segs)
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

fn empty_segments_response(state: &AppState) -> Response {
    if state.config.bsb_api.empty_status == 404 {
        (StatusCode::NOT_FOUND, "Not Found").into_response()
    } else {
        json_with_short_cache(state, &Vec::<Value>::new())
    }
}

fn json_with_short_cache<T: Serialize>(state: &AppState, body: &T) -> Response {
    let serialized = serde_json::to_vec(body).unwrap_or_else(|_| b"[]".to_vec());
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
struct IncomingSegmentItem {
    segment: [f64; 2],
    category: String,
    #[serde(rename = "actionType", default = "default_skip")]
    action_type: String,
    #[serde(default)]
    description: String,
}

fn default_skip() -> String {
    "skip".to_string()
}

#[derive(Debug, Deserialize, Default)]
struct PostSkipBody {
    #[serde(rename = "videoID")]
    video_id: Option<String>,
    cid: Option<String>,
    #[serde(rename = "userID")]
    user_id: Option<String>,
    service: Option<String>,
    #[serde(rename = "videoDuration")]
    video_duration: Option<f64>,
    #[serde(rename = "startTime")]
    start_time: Option<f64>,
    #[serde(rename = "endTime")]
    end_time: Option<f64>,
    category: Option<String>,
    #[serde(rename = "actionType")]
    action_type: Option<String>,
    description: Option<String>,
    segments: Option<Vec<IncomingSegmentItem>>,
    /// Optional native signed event pass-through for upgraded decentralized clients
    signed_event: Option<SignedEvent>,
}

/// Drop-in compatible `POST /api/skipSegments`:
/// - Supports native signed event (if `signed_event` is supplied)
/// - Supports both legacy query-string single submission and JSON body `segments[]` batch submission
///   via isolated `bridge_keypair` with IP Token Bucket rate limiting.
pub async fn post_skip_segments(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body_bytes: axum::body::Bytes,
) -> Response {
    let body: PostSkipBody = if body_bytes.is_empty() {
        PostSkipBody::default()
    } else {
        match serde_json::from_slice(&body_bytes) {
            Ok(b) => b,
            Err(e) => return (StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}")).into_response(),
        }
    };

    // Native signed event fast-path
    if let Some(ev) = body.signed_event {
        return match state.verify_and_ingest_batch(vec![ev.clone()], false).await {
            Ok(stats) if stats.accepted > 0 || stats.duplicates > 0 => {
                Json(vec![json!({ "UUID": ev.event_id })]).into_response()
            }
            Ok(stats) => (StatusCode::BAD_REQUEST, stats.errors.join("; ")).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        };
    }

    if !state.config.legacy_bridge.enabled {
        return (
            StatusCode::FORBIDDEN,
            "Legacy unsigned submission bridge is disabled on this node; submit Ed25519 SignedEvent via /fed/v1/events",
        )
            .into_response();
    }

    let ip_key = client_ip_key(&headers, addr);
    if !state
        .bridge_submit_limiter
        .allow(&ip_key, state.config.legacy_bridge.max_submits_per_ip_per_min)
    {
        state
            .metrics
            .bridge_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (StatusCode::TOO_MANY_REQUESTS, "Bridge submission rate limit exceeded")
            .into_response();
    }

    let video_id = body
        .video_id
        .or_else(|| q.get("videoID").cloned())
        .unwrap_or_default();
    if video_id.is_empty() {
        return (StatusCode::BAD_REQUEST, "videoID is required").into_response();
    }
    let cid = body
        .cid
        .or_else(|| q.get("cid").cloned())
        .unwrap_or_default();
    let user_id = body
        .user_id
        .or_else(|| q.get("userID").cloned())
        .unwrap_or_default();
    if user_id.len() < 8 {
        return (StatusCode::BAD_REQUEST, "userID must be at least 8 characters").into_response();
    }
    let service = body
        .service
        .or_else(|| q.get("service").cloned())
        .unwrap_or_else(|| "Bilibili".to_string());
    let video_duration_s = body
        .video_duration
        .or_else(|| q.get("videoDuration").and_then(|v| v.parse().ok()))
        .unwrap_or(0.0);
    let video_duration_ms = if video_duration_s.is_finite() && video_duration_s >= 0.0 {
        (video_duration_s * 1000.0).round() as u64
    } else {
        0
    };

    let items: Vec<IncomingSegmentItem> = if let Some(segs) = body.segments {
        segs
    } else {
        let start_s = body
            .start_time
            .or_else(|| q.get("startTime").and_then(|v| v.parse().ok()));
        let end_s = body
            .end_time
            .or_else(|| q.get("endTime").and_then(|v| v.parse().ok()));
        let category = body.category.or_else(|| q.get("category").cloned());
        let action_type = body
            .action_type
            .or_else(|| q.get("actionType").cloned())
            .unwrap_or_else(|| "skip".to_string());
        let description = body
            .description
            .or_else(|| q.get("description").cloned())
            .unwrap_or_default();
        match (start_s, end_s, category) {
            (Some(s), Some(e), Some(c)) => vec![IncomingSegmentItem {
                segment: [s, e],
                category: c,
                action_type,
                description,
            }],
            _ => return (StatusCode::BAD_REQUEST, "No valid segments provided").into_response(),
        }
    };

    if items.is_empty() || items.len() > 20 {
        return (StatusCode::BAD_REQUEST, "segments count must be 1..=20").into_response();
    }

    let legacy_user_hash = sha256_hex(format!("legacy:{user_id}").as_bytes());
    let pow_bits = state
        .required_pow_bits(EventKind::SegmentSubmit, &state.bridge_kp.pubkey_hex(), false);
    let now = now_unix_ms();

    let mut events_to_ingest = Vec::with_capacity(items.len());
    let mut created_dtos = Vec::with_capacity(items.len());

    for (idx, item) in items.into_iter().enumerate() {
        let [s, e] = item.segment;
        if !s.is_finite() || !e.is_finite() || s < 0.0 || e < s {
            return (StatusCode::BAD_REQUEST, "invalid segment start/end times").into_response();
        }
        if !VALID_CATEGORIES.contains(&item.category.as_str())
            || !VALID_ACTION_TYPES.contains(&item.action_type.as_str())
        {
            return (StatusCode::BAD_REQUEST, "invalid category or actionType").into_response();
        }
        let start_ms = (s * 1000.0).round() as u64;
        let end_ms = (e * 1000.0).round() as u64;
        let payload = SegmentSubmitPayload {
            video_id: video_id.clone(),
            cid: cid.clone(),
            start_ms,
            end_ms,
            video_duration_ms,
            category: item.category.clone(),
            action_type: item.action_type.clone(),
            description: item.description.clone(),
            service: service.clone(),
            legacy_user_hash: Some(legacy_user_hash.clone()),
        };
        let payload_val = serde_json::to_value(&payload).unwrap();
        let kp = state.bridge_kp.clone();
        // Mine PoW off the async runtime thread
        let ev_res = tokio::task::spawn_blocking(move || {
            SignedEvent::build_and_sign(
                &kp,
                EventOrigin::Bridge,
                EventKind::SegmentSubmit,
                payload_val,
                now + idx as u64,
                pow_bits,
            )
        })
        .await;

        let ev = match ev_res {
            Ok(Ok(e)) => e,
            Ok(Err(e)) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        };

        created_dtos.push(repo::BsbSegmentDto {
            cid: cid.clone(),
            category: item.category,
            action_type: item.action_type,
            segment: [start_ms as f64 / 1000.0, end_ms as f64 / 1000.0],
            uuid: ev.event_id.clone(),
            video_duration: video_duration_ms as f64 / 1000.0,
            locked: 0,
            votes: 0,
            description: item.description,
        });
        events_to_ingest.push(ev);
    }

    match state.verify_and_ingest_batch(events_to_ingest, false).await {
        Ok(stats) if stats.rejected == 0 => (StatusCode::OK, Json(created_dtos)).into_response(),
        Ok(stats) => (StatusCode::BAD_REQUEST, stats.errors.join("; ")).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Debug, Deserialize, Default)]
struct VoteBody {
    #[serde(rename = "UUID")]
    uuid: Option<String>,
    #[serde(rename = "userID")]
    user_id: Option<String>,
    #[serde(rename = "type")]
    vote_type: Option<i32>,
    category: Option<String>,
}

/// Drop-in compatible `POST /api/voteOnSponsorTime`: merges Query String + JSON Body.
pub async fn post_vote_on_sponsor_time(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body_bytes: axum::body::Bytes,
) -> Response {
    if !state.config.legacy_bridge.enabled {
        return (StatusCode::FORBIDDEN, "Legacy bridge voting disabled").into_response();
    }
    let ip_key = client_ip_key(&headers, addr);
    if !state
        .bridge_vote_limiter
        .allow(&ip_key, state.config.legacy_bridge.max_votes_per_ip_per_min)
    {
        state
            .metrics
            .bridge_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (StatusCode::TOO_MANY_REQUESTS, "Bridge vote rate limit exceeded").into_response();
    }

    let body: VoteBody = if body_bytes.is_empty() {
        VoteBody::default()
    } else {
        match serde_json::from_slice(&body_bytes) {
            Ok(b) => b,
            Err(_) => VoteBody::default(),
        }
    };

    let target_uuid = body
        .uuid
        .or_else(|| q.get("UUID").cloned())
        .unwrap_or_default();
    let user_id = body
        .user_id
        .or_else(|| q.get("userID").cloned())
        .unwrap_or_default();
    let raw_type = body
        .vote_type
        .or_else(|| q.get("type").and_then(|v| v.parse().ok()));
    let raw_cat = body.category.or_else(|| q.get("category").cloned());

    if target_uuid.is_empty() || user_id.len() < 8 {
        return (StatusCode::BAD_REQUEST, "UUID and userID are required").into_response();
    }

    let (vote_type, category) = match (raw_type, raw_cat) {
        (Some(1), None) => (VoteType::Up, None),
        (Some(0), None) => (VoteType::Down, None),
        (Some(20), None) => (VoteType::Undo, None),
        (None, Some(cat)) if VALID_CATEGORIES.contains(&cat.as_str()) => {
            (VoteType::Category, Some(cat))
        }
        _ => return (StatusCode::BAD_REQUEST, "invalid vote type or category").into_response(),
    };

    let legacy_user_hash = sha256_hex(format!("legacy:{user_id}").as_bytes());
    let bridge_pk = state.bridge_kp.pubkey_hex();
    let t_clone = target_uuid.clone();
    let lh_clone = legacy_user_hash.clone();
    let rev = match state
        .db
        .reader
        .with_conn(move |conn| repo::next_vote_rev(conn, &bridge_pk, &t_clone, Some(&lh_clone)))
        .await
    {
        Ok(r) => r,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let payload = SegmentVotePayload {
        target_uuid,
        rev,
        vote_type,
        category,
        legacy_user_hash: Some(legacy_user_hash),
    };
    let payload_val = serde_json::to_value(&payload).unwrap();
    let kp = state.bridge_kp.clone();
    let pow_bits =
        state.required_pow_bits(EventKind::SegmentVote, &state.bridge_kp.pubkey_hex(), false);
    let now = now_unix_ms();

    let ev = match tokio::task::spawn_blocking(move || {
        SignedEvent::build_and_sign(
            &kp,
            EventOrigin::Bridge,
            EventKind::SegmentVote,
            payload_val,
            now,
            pow_bits,
        )
    })
    .await
    {
        Ok(Ok(e)) => e,
        Ok(Err(e)) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    match state.verify_and_ingest_batch(vec![ev], false).await {
        Ok(stats) if stats.rejected == 0 => (StatusCode::OK, "OK").into_response(),
        Ok(stats) => (StatusCode::BAD_REQUEST, stats.errors.join("; ")).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Debug, Deserialize, Default)]
struct ViewBody {
    #[serde(rename = "UUID")]
    uuid: Option<String>,
}

pub async fn post_viewed_video_sponsor_time(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body_bytes: axum::body::Bytes,
) -> impl IntoResponse {
    let body: ViewBody = serde_json::from_slice(&body_bytes).unwrap_or_default();
    let uuid = body
        .uuid
        .or_else(|| q.get("UUID").cloned())
        .unwrap_or_default();
    if uuid.is_empty() {
        return (StatusCode::BAD_REQUEST, "UUID required");
    }
    let ip_key = client_ip_key(&headers, addr);
    state.record_view(&ip_key, &uuid);
    (StatusCode::OK, "OK")
}

/// Minimal compatible stub for lockCategories & videoLabels (returns empty array / 200)
pub async fn get_empty_list_stub(Path(prefix): Path<String>) -> Response {
    if prefix.len() < 4 || prefix.len() > 32 {
        return (StatusCode::BAD_REQUEST, "invalid hash prefix").into_response();
    }
    Json(Vec::<Value>::new()).into_response()
}

pub fn client_ip_key(headers: &HeaderMap, addr: SocketAddr) -> String {
    if let Some(cf) = headers.get("cf-connecting-ip").and_then(|v| v.to_str().ok()) {
        return cf.trim().to_string();
    }
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next() {
            return first.trim().to_string();
        }
    }
    addr.ip().to_string()
}
