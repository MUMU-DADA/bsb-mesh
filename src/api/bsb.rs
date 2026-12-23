use crate::crypto::{ip_matches_trusted_proxies, sha256_hex};
use crate::db::backend::DbConnExt;
use crate::db::{profiles as db_profiles, repo, stats as db_stats, IngestSource};
use crate::logging::{
    AuditInput, AuditKind, AuditReason, AuditRouteTemplate, ExpectedOtaDisabled503, RequestPart,
    RequestTimer,
};
use crate::protocol::{
    normalize_display_name, EventKind, EventOrigin, ProfileSubjectKind, SegmentSubmitPayload,
    SegmentVotePayload, SignedDisplayProfile, SignedEvent, VoteType, MAX_LEGACY_NAME_REV,
    VALID_ACTION_TYPES, VALID_CATEGORIES,
};
use crate::state::{AppState, CachedSegmentResponse, MAX_BAD_SIGS_PER_IP_PER_MIN};
use axum::{
    extract::{ConnectInfo, Path, Query, RawQuery, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use tracing::error;

async fn cached_total_stats_summary(
    state: &AppState,
    service_filter: Option<&'static str>,
) -> db_stats::TotalStatsSummary {
    let st = state.clone();
    let cache_key = match service_filter {
        Some(svc) => format!("internal:total_stats_summary:{svc}"),
        None => "internal:total_stats_summary".to_string(),
    };
    let res = state
        .get_or_compute_cached_json(&cache_key, 30, true, move || async move {
            let policy = st.stats_policy();
            let baseline = st.db.current_genesis_baseline();
            let s = st
                .db
                .reader
                .with_db(move |conn| {
                    db_stats::query_total_stats_for_service(
                        conn,
                        &policy,
                        baseline.as_deref(),
                        service_filter,
                    )
                })
                .await?;
            Ok(serde_json::to_vec(&s)?)
        })
        .await;
    match res {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => db_stats::TotalStatsSummary::default(),
    }
}

/// Pre-warm `cached_total_stats_summary` (and the underlying `GenesisStatsBaseline` incremental
/// delta caches) asynchronously after `serve` starts so slow-disk nodes do not stall the first
/// `/api/status*` probe after an upgrade/restart.
pub async fn warm_total_stats_summary_caches(state: &AppState) {
    let _ = cached_total_stats_summary(state, None).await;
    for site in crate::sites::BUILTIN_SITES {
        if state.is_service_enabled(site.name) {
            let _ = cached_total_stats_summary(state, Some(site.name)).await;
        }
    }
}

/// Resolve and authorize a requested `service` parameter against the built-in site registry and
/// this node's effectively hosted sites (`enabled_services` for community nodes; all built-in
/// sites for anchors and promoting nodes).
///
/// Missing/empty `service` defaults to `"Bilibili"` (for legacy BSB client compatibility) and is
/// still checked against this node's enabled sites so a YouTube-only community node returns a
/// structured `400 service_not_enabled` error instead of silent empty results.
pub(crate) fn resolve_requested_service(
    state: &AppState,
    raw: Option<&str>,
) -> Result<&'static crate::sites::SiteSpec, Response> {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty());
    let requested = trimmed.unwrap_or(crate::sites::DEFAULT_SITE);
    let supported = crate::sites::supported_service_names();
    let enabled = state.effective_enabled_services();

    let Some(site) = crate::sites::lookup_site(requested) else {
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Err((
            StatusCode::BAD_REQUEST,
            headers,
            Json(json!({
                "error": "unsupported_service",
                "service": requested,
                "supportedServices": supported,
                "enabledServices": enabled,
                "message": format!(
                    "Service '{}' is not supported by this node (supported: {}).",
                    requested,
                    supported.join(", ")
                )
            })),
        )
            .into_response());
    };

    if !state.is_service_enabled(site.name) {
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Err((
            StatusCode::BAD_REQUEST,
            headers,
            Json(json!({
                "error": "service_not_enabled",
                "service": site.name,
                "supportedServices": supported,
                "enabledServices": enabled,
                "message": format!(
                    "Service '{}' is not enabled on this node (enabled: {}).",
                    site.name,
                    enabled.join(", ")
                )
            })),
        )
            .into_response());
    }

    if !state.db.is_service_genesis_ready(site.name) {
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        let mut resp = (
            StatusCode::SERVICE_UNAVAILABLE,
            headers,
            Json(json!({
                "error": "service_backfilling",
                "service": site.name,
                "message": format!(
                    "Service '{}' is currently backfilling pinned genesis data and is not ready to serve yet.",
                    site.name
                )
            })),
        )
            .into_response();
        resp.extensions_mut().insert(AuditReason("service_backfilling"));
        return Err(resp);
    }

    Ok(site)
}

fn looks_like_youtube_video_id(video_id: &str) -> bool {
    if video_id.len() != 11
        || !video_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return false;
    }
    let prefix2 = &video_id[..2];
    if prefix2.eq_ignore_ascii_case("bv") {
        return false;
    }
    if (prefix2.eq_ignore_ascii_case("av")
        || prefix2.eq_ignore_ascii_case("ep")
        || prefix2.eq_ignore_ascii_case("ss")
        || prefix2.eq_ignore_ascii_case("md"))
        && video_id[2..].bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    true
}

fn infer_site_from_headers(hdrs: &HeaderMap) -> Option<&'static str> {
    for key in [header::ORIGIN, header::REFERER] {
        if let Some(raw) = hdrs.get(key).and_then(|v| v.to_str().ok()) {
            if let Ok(u) = url::Url::parse(raw.trim()) {
                if let Some(host) = u.host_str() {
                    for site in crate::sites::BUILTIN_SITES {
                        if crate::sites::host_matches_site_origin(host, site) {
                            return Some(site.name);
                        }
                    }
                }
            }
        }
    }
    if let Some(xcn) = hdrs.get("x-client-name").and_then(|v| v.to_str().ok()) {
        let low = xcn.to_ascii_lowercase();
        if low.contains("bilibili") {
            return Some("Bilibili");
        }
        if low.contains("sponsorblock") {
            return Some("YouTube");
        }
    }
    for key in [header::ORIGIN, header::USER_AGENT] {
        if let Some(raw) = hdrs.get(key).and_then(|v| v.to_str().ok()) {
            let low = raw.to_ascii_lowercase();
            if low.contains("piliplus")
                || low.contains("pilipal")
                || low.contains("bilidroid")
                || low.contains("bilipai")
                || low.contains("bilisb")
                || low.contains("bbzq")
                || low.contains("myblbl")
            {
                return Some("Bilibili");
            }
        }
    }
    None
}

fn infer_site_from_categories(categories: &[String]) -> Option<&'static str> {
    if !categories.is_empty() {
        let all_yt = categories
            .iter()
            .all(|c| crate::sites::YOUTUBE_CATEGORIES.contains(&c.as_str()));
        let all_bili = categories
            .iter()
            .all(|c| crate::sites::BILIBILI_CATEGORIES.contains(&c.as_str()));
        if all_yt && !all_bili {
            return Some("YouTube");
        }
        if all_bili && !all_yt {
            return Some("Bilibili");
        }
    }
    None
}

fn infer_site_from_headers_or_categories(
    headers: Option<&HeaderMap>,
    categories: &[String],
) -> Option<&'static str> {
    if let Some(hdrs) = headers {
        if let Some(site) = infer_site_from_headers(hdrs) {
            return Some(site);
        }
    }
    infer_site_from_categories(categories)
}

/// Resolve an explicit `service` parameter, or infer the target site for legacy `/api/*` requests
/// that carry a `videoID` without `service` (most 3rd-party YouTube SponsorBlock ports such as
/// ReVanced, SmartTube, iSponsorBlock, LibreTube, MPV, and Kodi omit `service`).
pub(crate) fn resolve_or_infer_video_service(
    state: &AppState,
    explicit_service: Option<&str>,
    headers: Option<&HeaderMap>,
    video_id: &str,
    cid: Option<&str>,
    categories: &[String],
) -> Result<&'static crate::sites::SiteSpec, Response> {
    if let Some(raw) = explicit_service.map(str::trim).filter(|s| !s.is_empty()) {
        return resolve_requested_service(state, Some(raw));
    }
    let inferred = if cid.is_some_and(|c| !c.trim().is_empty()) {
        "Bilibili"
    } else if let Some(hint) = infer_site_from_headers_or_categories(headers, categories) {
        hint
    } else if looks_like_youtube_video_id(video_id) {
        "YouTube"
    } else {
        crate::sites::DEFAULT_SITE
    };
    resolve_requested_service(state, Some(inferred))
}

/// The answer to a submission while the database takes no writes for some minutes.
pub(crate) fn refused_while_paused(state: &AppState) -> Option<Response> {
    state.db.writes_paused().then(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, HeaderValue::from_static("600"))],
            "maintenance in progress, try again in a few minutes or use another node",
        )
            .into_response()
    })
}

/// The hash-prefix endpoints of the older extensions, which often do not say which site they mean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixEndpoint {
    Segments,
    Labels,
    Locks,
}

/// How the site of such a request was found (`bsb_mesh_prefix_requests_total` in `/metrics`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteFoundBy {
    Service,
    Header,
    Categories,
    BareAddress,
    /// Not at all: answered for all sites.
    Nothing,
}

impl PrefixEndpoint {
    pub const ALL: [(Self, &'static str); 3] =
        [(Self::Segments, "skip_segments"), (Self::Labels, "video_labels"), (Self::Locks, "lock_categories")];
}

impl SiteFoundBy {
    pub const ALL: [(Self, &'static str); 5] = [
        (Self::Service, "service"),
        (Self::Header, "header"),
        (Self::Categories, "categories"),
        (Self::BareAddress, "bare_address"),
        (Self::Nothing, "nothing"),
    ];
}

/// An address without any query string is how the Bilibili extension asks for the segments and the
/// labels of a prefix. SponsorBlock for YouTube and its ports (FreeTube, yt-dlp, iSponsorBlockTV,
/// PipePipe, mpv) send categories or other parameters along. (LibreTube asks for labels without
/// any, but its server address is built in.) Answering such a request for both sites would read
/// some forty times as many segments, only for the extension to drop them.
///
/// Locks are different: both extensions ask for them in the same way.
fn site_of_bare_address(endpoint: PrefixEndpoint, raw_query: Option<&str>) -> Option<&'static str> {
    let bare = raw_query.is_none_or(|q| q.bytes().all(|b| b == b'&'));
    (bare && endpoint != PrefixEndpoint::Locks).then_some(crate::sites::DEFAULT_SITE)
}

/// Resolve target service(s) for hash-prefix legacy endpoints (`/api/skipSegments/{prefix}`,
/// `/api/videoLabels/{prefix}`, `/api/lockCategories/{prefix}`), along with `varied_by_header`:
/// `true` iff HTTP request headers (`Origin` / `Referer` / `X-Client-Name` / `User-Agent`)
/// narrowed a multi-site node's response when the URL itself carried neither `?service=` nor
/// site-unique `?categories=`.
fn resolve_prefix_services(
    state: &AppState,
    endpoint: PrefixEndpoint,
    raw_query: Option<&str>,
    explicit_service: Option<&str>,
    headers: &HeaderMap,
    categories: &[String],
) -> Result<(Vec<&'static str>, bool), Response> {
    let count = |by| state.traffic.count_prefix_request(endpoint, by);
    if let Some(raw) = explicit_service.map(str::trim).filter(|s| !s.is_empty()) {
        if !raw.eq_ignore_ascii_case("all") {
            let site = resolve_requested_service(state, Some(raw))?;
            count(SiteFoundBy::Service);
            return Ok((vec![site.name], false));
        }
    } else {
        let enabled = |h: &&'static str| state.is_service_enabled(h);
        let by_categories = infer_site_from_categories(categories).filter(enabled);
        let by_address = site_of_bare_address(endpoint, raw_query).filter(enabled);
        // What the address alone says is the same for everybody who asks for it.
        let from_url = by_categories.or(by_address);
        let from_header = infer_site_from_headers(headers).filter(enabled);
        if let Some(hint) = from_header.or(from_url) {
            let site = resolve_requested_service(state, Some(hint))?;
            let multi_site = state.effective_enabled_services().len() > 1;
            let varied_by_header = multi_site && from_url != Some(site.name);
            // (The header counts only where the address did not say the same already.)
            count(if by_categories == Some(site.name) {
                SiteFoundBy::Categories
            } else if from_url == Some(site.name) {
                SiteFoundBy::BareAddress
            } else {
                SiteFoundBy::Header
            });
            return Ok((vec![site.name], varied_by_header));
        }
    }
    count(SiteFoundBy::Nothing);

    let enabled_names = state.effective_enabled_services();
    let mut sites: Vec<&'static str> = Vec::with_capacity(enabled_names.len());
    for name in &enabled_names {
        let site = resolve_requested_service(state, Some(name))?;
        sites.push(site.name);
    }
    if sites.is_empty() {
        let site = resolve_requested_service(state, None)?;
        sites.push(site.name);
    }
    Ok((sites, false))
}

pub async fn get_ready(State(state): State<AppState>) -> impl IntoResponse {
    if !state.db.is_established() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "not established: waiting for the anchor list's history",
        );
    }
    if !state.db.is_rules_version_supported() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "node software outdated for active network rules_version; upgrade bsb-mesh",
        );
    }
    (StatusCode::OK, "OK")
}

/// A node that applies no anchor list yet (council.rs: not established) would serve what the
/// anchor nodes hid or banned, and a binary older than the network's enacted `active_rules_version`
/// would disagree with upgraded nodes. Fail closed (`503`) in both cases.
pub async fn refuse_until_established(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if !state.db.is_established() {
        let mut resp = (
            StatusCode::SERVICE_UNAVAILABLE,
            [(axum::http::header::RETRY_AFTER, "60")],
            "this node is not established yet (it is taking the anchor list's history from its pinned peers)",
        )
            .into_response();
        resp.extensions_mut().insert(AuditReason("not_established"));
        return resp;
    }
    if !state.db.is_rules_version_supported() {
        let mut resp = (
            StatusCode::SERVICE_UNAVAILABLE,
            [(axum::http::header::RETRY_AFTER, "60")],
            "node software outdated for active network rules_version; upgrade bsb-mesh",
        )
            .into_response();
        resp.extensions_mut()
            .insert(AuditReason("rules_version_outdated"));
        return resp;
    }
    next.run(req).await
}

async fn build_status_value(state: &AppState) -> Value {
    let started_t = std::time::Instant::now();
    let reqs = state.status_requests.fetch_add(1, Ordering::Relaxed) + 1;
    let uptime = state.started_at.elapsed().as_secs_f64();
    let start_time = state
        .now_ms()
        .saturating_sub((uptime * 1000.0).round() as u64);
    let peers = state.peers.list_all();
    let now_ms = state.now_ms();
    let healthy_peers = peers
        .iter()
        .filter(|p| p.fail_count == 0 && p.effective_bad_score(now_ms) < 5)
        .count();

    let summary = cached_total_stats_summary(state, None).await;
    let process_time = started_t.elapsed().as_millis() as u64;

    json!({
        "uptime": uptime,
        "commit": concat!("bsb-mesh/", env!("CARGO_PKG_VERSION")),
        "startTime": start_time,
        "processTime": process_time,
        "protocol": "bsb-mesh/v1",
        "role": "federated-peer",
        "nodePubkey": state.node_kp.pubkey_hex(),
        "genesisHash": state.db.genesis_hash.as_ref(),
        "networkId": state.db.network.network_id,
        "supportedServices": crate::sites::supported_service_names(),
        "enabledServices": state.effective_enabled_services(),
        "totalSegments": summary.segments,
        "totalEvents": summary.total_events,
        "totalViews": summary.skips,
        "totalSavedMs": summary.saved_ms,
        "contributors": summary.contributors,
        "peersTotal": peers.len(),
        "peersHealthy": healthy_peers,
        "statusRequests": reqs,
        "db": 47
    })
}

pub async fn get_status(State(state): State<AppState>) -> impl IntoResponse {
    Json(build_status_value(&state).await)
}

/// Mainline-compatible `GET /api/status/{value}` returning a single field from `/api/status`.
/// Emits `text/plain; charset=utf-8` with the JSON-serialized literal (matching upstream Express
/// `res.send(JSON.stringify(val))`) so strict HTTP clients like Flutter Dio (`PiliPlus`) keep
/// `res.data` as `String` on `/api/status/uptime` while `JSON.parse` / `.json()` remains valid.
pub async fn get_status_value(
    State(state): State<AppState>,
    Path(value): Path<String>,
) -> Response {
    let full = build_status_value(&state).await;
    if let Some(field) = full.get(&value) {
        let serialized = serde_json::to_string(field).unwrap_or_else(|_| "null".to_string());
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        (StatusCode::OK, headers, serialized).into_response()
    } else {
        (StatusCode::NOT_FOUND, "Status value not found").into_response()
    }
}

/// Mainline-compatible `GET /api/capabilities` advertising node read/write and multi-site capabilities.
pub async fn get_capabilities(State(state): State<AppState>) -> Response {
    let read_only = !state.config.legacy_bridge.enabled;
    let supported = crate::sites::supported_service_names();
    let enabled = state.effective_enabled_services();
    let configured = state.db.configured_enabled_services();
    let is_anchor = state.db.is_anchor();
    let promotion_notice = state.db.current_promotion_notice();
    let services: Vec<Value> = crate::sites::BUILTIN_SITES
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "enabled": enabled.iter().any(|e| e == s.name),
                "usesCid": s.uses_cid,
                "categories": s.categories,
                "actionTypes": s.action_types,
            })
        })
        .collect();
    let payload = json!({
        "apiVersion": 1,
        "role": "primary",
        "isAnchor": is_anchor,
        "readOnly": read_only,
        "writePolicy": if read_only { "disabled" } else { "local" },
        "dataSource": "authoritative",
        "supportedServices": supported,
        "enabledServices": enabled,
        "configuredServices": configured,
        "services": services,
        "promotionNotice": promotion_notice,
        "cidReplacement": {
            "reporting": false,
            "endpoint": "/api/cidReplacement",
            "requiresVIP": true,
            "singlePartOnly": true
        }
    });
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::OK, headers, Json(payload)).into_response()
}

/// Mainline-compatible `GET /api/ota`.
/// Disabled by default (503 `{"error":"ota_disabled"}`, matching mainline); optionally serves a
/// validated local JSON file when `[bsb_api] ota_file` is configured by the node operator.
pub async fn get_ota(State(state): State<AppState>) -> Response {
    let path = state.config.bsb_api.ota_file.trim();
    if path.is_empty() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        let mut resp = (
            StatusCode::SERVICE_UNAVAILABLE,
            headers,
            Json(json!({ "error": "ota_disabled" })),
        )
            .into_response();
        resp.extensions_mut().insert(ExpectedOtaDisabled503);
        return resp;
    }
    let path_owned = path.to_string();
    let read_res = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
        let meta = std::fs::metadata(&path_owned)?;
        if meta.len() > 512 * 1024 {
            anyhow::bail!("ota_file exceeds 512 KiB cap");
        }
        let bytes = std::fs::read(&path_owned)?;
        let _: Value = serde_json::from_slice(&bytes)?;
        Ok(bytes)
    })
    .await;

    match read_res {
        Ok(Ok(bytes)) => {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            );
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            );
            (StatusCode::OK, headers, bytes).into_response()
        }
        _ => {
            let mut headers = HeaderMap::new();
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            (
                StatusCode::SERVICE_UNAVAILABLE,
                headers,
                Json(json!({ "error": "ota_unavailable" })),
            )
                .into_response()
        }
    }
}

pub async fn get_total_stats(
    State(state): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let service_filter = match q.get("service").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => None,
        Some(s) if s.eq_ignore_ascii_case("all") => None,
        Some(s) => match resolve_requested_service(&state, Some(s)) {
            Ok(spec) => Some(spec.name),
            Err(resp) => return resp,
        },
    };
    let summary = cached_total_stats_summary(&state, service_filter).await;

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
    .into_response()
}

/// Upstream SponsorBlock-compatible `GET /api/getDaysSavedFormatted[?service=...]`.
/// Backed by the O(1) cached total stats summary (`< 1 ms`, zero full-table scans).
pub async fn get_days_saved_formatted(
    State(state): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let service_filter = match q.get("service").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => None,
        Some(s) if s.eq_ignore_ascii_case("all") => None,
        Some(s) => match resolve_requested_service(&state, Some(s)) {
            Ok(spec) => Some(spec.name),
            Err(resp) => return resp,
        },
    };
    let summary = cached_total_stats_summary(&state, service_filter).await;
    let days_saved = (summary.saved_ms as f64) / 86_400_000.0;
    Json(json!({
        "daysSaved": format!("{days_saved:.2}")
    }))
    .into_response()
}

/// Upstream SponsorBlock-compatible `GET /api/segmentID?UUID=<partial>&videoID=<vid>[&service=<svc>]`.
/// Uses `idx_seg_video_all(video_id, cid)` for sub-millisecond prefix resolution and returns
/// plain-text full UUID (`200`), `400` on missing params, or `404` when not found.
pub async fn get_segment_id(
    State(state): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let partial_uuid = q.get("UUID").map(|s| s.trim()).unwrap_or("");
    let video_id = q.get("videoID").map(|s| s.trim()).unwrap_or("");
    if partial_uuid.is_empty()
        || partial_uuid.len() > 128
        || video_id.is_empty()
        || video_id.len() > 128
    {
        return (StatusCode::BAD_REQUEST, "UUID and videoID are required").into_response();
    }
    let service_filter = match q.get("service").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => None,
        Some(s) if s.eq_ignore_ascii_case("all") => None,
        Some(s) => match resolve_requested_service(&state, Some(s)) {
            Ok(spec) => Some(spec.name),
            Err(resp) => return resp,
        },
    };
    let vid_owned = video_id.to_string();
    let partial_owned = partial_uuid.to_string();
    let enabled_services = state.effective_enabled_services();
    match state
        .db
        .reader
        .with_db(move |conn| {
            let found = repo::query_segment_id_by_prefix(
                conn,
                &vid_owned,
                &partial_owned,
                service_filter,
            )?;
            if let Some(ref seg_id) = found {
                // Ensure the matched segment belongs to an enabled site when service wasn't pinned.
                if service_filter.is_none() {
                    let svc_opt: Option<String> = conn.query_opt(
                        "SELECT service FROM segments_view WHERE segment_id = ?1",
                        crate::sql_params![seg_id],
                        |r| r.get(0),
                    )?;
                    if let Some(svc) = svc_opt {
                        if !enabled_services.iter().any(|e| e == &svc) {
                            return Ok(None);
                        }
                    }
                }
            }
            Ok(found)
        })
        .await
    {
        Ok(Some(full_uuid)) => {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            (StatusCode::OK, headers, full_uuid).into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            error!("get_segment_id error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Upstream SponsorBlock-compatible `GET /api/chapterNames?description=<q>&channelID=<cid>[&videoID=<vid>][&service=<svc>]`.
/// - When `videoID` is supplied: fast indexed lookup via `idx_seg_video_all` returning up to 5
///   matching descriptions ordered by vote sum (`200 [{"description": ...}]` or `404 []`).
/// - When only `channelID` is supplied: decentralized nodes do not scrape centralized YouTube
///   `videoInfo(videoID, channelID)` metadata and never scan 19M+ genesis rows, so return
///   upstream's exact empty-match response `404 []`.
pub async fn get_chapter_names(
    State(state): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let description = q.get("description").map(|s| s.trim()).unwrap_or("");
    let channel_id = q.get("channelID").map(|s| s.trim()).unwrap_or("");
    let video_id = q.get("videoID").map(|s| s.trim()).unwrap_or("");
    if description.is_empty()
        || description.len() > 256
        || (channel_id.is_empty() && video_id.is_empty())
        || channel_id.len() > 128
        || video_id.len() > 128
    {
        return (
            StatusCode::BAD_REQUEST,
            "description and channelID (or videoID) are required",
        )
            .into_response();
    }
    let service_filter = match q.get("service").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => None,
        Some(s) if s.eq_ignore_ascii_case("all") => None,
        Some(s) => match resolve_requested_service(&state, Some(s)) {
            Ok(spec) => Some(spec.name),
            Err(resp) => return resp,
        },
    };
    if video_id.is_empty() {
        return (StatusCode::NOT_FOUND, Json(json!([]))).into_response();
    }
    let vid_owned = video_id.to_string();
    let desc_owned = description.to_string();
    match state
        .db
        .reader
        .with_db(move |conn| {
            repo::query_chapter_names_for_video(conn, &vid_owned, &desc_owned, service_filter, 5)
        })
        .await
    {
        Ok(list) if !list.is_empty() => {
            let body: Vec<Value> = list
                .into_iter()
                .map(|d| json!({ "description": d }))
                .collect();
            (StatusCode::OK, Json(body)).into_response()
        }
        Ok(_) => (StatusCode::NOT_FOUND, Json(json!([]))).into_response(),
        Err(e) => {
            error!("get_chapter_names error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct SegmentQueryFilters {
    pub(crate) video_id: Option<String>,
    pub(crate) cid: Option<String>,
    pub(crate) categories: Vec<String>,
    pub(crate) action_types: Vec<String>,
    pub(crate) service: Option<String>,
}

/// Parses both `?categories=["sponsor","intro"]` and repeated `?category=sponsor&category=intro`.
pub(crate) fn parse_raw_segment_query(raw: Option<&str>) -> Result<SegmentQueryFilters, String> {
    let mut out = SegmentQueryFilters::default();
    let Some(qs) = raw else {
        return Ok(out);
    };
    for (k, v) in url::form_urlencoded::parse(qs.as_bytes()) {
        match k.as_ref() {
            "videoID" | "videoid" => out.video_id = Some(v.into_owned()),
            "cid" => {
                if !v.is_empty() {
                    out.cid = Some(v.into_owned());
                }
            }
            "service" => {
                if !v.trim().is_empty() {
                    out.service = Some(v.into_owned());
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
pub(crate) struct HashVideoGroup {
    #[serde(rename = "videoID")]
    pub(crate) video_id: String,
    pub(crate) hash: String,
    pub(crate) segments: Vec<repo::BsbSegmentDto>,
}

pub(crate) fn canonical_filter_key(items: &[String]) -> String {
    if items.is_empty() {
        return String::new();
    }
    let mut sorted: Vec<&str> = items.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();
    sorted.join(",")
}

pub(crate) fn client_accepts_gzip(headers: &HeaderMap) -> bool {
    let Some(raw) = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    for part in raw.split(',') {
        let mut segs = part.split(';');
        let enc = segs.next().unwrap_or("").trim();
        if enc.eq_ignore_ascii_case("gzip") || enc.eq_ignore_ascii_case("x-gzip") {
            let mut zero_q = false;
            for param in segs {
                let mut kv = param.splitn(2, '=');
                if kv.next().unwrap_or("").trim().eq_ignore_ascii_case("q") {
                    if let Some(qv) = kv.next() {
                        if let Ok(q) = qv.trim().parse::<f32>() {
                            if q <= 0.0 {
                                zero_q = true;
                            }
                        }
                    }
                }
            }
            if !zero_q {
                return true;
            }
        }
    }
    false
}

pub(crate) fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    let Some(raw) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    raw.split(',').any(|part| {
        let trimmed = part.trim();
        let unweak = trimmed.strip_prefix("W/").unwrap_or(trimmed);
        trimmed == "*" || unweak == etag
    })
}

fn serve_cached_segments_response(
    state: &AppState,
    req_headers: &HeaderMap,
    entry: CachedSegmentResponse,
) -> Response {
    serve_cached_segments_response_with_privacy(state, req_headers, entry, false)
}

fn serve_cached_segments_response_with_privacy(
    state: &AppState,
    req_headers: &HeaderMap,
    entry: CachedSegmentResponse,
    varied_by_header: bool,
) -> Response {
    if entry.is_empty {
        return empty_segments_response_with_privacy(state, varied_by_header);
    }
    let cc = if varied_by_header {
        format!("private, max-age={}", state.config.bsb_api.cache_max_age_secs)
    } else {
        format!(
            "public, max-age={}, stale-while-revalidate={}",
            state.config.bsb_api.cache_max_age_secs,
            state.config.bsb_api.stale_while_revalidate_secs
        )
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        header::VARY,
        if varied_by_header {
            HeaderValue::from_static("Accept-Encoding, Origin, Referer, X-Client-Name, User-Agent")
        } else {
            HeaderValue::from_static("Accept-Encoding")
        },
    );
    if let Ok(v) = HeaderValue::from_str(&cc) {
        headers.insert(header::CACHE_CONTROL, v);
    }
    if let Ok(v) = HeaderValue::from_str(&entry.etag) {
        headers.insert(header::ETAG, v);
    }
    if if_none_match_matches(req_headers, &entry.etag) {
        return (StatusCode::NOT_MODIFIED, headers).into_response();
    }
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    if client_accepts_gzip(req_headers) {
        if let Some(gz) = entry.gzip_json {
            headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            return (StatusCode::OK, headers, gz).into_response();
        }
    }
    (StatusCode::OK, headers, entry.raw_json).into_response()
}

pub async fn get_skip_segments_by_hash(
    State(state): State<AppState>,
    headers: HeaderMap,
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
    let (services, varied_by_header) = match resolve_prefix_services(
        &state,
        PrefixEndpoint::Segments,
        raw_query.as_deref(),
        filters.service.as_deref(),
        &headers,
        &filters.categories,
    ) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let scope_label = services.join("+");

    let use_cache = state.segment_cache.is_enabled();
    let prefix4_u16 = u16::from_str_radix(&prefix[..4], 16).unwrap_or(0);
    let (cache_key, cur_epoch) = if use_cache {
        let ep = state.db.segment_epochs.version_for(prefix4_u16);
        let key = format!(
            "h:{}:{}:{}:{}",
            scope_label,
            prefix,
            canonical_filter_key(&filters.categories),
            canonical_filter_key(&filters.action_types)
        );
        if let Some(hit) = state.segment_cache.get(&key, ep) {
            return serve_cached_segments_response_with_privacy(
                &state,
                &headers,
                hit,
                varied_by_header,
            );
        }
        (Some(key), ep)
    } else {
        (None, (0, 0))
    };

    let p_clone = prefix.clone();
    let cats = filters.categories;
    let acts = filters.action_types;
    let asked = services.clone();
    let res = state
        .db
        .read_by_prefix(&asked, prefix.len(), move |conn| {
            let mut merged = Vec::new();
            for &svc in &services {
                merged.extend(repo::query_by_hash_prefix(
                    conn, &p_clone, &cats, &acts, svc,
                )?);
            }
            if services.len() > 1 {
                merged.sort_by(|a, b| a.0.cmp(&b.0));
            }
            Ok(merged)
        })
        .await;

    match res {
        Ok(groups) => {
            if groups.is_empty() {
                if let Some(key) = cache_key {
                    if state.db.segment_epochs.version_for(prefix4_u16) == cur_epoch {
                        state
                            .segment_cache
                            .insert(key, CachedSegmentResponse::empty(cur_epoch));
                    }
                }
                return empty_segments_response_with_privacy(&state, varied_by_header);
            }
            let payload: Vec<HashVideoGroup> = groups
                .into_iter()
                .map(|(video_id, hash, segments)| HashVideoGroup {
                    video_id,
                    hash,
                    segments,
                })
                .collect();
            if let Some(key) = cache_key {
                let serialized = serde_json::to_vec(&payload).unwrap_or_else(|_| b"[]".to_vec());
                let entry = CachedSegmentResponse::from_json_bytes(cur_epoch, serialized);
                if state.db.segment_epochs.version_for(prefix4_u16) == cur_epoch {
                    state.segment_cache.insert(key, entry.clone());
                }
                serve_cached_segments_response_with_privacy(
                    &state,
                    &headers,
                    entry,
                    varied_by_header,
                )
            } else {
                json_with_short_cache_policy(&state, &payload, varied_by_header)
            }
        }
        Err(e) => {
            error!("get_skip_segments_by_hash db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

pub async fn get_skip_segments(
    State(state): State<AppState>,
    headers: HeaderMap,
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
    if let Some(ref raw_svc) = filters.service {
        if let Err(resp) = resolve_requested_service(&state, Some(raw_svc)) {
            return resp;
        }
    }
    let Some(video_id) = filters.video_id.filter(|v| !v.is_empty()) else {
        return (StatusCode::BAD_REQUEST, "videoID not specified").into_response();
    };
    let site = match resolve_or_infer_video_service(
        &state,
        filters.service.as_deref(),
        Some(&headers),
        &video_id,
        filters.cid.as_deref(),
        &filters.categories,
    ) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let cid = if site.uses_cid { filters.cid } else { None };

    let use_cache = state.segment_cache.is_enabled();
    let prefix4_u16 = if use_cache {
        let h = crate::crypto::video_id_sha256_hex(&video_id);
        u16::from_str_radix(&h[..4], 16).unwrap_or(0)
    } else {
        0
    };
    let (cache_key, cur_epoch) = if use_cache {
        let ep = state.db.segment_epochs.version_for(prefix4_u16);
        let key = format!(
            "v:{}:{}:{}:{}:{}",
            site.name,
            video_id,
            cid.as_deref().unwrap_or(""),
            canonical_filter_key(&filters.categories),
            canonical_filter_key(&filters.action_types)
        );
        if let Some(hit) = state.segment_cache.get(&key, ep) {
            return serve_cached_segments_response(&state, &headers, hit);
        }
        (Some(key), ep)
    } else {
        (None, (0, 0))
    };

    let cats = filters.categories;
    let acts = filters.action_types;
    let svc = site.name.to_string();

    let res = state
        .db
        .quick_read(move |conn| {
            repo::query_by_video_id(conn, &video_id, cid.as_deref(), &cats, &acts, &svc)
        })
        .await;

    match res {
        Ok(segs) => {
            if segs.is_empty() {
                if let Some(key) = cache_key {
                    if state.db.segment_epochs.version_for(prefix4_u16) == cur_epoch {
                        state
                            .segment_cache
                            .insert(key, CachedSegmentResponse::empty(cur_epoch));
                    }
                }
                return empty_segments_response(&state);
            }
            if let Some(key) = cache_key {
                let serialized = serde_json::to_vec(&segs).unwrap_or_else(|_| b"[]".to_vec());
                let entry = CachedSegmentResponse::from_json_bytes(cur_epoch, serialized);
                if state.db.segment_epochs.version_for(prefix4_u16) == cur_epoch {
                    state.segment_cache.insert(key, entry.clone());
                }
                serve_cached_segments_response(&state, &headers, entry)
            } else {
                json_with_short_cache(&state, &segs)
            }
        }
        Err(e) => {
            error!("get_skip_segments db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

fn empty_segments_response(state: &AppState) -> Response {
    empty_segments_response_with_privacy(state, false)
}

fn empty_segments_response_with_privacy(state: &AppState, varied_by_header: bool) -> Response {
    if state.config.bsb_api.empty_status == 404 {
        if varied_by_header {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, max-age=0"),
            );
            headers.insert(
                header::VARY,
                HeaderValue::from_static("Origin, Referer, X-Client-Name, User-Agent"),
            );
            (StatusCode::NOT_FOUND, headers, "Not Found").into_response()
        } else {
            (StatusCode::NOT_FOUND, "Not Found").into_response()
        }
    } else {
        json_with_short_cache_policy(state, &Vec::<Value>::new(), varied_by_header)
    }
}

pub(crate) fn json_with_short_cache<T: Serialize>(state: &AppState, body: &T) -> Response {
    json_with_short_cache_policy(state, body, false)
}

fn json_with_short_cache_policy<T: Serialize>(
    state: &AppState,
    body: &T,
    varied_by_header: bool,
) -> Response {
    let serialized = serde_json::to_vec(body).unwrap_or_else(|_| b"[]".to_vec());
    let etag = format!("\"{}\"", &sha256_hex(&serialized)[..16]);
    let cc = if varied_by_header {
        format!("private, max-age={}", state.config.bsb_api.cache_max_age_secs)
    } else {
        format!(
            "public, max-age={}, stale-while-revalidate={}",
            state.config.bsb_api.cache_max_age_secs,
            state.config.bsb_api.stale_while_revalidate_secs
        )
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    if varied_by_header {
        headers.insert(
            header::VARY,
            HeaderValue::from_static("Accept-Encoding, Origin, Referer, X-Client-Name, User-Agent"),
        );
    }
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
    /// Legacy alias sent by clients such as LibreTube (`?duration=...`).
    duration: Option<f64>,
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

/// Validate `(category, action_type)` against Bilibili's site matrix (used in unit tests).
#[cfg(test)]
fn action_allowed_for_category(category: &str, action: &str) -> bool {
    crate::sites::lookup_site_exact(crate::sites::DEFAULT_SITE)
        .map(|s| s.allows_category_action(category, action))
        .unwrap_or(false)
}

/// Resolve a site name against the built-in site registry (empty/`None` defaults to `"Bilibili"`).
#[cfg(test)]
fn normalize_bridge_service(raw: Option<&str>) -> Option<&'static str> {
    match raw.map(str::trim) {
        None | Some("") => Some(crate::sites::DEFAULT_SITE),
        Some(s) => crate::sites::lookup_site(s).map(|spec| spec.name),
    }
}

pub(crate) fn is_plain_id(s: &str, max: usize) -> bool {
    s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

enum SubmitCheck {
    New,
    Duplicate(String),
    Locked(String),
}

async fn acquire_pow_slot(state: &AppState) -> Option<PowSlot> {
    let timer = RequestTimer::start(RequestPart::ServerPow);
    let wait = std::time::Duration::from_secs(state.config.legacy_bridge.pow_wait_timeout_secs.max(1));
    match tokio::time::timeout(wait, state.bridge_pow_sem.clone().acquire_owned()).await {
        Ok(Ok(permit)) => Some(PowSlot { _permit: permit, _timer: timer }),
        _ => None,
    }
}

/// A mining slot. From asking for it until it is given back, the time counts as proof of work of
/// the request (left out of the slow-request log).
struct PowSlot {
    _permit: tokio::sync::OwnedSemaphorePermit,
    _timer: RequestTimer,
}

/// Drop-in compatible `POST /api/skipSegments`:
/// - Supports native signed event (if `signed_event` is supplied)
/// - Supports both legacy query-string single submission and JSON body `segments[]` batch submission
///   via isolated `bridge_keypair` with IP Token Bucket rate limiting.
///
/// Everything about a legacy submission is validated BEFORE any proof-of-work is mined.
/// The answer of a door that refuses for the time being (`[risk]`): `429`, and after how many
/// seconds the same will be taken again.
pub fn risk_refused(refusal: crate::risk::Refusal) -> Response {
    too_many(refusal.rule.message().to_string(), refusal.retry_after_secs)
}

/// `429` with `Retry-After` (left out when there is nothing to wait for).
pub fn too_many<T: IntoResponse>(body: T, retry_after_secs: u64) -> Response {
    let mut resp = (StatusCode::TOO_MANY_REQUESTS, body).into_response();
    if retry_after_secs > 0 {
        if let Ok(v) = axum::http::HeaderValue::from_str(&retry_after_secs.to_string()) {
            resp.headers_mut().insert(axum::http::header::RETRY_AFTER, v);
        }
    }
    resp
}

/// What a legacy user may put through this node's door now (`[risk]`). `Err`: the answer to
/// give instead of going on.
async fn legacy_door(
    state: &AppState,
    legacy_user_hash: &str,
    addr: &str,
    action: crate::risk::Action<'_>,
    n: u32,
) -> Result<(), Response> {
    if state.risk.mode() == crate::risk::RiskMode::Off || n == 0 {
        return Ok(());
    }
    let tier = match state.risk_tier_of_legacy(legacy_user_hash).await {
        Ok(t) => t,
        Err(e) => {
            error!("door: looking up a contributor failed: {e}");
            return Err((StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response());
        }
    };
    let ident = crate::risk::legacy_ident(legacy_user_hash);
    let req = crate::risk::Request { ident: &ident, tier, addr: Some(addr), action, n };
    match state.risk.check(&req, state.now_ms()) {
        Some(refusal) => {
            state.metrics.bridge_rate_limited.fetch_add(1, Ordering::Relaxed);
            Err(risk_refused(refusal))
        }
        None => Ok(()),
    }
}

pub async fn post_skip_segments(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body_bytes: axum::body::Bytes,
) -> Response {
    if let Some(busy) = refused_while_paused(&state) {
        return busy;
    }
    if !check_write_origin(&state, &headers) {
        return (StatusCode::FORBIDDEN, "cross-origin write forbidden").into_response();
    }
    let mut form_q: HashMap<String, String> = HashMap::new();
    let trimmed_body = std::str::from_utf8(&body_bytes)
        .ok()
        .map(str::trim);
    let body: PostSkipBody = if body_bytes.is_empty() || trimmed_body == Some("null") {
        PostSkipBody::default()
    } else if let Ok(b) = serde_json::from_slice::<PostSkipBody>(&body_bytes) {
        b
    } else if trimmed_body.is_some_and(|t| !t.starts_with('{') && !t.starts_with('[') && t.contains('=')) {
        for (k, v) in url::form_urlencoded::parse(&body_bytes) {
            form_q.insert(k.into_owned(), v.into_owned());
        }
        PostSkipBody::default()
    } else {
        let err = serde_json::from_slice::<PostSkipBody>(&body_bytes).unwrap_err();
        return (StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}")).into_response();
    };
    let get_param = |primary: &str, alt: &str| -> Option<String> {
        q.get(primary)
            .or_else(|| if !alt.is_empty() { q.get(alt) } else { None })
            .or_else(|| form_q.get(primary))
            .or_else(|| if !alt.is_empty() { form_q.get(alt) } else { None })
            .cloned()
    };

    // Native signed event fast-path. It was signed elsewhere, so it is judged like any direct post.
    if let Some(ev) = body.signed_event {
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
        return match state
            .verify_and_ingest_batch_from(vec![ev.clone()], IngestSource::DirectPost, Some(&ip_key))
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
                if stats.accepted > 0 || stats.duplicates > 0 {
                    Json(vec![json!({ "UUID": ev.event_id })]).into_response()
                } else if stats.rate_limited > 0 {
                    too_many(stats.errors.join("; "), stats.retry_after_secs)
                } else {
                    (StatusCode::BAD_REQUEST, stats.errors.join("; ")).into_response()
                }
            }
            Err(e) => {
                error!("post_skip_segments(native) error: {e}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
            }
        };
    }

    if !state.config.legacy_bridge.enabled {
        return (
            StatusCode::FORBIDDEN,
            "Legacy unsigned submission bridge is disabled on this node; submit hybrid SignedEvent via /fed/v1/events",
        )
            .into_response();
    }

    let raw_service = body.service.or_else(|| get_param("service", ""));
    if let Some(ref explicit) = raw_service {
        if !explicit.trim().is_empty() {
            if let Err(resp) = resolve_requested_service(&state, Some(explicit)) {
                return resp;
            }
        }
    }

    let video_id = body
        .video_id
        .or_else(|| get_param("videoID", "videoid"))
        .unwrap_or_default();
    if video_id.is_empty() {
        return (StatusCode::BAD_REQUEST, "videoID is required").into_response();
    }
    let cid = body
        .cid
        .or_else(|| get_param("cid", ""))
        .unwrap_or_default();
    let site = match resolve_or_infer_video_service(
        &state,
        raw_service.as_deref(),
        Some(&headers),
        &video_id,
        Some(&cid),
        &[],
    ) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let service = site.name;

    if !site.is_valid_video_id(&video_id) {
        return (StatusCode::BAD_REQUEST, "invalid videoID").into_response();
    }
    if !site.uses_cid && !cid.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            format!("service '{}' does not use cid", site.name),
        )
            .into_response();
    }
    if !is_plain_id(&cid, 64) {
        return (StatusCode::BAD_REQUEST, "invalid cid").into_response();
    }
    let user_id = body
        .user_id
        .or_else(|| get_param("userID", "userid"))
        .unwrap_or_default();
    if user_id.len() < 8 || user_id.len() > 256 {
        return (StatusCode::BAD_REQUEST, "userID must be 8..=256 characters").into_response();
    }
    let video_duration_s = body
        .video_duration
        .or(body.duration)
        .or_else(|| get_param("videoDuration", "duration").and_then(|v| v.parse().ok()))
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
            .or_else(|| get_param("startTime", "").and_then(|v| v.parse().ok()));
        let end_s = body
            .end_time
            .or_else(|| get_param("endTime", "").and_then(|v| v.parse().ok()));
        let category = body.category.or_else(|| get_param("category", ""));
        let action_type = body
            .action_type
            .or_else(|| get_param("actionType", ""))
            .unwrap_or_else(|| "skip".to_string());
        let description = body
            .description
            .or_else(|| get_param("description", ""))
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

    // Validate every segment before spending a rate-limit token or any CPU on it.
    struct Checked {
        start_ms: u64,
        end_ms: u64,
        category: String,
        action_type: String,
        description: String,
    }
    let mut checked: Vec<Checked> = Vec::with_capacity(items.len());
    for item in items {
        let [s, e] = item.segment;
        if !s.is_finite() || !e.is_finite() || s < 0.0 || e < s || e > 86_400.0 * 7.0 {
            return (StatusCode::BAD_REQUEST, "invalid segment start/end times").into_response();
        }
        if !site.allows_category_action(&item.category, &item.action_type) {
            return (StatusCode::BAD_REQUEST, "invalid category or actionType").into_response();
        }
        if item.description.len() > crate::protocol::MAX_DESCRIPTION_LEN {
            return (StatusCode::BAD_REQUEST, "description too long").into_response();
        }
        let start_ms = (s * 1000.0).round() as u64;
        let end_ms = (e * 1000.0).round() as u64;
        let shape_ok = match item.action_type.as_str() {
            "full" => start_ms == 0 && end_ms == 0,
            "poi" => start_ms == end_ms,
            _ => end_ms > start_ms,
        };
        if !shape_ok {
            return (StatusCode::BAD_REQUEST, "segment times do not fit the actionType").into_response();
        }
        if video_duration_ms > 0 && end_ms > video_duration_ms.saturating_add(1000) {
            return (StatusCode::BAD_REQUEST, "segment ends after the end of the video").into_response();
        }
        checked.push(Checked {
            start_ms,
            end_ms,
            category: item.category,
            action_type: item.action_type,
            description: item.description,
        });
    }

    // Charge rate limiter proportional to the number of segments (each one costs a proof-of-work).
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state.bridge_submit_limiter.allow_n(
        &ip_key,
        checked.len() as u32,
        state.config.legacy_bridge.max_submits_per_ip_per_min,
    ) {
        state
            .metrics
            .bridge_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (StatusCode::TOO_MANY_REQUESTS, "Bridge submission rate limit exceeded")
            .into_response();
    }

    // Locked categories and exact duplicates (mainline: 403 / 409).
    let trust = state.db.current_trust();
    let probe: Vec<(u64, u64, String, String)> = checked
        .iter()
        .map(|c| (c.start_ms, c.end_ms, c.category.clone(), c.action_type.clone()))
        .collect();
    let (vid_q, cid_q) = (video_id.clone(), cid.clone());
    let checks = match state
        .db
        .reader
        .with_db(move |conn| {
            let mut out = Vec::with_capacity(probe.len());
            for (start_ms, end_ms, category, action_type) in &probe {
                if let Some(reason) =
                    repo::category_lock_reason(conn, &trust, service, &vid_q, category, action_type)?
                {
                    out.push(SubmitCheck::Locked(reason));
                } else if let Some(uuid) = repo::find_duplicate_segment(
                    conn, service, &vid_q, &cid_q, *start_ms, *end_ms, category, action_type,
                )? {
                    out.push(SubmitCheck::Duplicate(uuid));
                } else {
                    out.push(SubmitCheck::New);
                }
            }
            Ok(out)
        })
        .await
    {
        Ok(c) => c,
        Err(e) => {
            error!("post_skip_segments pre-check db error: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };
    for (c, check) in checked.iter().zip(&checks) {
        if let SubmitCheck::Locked(reason) = check {
            let why = if reason.is_empty() {
                String::new()
            } else {
                format!(" ({reason})")
            };
            return (
                StatusCode::FORBIDDEN,
                format!(
                    "Moderators locked the category '{}' for this video{why}; new submissions are not accepted.",
                    c.category
                ),
            )
                .into_response();
        }
    }
    if checks.iter().all(|c| matches!(c, SubmitCheck::Duplicate(_))) {
        return (StatusCode::CONFLICT, "该片段已经被提交！").into_response();
    }

    // Mainline BSB 5,000-round SHA-256 `publicUserID` (aligns 1:1 with database.zip & extension!)
    let legacy_user_hash = state.cached_public_user_id(&user_id);
    // A banned user is turned away at the door: what they submit would be stored on every node
    // for good and never served.
    {
        let trust = state.db.current_trust();
        let namespaced = repo::bridge_namespaced_id(&state.bridge_kp.pubkey_hex(), &legacy_user_hash);
        if trust.is_legacy_user_banned(&legacy_user_hash) || trust.is_legacy_user_banned(&namespaced) {
            return (StatusCode::FORBIDDEN, "user is banned").into_response();
        }
    }
    // This node's own door (`[risk]`), before any work is done for the user.
    let fresh = checks.iter().filter(|c| !matches!(c, SubmitCheck::Duplicate(_))).count() as u32;
    let video_key = format!("{service}:{video_id}");
    if let Err(resp) = legacy_door(
        &state,
        &legacy_user_hash,
        &ip_key,
        crate::risk::Action::Submit { video: &video_key },
        fresh,
    )
    .await
    {
        return resp;
    }
    let pow_bits = state.bridge_pow_bits(EventKind::SegmentSubmit);
    let now = state.now_ms();

    // Payloads of the segments that are actually new, in submission order.
    let mut jobs: Vec<(u64, Value)> = Vec::new();
    for (idx, (item, check)) in checked.iter().zip(&checks).enumerate() {
        if matches!(check, SubmitCheck::Duplicate(_)) {
            continue;
        }
        let payload = SegmentSubmitPayload {
            video_id: video_id.clone(),
            cid: cid.clone(),
            start_ms: item.start_ms,
            end_ms: item.end_ms,
            video_duration_ms,
            category: item.category.clone(),
            action_type: item.action_type.clone(),
            description: item.description.clone(),
            service: service.to_string(),
            legacy_user_hash: Some(legacy_user_hash.clone()),
        };
        match serde_json::to_value(&payload) {
            Ok(v) => jobs.push((now + idx as u64, v)),
            Err(_) => return (StatusCode::BAD_REQUEST, "invalid segment").into_response(),
        }
    }

    let Some(pow_permit) = acquire_pow_slot(&state).await else {
        return (StatusCode::SERVICE_UNAVAILABLE, "bridge busy, try again shortly").into_response();
    };
    let kp = state.bridge_kp.clone();
    // The proof-of-work slot is owned by the mining task itself: if the client disconnects, the
    // slot stays taken until the mining it started has actually finished.
    let mined = tokio::task::spawn_blocking(move || {
        let _permit = pow_permit;
        jobs.into_iter()
            .map(|(created_at, payload_val)| {
                SignedEvent::build_and_sign(
                    &kp,
                    EventOrigin::Bridge,
                    EventKind::SegmentSubmit,
                    payload_val,
                    created_at,
                    pow_bits,
                )
            })
            .collect::<Result<Vec<SignedEvent>, _>>()
    })
    .await;
    let events_to_ingest: Vec<SignedEvent> = match mined {
        Ok(Ok(evs)) => evs,
        Ok(Err(e)) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
        Err(e) => {
            error!("bridge PoW task panic: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };

    let mut new_ids = events_to_ingest.iter().map(|ev| ev.event_id.clone());
    let mut created_dtos = Vec::with_capacity(checked.len());
    for (item, check) in checked.into_iter().zip(checks) {
        let uuid = match check {
            SubmitCheck::Duplicate(existing) => existing,
            _ => new_ids.next().unwrap_or_default(),
        };
        created_dtos.push(repo::BsbSegmentDto {
            cid: cid.clone(),
            category: item.category,
            action_type: item.action_type,
            segment: [item.start_ms as f64 / 1000.0, item.end_ms as f64 / 1000.0],
            uuid,
            video_duration: video_duration_ms as f64 / 1000.0,
            locked: 0,
            votes: 0,
            description: item.description,
        });
    }
    drop(new_ids);

    match state
        .verify_and_ingest_batch(events_to_ingest, IngestSource::Local)
        .await
    {
        Ok(stats) if stats.rejected == 0 => (StatusCode::OK, Json(created_dtos)).into_response(),
        Ok(stats) => (StatusCode::BAD_REQUEST, stats.errors.join("; ")).into_response(),
        Err(e) => {
            error!("post_skip_segments ingest error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize, Default)]
struct VoteBody {
    #[serde(rename = "UUID")]
    uuid: Option<String>,
    #[serde(rename = "uuid")]
    uuid_lower: Option<String>,
    #[serde(rename = "userID")]
    user_id: Option<String>,
    #[serde(rename = "userid")]
    user_id_lower: Option<String>,
    #[serde(rename = "type")]
    vote_type: Option<i32>,
    category: Option<String>,
}

/// What the bridge needs to know before turning a legacy vote into a signed event.
struct VoteContext {
    service: String,
    voter: repo::VoterState,
    is_own_segment: bool,
    has_submission_in_category: bool,
    is_genesis_vip: bool,
    /// Who submitted the segment (as the statistics name them).
    author: String,
    /// Other bridges through which this user has a vote in force on the segment.
    other_bridges: Vec<String>,
}

/// Drop-in compatible `GET/POST /api/voteOnSponsorTime`: merges Query String + JSON Body.
///
/// Local admission follows mainline (`server/src/service/vote/voteService.ts`): an unknown segment
/// is 404; an ordinary user's vote only takes effect if they already have a visible submission in
/// the same category and nobody else has voted on this segment from the same client address;
/// otherwise the request is answered 200 without any effect. Repeating the vote already on record
/// creates nothing.
pub async fn post_vote_on_sponsor_time(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body_bytes: axum::body::Bytes,
) -> Response {
    if let Some(busy) = refused_while_paused(&state) {
        return busy;
    }
    if !check_write_origin(&state, &headers) {
        return (StatusCode::FORBIDDEN, "cross-origin write forbidden").into_response();
    }
    if !state.config.legacy_bridge.enabled {
        return (StatusCode::FORBIDDEN, "Legacy bridge voting disabled").into_response();
    }
    let ip_key = client_ip_key(&state, &headers, addr);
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

    let mut form_q: HashMap<String, String> = HashMap::new();
    let body: VoteBody = if body_bytes.is_empty() {
        VoteBody::default()
    } else if let Ok(b) = serde_json::from_slice::<VoteBody>(&body_bytes) {
        b
    } else {
        for (k, v) in url::form_urlencoded::parse(&body_bytes) {
            form_q.insert(k.into_owned(), v.into_owned());
        }
        VoteBody::default()
    };

    let target_uuid = body
        .uuid
        .or(body.uuid_lower)
        .or_else(|| q.get("UUID").or_else(|| q.get("uuid")).cloned())
        .or_else(|| form_q.get("UUID").or_else(|| form_q.get("uuid")).cloned())
        .unwrap_or_default();
    let user_id = body
        .user_id
        .or(body.user_id_lower)
        .or_else(|| q.get("userID").or_else(|| q.get("userid")).cloned())
        .or_else(|| form_q.get("userID").or_else(|| form_q.get("userid")).cloned())
        .unwrap_or_default();
    let raw_type = body
        .vote_type
        .or_else(|| q.get("type").and_then(|v| v.parse().ok()))
        .or_else(|| form_q.get("type").and_then(|v| v.parse().ok()));
    let raw_cat = body
        .category
        .or_else(|| q.get("category").cloned())
        .or_else(|| form_q.get("category").cloned())
        .filter(|s| !s.is_empty());

    if target_uuid.is_empty()
        || target_uuid.len() > 128
        || user_id.len() < 8
        || user_id.len() > 256
    {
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

    // Unknown segment: nothing is mined or stored (mainline answers 404).
    if !state.db.has_segment(&target_uuid) {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    }

    let legacy_user_hash = state.cached_public_user_id(&user_id);
    let bridge_pk = state.bridge_kp.pubkey_hex();
    let t_clone = target_uuid.clone();
    let lh_clone = legacy_user_hash.clone();
    let ctx = match state
        .db
        .reader
        .with_db(move |conn| {
            let Some(brief) = repo::segment_brief(conn, &t_clone)? else {
                return Ok(None);
            };
            let voter = repo::voter_state(conn, &bridge_pk, &t_clone, Some(&lh_clone))?;
            // This bridge checked the user's private ID itself, so at its own door it knows the
            // user under both identities: the plain legacy ID (genesis history, and everything
            // submitted here once an anchor node answers for the bridge) and the namespaced one that submissions
            // through a bridge no anchor node answers for are filed under.
            let namespaced = repo::bridge_namespaced_id(&bridge_pk, &lh_clone);
            Ok(Some(VoteContext {
                service: brief.service,
                voter,
                is_own_segment: brief.contributor_id == lh_clone
                    || brief.contributor_id == namespaced,
                has_submission_in_category: repo::user_has_visible_submission(
                    conn,
                    &[lh_clone.as_str(), namespaced.as_str()],
                    &brief.category,
                )?,
                is_genesis_vip: db_stats::is_genesis_vip(conn, &lh_clone)?,
                other_bridges: repo::other_bridges_voted_through(conn, &t_clone, &lh_clone, &bridge_pk)?,
                author: brief.contributor_id,
            }))
        })
        .await
    {
        Ok(Some(c)) => c,
        Ok(None) => return (StatusCode::NOT_FOUND, "Not Found").into_response(),
        Err(e) => {
            error!("post_vote_on_sponsor_time db error: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };

    let site = match resolve_requested_service(&state, Some(&ctx.service)) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if vote_type == VoteType::Category {
        if let Some(ref cat) = category {
            if !site.allows_category(cat) {
                return (StatusCode::BAD_REQUEST, "invalid category for service").into_response();
            }
        }
    }

    // A banned user is turned away at the door (their records would be stored for good and
    // never count).
    let trust = state.db.current_trust();
    let own_bridge = state.bridge_kp.pubkey_hex();
    if trust.is_legacy_user_banned(&legacy_user_hash)
        || trust.is_legacy_user_banned(&repo::bridge_namespaced_id(&own_bridge, &legacy_user_hash))
    {
        return (StatusCode::FORBIDDEN, "user is banned").into_response();
    }

    if state.config.legacy_bridge.enforce_mainline_vote_rules
        && !ctx.is_own_segment
        && !ctx.is_genesis_vip
    {
        if !ctx.has_submission_in_category {
            return (StatusCode::OK, "OK").into_response();
        }
        let guard_key = format!("{ip_key}|{target_uuid}");
        let now = std::time::Instant::now();
        let taken_by_other = state
            .vote_ip_guard
            .get(&guard_key)
            .map(|e| e.value().0 != legacy_user_hash && now.duration_since(e.value().1).as_secs() < 3600)
            .unwrap_or(false);
        if taken_by_other {
            return (StatusCode::OK, "OK").into_response();
        }
        if state.vote_ip_guard.len() < 200_000 {
            state
                .vote_ip_guard
                .insert(guard_key, (legacy_user_hash.clone(), now));
        }
    }

    // Where this bridge belongs to an anchor node's unit its users' votes count in full
    // (`[legacy_bridge] guard_votes`). Like mainline, a vote that is not taken is answered "OK".
    let guarded = state.config.legacy_bridge.guard_votes
        && trust.unit(&own_bridge).is_some()
        && !ctx.is_own_segment
        && !ctx.is_genesis_vip;
    let against = matches!(vote_type, VoteType::Down | VoteType::Category);
    if guarded {
        // Rule set 8 counts a legacy user once per unit: the same person at two anchor nodes
        // stood behind two units. Rule set 9 counts them once in all, the newest vote.
        if !trust.rules9() && ctx.other_bridges.iter().any(|b| trust.unit(b).is_some()) {
            state.metrics.rejected_bridge_policy.fetch_add(1, Ordering::Relaxed);
            return (StatusCode::OK, "OK").into_response();
        }
        if against {
            match state.legacy_user_is_regular(&legacy_user_hash).await {
                Ok(true) => {}
                Ok(false) => {
                    state.metrics.rejected_bridge_policy.fetch_add(1, Ordering::Relaxed);
                    return (StatusCode::OK, "OK").into_response();
                }
                Err(e) => {
                    error!("post_vote_on_sponsor_time db error: {e}");
                    return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
                }
            }
        }
    }

    // Same vote as the one already on record: nothing to add.
    if ctx.voter.current.as_ref() == Some(&(vote_type, category.clone())) {
        return (StatusCode::OK, "OK").into_response();
    }

    if guarded && against && !state.take_legacy_against_budget(&legacy_user_hash, &ctx.author) {
        state.metrics.rejected_bridge_policy.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many votes against segments today; try again tomorrow",
        )
            .into_response();
    }

    // This node's own door (`[risk]`). (Taking one's own segment out is no vote against
    // anybody.)
    if let Err(resp) = legacy_door(
        &state,
        &legacy_user_hash,
        &ip_key,
        crate::risk::Action::Vote { against: against && !ctx.is_own_segment, author: &ctx.author },
        1,
    )
    .await
    {
        return resp;
    }

    let payload = SegmentVotePayload {
        target_uuid,
        service: site.name.to_string(),
        rev: ctx.voter.next_rev,
        vote_type,
        category,
        legacy_user_hash: Some(legacy_user_hash),
    };
    let Ok(payload_val) = serde_json::to_value(&payload) else {
        return (StatusCode::BAD_REQUEST, "invalid vote").into_response();
    };
    let kp = state.bridge_kp.clone();
    let pow_bits = state.bridge_pow_bits(EventKind::SegmentVote);
    let now = state.now_ms();

    let Some(pow_permit) = acquire_pow_slot(&state).await else {
        return (StatusCode::SERVICE_UNAVAILABLE, "bridge busy, try again shortly").into_response();
    };

    let ev = match tokio::task::spawn_blocking(move || {
        let _permit = pow_permit;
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
        Err(e) => {
            error!("bridge vote PoW panic: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };

    match state
        .verify_and_ingest_batch(vec![ev], IngestSource::Local)
        .await
    {
        Ok(stats) if stats.rejected == 0 => (StatusCode::OK, "OK").into_response(),
        Ok(stats) => (StatusCode::BAD_REQUEST, stats.errors.join("; ")).into_response(),
        Err(e) => {
            error!("post_vote_on_sponsor_time ingest error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize, Default)]
struct ViewBody {
    #[serde(rename = "UUID")]
    uuid: Option<String>,
    #[serde(rename = "uuid")]
    uuid_lower: Option<String>,
}

pub async fn post_viewed_video_sponsor_time(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body_bytes: axum::body::Bytes,
) -> Response {
    if !state.db.is_rules_version_supported() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "60")],
            "node software outdated for active network rules_version; upgrade bsb-mesh",
        )
            .into_response();
    }
    if !check_write_origin(&state, &headers) {
        return (StatusCode::FORBIDDEN, "cross-origin write forbidden").into_response();
    }
    let mut form_uuid: Option<String> = None;
    let body: ViewBody = if body_bytes.is_empty() {
        ViewBody::default()
    } else if let Ok(b) = serde_json::from_slice::<ViewBody>(&body_bytes) {
        b
    } else {
        for (k, v) in url::form_urlencoded::parse(&body_bytes) {
            if (k == "UUID" || k == "uuid") && !v.is_empty() {
                form_uuid = Some(v.into_owned());
                break;
            }
        }
        ViewBody::default()
    };
    let uuid = body
        .uuid
        .or(body.uuid_lower)
        .or_else(|| q.get("UUID").or_else(|| q.get("uuid")).cloned())
        .or(form_uuid)
        .unwrap_or_default();
    if uuid.is_empty() {
        return (StatusCode::BAD_REQUEST, "UUID required").into_response();
    }
    let ip_key = client_ip_key(&state, &headers, addr);
    state.record_view(&ip_key, &uuid);
    (StatusCode::OK, "OK").into_response()
}

/// Mainline BSB compatible `GET /api/userInfo?userID=...` or `?publicUserID=...`.
pub async fn get_user_info(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let ip_key = client_ip_key(&state, &headers, addr);
    let mut user_id: Option<String> = None;
    let mut public_user_id: Option<String> = None;
    let mut values: Vec<String> = Vec::new();
    if let Some(qs) = raw_query.as_deref() {
        for (k, v) in url::form_urlencoded::parse(qs.as_bytes()) {
            match k.as_ref() {
                "userID" | "userid" if !v.is_empty() => user_id = Some(v.into_owned()),
                "publicUserID" | "publicuserid" if !v.is_empty() => {
                    public_user_id = Some(v.into_owned())
                }
                "value" if !v.is_empty() => values.push(v.into_owned()),
                "values" => match serde_json::from_str::<Vec<String>>(&v) {
                    Ok(arr) => values.extend(arr),
                    Err(_) => return (StatusCode::BAD_REQUEST, "Invalid values JSON").into_response(),
                },
                _ => {}
            }
        }
    }

    let resolved_uid = if let Some(priv_uid) = user_id {
        let Some(pub_id) = state.cached_public_user_id_for_ip(&ip_key, &priv_uid) else {
            return (StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded").into_response();
        };
        pub_id
    } else if let Some(pub_uid) = public_user_id {
        pub_uid
    } else {
        return (
            StatusCode::BAD_REQUEST,
            "Invalid userID or publicUserID parameter",
        )
            .into_response();
    };

    const DEFAULT_PROPS: &[&str] = &[
        "userID",
        "userName",
        "minutesSaved",
        "segmentCount",
        "ignoredSegmentCount",
        "viewCount",
        "ignoredViewCount",
        "warnings",
        "warningReason",
        "reputation",
        "vip",
        "lastSegmentID",
    ];
    let requested: Vec<String> = if values.is_empty() {
        DEFAULT_PROPS.iter().map(|s| s.to_string()).collect()
    } else {
        values
    };

    let policy = state.stats_policy();
    let uid_clone = resolved_uid.clone();
    // Submissions this node's own bridge filed for the user while no anchor node answers for the bridge.
    let door_alias = repo::bridge_namespaced_id(&state.bridge_kp.pubkey_hex(), &resolved_uid);
    let res = state
        .db
        .reader
        .with_db(move |conn| {
            db_stats::query_bsb_user_info(conn, &policy, &uid_clone, &door_alias)
        })
        .await;

    let info = match res {
        Ok(i) => i,
        Err(e) => {
            error!("get_user_info db error: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };

    let mut obj = serde_json::Map::new();
    for prop in requested {
        match prop.as_str() {
            "userID" => {
                obj.insert("userID".into(), json!(info.user_id));
            }
            "userName" => {
                obj.insert("userName".into(), json!(info.user_name));
            }
            "minutesSaved" => {
                obj.insert("minutesSaved".into(), json!(info.minutes_saved));
            }
            "segmentCount" => {
                obj.insert("segmentCount".into(), json!(info.segment_count));
            }
            "ignoredSegmentCount" => {
                obj.insert("ignoredSegmentCount".into(), json!(info.ignored_segment_count));
            }
            "viewCount" => {
                obj.insert("viewCount".into(), json!(info.view_count));
            }
            "ignoredViewCount" => {
                obj.insert("ignoredViewCount".into(), json!(info.ignored_view_count));
            }
            "warnings" => {
                obj.insert("warnings".into(), json!(info.warnings));
            }
            "warningReason" => {
                obj.insert("warningReason".into(), json!(info.warning_reason));
            }
            "reputation" => {
                obj.insert("reputation".into(), json!(info.reputation));
            }
            "vip" => {
                obj.insert("vip".into(), json!(info.vip));
            }
            "banned" => {
                obj.insert("banned".into(), json!(info.banned));
            }
            "lastSegmentID" => {
                obj.insert("lastSegmentID".into(), json!(info.last_segment_id));
            }
            "permissions" => {
                let mut perms = serde_json::Map::new();
                for &cat in VALID_CATEGORIES {
                    perms.insert(cat.to_string(), json!(!info.banned));
                }
                obj.insert("permissions".into(), Value::Object(perms));
            }
            _ => {}
        }
    }
    if obj.is_empty() {
        return (StatusCode::BAD_REQUEST, "No valid values specified").into_response();
    }
    Json(Value::Object(obj)).into_response()
}

/// Mainline BSB compatible `GET /api/getUsername?userID=...` or `?publicUserID=...`.
pub async fn get_username(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !state.db.is_rules_version_supported() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "60")],
            "node software outdated for active network rules_version; upgrade bsb-mesh",
        )
            .into_response();
    }
    let ip_key = client_ip_key(&state, &headers, addr);
    let resolved = if let Some(uid) = q
        .get("userID")
        .or_else(|| q.get("userid"))
        .filter(|s| !s.is_empty())
    {
        let Some(pub_id) = state.cached_public_user_id_for_ip(&ip_key, uid) else {
            return (StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded").into_response();
        };
        pub_id
    } else if let Some(puid) = q
        .get("publicUserID")
        .or_else(|| q.get("publicuserid"))
        .filter(|s| !s.is_empty())
    {
        puid.clone()
    } else {
        return (StatusCode::BAD_REQUEST, "userID required").into_response();
    };

    let trust = state.db.current_trust();
    let own_bridge = state.bridge_kp.pubkey_hex();
    match state
        .db
        .reader
        .with_db(move |conn| {
            db_stats::query_bsb_username_with_local(conn, &trust, &resolved, Some(&own_bridge))
        })
        .await
    {
        Ok(user_name) => Json(json!({ "userName": user_name })).into_response(),
        Err(e) => {
            error!("get_username db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct SetUsernameBody {
    #[serde(rename = "userID")]
    user_id: Option<String>,
    username: Option<String>,
    #[serde(rename = "userName")]
    user_name: Option<String>,
}

/// Mainline BSB compatible `POST /api/setUsername?userID=...&username=...` (also accepts JSON or form body).
///
/// Authenticates ownership across the decentralized mesh via a zero-trust Lamport hash-chain proof
/// (`lamport_proof = SHA256^(5000 - rev)(privateUserID)`, up to 256 renames per legacy userID),
/// without ever modifying the immutable genesis `user_names` table or exposing `privateUserID`.
pub async fn post_set_username(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body_bytes: axum::body::Bytes,
) -> Response {
    if !state.db.is_rules_version_supported() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "60")],
            "node software outdated for active network rules_version; upgrade bsb-mesh",
        )
            .into_response();
    }
    if !check_write_origin(&state, &headers) {
        return (StatusCode::FORBIDDEN, "cross-origin write forbidden").into_response();
    }

    let mut form_map: HashMap<String, String> = HashMap::new();
    let json_body: SetUsernameBody = if body_bytes.is_empty() {
        SetUsernameBody::default()
    } else if let Ok(b) = serde_json::from_slice::<SetUsernameBody>(&body_bytes) {
        b
    } else {
        for (k, v) in url::form_urlencoded::parse(&body_bytes) {
            form_map.insert(k.into_owned(), v.into_owned());
        }
        SetUsernameBody::default()
    };

    let user_id = json_body
        .user_id
        .or_else(|| q.get("userID").cloned())
        .or_else(|| form_map.get("userID").cloned())
        .unwrap_or_default();
    if user_id.len() < 8 || user_id.len() > 256 {
        return (StatusCode::BAD_REQUEST, "userID must be 8..=256 characters").into_response();
    }

    let raw_username = json_body
        .username
        .or(json_body.user_name)
        .or_else(|| q.get("username").cloned())
        .or_else(|| q.get("userName").cloned())
        .or_else(|| form_map.get("username").cloned())
        .or_else(|| form_map.get("userName").cloned());
    let Some(raw_username) = raw_username else {
        return (StatusCode::BAD_REQUEST, "username is required").into_response();
    };
    let norm_name = match normalize_display_name(&raw_username) {
        Ok(n) => n,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };

    let ip_key = client_ip_key(&state, &headers, addr);
    if !state.set_username_limiter.allow(&ip_key, 20)
        || !state.bridge_vote_limiter.allow(
            &ip_key,
            state.config.legacy_bridge.max_votes_per_ip_per_min,
        )
    {
        state
            .metrics
            .bridge_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded").into_response();
    }

    let public_user_id = state.cached_public_user_id(&user_id);
    let trust = state.db.current_trust();
    if trust.is_legacy_user_banned(&public_user_id) {
        return (StatusCode::FORBIDDEN, "user is banned").into_response();
    }

    let puid_q = public_user_id.clone();
    let trust_q = trust.clone();
    let own_bridge_q = state.bridge_kp.pubkey_hex();
    let (existing_state, genesis_name) = match state
        .db
        .reader
        .with_db(move |conn| {
            let st = db_profiles::query_subject_profile_state_with_local(
                conn,
                &trust_q,
                Some(&own_bridge_q),
                ProfileSubjectKind::LegacyUser,
                &puid_q,
            )?;
            let gen: Option<String> = conn.query_opt(
                "SELECT user_name FROM user_names WHERE public_user_id = ?1
                 ORDER BY CASE WHEN scope = 'Bilibili' THEN 0 ELSE 1 END, scope ASC LIMIT 1",
                crate::sql_params![&puid_q],
                |r| r.get(0),
            )?;
            Ok((st, gen))
        })
        .await
    {
        Ok(pair) => pair,
        Err(e) => {
            error!("post_set_username db error: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };

    let cur_rev: u32 = match existing_state {
        Some((_, ref cur_name)) if cur_name == &norm_name => {
            return (StatusCode::OK, "OK").into_response();
        }
        None if norm_name.is_empty()
            && genesis_name
                .as_deref()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true) =>
        {
            return (StatusCode::OK, "OK").into_response();
        }
        Some((r, _)) => r,
        None => 0,
    };

    let next_rev = cur_rev.saturating_add(1);
    if next_rev > MAX_LEGACY_NAME_REV {
        return (
            StatusCode::BAD_REQUEST,
            "username change revision limit (256) reached for this legacy userID",
        )
            .into_response();
    }

    let signer_kp = if trust.is_trusted(&state.bridge_kp.pubkey_hex()) {
        state.bridge_kp.clone()
    } else if trust.is_anchor(&state.node_kp.pubkey_hex()) {
        state.node_kp.clone()
    } else {
        state.bridge_kp.clone()
    };
    let pow_bits = state.profile_pow_bits();
    let now_ms = state.now_ms();
    let Some(pow_permit) = acquire_pow_slot(&state).await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "node busy, try again shortly",
        )
            .into_response();
    };

    let prof = match tokio::task::spawn_blocking(move || {
        let _permit = pow_permit;
        SignedDisplayProfile::build_and_sign_legacy_user(
            &signer_kp,
            &user_id,
            &norm_name,
            next_rev,
            now_ms,
            pow_bits,
        )
    })
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
        Err(e) => {
            error!("post_set_username PoW panic: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };

    match state
        .verify_and_merge_display_profiles(vec![prof.clone()])
        .await
    {
        Ok(stats) if stats.accepted > 0 || stats.duplicates > 0 => {
            if stats.accepted > 0 && trust.is_trusted(&prof.signer_pubkey) {
                let st = state.clone();
                tokio::spawn(async move {
                    crate::federation::broadcast_display_profile(&st, prof).await;
                });
            }
            (StatusCode::OK, "OK").into_response()
        }
        Ok(stats) => (StatusCode::BAD_REQUEST, stats.errors.join("; ")).into_response(),
        Err(e) => {
            error!("post_set_username merge error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ha = crate::crypto::sha256_bytes(a.as_bytes());
    let hb = crate::crypto::sha256_bytes(b.as_bytes());
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= ha[i] ^ hb[i];
    }
    diff == 0 && a.len() == b.len()
}

/// Does the request carry this node's own `local_api_token` as a Bearer token?
pub(crate) fn has_local_api_token(state: &AppState, headers: &HeaderMap) -> bool {
    let expected = state.effective_local_api_token();
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(str::trim)
        .unwrap_or("");
    !expected.is_empty() && ct_eq_str(provided, expected)
}

/// Guard local/automated node write endpoints (`/api/node/*`):
/// 1. Unconditionally reject browser / cross-origin requests carrying `Origin` or a non-`none`
///    `Sec-Fetch-Site` header (`403 Forbidden`), blocking local-webpage CSRF.
/// 2. Always require constant-time `Authorization: Bearer <effective_local_api_token>` (`401 Unauthorized`
///    otherwise, with no unauthenticated loopback bypass).
pub(crate) fn check_local_node_api_auth(
    state: &AppState,
    _addr: SocketAddr,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, &'static str)> {
    if headers.contains_key(header::ORIGIN)
        || headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| !s.trim().eq_ignore_ascii_case("none"))
    {
        state.audit.record(AuditInput::http(
            AuditKind::NodeAdminAuthRejected,
            AuditRouteTemplate::ApiNodeAdmin,
            "POST",
            StatusCode::FORBIDDEN.as_u16(),
            0,
            0,
            "browser_origin_blocked",
        ));
        return Err((
            StatusCode::FORBIDDEN,
            "browser or cross-origin requests are forbidden on /api/node/*",
        ));
    }

    if has_local_api_token(state, headers) {
        Ok(())
    } else {
        state.audit.record(AuditInput::http(
            AuditKind::NodeAdminAuthRejected,
            AuditRouteTemplate::ApiNodeAdmin,
            "POST",
            StatusCode::UNAUTHORIZED.as_u16(),
            0,
            0,
            "invalid_bearer_token",
        ));
        Err((
            StatusCode::UNAUTHORIZED,
            "valid Authorization: Bearer <local_api_token> required",
        ))
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct NodeSubmitBody {
    #[serde(rename = "videoID")]
    video_id: Option<String>,
    cid: Option<String>,
    #[serde(rename = "videoDuration")]
    video_duration: Option<f64>,
    service: Option<String>,
    segments: Option<Vec<IncomingSegmentItem>>,
    #[serde(rename = "startTime")]
    start_time: Option<f64>,
    #[serde(rename = "endTime")]
    end_time: Option<f64>,
    category: Option<String>,
    #[serde(rename = "actionType")]
    action_type: Option<String>,
    description: Option<String>,
}

/// Local/automated node-identity submission (`POST /api/node/submitSegments`).
///
/// Signs directly with `state.node_kp` (`EventOrigin::Native`, `legacy_user_hash: None`),
/// bypasses public per-IP bridge rate limits, and performs idempotent deduplication on
/// `(videoID, cid, start_ms, end_ms, category, actionType)` so automated pipelines can safely retry.
pub async fn post_node_submit_segments(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<NodeSubmitBody>,
) -> Response {
    if let Some(busy) = refused_while_paused(&state) {
        return busy;
    }
    if let Err(err) = check_local_node_api_auth(&state, addr, &headers) {
        return err.into_response();
    }

    let site = match resolve_requested_service(&state, body.service.as_deref()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let service = site.name;
    let video_id = body.video_id.unwrap_or_default();
    if !site.is_valid_video_id(&video_id) {
        return (StatusCode::BAD_REQUEST, "valid videoID is required").into_response();
    }
    let cid = body.cid.unwrap_or_default();
    if !is_plain_id(&cid, 64) {
        return (StatusCode::BAD_REQUEST, "invalid cid").into_response();
    }
    if !site.uses_cid && !cid.is_empty() {
        return (StatusCode::BAD_REQUEST, "cid is not supported for this service").into_response();
    }
    let video_duration_s = body.video_duration.unwrap_or(0.0);
    let video_duration_ms = if video_duration_s.is_finite() && video_duration_s >= 0.0 {
        (video_duration_s * 1000.0).round() as u64
    } else {
        0
    };

    let items: Vec<IncomingSegmentItem> = if let Some(segs) = body.segments {
        segs
    } else {
        match (body.start_time, body.end_time, body.category) {
            (Some(s), Some(e), Some(c)) => vec![IncomingSegmentItem {
                segment: [s, e],
                category: c,
                action_type: body.action_type.unwrap_or_else(|| "skip".to_string()),
                description: body.description.unwrap_or_default(),
            }],
            _ => return (StatusCode::BAD_REQUEST, "No valid segments provided").into_response(),
        }
    };

    if items.is_empty() || items.len() > 25 {
        return (StatusCode::BAD_REQUEST, "segments count must be 1..=25").into_response();
    }

    struct Checked {
        start_ms: u64,
        end_ms: u64,
        category: String,
        action_type: String,
        description: String,
    }
    let mut checked: Vec<Checked> = Vec::with_capacity(items.len());
    for item in items {
        let [s, e] = item.segment;
        if !s.is_finite() || !e.is_finite() || s < 0.0 || e < s || e > 86_400.0 * 7.0 {
            return (StatusCode::BAD_REQUEST, "invalid segment start/end times").into_response();
        }
        if !site.allows_category_action(&item.category, &item.action_type) {
            return (StatusCode::BAD_REQUEST, "invalid category or actionType").into_response();
        }
        if item.description.len() > crate::protocol::MAX_DESCRIPTION_LEN {
            return (StatusCode::BAD_REQUEST, "description too long").into_response();
        }
        let start_ms = (s * 1000.0).round() as u64;
        let end_ms = (e * 1000.0).round() as u64;
        let shape_ok = match item.action_type.as_str() {
            "full" => start_ms == 0 && end_ms == 0,
            "poi" => start_ms == end_ms,
            _ => end_ms > start_ms,
        };
        if !shape_ok {
            return (StatusCode::BAD_REQUEST, "segment times do not fit the actionType")
                .into_response();
        }
        if video_duration_ms > 0 && end_ms > video_duration_ms.saturating_add(1000) {
            return (StatusCode::BAD_REQUEST, "segment ends after the end of the video")
                .into_response();
        }
        checked.push(Checked {
            start_ms,
            end_ms,
            category: item.category,
            action_type: item.action_type,
            description: item.description,
        });
    }

    let trust = state.db.current_trust();
    let self_pk = state.node_kp.pubkey_hex();
    let single_anchor_exempt = trust.anchors.len() == 1 && trust.is_anchor(&self_pk);
    let probe: Vec<(u64, u64, String, String)> = checked
        .iter()
        .map(|c| (c.start_ms, c.end_ms, c.category.clone(), c.action_type.clone()))
        .collect();
    let (vid_q, cid_q) = (video_id.clone(), cid.clone());
    let checks = match state
        .db
        .reader
        .with_db(move |conn| {
            let mut out = Vec::with_capacity(probe.len());
            for (start_ms, end_ms, category, action_type) in &probe {
                if !single_anchor_exempt {
                    if let Some(reason) = repo::category_lock_reason(
                        conn,
                        &trust,
                        service,
                        &vid_q,
                        category,
                        action_type,
                    )? {
                        out.push(SubmitCheck::Locked(reason));
                        continue;
                    }
                }
                if let Some(uuid) = repo::find_duplicate_segment(
                    conn,
                    service,
                    &vid_q,
                    &cid_q,
                    *start_ms,
                    *end_ms,
                    category,
                    action_type,
                )? {
                    out.push(SubmitCheck::Duplicate(uuid));
                } else {
                    out.push(SubmitCheck::New);
                }
            }
            Ok(out)
        })
        .await
    {
        Ok(c) => c,
        Err(e) => {
            error!("post_node_submit_segments check error: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };

    for chk in &checks {
        if let SubmitCheck::Locked(reason) = chk {
            return (
                StatusCode::FORBIDDEN,
                if reason.is_empty() {
                    "Category is locked for this video".to_string()
                } else {
                    format!("Category is locked: {reason}")
                },
            )
                .into_response();
        }
    }

    // Separate already-existing DB duplicates and intra-batch duplicates from genuinely new work.
    enum SlotPlan {
        Existing(String),
        IntraDup(usize), // index into `to_mine`
        New(usize),      // index into `to_mine`
    }
    let mut seen_in_batch: HashMap<(u64, u64, String, String), usize> = HashMap::new();
    let mut to_mine: Vec<SegmentSubmitPayload> = Vec::new();
    let mut slot_plans: Vec<SlotPlan> = Vec::with_capacity(checked.len());

    for (item, chk) in checked.iter().zip(checks.into_iter()) {
        match chk {
            SubmitCheck::Duplicate(uuid) => {
                slot_plans.push(SlotPlan::Existing(uuid));
            }
            SubmitCheck::New => {
                let key = (
                    item.start_ms,
                    item.end_ms,
                    item.category.clone(),
                    item.action_type.clone(),
                );
                if let Some(&mine_idx) = seen_in_batch.get(&key) {
                    slot_plans.push(SlotPlan::IntraDup(mine_idx));
                } else {
                    let mine_idx = to_mine.len();
                    seen_in_batch.insert(key, mine_idx);
                    to_mine.push(SegmentSubmitPayload {
                        video_id: video_id.clone(),
                        cid: cid.clone(),
                        start_ms: item.start_ms,
                        end_ms: item.end_ms,
                        video_duration_ms,
                        category: item.category.clone(),
                        action_type: item.action_type.clone(),
                        description: item.description.clone(),
                        service: service.to_string(),
                        legacy_user_hash: None,
                    });
                    slot_plans.push(SlotPlan::New(mine_idx));
                }
            }
            SubmitCheck::Locked(_) => unreachable!(),
        }
    }

    let mut mined_events: Vec<SignedEvent> = Vec::new();
    if !to_mine.is_empty() {
        let kp = state.node_kp.clone();
        let pow_bits = state.bridge_pow_bits(EventKind::SegmentSubmit);
        let now_base = state.now_ms();
        let Some(pow_permit) = acquire_pow_slot(&state).await else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "node busy, try again shortly",
            )
                .into_response();
        };

        mined_events = match tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<SignedEvent>> {
            let _permit = pow_permit;
            let mut out = Vec::with_capacity(to_mine.len());
            for (i, payload) in to_mine.into_iter().enumerate() {
                let payload_val = serde_json::to_value(&payload)?;
                let ev = SignedEvent::build_and_sign(
                    &kp,
                    EventOrigin::Native,
                    EventKind::SegmentSubmit,
                    payload_val,
                    now_base.saturating_add(i as u64),
                    pow_bits,
                )?;
                out.push(ev);
            }
            Ok(out)
        })
        .await
        {
            Ok(Ok(evs)) => evs,
            Ok(Err(e)) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
            Err(e) => {
                error!("post_node_submit_segments PoW panic: {e}");
                return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
                    .into_response();
            }
        };

        match state
            .verify_and_ingest_batch(mined_events.clone(), IngestSource::Local)
            .await
        {
            Ok(stats) if stats.rejected == 0 => {}
            Ok(stats) => return (StatusCode::BAD_REQUEST, stats.errors.join("; ")).into_response(),
            Err(e) => {
                error!("post_node_submit_segments ingest error: {e}");
                return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
                    .into_response();
            }
        }
    }

    let mut resp_items: Vec<Value> = Vec::with_capacity(checked.len());
    for (item, plan) in checked.iter().zip(slot_plans.into_iter()) {
        let (uuid, duplicate) = match plan {
            SlotPlan::Existing(u) => (u, true),
            SlotPlan::IntraDup(idx) => (mined_events[idx].event_id.clone(), true),
            SlotPlan::New(idx) => (mined_events[idx].event_id.clone(), false),
        };
        resp_items.push(json!({
            "UUID": uuid,
            "duplicate": duplicate,
            "videoID": video_id,
            "cid": cid,
            "category": item.category,
            "actionType": item.action_type,
            "segment": [item.start_ms as f64 / 1000.0, item.end_ms as f64 / 1000.0],
            "author": self_pk,
            "origin": "native"
        }));
    }
    (StatusCode::OK, Json(resp_items)).into_response()
}

#[derive(Debug, Deserialize)]
pub struct NodeVoteBody {
    #[serde(rename = "UUID", alias = "uuid")]
    uuid: String,
    #[serde(rename = "type", alias = "voteType")]
    vote_type: Value,
    category: Option<String>,
}

/// Local/automated node-identity voting (`POST /api/node/vote`).
/// Signs with `state.node_kp` (`EventOrigin::Native`, `legacy_user_hash: None`) and tracks revisions idempotently.
pub async fn post_node_vote(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<NodeVoteBody>,
) -> Response {
    if let Some(busy) = refused_while_paused(&state) {
        return busy;
    }
    if let Err(err) = check_local_node_api_auth(&state, addr, &headers) {
        return err.into_response();
    }

    let target_uuid = body.uuid.trim().to_string();
    if target_uuid.is_empty() || target_uuid.len() > 128 {
        return (StatusCode::BAD_REQUEST, "valid UUID is required").into_response();
    }
    let (vote_type, category) = match &body.vote_type {
        Value::Number(n) => match n.as_i64() {
            Some(1) => (VoteType::Up, None),
            Some(0) => (VoteType::Down, None),
            Some(20) => (VoteType::Undo, None),
            _ => return (StatusCode::BAD_REQUEST, "invalid numeric vote type (1=up, 0=down, 20=undo)").into_response(),
        },
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "up" | "1" => (VoteType::Up, None),
            "down" | "0" => (VoteType::Down, None),
            "undo" | "20" => (VoteType::Undo, None),
            "category" => {
                let Some(cat) = body.category.clone().filter(|c| VALID_CATEGORIES.contains(&c.as_str())) else {
                    return (StatusCode::BAD_REQUEST, "valid category is required for category vote").into_response();
                };
                (VoteType::Category, Some(cat))
            }
            _ => return (StatusCode::BAD_REQUEST, "invalid vote type (up | down | undo | category)").into_response(),
        },
        _ => return (StatusCode::BAD_REQUEST, "invalid vote type").into_response(),
    };

    let author = state.node_kp.pubkey_hex();
    let (au_q, uuid_q) = (author.clone(), target_uuid.clone());
    let (brief, voter) = match state
        .db
        .reader
        .with_db(move |conn| {
            let brief = repo::segment_brief(conn, &uuid_q)?;
            let voter = repo::voter_state(conn, &au_q, &uuid_q, None)?;
            Ok((brief, voter))
        })
        .await
    {
        Ok((Some(b), v)) => (b, v),
        Ok((None, _)) => return (StatusCode::NOT_FOUND, "segment not found").into_response(),
        Err(e) => {
            error!("post_node_vote db error: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };
    let site = match resolve_requested_service(&state, Some(&brief.service)) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if vote_type == VoteType::Category {
        if let Some(ref cat) = category {
            if !site.allows_category(cat) {
                return (StatusCode::BAD_REQUEST, "invalid category for service").into_response();
            }
        }
    }

    if voter.current.as_ref() == Some(&(vote_type, category.clone())) {
        return (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "duplicate": true,
                "rev": voter.next_rev.saturating_sub(1),
                "author": author
            })),
        )
            .into_response();
    }

    let payload = SegmentVotePayload {
        target_uuid,
        service: site.name.to_string(),
        rev: voter.next_rev,
        vote_type,
        category,
        legacy_user_hash: None,
    };
    let Ok(payload_val) = serde_json::to_value(&payload) else {
        return (StatusCode::BAD_REQUEST, "invalid vote payload").into_response();
    };
    let kp = state.node_kp.clone();
    let pow_bits = state.bridge_pow_bits(EventKind::SegmentVote);
    let now_ms = state.now_ms();
    let Some(pow_permit) = acquire_pow_slot(&state).await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "node busy, try again shortly",
        )
            .into_response();
    };

    let ev = match tokio::task::spawn_blocking(move || {
        let _permit = pow_permit;
        SignedEvent::build_and_sign(
            &kp,
            EventOrigin::Native,
            EventKind::SegmentVote,
            payload_val,
            now_ms,
            pow_bits,
        )
    })
    .await
    {
        Ok(Ok(e)) => e,
        Ok(Err(e)) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
        Err(e) => {
            error!("post_node_vote PoW panic: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };

    let eid = ev.event_id.clone();
    match state
        .verify_and_ingest_batch(vec![ev], IngestSource::Local)
        .await
    {
        Ok(stats) if stats.rejected == 0 => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "duplicate": false,
                "rev": voter.next_rev,
                "eventID": eid,
                "author": author
            })),
        )
            .into_response(),
        Ok(stats) => (StatusCode::BAD_REQUEST, stats.errors.join("; ")).into_response(),
        Err(e) => {
            error!("post_node_vote ingest error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct NodeProfileBody {
    name: String,
}

/// Update or clear (`""`) this node's mutable display name at runtime (`POST /api/node/profile`).
pub async fn post_node_profile(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<NodeProfileBody>,
) -> Response {
    if let Err(err) = check_local_node_api_auth(&state, addr, &headers) {
        return err.into_response();
    }
    if !state.db.is_rules_version_supported() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "60")],
            "node software outdated for active network rules_version; upgrade bsb-mesh",
        )
            .into_response();
    }
    match state.publish_own_node_name(&body.name).await {
        Ok((node_pubkey, node_name, rev, unchanged)) => (
            StatusCode::OK,
            Json(json!({
                "nodePubkey": node_pubkey,
                "nodeName": node_name,
                "rev": rev,
                "unchanged": unchanged
            })),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}

/// Mainline BSB compatible `GET /api/lockCategories?videoID=...` (returns 404 when none locked).
pub async fn get_lock_categories(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let filters = match parse_raw_segment_query(raw_query.as_deref()) {
        Ok(f) => f,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    if let Some(ref raw_svc) = filters.service {
        if let Err(resp) = resolve_requested_service(&state, Some(raw_svc)) {
            return resp;
        }
    }
    let Some(video_id) = filters.video_id.filter(|v| !v.is_empty()) else {
        return (StatusCode::BAD_REQUEST, "videoID required").into_response();
    };
    let site = match resolve_or_infer_video_service(
        &state,
        filters.service.as_deref(),
        Some(&headers),
        &video_id,
        filters.cid.as_deref(),
        &filters.categories,
    ) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let action_types = if filters.action_types.is_empty() {
        vec!["skip".to_string(), "mute".to_string()]
    } else {
        filters.action_types
    };
    let trust = state.db.current_trust();
    let acts_clone = action_types.clone();
    let svc = site.name;
    match state
        .db
        .reader
        .with_db(move |conn| {
            db_stats::query_lock_categories(conn, &trust, &video_id, &acts_clone, svc)
        })
        .await
    {
        Ok((reason, categories)) => {
            if categories.is_empty() {
                return (StatusCode::NOT_FOUND, "Not Found").into_response();
            }
            json_with_short_cache(
                &state,
                &json!({
                    "reason": reason,
                    "categories": categories,
                    "actionTypes": action_types
                }),
            )
        }
        Err(e) => {
            error!("get_lock_categories db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Mainline BSB compatible `GET /api/lockCategories/{prefix}` (returns `[]` when none match).
pub async fn get_lock_categories_by_hash(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(prefix): Path<String>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let prefix = prefix.to_ascii_lowercase();
    if prefix.len() < 4
        || prefix.len() > 32
        || !prefix.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return (
            StatusCode::BAD_REQUEST,
            "Hash prefix does not match format requirements.",
        )
            .into_response();
    }
    let filters = match parse_raw_segment_query(raw_query.as_deref()) {
        Ok(f) => f,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let (services, varied_by_header) = match resolve_prefix_services(
        &state,
        PrefixEndpoint::Locks,
        raw_query.as_deref(),
        filters.service.as_deref(),
        &headers,
        &filters.categories,
    ) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let prefix4_u16 = u16::from_str_radix(&prefix[..4], 16).unwrap_or(0);
    let trust = state.db.current_trust();
    if services
        .iter()
        .all(|svc| !state.db.prefix_bitmaps.genesis_lock_may_contain(svc, prefix4_u16))
    {
        let mut merged = Vec::new();
        for &svc in &services {
            merged.extend(db_stats::query_runtime_only_lock_categories_by_hash(
                &trust, &prefix, svc,
            ));
        }
        if services.len() > 1 {
            merged.sort_by(|a, b| a.video_id.cmp(&b.video_id));
        }
        return json_with_short_cache_policy(&state, &merged, varied_by_header);
    }
    let action_types = if filters.action_types.is_empty() {
        vec!["skip".to_string(), "mute".to_string()]
    } else {
        filters.action_types
    };
    match state
        .db
        .quick_read(move |conn| {
            let mut merged = Vec::new();
            for &svc in &services {
                merged.extend(db_stats::query_lock_categories_by_hash(
                    conn,
                    &trust,
                    &prefix,
                    &action_types,
                    svc,
                )?);
            }
            if services.len() > 1 {
                merged.sort_by(|a, b| a.video_id.cmp(&b.video_id));
            }
            Ok(merged)
        })
        .await
    {
        Ok(items) => json_with_short_cache_policy(&state, &items, varied_by_header),
        Err(e) => {
            error!("get_lock_categories_by_hash db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Mainline BSB compatible `GET /api/segmentInfo?UUID=...` or `?UUIDs=[...]` (up to 10 UUIDs).
pub async fn get_segment_info(
    State(state): State<AppState>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let mut raw_uuids: Vec<String> = Vec::new();
    if let Some(qs) = raw_query.as_deref() {
        for (k, v) in url::form_urlencoded::parse(qs.as_bytes()) {
            match k.as_ref() {
                "UUID" | "uuid" if !v.is_empty() => raw_uuids.push(v.into_owned()),
                "UUIDs" | "uuids" => match serde_json::from_str::<Vec<String>>(&v) {
                    Ok(arr) => raw_uuids.extend(arr),
                    Err(_) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            "UUIDs parameter does not match format requirements.",
                        )
                            .into_response();
                    }
                },
                _ => {}
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    let mut uuids: Vec<String> = Vec::new();
    for u in raw_uuids {
        let trimmed = u.trim().to_string();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            continue;
        }
        if seen.insert(trimmed.clone()) {
            uuids.push(trimmed);
            if uuids.len() >= 10 {
                break;
            }
        }
    }
    if uuids.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            "UUIDs parameter does not match format requirements.",
        )
            .into_response();
    }

    let policy = state.stats_policy();
    let own_bridge_pk = state.bridge_kp.pubkey_hex();
    match state
        .db
        .reader
        .with_db(move |conn| {
            db_stats::query_bsb_segment_info(conn, &policy, &uuids, &own_bridge_pk)
        })
        .await
    {
        Ok(items) => {
            if items.is_empty() {
                return (StatusCode::NOT_FOUND, "Not Found").into_response();
            }
            Json(items).into_response()
        }
        Err(e) => {
            error!("get_segment_info db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Mainline BSB compatible `GET /api/userStats?userID=...` or `?publicUserID=...`.
pub async fn get_user_stats(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let ip_key = client_ip_key(&state, &headers, addr);
    let resolved_uid = if let Some(priv_uid) = q.get("userID").filter(|s| !s.is_empty()) {
        let Some(pub_id) = state.cached_public_user_id_for_ip(&ip_key, priv_uid) else {
            return (StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded").into_response();
        };
        pub_id
    } else if let Some(pub_uid) = q.get("publicUserID").filter(|s| !s.is_empty()) {
        pub_uid.clone()
    } else {
        return (
            StatusCode::BAD_REQUEST,
            "Invalid userID or publicUserID parameter",
        )
            .into_response();
    };
    let include_categories = matches!(
        q.get("fetchCategoryStats").map(|s| s.as_str()),
        Some("true" | "1")
    );
    let include_actions = matches!(
        q.get("fetchActionTypeStats").map(|s| s.as_str()),
        Some("true" | "1")
    );

    let policy = state.stats_policy();
    let door_alias = repo::bridge_namespaced_id(&state.bridge_kp.pubkey_hex(), &resolved_uid);
    match state
        .db
        .reader
        .with_db(move |conn| {
            db_stats::query_bsb_user_stats(
                conn,
                &policy,
                &resolved_uid,
                &door_alias,
                include_categories,
                include_actions,
            )
        })
        .await
    {
        Ok(val) => Json(val).into_response(),
        Err(e) => {
            error!("get_user_stats db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Mainline-compatible `GET /api/videoLabels?videoID=<vid>&service=<svc>`.
pub async fn get_video_labels(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    state
        .metrics
        .bsb_queries_served
        .fetch_add(1, Ordering::Relaxed);
    let Some(video_id) = q
        .get("videoID")
        .or_else(|| q.get("videoid"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return (StatusCode::BAD_REQUEST, "videoID not specified").into_response();
    };
    if video_id.len() > 64 {
        return (StatusCode::BAD_REQUEST, "invalid videoID").into_response();
    }
    let site = match resolve_or_infer_video_service(
        &state,
        q.get("service").map(String::as_str),
        Some(&headers),
        video_id,
        q.get("cid").map(String::as_str),
        &[],
    ) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let service = site.name;

    let use_cache = state.segment_cache.is_enabled();
    let h = crate::crypto::video_id_sha256_hex(video_id);
    let prefix4_u16 = u16::from_str_radix(&h[..4], 16).unwrap_or(0);
    let (cache_key, cur_epoch) = if use_cache {
        let ep = state.db.segment_epochs.version_for(prefix4_u16);
        let key = format!("vlv:{service}:{video_id}");
        if let Some(hit) = state.segment_cache.get(&key, ep) {
            return serve_cached_segments_response(&state, &headers, hit);
        }
        (Some(key), ep)
    } else {
        (None, (0, 0))
    };

    if !state
        .db
        .prefix_bitmaps
        .full_label_may_contain(service, prefix4_u16)
    {
        let entry = CachedSegmentResponse::from_json_bytes(cur_epoch, b"[]".to_vec());
        if let Some(key) = cache_key {
            if state.db.segment_epochs.version_for(prefix4_u16) == cur_epoch {
                state.segment_cache.insert(key, entry.clone());
            }
        }
        return serve_cached_segments_response(&state, &headers, entry);
    }

    let vid = video_id.to_string();
    match state
        .db
        .quick_read(move |conn| repo::query_video_labels_by_video_id(conn, &vid, service))
        .await
    {
        Ok(labels) => {
            let serialized = serde_json::to_vec(&labels).unwrap_or_else(|_| b"[]".to_vec());
            let entry = CachedSegmentResponse::from_json_bytes(cur_epoch, serialized);
            if let Some(key) = cache_key {
                if state.db.segment_epochs.version_for(prefix4_u16) == cur_epoch {
                    state.segment_cache.insert(key, entry.clone());
                }
            }
            serve_cached_segments_response(&state, &headers, entry)
        }
        Err(e) => {
            error!("get_video_labels db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Mainline-compatible `GET /api/videoLabels/{prefix}?service=<svc>` (privacy hash-prefix full-video labels).
pub async fn get_video_labels_by_hash(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(prefix): Path<String>,
    RawQuery(raw_query): RawQuery,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    state
        .metrics
        .bsb_queries_served
        .fetch_add(1, Ordering::Relaxed);
    let prefix = prefix.to_ascii_lowercase();
    // Three digits are enough here, as on upstream SponsorBlockServer (`minimumPrefix` "3"):
    // SponsorBlock asked for labels so up to 5.11.1, the Bilibili extension up to 0.9.4.
    if prefix.len() < 3
        || prefix.len() > 32
        || !prefix.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return (
            StatusCode::BAD_REQUEST,
            "Hash prefix does not match format requirements.",
        )
            .into_response();
    }
    let (services, varied_by_header) = match resolve_prefix_services(
        &state,
        PrefixEndpoint::Labels,
        raw_query.as_deref(),
        q.get("service").map(String::as_str),
        &headers,
        &[],
    ) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let scope_label = services.join("+");

    let use_cache = state.segment_cache.is_enabled();
    // The four-digit buckets the prefix covers: one, or sixteen for three digits.
    let buckets = repo::hash_prefix_buckets(&prefix);
    let version_now = || state.db.segment_epochs.version_for_buckets(buckets.clone());
    let (cache_key, cur_epoch) = if use_cache {
        let ep = version_now();
        let key = format!("vlh:{scope_label}:{prefix}");
        if let Some(hit) = state.segment_cache.get(&key, ep) {
            return serve_cached_segments_response_with_privacy(
                &state,
                &headers,
                hit,
                varied_by_header,
            );
        }
        (Some(key), ep)
    } else {
        (None, (0, 0))
    };

    if services.iter().all(|svc| {
        buckets
            .clone()
            .all(|bucket| !state.db.prefix_bitmaps.full_label_may_contain(svc, bucket))
    }) {
        let entry = CachedSegmentResponse::from_json_bytes(cur_epoch, b"[]".to_vec());
        if let Some(key) = cache_key {
            if version_now() == cur_epoch {
                state.segment_cache.insert(key, entry.clone());
            }
        }
        return serve_cached_segments_response_with_privacy(
            &state,
            &headers,
            entry,
            varied_by_header,
        );
    }

    let p_clone = prefix.clone();
    match state
        .db
        .read_labels(move |conn, bitmaps| {
            let mut merged = Vec::new();
            for &svc in &services {
                merged.extend(repo::query_video_labels_by_hash(conn, &p_clone, svc, bitmaps)?);
            }
            if services.len() > 1 {
                merged.sort_by(|a, b| a.video_id.cmp(&b.video_id));
            }
            Ok(merged)
        })
        .await
    {
        Ok(groups) => {
            let serialized = serde_json::to_vec(&groups).unwrap_or_else(|_| b"[]".to_vec());
            let entry = CachedSegmentResponse::from_json_bytes(cur_epoch, serialized);
            if let Some(key) = cache_key {
                if version_now() == cur_epoch {
                    state.segment_cache.insert(key, entry.clone());
                }
            }
            serve_cached_segments_response_with_privacy(&state, &headers, entry, varied_by_header)
        }
        Err(e) => {
            error!("get_video_labels_by_hash db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// The most videos one `POST /api/videoLabels/batch` may ask about.
pub const VIDEO_LABEL_BATCH_MAX_IDS: usize = 100;
/// The largest body that request may have: a hundred ids take about 1.6 KB.
pub const VIDEO_LABEL_BATCH_MAX_BODY: usize = 16 * 1024;

#[derive(Serialize)]
struct VideoLabelBatchEntry {
    #[serde(rename = "videoID")]
    video_id: String,
    segments: Vec<repo::BsbVideoLabelItem>,
}

/// A Bilibili BV id: `BV` and ten letters or digits.
fn is_bv_id(id: &str) -> bool {
    id.len() == 12 && id.starts_with("BV") && id.bytes().skip(2).all(|b| b.is_ascii_alphanumeric())
}

/// `POST /api/videoLabels/batch` as the other Bilibili network's server answers it
/// (BilibiliSponsorBlock/server `internal/server/labels.go`, 2026-12-19; their extension asks only
/// this way after 0.25.2). The body is `{"videoIDs": [...]}` with 1 to 100 BV ids and nothing else,
/// and the address carries no query. The answer has one `{videoID, segments}` per distinct id, in
/// the order asked, with the label fields of `GET /api/videoLabels?videoID=` (an empty list when a
/// video has none). BV ids exist only on Bilibili, so only Bilibili is read. The ids travel in the
/// body, which no log ever records.
pub async fn post_video_labels_batch(
    State(state): State<AppState>,
    RawQuery(raw_query): RawQuery,
    body: axum::body::Bytes,
) -> Response {
    state
        .metrics
        .bsb_queries_served
        .fetch_add(1, Ordering::Relaxed);
    const WRONG_SHAPE: &str = "Expected a JSON object with 1 to 100 videoIDs.";
    let refuse = |message: &'static str| (StatusCode::BAD_REQUEST, message).into_response();
    if raw_query.is_some_and(|q| !q.is_empty()) {
        return refuse(WRONG_SHAPE);
    }
    let Ok(Value::Object(fields)) = serde_json::from_slice::<Value>(&body) else {
        return refuse(WRONG_SHAPE);
    };
    let asked = match fields.get("videoIDs") {
        Some(Value::Array(asked))
            if fields.len() == 1 && (1..=VIDEO_LABEL_BATCH_MAX_IDS).contains(&asked.len()) =>
        {
            asked
        }
        _ => return refuse(WRONG_SHAPE),
    };
    let mut ids: Vec<String> = Vec::with_capacity(asked.len());
    for value in asked {
        let Some(id) = value.as_str().filter(|id| is_bv_id(id)) else {
            return refuse("Invalid videoID.");
        };
        if !ids.iter().any(|seen| seen == id) {
            ids.push(id.to_string());
        }
    }
    let service = match resolve_requested_service(&state, Some("Bilibili")) {
        Ok(site) => site.name,
        Err(resp) => return resp,
    };

    // Only buckets that may hold a full-video label are read at all.
    let mut wanted: std::collections::BTreeMap<u16, Vec<String>> = Default::default();
    for id in &ids {
        let hash = crate::crypto::video_id_sha256_hex(id);
        let bucket = u16::from_str_radix(&hash[..4], 16).unwrap_or(0);
        if state.db.prefix_bitmaps.full_label_may_contain(service, bucket) {
            wanted.entry(bucket).or_default().push(id.clone());
        }
    }
    let mut labels = if wanted.is_empty() {
        HashMap::new()
    } else {
        match state
            .db
            .read_labels(move |conn, bitmaps| {
                repo::query_video_labels_of_videos(conn, &wanted, service, bitmaps)
            })
            .await
        {
            Ok(labels) => labels,
            Err(e) => {
                error!("post_video_labels_batch db error: {e}");
                return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
            }
        }
    };
    let answer: Vec<VideoLabelBatchEntry> = ids
        .into_iter()
        .map(|video_id| VideoLabelBatchEntry {
            segments: labels.remove(&video_id).unwrap_or_default(),
            video_id,
        })
        .collect();
    (
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(answer),
    )
        .into_response()
}

/// Mainline-compatible `GET /api/isUserVIP?userID=<private>` (also supports `publicUserID`).
pub async fn get_is_user_vip(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let ip_key = client_ip_key(&state, &headers, addr);
    let hashed = if let Some(priv_uid) = q.get("userID").filter(|s| !s.is_empty()) {
        let Some(pub_id) = state.cached_public_user_id_for_ip(&ip_key, priv_uid) else {
            return (StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded").into_response();
        };
        pub_id
    } else if let Some(pub_uid) = q.get("publicUserID").filter(|s| !s.is_empty()) {
        pub_uid.clone()
    } else {
        return (StatusCode::BAD_REQUEST, "userID parameter required").into_response();
    };
    let trust = state.db.current_trust();
    let h_q = hashed.clone();
    match state
        .db
        .reader
        .with_db(move |conn| db_stats::query_is_user_vip(conn, &trust, &h_q))
        .await
    {
        Ok(vip) => Json(json!({ "hashedUserID": hashed, "vip": vip })).into_response(),
        Err(e) => {
            error!("get_is_user_vip db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Mainline-compatible `GET /api/getViewsForUser?userID=<private>` (also supports `publicUserID`).
pub async fn get_views_for_user(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let ip_key = client_ip_key(&state, &headers, addr);
    let resolved_uid = if let Some(priv_uid) = q.get("userID").filter(|s| !s.is_empty()) {
        let Some(pub_id) = state.cached_public_user_id_for_ip(&ip_key, priv_uid) else {
            return (StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded").into_response();
        };
        pub_id
    } else if let Some(pub_uid) = q.get("publicUserID").filter(|s| !s.is_empty()) {
        pub_uid.clone()
    } else {
        return (StatusCode::BAD_REQUEST, "userID parameter required").into_response();
    };
    let policy = state.stats_policy();
    let door_alias = repo::bridge_namespaced_id(&state.bridge_kp.pubkey_hex(), &resolved_uid);
    match state
        .db
        .reader
        .with_db(move |conn| {
            db_stats::query_bsb_user_views_and_saved(conn, &policy, &resolved_uid, &door_alias)
        })
        .await
    {
        Ok(res) if res.has_views_row => Json(json!({ "viewCount": res.view_count })).into_response(),
        Ok(_) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            error!("get_views_for_user db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Mainline-compatible `GET /api/getSavedTimeForUser?userID=<private>` (also supports `publicUserID`).
pub async fn get_saved_time_for_user(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let ip_key = client_ip_key(&state, &headers, addr);
    let resolved_uid = if let Some(priv_uid) = q.get("userID").filter(|s| !s.is_empty()) {
        let Some(pub_id) = state.cached_public_user_id_for_ip(&ip_key, priv_uid) else {
            return (StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded").into_response();
        };
        pub_id
    } else if let Some(pub_uid) = q.get("publicUserID").filter(|s| !s.is_empty()) {
        pub_uid.clone()
    } else {
        return (StatusCode::BAD_REQUEST, "userID parameter required").into_response();
    };
    let policy = state.stats_policy();
    let door_alias = repo::bridge_namespaced_id(&state.bridge_kp.pubkey_hex(), &resolved_uid);
    match state
        .db
        .reader
        .with_db(move |conn| {
            db_stats::query_bsb_user_views_and_saved(conn, &policy, &resolved_uid, &door_alias)
        })
        .await
    {
        Ok(res) if res.has_saved_row => {
            Json(json!({ "timeSaved": res.minutes_saved })).into_response()
        }
        Ok(_) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            error!("get_saved_time_for_user db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Mainline-compatible `GET /api/userID?username=<name>&exact=true|false`.
pub async fn get_user_id(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let ip_key = client_ip_key(&state, &headers, addr);
    if !state.user_id_search_limiter.allow(&ip_key, 60) {
        state
            .metrics
            .bridge_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return (StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded").into_response();
    }
    let Some(username) = q.get("username").cloned() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let exact = q
        .get("exact")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let char_len = username.chars().count();
    if username.is_empty() || char_len > 64 || (!exact && char_len < 3) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let trust = state.db.current_trust();
    let own_bridge = state.bridge_kp.pubkey_hex();
    let reader = state.db.reader.clone();
    match state
        .run_heavy(async move {
            reader
                .with_db(move |conn| {
                    db_stats::query_user_ids_by_username_with_local(
                        conn,
                        &trust,
                        Some(&own_bridge),
                        &username,
                        exact,
                    )
                })
                .await
        })
        .await
    {
        Ok(items) if !items.is_empty() => Json(items).into_response(),
        Ok(_) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            error!("get_user_id db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Mainline-compatible `GET /api/lockReason?videoID=<vid>&categories=[...]&actionTypes=[...]`.
pub async fn get_lock_reason(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let filters = match parse_raw_segment_query(raw_query.as_deref()) {
        Ok(f) => f,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    if let Some(ref raw_svc) = filters.service {
        if let Err(resp) = resolve_requested_service(&state, Some(raw_svc)) {
            return resp;
        }
    }
    let Some(video_id) = filters.video_id.filter(|v| !v.is_empty()) else {
        return (StatusCode::BAD_REQUEST, "No videoID provided").into_response();
    };
    let site = match resolve_or_infer_video_service(
        &state,
        filters.service.as_deref(),
        Some(&headers),
        &video_id,
        filters.cid.as_deref(),
        &filters.categories,
    ) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let action_types = if filters.action_types.is_empty() {
        vec!["skip".to_string(), "mute".to_string()]
    } else {
        filters.action_types
    };
    let requested_cats_empty = filters.categories.is_empty();
    let categories: Vec<String> = filters
        .categories
        .into_iter()
        .filter(|cat| {
            action_types
                .iter()
                .any(|act| site.allows_category_action(cat, act))
        })
        .collect();
    if !requested_cats_empty && categories.is_empty() {
        return json_with_short_cache(&state, &Vec::<db_stats::BsbLockReasonItem>::new());
    }
    let trust = state.db.current_trust();
    let svc = site.name;
    match state
        .db
        .reader
        .with_db(move |conn| {
            db_stats::query_lock_reasons(conn, &trust, &video_id, &categories, &action_types, svc)
        })
        .await
    {
        Ok(items) => json_with_short_cache(&state, &items),
        Err(e) => {
            error!("get_lock_reason db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Mainline-compatible `GET /api/searchSegments?videoID=<vid>&...`.
pub async fn get_search_segments(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    const ALLOWED_FIELDS: &[&str] = &[
        "videoID",
        "category",
        "categories",
        "actionType",
        "actionTypes",
        "service",
        "page",
        "limit",
        "sortBy",
        "sortDir",
        "minVotes",
        "maxVotes",
        "minViews",
        "maxViews",
        "locked",
        "hidden",
        "ignored",
    ];

    let mut params: HashMap<String, Vec<String>> = HashMap::new();
    if let Some(raw) = raw_query.as_deref() {
        for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
            let key = k.into_owned();
            if !ALLOWED_FIELDS.contains(&key.as_str()) {
                return (StatusCode::BAD_REQUEST, "Unknown parameter provided.").into_response();
            }
            params.entry(key).or_default().push(v.into_owned());
        }
    }
    if (params.contains_key("category") && params.contains_key("categories"))
        || (params.contains_key("actionType") && params.contains_key("actionTypes"))
    {
        return (StatusCode::BAD_REQUEST, "Conflicting parameters provided.").into_response();
    }

    let filters = match parse_raw_segment_query(raw_query.as_deref()) {
        Ok(f) => f,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    if let Some(ref raw_svc) = filters.service {
        if let Err(resp) = resolve_requested_service(&state, Some(raw_svc)) {
            return resp;
        }
    }
    let Some(video_id) = filters.video_id.filter(|v| !v.is_empty()) else {
        return (StatusCode::BAD_REQUEST, "videoID not specified").into_response();
    };
    let site = match resolve_or_infer_video_service(
        &state,
        filters.service.as_deref(),
        Some(&headers),
        &video_id,
        filters.cid.as_deref(),
        &filters.categories,
    ) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    for c in &filters.categories {
        if !VALID_CATEGORIES.contains(&c.as_str()) {
            return (StatusCode::BAD_REQUEST, "Unknown category provided.").into_response();
        }
    }
    let action_types = if filters.action_types.is_empty() {
        vec!["skip".to_string()]
    } else {
        for a in &filters.action_types {
            if !VALID_ACTION_TYPES.contains(&a.as_str()) {
                return (StatusCode::BAD_REQUEST, "Unknown actionType provided.").into_response();
            }
        }
        filters.action_types
    };

    let first_param = |k: &str| params.get(k).and_then(|v| v.first()).map(|s| s.as_str());
    let page: usize = first_param("page")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let limit: usize = first_param("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| (1..=100).contains(&n))
        .unwrap_or(10);
    let sort_by = match first_param("sortBy")
        .unwrap_or("timeSubmitted")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "starttime" => db_stats::SearchSortField::StartTime,
        "endtime" => db_stats::SearchSortField::EndTime,
        "votes" => db_stats::SearchSortField::Votes,
        "views" => db_stats::SearchSortField::Views,
        _ => db_stats::SearchSortField::TimeSubmitted,
    };
    let sort_desc = first_param("sortDir")
        .map(|s| s.eq_ignore_ascii_case("desc"))
        .unwrap_or(false);
    let min_votes: i64 = first_param("minVotes")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(-3);
    let max_votes: i64 = first_param("maxVotes")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(i64::MAX);
    let min_views: u64 = first_param("minViews")
        .and_then(|s| s.parse::<i64>().ok())
        .map(|v| v.max(0) as u64)
        .unwrap_or(0);
    let max_views: u64 = first_param("maxViews")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(u64::MAX);
    let include_locked = first_param("locked").unwrap_or("") != "false";
    let include_hidden = first_param("hidden").unwrap_or("") != "false";
    let include_ignored = first_param("ignored").unwrap_or("") != "false";

    let spec = db_stats::BsbSearchSegmentsSpec {
        video_id,
        service: site.name.to_string(),
        categories: filters.categories,
        action_types,
        page,
        limit,
        sort_by,
        sort_desc,
        min_votes,
        max_votes,
        min_views,
        max_views,
        include_locked,
        include_hidden,
        include_ignored,
    };
    let policy = state.stats_policy();
    let own_bridge = state.bridge_kp.pubkey_hex();
    match state
        .db
        .reader
        .with_db(move |conn| db_stats::query_bsb_search_segments(conn, &policy, &spec, &own_bridge))
        .await
    {
        Ok(Some(res)) => Json(res).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            error!("get_search_segments db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Centralized Bilibili scraper CID replacement is intentionally disabled on decentralized nodes;
/// anchor councils perform CID migrations via signed `segment.cid_migrate` events.
pub async fn cid_replacement_unsupported() -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (
        StatusCode::NOT_IMPLEMENTED,
        headers,
        Json(json!({
            "error": "cid_replacement_unsupported",
            "message": "Centralized Bilibili CID scraping is disabled on bsb-mesh; use anchor-signed segment.cid_migrate events."
        })),
    )
        .into_response()
}

/// Read-only `GET /api/portVideo` & `/api/portVideo/{prefix}` return 404 (matching mainline empty result).
/// Older extensions ask this for every video they open, and the answer is always the same, so
/// browsers and the edge cache may keep it for five minutes.
pub async fn get_port_video_empty() -> Response {
    let keep = [(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"))];
    (StatusCode::NOT_FOUND, keep).into_response()
}

/// Cross-platform YouTube porting writes require centralized YouTube/Bilibili API scraping.
pub async fn port_video_write_unsupported() -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (
        StatusCode::NOT_IMPLEMENTED,
        headers,
        Json(json!({
            "error": "port_video_unsupported",
            "message": "Cross-platform YouTube portVideo writes require centralized upstream scraping and are not supported on bsb-mesh."
        })),
    )
        .into_response()
}

/// Companion DeArrow read probe (`GET /api/branding` & `/api/branding/{id}`) issued by clients
/// such as FreeTube and LibreTube when configured with a custom SponsorBlock server URL.
pub async fn get_branding_empty() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({}))).into_response()
}

pub async fn branding_write_unsupported() -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (
        StatusCode::NOT_IMPLEMENTED,
        headers,
        Json(json!({
            "error": "branding_unsupported",
            "message": "DeArrow branding crowdsourcing is not hosted on bsb-mesh."
        })),
    )
        .into_response()
}

/// Rate-limit key for an address: IPv4 as-is, IPv6 by its /64 (one subscriber owns a whole /64, so
/// per-address keys would give every IPv6 user an unlimited number of buckets).
pub(crate) fn rate_limit_key_for_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
    }
}

/// Coarser subnet key used for daily anti-Sybil caps (node census admission & daily skip-view
/// budgets): IPv4 `/24` and IPv6 `/48` (blocking a single `/48` allocation from spawning 65k
/// independent `/64` buckets).
pub fn census_subnet_key_for_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => {
                let o = v4.octets();
                format!("{}.{}.{}.0/24", o[0], o[1], o[2])
            }
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
            }
        },
    }
}

/// Derive a coarse `/24` / `/48` subnet key from either a raw IP string or a `/64` key produced
/// by [`rate_limit_key_for_ip`].
pub(crate) fn subnet_key_for_rate_limit_key(ip_key: &str) -> String {
    if let Ok(ip) = ip_key.parse::<IpAddr>() {
        return census_subnet_key_for_ip(ip);
    }
    if let Some(prefix) = ip_key.strip_suffix("::/64") {
        let mut parts = prefix.split(':');
        if let (Some(a), Some(b), Some(c)) = (parts.next(), parts.next(), parts.next()) {
            return format!("{a}:{b}:{c}::/48");
        }
    }
    ip_key.to_string()
}

/// Registrable-domain bucket (`dom:<etld+1>`) for verified domain-hostname outbound `Public`
/// census probes so unrelated honest nodes behind shared Cloudflare/CDN egress IPs do not collide
/// on a single proxy IP. Returns `None` for IP literals or single-label hosts (`localhost`).
pub fn registrable_domain_bucket_for_url(norm_url: &str) -> Option<String> {
    let parsed = url::Url::parse(norm_url).ok()?;
    let url::Host::Domain(domain) = parsed.host()? else {
        return None;
    };
    let lower = domain.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }
    let last2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let is_two_part_tld = matches!(
        last2.as_str(),
        "co.uk"
            | "org.uk"
            | "ac.uk"
            | "com.cn"
            | "net.cn"
            | "org.cn"
            | "gov.cn"
            | "edu.cn"
            | "co.jp"
            | "ne.jp"
            | "or.jp"
            | "ac.jp"
            | "com.au"
            | "net.au"
            | "org.au"
            | "com.tw"
            | "org.tw"
            | "com.hk"
            | "com.br"
            | "com.sg"
            | "co.kr"
            | "co.nz"
            | "co.in"
    );
    let take_n = if is_two_part_tld && labels.len() >= 3 {
        3
    } else {
        2
    };
    let start = labels.len() - take_n;
    Some(format!("dom:{}", labels[start..].join(".")))
}

/// Client address used for rate limiting.
///
/// Forwarding headers are honoured only when the direct TCP peer is listed in
/// `node.trusted_proxies`. If `node.client_ip_header` names a header (e.g. `cf-connecting-ip`), that
/// header is used. Otherwise `X-Forwarded-For` is read from the RIGHT, skipping our own proxies:
/// every proxy appends the address it saw, so only the right-most entries are trustworthy, while
/// the left-most entry is whatever the client chose to send.
pub fn resolve_client_ip(state: &AppState, headers: &HeaderMap, addr: SocketAddr) -> IpAddr {
    let proxies = &state.config.node.trusted_proxies;
    let mut ip = addr.ip();
    if ip_matches_trusted_proxies(ip, proxies) {
        let custom = state.config.node.client_ip_header.trim().to_ascii_lowercase();
        if !custom.is_empty() {
            if let Some(parsed) = headers
                .get(custom.as_str())
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<IpAddr>().ok())
            {
                ip = parsed;
            }
        } else {
            let mut chain: Vec<IpAddr> = Vec::new();
            for value in headers.get_all("x-forwarded-for") {
                let Ok(text) = value.to_str() else {
                    chain.clear();
                    continue;
                };
                for part in text.split(',') {
                    match part.trim().parse::<IpAddr>() {
                        Ok(hop) => chain.push(hop),
                        // An unreadable hop makes everything to its left unverifiable.
                        Err(_) => chain.clear(),
                    }
                }
            }
            for hop in chain.into_iter().rev() {
                ip = hop;
                if !ip_matches_trusted_proxies(hop, proxies) {
                    break;
                }
            }
        }
    }
    ip
}

pub fn client_ip_key(state: &AppState, headers: &HeaderMap, addr: SocketAddr) -> String {
    rate_limit_key_for_ip(resolve_client_ip(state, headers, addr))
}

/// Mitigate Drive-by Localhost CSRF on legacy `/api/*` write endpoints while remaining compatible
/// with 3rd-party native/hybrid clients that follow upstream SponsorBlock & BilibiliSponsorBlock
/// guidelines (`Origin: <AppName>` or `Origin: <AppRepoUrl>`, e.g. `PiliPlus`, `BiliSB`, `BiliPai`,
/// `MPV`, Electron/Tauri/Capacitor shells):
/// - Requests without `Origin` (curl, CLI, peers, native apps) are allowed.
/// - Browser cross-site requests (`Sec-Fetch-Site: cross-site` or standard `http(s)://host[:port]`
///   web origins) must originate from an enabled site's HTTPS domain, browser extensions,
///   loopback (`localhost` / `127.0.0.1` / `[::1]`), or `node.allowed_origins`.
/// - Non-browser native client identifiers (scheme-less `Origin: PiliPlus`, non-root app repo URLs
///   like `Origin: https://github.com/jay3-yy/BiliPai` — RFC 6454 browser origins never carry a
///   path — and desktop/mobile hybrid app schemes `file://`, `app://`, `tauri://`, `capacitor://`)
///   are permitted when `Sec-Fetch-Site` is not `cross-site`.
pub fn check_write_origin(state: &AppState, headers: &HeaderMap) -> bool {
    let is_browser_cross_site = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("cross-site"));

    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return !is_browser_cross_site;
    };
    let o = origin.trim().to_ascii_lowercase();
    if o.is_empty() || o == "null" {
        return !is_browser_cross_site;
    }

    if state
        .config
        .node
        .allowed_origins
        .iter()
        .any(|allowed| o == allowed.trim().trim_end_matches('/').to_ascii_lowercase())
    {
        return true;
    }

    // Scheme-less native client identifier (e.g. `Origin: PiliPlus`, `Origin: BiliSB`,
    // `Origin: mpv-script/sponsorblock_minimal` per upstream SponsorBlock / BSB API docs).
    if !o.contains("://") {
        return !is_browser_cross_site
            && o.len() <= 128
            && o.bytes().all(|b| b.is_ascii_graphic());
    }

    if let Ok(u) = url::Url::parse(&o) {
        let host = u.host_str().unwrap_or("");
        let allowed = match u.scheme() {
            "moz-extension"
            | "chrome-extension"
            | "safari-web-extension"
            | "safari-extension" => true,
            "file" | "app" | "tauri" | "capacitor" | "ionic" | "electron" => {
                !is_browser_cross_site
            }
            "https"
                if state.effective_enabled_services().iter().any(|svc| {
                    crate::sites::lookup_site_exact(svc)
                        .is_some_and(|site| crate::sites::host_matches_site_origin(host, site))
                }) =>
            {
                true
            }
            "http" | "https" if matches!(host, "localhost" | "127.0.0.1" | "[::1]") => true,
            "http" | "https"
                if !is_browser_cross_site && host == "tauri.localhost" =>
            {
                true
            }
            // RFC 6454 / WHATWG Fetch browser `Origin` serialization is strictly
            // `scheme://host[:port]` (empty path -> `u.path() == "/"` and no query/fragment).
            // Native apps following SponsorBlock's 3rd-party docs often set `Origin` to their
            // project repository URL (e.g. `https://github.com/jay3-yy/BiliPai`).
            "http" | "https"
                if !is_browser_cross_site
                    && u.path() != "/"
                    && !u.path().trim_matches('/').is_empty() =>
            {
                true
            }
            _ => false,
        };
        if allowed {
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_clients_are_keyed_by_their_slash_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(rate_limit_key_for_ip(a), rate_limit_key_for_ip(b));
        assert_ne!(rate_limit_key_for_ip(a), rate_limit_key_for_ip(other));
        let mapped: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
        assert_eq!(rate_limit_key_for_ip(mapped), "203.0.113.9");
    }

    #[test]
    fn category_action_pairs_follow_mainline() {
        assert!(action_allowed_for_category("sponsor", "full"));
        assert!(!action_allowed_for_category("intro", "full"));
        assert!(action_allowed_for_category("aigc_video", "full"));
        assert!(!action_allowed_for_category("aigc_video", "skip"));
        assert!(action_allowed_for_category("poi_highlight", "poi"));
        assert!(!action_allowed_for_category("music_offtopic", "mute"));
        assert!(!action_allowed_for_category("hook", "skip"));
        let yt = crate::sites::lookup_site_exact("YouTube").unwrap();
        assert!(yt.allows_category_action("hook", "skip"));
        assert!(yt.allows_category_action("hook", "mute"));
        assert!(!yt.allows_category_action("aigc_video", "full"));
        assert_eq!(normalize_bridge_service(Some("youtube")), Some("YouTube"));
        assert_eq!(normalize_bridge_service(Some("bilibili")), Some("Bilibili"));
        assert_eq!(normalize_bridge_service(Some("anything else")), None);
    }
}
