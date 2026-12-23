//! Native decentralized client endpoint layer (`/mesh/v1/*`).
//!
//! Physically separates native `bsb-mesh-extension` traffic from:
//! - `/api/*`: legacy SponsorBlock / BilibiliSponsorBlock compatibility shims & header inference
//! - `/fed/v1/*`: peer-to-peer federation gossip, prefix-split reconciliation & consensus sync
//!
//! Every site-scoped read route puts `{service}` explicitly in the URL path so responses are 100%
//! deterministic from the URL alone (`Cache-Control: public`), sharing the in-process
//! `segment_cache` and 8 KB `prefix_bitmaps` with zero extra memory overhead.

use crate::api::bsb::{
    canonical_filter_key, check_write_origin, client_accepts_gzip, client_ip_key,
    if_none_match_matches, is_plain_id, json_with_short_cache, parse_raw_segment_query,
    resolve_requested_service, HashVideoGroup,
};
use crate::crypto::{parse_hex_32, sha256_hex};
use crate::db::{repo, stats as db_stats};
use crate::logging::AuditReason;
use crate::state::{AppState, CachedSegmentResponse};
use axum::{
    extract::{ConnectInfo, Path, Query, RawQuery, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use tracing::error;

#[derive(Debug, Serialize)]
pub struct MeshSiteCapabilityDto {
    pub name: &'static str,
    pub hosted: bool,
    pub genesis_ready: bool,
    pub uses_cid: bool,
    pub categories: &'static [&'static str],
    pub action_types: &'static [&'static str],
}

#[derive(Debug, Serialize)]
pub struct MeshPowSnapshotDto {
    pub submit_pow_bits: u32,
    pub vote_pow_bits: u32,
    pub effective_submit_pow_bits: u32,
    pub effective_vote_pow_bits: u32,
    pub profile_pow_bits: u32,
    pub statement_pow_bits: u32,
    pub adaptive_pow_active: bool,
}

#[derive(Debug, Serialize)]
pub struct MeshCapabilitiesDto {
    pub max_events_per_batch: usize,
    pub max_profiles_per_batch: usize,
    pub max_body_bytes: usize,
    pub sites: Vec<MeshSiteCapabilityDto>,
}

#[derive(Debug, Serialize)]
pub struct MeshPeersBriefDto {
    pub total: usize,
    pub healthy: usize,
    pub degraded: usize,
    pub quarantined: usize,
    pub healthy_urls: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct MeshNetworkSnapshotResponse {
    pub protocol: &'static str,
    pub version: &'static str,
    pub network_id: String,
    pub genesis_hash: String,
    pub node_pubkey: String,
    pub node_name: String,
    pub bridge_pubkey: String,
    pub public_url: String,
    /// Where clients are sent to reach this node (`GET /mesh/v1/nodes` lists the others).
    pub service_url: String,
    pub established: bool,
    /// The rule set this program starts from, the one in force on the network, the newest one
    /// this program can follow, and whether it can follow the one in force.
    pub rules_version: u32,
    pub active_rules_version: u32,
    pub max_supported_rules_version: u32,
    pub rules_supported: bool,
    pub supported_services: Vec<String>,
    pub enabled_services: Vec<String>,
    pub pow: MeshPowSnapshotDto,
    pub capabilities: MeshCapabilitiesDto,
    pub anchors: Vec<String>,
    pub peers: MeshPeersBriefDto,
    pub recent_lookups: crate::state::RecentLookups,
}

/// `GET /mesh/v1/network`: O(1) zero-DB-I/O topology, capability & dynamic PoW difficulty snapshot
/// for native clients (eliminates a separate `/api/capabilities` probe).
pub async fn get_mesh_network(State(state): State<AppState>) -> Response {
    let trust = state.db.current_trust();
    let surge = state
        .surge_monitor
        .is_currently_surging(state.config.pow.adaptive_surge_per_sec);
    let uplift = |bits: u32| if bits > 0 && surge { bits + 4 } else { bits };
    let base_submit = state.db.network.submit_pow_bits;
    let base_vote = state.db.network.vote_pow_bits;

    let enabled_services = state.effective_enabled_services();
    let sites = crate::sites::BUILTIN_SITES
        .iter()
        .map(|s| MeshSiteCapabilityDto {
            name: s.name,
            hosted: state.is_service_enabled(s.name),
            genesis_ready: state.db.is_service_genesis_ready(s.name),
            uses_cid: s.uses_cid,
            categories: s.categories,
            action_types: s.action_types,
        })
        .collect();

    let now_ms = state.now_ms();
    let all_peers = state.peers.list_all();
    let mut healthy = 0usize;
    let mut degraded = 0usize;
    let mut quarantined = 0usize;
    for p in &all_peers {
        match p.health_state(now_ms) {
            "healthy" => healthy += 1,
            "degraded" => degraded += 1,
            "quarantined" => quarantined += 1,
            _ => {}
        }
    }
    let anchors: Vec<String> = trust.anchors.iter().cloned().collect();

    let resp_body = MeshNetworkSnapshotResponse {
        protocol: "bsb-mesh/v1",
        version: env!("CARGO_PKG_VERSION"),
        network_id: state.db.network.network_id.clone(),
        genesis_hash: state.db.genesis_hash.as_ref().clone(),
        node_pubkey: state.node_kp.pubkey_hex(),
        node_name: state.config.node.name.trim().to_string(),
        bridge_pubkey: state.bridge_kp.pubkey_hex(),
        public_url: state.config.node.public_url.clone(),
        service_url: state.config.node.effective_service_url(),
        established: trust.council.established,
        rules_version: crate::network::RULES_VERSION,
        active_rules_version: trust.active_rules_version,
        max_supported_rules_version: crate::network::MAX_SUPPORTED_RULES_VERSION,
        rules_supported: state.db.is_rules_version_supported(),
        supported_services: crate::sites::supported_service_names(),
        enabled_services,
        pow: MeshPowSnapshotDto {
            submit_pow_bits: base_submit,
            vote_pow_bits: base_vote,
            effective_submit_pow_bits: uplift(base_submit),
            effective_vote_pow_bits: uplift(base_vote),
            profile_pow_bits: state.profile_pow_bits(),
            statement_pow_bits: state.statement_pow_bits(),
            adaptive_pow_active: surge,
        },
        capabilities: MeshCapabilitiesDto {
            max_events_per_batch: 25,
            max_profiles_per_batch: 50,
            max_body_bytes: 512 * 1024,
            sites,
        },
        anchors,
        peers: MeshPeersBriefDto {
            total: all_peers.len(),
            healthy,
            degraded,
            quarantined,
            healthy_urls: state.peers.healthy_urls(16),
        },
        recent_lookups: state.traffic.recent_lookups(now_ms),
    };

    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::OK, headers, Json(resp_body)).into_response()
}

fn validate_hex_prefix(raw: &str) -> Result<String, Response> {
    let prefix = raw.to_ascii_lowercase();
    if prefix.len() < 4
        || prefix.len() > 32
        || !prefix.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "Hash prefix must be 4..=32 lowercase hex characters.",
        )
            .into_response());
    }
    Ok(prefix)
}

fn serve_native_cached_segments(
    state: &AppState,
    req_headers: &HeaderMap,
    entry: CachedSegmentResponse,
) -> Response {
    let cc = format!(
        "public, max-age={}, stale-while-revalidate={}",
        state.config.bsb_api.cache_max_age_secs, state.config.bsb_api.stale_while_revalidate_secs
    );
    let mut headers = HeaderMap::new();
    headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    if let Ok(v) = HeaderValue::from_str(&cc) {
        headers.insert(header::CACHE_CONTROL, v);
    }
    if entry.is_empty {
        let empty_etag = format!("\"{}\"", &sha256_hex(b"[]")[..16]);
        if let Ok(v) = HeaderValue::from_str(&empty_etag) {
            headers.insert(header::ETAG, v);
        }
        if if_none_match_matches(req_headers, &empty_etag) {
            return (StatusCode::NOT_MODIFIED, headers).into_response();
        }
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        return (StatusCode::OK, headers, "[]").into_response();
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

/// `GET /mesh/v1/segments/{service}/{prefix}`: strict single-site hash-prefix segment lookup.
/// Shares `segment_cache` entries (`h:{service}:{prefix}:{cats}:{acts}`) with `/api/skipSegments/{prefix}`
/// and short-circuits `actionType=full` queries via the 8 KB `full_label` bitmap.
pub async fn get_mesh_segments(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((raw_service, raw_prefix)): Path<(String, String)>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let site = match resolve_requested_service(&state, Some(&raw_service)) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let prefix = match validate_hex_prefix(&raw_prefix) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let filters = match parse_raw_segment_query(raw_query.as_deref()) {
        Ok(f) => f,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };

    let prefix4_u16 = u16::from_str_radix(&prefix[..4], 16).unwrap_or(0);
    let use_cache = state.segment_cache.is_enabled();
    let (cache_key, cur_epoch) = if use_cache {
        let ep = state.db.segment_epochs.version_for(prefix4_u16);
        let key = format!(
            "h:{}:{}:{}:{}",
            site.name,
            prefix,
            canonical_filter_key(&filters.categories),
            canonical_filter_key(&filters.action_types)
        );
        if let Some(hit) = state.segment_cache.get(&key, ep) {
            return serve_native_cached_segments(&state, &headers, hit);
        }
        (Some(key), ep)
    } else {
        (None, (0, 0))
    };

    if filters.action_types.len() == 1
        && filters.action_types[0] == "full"
        && !state
            .db
            .prefix_bitmaps
            .full_label_may_contain(site.name, prefix4_u16)
    {
        let empty = CachedSegmentResponse::empty(cur_epoch);
        if let Some(key) = cache_key {
            if state.db.segment_epochs.version_for(prefix4_u16) == cur_epoch {
                state.segment_cache.insert(key, empty.clone());
            }
        }
        return serve_native_cached_segments(&state, &headers, empty);
    }

    let svc = site.name;
    let p_clone = prefix.clone();
    let cats = filters.categories;
    let acts = filters.action_types;
    match state
        .db
        .read_by_prefix(&[svc], prefix.len(), move |conn| {
            repo::query_by_hash_prefix(conn, &p_clone, &cats, &acts, svc)
        })
        .await
    {
        Ok(groups) => {
            if groups.is_empty() {
                let empty = CachedSegmentResponse::empty(cur_epoch);
                if let Some(key) = cache_key {
                    if state.db.segment_epochs.version_for(prefix4_u16) == cur_epoch {
                        state.segment_cache.insert(key, empty.clone());
                    }
                }
                return serve_native_cached_segments(&state, &headers, empty);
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
                serve_native_cached_segments(&state, &headers, entry)
            } else {
                json_with_short_cache(&state, &payload)
            }
        }
        Err(e) => {
            error!("get_mesh_segments db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// `GET /mesh/v1/locks/{service}/{prefix}`: strict single-site hash-prefix locked categories lookup
/// backed by the 8 KB `genesis_lock` bitmap.
pub async fn get_mesh_locks(
    State(state): State<AppState>,
    Path((raw_service, raw_prefix)): Path<(String, String)>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let site = match resolve_requested_service(&state, Some(&raw_service)) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let prefix = match validate_hex_prefix(&raw_prefix) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let filters = match parse_raw_segment_query(raw_query.as_deref()) {
        Ok(f) => f,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };

    let prefix4_u16 = u16::from_str_radix(&prefix[..4], 16).unwrap_or(0);
    let trust = state.db.current_trust();
    if !state
        .db
        .prefix_bitmaps
        .genesis_lock_may_contain(site.name, prefix4_u16)
    {
        let items =
            db_stats::query_runtime_only_lock_categories_by_hash(&trust, &prefix, site.name);
        return json_with_short_cache(&state, &items);
    }

    let action_types = if filters.action_types.is_empty() {
        vec!["skip".to_string(), "mute".to_string()]
    } else {
        filters.action_types
    };
    let svc = site.name;
    match state
        .db
        .quick_read(move |conn| {
            db_stats::query_lock_categories_by_hash(conn, &trust, &prefix, &action_types, svc)
        })
        .await
    {
        Ok(items) => json_with_short_cache(&state, &items),
        Err(e) => {
            error!("get_mesh_locks db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// `GET /mesh/v1/lock-reasons/{service}/{video_id}`: strict single-site on-demand lock reason query.
pub async fn get_mesh_lock_reasons(
    State(state): State<AppState>,
    Path((raw_service, video_id)): Path<(String, String)>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let site = match resolve_requested_service(&state, Some(&raw_service)) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let video_id = video_id.trim().to_string();
    if !site.is_valid_video_id(&video_id) {
        return (StatusCode::BAD_REQUEST, "invalid videoID for requested service").into_response();
    }
    let filters = match parse_raw_segment_query(raw_query.as_deref()) {
        Ok(f) => f,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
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
            error!("get_mesh_lock_reasons db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Serialize)]
pub struct MeshUserStatsResponse {
    pub key_id: String,
    pub display_name: String,
    pub segment_count: u64,
    pub ignored_segment_count: u64,
    pub view_count: u64,
    pub ignored_view_count: u64,
    pub minutes_saved: f64,
    pub reputation: f64,
    pub is_anchor: bool,
    pub trusted: bool,
    pub banned: bool,
    /// What the key says about itself, and whether its owner switched it off.
    #[serde(flatten)]
    pub introduction: crate::db::statements::Introduction,
    pub last_segment_id: Option<String>,
}

/// `GET /mesh/v1/users/{key_id}`: native 64-hex hybrid `key_id` contribution statistics.
/// Never accepts private legacy `userID` strings (zero 5,000-round hash DoS surface and zero PII).
pub async fn get_mesh_user(
    State(state): State<AppState>,
    Path(raw_key_id): Path<String>,
) -> Response {
    let key_id = raw_key_id.trim().to_ascii_lowercase();
    if parse_hex_32(&key_id).is_err() {
        return (
            StatusCode::BAD_REQUEST,
            "key_id must be a 64-character lowercase hex hybrid public key ID",
        )
            .into_response();
    }

    let policy = state.stats_policy();
    let is_anchor = policy.trust.is_anchor(&key_id);
    let trusted = policy.trust.is_trusted(&key_id);
    let kid_q = key_id.clone();
    match state
        .db
        .reader
        .with_db(move |conn| {
            let intro = crate::db::statements::introduction_of(conn, &policy.trust, &kid_q)?;
            Ok((db_stats::query_bsb_user_info(conn, &policy, &kid_q, &kid_q)?, intro))
        })
        .await
    {
        Ok((info, introduction)) => {
            let body = MeshUserStatsResponse {
                key_id,
                display_name: info.user_name,
                segment_count: info.segment_count,
                ignored_segment_count: info.ignored_segment_count,
                view_count: info.view_count,
                ignored_view_count: info.ignored_view_count,
                minutes_saved: info.minutes_saved,
                reputation: info.reputation,
                is_anchor,
                trusted,
                banned: info.banned,
                introduction,
                last_segment_id: info.last_segment_id,
            };
            let mut headers = HeaderMap::new();
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            (StatusCode::OK, headers, Json(body)).into_response()
        }
        Err(e) => {
            error!("get_mesh_user db error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct MeshViewBody {
    #[serde(alias = "UUID")]
    uuid: Option<String>,
}

/// `POST /mesh/v1/views`: native anonymous skip count report.
pub async fn post_mesh_views(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body_bytes: axum::body::Bytes,
) -> Response {
    if !state.db.is_rules_version_supported() {
        let mut resp = (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "60")],
            "node software outdated for active network rules_version; upgrade bsb-mesh",
        )
            .into_response();
        resp.extensions_mut()
            .insert(AuditReason("rules_version_outdated"));
        return resp;
    }
    if !check_write_origin(&state, &headers) {
        return (StatusCode::FORBIDDEN, "cross-origin write forbidden").into_response();
    }

    let mut form_uuid: Option<String> = None;
    let body: MeshViewBody = if body_bytes.is_empty() {
        MeshViewBody::default()
    } else if let Ok(b) = serde_json::from_slice::<MeshViewBody>(&body_bytes) {
        b
    } else {
        for (k, v) in url::form_urlencoded::parse(&body_bytes) {
            if (k == "uuid" || k == "UUID") && !v.is_empty() {
                form_uuid = Some(v.into_owned());
                break;
            }
        }
        MeshViewBody::default()
    };

    let uuid = body
        .uuid
        .or_else(|| q.get("uuid").or_else(|| q.get("UUID")).cloned())
        .or(form_uuid)
        .unwrap_or_default();
    let uuid = uuid.trim();
    if uuid.is_empty() || !is_plain_id(uuid, 128) {
        return (StatusCode::BAD_REQUEST, "valid uuid is required").into_response();
    }

    let ip_key = client_ip_key(&state, &headers, addr);
    let recorded = state.record_view(&ip_key, uuid);
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (
        StatusCode::OK,
        resp_headers,
        Json(json!({ "ok": true, "recorded": recorded })),
    )
        .into_response()
}
