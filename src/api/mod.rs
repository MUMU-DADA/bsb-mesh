pub mod bsb;
pub mod fed;
pub mod mesh;
pub mod statements;
pub mod stats;
pub mod telemetry;

use crate::state::AppState;
use axum::{
    extract::{Request, State},
    http::{HeaderName, HeaderValue, StatusCode, Uri},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use tower_http::{
    compression::CompressionLayer,
    cors::{Any, CorsLayer},
    limit::RequestBodyLimitLayer,
};

/// Legacy SponsorBlock / BilibiliSponsorBlock `/api/*` endpoint roots eligible for URL path
/// normalization (collapsing `//`, duplicate `/api/api`, trailing `/`, or missing `/api` prefix
/// from 3rd-party clients whose server-address setting expects `/api` to be pre-appended).
///
/// Strictly excludes `/api/node/*` (authenticated local automation) and `/fed/v1/*` (native mesh
/// wire protocol) so legacy client compatibility shims remain 100% isolated at the `/api/*` edge.
const LEGACY_BSB_ENDPOINTS: &[&str] = &[
    "skipSegments",
    "viewedVideoSponsorTime",
    "voteOnSponsorTime",
    "userInfo",
    "getUserInfo",
    "userStats",
    "isUserVIP",
    "getViewsForUser",
    "getSavedTimeForUser",
    "userID",
    "segmentID",
    "chapterNames",
    "segmentInfo",
    "searchSegments",
    "videoLabels",
    "lockCategories",
    "lockReason",
    "getUsername",
    "setUsername",
    "getTotalStats",
    "getDaysSavedFormatted",
    "status",
    "ready",
    "capabilities",
    "ota",
    "cidReplacement",
    "portVideo",
    "votePort",
    "updatePortedSegments",
    "branding",
];

pub fn normalize_legacy_api_path(orig_path: &str) -> Option<String> {
    if orig_path.is_empty() || orig_path.len() > 512 || !orig_path.starts_with('/') {
        return None;
    }
    let mut collapsed = String::with_capacity(orig_path.len() + 4);
    let mut prev_slash = false;
    for ch in orig_path.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
                prev_slash = true;
            }
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    while collapsed.len() > 1 && collapsed.ends_with('/') {
        collapsed.pop();
    }
    while collapsed == "/api/api" || collapsed.starts_with("/api/api/") {
        collapsed.drain(..4);
    }

    if let Some(after_api) = collapsed.strip_prefix("/api/") {
        let first_seg = after_api.split('/').next().unwrap_or("");
        if !LEGACY_BSB_ENDPOINTS.contains(&first_seg) {
            return None;
        }
    } else if let Some(after_root) = collapsed.strip_prefix('/') {
        let first_seg = after_root.split('/').next().unwrap_or("");
        if LEGACY_BSB_ENDPOINTS.contains(&first_seg) {
            collapsed.insert_str(0, "/api");
        } else {
            return None;
        }
    } else {
        return None;
    }

    if collapsed != orig_path {
        Some(collapsed)
    } else {
        None
    }
}

fn rebuild_uri_with_path(orig: &Uri, new_path: &str) -> Result<Uri, axum::http::uri::InvalidUri> {
    match orig.query() {
        Some(q) if !q.is_empty() => format!("{new_path}?{q}").parse(),
        _ => new_path.parse(),
    }
}

/// On every answer of a node: the version of its program (`0.1.7`).
pub const NODE_VERSION_HEADER: HeaderName = HeaderName::from_static("x-bsb-mesh-version");
/// On every answer of a node: the rule set in force on the network, as this node sees it (`9`).
pub const RULES_IN_FORCE_HEADER: HeaderName = HeaderName::from_static("x-bsb-mesh-rules");
/// On every answer of a node: the newest rule set its program can follow (`9`). A node whose
/// number here is below the rule set in force refuses writes until it is updated.
pub const RULES_SUPPORTED_HEADER: HeaderName = HeaderName::from_static("x-bsb-mesh-rules-max");

/// On every answer of a node: how long it took there (`track_local_http_traffic`).
pub const SERVER_TIMING_HEADER: HeaderName = HeaderName::from_static("server-timing");
/// An edge cache writes it on what it hands out; `Age` is the general word for it. An answer that was
/// kept carries the `Server-Timing` of the moment it was made, so scripts may look at both.
const EDGE_CACHE_STATUS_HEADER: HeaderName = HeaderName::from_static("cf-cache-status");

/// Puts the first three headers above on an answer, whatever it is: data, an error, the old
/// interface, the node's own pages. One place to look, for a client and for whoever runs
/// nodes (`curl -sI https://<node>/api/ready`), without knowing which interface says what.
///
/// An answer that an edge cache hands out carries the headers of the moment the node made it;
/// with the lifetimes this node sets for its answers that is about a minute at most.
async fn name_the_node(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        NODE_VERSION_HEADER,
        HeaderValue::from_static(env!("CARGO_PKG_VERSION")),
    );
    headers.insert(
        RULES_IN_FORCE_HEADER,
        HeaderValue::from(state.db.active_rules_version()),
    );
    headers.insert(
        RULES_SUPPORTED_HEADER,
        HeaderValue::from(crate::network::MAX_SUPPORTED_RULES_VERSION),
    );
    resp
}

pub fn build_router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any)
        // (A script of another site sees only a few response headers unless they are named.)
        .expose_headers([
            axum::http::header::RETRY_AFTER,
            NODE_VERSION_HEADER,
            RULES_IN_FORCE_HEADER,
            RULES_SUPPORTED_HEADER,
            SERVER_TIMING_HEADER,
            axum::http::header::AGE,
            EDGE_CACHE_STATUS_HEADER,
        ])
        // The browser may keep its answer to the question it asks before a cross-site request
        // (JSON posts, votes): without this, Chromium 155 asked again every 5 s. The answer is
        // the same for every origin; two hours still lets a later change of it arrive soon.
        .max_age(std::time::Duration::from_secs(2 * 60 * 60));

    // What depends on the anchor list is not served by a node that does not know the list yet.
    let needs_the_list = Router::new()
        .route("/api/getTotalStats", get(bsb::get_total_stats))
        .route("/api/getDaysSavedFormatted", get(bsb::get_days_saved_formatted))
        .route("/api/userInfo", get(bsb::get_user_info))
        .route("/api/getUserInfo", get(bsb::get_user_info))
        .route("/api/userStats", get(bsb::get_user_stats))
        .route("/api/isUserVIP", get(bsb::get_is_user_vip))
        .route("/api/getViewsForUser", get(bsb::get_views_for_user))
        .route("/api/getSavedTimeForUser", get(bsb::get_saved_time_for_user))
        .route("/api/userID", get(bsb::get_user_id))
        .route("/api/segmentID", get(bsb::get_segment_id))
        .route("/api/chapterNames", get(bsb::get_chapter_names))
        .route("/api/segmentInfo", get(bsb::get_segment_info))
        .route("/api/searchSegments", get(bsb::get_search_segments))
        .route("/api/videoLabels", get(bsb::get_video_labels))
        .route("/api/videoLabels/{prefix}", get(bsb::get_video_labels_by_hash))
        .route(
            "/api/videoLabels/batch",
            post(bsb::post_video_labels_batch).layer(axum::extract::DefaultBodyLimit::max(
                bsb::VIDEO_LABEL_BATCH_MAX_BODY,
            )),
        )
        .route("/api/overview", get(stats::get_overview))
        .route("/api/leaderboard", get(stats::get_leaderboard))
        .route("/api/getTopUsers", get(stats::get_top_users))
        .route("/api/getTopCategoryUsers", get(stats::get_top_category_users))
        .route("/api/communityStats", get(stats::get_community_stats))
        .route("/api/contributionStats", get(stats::get_contribution_stats))
        .route("/api/nodeStats", get(stats::get_node_stats))
        .route("/api/nodeContribution", get(stats::get_node_contribution))
        .route(
            "/api/skipSegments",
            get(bsb::get_skip_segments).post(bsb::post_skip_segments),
        )
        .route("/api/skipSegments/{prefix}", get(bsb::get_skip_segments_by_hash))
        .route(
            "/api/voteOnSponsorTime",
            get(bsb::post_vote_on_sponsor_time).post(bsb::post_vote_on_sponsor_time),
        )
        .route("/api/lockCategories", get(bsb::get_lock_categories))
        .route("/api/lockCategories/{prefix}", get(bsb::get_lock_categories_by_hash))
        .route("/api/lockReason", get(bsb::get_lock_reason))
        // Native decentralized client data reads (/mesh/v1/*) — strict path-scoped site isolation
        .route(
            "/mesh/v1/segments/{service}/{prefix}",
            get(mesh::get_mesh_segments),
        )
        .route(
            "/mesh/v1/locks/{service}/{prefix}",
            get(mesh::get_mesh_locks),
        )
        .route(
            "/mesh/v1/lock-reasons/{service}/{video_id}",
            get(mesh::get_mesh_lock_reasons),
        )
        .route("/mesh/v1/users/{key_id}", get(mesh::get_mesh_user))
        .route_layer(axum::middleware::from_fn_with_state(state.clone(), bsb::refuse_until_established));

    // Local/automated node write endpoints: mounted OUTSIDE CorsLayer so browsers cannot trigger
    // CORS preflights or cross-origin credentialed/non-credentialed requests; handlers also reject
    // any Origin / cross-site Sec-Fetch-Site header and always require constant-time Bearer token.
    let local_node_needs_list = Router::new()
        .route("/api/node/submitSegments", post(bsb::post_node_submit_segments))
        .route("/api/node/vote", post(bsb::post_node_vote))
        .route_layer(axum::middleware::from_fn_with_state(state.clone(), bsb::refuse_until_established));
    let local_node_router = Router::new()
        .merge(local_node_needs_list)
        .route("/api/node/profile", post(bsb::post_node_profile))
        .route("/api/node/statement", post(statements::post_node_statement))
        .route("/api/node/settle", post(crate::settlement::post_node_settle))
        .route("/api/node/risk", get(crate::moderation::get_node_risk))
        .route("/api/node/suspicious", get(crate::moderation::get_node_suspicious))
        .route("/api/node/ban-list", post(crate::moderation::post_node_ban_list))
        .route("/api/node/cosign", post(crate::moderation::post_node_cosign))
        .route("/api/node/sources", get(crate::moderation::get_node_sources))
        .route("/api/node/list-impact", post(crate::moderation::post_node_list_impact))
        .with_state(state.clone());

    let traffic_state = state.clone();
    let naming_state = state.clone();
    let public_router = Router::new()
        .merge(needs_the_list)
        // Built-in live decentralized network & BSB statistics console + Prometheus metrics
        .route("/", get(telemetry::get_dashboard))
        .route("/dashboard", get(telemetry::get_dashboard))
        .route("/avatar", get(telemetry::get_avatar_maker))
        .route("/stats", get(telemetry::get_dashboard))
        .route("/stats/", get(telemetry::get_dashboard))
        .route("/stats/overview", get(telemetry::get_dashboard))
        .route("/stats/overview/", get(telemetry::get_dashboard))
        .route("/stats/nodes", get(telemetry::get_dashboard))
        .route("/stats/nodes/", get(telemetry::get_dashboard))
        .route("/nodes", get(telemetry::get_dashboard))
        .route("/nodes/", get(telemetry::get_dashboard))
        .route("/council", get(telemetry::get_dashboard))
        .route("/council/", get(telemetry::get_dashboard))
        .route("/monitor", get(telemetry::get_dashboard))
        .route("/monitor/", get(telemetry::get_dashboard))
        // Where to get a client of the network (`[clients]`, `src/clients.rs`).
        .route("/install", get(telemetry::get_dashboard))
        .route("/install/", get(telemetry::get_dashboard))
        .route("/api/clients", get(telemetry::get_clients))
        .route("/metrics", get(telemetry::get_prometheus_metrics))
        // What a client may ask, described (OpenAPI 3.1; `src/api/openapi.json`), and the page that
        // is drawn from it.
        .route("/openapi.json", get(telemetry::get_openapi))
        .route("/docs", get(telemetry::get_docs))
        .route("/docs/", get(telemetry::get_docs))
        // Drop-in BilibiliSponsorBlock compatible REST API (/api/*)
        .route("/api/ready", get(bsb::get_ready))
        .route("/api/status", get(bsb::get_status))
        .route("/api/status/{value}", get(bsb::get_status_value))
        .route("/api/capabilities", get(bsb::get_capabilities))
        .route("/api/ota", get(bsb::get_ota))
        .route(
            "/api/cidReplacement",
            get(bsb::cid_replacement_unsupported).post(bsb::cid_replacement_unsupported),
        )
        .route(
            "/api/portVideo",
            get(bsb::get_port_video_empty).post(bsb::port_video_write_unsupported),
        )
        .route("/api/portVideo/{prefix}", get(bsb::get_port_video_empty))
        .route("/api/votePort", post(bsb::port_video_write_unsupported))
        .route(
            "/api/updatePortedSegments",
            post(bsb::port_video_write_unsupported),
        )
        .route(
            "/api/branding",
            get(bsb::get_branding_empty).post(bsb::branding_write_unsupported),
        )
        .route("/api/branding/{id}", get(bsb::get_branding_empty))
        .route("/api/localMonitor", get(telemetry::get_local_monitor))
        .route("/api/getUsername", get(bsb::get_username))
        .route("/api/setUsername", post(bsb::post_set_username))
        .route(
            "/api/viewedVideoSponsorTime",
            get(bsb::post_viewed_video_sponsor_time).post(bsb::post_viewed_video_sponsor_time),
        )
        // Native Decentralized Client API (/mesh/v1/*) — physically isolated from /api/* & /fed/v1/*
        .route("/mesh/v1/network", get(mesh::get_mesh_network))
        .route("/mesh/v1/events", post(fed::post_fed_events))
        .route(
            "/mesh/v1/profiles",
            get(fed::get_fed_profiles).post(fed::post_fed_profiles),
        )
        .route("/mesh/v1/views", post(mesh::post_mesh_views))
        .route("/mesh/v1/statements", post(statements::post_mesh_statements))
        .route("/mesh/v1/statements/{key_id}", get(statements::get_mesh_key_statements))
        .route("/mesh/v1/avatars", get(statements::get_mesh_avatars))
        .route("/mesh/v1/announcements", get(statements::get_mesh_announcements))
        .route("/mesh/v1/nodes", get(statements::get_mesh_nodes))
        // The same list under the address other clients of the old interface ask for when a user
        // gives them one server and wants the rest found (their "mirror list"): the answer's
        // `nodes[].url` is what they read.
        .route("/api/mirror/nodes", get(statements::get_mesh_nodes))
        // Decentralized Federation Sync & Telemetry API (/fed/v1/*)
        .route("/fed/v1/info", get(fed::get_fed_info))
        .route("/fed/v1/network", get(telemetry::get_fed_network))
        .route("/fed/v1/reconcile", get(fed::get_fed_reconcile))
        .route(
            "/fed/v1/events",
            get(fed::get_fed_events).post(fed::post_fed_events),
        )
        .route(
            "/fed/v1/stats/rollups",
            get(fed::get_fed_stats_rollups).post(fed::post_fed_stats_rollups),
        )
        .route(
            "/fed/v1/stats/nodes",
            get(fed::get_fed_node_census_rollups).post(fed::post_fed_node_census_rollups),
        )
        .route(
            "/fed/v1/profiles",
            get(fed::get_fed_profiles).post(fed::post_fed_profiles),
        )
        .route(
            "/fed/v1/statements",
            get(statements::get_fed_statements).post(statements::post_fed_statements),
        )
        .route("/fed/v1/node-challenge", get(fed::get_fed_node_challenge))
        .route("/fed/v1/node-heartbeat", post(fed::post_fed_node_heartbeat))
        .route("/fed/v1/announce", post(fed::post_fed_announce))
        .route("/fed/v1/network-definition", get(fed::get_fed_network_definition))
        .route("/fed/v1/council", get(fed::get_fed_council))
        .route("/fed/v1/genesis/manifest", get(fed::get_fed_genesis_manifest))
        .route("/fed/v1/genesis/chunk", get(fed::get_fed_genesis_chunk))
        .with_state(state)
        .layer(cors);

    let fallback_target = public_router.clone();
    let public_with_compat = public_router.fallback(move |mut req: axum::extract::Request| {
        let mut target = fallback_target.clone();
        async move {
            if let Some(normalized) = normalize_legacy_api_path(req.uri().path()) {
                if let Ok(new_uri) = rebuild_uri_with_path(req.uri(), &normalized) {
                    *req.uri_mut() = new_uri;
                    return match tower_service::Service::call(&mut target, req).await {
                        Ok(resp) => resp,
                        Err(infallible) => match infallible {},
                    };
                }
            }
            StatusCode::NOT_FOUND.into_response()
        }
    });

    public_with_compat
        .merge(local_node_router)
        .layer(RequestBodyLimitLayer::new(512 * 1024)) // Hard 512 KB Ingress cap (docs/SIGNATURES.md §6)
        .layer(axum::middleware::from_fn_with_state(
            traffic_state,
            telemetry::track_local_http_traffic,
        ))
        .layer(CompressionLayer::new())
        // Outermost: also on what the layers above answer themselves (a body that is too large).
        .layer(axum::middleware::from_fn_with_state(
            naming_state,
            name_the_node,
        ))
}
