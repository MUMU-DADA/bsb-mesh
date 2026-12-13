pub mod bsb;
pub mod fed;
pub mod stats;
pub mod telemetry;

use crate::state::AppState;
use axum::{
    routing::{get, post},
    Router,
};
use tower_http::{
    compression::CompressionLayer,
    cors::{Any, CorsLayer},
    limit::RequestBodyLimitLayer,
};

pub fn build_router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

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
        .with_state(state.clone());

    let traffic_state = state.clone();
    let public_router = Router::new()
        .merge(needs_the_list)
        // Built-in live decentralized network & BSB statistics console + Prometheus metrics
        .route("/", get(telemetry::get_dashboard))
        .route("/dashboard", get(telemetry::get_dashboard))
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
        .route("/metrics", get(telemetry::get_prometheus_metrics))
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
        .route("/api/localMonitor", get(telemetry::get_local_monitor))
        .route("/api/getUsername", get(bsb::get_username))
        .route("/api/setUsername", post(bsb::post_set_username))
        .route(
            "/api/viewedVideoSponsorTime",
            get(bsb::post_viewed_video_sponsor_time).post(bsb::post_viewed_video_sponsor_time),
        )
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
        .route("/fed/v1/node-challenge", get(fed::get_fed_node_challenge))
        .route("/fed/v1/node-heartbeat", post(fed::post_fed_node_heartbeat))
        .route("/fed/v1/announce", post(fed::post_fed_announce))
        .route("/fed/v1/network-definition", get(fed::get_fed_network_definition))
        .route("/fed/v1/council", get(fed::get_fed_council))
        .route("/fed/v1/genesis/manifest", get(fed::get_fed_genesis_manifest))
        .route("/fed/v1/genesis/chunk", get(fed::get_fed_genesis_chunk))
        .with_state(state)
        .layer(cors);

    public_router
        .merge(local_node_router)
        .layer(RequestBodyLimitLayer::new(512 * 1024)) // Hard 512 KB Ingress cap (docs/SIGNATURES.md §6)
        .layer(axum::middleware::from_fn_with_state(
            traffic_state,
            telemetry::track_local_http_traffic,
        ))
        .layer(CompressionLayer::new())
}
