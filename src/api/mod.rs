pub mod bsb;
pub mod fed;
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

    Router::new()
        // Built-in live decentralized network dashboard & Prometheus metrics
        .route("/", get(telemetry::get_dashboard))
        .route("/dashboard", get(telemetry::get_dashboard))
        .route("/metrics", get(telemetry::get_prometheus_metrics))
        // Drop-in BilibiliSponsorBlock compatible REST API (/api/*)
        .route("/api/ready", get(bsb::get_ready))
        .route("/api/status", get(bsb::get_status))
        .route("/api/getTotalStats", get(bsb::get_total_stats))
        .route(
            "/api/skipSegments",
            get(bsb::get_skip_segments).post(bsb::post_skip_segments),
        )
        .route("/api/skipSegments/{prefix}", get(bsb::get_skip_segments_by_hash))
        .route("/api/voteOnSponsorTime", post(bsb::post_vote_on_sponsor_time))
        .route(
            "/api/viewedVideoSponsorTime",
            post(bsb::post_viewed_video_sponsor_time),
        )
        .route("/api/lockCategories/{prefix}", get(bsb::get_empty_list_stub))
        .route("/api/videoLabels/{prefix}", get(bsb::get_empty_list_stub))
        // Decentralized Federation Sync & Telemetry API (/fed/v1/*)
        .route("/fed/v1/info", get(fed::get_fed_info))
        .route("/fed/v1/network", get(telemetry::get_fed_network))
        .route("/fed/v1/reconcile", get(fed::get_fed_reconcile))
        .route(
            "/fed/v1/events",
            get(fed::get_fed_events).post(fed::post_fed_events),
        )
        .route("/fed/v1/announce", post(fed::post_fed_announce))
        .route("/fed/v1/trust-list", get(fed::get_fed_trust_list))
        .with_state(state)
        .layer(RequestBodyLimitLayer::new(256 * 1024)) // Hard 256 KB Ingress cap
        .layer(CompressionLayer::new())
        .layer(cors)
}
