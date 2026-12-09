use crate::db::repo::{self, DbNetworkBreakdown};
use crate::state::{AppState, TrustSourceRuntimeStatus};
use axum::{
    extract::State,
    http::{header, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use serde::Serialize;
use std::sync::atomic::Ordering;

#[derive(Debug, Serialize)]
pub struct NetworkStatsResponse {
    pub self_node: SelfNodeStats,
    pub reconcile: ReconcileSummaryStats,
    pub data: DbNetworkBreakdown,
    pub security: SecurityFunnelStats,
    pub peers: PeersSummaryStats,
    pub trust: TrustSummaryStats,
}

#[derive(Debug, Serialize)]
pub struct SelfNodeStats {
    pub protocol: String,
    pub version: String,
    pub node_pubkey: String,
    pub bridge_pubkey: String,
    pub public_url: String,
    pub genesis_hash: String,
    pub uptime_secs: u64,
    pub latest_seq: u64,
    pub total_events: u64,
    pub pending_views_buffer: usize,
    pub bsb_queries_served: u64,
}

#[derive(Debug, Serialize)]
pub struct ReconcileSummaryStats {
    pub total_buckets: u32,
    pub non_empty_buckets: u32,
    pub root_xor_hash: String,
    pub queries_served: u64,
}

#[derive(Debug, Serialize)]
pub struct SecurityFunnelStats {
    pub ingress_accepted: u64,
    pub ingress_duplicates: u64,
    pub ingress_rejected: u64,
    pub rejected_bad_sig: u64,
    pub rejected_bad_payload_or_hash: u64,
    pub rejected_low_pow: u64,
    pub rejected_banned_author: u64,
    pub rejected_future_skew: u64,
    pub rejected_quota: u64,
    pub rejected_bridge_policy: u64,
    pub bridge_rate_limited: u64,
    pub egress_pulls_served: u64,
    pub egress_rate_limited: u64,
    pub announces_received: u64,
    pub adaptive_pow_active: bool,
    pub effective_submit_pow_bits: u32,
    pub effective_vote_pow_bits: u32,
}

#[derive(Debug, Serialize)]
pub struct PeersSummaryStats {
    pub total: usize,
    pub healthy: usize,
    pub degraded: usize,
    pub quarantined: usize,
    pub pending: usize,
    pub pinned: usize,
    pub discovered: usize,
    pub list: Vec<PeerStatusDto>,
}

#[derive(Debug, Serialize)]
pub struct PeerStatusDto {
    pub url: String,
    pub pinned: bool,
    pub state: String,
    pub node_pubkey: Option<String>,
    pub genesis_match: Option<bool>,
    pub remote_event_count: u64,
    pub remote_latest_seq: u64,
    pub local_cursor_seq: u64,
    pub lag_events: u64,
    pub rtt_ms: Option<u64>,
    pub last_ok_ms: u64,
    pub fail_count: u32,
    pub bad_score: u32,
}

#[derive(Debug, Serialize)]
pub struct TrustSummaryStats {
    pub trusted_pubkeys: usize,
    pub banned_pubkeys: usize,
    pub banned_legacy_users: usize,
    pub hidden_segments: usize,
    pub locked_categories: usize,
    pub sources: Vec<TrustSourceRuntimeStatus>,
}

pub async fn build_network_stats(state: &AppState) -> NetworkStatsResponse {
    let (total_events, non_empty_buckets, root_xor_hash) =
        state.db.reconcile_index.read().unwrap().summary();

    let data = state
        .db
        .reader
        .with_conn(repo::query_network_breakdown)
        .await
        .unwrap_or_default();

    let m = &state.metrics;
    let surge = state
        .surge_monitor
        .is_currently_surging(state.config.pow.adaptive_surge_per_sec);
    let eff_submit = if state.config.pow.submit_bits == 0 {
        0
    } else if surge {
        state.config.pow.submit_bits + 4
    } else {
        state.config.pow.submit_bits
    };
    let eff_vote = if state.config.pow.vote_bits == 0 {
        0
    } else if surge {
        state.config.pow.vote_bits + 4
    } else {
        state.config.pow.vote_bits
    };

    let self_genesis = state.db.genesis_hash.as_ref();
    let raw_peers = state.peers.list_all();
    let mut healthy = 0usize;
    let mut degraded = 0usize;
    let mut quarantined = 0usize;
    let mut pending = 0usize;
    let mut pinned = 0usize;
    let mut discovered = 0usize;

    let mut peer_dtos = Vec::with_capacity(raw_peers.len());
    for p in raw_peers {
        let st = p.health_state();
        match st {
            "healthy" => healthy += 1,
            "degraded" => degraded += 1,
            "quarantined" => quarantined += 1,
            _ => pending += 1,
        }
        if p.pinned {
            pinned += 1;
        } else {
            discovered += 1;
        }
        let genesis_match = p.genesis_hash.as_ref().map(|gh| gh == self_genesis);
        let lag_events = p.remote_latest_seq.saturating_sub(p.local_cursor_seq);
        peer_dtos.push(PeerStatusDto {
            url: p.url,
            pinned: p.pinned,
            state: st.to_string(),
            node_pubkey: p.node_pubkey,
            genesis_match,
            remote_event_count: p.remote_event_count,
            remote_latest_seq: p.remote_latest_seq,
            local_cursor_seq: p.local_cursor_seq,
            lag_events,
            rtt_ms: p.rtt_ms,
            last_ok_ms: p.last_ok_ms,
            fail_count: p.fail_count,
            bad_score: p.bad_score,
        });
    }
    peer_dtos.sort_by(|a, b| b.pinned.cmp(&a.pinned).then(a.url.cmp(&b.url)));

    let trust_snap = state.db.current_trust();
    let mut sources: Vec<TrustSourceRuntimeStatus> = state
        .trust_source_status
        .iter()
        .map(|e| e.value().clone())
        .collect();
    sources.sort_by(|a, b| a.name.cmp(&b.name));

    NetworkStatsResponse {
        self_node: SelfNodeStats {
            protocol: "bsb-mesh/v1".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            node_pubkey: state.node_kp.pubkey_hex(),
            bridge_pubkey: state.bridge_kp.pubkey_hex(),
            public_url: state.config.node.public_url.clone(),
            genesis_hash: self_genesis.clone(),
            uptime_secs: state.started_at.elapsed().as_secs(),
            latest_seq: state.db.latest_seq.load(Ordering::Relaxed),
            total_events,
            pending_views_buffer: state.view_buffer.len(),
            bsb_queries_served: m.bsb_queries_served.load(Ordering::Relaxed),
        },
        reconcile: ReconcileSummaryStats {
            total_buckets: 65536,
            non_empty_buckets,
            root_xor_hash,
            queries_served: m.reconcile_queries_served.load(Ordering::Relaxed),
        },
        data,
        security: SecurityFunnelStats {
            ingress_accepted: m.ingress_accepted.load(Ordering::Relaxed),
            ingress_duplicates: m.ingress_duplicates.load(Ordering::Relaxed),
            ingress_rejected: m.ingress_rejected.load(Ordering::Relaxed),
            rejected_bad_sig: m.rejected_bad_sig.load(Ordering::Relaxed),
            rejected_bad_payload_or_hash: m.rejected_bad_payload_or_hash.load(Ordering::Relaxed),
            rejected_low_pow: m.rejected_low_pow.load(Ordering::Relaxed),
            rejected_banned_author: m.rejected_banned_author.load(Ordering::Relaxed),
            rejected_future_skew: m.rejected_future_skew.load(Ordering::Relaxed),
            rejected_quota: m.rejected_quota.load(Ordering::Relaxed),
            rejected_bridge_policy: m.rejected_bridge_policy.load(Ordering::Relaxed),
            bridge_rate_limited: m.bridge_rate_limited.load(Ordering::Relaxed),
            egress_pulls_served: m.egress_pulls_served.load(Ordering::Relaxed),
            egress_rate_limited: m.egress_rate_limited.load(Ordering::Relaxed),
            announces_received: m.announces_received.load(Ordering::Relaxed),
            adaptive_pow_active: surge,
            effective_submit_pow_bits: eff_submit,
            effective_vote_pow_bits: eff_vote,
        },
        peers: PeersSummaryStats {
            total: peer_dtos.len(),
            healthy,
            degraded,
            quarantined,
            pending,
            pinned,
            discovered,
            list: peer_dtos,
        },
        trust: TrustSummaryStats {
            trusted_pubkeys: trust_snap.trusted_pubkeys.len(),
            banned_pubkeys: trust_snap.banned_pubkeys.len(),
            banned_legacy_users: trust_snap.banned_legacy_users.len(),
            hidden_segments: trust_snap.hidden_segments.len(),
            locked_categories: trust_snap.locked_video_categories.len(),
            sources,
        },
    }
}

pub async fn get_fed_network(State(state): State<AppState>) -> impl IntoResponse {
    Json(build_network_stats(&state).await)
}

/// Zero-dependency Prometheus / OpenMetrics text exposition at `/metrics`.
pub async fn get_prometheus_metrics(State(state): State<AppState>) -> Response {
    let s = build_network_stats(&state).await;
    let body = format!(
        "# HELP bsb_mesh_uptime_seconds Node uptime in seconds\n\
         # TYPE bsb_mesh_uptime_seconds gauge\n\
         bsb_mesh_uptime_seconds {}\n\
         # HELP bsb_mesh_events_total Total signed protocol events stored\n\
         # TYPE bsb_mesh_events_total gauge\n\
         bsb_mesh_events_total {}\n\
         # HELP bsb_mesh_segments_visible Visible segments in materialized view\n\
         # TYPE bsb_mesh_segments_visible gauge\n\
         bsb_mesh_segments_visible {}\n\
         # HELP bsb_mesh_segments_hidden Hidden segments in materialized view\n\
         # TYPE bsb_mesh_segments_hidden gauge\n\
         bsb_mesh_segments_hidden {}\n\
         # HELP bsb_mesh_reconcile_buckets_non_empty Non-empty buckets out of 65536\n\
         # TYPE bsb_mesh_reconcile_buckets_non_empty gauge\n\
         bsb_mesh_reconcile_buckets_non_empty {}\n\
         # HELP bsb_mesh_peers_count Peer counts by health state\n\
         # TYPE bsb_mesh_peers_count gauge\n\
         bsb_mesh_peers_count{{state=\"healthy\"}} {}\n\
         bsb_mesh_peers_count{{state=\"degraded\"}} {}\n\
         bsb_mesh_peers_count{{state=\"quarantined\"}} {}\n\
         bsb_mesh_peers_count{{state=\"pending\"}} {}\n\
         # HELP bsb_mesh_bsb_queries_total Total BSB compatible read queries served\n\
         # TYPE bsb_mesh_bsb_queries_total counter\n\
         bsb_mesh_bsb_queries_total {}\n\
         # HELP bsb_mesh_ingress_events_total Signed events processed through ingress funnel\n\
         # TYPE bsb_mesh_ingress_events_total counter\n\
         bsb_mesh_ingress_events_total{{result=\"accepted\"}} {}\n\
         bsb_mesh_ingress_events_total{{result=\"duplicate\"}} {}\n\
         bsb_mesh_ingress_events_total{{result=\"rejected\"}} {}\n\
         # HELP bsb_mesh_ingress_rejected_by_reason Rejected events broken down by defense layer\n\
         # TYPE bsb_mesh_ingress_rejected_by_reason counter\n\
         bsb_mesh_ingress_rejected_by_reason{{reason=\"bad_sig\"}} {}\n\
         bsb_mesh_ingress_rejected_by_reason{{reason=\"bad_payload_or_hash\"}} {}\n\
         bsb_mesh_ingress_rejected_by_reason{{reason=\"low_pow\"}} {}\n\
         bsb_mesh_ingress_rejected_by_reason{{reason=\"banned_author\"}} {}\n\
         bsb_mesh_ingress_rejected_by_reason{{reason=\"future_skew\"}} {}\n\
         bsb_mesh_ingress_rejected_by_reason{{reason=\"quota\"}} {}\n\
         bsb_mesh_ingress_rejected_by_reason{{reason=\"bridge_policy\"}} {}\n\
         # HELP bsb_mesh_rate_limited_total Requests blocked by token bucket limiters\n\
         # TYPE bsb_mesh_rate_limited_total counter\n\
         bsb_mesh_rate_limited_total{{scope=\"bridge\"}} {}\n\
         bsb_mesh_rate_limited_total{{scope=\"fed_egress\"}} {}\n\
         # HELP bsb_mesh_adaptive_pow_active Whether surge PoW uplift (+4 bits) is active\n\
         # TYPE bsb_mesh_adaptive_pow_active gauge\n\
         bsb_mesh_adaptive_pow_active {}\n\
         # HELP bsb_mesh_trust_rules_count Active Web-of-Trust rule counts\n\
         # TYPE bsb_mesh_trust_rules_count gauge\n\
         bsb_mesh_trust_rules_count{{kind=\"trusted_pubkeys\"}} {}\n\
         bsb_mesh_trust_rules_count{{kind=\"banned_pubkeys\"}} {}\n\
         bsb_mesh_trust_rules_count{{kind=\"hidden_segments\"}} {}\n",
        s.self_node.uptime_secs,
        s.self_node.total_events,
        s.data.visible_segments,
        s.data.hidden_segments,
        s.reconcile.non_empty_buckets,
        s.peers.healthy,
        s.peers.degraded,
        s.peers.quarantined,
        s.peers.pending,
        s.self_node.bsb_queries_served,
        s.security.ingress_accepted,
        s.security.ingress_duplicates,
        s.security.ingress_rejected,
        s.security.rejected_bad_sig,
        s.security.rejected_bad_payload_or_hash,
        s.security.rejected_low_pow,
        s.security.rejected_banned_author,
        s.security.rejected_future_skew,
        s.security.rejected_quota,
        s.security.rejected_bridge_policy,
        s.security.bridge_rate_limited,
        s.security.egress_rate_limited,
        if s.security.adaptive_pow_active { 1 } else { 0 },
        s.trust.trusted_pubkeys,
        s.trust.banned_pubkeys,
        s.trust.hidden_segments,
    );
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

pub async fn get_dashboard() -> Html<&'static str> {
    Html(include_str!("dashboard.html"))
}
