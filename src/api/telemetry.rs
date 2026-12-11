use crate::db::repo::{self, DbNetworkBreakdown};
use crate::db::stats as db_stats;
use crate::state::AppState;
use axum::{
    extract::State,
    http::{header, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;

#[derive(Debug, Serialize)]
pub struct NetworkStatsResponse {
    pub self_node: SelfNodeStats,
    pub reconcile: ReconcileSummaryStats,
    pub data: DbNetworkBreakdown,
    pub stats_federation: StatsFederationTelemetry,
    pub security: SecurityFunnelStats,
    pub peers: PeersSummaryStats,
    pub trust: TrustSummaryStats,
}

#[derive(Debug, Serialize)]
pub struct StatsFederationTelemetry {
    pub enabled: bool,
    pub trusted_nodes_only: bool,
    pub collection_started_date: String,
    pub reporting_nodes: usize,
    pub total_rollups: usize,
    pub stats_root_hash: String,
    pub local_skips: u64,
    pub federated_skips: u64,
    pub total_skips: u64,
    pub total_saved_ms: u64,
    pub total_contributors: u64,
    pub views_deduped_or_limited: u64,
    pub rollups_accepted: u64,
    pub rollups_duplicates: u64,
    pub rollups_rejected: u64,
    pub rollups_rejected_bad_sig: u64,
    pub rollups_rejected_bad_structure: u64,
    pub rollups_rejected_low_pow: u64,
    pub rollups_rejected_banned_node: u64,
    pub rollups_rejected_untrusted_policy: u64,
    pub rollups_rejected_cap_exceeded: u64,
    pub rollups_rejected_date_or_skew: u64,
    pub rollups_equivocations_detected: u64,
}

#[derive(Debug, Serialize)]
pub struct SelfNodeStats {
    pub protocol: String,
    pub version: String,
    pub node_pubkey: String,
    pub bridge_pubkey: String,
    pub public_url: String,
    pub genesis_hash: String,
    /// Identifies the network definition this node works under; equal on all nodes of a network.
    pub network_id: String,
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
    /// Rule set the results are computed with.
    pub rules_version: u32,
    /// Number of the appointment in force; 0 while the starting list of the definition applies.
    pub appointment_seq: u64,
    /// Steps the anchor nodes have taken with their own list since that appointment.
    pub council_steps: u64,
    /// False: this node applies no anchor list yet (it waits for its pinned peers).
    pub established: bool,
    /// Complete list changes whose notice period is running.
    pub council_pending: usize,
    /// Conflicting list changes that arrived for steps already decided.
    pub council_alarms: usize,
    /// What the node is waiting for before it decides more, if anything.
    pub council_waiting: Option<String>,
    /// Is this node an anchor node (are its skip reports and attestations counted)?
    pub self_is_anchor: bool,
    /// Does this node's bridge belong to an anchor node (do its legacy users' votes count in full)?
    pub bridge_counts_in_full: bool,
    /// The anchor nodes in force, each with the keys (bridges) that form a unit with it.
    pub anchor_nodes: Vec<AnchorNodeDto>,
}

#[derive(Debug, Serialize)]
pub struct AnchorNodeDto {
    pub pubkey: String,
    /// On the starting list of the network definition.
    pub seed: bool,
    pub bridges: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CachedNetworkDbSnapshot {
    data: DbNetworkBreakdown,
    rollup_summary: db_stats::StatsRollupSummary,
    total_summary: db_stats::TotalStatsSummary,
}

pub async fn build_network_stats(state: &AppState) -> NetworkStatsResponse {
    let (total_events, non_empty_buckets, root_xor_hash) =
        state.db.reconcile_index.read().unwrap().summary();

    // Cache heavy DB breakdown via Singleflight + `stats_epoch` so /fed/v1/network and /metrics
    // never starve the SQLite read pool on 480k-row databases!
    let st_clone = state.clone();
    let cached_db = state
        .get_or_compute_cached_json("internal:network_db_snapshot", 10, true, move || async move {
            let policy = st_clone.stats_policy();
            let policy2 = policy.clone();
            let baseline = st_clone.db.genesis_baseline.clone();
            let snap = st_clone
                .db
                .reader
                .with_conn(move |conn| {
                    let data = repo::query_network_breakdown_with_baseline(conn, baseline.as_deref())?;
                    let rollup_summary = db_stats::query_stats_rollup_summary(conn, &policy)?;
                    let total_summary =
                        db_stats::query_total_stats_with_baseline(conn, &policy2, baseline.as_deref())?;
                    Ok(CachedNetworkDbSnapshot {
                        data,
                        rollup_summary,
                        total_summary,
                    })
                })
                .await?;
            Ok(serde_json::to_vec(&snap)?)
        })
        .await
        .ok()
        .and_then(|b| serde_json::from_slice::<CachedNetworkDbSnapshot>(&b).ok())
        .unwrap_or_default();

    let mut data = cached_db.data;
    let rollup_summary = cached_db.rollup_summary;
    let total_summary = cached_db.total_summary;
    data.total_views = total_summary.skips;

    let m = &state.metrics;
    let surge = state
        .surge_monitor
        .is_currently_surging(state.config.pow.adaptive_surge_per_sec);
    let uplift = |bits: u32| if bits > 0 && surge { bits + 4 } else { bits };
    let eff_submit = uplift(state.db.network.submit_pow_bits);
    let eff_vote = uplift(state.db.network.vote_pow_bits);

    let self_genesis = state.db.genesis_hash.as_ref();
    let raw_peers = state.peers.list_all();
    let mut healthy = 0usize;
    let mut degraded = 0usize;
    let mut quarantined = 0usize;
    let mut pending = 0usize;
    let mut pinned = 0usize;
    let mut discovered = 0usize;

    let now_ms = state.now_ms();
    let mut peer_dtos = Vec::with_capacity(raw_peers.len());
    for p in raw_peers {
        let st = p.health_state(now_ms);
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
        let bad_score = p.effective_bad_score(now_ms);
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
            bad_score,
        });
    }
    peer_dtos.sort_by(|a, b| b.pinned.cmp(&a.pinned).then(a.url.cmp(&b.url)));

    let trust_snap = state.db.current_trust();
    let chain = state.db.membership.chain.chain();
    let anchor_nodes: Vec<AnchorNodeDto> = trust_snap
        .anchors
        .iter()
        .map(|a| {
            let mut bridges: Vec<String> = trust_snap
                .unit_of
                .iter()
                .filter(|(key, anchor)| *anchor == a && *key != a)
                .map(|(key, _)| key.clone())
                .collect();
            bridges.sort();
            AnchorNodeDto {
                pubkey: a.clone(),
                seed: trust_snap.seed_pubkeys.contains(a),
                bridges,
            }
        })
        .collect();

    NetworkStatsResponse {
        self_node: SelfNodeStats {
            protocol: "bsb-mesh/v1".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            node_pubkey: state.node_kp.pubkey_hex(),
            bridge_pubkey: state.bridge_kp.pubkey_hex(),
            public_url: state.config.node.public_url.clone(),
            genesis_hash: self_genesis.clone(),
            network_id: state.db.network.network_id.clone(),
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
        stats_federation: StatsFederationTelemetry {
            enabled: state.config.stats.enabled,
            trusted_nodes_only: true,
            collection_started_date: state.db.collection_started_date(),
            reporting_nodes: rollup_summary.reporting_nodes,
            total_rollups: rollup_summary.total_rollups,
            stats_root_hash: rollup_summary.stats_root_hash,
            local_skips: rollup_summary.local_skips,
            federated_skips: rollup_summary.federated_skips,
            total_skips: total_summary.skips,
            total_saved_ms: total_summary.saved_ms,
            total_contributors: total_summary.contributors,
            views_deduped_or_limited: m.views_deduped_or_limited.load(Ordering::Relaxed),
            rollups_accepted: m.rollups_accepted.load(Ordering::Relaxed),
            rollups_duplicates: m.rollups_duplicates.load(Ordering::Relaxed),
            rollups_rejected: m.rollups_rejected.load(Ordering::Relaxed),
            rollups_rejected_bad_sig: m.rollups_rejected_bad_sig.load(Ordering::Relaxed),
            rollups_rejected_bad_structure: m
                .rollups_rejected_bad_structure
                .load(Ordering::Relaxed),
            rollups_rejected_low_pow: m.rollups_rejected_low_pow.load(Ordering::Relaxed),
            rollups_rejected_banned_node: m.rollups_rejected_banned_node.load(Ordering::Relaxed),
            rollups_rejected_untrusted_policy: m
                .rollups_rejected_untrusted_policy
                .load(Ordering::Relaxed),
            rollups_rejected_cap_exceeded: m.rollups_rejected_cap_exceeded.load(Ordering::Relaxed),
            rollups_rejected_date_or_skew: m.rollups_rejected_date_or_skew.load(Ordering::Relaxed),
            rollups_equivocations_detected: m
                .rollups_equivocations_detected
                .load(Ordering::Relaxed),
        },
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
            rules_version: crate::network::RULES_VERSION,
            appointment_seq: trust_snap.council.epoch,
            council_steps: trust_snap.council.steps,
            established: trust_snap.council.established,
            council_pending: chain.pending.len(),
            council_alarms: chain.alarms.len(),
            council_waiting: state.db.membership.chain.waiting(),
            self_is_anchor: trust_snap.is_anchor(&state.node_kp.pubkey_hex()),
            bridge_counts_in_full: trust_snap.is_trusted(&state.bridge_kp.pubkey_hex()),
            anchor_nodes,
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
         bsb_mesh_trust_rules_count{{kind=\"hidden_segments\"}} {}\n\
         # HELP bsb_mesh_stats_skips_total Authoritative network-wide skips (genesis + eligible rollups)\n\
         # TYPE bsb_mesh_stats_skips_total gauge\n\
         bsb_mesh_stats_skips_total {}\n\
         # HELP bsb_mesh_stats_saved_ms_total Authoritative network-wide saved milliseconds\n\
         # TYPE bsb_mesh_stats_saved_ms_total gauge\n\
         bsb_mesh_stats_saved_ms_total {}\n\
         # HELP bsb_mesh_stats_reporting_nodes Eligible reporting nodes in stats CRDT set\n\
         # TYPE bsb_mesh_stats_reporting_nodes gauge\n\
         bsb_mesh_stats_reporting_nodes {}\n\
         # HELP bsb_mesh_stats_rollups_total Signed stats rollups processed by security funnel\n\
         # TYPE bsb_mesh_stats_rollups_total counter\n\
         bsb_mesh_stats_rollups_total{{result=\"accepted\"}} {}\n\
         bsb_mesh_stats_rollups_total{{result=\"duplicate\"}} {}\n\
         bsb_mesh_stats_rollups_total{{result=\"rejected\"}} {}\n\
         bsb_mesh_stats_rollups_total{{result=\"equivocation\"}} {}\n\
         # HELP bsb_mesh_views_deduped_or_limited_total Local view pings blocked by IP rate limit or cooldown dedup\n\
         # TYPE bsb_mesh_views_deduped_or_limited_total counter\n\
         bsb_mesh_views_deduped_or_limited_total {}\n",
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
        s.stats_federation.total_skips,
        s.stats_federation.total_saved_ms,
        s.stats_federation.reporting_nodes,
        s.stats_federation.rollups_accepted,
        s.stats_federation.rollups_duplicates,
        s.stats_federation.rollups_rejected,
        s.stats_federation.rollups_equivocations_detected,
        s.stats_federation.views_deduped_or_limited,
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

pub async fn get_dashboard() -> Response {
    (
        [
            (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
            (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; \
                     img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
                ),
            ),
        ],
        Html(include_str!("dashboard.html")),
    )
        .into_response()
}
