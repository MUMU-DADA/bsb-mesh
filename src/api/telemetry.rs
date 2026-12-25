use crate::api::bsb::{PrefixEndpoint, SiteFoundBy};
use crate::db::node_census as db_census;
use crate::db::profiles as db_profiles;
use crate::db::repo::{self, DbNetworkBreakdown};
use crate::db::stats as db_stats;
use crate::db::PromotionNoticeStatus;
use crate::logging::{
    static_http_method, AuditInput, AuditKind, AuditLogEntryDto, AuditReason, AuditRouteTemplate,
    ExpectedOtaDisabled503,
};
use crate::protocol::unix_ms_to_rfc3339_utc;
use crate::state::{AppState, TrafficMinutePoint, TrafficRouteCategory};
use axum::{
    body::HttpBody,
    extract::State,
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;
use tracing::error;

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
    pub site_stats_roots: BTreeMap<String, String>,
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
    // Federated node census CRDT telemetry (additive fields)
    pub nodes_root_hash: String,
    pub census_reporting_anchors: usize,
    pub census_total_rollups: usize,
    pub today_active_nodes: usize,
    pub lifetime_verified_nodes: usize,
    pub census_rollups_accepted: u64,
    pub census_rollups_duplicates: u64,
    pub census_rollups_rejected: u64,
    pub node_heartbeats_accepted: u64,
    pub node_heartbeats_rejected: u64,
    pub profiles_root_hash: String,
    pub total_profiles: usize,
}

#[derive(Debug, Serialize)]
pub struct SelfNodeStats {
    pub protocol: String,
    pub version: String,
    pub node_pubkey: String,
    pub node_name: String,
    /// What this node says about itself (`node set-bio`), or empty.
    pub bio: String,
    /// How to reach whoever runs this node (`node set-contact`), or empty: publishing one is up to
    /// the operator.
    pub contact: String,
    pub bridge_pubkey: String,
    pub public_url: String,
    pub genesis_hash: String,
    /// Identifies the network definition this node works under; equal on all nodes of a network.
    pub network_id: String,
    pub supported_services: Vec<String>,
    pub enabled_services: Vec<String>,
    pub configured_services: Vec<String>,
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
    pub global_root_xor: String,
    pub site_roots_xor: BTreeMap<String, String>,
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
    pub node_name: String,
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

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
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
    /// Number of the parent appointment in force; 0 while the starting list of the definition applies.
    pub appointment_seq: u64,
    /// Child sub-appointment number under `appointment_seq` (`0` when parent appointment applies directly).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub appointment_sub_seq: u64,
    /// Number of active child delegate keys authorized by the active parent epoch (`0` when none).
    pub delegate_keys_count: usize,
    /// Required M-of-N threshold of active child delegate keys (`0` when none).
    pub delegates_required: u32,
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
    /// Active promotion notice when this community node is named in an open anchor-promotion resolution.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub promotion_notice: Option<PromotionNoticeStatus>,
}

#[derive(Debug, Serialize)]
pub struct AnchorNodeDto {
    pub pubkey: String,
    pub node_name: String,
    /// On the starting list of the network definition.
    pub seed: bool,
    pub bridges: Vec<String>,
    /// How to reach whoever runs it, for appeals against bans (which the anchor nodes decide
    /// together); empty when its operator publishes none.
    pub contact: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CachedNetworkDbSnapshot {
    data: DbNetworkBreakdown,
    rollup_summary: db_stats::StatsRollupSummary,
    site_stats_roots: BTreeMap<String, String>,
    total_summary: db_stats::TotalStatsSummary,
    census_summary: db_census::NodeCensusSummary,
    profiles_root_hash: String,
    total_profiles: usize,
    pubkey_names: std::collections::HashMap<String, String>,
    self_bio: String,
    /// Contacts of this node and of the anchor nodes, by key.
    #[serde(default)]
    contacts: BTreeMap<String, String>,
}

pub async fn build_network_stats(state: &AppState) -> NetworkStatsResponse {
    let enabled_services = state.effective_enabled_services();
    let (total_events, non_empty_buckets, root_xor_hash, global_root_xor, site_roots_xor) = {
        let idx = state.db.reconcile_index.read().unwrap();
        let (tot, ne, root) = idx.summary();
        let (g_root, _) = idx.roots();
        let mut s_roots = BTreeMap::new();
        for svc in &enabled_services {
            s_roots.insert(
                svc.clone(),
                idx.scope_summary(svc)
                    .map(|s| s.2)
                    .unwrap_or_else(|| "0".repeat(64)),
            );
        }
        (tot, ne, root, g_root, s_roots)
    };

    // Cache heavy DB breakdown via Singleflight + `stats_epoch` so /fed/v1/network and /metrics
    // never starve the SQLite read pool on 480k-row databases!
    let st_clone = state.clone();
    let enabled_for_cache = enabled_services.clone();
    let cache_key = format!("internal:network_db_snapshot:{}", enabled_services.join(","));
    let cached_db = state
        .get_or_compute_cached_json(&cache_key, 60, true, move || async move {
            let policy = st_clone.stats_policy();
            let policy2 = policy.clone();
            let policy3 = policy.clone();
            let now_ms = st_clone.now_ms();
            let baseline = st_clone.db.current_genesis_baseline();
            let me = st_clone.node_kp.pubkey_hex();
            let mut node_name_pks: Vec<String> = policy3.trust.anchors.iter().cloned().collect();
            node_name_pks.push(st_clone.node_kp.pubkey_hex());
            for p in st_clone.peers.list_all() {
                if let Some(pk) = p.node_pubkey {
                    node_name_pks.push(pk);
                }
            }
            let snap = st_clone
                .db
                .reader
                .with_db(move |conn| {
                    let data = repo::query_network_breakdown_with_baseline(conn, baseline.as_deref())?;
                    let rollup_summary = db_stats::query_stats_rollup_summary(conn, &policy)?;
                    let site_stats_roots =
                        db_stats::query_site_stats_roots(conn, &policy, &enabled_for_cache)?;
                    let total_summary =
                        db_stats::query_total_stats_with_baseline(conn, &policy2, baseline.as_deref())?;
                    let census_summary = db_census::query_node_census_summary(conn, &policy3, now_ms)?;
                    let (total_profiles, profiles_root_hash) =
                        db_profiles::query_profiles_summary(conn, &policy3.trust)?;
                    let profile_map = db_profiles::load_display_profiles_for_subjects(
                        conn,
                        &policy3.trust,
                        None,
                        &node_name_pks,
                        &[],
                    )?;
                    Ok(CachedNetworkDbSnapshot {
                        data,
                        rollup_summary,
                        site_stats_roots,
                        total_summary,
                        census_summary,
                        profiles_root_hash,
                        total_profiles,
                        pubkey_names: profile_map.pubkey,
                        self_bio: crate::db::statements::bios_of(conn, &policy3.trust, &[&me])?
                            .remove(&me)
                            .unwrap_or_default(),
                        contacts: {
                            let mut keys: Vec<&str> =
                                policy3.trust.anchors.iter().map(String::as_str).collect();
                            keys.push(&me);
                            crate::db::statements::contacts_of(conn, &policy3.trust, &keys)?
                        },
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
    let site_stats_roots = cached_db.site_stats_roots;
    let total_summary = cached_db.total_summary;
    let census_summary = cached_db.census_summary;
    let profiles_root_hash = cached_db.profiles_root_hash;
    let total_profiles = cached_db.total_profiles;
    let pubkey_names = cached_db.pubkey_names;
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
        let genesis_match = p
            .genesis_hash
            .as_ref()
            .map(|gh| state.db.network.accepts_peer_genesis_hash(self_genesis, gh));
        let lag_events = p.remote_latest_seq.saturating_sub(p.local_cursor_seq);
        let bad_score = p.effective_bad_score(now_ms);
        let peer_name = p
            .node_pubkey
            .as_deref()
            .and_then(|pk| pubkey_names.get(pk))
            .cloned()
            .unwrap_or_default();
        peer_dtos.push(PeerStatusDto {
            url: p.url,
            pinned: p.pinned,
            state: st.to_string(),
            node_pubkey: p.node_pubkey,
            node_name: peer_name,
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
                node_name: pubkey_names.get(a).cloned().unwrap_or_default(),
                seed: trust_snap.seed_pubkeys.contains(a),
                bridges,
                contact: cached_db.contacts.get(a).cloned().unwrap_or_default(),
            }
        })
        .collect();

    let self_pk = state.node_kp.pubkey_hex();
    let self_node_name = pubkey_names.get(&self_pk).cloned().unwrap_or_default();
    let self_contact = cached_db.contacts.get(&self_pk).cloned().unwrap_or_default();

    NetworkStatsResponse {
        self_node: SelfNodeStats {
            protocol: "bsb-mesh/v1".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            node_pubkey: self_pk,
            node_name: self_node_name,
            bio: cached_db.self_bio,
            contact: self_contact,
            bridge_pubkey: state.bridge_kp.pubkey_hex(),
            public_url: state.config.node.public_url.clone(),
            genesis_hash: self_genesis.clone(),
            network_id: state.db.network.network_id.clone(),
            supported_services: crate::sites::supported_service_names(),
            enabled_services,
            configured_services: state.db.configured_enabled_services(),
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
            global_root_xor,
            site_roots_xor,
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
            site_stats_roots,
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
            nodes_root_hash: census_summary.nodes_root_hash,
            census_reporting_anchors: census_summary.reporting_anchors,
            census_total_rollups: census_summary.total_rollups,
            today_active_nodes: census_summary.today_active_nodes,
            lifetime_verified_nodes: census_summary.lifetime_verified_nodes,
            census_rollups_accepted: m.census_rollups_accepted.load(Ordering::Relaxed),
            census_rollups_duplicates: m.census_rollups_duplicates.load(Ordering::Relaxed),
            census_rollups_rejected: m.census_rollups_rejected.load(Ordering::Relaxed),
            node_heartbeats_accepted: m.node_heartbeats_accepted.load(Ordering::Relaxed),
            node_heartbeats_rejected: m.node_heartbeats_rejected.load(Ordering::Relaxed),
            profiles_root_hash,
            total_profiles,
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
            // (The one in force: the program's base version is not what results are computed
            // with once the anchor nodes have raised it.)
            rules_version: trust_snap
                .active_rules_version
                .max(crate::network::RULES_VERSION),
            appointment_seq: trust_snap.council.epoch,
            appointment_sub_seq: trust_snap.council.sub_epoch,
            delegate_keys_count: trust_snap.council.delegate_keys.len(),
            delegates_required: trust_snap.council.delegates_required,
            council_steps: trust_snap.council.steps,
            established: trust_snap.council.established,
            council_pending: chain.pending.len(),
            council_alarms: chain.alarms.len(),
            council_waiting: state.db.membership.chain.waiting(),
            self_is_anchor: trust_snap.is_anchor(&state.node_kp.pubkey_hex()),
            bridge_counts_in_full: trust_snap.is_trusted(&state.bridge_kp.pubkey_hex()),
            anchor_nodes,
            promotion_notice: state.db.current_promotion_notice(),
        },
    }
}

pub async fn get_fed_network(State(state): State<AppState>) -> impl IntoResponse {
    Json(build_network_stats(&state).await)
}

/// Zero-dependency Prometheus / OpenMetrics text exposition at `/metrics`.
pub async fn get_prometheus_metrics(State(state): State<AppState>) -> Response {
    let s = build_network_stats(&state).await;
    let m = &state.metrics;
    let t = &state.traffic;
    let (lat_buckets, lat_sum_ms, lat_count) = t.snapshot_latency_histogram();
    let legacy_api_reads = t
        .bsb_prefix_reads
        .load(Ordering::Relaxed)
        .saturating_add(t.bsb_direct_reads.load(Ordering::Relaxed));
    let legacy_api_writes = t
        .bridge_submits
        .load(Ordering::Relaxed)
        .saturating_add(t.bridge_votes.load(Ordering::Relaxed))
        .saturating_add(t.view_pings.load(Ordering::Relaxed));
    let native_mesh_reads = t.native_mesh_reads.load(Ordering::Relaxed);
    let native_mesh_writes = t.native_mesh_writes.load(Ordering::Relaxed);
    let fed_rpc = t.federation_rpc.load(Ordering::Relaxed);
    let ui_and_metrics = t.stats_and_ui_reads.load(Ordering::Relaxed);

    let mut body = format!(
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
         bsb_mesh_rate_limited_total{{scope=\"genesis_export\"}} {}\n\
         bsb_mesh_rate_limited_total{{scope=\"fed_ingress\"}} {}\n\
         # HELP bsb_mesh_genesis_chunks_total Total compressed genesis chunks exported via /fed/v1/genesis/chunk\n\
         # TYPE bsb_mesh_genesis_chunks_total counter\n\
         bsb_mesh_genesis_chunks_total {}\n\
         # HELP bsb_mesh_genesis_bytes_out_total Total compressed genesis bytes exported via /fed/v1/genesis/chunk\n\
         # TYPE bsb_mesh_genesis_bytes_out_total counter\n\
         bsb_mesh_genesis_bytes_out_total {}\n\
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
         bsb_mesh_views_deduped_or_limited_total {}\n\
         # HELP bsb_mesh_nodes_active_today Verified active nodes witnessed today\n\
         # TYPE bsb_mesh_nodes_active_today gauge\n\
         bsb_mesh_nodes_active_today {}\n\
         # HELP bsb_mesh_nodes_verified_lifetime Cumulative verified nodes across history\n\
         # TYPE bsb_mesh_nodes_verified_lifetime gauge\n\
         bsb_mesh_nodes_verified_lifetime {}\n\
         # HELP bsb_mesh_display_profiles_total Active mutable display name profiles\n\
         # TYPE bsb_mesh_display_profiles_total gauge\n\
         bsb_mesh_display_profiles_total {}\n\
         # HELP bsb_mesh_established Whether this node has established the anchor chain (1=yes, 0=no)\n\
         # TYPE bsb_mesh_established gauge\n\
         bsb_mesh_established {}\n\
         # HELP bsb_mesh_council_alarms Active council governance conflict/backdating alarms\n\
         # TYPE bsb_mesh_council_alarms gauge\n\
         bsb_mesh_council_alarms {}\n\
         # HELP bsb_mesh_http_responses_total Local HTTP responses served by this node\n\
         # TYPE bsb_mesh_http_responses_total counter\n\
         bsb_mesh_http_responses_total {}\n\
         # HELP bsb_mesh_http_response_bytes_total Local HTTP outbound bytes served by this node\n\
         # TYPE bsb_mesh_http_response_bytes_total counter\n\
         bsb_mesh_http_response_bytes_total {}\n\
         # HELP bsb_mesh_http_requests_by_tier_total Local HTTP requests separated across /api/*, /mesh/v1/*, and /fed/v1/*\n\
         # TYPE bsb_mesh_http_requests_by_tier_total counter\n\
         bsb_mesh_http_requests_by_tier_total{{tier=\"legacy_api_read\"}} {}\n\
         bsb_mesh_http_requests_by_tier_total{{tier=\"legacy_api_write\"}} {}\n\
         bsb_mesh_http_requests_by_tier_total{{tier=\"native_mesh_read\"}} {}\n\
         bsb_mesh_http_requests_by_tier_total{{tier=\"native_mesh_write\"}} {}\n\
         bsb_mesh_http_requests_by_tier_total{{tier=\"federation_rpc\"}} {}\n\
         bsb_mesh_http_requests_by_tier_total{{tier=\"ui_and_metrics\"}} {}\n\
         # HELP bsb_mesh_http_5xx_faults_total Real HTTP 5xx responses excluding expected ota_disabled 503\n\
         # TYPE bsb_mesh_http_5xx_faults_total counter\n\
         bsb_mesh_http_5xx_faults_total {}\n\
         # HELP bsb_mesh_logs_dropped_total Audit log lines dropped by bounded channel or per-minute hard cap\n\
         # TYPE bsb_mesh_logs_dropped_total counter\n\
         bsb_mesh_logs_dropped_total {}\n\
         # HELP bsb_mesh_http_request_duration_ms Lock-free 8-bucket HTTP request latency histogram in milliseconds\n\
         # TYPE bsb_mesh_http_request_duration_ms histogram\n\
         bsb_mesh_http_request_duration_ms_bucket{{le=\"1\"}} {}\n\
         bsb_mesh_http_request_duration_ms_bucket{{le=\"5\"}} {}\n\
         bsb_mesh_http_request_duration_ms_bucket{{le=\"20\"}} {}\n\
         bsb_mesh_http_request_duration_ms_bucket{{le=\"100\"}} {}\n\
         bsb_mesh_http_request_duration_ms_bucket{{le=\"250\"}} {}\n\
         bsb_mesh_http_request_duration_ms_bucket{{le=\"1000\"}} {}\n\
         bsb_mesh_http_request_duration_ms_bucket{{le=\"5000\"}} {}\n\
         bsb_mesh_http_request_duration_ms_bucket{{le=\"+Inf\"}} {}\n\
         bsb_mesh_http_request_duration_ms_sum {}\n\
         bsb_mesh_http_request_duration_ms_count {}\n\
         # HELP bsb_mesh_http_queue_ms_sum Part of bsb_mesh_http_request_duration_ms_sum that requests spent waiting for their turn to read the database\n\
         # TYPE bsb_mesh_http_queue_ms_sum counter\n\
         bsb_mesh_http_queue_ms_sum {}\n",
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
        m.genesis_rate_limited.load(Ordering::Relaxed),
        m.fed_ingress_rate_limited.load(Ordering::Relaxed),
        m.genesis_chunks_served.load(Ordering::Relaxed),
        m.genesis_bytes_out.load(Ordering::Relaxed),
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
        s.stats_federation.today_active_nodes,
        s.stats_federation.lifetime_verified_nodes,
        s.stats_federation.total_profiles,
        if s.trust.established { 1 } else { 0 },
        s.trust.council_alarms,
        t.responses_total.load(Ordering::Relaxed),
        t.response_bytes_total.load(Ordering::Relaxed),
        legacy_api_reads,
        legacy_api_writes,
        native_mesh_reads,
        native_mesh_writes,
        fed_rpc,
        ui_and_metrics,
        m.http_5xx_faults_total.load(Ordering::Relaxed),
        m.logs_dropped_total.load(Ordering::Relaxed),
        lat_buckets[0],
        lat_buckets[1],
        lat_buckets[2],
        lat_buckets[3],
        lat_buckets[4],
        lat_buckets[5],
        lat_buckets[6],
        lat_buckets[7],
        lat_sum_ms,
        lat_count,
        t.queue_sum_us.load(Ordering::Relaxed) / 1000,
    );
    // (0: not done here, because the database is PostgreSQL or the label index is still being built.)
    body += &format!(
        "# HELP bsb_mesh_labels_read_through_ms How long it last took to read all Bilibili labels once, which keeps them in memory: some milliseconds, more when the disk had to be asked\n\
         # TYPE bsb_mesh_labels_read_through_ms gauge\n\
         bsb_mesh_labels_read_through_ms {}\n",
        m.labels_read_through_ms.load(Ordering::Relaxed)
    );
    body.push_str(
        "# HELP bsb_mesh_prefix_requests_total Hash-prefix requests of older extensions by how their site was found\n\
         # TYPE bsb_mesh_prefix_requests_total counter\n",
    );
    for (endpoint, e) in PrefixEndpoint::ALL {
        for (by, b) in SiteFoundBy::ALL {
            let n = state.traffic.prefix_requests(endpoint, by);
            body += &format!(
                "bsb_mesh_prefix_requests_total{{endpoint=\"{e}\",site_by=\"{b}\"}} {n}\n"
            );
        }
    }
    // This node's own door (`[risk]`): per limit, what it refused, and what it would have
    // refused while it only observes.
    let door = state.risk.status(state.now_ms());
    body.push_str(
        "# HELP bsb_mesh_door_refused_total Requests this node's door refused, by limit\n\
         # TYPE bsb_mesh_door_refused_total counter\n",
    );
    for r in &door.rules {
        body += &format!("bsb_mesh_door_refused_total{{rule=\"{}\"}} {}\n", r.rule, r.refused);
    }
    body.push_str(
        "# HELP bsb_mesh_door_would_refuse_total Requests over a limit that were let through because the door only observes\n\
         # TYPE bsb_mesh_door_would_refuse_total counter\n",
    );
    for r in &door.rules {
        body += &format!("bsb_mesh_door_would_refuse_total{{rule=\"{}\"}} {}\n", r.rule, r.would_refuse);
    }
    body += &format!(
        "# HELP bsb_mesh_door_mode The door's mode: 0 off, 1 observe, 2 enforce\n\
         # TYPE bsb_mesh_door_mode gauge\n\
         bsb_mesh_door_mode {}\n\
         # HELP bsb_mesh_door_newcomer_line Segments by newcomers this node lets through in 10 minutes\n\
         # TYPE bsb_mesh_door_newcomer_line gauge\n\
         bsb_mesh_door_newcomer_line {}\n\
         # HELP bsb_mesh_door_newcomer_now Segments by newcomers in the current 10 minutes\n\
         # TYPE bsb_mesh_door_newcomer_now gauge\n\
         bsb_mesh_door_newcomer_now {}\n\
         # HELP bsb_mesh_door_addresses_watched Addresses whose newcomers have half the limits for now\n\
         # TYPE bsb_mesh_door_addresses_watched gauge\n\
         bsb_mesh_door_addresses_watched {}\n",
        match door.mode {
            crate::risk::RiskMode::Off => 0,
            crate::risk::RiskMode::Observe => 1,
            crate::risk::RiskMode::Enforce => 2,
        },
        door.surge_line_per_10min,
        door.surge_now,
        door.addresses_watched,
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

/// `GET /api/clients`: where to get a client of the network (the browser extension): what the
/// console's page `/install` is drawn from. The addresses are fixed in the program
/// (`src/clients.rs`); `show` is this node's `[clients] show`. The answer changes only with a
/// restart, so browsers and proxies may keep it for a few minutes.
pub async fn get_clients(State(state): State<AppState>) -> Response {
    (
        [(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"))],
        Json(&*state.clients),
    )
        .into_response()
}

/// `GET /avatar`: a page that turns a picture into an avatar code. It works in the browser alone;
/// the picture is not sent anywhere.
pub async fn get_avatar_maker() -> Response {
    (
        [
            (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
            (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
                     img-src data: blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
                ),
            ),
        ],
        Html(include_str!("avatar.html")),
    )
        .into_response()
}

/// `GET /docs`: the description of the node's interface (`/openapi.json`) as a page to read and to
/// try. The page draws every request with its parameters, answers and fields, and sends those that
/// only read to this node; of requests that write it only shows the command. The guide on its
/// first page stands in the file itself, in both languages.
///
/// What a node answers holds names and notes that anybody may have written. So the page never makes
/// HTML out of text, and the policy has the browser refuse it (`require-trusted-types-for`); it
/// reaches no other server than this node (`connect-src`).
pub async fn get_docs() -> Response {
    (
        [
            (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
            (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
                     img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; \
                     frame-ancestors 'none'; require-trusted-types-for 'script'",
                ),
            ),
        ],
        Html(include_str!("docs.html")),
    )
        .into_response()
}

/// `GET /openapi.json`: the description of the node's interface for clients and tools
/// (OpenAPI 3.1), kept beside this file as `openapi.json`. The file names no version
/// (`"version": "0.0.0"`); the node fills in its own, once. `tests/suite/openapi_spec.rs` keeps
/// the description and the routes of `build_router` in step.
pub async fn get_openapi() -> Response {
    static DOC: OnceLock<String> = OnceLock::new();
    let doc = DOC.get_or_init(|| {
        include_str!("openapi.json").replacen(
            "\"version\": \"0.0.0\"",
            concat!("\"version\": \"", env!("CARGO_PKG_VERSION"), "\""),
            1,
        )
    });
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("application/json")),
            // It changes only with the program.
            (header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=3600")),
        ],
        doc.as_str(),
    )
        .into_response()
}

fn classify_route(method: &Method, path: &str) -> TrafficRouteCategory {
    if path.starts_with("/mesh/v1/") || path == "/mesh/v1" {
        return if *method == Method::GET || *method == Method::HEAD {
            TrafficRouteCategory::NativeMeshRead
        } else {
            TrafficRouteCategory::NativeMeshWrite
        };
    }
    if path.starts_with("/fed/") {
        return TrafficRouteCategory::FederationRpc;
    }
    if path == "/api/viewedVideoSponsorTime" {
        return TrafficRouteCategory::ViewPing;
    }
    if path == "/api/voteOnSponsorTime" || path == "/api/node/vote" {
        return TrafficRouteCategory::BridgeVote;
    }
    if (path == "/api/skipSegments"
        || path == "/api/setUsername"
        || path == "/api/node/submitSegments"
        || path == "/api/node/profile")
        && *method == Method::POST
    {
        return TrafficRouteCategory::BridgeSubmit;
    }
    // (Labels of whole video ids, as `/api/videoLabels?videoID=`, not of a hash prefix.)
    if path == "/api/videoLabels/batch" {
        return TrafficRouteCategory::BsbDirectRead;
    }
    if path.starts_with("/api/skipSegments/")
        || path.starts_with("/api/lockCategories/")
        || path.starts_with("/api/videoLabels/")
        || path.starts_with("/api/portVideo/")
    {
        return TrafficRouteCategory::BsbPrefixRead;
    }
    if matches!(
        path,
        "/api/skipSegments"
            | "/api/lockCategories"
            | "/api/lockReason"
            | "/api/videoLabels"
            | "/api/searchSegments"
            | "/api/segmentInfo"
            | "/api/segmentID"
            | "/api/chapterNames"
            | "/api/userInfo"
            | "/api/getUserInfo"
            | "/api/userStats"
            | "/api/isUserVIP"
            | "/api/getViewsForUser"
            | "/api/getSavedTimeForUser"
            | "/api/userID"
            | "/api/getTotalStats"
            | "/api/getDaysSavedFormatted"
            | "/api/getUsername"
            | "/api/capabilities"
            | "/api/ota"
            | "/api/portVideo"
            | "/api/status"
            | "/api/ready"
    ) || path.starts_with("/api/status/")
    {
        return TrafficRouteCategory::BsbDirectRead;
    }
    TrafficRouteCategory::StatsAndUiRead
}

/// `node;dur=12, queue;dur=8`: how many milliseconds the answer took in this program, and how
/// many of them the request waited for its turn to read the database.
fn server_timing(took: std::time::Duration, queue: std::time::Duration) -> String {
    let ms = |d: std::time::Duration| (d.as_micros() + 500) / 1000;
    format!("node;dur={}, queue;dur={}", ms(took), ms(queue))
}

/// Lock-free outer HTTP middleware recording local-only traffic counters, 8-bucket latency
/// histogram, 60-minute ring buffer, and zero-PII slow/429/5xx audit entries. It also tells the
/// client how long the node took (`Server-Timing`).
pub async fn track_local_http_traffic(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let started = std::time::Instant::now();
    let raw_path = req.uri().path();
    let norm_path = crate::api::normalize_legacy_api_path(raw_path);
    let eff_path = norm_path.as_deref().unwrap_or(raw_path);
    let method_static = static_http_method(req.method());
    let category = classify_route(req.method(), eff_path);
    let route_tpl = AuditRouteTemplate::from_path(eff_path);
    // (A submission goes to the address of a lookup, and so does what a browser asks before it.)
    let is_lookup = route_tpl.is_lookup()
        && category != TrafficRouteCategory::BridgeSubmit
        && *req.method() != Method::OPTIONS;
    if let Some(accept) = req.headers().get(header::ACCEPT).and_then(|v| v.to_str().ok()) {
        state.traffic.clients.record(accept);
    }

    let (mut resp, counted) = crate::logging::with_request_clock(next.run(req)).await;
    let took = started.elapsed();
    // (Queries that wait side by side count each on its own.)
    let queue = counted.queue.min(took);
    if let Ok(v) = HeaderValue::from_str(&server_timing(took, queue)) {
        resp.headers_mut().insert(super::SERVER_TIMING_HEADER, v);
    }
    let duration_ms = took.as_millis() as u64;
    let status = resp.status().as_u16();
    let bytes_out = resp
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| resp.body().size_hint().exact())
        .unwrap_or(0);
    state
        .traffic
        .record_http(category, status, bytes_out, duration_ms, state.now_ms());
    state
        .traffic
        .queue_sum_us
        .fetch_add(queue.as_micros() as u64, Ordering::Relaxed);
    let answered = resp.status().is_success() || matches!(status, 304 | 404);
    if answered && is_lookup {
        state.traffic.record_lookup(took, queue, state.now_ms());
    }

    let expected_ota_503 =
        status == 503 && resp.extensions().get::<ExpectedOtaDisabled503>().is_some();
    if status >= 500 && !expected_ota_503 {
        state
            .metrics
            .http_5xx_faults_total
            .fetch_add(1, Ordering::Relaxed);
        if !matches!(
            route_tpl,
            AuditRouteTemplate::FedGenesisManifest | AuditRouteTemplate::FedGenesisChunk
        ) {
            let reason = resp
                .extensions()
                .get::<AuditReason>()
                .map(|r| r.0)
                .unwrap_or(if status == 503 {
                    "service_unavailable"
                } else {
                    "internal_error"
                });
            let kind = if status == 503 {
                AuditKind::Http503Gate
            } else {
                AuditKind::Http5xxFault
            };
            state.audit.record(AuditInput::http(
                kind,
                route_tpl,
                method_static,
                status,
                duration_ms,
                bytes_out,
                reason,
            ));
        }
    } else if status == 429 {
        if !matches!(route_tpl, AuditRouteTemplate::FedGenesisChunk) {
            let reason = resp
                .extensions()
                .get::<AuditReason>()
                .map(|r| r.0)
                .unwrap_or("rate_limited");
            state.audit.record(AuditInput::http(
                AuditKind::Http429RateLimited,
                route_tpl,
                method_static,
                status,
                duration_ms,
                bytes_out,
                reason,
            ));
        }
    } else if !expected_ota_503
        && state.audit.slow_request_ms > 0
        // (Proof of work the node computed for the request is not slowness.)
        && took.saturating_sub(counted.server_pow).as_millis() as u64 > state.audit.slow_request_ms
    {
        state.audit.record(AuditInput::http(
            AuditKind::SlowRequest,
            route_tpl,
            method_static,
            status,
            duration_ms,
            bytes_out,
            // (Which of the two says what to do about it: too much at once, or a slow query.)
            if queue * 2 > took { "slow_queue" } else { "slow_request" },
        ));
    }

    resp
}

#[cfg(target_os = "linux")]
fn read_process_rss_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn read_process_rss_bytes() -> Option<u64> {
    None
}

#[derive(Debug, Serialize)]
pub struct LocalMonitorEventDto {
    pub ingest_seq: u64,
    pub event_id: String,
    pub kind: String,
    pub origin: String,
    pub author: String,
    pub author_name: String,
    pub actor_kind: &'static str,
    pub actor_id: String,
    pub actor_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via_node_pubkey: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via_node_name: Option<String>,
    pub created_at: u64,
    pub received_at: u64,
    pub video_id: Option<String>,
    pub target_uuid: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LocalMonitorTrafficCategories {
    pub bsb_prefix_reads: u64,
    pub bsb_direct_reads: u64,
    pub stats_and_ui_reads: u64,
    pub bridge_submits: u64,
    pub bridge_votes: u64,
    pub view_pings: u64,
    pub native_mesh_reads: u64,
    pub native_mesh_writes: u64,
    pub federation_rpc: u64,
}

#[derive(Debug, Serialize)]
pub struct LocalMonitorTrafficStatuses {
    pub s2xx: u64,
    pub s4xx: u64,
    pub s429: u64,
    pub s5xx: u64,
}

#[derive(Debug, Serialize)]
pub struct LocalMonitorTraffic {
    pub total_requests: u64,
    pub total_bytes_out: u64,
    pub categories: LocalMonitorTrafficCategories,
    pub statuses: LocalMonitorTrafficStatuses,
    pub minute_series: Vec<TrafficMinutePoint>,
}

#[derive(Debug, Serialize)]
pub struct LocalMonitorCache {
    pub hits: u64,
    pub misses: u64,
    pub hit_rate_pct: f64,
    pub entries: usize,
    pub pending_views_buffer: usize,
}

#[derive(Debug, Serialize)]
pub struct LocalMonitorResources {
    pub rss_bytes: Option<u64>,
    pub db_file_bytes: Option<u64>,
    pub wal_file_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct LocalMonitorResponse {
    pub scope: &'static str,
    pub generated_at: String,
    pub now_ms: u64,
    pub uptime_secs: u64,
    pub node_pubkey: String,
    pub node_name: String,
    pub version: String,
    pub traffic: LocalMonitorTraffic,
    pub cache: LocalMonitorCache,
    pub resources: LocalMonitorResources,
    pub logs_dropped_total: u64,
    /// Whether `recent_audit_logs` is filled in: only for requests carrying `local_api_token`.
    pub audit_logs_visible: bool,
    pub recent_audit_logs: Vec<AuditLogEntryDto>,
    /// Requests of the browser extension since the node started, by where the copy came from,
    /// browser, system and version: like the audit log, only with `local_api_token`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_clients: Option<crate::state::ExtensionClientsView>,
    pub recent_events: Vec<LocalMonitorEventDto>,
}

/// Local-only real-time monitoring, HTTP traffic breakdown, resource usage & recent signed event stream.
///
/// The numbers are open to everyone; the audit log (visitors' `User-Agent`s, refused signatures,
/// quarantined peers) is for the operator and needs `Authorization: Bearer <local_api_token>`.
pub async fn get_local_monitor(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let audit_logs_visible = crate::api::bsb::has_local_api_token(&state, &headers);
    let now_ms = state.now_ms();
    let t = &state.traffic;
    let hits = t.stats_cache_hits.load(Ordering::Relaxed);
    let misses = t.stats_cache_misses.load(Ordering::Relaxed);
    let hit_rate_pct = if hits + misses > 0 {
        (hits as f64 * 100.0) / ((hits + misses) as f64)
    } else {
        0.0
    };

    let (db_file_bytes, wal_file_bytes) = match state.db.reader.backend_kind() {
        crate::db::backend::StorageBackendKind::Sqlite => {
            let db_path = state.config.node.db_path.clone();
            let db_bytes = std::fs::metadata(&db_path).ok().map(|m| m.len());
            let mut wal_os = OsString::from(db_path.as_os_str());
            wal_os.push("-wal");
            let wal_bytes = std::fs::metadata(&wal_os).ok().map(|m| m.len());
            (db_bytes, wal_bytes)
        }
        crate::db::backend::StorageBackendKind::Postgres => {
            use crate::db::backend::DbConnExt;
            let db_bytes = state
                .db
                .reader
                .with_db(|conn| {
                    let sz: i64 = conn.query_row(
                        "SELECT pg_database_size(current_database())",
                        crate::sql_params![],
                        |r| r.get(0),
                    )?;
                    Ok(sz.max(0) as u64)
                })
                .await
                .ok();
            (db_bytes, None)
        }
    };

    let policy = state.stats_policy();
    let self_pk = state.node_kp.pubkey_hex();
    let self_bridge_pk = state.bridge_kp.pubkey_hex();
    let self_pk_q = self_pk.clone();
    let (self_node_name, recent_events) = match state
        .db
        .reader
        .with_db(move |conn| {
            let list = repo::query_recent_events(conn, 40)?;
            let (mut census_nodes, mut bridge_owners) =
                db_census::resolve_census_nodes_and_bridges(conn, &policy)?;
            if !policy.trust.is_banned(&self_pk_q) {
                census_nodes.insert(self_pk_q.clone());
                if self_bridge_pk != self_pk_q && !policy.trust.is_banned(&self_bridge_pk) {
                    bridge_owners
                        .entry(self_bridge_pk.clone())
                        .or_insert_with(|| self_pk_q.clone());
                }
            }

            let mut pks: Vec<String> = Vec::with_capacity(list.len() * 2 + 1);
            let mut legacy_ids: Vec<String> = Vec::with_capacity(list.len());
            pks.push(self_pk_q.clone());
            for r in &list {
                pks.push(r.author.clone());
                if let Some(owner_pk) = bridge_owners.get(&r.author) {
                    pks.push(owner_pk.clone());
                }
                if let Some(ref lh) = r.legacy_user_hash {
                    let trimmed = lh.trim();
                    if !trimmed.is_empty() {
                        legacy_ids.push(trimmed.to_string());
                    }
                }
            }

            let profiles = db_profiles::load_display_profiles_for_subjects(
                conn,
                &policy.trust,
                Some(&self_bridge_pk),
                &pks,
                &legacy_ids,
            )?;
            let self_name = profiles.resolve_node_name(&self_pk_q);

            let mut gen_name_memo: std::collections::HashMap<String, Option<String>> =
                std::collections::HashMap::new();

            let mapped = list
                .into_iter()
                .map(|r| {
                    let owner_node_pk = bridge_owners.get(&r.author).cloned();
                    let raw_author_name = profiles.resolve_pubkey_name(&r.author);
                    let legacy_uid = r
                        .legacy_user_hash
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);

                    if let Some(uid) = legacy_uid {
                        let gen_fb = match gen_name_memo.get(&uid) {
                            Some(cached) => cached.clone(),
                            None => {
                                let looked =
                                    db_stats::lookup_genesis_user_name(conn, &uid, None)
                                        .ok()
                                        .flatten();
                                gen_name_memo.insert(uid.clone(), looked.clone());
                                looked
                            }
                        };
                        let (disp, has_custom) =
                            profiles.resolve_user_display(&uid, gen_fb.as_deref());
                        let actor_name = if has_custom { disp } else { String::new() };
                        let relay_pk = owner_node_pk.or_else(|| {
                            census_nodes.contains(&r.author).then(|| r.author.clone())
                        });
                        let relay_name = relay_pk.as_deref().and_then(|npk| {
                            let n = profiles.resolve_node_name(npk);
                            (!n.is_empty()).then_some(n)
                        });
                        let author_name = if !actor_name.is_empty() {
                            actor_name.clone()
                        } else if !raw_author_name.is_empty() {
                            raw_author_name
                        } else {
                            relay_name.clone().unwrap_or_default()
                        };
                        LocalMonitorEventDto {
                            ingest_seq: r.ingest_seq,
                            event_id: r.event_id,
                            kind: r.kind,
                            origin: r.origin,
                            author: r.author,
                            author_name,
                            actor_kind: "user",
                            actor_id: uid,
                            actor_name,
                            via_node_pubkey: relay_pk,
                            via_node_name: relay_name,
                            created_at: r.created_at,
                            received_at: r.received_at,
                            video_id: r.video_id,
                            target_uuid: r.target_uuid,
                        }
                    } else {
                        let eff_node_pk = owner_node_pk
                            .filter(|npk| census_nodes.contains(npk))
                            .or_else(|| census_nodes.contains(&r.author).then(|| r.author.clone()));
                        if let Some(npk) = eff_node_pk {
                            let n_name = profiles.resolve_node_name(&npk);
                            let actor_name = if !n_name.is_empty() {
                                n_name
                            } else {
                                raw_author_name.clone()
                            };
                            LocalMonitorEventDto {
                                ingest_seq: r.ingest_seq,
                                event_id: r.event_id,
                                kind: r.kind,
                                origin: r.origin,
                                author: r.author,
                                author_name: actor_name.clone(),
                                actor_kind: "node",
                                actor_id: npk,
                                actor_name,
                                via_node_pubkey: None,
                                via_node_name: None,
                                created_at: r.created_at,
                                received_at: r.received_at,
                                video_id: r.video_id,
                                target_uuid: r.target_uuid,
                            }
                        } else {
                            LocalMonitorEventDto {
                                ingest_seq: r.ingest_seq,
                                event_id: r.event_id,
                                kind: r.kind,
                                origin: r.origin,
                                author: r.author.clone(),
                                author_name: raw_author_name.clone(),
                                actor_kind: "user",
                                actor_id: r.author,
                                actor_name: raw_author_name,
                                via_node_pubkey: None,
                                via_node_name: None,
                                created_at: r.created_at,
                                received_at: r.received_at,
                                video_id: r.video_id,
                                target_uuid: r.target_uuid,
                            }
                        }
                    }
                })
                .collect::<Vec<_>>();
            Ok((self_name, mapped))
        })
        .await
    {
        Ok(pair) => pair,
        Err(e) => {
            error!("get_local_monitor db error: {e}");
            (String::new(), Vec::new())
        }
    };

    let body = LocalMonitorResponse {
        scope: "local_only",
        generated_at: unix_ms_to_rfc3339_utc(now_ms),
        now_ms,
        uptime_secs: state.started_at.elapsed().as_secs(),
        node_pubkey: self_pk,
        node_name: self_node_name,
        version: env!("CARGO_PKG_VERSION").to_string(),
        traffic: LocalMonitorTraffic {
            total_requests: t.responses_total.load(Ordering::Relaxed),
            total_bytes_out: t.response_bytes_total.load(Ordering::Relaxed),
            categories: LocalMonitorTrafficCategories {
                bsb_prefix_reads: t.bsb_prefix_reads.load(Ordering::Relaxed),
                bsb_direct_reads: t.bsb_direct_reads.load(Ordering::Relaxed),
                stats_and_ui_reads: t.stats_and_ui_reads.load(Ordering::Relaxed),
                bridge_submits: t.bridge_submits.load(Ordering::Relaxed),
                bridge_votes: t.bridge_votes.load(Ordering::Relaxed),
                view_pings: t.view_pings.load(Ordering::Relaxed),
                native_mesh_reads: t.native_mesh_reads.load(Ordering::Relaxed),
                native_mesh_writes: t.native_mesh_writes.load(Ordering::Relaxed),
                federation_rpc: t.federation_rpc.load(Ordering::Relaxed),
            },
            statuses: LocalMonitorTrafficStatuses {
                s2xx: t.status_2xx.load(Ordering::Relaxed),
                s4xx: t.status_4xx.load(Ordering::Relaxed),
                s429: t.status_429.load(Ordering::Relaxed),
                s5xx: t.status_5xx.load(Ordering::Relaxed),
            },
            minute_series: t.snapshot_minute_series(now_ms),
        },
        cache: LocalMonitorCache {
            hits,
            misses,
            hit_rate_pct,
            entries: state.stats_cache.len(),
            pending_views_buffer: state.view_buffer.len(),
        },
        resources: LocalMonitorResources {
            rss_bytes: read_process_rss_bytes(),
            db_file_bytes,
            wal_file_bytes,
        },
        logs_dropped_total: state.metrics.logs_dropped_total.load(Ordering::Relaxed),
        audit_logs_visible,
        recent_audit_logs: if audit_logs_visible {
            state.audit.snapshot_recent()
        } else {
            Vec::new()
        },
        extension_clients: audit_logs_visible.then(|| state.traffic.clients.view()),
        recent_events,
    };

    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(body),
    )
        .into_response()
}
