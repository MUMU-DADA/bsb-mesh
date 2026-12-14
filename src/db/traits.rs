//! Backend-agnostic domain repository traits separating upper-layer API, federation, and CLI code
//! from concrete storage engines (`SQLite`, `PostgreSQL`, etc.).

use crate::config::Config;
use crate::council::{ChainState, CouncilEvent, CouncilRules};
use crate::db::genesis::{GenesisImportReport, GenesisVerifyReport};
use crate::db::node_census::{
    LocalNodeCensusDraft, NodeCensusRollupPage, NodeCensusSummary, NodeContributionResponse,
    NodeLeaderboardSort, NodeStatsResponse,
};
use crate::db::profiles::{DisplayProfileMap, DisplayProfilePage};
use crate::db::repo::{BsbSegmentDto, DbNetworkBreakdown, EventPage, SegmentBrief, VoterState};
use crate::db::stats::{
    BsbCommunityStatsResponse, BsbContributionStatsResponse, BsbLeaderboardResponse,
    BsbLockCategoriesByHashItem, BsbOverviewResponse, BsbSegmentInfoItem, BsbUserInfoSummary,
    LeaderboardFilter, LeaderboardSort, RollupPage, StatsPolicyFilter, StatsRollupSummary,
    TotalStatsSummary,
};
use crate::db::{IngestOutcome, IngestSource, LocalRollupDraft, RollupMergeOutcome};
use crate::protocol::{
    NodeCensusEntry, ProfileSubjectKind, SignedDisplayProfile, SignedEvent, SignedNodeCensusRollup,
    SignedStatsRollup, TrustAction,
};
use crate::trust::TrustSnapshot;
use anyhow::Result;
use serde_json::Value;
use std::future::Future;
use std::path::Path;

/// Recent signed event metadata returned by [`EventStore::store_query_recent_events_monitor`].
#[derive(Debug, Clone)]
pub struct RecentEventRow {
    pub ingest_seq: u64,
    pub event_id: String,
    pub kind: String,
    pub origin: String,
    pub author: String,
    pub legacy_user_hash: Option<String>,
    pub created_at: u64,
    pub received_at: u64,
    pub video_id: Option<String>,
    pub target_uuid: Option<String>,
}

/// 1. Genesis baseline import, verification, and fingerprint reading across storage backends.
pub trait GenesisStore {
    fn import_genesis(
        cfg: &Config,
        zip_path: &Path,
        expected: Option<&str>,
    ) -> Result<GenesisImportReport>;

    fn verify_genesis(cfg: &Config) -> Result<GenesisVerifyReport>;

    fn read_genesis_fingerprint(cfg: &Config) -> Result<Option<String>>;
}

/// 2. Append-only signed event log & federation cursor store.
pub trait EventStore {
    fn store_ingest_events(
        &self,
        events: Vec<(SignedEvent, u8, Vec<u8>)>,
        source: IngestSource,
    ) -> impl Future<Output = Result<IngestOutcome>> + Send;

    fn store_query_events_since_seq(
        &self,
        since_seq: u64,
        limit: usize,
    ) -> impl Future<Output = Result<EventPage>> + Send;

    fn store_query_events_by_ids(
        &self,
        ids: Vec<String>,
    ) -> impl Future<Output = Result<Vec<SignedEvent>>> + Send;

    fn store_query_events_by_bucket(
        &self,
        bucket_prefix: String,
        after_id: Option<String>,
        limit: usize,
    ) -> impl Future<Output = Result<EventPage>> + Send;

    fn store_query_recent_events_monitor(
        &self,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<RecentEventRow>>> + Send;

    fn store_query_network_breakdown(
        &self,
    ) -> impl Future<Output = Result<DbNetworkBreakdown>> + Send;

    fn store_load_peer_cursor(
        &self,
        peer_url: String,
    ) -> impl Future<Output = Result<(String, u64, u32, u32)>> + Send;

    fn store_update_peer_cursor(
        &self,
        peer_url: String,
        peer_pubkey: String,
        last_seq: u64,
        fail_count: u32,
        bad_score: u32,
    ) -> impl Future<Output = Result<()>> + Send;
}

/// 3. Materialized segment view & BSB query/bridge precondition store.
pub trait SegmentViewStore {
    fn store_query_by_hash_prefix(
        &self,
        prefix: String,
        categories: Vec<String>,
        action_types: Vec<String>,
        service: String,
    ) -> impl Future<Output = Result<Vec<(String, String, Vec<BsbSegmentDto>)>>> + Send;

    fn store_query_by_video_id(
        &self,
        video_id: String,
        cid: Option<String>,
        categories: Vec<String>,
        action_types: Vec<String>,
        service: String,
    ) -> impl Future<Output = Result<Vec<BsbSegmentDto>>> + Send;

    fn store_query_segment_info(
        &self,
        policy: StatsPolicyFilter,
        uuids: Vec<String>,
        own_bridge_pubkey: String,
    ) -> impl Future<Output = Result<Vec<BsbSegmentInfoItem>>> + Send;

    fn store_query_lock_categories(
        &self,
        trust: TrustSnapshot,
        video_id: String,
        action_types: Vec<String>,
        service: String,
    ) -> impl Future<Output = Result<(String, Vec<String>)>> + Send;

    fn store_query_lock_categories_by_hash(
        &self,
        trust: TrustSnapshot,
        prefix: String,
        action_types: Vec<String>,
        service: String,
    ) -> impl Future<Output = Result<Vec<BsbLockCategoriesByHashItem>>> + Send;

    fn store_segment_brief(
        &self,
        segment_id: String,
    ) -> impl Future<Output = Result<Option<SegmentBrief>>> + Send;

    fn store_voter_state(
        &self,
        author: String,
        target_uuid: String,
        legacy_user_hash: Option<String>,
    ) -> impl Future<Output = Result<VoterState>> + Send;
}

/// 4. Skip statistics & community leaderboard CRDT store.
pub trait StatsStore {
    fn store_flush_views(
        &self,
        items: Vec<(String, String, u64)>,
        max_entries: usize,
    ) -> impl Future<Output = Result<Vec<LocalRollupDraft>>> + Send;

    fn store_recover_unsigned_local_drafts(
        &self,
        max_entries: usize,
    ) -> impl Future<Output = Result<Vec<LocalRollupDraft>>> + Send;

    fn store_local_stats_rollup(
        &self,
        rollup: SignedStatsRollup,
        suite: u8,
        pubkey: Vec<u8>,
    ) -> impl Future<Output = Result<bool>> + Send;

    fn store_merge_stats_rollups(
        &self,
        rollups: Vec<(SignedStatsRollup, u8, Vec<u8>)>,
    ) -> impl Future<Output = Result<RollupMergeOutcome>> + Send;

    fn store_query_stats_root_hash(
        &self,
        policy: StatsPolicyFilter,
    ) -> impl Future<Output = Result<String>> + Send;

    fn store_query_stats_rollup_summary(
        &self,
        policy: StatsPolicyFilter,
    ) -> impl Future<Output = Result<StatsRollupSummary>> + Send;

    fn store_query_eligible_rollups_page(
        &self,
        since_date: String,
        since_seq: u64,
        policy: StatsPolicyFilter,
        limit: usize,
    ) -> impl Future<Output = Result<RollupPage>> + Send;

    fn store_query_total_stats(
        &self,
        policy: StatsPolicyFilter,
    ) -> impl Future<Output = Result<TotalStatsSummary>> + Send;

    fn store_query_bsb_overview(
        &self,
        policy: StatsPolicyFilter,
        collection_enabled: bool,
        collection_started_date: String,
        now_ms: u64,
        days: usize,
        events_root_xor: String,
    ) -> impl Future<Output = Result<BsbOverviewResponse>> + Send;

    fn store_query_bsb_leaderboard(
        &self,
        policy: StatsPolicyFilter,
        sort: LeaderboardSort,
        filter: LeaderboardFilter,
        page: usize,
        limit: usize,
        now_ms: u64,
    ) -> impl Future<Output = Result<BsbLeaderboardResponse>> + Send;

    fn store_query_bsb_community_stats(
        &self,
        policy: StatsPolicyFilter,
        collection_enabled: bool,
        collection_started_date: String,
        now_ms: u64,
    ) -> impl Future<Output = Result<BsbCommunityStatsResponse>> + Send;

    fn store_query_bsb_contribution_stats(
        &self,
        policy: StatsPolicyFilter,
        public_user_id: String,
        door_alias: String,
        now_ms: u64,
    ) -> impl Future<Output = Result<BsbContributionStatsResponse>> + Send;

    fn store_query_bsb_username(
        &self,
        trust: TrustSnapshot,
        public_user_id: String,
    ) -> impl Future<Output = Result<String>> + Send;

    fn store_query_bsb_user_info(
        &self,
        policy: StatsPolicyFilter,
        public_user_id: String,
        door_alias: String,
    ) -> impl Future<Output = Result<BsbUserInfoSummary>> + Send;

    fn store_query_bsb_user_stats(
        &self,
        policy: StatsPolicyFilter,
        public_user_id: String,
        door_alias: String,
        include_categories: bool,
        include_actions: bool,
    ) -> impl Future<Output = Result<Value>> + Send;
}

/// 5. Network-wide node census & per-node contribution CRDT store.
pub trait NodeCensusStore {
    fn store_upsert_local_node_witnesses(
        &self,
        items: Vec<(String, NodeCensusEntry)>,
        sign_now: bool,
        max_entries: usize,
    ) -> impl Future<Output = Result<Vec<LocalNodeCensusDraft>>> + Send;

    fn store_recover_unsigned_local_node_census(
        &self,
        max_entries: usize,
    ) -> impl Future<Output = Result<Vec<LocalNodeCensusDraft>>> + Send;

    fn store_local_node_census_rollup(
        &self,
        rollup: SignedNodeCensusRollup,
        suite: u8,
        pubkey: Vec<u8>,
    ) -> impl Future<Output = Result<bool>> + Send;

    fn store_merge_node_census_rollups(
        &self,
        rollups: Vec<(SignedNodeCensusRollup, u8, Vec<u8>)>,
    ) -> impl Future<Output = Result<RollupMergeOutcome>> + Send;

    fn store_query_nodes_root_hash(
        &self,
        policy: StatsPolicyFilter,
    ) -> impl Future<Output = Result<String>> + Send;

    fn store_query_node_census_summary(
        &self,
        policy: StatsPolicyFilter,
        now_ms: u64,
    ) -> impl Future<Output = Result<NodeCensusSummary>> + Send;

    fn store_query_eligible_node_census_page(
        &self,
        since_date: String,
        since_seq: u64,
        policy: StatsPolicyFilter,
        limit: usize,
    ) -> impl Future<Output = Result<NodeCensusRollupPage>> + Send;

    fn store_query_node_stats(
        &self,
        policy: StatsPolicyFilter,
        now_ms: u64,
        days: usize,
        sort: NodeLeaderboardSort,
        page: usize,
        limit: usize,
        events_root_xor: String,
        stats_root_hash: String,
    ) -> impl Future<Output = Result<NodeStatsResponse>> + Send;

    fn store_query_node_contribution(
        &self,
        policy: StatsPolicyFilter,
        node_pubkey: String,
        now_ms: u64,
        days: usize,
    ) -> impl Future<Output = Result<Option<NodeContributionResponse>>> + Send;
}

/// 6. Council governance records & anchor attestation store.
pub trait CouncilStore {
    fn store_refresh_trust_expiry(&self) -> impl Future<Output = Result<usize>> + Send;

    fn store_latest_pubkey_attestation(
        &self,
        author: String,
        subject: String,
    ) -> impl Future<Output = Result<Option<(u64, TrustAction)>>> + Send;

    fn store_load_council_wanted(
        &self,
        wanted: crate::council::Wanted,
    ) -> impl Future<Output = Result<Vec<CouncilEvent>>> + Send;

    fn store_load_council_history(
        &self,
        rules: CouncilRules,
        chain: ChainState,
    ) -> impl Future<Output = Result<Vec<CouncilEvent>>> + Send;

    fn store_load_all_council_records(&self) -> impl Future<Output = Result<Vec<CouncilEvent>>> + Send;
}

/// 7. Mutable display-name overlay (`display_profiles`) CRDT store.
pub trait ProfileStore {
    fn store_merge_display_profiles(
        &self,
        profiles: Vec<(SignedDisplayProfile, u8, Vec<u8>)>,
    ) -> impl Future<Output = Result<RollupMergeOutcome>> + Send;

    fn store_query_subject_profile_state(
        &self,
        trust: TrustSnapshot,
        kind: ProfileSubjectKind,
        subject_id: String,
    ) -> impl Future<Output = Result<Option<(u32, String)>>> + Send;

    fn store_query_profiles_since_seq(
        &self,
        trust: TrustSnapshot,
        since_seq: u64,
        limit: usize,
    ) -> impl Future<Output = Result<DisplayProfilePage>> + Send;

    fn store_query_profiles_summary(
        &self,
        trust: TrustSnapshot,
    ) -> impl Future<Output = Result<(usize, String)>> + Send;

    fn store_load_display_profiles_map(
        &self,
        trust: TrustSnapshot,
    ) -> impl Future<Output = Result<DisplayProfileMap>> + Send;
}
