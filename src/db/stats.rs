use crate::db::backend::{DbConn, DbConnExt, SqlDialect, SqlParam};
use crate::db::profiles::{
    load_display_profiles_for_contributors, load_display_profiles_for_subjects,
    load_known_node_identities, query_one_dynamic_display_name_with_local, NodeIdentityMeta,
};
use crate::network::{ROLLUP_MAX_SKIPS_PER_NODE_DAY, ROLLUP_MAX_SKIPS_PER_SEGMENT};
use crate::protocol::{
    cst_date_bounds_ms, last_n_cst_dates, unix_ms_to_cst_date, unix_ms_to_rfc3339_utc,
    SignedStatsRollup, TrustAttestPayload, TrustSubjectType,
};
use crate::sql_params;
use crate::trust::{normalize_legacy_user_id, TrustSnapshot};
use anyhow::Result;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, RwLock,
};

const MAX_GENESIS_LOOKUP_CACHE_ENTRIES: usize = 250_000;
/// Above this many segments an account's sums come from the summary tables, and of its genesis
/// segments only some are listed: reading them all is one random disk read for each.
pub(crate) const CONTRIBUTOR_ROWS_CAP: i64 = 5_000;
/// The same on a hard disk, which manages about a hundred such reads a second.
pub(crate) const CONTRIBUTOR_ROWS_CAP_HDD: i64 = 300;

/// Parse an opaque keyset pagination cursor `"<time_submitted_ms>:<segment_id>"`.
pub fn parse_segment_cursor(raw: Option<&str>) -> Option<(i64, String)> {
    let s = raw?.trim();
    if s.is_empty() || s.len() > 192 {
        return None;
    }
    let (ts_str, seg_id) = s.split_once(':')?;
    let ts: i64 = ts_str.parse().ok()?;
    let id = seg_id.trim();
    if id.is_empty() || id.len() > 128 {
        return None;
    }
    Some((ts, id.to_string()))
}

#[inline]
pub fn format_segment_cursor(time_submitted_ms: i64, segment_id: &str) -> String {
    format!("{time_submitted_ms}:{segment_id}")
}

const MAX_VALID_SEG_DURATION_MS: i64 = 86_400_000;
/// A valid date that sorts before every day a report can be about.
pub const EARLIEST_STAT_DATE: &str = "1970-01-01";

/// The network-wide rule for which skip reports count, applied by every statistics query.
///
/// Skip counts come from anonymous viewers, so no node can check another node's numbers. What every
/// node *can* check is who reported them: only reports signed by anchor nodes are counted (a node that
/// stops being one vanishes from every total, retroactively), each within the same fixed caps. The rule
/// has no per-node input, so all nodes holding the same reports show the same totals, and
/// `stats_root_hash` lets any two nodes confirm that they do.
#[derive(Clone)]
pub struct StatsPolicyFilter {
    /// Only used to split telemetry into "reported by this node" and "by others".
    pub self_pubkey: String,
    /// Optional local bridge pubkey, allowing unvouched community nodes to resolve their own
    /// locally-signed `LegacyUser` display names on local BSB read APIs without affecting
    /// canonical federated root hashes.
    pub self_bridge_pubkey: Option<String>,
    /// Current `network_id` used to cryptographically verify `bridge_bind_sig` proofs inside
    /// `daily_node_census` before attributing bridged submissions to a node.
    pub network_id: String,
    pub trust: TrustSnapshot,
    pub max_seg_skips: u64,
    pub max_node_daily_skips: u64,
    /// First day covered by `stats_root_hash`. Reports of every day count and are synced, so this
    /// is the beginning of time: the root hash covers exactly what the totals are computed from.
    pub active_since_date: String,
    /// Keys switched off by their owners: left out of the leaderboards (the totals keep them).
    pub deactivated: std::sync::Arc<HashSet<String>>,
}

impl StatsPolicyFilter {
    pub fn new(self_pubkey: String, trust: TrustSnapshot) -> Self {
        let active_since_date = EARLIEST_STAT_DATE.to_string();
        Self {
            self_pubkey,
            self_bridge_pubkey: None,
            network_id: String::new(),
            trust,
            max_seg_skips: ROLLUP_MAX_SKIPS_PER_SEGMENT,
            max_node_daily_skips: ROLLUP_MAX_SKIPS_PER_NODE_DAY,
            active_since_date,
            deactivated: Default::default(),
        }
    }

    pub fn with_deactivated(mut self, keys: std::sync::Arc<HashSet<String>>) -> Self {
        self.deactivated = keys;
        self
    }

    pub fn with_self_bridge(mut self, bridge_pubkey: String) -> Self {
        self.self_bridge_pubkey = Some(bridge_pubkey);
        self
    }

    pub fn with_network_id(mut self, network_id: String) -> Self {
        self.network_id = network_id;
        self
    }

    /// Does this node's report count? The same answer on every node of the network.
    pub fn is_node_eligible(&self, node_pubkey: &str) -> bool {
        self.trust.is_anchor(node_pubkey)
    }

    pub fn clamp_skips(&self, _node_pubkey: &str, raw_skips: u64) -> u64 {
        raw_skips.min(self.max_seg_skips)
    }
}

/// The first day skip counts exist for, as the statistics pages show it: the earliest day any
/// counted report is about. Which reports count is a network-wide rule, so all nodes holding the
/// same reports show the same day, and a day goes away together with the anchor node that
/// reported it. While no report counts at all, that is today (Asia/Shanghai): nothing about the
/// node that answers (when it was first started, how it is configured) enters into it.
pub fn collection_started_date<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    now_ms: u64,
) -> Result<String> {
    let mut earliest: Option<String> = None;
    conn.query_each(
        "SELECT node_pubkey, MIN(stat_date) FROM stats_rollups GROUP BY node_pubkey",
        sql_params![],
        |r| {
            let node: String = r.get(0)?;
            let Some(day) = r.get::<Option<String>>(1)? else {
                return Ok(());
            };
            if !policy.is_node_eligible(&node) {
                return Ok(());
            }
            if earliest.as_deref().map(|e| day.as_str() < e).unwrap_or(true) {
                earliest = Some(day);
            }
            Ok(())
        },
    )?;
    Ok(earliest.unwrap_or_else(|| unix_ms_to_cst_date(now_ms)))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatsRollupSummary {
    pub reporting_nodes: usize,
    pub total_rollups: usize,
    pub local_skips: u64,
    pub federated_skips: u64,
    pub stats_root_hash: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TotalStatsSummary {
    pub contributors: u64,
    pub segments: u64,
    pub videos: u64,
    pub skips: u64,
    pub saved_ms: u64,
    pub total_events: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbOverviewTotals {
    pub contributors: u64,
    pub segments: u64,
    pub videos: u64,
    pub skips: u64,
    #[serde(rename = "savedMs")]
    pub saved_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbOverviewCollection {
    pub enabled: bool,
    #[serde(rename = "startedAt")]
    pub started_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbOverviewHistoryRow {
    pub date: String,
    pub submissions: u64,
    pub skips: Option<u64>,
    #[serde(rename = "savedMs")]
    pub saved_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbOverviewCategoryRow {
    pub category: String,
    pub segments: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbStatsFederationMeta {
    #[serde(rename = "reportingNodes")]
    pub reporting_nodes: usize,
    #[serde(rename = "trustedNodesOnly")]
    pub trusted_nodes_only: bool,
    #[serde(rename = "statsRootHash")]
    pub stats_root_hash: String,
    #[serde(rename = "eventsRootXor", skip_serializing_if = "Option::is_none")]
    pub events_root_xor: Option<String>,
    #[serde(rename = "nodesRootHash", skip_serializing_if = "Option::is_none")]
    pub nodes_root_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbOverviewResponse {
    #[serde(rename = "apiVersion")]
    pub api_version: u32,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    pub totals: BsbOverviewTotals,
    pub collection: BsbOverviewCollection,
    pub history: Vec<BsbOverviewHistoryRow>,
    pub categories: Vec<BsbOverviewCategoryRow>,
    pub federation: BsbStatsFederationMeta,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaderboardSort {
    Submissions,
    Saved,
    Skips,
}

impl LeaderboardSort {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.unwrap_or("submissions") {
            "submissions" => Ok(Self::Submissions),
            "saved" => Ok(Self::Saved),
            "skips" => Ok(Self::Skips),
            other => Err(format!(
                "invalid sort '{other}' (expected submissions | saved | skips)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Submissions => "submissions",
            Self::Saved => "saved",
            Self::Skips => "skips",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaderboardFilter {
    All,
    Users,
    Nodes,
}

impl LeaderboardFilter {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.unwrap_or("all") {
            "all" | "" => Ok(Self::All),
            "users" | "user" => Ok(Self::Users),
            "nodes" | "node" => Ok(Self::Nodes),
            other => Err(format!(
                "invalid filter '{other}' (expected all | users | nodes)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Users => "users",
            Self::Nodes => "nodes",
        }
    }

    #[inline]
    pub fn matches(&self, is_node: bool) -> bool {
        match self {
            Self::All => true,
            Self::Users => !is_node,
            Self::Nodes => is_node,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbLeaderboardRow {
    pub rank: usize,
    #[serde(rename = "publicUserID")]
    pub public_user_id: String,
    #[serde(rename = "userName")]
    pub user_name: String,
    #[serde(rename = "hasCustomName")]
    pub has_custom_name: bool,
    #[serde(rename = "isNode")]
    pub is_node: bool,
    #[serde(rename = "nodeRole", skip_serializing_if = "Option::is_none")]
    pub node_role: Option<String>,
    #[serde(rename = "isSeed", default, skip_serializing_if = "std::ops::Not::not")]
    pub is_seed: bool,
    pub submissions: u64,
    pub skips: u64,
    #[serde(rename = "savedMs")]
    pub saved_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbLeaderboardPagination {
    pub page: usize,
    pub limit: usize,
    pub total: usize,
    #[serde(rename = "totalPages")]
    pub total_pages: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbLeaderboardResponse {
    #[serde(rename = "apiVersion")]
    pub api_version: u32,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    pub sort: String,
    pub filter: String,
    pub rows: Vec<BsbLeaderboardRow>,
    pub pagination: BsbLeaderboardPagination,
    pub federation: BsbStatsFederationMeta,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbCommunityTotals {
    pub skips: u64,
    #[serde(rename = "savedMs")]
    pub saved_ms: u64,
    /// The people whose work counted today: the authors of the segments skipped today and
    /// everyone who submitted a new segment today, each once.
    pub contributors: u64,
    /// Of them, those who submitted a new segment today.
    #[serde(rename = "submittersToday")]
    pub submitters_today: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbCommunityTopSegment {
    pub uuid: String,
    #[serde(rename = "videoID")]
    pub video_id: String,
    pub cid: String,
    #[serde(rename = "startTime")]
    pub start_time: f64,
    #[serde(rename = "endTime")]
    pub end_time: f64,
    pub category: String,
    pub skips: u64,
    #[serde(rename = "savedMs")]
    pub saved_ms: u64,
    pub title: Option<String>,
    pub part: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbCommunityTopSaved {
    #[serde(rename = "publicUserID")]
    pub public_user_id: String,
    #[serde(rename = "userName")]
    pub user_name: String,
    #[serde(rename = "hasCustomName")]
    pub has_custom_name: bool,
    #[serde(rename = "isNode")]
    pub is_node: bool,
    #[serde(rename = "nodeRole", skip_serializing_if = "Option::is_none")]
    pub node_role: Option<String>,
    #[serde(rename = "isSeed", default, skip_serializing_if = "std::ops::Not::not")]
    pub is_seed: bool,
    pub skips: u64,
    #[serde(rename = "savedMs")]
    pub saved_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbCommunityTopSubmission {
    #[serde(rename = "publicUserID")]
    pub public_user_id: String,
    #[serde(rename = "userName")]
    pub user_name: String,
    #[serde(rename = "hasCustomName")]
    pub has_custom_name: bool,
    #[serde(rename = "isNode")]
    pub is_node: bool,
    #[serde(rename = "nodeRole", skip_serializing_if = "Option::is_none")]
    pub node_role: Option<String>,
    #[serde(rename = "isSeed", default, skip_serializing_if = "std::ops::Not::not")]
    pub is_seed: bool,
    pub submissions: u64,
    pub videos: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbCommunityStatsResponse {
    #[serde(rename = "apiVersion")]
    pub api_version: u32,
    pub today: String,
    pub timezone: String,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    #[serde(rename = "collectionStartedAt")]
    pub collection_started_at: Option<String>,
    pub totals: BsbCommunityTotals,
    #[serde(rename = "topSegments")]
    pub top_segments: Vec<BsbCommunityTopSegment>,
    #[serde(rename = "topSaved")]
    pub top_saved: Vec<BsbCommunityTopSaved>,
    #[serde(rename = "topSubmissions")]
    pub top_submissions: Vec<BsbCommunityTopSubmission>,
    pub federation: BsbStatsFederationMeta,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbContributionLifetime {
    pub submissions: u64,
    #[serde(rename = "skipSegments")]
    pub skip_segments: u64,
    #[serde(rename = "usedSegments")]
    pub used_segments: u64,
    pub skips: u64,
    #[serde(rename = "savedMs")]
    pub saved_ms: u64,
    #[serde(rename = "positiveSegments")]
    pub positive_segments: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbRecentSubmission {
    pub uuid: String,
    #[serde(rename = "videoID")]
    pub video_id: String,
    pub cid: String,
    #[serde(rename = "startTime")]
    pub start_time: f64,
    #[serde(rename = "endTime")]
    pub end_time: f64,
    pub category: String,
    pub title: Option<String>,
    pub part: Option<u32>,
    #[serde(rename = "timeSubmitted")]
    pub time_submitted: i64,
    #[serde(rename = "actionType")]
    pub action_type: String,
    pub skips: u64,
    pub status: String,
    pub positive: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbContributionStatsResponse {
    #[serde(rename = "apiVersion")]
    pub api_version: u32,
    #[serde(rename = "userName")]
    pub user_name: String,
    #[serde(rename = "hasCustomName")]
    pub has_custom_name: bool,
    #[serde(rename = "isNode")]
    pub is_node: bool,
    #[serde(rename = "nodeRole", skip_serializing_if = "Option::is_none")]
    pub node_role: Option<String>,
    #[serde(rename = "isSeed", default, skip_serializing_if = "std::ops::Not::not")]
    pub is_seed: bool,
    #[serde(rename = "todaySubmissions")]
    pub today_submissions: u64,
    pub lifetime: BsbContributionLifetime,
    #[serde(rename = "recentSubmissions")]
    pub recent_submissions: Vec<BsbRecentSubmission>,
    #[serde(rename = "hasMore")]
    pub has_more: bool,
    #[serde(rename = "nextCursor", skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    #[serde(rename = "mainnetSubmissions")]
    pub mainnet_submissions: u64,
    #[serde(rename = "totalListedSubmissions")]
    pub total_listed_submissions: u64,
    #[serde(rename = "genesisCapped", default, skip_serializing_if = "std::ops::Not::not")]
    pub genesis_capped: bool,
}

/// Deterministic duration contributing to `savedMs` (only `action_type == "skip"` saves watch time).
#[inline]
pub(crate) fn skip_duration_ms(action_type: &str, start_ms: i64, end_ms: i64) -> u64 {
    if action_type == "skip" && end_ms > start_ms {
        (end_ms - start_ms).min(MAX_VALID_SEG_DURATION_MS) as u64
    } else {
        0
    }
}

#[inline]
pub(crate) fn effective_contributor_id(contributor_id: String, author: String) -> String {
    if !contributor_id.is_empty() {
        contributor_id
    } else if let Some(stripped) = author.strip_prefix("genesis:") {
        stripped.to_string()
    } else {
        author
    }
}

/// Lookup one immutable genesis display name by `public_user_id` via PK/secondary index (O(log N)),
/// eliminating the need to hold hundreds of thousands of `user_names` rows in memory.
pub(crate) fn lookup_genesis_user_name<C: DbConn + ?Sized>(
    conn: &C,
    public_user_id: &str,
    service_filter: Option<&str>,
) -> Result<Option<String>> {
    if let Some(svc) = service_filter {
        conn.query_opt(
            "SELECT user_name FROM user_names WHERE scope = ?1 AND public_user_id = ?2 LIMIT 1",
            sql_params![svc, public_user_id],
            |r| r.get::<String>(0),
        )
    } else {
        conn.query_opt(
            "SELECT user_name FROM user_names WHERE public_user_id = ?1
             ORDER BY CASE WHEN scope = 'Bilibili' THEN 0 ELSE 1 END, scope ASC LIMIT 1",
            sql_params![public_user_id],
            |r| r.get::<String>(0),
        )
    }
}

/// [`lookup_genesis_user_name`] for a whole list at once: one query per 250 ids instead of one per
/// id (a leaderboard page or a today board names up to 40 people; on a slow disk or a database in
/// another container every round trip counts). Each id gets the same name the single lookup gives:
/// with a site, the name under that site (the primary key `(scope, public_user_id)`); without one,
/// the Bilibili name first, otherwise the one under the lowest scope (`idx_unames_uid`). Ids without
/// a genesis name are left out.
pub(crate) fn lookup_genesis_user_names<C: DbConn + ?Sized>(
    conn: &C,
    public_user_ids: &[String],
    service_filter: Option<&str>,
) -> Result<HashMap<String, String>> {
    let mut seen = HashSet::with_capacity(public_user_ids.len());
    let ids: Vec<&str> = public_user_ids
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty() && seen.insert(*s))
        .collect();
    let order = |scope: &str| (scope != "Bilibili", scope.to_string());
    let mut best: HashMap<String, (String, String)> = HashMap::with_capacity(ids.len());
    for chunk in ids.chunks(250) {
        let marks = (1..=chunk.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut params: Vec<SqlParam<'_>> = chunk.iter().map(|s| SqlParam::Text(s)).collect();
        let sql = match service_filter {
            Some(svc) => {
                params.push(SqlParam::Text(svc));
                format!(
                    "SELECT public_user_id, scope, user_name FROM user_names
                     WHERE scope = ?{} AND public_user_id IN ({marks})",
                    chunk.len() + 1
                )
            }
            None => format!(
                "SELECT public_user_id, scope, user_name FROM user_names
                 WHERE public_user_id IN ({marks})"
            ),
        };
        conn.query_each(&sql, &params, |r| {
            let uid: String = r.get(0)?;
            let scope: String = r.get(1)?;
            let name: String = r.get(2)?;
            let better = best.get(&uid).is_none_or(|(s, _)| order(&scope) < order(s));
            if better {
                best.insert(uid, (scope, name));
            }
            Ok(())
        })?;
    }
    Ok(best.into_iter().map(|(uid, (_, name))| (uid, name)).collect())
}

/// RAII read snapshot guard (`SAVEPOINT` on SQLite WAL, `REPEATABLE READ READ ONLY` transaction on
/// PostgreSQL) so multi-statement stats queries read one consistent MVCC snapshot without leaking.
pub(crate) struct ReadSnapshotGuard<'a, C: DbConn + ?Sized>(&'a C);

impl<'a, C: DbConn + ?Sized> ReadSnapshotGuard<'a, C> {
    pub(crate) fn enter(conn: &'a C) -> Result<Self> {
        match conn.dialect() {
            SqlDialect::Sqlite => conn.execute_batch("SAVEPOINT stats_snap;")?,
            SqlDialect::Postgres => {
                conn.execute_batch("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;")?;
            }
        }
        Ok(Self(conn))
    }
}

impl<C: DbConn + ?Sized> Drop for ReadSnapshotGuard<'_, C> {
    fn drop(&mut self) {
        match self.0.dialect() {
            SqlDialect::Sqlite => {
                let _ = self.0.execute_batch("RELEASE stats_snap;");
            }
            SqlDialect::Postgres => {
                let _ = self.0.execute_batch("COMMIT;");
            }
        }
    }
}

const GENESIS_STATS_BASELINE_SCHEMA_V: &str = "v1";

/// Compact immutable aggregates for one logical scope (`""` for all imported genesis sites combined,
/// or a canonical site name like `"Bilibili"` / `"YouTube"`).
///
/// Heavy per-video and per-contributor maps are NOT kept in RAM: delta video counts probe
/// `idx_seg_vid` on `segments_view`, and contributor counts / leaderboards stream from the
/// persisted indexed `genesis_stats_contributors` summary table.
#[derive(Debug, Clone, Default)]
pub struct ScopeStatsBaseline {
    pub all_segments: u64,
    pub not_hidden_segments: u64,
    pub all_base_views: i128,
    pub visible_segments: u64,
    pub visible_base_skips: u64,
    pub visible_base_saved_ms: u64,
    pub all_videos_count: u64,
    pub visible_videos_count: u64,
    pub visible_contributors_count: u64,
    /// `category -> visible_genesis_count`
    pub category_counts: HashMap<String, u64>,
    /// `Asia/Shanghai YYYY-MM-DD -> visible_genesis_count` (for `time_submitted_ms > 0`)
    pub daily_submissions: HashMap<Box<str>, u64>,
}

/// `(scope, video_id, genesis segments, visible genesis segments)`
pub(crate) type VideoCountRow = (String, String, i32, i32);

/// Persisted per-site & global immutable aggregates over genesis rows (`has_genesis_base = 1`).
///
/// Loaded in O(1) (`< 2 ms`, `< 1 MiB` RAM) at `DbHandle::open` from `genesis_stats_scalars`,
/// `genesis_stats_categories`, and `genesis_stats_daily`, while `/api/leaderboard` streams from
/// `genesis_stats_contributors` using covering sort indexes.
#[derive(Debug)]
pub struct GenesisStatsBaseline {
    /// Keyed by `""` (global all-sites combined) plus each imported canonical site name.
    pub scopes: BTreeMap<String, ScopeStatsBaseline>,
    /// When the database holds genesis data for exactly one site (e.g. `"Bilibili"`),
    /// `genesis_stats_contributors` stores rows only once under that site key instead of
    /// duplicating them under `""`, cutting contributor summary disk space in half.
    sole_site_scope: Option<String>,
    empty_scope: ScopeStatsBaseline,
    /// Immutable `(scope_key, video_id) -> (all_genesis_cnt, visible_genesis_cnt)` lookup memo,
    /// eliminating thousands of random 4KB page reads into 23M-row `segments_view` on cache misses.
    genesis_video_counts: DashMap<(String, String), (i32, i32)>,
    /// Those of them that are not in the database table of the same name yet.
    new_video_counts: std::sync::Mutex<Vec<VideoCountRow>>,
    /// Immutable `(scope_key, contributor_id) -> Option<(vis_subs, base_skips, base_saved_ms)>` memo.
    genesis_contrib_totals: DashMap<(String, String), Option<(u64, u64, u64)>>,
    /// Epoch-keyed `scope_key -> (stats_epoch, Arc<ViewDelta>)` memo when attached to `DbHandles`.
    view_delta_cache: DashMap<String, (u64, Arc<ViewDelta>)>,
    stats_epoch: RwLock<Option<Arc<AtomicU64>>>,
}

impl GenesisStatsBaseline {
    /// Construct a baseline directly from precomputed per-scope aggregates (used by unit/integration tests).
    pub fn from_scopes(scopes: BTreeMap<String, ScopeStatsBaseline>) -> Self {
        let non_empty: Vec<&String> = scopes.keys().filter(|k| !k.is_empty()).collect();
        let sole_site_scope = if non_empty.len() == 1 {
            Some(non_empty[0].clone())
        } else {
            None
        };
        Self {
            scopes,
            sole_site_scope,
            empty_scope: ScopeStatsBaseline::default(),
            genesis_video_counts: DashMap::new(),
            new_video_counts: std::sync::Mutex::new(Vec::new()),
            genesis_contrib_totals: DashMap::new(),
            view_delta_cache: DashMap::new(),
            stats_epoch: RwLock::new(None),
        }
    }

    pub fn attach_stats_epoch(&self, epoch: Arc<AtomicU64>) {
        *self.stats_epoch.write().unwrap() = Some(epoch);
    }

    fn current_attached_epoch(&self) -> u64 {
        self.stats_epoch
            .read()
            .unwrap()
            .as_ref()
            .map(|e| e.load(Ordering::Acquire))
            .unwrap_or(0)
    }

    pub(crate) fn cached_view_delta<C: DbConn + ?Sized>(
        &self,
        conn: &C,
        service_filter: Option<&str>,
    ) -> Result<Arc<ViewDelta>> {
        let epoch = self.current_attached_epoch();
        let key = service_filter.unwrap_or("");
        if epoch > 0 {
            if let Some(entry) = self.view_delta_cache.get(key) {
                let (ce, ref delta) = *entry.value();
                if ce == epoch {
                    return Ok(delta.clone());
                }
            }
        }
        let computed = Arc::new(collect_view_delta_for_service(conn, service_filter)?);
        if epoch > 0 {
            self.view_delta_cache
                .insert(key.to_string(), (epoch, computed.clone()));
        }
        Ok(computed)
    }

    pub(crate) fn lookup_genesis_video_counts<C: DbConn + ?Sized>(
        &self,
        conn: &C,
        scope_key: &str,
        vid: &str,
    ) -> Result<(i32, i32)> {
        let key = (scope_key.to_string(), vid.to_string());
        if let Some(hit) = self.genesis_video_counts.get(&key) {
            return Ok(*hit.value());
        }
        let counts = ViewDelta::query_genesis_video_counts(conn, scope_key, vid)?;
        if self.genesis_video_counts.len() >= MAX_GENESIS_LOOKUP_CACHE_ENTRIES {
            self.genesis_video_counts.clear();
        }
        let mut new = self.new_video_counts.lock().unwrap_or_else(|e| e.into_inner());
        if new.len() < MAX_GENESIS_LOOKUP_CACHE_ENTRIES {
            new.push((key.0.clone(), key.1.clone(), counts.0, counts.1));
        }
        drop(new);
        self.genesis_video_counts.insert(key, counts);
        Ok(counts)
    }

    pub(crate) fn take_new_video_counts(&self) -> Vec<VideoCountRow> {
        std::mem::take(&mut *self.new_video_counts.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Write `rows` to `genesis_video_counts`. The table belongs to one state of the genesis data
    /// (the one the summary tables were built from); rows of another one go first.
    pub(crate) fn store_video_counts<C: DbConn + ?Sized>(
        conn: &C,
        rows: &[VideoCountRow],
    ) -> Result<()> {
        conn.with_tx(|tx| {
            if !Self::video_counts_are_current(tx)? {
                tx.execute("DELETE FROM genesis_video_counts", sql_params![])?;
                tx.execute("DELETE FROM meta WHERE key = 'genesis_video_counts_v'", sql_params![])?;
                tx.execute(
                    "INSERT INTO meta (key, value)
                     SELECT 'genesis_video_counts_v', value FROM meta
                     WHERE key = 'genesis_stats_baseline_v'",
                    sql_params![],
                )?;
            }
            for (scope, video_id, all, visible) in rows {
                tx.execute(
                    "INSERT INTO genesis_video_counts (scope, video_id, all_cnt, visible_cnt)
                     VALUES (?1, ?2, ?3, ?4) ON CONFLICT(scope, video_id) DO NOTHING",
                    sql_params![scope, video_id, i64::from(*all), i64::from(*visible)],
                )?;
            }
            Ok(())
        })
    }

    fn video_counts_are_current<C: DbConn + ?Sized>(conn: &C) -> Result<bool> {
        Ok(conn
            .query_opt(
                "SELECT 1 FROM meta a JOIN meta b ON a.value = b.value
                 WHERE a.key = 'genesis_video_counts_v' AND b.key = 'genesis_stats_baseline_v'",
                sql_params![],
                |_| Ok(true),
            )?
            .unwrap_or(false))
    }

    fn load_video_counts<C: DbConn + ?Sized>(
        conn: &C,
    ) -> Result<DashMap<(String, String), (i32, i32)>> {
        let counts = DashMap::new();
        if Self::video_counts_are_current(conn)? {
            conn.query_each(
                "SELECT scope, video_id, all_cnt, visible_cnt FROM genesis_video_counts LIMIT ?1",
                sql_params![MAX_GENESIS_LOOKUP_CACHE_ENTRIES as i64],
                |r| {
                    let n = (r.get::<i64>(2)? as i32, r.get::<i64>(3)? as i32);
                    counts.insert((r.get::<String>(0)?, r.get::<String>(1)?), n);
                    Ok(())
                },
            )?;
        }
        Ok(counts)
    }

    pub(crate) fn lookup_genesis_contrib_totals<C: DbConn + ?Sized>(
        &self,
        conn: &C,
        scope_key: &str,
        uid: &str,
    ) -> Result<Option<(u64, u64, u64)>> {
        let key = (scope_key.to_string(), uid.to_string());
        if let Some(hit) = self.genesis_contrib_totals.get(&key) {
            return Ok(*hit.value());
        }
        let base_opt = conn.query_opt(
            "SELECT visible_submissions, base_skips, base_saved_ms
             FROM genesis_stats_contributors
             WHERE scope = ?1 AND contributor_id = ?2",
            sql_params![scope_key, uid],
            |r| {
                Ok((
                    r.get::<i64>(0)?.max(0) as u64,
                    r.get::<i64>(1)?.max(0) as u64,
                    r.get::<i64>(2)?.max(0) as u64,
                ))
            },
        )?;
        if self.genesis_contrib_totals.len() >= MAX_GENESIS_LOOKUP_CACHE_ENTRIES {
            self.genesis_contrib_totals.clear();
        }
        self.genesis_contrib_totals.insert(key, base_opt);
        Ok(base_opt)
    }
}

#[derive(Default)]
struct ScopeAccumulator {
    all_segments: u64,
    not_hidden_segments: u64,
    all_base_views: i128,
    visible_segments: u64,
    visible_base_skips: u64,
    visible_base_saved_ms: u64,
    all_videos_count: u64,
    visible_videos_count: u64,
    visible_contributors_count: u64,
    category_counts: HashMap<String, u64>,
    contributors: HashMap<Box<str>, (u64, u64, u64)>,
    daily_submissions: HashMap<Box<str>, u64>,
}

impl ScopeAccumulator {
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn add_row(
        &mut self,
        cat: &str,
        act: &str,
        start_ms: i64,
        end_ms: i64,
        luid: &str,
        submitted_ms: i64,
        raw_views: i64,
        is_not_hidden: bool,
        is_visible: bool,
        record_contributor: bool,
    ) {
        self.all_segments += 1;
        self.all_base_views += raw_views as i128;
        if is_not_hidden {
            self.not_hidden_segments += 1;
        }

        if is_visible {
            let clamped_views = raw_views.max(0) as u64;
            let dur = skip_duration_ms(act, start_ms, end_ms);
            let saved = clamped_views.saturating_mul(dur);
            self.visible_segments += 1;
            self.visible_base_skips = self.visible_base_skips.saturating_add(clamped_views);
            self.visible_base_saved_ms = self.visible_base_saved_ms.saturating_add(saved);

            if let Some(c) = self.category_counts.get_mut(cat) {
                *c += 1;
            } else {
                self.category_counts.insert(cat.to_string(), 1);
            }

            if record_contributor && !luid.is_empty() {
                if let Some(e) = self.contributors.get_mut(luid) {
                    e.0 = e.0.saturating_add(1);
                    e.1 = e.1.saturating_add(clamped_views);
                    e.2 = e.2.saturating_add(saved);
                } else {
                    self.contributors.insert(luid.into(), (1, clamped_views, saved));
                }
            }

            if submitted_ms > 0 {
                let d = unix_ms_to_cst_date(submitted_ms as u64);
                if let Some(cnt) = self.daily_submissions.get_mut(d.as_str()) {
                    *cnt += 1;
                } else {
                    self.daily_submissions.insert(d.into_boxed_str(), 1);
                }
            }
        }
    }
}

fn flush_contributor_baseline_batch<C: DbConn + ?Sized>(
    conn: &C,
    scope: &str,
    batch: &mut Vec<(&str, u64, u64, u64)>,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let mut sql = String::from(
        "INSERT INTO genesis_stats_contributors
         (scope, contributor_id, visible_submissions, base_skips, base_saved_ms) VALUES ",
    );
    let mut params: Vec<SqlParam<'_>> = Vec::with_capacity(batch.len() * 5);
    for (i, &(uid, subs, skips, saved)) in batch.iter().enumerate() {
        if i > 0 {
            sql.push(',');
        }
        let b = i * 5;
        sql.push_str(&format!(
            "(?{},?{},?{},?{},?{})",
            b + 1,
            b + 2,
            b + 3,
            b + 4,
            b + 5
        ));
        params.push(SqlParam::Text(scope));
        params.push(SqlParam::Text(uid));
        params.push(SqlParam::Int(subs as i64));
        params.push(SqlParam::Int(skips as i64));
        params.push(SqlParam::Int(saved as i64));
    }
    conn.execute(&sql, &params)?;
    batch.clear();
    Ok(())
}

impl GenesisStatsBaseline {
    pub fn global_scope(&self) -> Option<&ScopeStatsBaseline> {
        self.scopes.get("")
    }

    pub fn all_segments(&self) -> u64 {
        self.global_scope().map(|s| s.all_segments).unwrap_or(0)
    }

    pub fn scope_for(&self, service_filter: Option<&str>) -> Option<&ScopeStatsBaseline> {
        match service_filter {
            None => self.scopes.get(""),
            Some(svc) => self
                .scopes
                .get(svc)
                .or_else(|| self.scopes.contains_key("").then_some(&self.empty_scope)),
        }
    }

    pub fn contributors_scope_key<'a>(&'a self, service_filter: Option<&'a str>) -> &'a str {
        match service_filter {
            Some(svc) => svc,
            None => self.sole_site_scope.as_deref().unwrap_or(""),
        }
    }

    fn version_marker(genesis_hash: &str) -> String {
        format!("{GENESIS_STATS_BASELINE_SCHEMA_V}:{genesis_hash}")
    }

    /// Recompute per-site and combined genesis aggregates in one sequential scan of
    /// `segments_view WHERE has_genesis_base = 1` and persist them into the 4 summary tables.
    pub fn rebuild_and_persist<C: DbConn + ?Sized>(conn: &C, genesis_hash: &str) -> Result<()> {
        let marker = Self::version_marker(genesis_hash);
        let has_any = conn
            .query_opt(
                "SELECT 1 FROM segments_view WHERE has_genesis_base = 1 LIMIT 1",
                sql_params![],
                |_| Ok(true),
            )?
            .unwrap_or(false);
        if !has_any {
            conn.with_tx(|tx| {
                tx.execute("DELETE FROM genesis_stats_scalars", sql_params![])?;
                tx.execute("DELETE FROM genesis_stats_categories", sql_params![])?;
                tx.execute("DELETE FROM genesis_stats_daily", sql_params![])?;
                tx.execute("DELETE FROM genesis_stats_contributors", sql_params![])?;
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES ('genesis_stats_baseline_v', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    sql_params![&marker],
                )?;
                Ok(())
            })?;
            return Ok(());
        }

        let mut accs: BTreeMap<String, ScopeAccumulator> = BTreeMap::new();
        accs.insert(String::new(), ScopeAccumulator::default());

        // Pass 1: single sequential scan for scalars, categories, daily submissions, and per-site
        // contributors (~45 MiB RAM on 23M rows; no duplicate global contributor map or video map).
        conn.query_stream(
            "SELECT service, base_category, action_type, start_ms, end_ms,
                    contributor_id, time_submitted_ms, base_votes, base_hidden,
                    base_shadow_hidden, base_views
             FROM segments_view
             WHERE has_genesis_base = 1",
            sql_params![],
            |r| {
                let svc = r.get_str(0)?;
                let cat = r.get_str(1)?;
                let act = r.get_str(2)?;
                let start_ms: i64 = r.get(3)?;
                let end_ms: i64 = r.get(4)?;
                let luid = r.get_str(5)?;
                let submitted_ms: i64 = r.get(6)?;
                let base_votes: i64 = r.get(7)?;
                let base_hidden: i64 = r.get(8)?;
                let base_shadow_hidden: i64 = r.get(9)?;
                let raw_views: i64 = r.get(10)?;

                let is_not_hidden = base_hidden == 0 && base_shadow_hidden == 0;
                let is_visible = is_not_hidden && base_votes > -2;

                accs.get_mut("").unwrap().add_row(
                    cat,
                    act,
                    start_ms,
                    end_ms,
                    luid,
                    submitted_ms,
                    raw_views,
                    is_not_hidden,
                    is_visible,
                    false,
                );
                if !accs.contains_key(svc) {
                    accs.insert(svc.to_string(), ScopeAccumulator::default());
                }
                accs.get_mut(svc).unwrap().add_row(
                    cat,
                    act,
                    start_ms,
                    end_ms,
                    luid,
                    submitted_ms,
                    raw_views,
                    is_not_hidden,
                    is_visible,
                    true,
                );
                Ok(())
            },
        )?;

        // Pass 2: bounded-RAM disk-sorted distinct video counting (`video_id || ''` forces a
        // sequential table scan + disk merge-sort on SQLite instead of random index seeks).
        let is_sqlite = conn.dialect() == SqlDialect::Sqlite;
        let prev_temp_store: Option<i64> = if is_sqlite {
            let prev = conn
                .query_opt("PRAGMA temp_store", sql_params![], |r| r.get::<i64>(0))
                .ok()
                .flatten();
            conn.execute_batch("PRAGMA temp_store = FILE;")?;
            prev
        } else {
            None
        };
        let mut cur_vid = String::new();
        let mut has_cur_vid = false;
        let mut cur_global_vis = false;
        let video_scan_res = conn.query_stream(
            "SELECT video_id || '',
                    service,
                    MAX(CASE WHEN base_hidden = 0 AND base_shadow_hidden = 0 AND base_votes > -2 THEN 1 ELSE 0 END)
             FROM segments_view
             WHERE has_genesis_base = 1
             GROUP BY video_id || '', service
             ORDER BY video_id || '' ASC",
            sql_params![],
            |r| {
                let vid = r.get_str(0)?;
                let svc = r.get_str(1)?;
                let has_vis = r.get::<i64>(2)? != 0;
                if let Some(site_acc) = accs.get_mut(svc) {
                    site_acc.all_videos_count += 1;
                    if has_vis {
                        site_acc.visible_videos_count += 1;
                    }
                }
                if !has_cur_vid || vid != cur_vid {
                    if has_cur_vid {
                        let g = accs.get_mut("").unwrap();
                        g.all_videos_count += 1;
                        if cur_global_vis {
                            g.visible_videos_count += 1;
                        }
                    }
                    cur_vid.clear();
                    cur_vid.push_str(vid);
                    has_cur_vid = true;
                    cur_global_vis = has_vis;
                } else if has_vis {
                    cur_global_vis = true;
                }
                Ok(())
            },
        );
        if let Some(prev) = prev_temp_store {
            let _ = conn.execute_batch(&format!("PRAGMA temp_store = {prev};"));
        }
        video_scan_res?;
        if has_cur_vid {
            let g = accs.get_mut("").unwrap();
            g.all_videos_count += 1;
            if cur_global_vis {
                g.visible_videos_count += 1;
            }
        }

        let site_names: Vec<String> = accs.keys().filter(|k| !k.is_empty()).cloned().collect();
        for svc in &site_names {
            if let Some(a) = accs.get_mut(svc) {
                a.visible_contributors_count = a.contributors.len() as u64;
            }
        }

        // Drop secondary contributor sort indexes on SQLite before bulk sequential PK insertion so
        // mechanical HDDs avoid 4x random B-tree page splits, then rebuild them sequentially.
        if is_sqlite {
            conn.execute_batch(
                "DROP INDEX IF EXISTS idx_gsc_subs;
                 DROP INDEX IF EXISTS idx_gsc_saved;
                 DROP INDEX IF EXISTS idx_gsc_skips;",
            )?;
        }

        conn.with_tx(|tx| {
            tx.execute("DELETE FROM genesis_stats_scalars", sql_params![])?;
            tx.execute("DELETE FROM genesis_stats_categories", sql_params![])?;
            tx.execute("DELETE FROM genesis_stats_daily", sql_params![])?;
            tx.execute("DELETE FROM genesis_stats_contributors", sql_params![])?;

            // Sort per-site contributors ascending by `contributor_id` so PK `(scope, contributor_id)`
            // inserts append sequentially with zero random B-tree splits.
            let mut per_site_sorted: Vec<(&str, Vec<(&str, u64, u64, u64)>)> =
                Vec::with_capacity(site_names.len());
            for svc in &site_names {
                let acc = &accs[svc];
                let mut rows: Vec<(&str, u64, u64, u64)> = acc
                    .contributors
                    .iter()
                    .map(|(uid, &(subs, skips, saved))| (uid.as_ref(), subs, skips, saved))
                    .collect();
                rows.sort_unstable_by(|a, b| a.0.cmp(b.0));

                let mut batch: Vec<(&str, u64, u64, u64)> = Vec::with_capacity(150);
                for &row in &rows {
                    batch.push(row);
                    if batch.len() >= 150 {
                        flush_contributor_baseline_batch(tx, svc.as_str(), &mut batch)?;
                    }
                }
                if !batch.is_empty() {
                    flush_contributor_baseline_batch(tx, svc.as_str(), &mut batch)?;
                }
                per_site_sorted.push((svc.as_str(), rows));
            }

            // Streaming k-way merge across sorted per-site contributor slices for `scope = ""`
            // (0 extra HashMaps; single-site databases skip duplicating rows under `""`).
            let global_vis_contribs: u64 = if per_site_sorted.is_empty() {
                0
            } else if per_site_sorted.len() == 1 {
                per_site_sorted[0].1.len() as u64
            } else {
                let mut cursors = vec![0usize; per_site_sorted.len()];
                let mut batch: Vec<(&str, u64, u64, u64)> = Vec::with_capacity(150);
                let mut count = 0u64;
                loop {
                    let mut min_uid: Option<&str> = None;
                    for (idx, (_, rows)) in per_site_sorted.iter().enumerate() {
                        if let Some(&(uid, _, _, _)) = rows.get(cursors[idx]) {
                            if min_uid.map(|m| uid < m).unwrap_or(true) {
                                min_uid = Some(uid);
                            }
                        }
                    }
                    let Some(uid) = min_uid else {
                        break;
                    };
                    let mut subs = 0u64;
                    let mut skips = 0u64;
                    let mut saved = 0u64;
                    for (idx, (_, rows)) in per_site_sorted.iter().enumerate() {
                        if let Some(&(r_uid, r_subs, r_skips, r_saved)) = rows.get(cursors[idx]) {
                            if r_uid == uid {
                                subs = subs.saturating_add(r_subs);
                                skips = skips.saturating_add(r_skips);
                                saved = saved.saturating_add(r_saved);
                                cursors[idx] += 1;
                            }
                        }
                    }
                    count += 1;
                    batch.push((uid, subs, skips, saved));
                    if batch.len() >= 150 {
                        flush_contributor_baseline_batch(tx, "", &mut batch)?;
                    }
                }
                if !batch.is_empty() {
                    flush_contributor_baseline_batch(tx, "", &mut batch)?;
                }
                count
            };
            drop(per_site_sorted);
            if let Some(g) = accs.get_mut("") {
                g.visible_contributors_count = global_vis_contribs;
            }

            for (scope, acc) in &accs {
                let all_base_views_str = acc.all_base_views.to_string();

                tx.execute(
                    "INSERT INTO genesis_stats_scalars (
                        scope, all_segments, not_hidden_segments, all_base_views,
                        visible_segments, visible_base_skips, visible_base_saved_ms,
                        all_videos_count, visible_videos_count, visible_contributors_count
                     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    sql_params![
                        scope.as_str(),
                        acc.all_segments as i64,
                        acc.not_hidden_segments as i64,
                        &all_base_views_str,
                        acc.visible_segments as i64,
                        acc.visible_base_skips as i64,
                        acc.visible_base_saved_ms as i64,
                        acc.all_videos_count as i64,
                        acc.visible_videos_count as i64,
                        acc.visible_contributors_count as i64,
                    ],
                )?;

                for (cat, &cnt) in &acc.category_counts {
                    tx.execute(
                        "INSERT INTO genesis_stats_categories (scope, category, visible_segments)
                         VALUES (?1, ?2, ?3)",
                        sql_params![scope.as_str(), cat.as_str(), cnt as i64],
                    )?;
                }

                for (day, &cnt) in &acc.daily_submissions {
                    tx.execute(
                        "INSERT INTO genesis_stats_daily (scope, stat_date, visible_submissions)
                         VALUES (?1, ?2, ?3)",
                        sql_params![scope.as_str(), day.as_ref(), cnt as i64],
                    )?;
                }
            }

            tx.execute(
                "INSERT INTO meta (key, value) VALUES ('genesis_stats_baseline_v', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                sql_params![&marker],
            )?;
            Ok(())
        })?;

        if is_sqlite {
            conn.execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_gsc_subs
                    ON genesis_stats_contributors(scope, visible_submissions DESC, base_saved_ms DESC, base_skips DESC, contributor_id ASC);
                 CREATE INDEX IF NOT EXISTS idx_gsc_saved
                    ON genesis_stats_contributors(scope, base_saved_ms DESC, base_skips DESC, visible_submissions DESC, contributor_id ASC);
                 CREATE INDEX IF NOT EXISTS idx_gsc_skips
                    ON genesis_stats_contributors(scope, base_skips DESC, base_saved_ms DESC, visible_submissions DESC, contributor_id ASC);",
            )?;
        }

        Ok(())
    }

    /// Load persisted `GenesisStatsBaseline` summary tables in O(1) (`< 2 ms`, `< 1 MiB` RAM).
    pub fn load_persisted<C: DbConn + ?Sized>(conn: &C) -> Result<Option<Arc<Self>>> {
        let mut scopes: BTreeMap<String, ScopeStatsBaseline> = BTreeMap::new();
        conn.query_each(
            "SELECT scope, all_segments, not_hidden_segments, all_base_views,
                    visible_segments, visible_base_skips, visible_base_saved_ms,
                    all_videos_count, visible_videos_count, visible_contributors_count
             FROM genesis_stats_scalars",
            sql_params![],
            |r| {
                let scope: String = r.get(0)?;
                let views_str: String = r.get(3)?;
                let all_base_views: i128 = views_str.parse().unwrap_or(0);
                scopes.insert(
                    scope,
                    ScopeStatsBaseline {
                        all_segments: r.get::<i64>(1)?.max(0) as u64,
                        not_hidden_segments: r.get::<i64>(2)?.max(0) as u64,
                        all_base_views,
                        visible_segments: r.get::<i64>(4)?.max(0) as u64,
                        visible_base_skips: r.get::<i64>(5)?.max(0) as u64,
                        visible_base_saved_ms: r.get::<i64>(6)?.max(0) as u64,
                        all_videos_count: r.get::<i64>(7)?.max(0) as u64,
                        visible_videos_count: r.get::<i64>(8)?.max(0) as u64,
                        visible_contributors_count: r.get::<i64>(9)?.max(0) as u64,
                        category_counts: HashMap::new(),
                        daily_submissions: HashMap::new(),
                    },
                );
                Ok(())
            },
        )?;
        if !scopes.contains_key("") {
            return Ok(None);
        }

        conn.query_each(
            "SELECT scope, category, visible_segments FROM genesis_stats_categories",
            sql_params![],
            |r| {
                let scope: String = r.get(0)?;
                let cat: String = r.get(1)?;
                let cnt = r.get::<i64>(2)?.max(0) as u64;
                if let Some(s) = scopes.get_mut(&scope) {
                    s.category_counts.insert(cat, cnt);
                }
                Ok(())
            },
        )?;

        conn.query_each(
            "SELECT scope, stat_date, visible_submissions FROM genesis_stats_daily",
            sql_params![],
            |r| {
                let scope: String = r.get(0)?;
                let day: String = r.get(1)?;
                let cnt = r.get::<i64>(2)?.max(0) as u64;
                if let Some(s) = scopes.get_mut(&scope) {
                    s.daily_submissions.insert(day.into_boxed_str(), cnt);
                }
                Ok(())
            },
        )?;

        for s in scopes.values_mut() {
            s.category_counts.shrink_to_fit();
            s.daily_submissions.shrink_to_fit();
        }
        let non_empty_sites: Vec<&String> = scopes.keys().filter(|k| !k.is_empty()).collect();
        let sole_site_scope = (non_empty_sites.len() == 1).then(|| non_empty_sites[0].clone());
        Ok(Some(Arc::new(Self {
            scopes,
            sole_site_scope,
            empty_scope: ScopeStatsBaseline::default(),
            genesis_video_counts: Self::load_video_counts(conn)?,
            new_video_counts: std::sync::Mutex::new(Vec::new()),
            genesis_contrib_totals: DashMap::new(),
            view_delta_cache: DashMap::new(),
            stats_epoch: RwLock::new(None),
        })))
    }

    /// Load persisted baseline in O(1) when matching `genesis_hash`, or build & persist it once
    /// when upgrading an existing genesis DB. Returns `Ok(None)` when no genesis rows were imported.
    pub fn load_or_build_persisted<C: DbConn + ?Sized>(
        conn: &C,
        genesis_hash: &str,
    ) -> Result<Option<Arc<Self>>> {
        if genesis_hash == "none" || genesis_hash.is_empty() {
            return Ok(None);
        }
        let expected = Self::version_marker(genesis_hash);
        let stored: Option<String> = conn.query_opt(
            "SELECT value FROM meta WHERE key = 'genesis_stats_baseline_v'",
            sql_params![],
            |r| r.get(0),
        )?;
        if stored.as_deref() == Some(expected.as_str()) {
            return Self::load_persisted(conn);
        }

        // First startup after upgrading a pre-Item-4 database: verify no synthetic un-baselined
        // `origin = 'genesis'` rows exist, then build and persist the summary tables once.
        let total_segs: i64 =
            conn.query_row("SELECT COUNT(*) FROM segments_view", sql_params![], |r| r.get(0))?;
        let non_gen_cnt: i64 = conn.query_row(
            "SELECT COUNT(*) FROM segments_view WHERE origin != 'genesis'",
            sql_params![],
            |r| r.get(0),
        )?;
        let gen_base_cnt: i64 = conn.query_row(
            "SELECT COUNT(*) FROM segments_view WHERE has_genesis_base = 1",
            sql_params![],
            |r| r.get(0),
        )?;
        if gen_base_cnt == 0 || gen_base_cnt != total_segs.saturating_sub(non_gen_cnt) {
            return Ok(None);
        }
        Self::rebuild_and_persist(conn, genesis_hash)?;
        Self::load_persisted(conn)
    }
}

/// Exact delta from `GenesisStatsBaseline` to the live `segments_view` state inside one snapshot.
#[derive(Debug, Clone, Default)]
pub(crate) struct ViewDelta {
    pub federated_total_count: u64,
    pub d_not_hidden_segments: i64,
    pub d_all_views: i128,
    pub d_visible_segments: i64,
    pub d_base_skips: i128,
    pub d_base_saved_ms: i128,
    /// `video_id -> (d_all_count, d_visible_count)`
    pub video_deltas: HashMap<String, (i32, i32)>,
    /// `category -> d_visible_count`
    pub cat_deltas: HashMap<String, i64>,
    /// `contributor_id -> (d_visible_subs, d_base_skips, d_base_saved_ms)`
    pub contrib_deltas: HashMap<String, (i64, i128, i128)>,
    /// `CST YYYY-MM-DD -> d_visible_subs`
    pub daily_sub_deltas: HashMap<String, i64>,
}

impl ViewDelta {
    #[allow(clippy::too_many_arguments)]
    fn apply_row(
        &mut self,
        sign: i64,
        video_id: &str,
        contrib: &str,
        category: &str,
        action_type: &str,
        start_ms: i64,
        end_ms: i64,
        raw_views: i64,
        submitted_ms: i64,
        is_not_hidden: bool,
        is_visible: bool,
        count_in_all_videos: bool,
    ) {
        let s128 = sign as i128;
        let s32 = sign as i32;
        self.d_all_views += s128 * (raw_views as i128);
        if is_not_hidden {
            self.d_not_hidden_segments += sign;
        }
        if count_in_all_videos || is_visible {
            let ve = self.video_deltas.entry(video_id.to_string()).or_insert((0, 0));
            if count_in_all_videos {
                ve.0 += s32;
            }
            if is_visible {
                ve.1 += s32;
            }
        }
        if is_visible {
            self.d_visible_segments += sign;
            let clamped_views = raw_views.max(0) as u64;
            let dur = skip_duration_ms(action_type, start_ms, end_ms);
            let saved = clamped_views.saturating_mul(dur);
            self.d_base_skips += s128 * (clamped_views as i128);
            self.d_base_saved_ms += s128 * (saved as i128);
            *self.cat_deltas.entry(category.to_string()).or_insert(0) += sign;
            if !contrib.is_empty() {
                let ce = self
                    .contrib_deltas
                    .entry(contrib.to_string())
                    .or_insert((0, 0, 0));
                ce.0 += sign;
                ce.1 += s128 * (clamped_views as i128);
                ce.2 += s128 * (saved as i128);
            }
            if submitted_ms > 0 {
                let d = unix_ms_to_cst_date(submitted_ms as u64);
                *self.daily_sub_deltas.entry(d).or_insert(0) += sign;
            }
        }
    }

    fn query_genesis_video_counts<C: DbConn + ?Sized>(
        conn: &C,
        scope_key: &str,
        vid: &str,
    ) -> Result<(i32, i32)> {
        let mut all_cnt = 0i32;
        let mut vis_cnt = 0i32;
        let mut handle = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
            all_cnt += 1;
            let votes: i64 = r.get(0)?;
            let hid: i64 = r.get(1)?;
            let shid: i64 = r.get(2)?;
            if hid == 0 && shid == 0 && votes > -2 {
                vis_cnt += 1;
            }
            Ok(())
        };
        if scope_key.is_empty() {
            conn.query_each(
                "SELECT base_votes, base_hidden, base_shadow_hidden
                 FROM segments_view
                 WHERE video_id = ?1 AND has_genesis_base = 1",
                sql_params![vid],
                &mut handle,
            )?;
        } else {
            conn.query_each(
                "SELECT base_votes, base_hidden, base_shadow_hidden
                 FROM segments_view
                 WHERE video_id = ?1 AND has_genesis_base = 1 AND service = ?2",
                sql_params![vid, scope_key],
                &mut handle,
            )?;
        }
        Ok((all_cnt, vis_cnt))
    }

    pub(crate) fn adjust_all_videos_cached<C: DbConn + ?Sized>(
        &self,
        conn: &C,
        scope_key: &str,
        baseline: &ScopeStatsBaseline,
        memo: Option<&GenesisStatsBaseline>,
    ) -> Result<u64> {
        let mut total = baseline.all_videos_count as i64;
        for (vid, &(d_all, _)) in &self.video_deltas {
            if d_all == 0 {
                continue;
            }
            let (base, _) = match memo {
                Some(m) => m.lookup_genesis_video_counts(conn, scope_key, vid)?,
                None => Self::query_genesis_video_counts(conn, scope_key, vid)?,
            };
            let after = base + d_all;
            if base == 0 && after > 0 {
                total += 1;
            } else if base > 0 && after <= 0 {
                total -= 1;
            }
        }
        Ok(total.max(0) as u64)
    }

    pub(crate) fn adjust_visible_videos_cached<C: DbConn + ?Sized>(
        &self,
        conn: &C,
        scope_key: &str,
        baseline: &ScopeStatsBaseline,
        memo: Option<&GenesisStatsBaseline>,
    ) -> Result<u64> {
        let mut total = baseline.visible_videos_count as i64;
        for (vid, &(_, d_vis)) in &self.video_deltas {
            if d_vis == 0 {
                continue;
            }
            let (_, base) = match memo {
                Some(m) => m.lookup_genesis_video_counts(conn, scope_key, vid)?,
                None => Self::query_genesis_video_counts(conn, scope_key, vid)?,
            };
            let after = base + d_vis;
            if base == 0 && after > 0 {
                total += 1;
            } else if base > 0 && after <= 0 {
                total -= 1;
            }
        }
        Ok(total.max(0) as u64)
    }

    pub(crate) fn adjust_contributors_cached<C: DbConn + ?Sized>(
        &self,
        conn: &C,
        scope_key: &str,
        baseline: &ScopeStatsBaseline,
        memo: Option<&GenesisStatsBaseline>,
    ) -> Result<u64> {
        let mut total = baseline.visible_contributors_count as i64;
        for (uid, &(d_sub, _, _)) in &self.contrib_deltas {
            if d_sub == 0 {
                continue;
            }
            let base: i64 = match memo {
                Some(m) => m
                    .lookup_genesis_contrib_totals(conn, scope_key, uid)?
                    .map(|t| t.0 as i64)
                    .unwrap_or(0),
                None => conn
                    .query_opt(
                        "SELECT visible_submissions FROM genesis_stats_contributors
                         WHERE scope = ?1 AND contributor_id = ?2",
                        sql_params![scope_key, uid],
                        |r| r.get::<i64>(0),
                    )?
                    .unwrap_or(0),
            };
            let after = base + d_sub;
            if base == 0 && after > 0 {
                total += 1;
            } else if base > 0 && after <= 0 {
                total -= 1;
            }
        }
        Ok(total.max(0) as u64)
    }
}

/// Collect exact delta between `genesis_segments` baseline and current `segments_view` rows
/// without scanning untouched genesis rows.
pub(crate) fn collect_view_delta_for_service<C: DbConn + ?Sized>(
    conn: &C,
    service_filter: Option<&str>,
) -> Result<ViewDelta> {
    let mut deviating_genesis_ids: BTreeSet<String> = BTreeSet::new();

    // 1. All segments ever voted on (superset of vote/category-altered genesis segments)
    conn.query_each(
        "SELECT DISTINCT target_uuid FROM events
         WHERE kind = 'segment.vote' AND target_uuid IS NOT NULL",
        sql_params![],
        |r| {
            deviating_genesis_ids.insert(r.get(0)?);
            Ok(())
        },
    )?;

    // 2. All segments & legacy users ever referenced by `trust.attest` (superset across revokes/expiries)
    let mut legacy_users: BTreeSet<String> = BTreeSet::new();
    conn.query_each(
        "SELECT payload_json FROM events WHERE kind = 'trust.attest'",
        sql_params![],
        |r| {
            let raw: String = r.get(0)?;
            if let Ok(p) = serde_json::from_str::<TrustAttestPayload>(&raw) {
                match p.subject_type {
                    TrustSubjectType::Segment => {
                        deviating_genesis_ids.insert(p.subject_id);
                    }
                    TrustSubjectType::LegacyUser => {
                        let uid = normalize_legacy_user_id(&p.subject_id);
                        if !uid.is_empty() {
                            legacy_users.insert(uid);
                        }
                    }
                    _ => {}
                }
            }
            Ok(())
        },
    )?;
    for uid in legacy_users {
        conn.query_each(
            "SELECT segment_id FROM segments_view WHERE contributor_id = ?1 AND has_genesis_base = 1",
            sql_params![&uid],
            |r| {
                deviating_genesis_ids.insert(r.get(0)?);
                Ok(())
            },
        )?;
    }

    let mut delta = ViewDelta::default();

    // 3. For each candidate deviating genesis segment, subtract plain genesis baseline & add live view
    // in a single PK lookup on unified `segments_view`.
    for sid in &deviating_genesis_ids {
        let row_opt = conn.query_opt(
            "SELECT video_id, action_type, start_ms, end_ms, time_submitted_ms,
                    author, contributor_id,
                    base_category, base_votes, base_hidden, base_shadow_hidden, base_views,
                    category, votes, hidden, views, service
             FROM segments_view
             WHERE segment_id = ?1 AND has_genesis_base = 1",
            sql_params![sid],
            |r| {
                Ok((
                    r.get::<String>(0)?,
                    r.get::<String>(1)?,
                    r.get::<i64>(2)?,
                    r.get::<i64>(3)?,
                    r.get::<i64>(4)?,
                    r.get::<String>(5)?,
                    r.get::<String>(6)?,
                    r.get::<String>(7)?,
                    r.get::<i64>(8)?,
                    r.get::<i64>(9)?,
                    r.get::<i64>(10)?,
                    r.get::<i64>(11)?,
                    r.get::<String>(12)?,
                    r.get::<i64>(13)?,
                    r.get::<i64>(14)?,
                    r.get::<i64>(15)?,
                    r.get::<String>(16)?,
                ))
            },
        )?;
        let Some((
            vid,
            act,
            start_ms,
            end_ms,
            sub_ms,
            v_author,
            v_cid,
            g_cat,
            g_votes,
            g_hid,
            g_shid,
            g_views,
            v_cat,
            v_votes,
            v_hid,
            v_views,
            v_service,
        )) = row_opt
        else {
            continue;
        };
        if let Some(req_svc) = service_filter {
            if v_service != req_svc {
                continue;
            }
        }
        let g_not_hidden = g_hid == 0 && g_shid == 0;
        let g_visible = g_not_hidden && g_votes > -2;
        delta.apply_row(
            -1,
            &vid,
            &v_cid,
            &g_cat,
            &act,
            start_ms,
            end_ms,
            g_views,
            sub_ms,
            g_not_hidden,
            g_visible,
            true,
        );

        let v_not_hidden = v_hid == 0;
        let v_visible = v_not_hidden && v_votes > -2;
        let contrib = effective_contributor_id(v_cid, v_author);
        delta.apply_row(
            1,
            &vid,
            &contrib,
            &v_cat,
            &act,
            start_ms,
            end_ms,
            v_views,
            sub_ms,
            v_not_hidden,
            v_visible,
            true,
        );
    }

    // 4. Add all federated segments via partial index `idx_seg_non_genesis` (0 genesis rows touched)
    let mut handle_fed = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
        let vid: String = r.get(0)?;
        let author: String = r.get(1)?;
        let cid: String = r.get(2)?;
        let cat: String = r.get(3)?;
        let act: String = r.get(4)?;
        let start_ms: i64 = r.get(5)?;
        let end_ms: i64 = r.get(6)?;
        let views: i64 = r.get(7)?;
        let sub_ms: i64 = r.get(8)?;
        let hidden: i64 = r.get(9)?;
        let votes: i64 = r.get(10)?;

        delta.federated_total_count += 1;
        let is_not_hidden = hidden == 0;
        let is_visible = is_not_hidden && votes > -2;
        let contrib = effective_contributor_id(cid, author);
        delta.apply_row(
            1,
            &vid,
            &contrib,
            &cat,
            &act,
            start_ms,
            end_ms,
            views,
            sub_ms,
            is_not_hidden,
            is_visible,
            true,
        );
        Ok(())
    };
    if let Some(req_svc) = service_filter {
        conn.query_each(
            "SELECT video_id, author, contributor_id, category, action_type, start_ms, end_ms,
                    views, time_submitted_ms, hidden, votes
             FROM segments_view
             WHERE origin != 'genesis' AND service = ?1",
            sql_params![req_svc],
            &mut handle_fed,
        )?;
    } else {
        conn.query_each(
            "SELECT video_id, author, contributor_id, category, action_type, start_ms, end_ms,
                    views, time_submitted_ms, hidden, votes
             FROM segments_view
             WHERE origin != 'genesis'",
            sql_params![],
            &mut handle_fed,
        )?;
    }

    Ok(delta)
}

fn scan_stats_root_filtered<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    services: Option<&[String]>,
) -> Result<(String, HashSet<String>, usize)> {
    let mut hasher = Sha256::new();
    let mut nodes: HashSet<String> = HashSet::new();
    let mut total_rollups = 0usize;
    conn.query_each(
        "SELECT service, stat_date, node_pubkey, rev, rollup_hash
         FROM stats_rollups
         WHERE stat_date >= ?1
         ORDER BY service ASC, stat_date ASC, node_pubkey ASC",
        sql_params![&policy.active_since_date],
        |r| {
            let service: String = r.get(0)?;
            if let Some(allowed) = services {
                if !allowed.iter().any(|s| s == &service) {
                    return Ok(());
                }
            }
            let stat_date: String = r.get(1)?;
            let node_pk: String = r.get(2)?;
            let rev: i64 = r.get(3)?;
            let rhash: String = r.get(4)?;
            if !policy.is_node_eligible(&node_pk) {
                return Ok(());
            }
            nodes.insert(node_pk.clone());
            total_rollups += 1;
            hasher.update(service.as_bytes());
            hasher.update(b"|");
            hasher.update(stat_date.as_bytes());
            hasher.update(b"|");
            hasher.update(node_pk.as_bytes());
            hasher.update(b"|");
            hasher.update(rev.to_le_bytes());
            hasher.update(b"|");
            hasher.update(rhash.as_bytes());
            hasher.update(b"\n");
            Ok(())
        },
    )?;
    Ok((hex::encode(hasher.finalize()), nodes, total_rollups))
}

pub fn query_stats_root_hash<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
) -> Result<String> {
    Ok(scan_stats_root_filtered(conn, policy, None)?.0)
}

pub fn query_stats_root_hash_for_services<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    services: Option<&[String]>,
) -> Result<String> {
    Ok(scan_stats_root_filtered(conn, policy, services)?.0)
}

/// Deterministic per-site stats rollup root hashes (`site -> sha256_hex`).
pub fn query_site_stats_roots<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    services: &[String],
) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for svc in services {
        let single = [svc.clone()];
        let (hash, _, _) = scan_stats_root_filtered(conn, policy, Some(&single))?;
        out.insert(svc.clone(), hash);
    }
    Ok(out)
}

/// Root hash plus local/federated skip totals (telemetry; scans the skip counters).
pub fn query_stats_rollup_summary<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
) -> Result<StatsRollupSummary> {
    query_stats_rollup_summary_for_service(conn, policy, None)
}

pub fn query_stats_rollup_summary_for_service<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    service_filter: Option<&str>,
) -> Result<StatsRollupSummary> {
    let filter_slice: Option<[String; 1]> = service_filter.map(|s| [s.to_string()]);
    let (stats_root_hash, mut nodes, total_rollups) =
        scan_stats_root_filtered(conn, policy, filter_slice.as_ref().map(|a| a.as_slice()))?;

    let mut local_skips = 0u64;
    let mut federated_skips = 0u64;
    let mut per_node_day: HashMap<(String, String, String), u64> = HashMap::new();
    let mut handle_row = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
        let svc: String = r.get(0)?;
        let stat_date: String = r.get(1)?;
        let node_pk: String = r.get(2)?;
        if !policy.is_node_eligible(&node_pk) {
            return Ok(());
        }
        let cnt = apply_daily_budgets(
            policy,
            &svc,
            &stat_date,
            &node_pk,
            r.get::<i64>(4)?.max(0) as u64,
            &mut per_node_day,
        );
        if cnt == 0 {
            return Ok(());
        }
        if node_pk == policy.self_pubkey {
            local_skips = local_skips.saturating_add(cnt);
        } else {
            federated_skips = federated_skips.saturating_add(cnt);
        }
        nodes.insert(node_pk);
        Ok(())
    };
    if let Some(req_svc) = service_filter {
        conn.query_each(
            "SELECT d.service, d.stat_date, d.node_pubkey, d.segment_id, d.skip_count
             FROM daily_skip_counters d
             INNER JOIN segments_view s ON s.segment_id = d.segment_id
             WHERE d.service = ?1 AND s.service = ?1 AND s.hidden = 0 AND s.votes > -2
             ORDER BY d.service ASC, d.stat_date ASC, d.node_pubkey ASC, d.segment_id ASC",
            sql_params![req_svc],
            &mut handle_row,
        )?;
    } else {
        conn.query_each(
            "SELECT d.service, d.stat_date, d.node_pubkey, d.segment_id, d.skip_count
             FROM daily_skip_counters d
             INNER JOIN segments_view s ON s.segment_id = d.segment_id
             WHERE s.hidden = 0 AND s.votes > -2
             ORDER BY d.service ASC, d.stat_date ASC, d.node_pubkey ASC, d.segment_id ASC",
            sql_params![],
            &mut handle_row,
        )?;
    }

    Ok(StatsRollupSummary {
        reporting_nodes: nodes.len(),
        total_rollups,
        local_skips,
        federated_skips,
        stats_root_hash,
    })
}

/// Apply the per-entry and per-node-per-day-per-site caps (in the caller's deterministic row order).
pub(crate) fn apply_daily_budgets(
    policy: &StatsPolicyFilter,
    service: &str,
    stat_date: &str,
    node_pk: &str,
    raw_skips: u64,
    per_node_day: &mut HashMap<(String, String, String), u64>,
) -> u64 {
    let mut cnt = policy.clamp_skips(node_pk, raw_skips);
    if cnt == 0 {
        return 0;
    }
    let used = per_node_day
        .entry((service.to_string(), stat_date.to_string(), node_pk.to_string()))
        .or_insert(0);
    let rem = policy.max_node_daily_skips.saturating_sub(*used);
    cnt = cnt.min(rem);
    *used = used.saturating_add(cnt);
    cnt
}

/// Soft byte budget for one page of rollups served to a peer (the pulling side accepts 2 MB).
pub const ROLLUP_PAGE_BYTE_BUDGET: usize = 1_000_000;

pub struct RollupPage {
    pub stats_root_hash: String,
    pub rollups: Vec<SignedStatsRollup>,
    /// `recv_seq` of the last row this page covered (eligible or not).
    pub last_seq: u64,
    /// Highest `recv_seq` in the table.
    pub latest_seq: u64,
    pub has_more: bool,
}

/// One page of policy-eligible signed rollups with `stat_date >= since_date`, ordered by the local
/// receive sequence so a peer can resume exactly where it stopped, however large the window is.
pub fn query_eligible_rollups_page<C: DbConn + ?Sized>(
    conn: &C,
    since_date: &str,
    since_seq: u64,
    policy: &StatsPolicyFilter,
    limit: usize,
) -> Result<RollupPage> {
    query_eligible_rollups_page_for_services(conn, since_date, since_seq, policy, None, limit)
}

/// Service-filtered variant of [`query_eligible_rollups_page`]: returns only rollups whose
/// `service` is in `services` (when `Some`) and computes `stats_root_hash` over that exact slice.
pub fn query_stats_rollups_latest_seq<C: DbConn + ?Sized>(conn: &C) -> Result<u64> {
    let latest_seq: i64 = conn.query_row(
        "SELECT COALESCE(MAX(recv_seq), 0) FROM stats_rollups",
        sql_params![],
        |r| r.get(0),
    )?;
    Ok(latest_seq.max(0) as u64)
}

pub fn query_eligible_rollups_page_for_services<C: DbConn + ?Sized>(
    conn: &C,
    since_date: &str,
    since_seq: u64,
    policy: &StatsPolicyFilter,
    services: Option<&[String]>,
    limit: usize,
) -> Result<RollupPage> {
    let stats_root_hash = query_stats_root_hash_for_services(conn, policy, services)?;
    let latest_seq = query_stats_rollups_latest_seq(conn)?;
    if let Some(allowed) = services {
        if allowed.is_empty() {
            return Ok(RollupPage {
                stats_root_hash,
                rollups: Vec::new(),
                last_seq: latest_seq,
                latest_seq,
                has_more: false,
            });
        }
    }
    let limit = limit.clamp(1, 500);
    let mut rollups = Vec::new();
    let mut seen_authors: HashSet<String> = HashSet::new();
    let mut last_seq = since_seq;
    let mut bytes = 0usize;
    let mut has_more = false;
    conn.query_each(
        "SELECT recv_seq, service, node_pubkey, raw_json
         FROM stats_rollups
         WHERE recv_seq > ?1 AND stat_date >= ?2
         ORDER BY recv_seq ASC",
        sql_params![since_seq as i64, since_date],
        |r| {
            if has_more {
                return Ok(());
            }
            if rollups.len() >= limit || (!rollups.is_empty() && bytes >= ROLLUP_PAGE_BYTE_BUDGET) {
                has_more = true;
                return Ok(());
            }
            last_seq = r.get::<i64>(0)?.max(0) as u64;
            let svc: String = r.get(1)?;
            if let Some(allowed) = services {
                if !allowed.iter().any(|s| s == &svc) {
                    return Ok(());
                }
            }
            let node_pk: String = r.get(2)?;
            if !policy.is_node_eligible(&node_pk) {
                return Ok(());
            }
            let raw: String = r.get(3)?;
            if let Ok(mut rollup) = serde_json::from_str::<SignedStatsRollup>(&raw) {
                if rollup.v != crate::protocol::ROLLUP_FORMAT_VERSION {
                    return Ok(());
                }
                if seen_authors.insert(node_pk.clone()) {
                    if rollup.pubkey.as_deref().map(str::is_empty).unwrap_or(true) {
                        if let Some(pk_blob) = conn.query_opt(
                            "SELECT pubkey FROM keys WHERE key_id = ?1",
                            sql_params![&node_pk],
                            |kr| kr.get::<Vec<u8>>(0),
                        )? {
                            rollup.pubkey = Some(crate::crypto::base64url_encode(&pk_blob));
                        }
                    }
                } else {
                    rollup.pubkey = None;
                }
                let entries_bytes: usize = rollup
                    .entries
                    .iter()
                    .map(|e| e.segment_id.len() + 36)
                    .sum();
                let sig_extra = rollup
                    .sig
                    .len()
                    .saturating_sub(crate::crypto::SIG_B64_LEN_S1);
                let pk_extra = rollup.pubkey.as_ref().map(|p| p.len() + 14).unwrap_or(0);
                bytes += entries_bytes + 3750 + sig_extra + pk_extra;
                rollups.push(rollup);
            }
            Ok(())
        },
    )?;
    Ok(RollupPage {
        stats_root_hash,
        rollups,
        last_seq,
        latest_seq: latest_seq.max(0) as u64,
        has_more,
    })
}

pub(crate) fn load_eligible_skips_by_segment<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    service_filter: Option<&str>,
) -> Result<HashMap<String, u64>> {
    let mut by_seg: HashMap<String, u64> = HashMap::new();
    let mut per_node_day: HashMap<(String, String, String), u64> = HashMap::new();
    let mut handle = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
        let svc: String = r.get(0)?;
        let stat_date: String = r.get(1)?;
        let node_pk: String = r.get(2)?;
        if !policy.is_node_eligible(&node_pk) {
            return Ok(());
        }
        let seg_id: String = r.get(3)?;
        let cnt = apply_daily_budgets(
            policy,
            &svc,
            &stat_date,
            &node_pk,
            r.get::<i64>(4)?.max(0) as u64,
            &mut per_node_day,
        );
        if cnt > 0 {
            let e = by_seg.entry(seg_id).or_insert(0);
            *e = e.saturating_add(cnt);
        }
        Ok(())
    };
    if let Some(req_svc) = service_filter {
        conn.query_each(
            "SELECT service, stat_date, node_pubkey, segment_id, skip_count
             FROM daily_skip_counters
             WHERE service = ?1 AND skip_count > 0
             ORDER BY service ASC, stat_date ASC, node_pubkey ASC, segment_id ASC",
            sql_params![req_svc],
            &mut handle,
        )?;
    } else {
        conn.query_each(
            "SELECT service, stat_date, node_pubkey, segment_id, skip_count
             FROM daily_skip_counters
             WHERE skip_count > 0
             ORDER BY service ASC, stat_date ASC, node_pubkey ASC, segment_id ASC",
            sql_params![],
            &mut handle,
        )?;
    }
    Ok(by_seg)
}

/// Aggregate real network-wide totals (used by `/api/getTotalStats` and `/api/status`).
pub fn query_total_stats_with_policy<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
) -> Result<TotalStatsSummary> {
    query_total_stats_with_baseline(conn, policy, None)
}

/// Fast `query_total_stats_with_policy` backed by immutable `GenesisStatsBaseline` when present.
pub fn query_total_stats_with_baseline<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    baseline: Option<&GenesisStatsBaseline>,
) -> Result<TotalStatsSummary> {
    query_total_stats_for_service(conn, policy, baseline, None)
}

/// Site-filterable variant of [`query_total_stats_with_baseline`].
pub fn query_total_stats_for_service<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    baseline: Option<&GenesisStatsBaseline>,
    service_filter: Option<&str>,
) -> Result<TotalStatsSummary> {
    let scope_key = service_filter.unwrap_or("");
    if let Some((b_all, base)) = baseline.and_then(|b| b.scope_for(service_filter).map(|s| (b, s))) {
        let contrib_scope_key = b_all.contributors_scope_key(service_filter);
        let _snap = ReadSnapshotGuard::enter(conn)?;
        let delta = b_all.cached_view_delta(conn, service_filter)?;
        let daily_by_seg = load_eligible_skips_by_segment(conn, policy, service_filter)?;

        let mut extra_skips = 0u64;
        let mut extra_saved_ms = 0u64;
        for (seg_id, sk) in &daily_by_seg {
            if let Some((act, start_ms, end_ms, seg_svc)) = conn.query_opt(
                "SELECT action_type, start_ms, end_ms, service
                 FROM segments_view
                 WHERE segment_id = ?1 AND hidden = 0 AND votes > -2",
                sql_params![seg_id],
                |r| {
                    Ok((
                        r.get::<String>(0)?,
                        r.get::<i64>(1)?,
                        r.get::<i64>(2)?,
                        r.get::<String>(3)?,
                    ))
                },
            )? {
                if service_filter.map(|req| req != seg_svc).unwrap_or(false) {
                    continue;
                }
                let dur = skip_duration_ms(&act, start_ms, end_ms);
                extra_skips = extra_skips.saturating_add(*sk);
                extra_saved_ms = extra_saved_ms.saturating_add(sk.saturating_mul(dur));
            }
        }

        let segments = (base.visible_segments as i64 + delta.d_visible_segments).max(0) as u64;
        let base_skips = (base.visible_base_skips as i128 + delta.d_base_skips).max(0) as u64;
        let base_saved = (base.visible_base_saved_ms as i128 + delta.d_base_saved_ms).max(0) as u64;
        let total_events: i64 = if let Some(req_svc) = service_filter {
            conn.query_row(
                "SELECT COUNT(*) FROM events WHERE scope = ?1",
                sql_params![req_svc],
                |r| r.get(0),
            )?
        } else {
            conn.query_row("SELECT COUNT(*) FROM events", sql_params![], |r| r.get(0))?
        };

        return Ok(TotalStatsSummary {
            contributors: delta.adjust_contributors_cached(conn, contrib_scope_key, base, Some(b_all))?,
            segments,
            videos: delta.adjust_visible_videos_cached(conn, scope_key, base, Some(b_all))?,
            skips: base_skips.saturating_add(extra_skips),
            saved_ms: base_saved.saturating_add(extra_saved_ms),
            total_events: total_events as u64,
        });
    }

    let daily_by_seg = load_eligible_skips_by_segment(conn, policy, service_filter)?;
    let mut contributors: HashSet<String> = HashSet::new();
    let mut videos: HashSet<String> = HashSet::new();
    let mut segments = 0u64;
    let mut skips = 0u64;
    let mut saved_ms = 0u64;

    let mut handle = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
        let seg_id: String = r.get(0)?;
        let vid: String = r.get(1)?;
        let author: String = r.get(2)?;
        let cid: String = r.get(3)?;
        let act: String = r.get(4)?;
        let start_ms: i64 = r.get(5)?;
        let end_ms: i64 = r.get(6)?;
        let base_views = r.get::<i64>(7)?.max(0) as u64;

        let contrib = effective_contributor_id(cid, author);
        if !contrib.is_empty() {
            contributors.insert(contrib);
        }
        videos.insert(vid);
        segments += 1;

        let eff_skips =
            base_views.saturating_add(daily_by_seg.get(&seg_id).copied().unwrap_or(0));
        skips = skips.saturating_add(eff_skips);
        let dur = skip_duration_ms(&act, start_ms, end_ms);
        saved_ms = saved_ms.saturating_add(eff_skips.saturating_mul(dur));
        Ok(())
    };

    if let Some(req_svc) = service_filter {
        conn.query_stream(
            "SELECT segment_id, video_id, author, contributor_id, action_type, start_ms, end_ms, views
             FROM segments_view
             WHERE service = ?1 AND hidden = 0 AND votes > -2",
            sql_params![req_svc],
            &mut handle,
        )?;
    } else {
        conn.query_stream(
            "SELECT segment_id, video_id, author, contributor_id, action_type, start_ms, end_ms, views
             FROM segments_view
             WHERE hidden = 0 AND votes > -2",
            sql_params![],
            &mut handle,
        )?;
    }

    let total_events: i64 = if let Some(req_svc) = service_filter {
        conn.query_row(
            "SELECT COUNT(*) FROM events WHERE scope = ?1",
            sql_params![req_svc],
            |r| r.get(0),
        )?
    } else {
        conn.query_row("SELECT COUNT(*) FROM events", sql_params![], |r| r.get(0))?
    };
    Ok(TotalStatsSummary {
        contributors: contributors.len() as u64,
        segments,
        videos: videos.len() as u64,
        skips,
        saved_ms,
        total_events: total_events as u64,
    })
}

/// Mainline-compatible `GET /api/overview` (backs `/stats/overview/`).
pub fn query_bsb_overview<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    collection_enabled: bool,
    collection_started_date: &str,
    now_ms: u64,
    days: usize,
    events_root_xor: String,
) -> Result<BsbOverviewResponse> {
    query_bsb_overview_with_baseline(
        conn,
        policy,
        collection_enabled,
        collection_started_date,
        now_ms,
        days,
        events_root_xor,
        None,
    )
}

/// Fast `GET /api/overview` backed by precomputed `GenesisStatsBaseline` when present.
#[allow(clippy::too_many_arguments)]
pub fn query_bsb_overview_with_baseline<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    collection_enabled: bool,
    collection_started_date: &str,
    now_ms: u64,
    days: usize,
    events_root_xor: String,
    baseline: Option<&GenesisStatsBaseline>,
) -> Result<BsbOverviewResponse> {
    query_bsb_overview_for_service(
        conn,
        policy,
        collection_enabled,
        collection_started_date,
        now_ms,
        days,
        events_root_xor,
        baseline,
        None,
    )
}

/// Site-filterable variant of [`query_bsb_overview_with_baseline`].
#[allow(clippy::too_many_arguments)]
pub fn query_bsb_overview_for_service<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    collection_enabled: bool,
    collection_started_date: &str,
    now_ms: u64,
    days: usize,
    events_root_xor: String,
    baseline: Option<&GenesisStatsBaseline>,
    service_filter: Option<&str>,
) -> Result<BsbOverviewResponse> {
    let scope_key = service_filter.unwrap_or("");
    if let Some((b_all, base)) = baseline.and_then(|b| b.scope_for(service_filter).map(|s| (b, s))) {
        let contrib_scope_key = b_all.contributors_scope_key(service_filter);
        let _snap = ReadSnapshotGuard::enter(conn)?;
        let days = days.clamp(1, 90);
        let dates = last_n_cst_dates(now_ms, days);
        let first_date = dates.first().cloned().unwrap_or_default();

        let rollup_summary = query_stats_rollup_summary_for_service(conn, policy, service_filter)?;
        let daily_by_seg = load_eligible_skips_by_segment(conn, policy, service_filter)?;
        let delta = b_all.cached_view_delta(conn, service_filter)?;

        let mut seg_dur_cache: HashMap<String, Option<u64>> = HashMap::new();
        let mut extra_skips = 0u64;
        let mut extra_saved_ms = 0u64;
        let lookup_dur = |seg_id: &str,
                          cache: &mut HashMap<String, Option<u64>>|
         -> Result<Option<u64>> {
            if let Some(&cached) = cache.get(seg_id) {
                return Ok(cached);
            }
            let found = conn.query_opt(
                "SELECT action_type, start_ms, end_ms, service
                 FROM segments_view
                 WHERE segment_id = ?1 AND hidden = 0 AND votes > -2",
                sql_params![seg_id],
                |r| {
                    let act: String = r.get(0)?;
                    let start_ms: i64 = r.get(1)?;
                    let end_ms: i64 = r.get(2)?;
                    let seg_svc: String = r.get(3)?;
                    Ok((skip_duration_ms(&act, start_ms, end_ms), seg_svc))
                },
            )?;
            let matched = found.and_then(|(dur, seg_svc)| {
                if service_filter.map(|req| req != seg_svc).unwrap_or(false) {
                    None
                } else {
                    Some(dur)
                }
            });
            cache.insert(seg_id.to_string(), matched);
            Ok(matched)
        };

        for (seg_id, sk) in &daily_by_seg {
            if let Some(dur) = lookup_dur(seg_id, &mut seg_dur_cache)? {
                extra_skips = extra_skips.saturating_add(*sk);
                extra_saved_ms = extra_saved_ms.saturating_add(sk.saturating_mul(dur));
            }
        }

        let mut daily_skips_saved: HashMap<String, (u64, u64)> = HashMap::new();
        let mut handle_daily = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
            let d: String = r.get(0)?;
            let node_pk: String = r.get(1)?;
            if !policy.is_node_eligible(&node_pk) {
                return Ok(());
            }
            let seg_id: String = r.get(2)?;
            let Some(dur) = lookup_dur(&seg_id, &mut seg_dur_cache)? else {
                return Ok(());
            };
            let cnt = policy.clamp_skips(&node_pk, r.get::<i64>(3)?.max(0) as u64);
            let entry = daily_skips_saved.entry(d).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(cnt);
            entry.1 = entry.1.saturating_add(cnt.saturating_mul(dur));
            Ok(())
        };
        if let Some(req_svc) = service_filter {
            conn.query_each(
                "SELECT stat_date, node_pubkey, segment_id, skip_count
                 FROM daily_skip_counters
                 WHERE service = ?1 AND stat_date >= ?2 AND skip_count > 0",
                sql_params![req_svc, &first_date],
                &mut handle_daily,
            )?;
        } else {
            conn.query_each(
                "SELECT stat_date, node_pubkey, segment_id, skip_count
                 FROM daily_skip_counters
                 WHERE stat_date >= ?1 AND skip_count > 0",
                sql_params![&first_date],
                &mut handle_daily,
            )?;
        }

        let history: Vec<BsbOverviewHistoryRow> = dates
            .into_iter()
            .map(|d| {
                let base_s = base.daily_submissions.get(d.as_str()).copied().unwrap_or(0) as i64;
                let delta_s = delta.daily_sub_deltas.get(&d).copied().unwrap_or(0);
                let subs = (base_s + delta_s).max(0) as u64;
                if !collection_enabled || d.as_str() < collection_started_date {
                    BsbOverviewHistoryRow {
                        date: d,
                        submissions: subs,
                        skips: None,
                        saved_ms: None,
                    }
                } else {
                    let (sk, sv) = daily_skips_saved.get(&d).copied().unwrap_or((0, 0));
                    BsbOverviewHistoryRow {
                        date: d,
                        submissions: subs,
                        skips: Some(sk),
                        saved_ms: Some(sv),
                    }
                }
            })
            .collect();

        let mut cat_counts: HashMap<String, i64> = base
            .category_counts
            .iter()
            .map(|(k, &v)| (k.clone(), v as i64))
            .collect();
        for (k, &dv) in &delta.cat_deltas {
            *cat_counts.entry(k.clone()).or_insert(0) += dv;
        }
        let mut categories: Vec<BsbOverviewCategoryRow> = cat_counts
            .into_iter()
            .filter_map(|(category, cnt)| {
                (cnt > 0).then_some(BsbOverviewCategoryRow {
                    category,
                    segments: cnt as u64,
                })
            })
            .collect();
        categories.sort_by(|a, b| b.segments.cmp(&a.segments).then(a.category.cmp(&b.category)));

        let started_at = if collection_enabled && !collection_started_date.is_empty() {
            Some(format!("{collection_started_date}T00:00:00+08:00"))
        } else {
            None
        };

        let total_segments =
            (base.visible_segments as i64 + delta.d_visible_segments).max(0) as u64;
        let base_skips = (base.visible_base_skips as i128 + delta.d_base_skips).max(0) as u64;
        let base_saved =
            (base.visible_base_saved_ms as i128 + delta.d_base_saved_ms).max(0) as u64;

        return Ok(BsbOverviewResponse {
            api_version: 1,
            generated_at: unix_ms_to_rfc3339_utc(now_ms),
            totals: BsbOverviewTotals {
                contributors: delta.adjust_contributors_cached(conn, contrib_scope_key, base, Some(b_all))?,
                segments: total_segments,
                videos: delta.adjust_visible_videos_cached(conn, scope_key, base, Some(b_all))?,
                skips: base_skips.saturating_add(extra_skips),
                saved_ms: base_saved.saturating_add(extra_saved_ms),
            },
            collection: BsbOverviewCollection {
                enabled: collection_enabled,
                started_at,
            },
            history,
            categories,
            federation: BsbStatsFederationMeta {
                reporting_nodes: rollup_summary.reporting_nodes,
                trusted_nodes_only: true,
                stats_root_hash: rollup_summary.stats_root_hash,
                events_root_xor: Some(events_root_xor),
                nodes_root_hash: Some(crate::db::node_census::query_nodes_root_hash(
                    conn, policy,
                )?),
            },
        });
    }

    let days = days.clamp(1, 90);
    let dates = last_n_cst_dates(now_ms, days);
    let first_date = dates.first().cloned().unwrap_or_default();
    let window_start_ms = cst_date_bounds_ms(&first_date).map(|(s, _)| s).unwrap_or(0);

    let rollup_summary = query_stats_rollup_summary_for_service(conn, policy, service_filter)?;
    let daily_by_seg = load_eligible_skips_by_segment(conn, policy, service_filter)?;

    let mut contributors: HashSet<String> = HashSet::new();
    let mut videos: HashSet<String> = HashSet::new();
    let mut total_segments = 0u64;
    let mut total_skips = 0u64;
    let mut total_saved_ms = 0u64;
    let mut cat_counts: HashMap<String, u64> = HashMap::new();
    let mut daily_submissions: HashMap<String, u64> = HashMap::new();
    let mut seg_dur_map: HashMap<String, u64> = HashMap::new();

    let mut handle_seg = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
        let seg_id: String = r.get(0)?;
        let vid: String = r.get(1)?;
        let author: String = r.get(2)?;
        let cid: String = r.get(3)?;
        let cat: String = r.get(4)?;
        let act: String = r.get(5)?;
        let start_ms: i64 = r.get(6)?;
        let end_ms: i64 = r.get(7)?;
        let base_views = r.get::<i64>(8)?.max(0) as u64;
        let submitted_ms: i64 = r.get(9)?;

        let contrib = effective_contributor_id(cid, author);
        if !contrib.is_empty() {
            contributors.insert(contrib);
        }
        videos.insert(vid);
        total_segments += 1;
        *cat_counts.entry(cat).or_insert(0) += 1;

        let dur = skip_duration_ms(&act, start_ms, end_ms);
        let eff_skips =
            base_views.saturating_add(daily_by_seg.get(&seg_id).copied().unwrap_or(0));
        total_skips = total_skips.saturating_add(eff_skips);
        total_saved_ms = total_saved_ms.saturating_add(eff_skips.saturating_mul(dur));
        seg_dur_map.insert(seg_id, dur);

        if submitted_ms >= window_start_ms && submitted_ms > 0 {
            let d = unix_ms_to_cst_date(submitted_ms as u64);
            *daily_submissions.entry(d).or_insert(0) += 1;
        }
        Ok(())
    };
    if let Some(req_svc) = service_filter {
        conn.query_stream(
            "SELECT segment_id, video_id, author, contributor_id, category, action_type,
                    start_ms, end_ms, views, time_submitted_ms
             FROM segments_view
             WHERE service = ?1 AND hidden = 0 AND votes > -2",
            sql_params![req_svc],
            &mut handle_seg,
        )?;
    } else {
        conn.query_stream(
            "SELECT segment_id, video_id, author, contributor_id, category, action_type,
                    start_ms, end_ms, views, time_submitted_ms
             FROM segments_view
             WHERE hidden = 0 AND votes > -2",
            sql_params![],
            &mut handle_seg,
        )?;
    }

    let mut daily_skips_saved: HashMap<String, (u64, u64)> = HashMap::new();
    let mut handle_daily = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
        let d: String = r.get(0)?;
        let node_pk: String = r.get(1)?;
        if !policy.is_node_eligible(&node_pk) {
            return Ok(());
        }
        let seg_id: String = r.get(2)?;
        let Some(&dur) = seg_dur_map.get(&seg_id) else {
            return Ok(());
        };
        let cnt = policy.clamp_skips(&node_pk, r.get::<i64>(3)?.max(0) as u64);
        let entry = daily_skips_saved.entry(d).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(cnt);
        entry.1 = entry.1.saturating_add(cnt.saturating_mul(dur));
        Ok(())
    };
    if let Some(req_svc) = service_filter {
        conn.query_each(
            "SELECT stat_date, node_pubkey, segment_id, skip_count
             FROM daily_skip_counters
             WHERE service = ?1 AND stat_date >= ?2 AND skip_count > 0",
            sql_params![req_svc, &first_date],
            &mut handle_daily,
        )?;
    } else {
        conn.query_each(
            "SELECT stat_date, node_pubkey, segment_id, skip_count
             FROM daily_skip_counters
             WHERE stat_date >= ?1 AND skip_count > 0",
            sql_params![&first_date],
            &mut handle_daily,
        )?;
    }

    let history: Vec<BsbOverviewHistoryRow> = dates
        .into_iter()
        .map(|d| {
            let subs = daily_submissions.get(&d).copied().unwrap_or(0);
            if !collection_enabled || d.as_str() < collection_started_date {
                BsbOverviewHistoryRow {
                    date: d,
                    submissions: subs,
                    skips: None,
                    saved_ms: None,
                }
            } else {
                let (sk, sv) = daily_skips_saved.get(&d).copied().unwrap_or((0, 0));
                BsbOverviewHistoryRow {
                    date: d,
                    submissions: subs,
                    skips: Some(sk),
                    saved_ms: Some(sv),
                }
            }
        })
        .collect();

    let mut categories: Vec<BsbOverviewCategoryRow> = cat_counts
        .into_iter()
        .map(|(category, segments)| BsbOverviewCategoryRow { category, segments })
        .collect();
    categories.sort_by(|a, b| b.segments.cmp(&a.segments).then(a.category.cmp(&b.category)));

    let started_at = if collection_enabled && !collection_started_date.is_empty() {
        Some(format!("{collection_started_date}T00:00:00+08:00"))
    } else {
        None
    };

    Ok(BsbOverviewResponse {
        api_version: 1,
        generated_at: unix_ms_to_rfc3339_utc(now_ms),
        totals: BsbOverviewTotals {
            contributors: contributors.len() as u64,
            segments: total_segments,
            videos: videos.len() as u64,
            skips: total_skips,
            saved_ms: total_saved_ms,
        },
        collection: BsbOverviewCollection {
            enabled: collection_enabled,
            started_at,
        },
        history,
        categories,
        federation: BsbStatsFederationMeta {
            reporting_nodes: rollup_summary.reporting_nodes,
            trusted_nodes_only: true,
            stats_root_hash: rollup_summary.stats_root_hash,
            events_root_xor: Some(events_root_xor),
            nodes_root_hash: Some(crate::db::node_census::query_nodes_root_hash(
                conn, policy,
            )?),
        },
    })
}

/// Mainline-compatible `GET /api/leaderboard?sort={submissions|saved|skips}&filter={all|users|nodes}&page=&limit=` (backs `/stats/`).
pub fn query_bsb_leaderboard<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    sort: LeaderboardSort,
    page: usize,
    limit: usize,
    now_ms: u64,
) -> Result<BsbLeaderboardResponse> {
    query_bsb_leaderboard_with_baseline(
        conn,
        policy,
        sort,
        LeaderboardFilter::All,
        page,
        limit,
        now_ms,
        None,
    )
}

/// Fast `GET /api/leaderboard` backed by precomputed `GenesisStatsBaseline` when present.
#[allow(clippy::too_many_arguments)]
pub fn query_bsb_leaderboard_with_baseline<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    sort: LeaderboardSort,
    filter: LeaderboardFilter,
    page: usize,
    limit: usize,
    now_ms: u64,
    baseline: Option<&GenesisStatsBaseline>,
) -> Result<BsbLeaderboardResponse> {
    query_bsb_leaderboard_for_service(
        conn, policy, sort, filter, page, limit, now_ms, baseline, None,
    )
}

/// Site-filterable variant of [`query_bsb_leaderboard_with_baseline`].
#[allow(clippy::too_many_arguments)]
pub fn query_bsb_leaderboard_for_service<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    sort: LeaderboardSort,
    filter: LeaderboardFilter,
    page: usize,
    limit: usize,
    now_ms: u64,
    baseline: Option<&GenesisStatsBaseline>,
    service_filter: Option<&str>,
) -> Result<BsbLeaderboardResponse> {
    let node_meta_of = |nodes: &HashMap<String, NodeIdentityMeta>, uid: &str| {
        match nodes.get(uid) {
            Some(m) => (true, Some(m.role.clone()), m.is_seed),
            None => (false, None, false),
        }
    };

    let cmp_lb = |a: &(&str, u64, u64, u64), b: &(&str, u64, u64, u64)| match sort {
        LeaderboardSort::Submissions => b
            .1
            .cmp(&a.1)
            .then(b.3.cmp(&a.3))
            .then(b.2.cmp(&a.2))
            .then(a.0.cmp(b.0)),
        LeaderboardSort::Saved => b
            .3
            .cmp(&a.3)
            .then(b.2.cmp(&a.2))
            .then(b.1.cmp(&a.1))
            .then(a.0.cmp(b.0)),
        LeaderboardSort::Skips => b
            .2
            .cmp(&a.2)
            .then(b.3.cmp(&a.3))
            .then(b.1.cmp(&a.1))
            .then(a.0.cmp(b.0)),
    };

    if let Some((b_all, base)) = baseline.and_then(|b| b.scope_for(service_filter).map(|s| (b, s))) {
        let scope_key = b_all.contributors_scope_key(service_filter);
        let _snap = ReadSnapshotGuard::enter(conn)?;
        let page = page.max(1);
        let limit = limit.clamp(1, 100);

        let rollup_summary = query_stats_rollup_summary_for_service(conn, policy, service_filter)?;
        let daily_by_seg = load_eligible_skips_by_segment(conn, policy, service_filter)?;
        let node_ids = load_known_node_identities(conn, &policy.trust, Some(&policy.self_pubkey))?;
        let base_delta = b_all.cached_view_delta(conn, service_filter)?;
        let mut contrib_deltas = base_delta.contrib_deltas.clone();

        for (seg_id, sk) in &daily_by_seg {
            let row_opt = conn.query_opt(
                "SELECT author, contributor_id, action_type, start_ms, end_ms, service
                 FROM segments_view
                 WHERE segment_id = ?1 AND hidden = 0 AND votes > -2",
                sql_params![seg_id],
                |r| {
                    Ok((
                        r.get::<String>(0)?,
                        r.get::<String>(1)?,
                        r.get::<String>(2)?,
                        r.get::<i64>(3)?,
                        r.get::<i64>(4)?,
                        r.get::<String>(5)?,
                    ))
                },
            )?;
            let Some((author, cid, act, start_ms, end_ms, seg_svc)) = row_opt else {
                continue;
            };
            if service_filter.map(|req| req != seg_svc).unwrap_or(false) {
                continue;
            }
            let contrib = effective_contributor_id(cid, author);
            if contrib.is_empty() {
                continue;
            }
            let dur = skip_duration_ms(&act, start_ms, end_ms);
            let saved = sk.saturating_mul(dur);
            let e = contrib_deltas.entry(contrib).or_insert((0, 0, 0));
            e.1 += *sk as i128;
            e.2 += saved as i128;
        }

        let offset = (page - 1).saturating_mul(limit);
        let (total, page_items): (usize, Vec<(String, u64, u64, u64)>) =
            if filter == LeaderboardFilter::Nodes {
                let mut list: Vec<(String, u64, u64, u64)> = Vec::new();
                for uid in node_ids.keys() {
                    if policy.deactivated.contains(uid) {
                        continue;
                    }
                    let (b_sub, b_sk, b_sv) = b_all
                        .lookup_genesis_contrib_totals(conn, scope_key, uid)?
                        .unwrap_or((0, 0, 0));
                    let (subs, skips, saved_ms) = if let Some(&(d_sub, d_sk, d_sv)) =
                        contrib_deltas.get(uid)
                    {
                        (
                            (b_sub as i64 + d_sub).max(0) as u64,
                            (b_sk as i128 + d_sk).max(0) as u64,
                            (b_sv as i128 + d_sv).max(0) as u64,
                        )
                    } else {
                        (b_sub, b_sk, b_sv)
                    };
                    if subs > 0 {
                        list.push((uid.clone(), subs, skips, saved_ms));
                    }
                }
                list.sort_unstable_by(|a, b| {
                    cmp_lb(
                        &(a.0.as_str(), a.1, a.2, a.3),
                        &(b.0.as_str(), b.1, b.2, b.3),
                    )
                });
                let total = list.len();
                let page_items = list.into_iter().skip(offset).take(limit).collect();
                (total, page_items)
            } else {
                // Exact total count for `All` or `Users` in O(|delta| + |node_ids|)
                let mut total_i64 = base.visible_contributors_count as i64;
                if filter == LeaderboardFilter::Users {
                    for n_uid in node_ids.keys() {
                        let has_base = b_all
                            .lookup_genesis_contrib_totals(conn, scope_key, n_uid)?
                            .is_some();
                        if has_base {
                            total_i64 -= 1;
                        }
                    }
                }

                let mut modified: Vec<(String, u64, u64, u64)> = Vec::new();
                for (uid, &(d_sub, d_sk, d_sv)) in &contrib_deltas {
                    // (Such a key is never among the genesis contributors, so the total is right
                    // without it.)
                    if !filter.matches(node_ids.contains_key(uid))
                        || policy.deactivated.contains(uid)
                    {
                        continue;
                    }
                    let base_opt = b_all.lookup_genesis_contrib_totals(conn, scope_key, uid)?;
                    let had_base = base_opt.map(|b| b.0 > 0).unwrap_or(false);
                    let (b_sub, b_sk, b_sv) = base_opt.unwrap_or((0, 0, 0));
                    let subs = (b_sub as i64 + d_sub).max(0) as u64;
                    let skips = (b_sk as i128 + d_sk).max(0) as u64;
                    let saved_ms = (b_sv as i128 + d_sv).max(0) as u64;
                    if !had_base && subs > 0 {
                        total_i64 += 1;
                    } else if had_base && subs == 0 {
                        total_i64 -= 1;
                    }
                    if subs > 0 {
                        modified.push((uid.clone(), subs, skips, saved_ms));
                    }
                }
                modified.sort_unstable_by(|a, b| {
                    cmp_lb(
                        &(a.0.as_str(), a.1, a.2, a.3),
                        &(b.0.as_str(), b.1, b.2, b.3),
                    )
                });

                // Stream at most `offset + limit + |delta| + |node_ids|` pre-sorted rows from
                // covering index and merge-sort on the fly with `modified`.
                let order_sql = match sort {
                    LeaderboardSort::Submissions => {
                        "SELECT contributor_id, visible_submissions, base_skips, base_saved_ms
                         FROM genesis_stats_contributors
                         WHERE scope = ?1
                         ORDER BY visible_submissions DESC, base_saved_ms DESC, base_skips DESC, contributor_id ASC
                         LIMIT ?2"
                    }
                    LeaderboardSort::Saved => {
                        "SELECT contributor_id, visible_submissions, base_skips, base_saved_ms
                         FROM genesis_stats_contributors
                         WHERE scope = ?1
                         ORDER BY base_saved_ms DESC, base_skips DESC, visible_submissions DESC, contributor_id ASC
                         LIMIT ?2"
                    }
                    LeaderboardSort::Skips => {
                        "SELECT contributor_id, visible_submissions, base_skips, base_saved_ms
                         FROM genesis_stats_contributors
                         WHERE scope = ?1
                         ORDER BY base_skips DESC, base_saved_ms DESC, visible_submissions DESC, contributor_id ASC
                         LIMIT ?2"
                    }
                };
                let sql_limit = offset
                    .saturating_add(limit)
                    .saturating_add(contrib_deltas.len())
                    .saturating_add(node_ids.len())
                    .saturating_add(1) as i64;
                let mut page_items: Vec<(String, u64, u64, u64)> = Vec::with_capacity(limit);
                let mut emitted = 0usize;
                let mut mod_idx = 0usize;
                let target_end = offset.saturating_add(limit);

                conn.query_stream(order_sql, sql_params![scope_key, sql_limit], |r| {
                    if emitted >= target_end {
                        return Ok(());
                    }
                    let uid = r.get_str(0)?;
                    if contrib_deltas.contains_key(uid)
                        || !filter.matches(node_ids.contains_key(uid))
                    {
                        return Ok(());
                    }
                    let subs = r.get::<i64>(1)?.max(0) as u64;
                    let skips = r.get::<i64>(2)?.max(0) as u64;
                    let saved_ms = r.get::<i64>(3)?.max(0) as u64;
                    let db_item = (uid, subs, skips, saved_ms);

                    while mod_idx < modified.len() && emitted < target_end {
                        let m = &modified[mod_idx];
                        let m_ref = (m.0.as_str(), m.1, m.2, m.3);
                        if cmp_lb(&m_ref, &db_item) != std::cmp::Ordering::Greater {
                            if emitted >= offset {
                                page_items.push(m.clone());
                            }
                            emitted += 1;
                            mod_idx += 1;
                        } else {
                            break;
                        }
                    }
                    if emitted < target_end {
                        if emitted >= offset {
                            page_items.push((uid.to_string(), subs, skips, saved_ms));
                        }
                        emitted += 1;
                    }
                    Ok(())
                })?;

                while mod_idx < modified.len() && emitted < target_end {
                    if emitted >= offset {
                        page_items.push(modified[mod_idx].clone());
                    }
                    emitted += 1;
                    mod_idx += 1;
                }
                (total_i64.max(0) as usize, page_items)
            };

        let total_pages = if total == 0 {
            0
        } else {
            total.div_ceil(limit)
        };
        let page_uids: Vec<String> = page_items.iter().map(|(u, _, _, _)| u.clone()).collect();
        let profiles = load_display_profiles_for_contributors(
            conn,
            &policy.trust,
            policy.self_bridge_pubkey.as_deref(),
            &page_uids,
        )?;
        let genesis_names = lookup_genesis_user_names(conn, &page_uids, service_filter)?;
        let mut rows: Vec<BsbLeaderboardRow> = Vec::with_capacity(page_items.len());
        for (idx, (uid, submissions, skips, saved_ms)) in page_items.into_iter().enumerate() {
            let (user_name, has_custom_name) =
                profiles.resolve_user_display(&uid, genesis_names.get(&uid).map(String::as_str));
            let (is_node, node_role, is_seed) = node_meta_of(&node_ids, &uid);
            rows.push(BsbLeaderboardRow {
                rank: offset + idx + 1,
                user_name,
                has_custom_name,
                is_node,
                node_role,
                is_seed,
                public_user_id: uid,
                submissions,
                skips,
                saved_ms,
            });
        }

        return Ok(BsbLeaderboardResponse {
            api_version: 1,
            generated_at: unix_ms_to_rfc3339_utc(now_ms),
            sort: sort.as_str().to_string(),
            filter: filter.as_str().to_string(),
            rows,
            pagination: BsbLeaderboardPagination {
                page,
                limit,
                total,
                total_pages,
            },
            federation: BsbStatsFederationMeta {
                reporting_nodes: rollup_summary.reporting_nodes,
                trusted_nodes_only: true,
                stats_root_hash: rollup_summary.stats_root_hash,
                events_root_xor: None,
                nodes_root_hash: None,
            },
        });
    }

    let page = page.max(1);
    let limit = limit.clamp(1, 100);

    let rollup_summary = query_stats_rollup_summary_for_service(conn, policy, service_filter)?;
    let daily_by_seg = load_eligible_skips_by_segment(conn, policy, service_filter)?;
    let node_ids = load_known_node_identities(conn, &policy.trust, Some(&policy.self_pubkey))?;

    // contributor_id -> (submissions, skips, saved_ms)
    let mut agg: HashMap<String, (u64, u64, u64)> = HashMap::new();
    let mut handle = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
        let seg_id: String = r.get(0)?;
        let author: String = r.get(1)?;
        let cid: String = r.get(2)?;
        let act: String = r.get(3)?;
        let start_ms: i64 = r.get(4)?;
        let end_ms: i64 = r.get(5)?;
        let base_views = r.get::<i64>(6)?.max(0) as u64;

        let contrib = effective_contributor_id(cid, author);
        if contrib.is_empty() {
            return Ok(());
        }
        let eff_skips =
            base_views.saturating_add(daily_by_seg.get(&seg_id).copied().unwrap_or(0));
        let dur = skip_duration_ms(&act, start_ms, end_ms);
        let saved = eff_skips.saturating_mul(dur);

        let e = agg.entry(contrib).or_insert((0, 0, 0));
        e.0 = e.0.saturating_add(1);
        e.1 = e.1.saturating_add(eff_skips);
        e.2 = e.2.saturating_add(saved);
        Ok(())
    };
    if let Some(req_svc) = service_filter {
        conn.query_stream(
            "SELECT segment_id, author, contributor_id, action_type, start_ms, end_ms, views
             FROM segments_view
             WHERE service = ?1 AND hidden = 0 AND votes > -2",
            sql_params![req_svc],
            &mut handle,
        )?;
    } else {
        conn.query_stream(
            "SELECT segment_id, author, contributor_id, action_type, start_ms, end_ms, views
             FROM segments_view
             WHERE hidden = 0 AND votes > -2",
            sql_params![],
            &mut handle,
        )?;
    }

    let mut list: Vec<(String, u64, u64, u64)> = agg
        .into_iter()
        .filter(|(uid, _)| {
            filter.matches(node_ids.contains_key(uid.as_str()))
                && !policy.deactivated.contains(uid.as_str())
        })
        .map(|(uid, (subs, sk, sv))| (uid, subs, sk, sv))
        .collect();

    // Strict deterministic total order across all peers
    list.sort_by(|a, b| match sort {
        LeaderboardSort::Submissions => b
            .1
            .cmp(&a.1)
            .then(b.3.cmp(&a.3))
            .then(b.2.cmp(&a.2))
            .then(a.0.cmp(&b.0)),
        LeaderboardSort::Saved => b
            .3
            .cmp(&a.3)
            .then(b.2.cmp(&a.2))
            .then(b.1.cmp(&a.1))
            .then(a.0.cmp(&b.0)),
        LeaderboardSort::Skips => b
            .2
            .cmp(&a.2)
            .then(b.3.cmp(&a.3))
            .then(b.1.cmp(&a.1))
            .then(a.0.cmp(&b.0)),
    });

    let total = list.len();
    let total_pages = if total == 0 {
        0
    } else {
        total.div_ceil(limit)
    };
    let offset = (page - 1).saturating_mul(limit);
    let page_items: Vec<(String, u64, u64, u64)> =
        list.into_iter().skip(offset).take(limit).collect();
    let page_uids: Vec<String> = page_items.iter().map(|(u, _, _, _)| u.clone()).collect();
    let profiles = load_display_profiles_for_contributors(
        conn,
        &policy.trust,
        policy.self_bridge_pubkey.as_deref(),
        &page_uids,
    )?;
    let genesis_names = lookup_genesis_user_names(conn, &page_uids, service_filter)?;
    let mut rows: Vec<BsbLeaderboardRow> = Vec::with_capacity(page_items.len());
    for (idx, (uid, submissions, skips, saved_ms)) in page_items.into_iter().enumerate() {
        let (user_name, has_custom_name) =
            profiles.resolve_user_display(&uid, genesis_names.get(&uid).map(String::as_str));
        let (is_node, node_role, is_seed) = node_meta_of(&node_ids, &uid);
        rows.push(BsbLeaderboardRow {
            rank: offset + idx + 1,
            user_name,
            has_custom_name,
            is_node,
            node_role,
            is_seed,
            public_user_id: uid,
            submissions,
            skips,
            saved_ms,
        });
    }

    Ok(BsbLeaderboardResponse {
        api_version: 1,
        generated_at: unix_ms_to_rfc3339_utc(now_ms),
        sort: sort.as_str().to_string(),
        filter: filter.as_str().to_string(),
        rows,
        pagination: BsbLeaderboardPagination {
            page,
            limit,
            total,
            total_pages,
        },
        federation: BsbStatsFederationMeta {
            reporting_nodes: rollup_summary.reporting_nodes,
            trusted_nodes_only: true,
            stats_root_hash: rollup_summary.stats_root_hash,
            events_root_xor: None,
            nodes_root_hash: None,
        },
    })
}

/// Hard safety ceiling on on-demand row scans for `/api/getTopUsers?categoryStats=true` and
/// `/api/getTopCategoryUsers`, matching upstream `SponsorBlockServer`'s load-shedding guard (`503`)
/// so multi-million-row YouTube categories never stall low-memory / mechanical HDD nodes.
pub const MAX_ON_DEMAND_CATEGORY_SCAN_ROWS: u64 = 500_000;

/// Upstream SponsorBlock-compatible response for `GET /api/getTopUsers` and
/// `GET /api/getTopCategoryUsers`.
#[derive(Debug, Clone, Serialize)]
pub struct SponsorBlockTopUsersResponse {
    #[serde(rename = "userNames")]
    pub user_names: Vec<String>,
    #[serde(rename = "viewCounts")]
    pub view_counts: Vec<u64>,
    #[serde(rename = "totalSubmissions")]
    pub total_submissions: Vec<u64>,
    #[serde(rename = "minutesSaved")]
    pub minutes_saved: Vec<f64>,
    #[serde(rename = "categoryStats", skip_serializing_if = "Option::is_none")]
    pub category_stats: Option<Vec<[u64; 11]>>,
}

#[derive(Debug, Clone)]
pub enum TopUsersQueryOutcome {
    Ok(SponsorBlockTopUsersResponse),
    /// Too many rows to scan safely on-demand without impacting live serving (`HTTP 503`).
    LoadShed,
}

fn sb_category_stats_slot(cat: &str) -> Option<usize> {
    match cat {
        "sponsor" => Some(0),
        "intro" => Some(1),
        "outro" => Some(2),
        "interaction" => Some(3),
        "selfpromo" => Some(4),
        "music_offtopic" => Some(5),
        "preview" => Some(6),
        "poi_highlight" => Some(7),
        "filler" => Some(8),
        "exclusive_access" => Some(9),
        "chapter" => Some(10),
        _ => None,
    }
}

/// Upstream SponsorBlock-compatible `GET /api/getTopUsers?sortType=0|1|2[&categoryStats=true][&service=...]`.
/// Backed by the O(1) indexed `genesis_stats_contributors` baseline + live delta so it runs in a few
/// milliseconds even on 20M-row YouTube nodes.
#[allow(clippy::too_many_arguments)]
pub fn query_sb_top_users_for_service<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    sort: LeaderboardSort,
    include_category_stats: bool,
    now_ms: u64,
    baseline: Option<&GenesisStatsBaseline>,
    service_filter: Option<&str>,
) -> Result<TopUsersQueryOutcome> {
    let lb = query_bsb_leaderboard_for_service(
        conn,
        policy,
        sort,
        LeaderboardFilter::All,
        1,
        100,
        now_ms,
        baseline,
        service_filter,
    )?;

    let category_stats = if include_category_stats {
        let estimated_rows: u64 = lb.rows.iter().map(|r| r.submissions).sum();
        if estimated_rows > MAX_ON_DEMAND_CATEGORY_SCAN_ROWS {
            return Ok(TopUsersQueryOutcome::LoadShed);
        }
        let mut out: Vec<[u64; 11]> = Vec::with_capacity(lb.rows.len());
        for row in &lb.rows {
            let mut counts = [0u64; 11];
            let uid = row.public_user_id.as_str();
            let mut count_row = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
                let cat: String = r.get(0)?;
                let svc: String = r.get(1)?;
                if service_filter.map(|req| req != svc).unwrap_or(false) {
                    return Ok(());
                }
                if let Some(slot) = sb_category_stats_slot(&cat) {
                    counts[slot] = counts[slot].saturating_add(1);
                }
                Ok(())
            };
            conn.query_stream(
                "SELECT category, service
                 FROM segments_view
                 WHERE contributor_id = ?1 AND hidden = 0 AND votes > -2",
                sql_params![uid],
                &mut count_row,
            )?;
            conn.query_stream(
                "SELECT category, service
                 FROM segments_view
                 WHERE author = ?1 AND contributor_id = '' AND origin != 'genesis'
                   AND hidden = 0 AND votes > -2",
                sql_params![uid],
                &mut count_row,
            )?;
            out.push(counts);
        }
        Some(out)
    } else {
        None
    };

    let mut user_names = Vec::with_capacity(lb.rows.len());
    let mut view_counts = Vec::with_capacity(lb.rows.len());
    let mut total_submissions = Vec::with_capacity(lb.rows.len());
    let mut minutes_saved = Vec::with_capacity(lb.rows.len());
    for row in lb.rows {
        user_names.push(row.user_name);
        view_counts.push(row.skips);
        total_submissions.push(row.submissions);
        minutes_saved.push((row.saved_ms as f64) / 60_000.0);
    }

    Ok(TopUsersQueryOutcome::Ok(SponsorBlockTopUsersResponse {
        user_names,
        view_counts,
        total_submissions,
        minutes_saved,
        category_stats,
    }))
}

/// Upstream SponsorBlock-compatible `GET /api/getTopCategoryUsers?sortType=0|1|2&category=<cat>[&service=...]`.
/// Enforces an O(1) baseline scan ceiling (`MAX_ON_DEMAND_CATEGORY_SCAN_ROWS`) before touching
/// `segments_view` and automatically picks `idx_seg_service_vis` over `idx_seg_category` when a
/// smaller site (e.g. Bilibili on a dual-site YouTube anchor) fits under the ceiling.
#[allow(clippy::too_many_arguments)]
pub fn query_sb_top_category_users_for_service<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    sort: LeaderboardSort,
    category: &str,
    baseline: Option<&GenesisStatsBaseline>,
    service_filter: Option<&str>,
) -> Result<TopUsersQueryOutcome> {
    let use_service_index = if let Some(b) = baseline {
        let global_cat_rows = b
            .scopes
            .get("")
            .and_then(|s| s.category_counts.get(category))
            .copied()
            .unwrap_or(0);
        if global_cat_rows <= MAX_ON_DEMAND_CATEGORY_SCAN_ROWS {
            false
        } else if let Some(svc) = service_filter {
            let site_vis_rows = b
                .scopes
                .get(svc)
                .map(|s| s.visible_segments)
                .unwrap_or(u64::MAX);
            if site_vis_rows <= MAX_ON_DEMAND_CATEGORY_SCAN_ROWS {
                true
            } else {
                return Ok(TopUsersQueryOutcome::LoadShed);
            }
        } else {
            return Ok(TopUsersQueryOutcome::LoadShed);
        }
    } else {
        false
    };

    let daily_by_seg = load_eligible_skips_by_segment(conn, policy, service_filter)?;
    let is_chapter = category == "chapter";

    // contributor_id -> (submissions, skips, saved_ms)
    let mut agg: HashMap<String, (u64, u64, u64)> = HashMap::new();
    let mut handle = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
        let seg_id: String = r.get(0)?;
        let author: String = r.get(1)?;
        let cid: String = r.get(2)?;
        let act: String = r.get(3)?;
        let start_ms: i64 = r.get(4)?;
        let end_ms: i64 = r.get(5)?;
        let base_views = r.get::<i64>(6)?.max(0) as u64;
        let seg_svc: String = r.get(7)?;
        let seg_cat: String = r.get(8)?;

        if seg_cat != category {
            return Ok(());
        }
        if service_filter.map(|req| req != seg_svc).unwrap_or(false) {
            return Ok(());
        }
        let contrib = effective_contributor_id(cid, author);
        if contrib.is_empty() {
            return Ok(());
        }
        let eff_skips =
            base_views.saturating_add(daily_by_seg.get(&seg_id).copied().unwrap_or(0));
        let saved = if is_chapter {
            0
        } else {
            let dur = skip_duration_ms(&act, start_ms, end_ms);
            eff_skips.saturating_mul(dur)
        };
        let e = agg.entry(contrib).or_insert((0, 0, 0));
        e.0 = e.0.saturating_add(1);
        e.1 = e.1.saturating_add(eff_skips);
        e.2 = e.2.saturating_add(saved);
        Ok(())
    };

    if use_service_index {
        let svc = service_filter.unwrap_or("");
        conn.query_stream(
            "SELECT segment_id, author, contributor_id, action_type, start_ms, end_ms, views, service, category
             FROM segments_view
             WHERE service = ?1 AND hidden = 0 AND votes > -2",
            sql_params![svc],
            &mut handle,
        )?;
    } else {
        conn.query_stream(
            "SELECT segment_id, author, contributor_id, action_type, start_ms, end_ms, views, service, category
             FROM segments_view
             WHERE category = ?1 AND hidden = 0 AND votes > -2",
            sql_params![category],
            &mut handle,
        )?;
    }

    let mut list: Vec<(String, u64, u64, u64)> = agg
        .into_iter()
        .filter(|(uid, _)| !policy.deactivated.contains(uid.as_str()))
        .map(|(uid, (subs, skips, saved))| (uid, subs, skips, saved))
        .collect();
    list.sort_unstable_by(|a, b| match sort {
        LeaderboardSort::Submissions => b
            .1
            .cmp(&a.1)
            .then(b.3.cmp(&a.3))
            .then(b.2.cmp(&a.2))
            .then(a.0.cmp(&b.0)),
        LeaderboardSort::Saved => b
            .3
            .cmp(&a.3)
            .then(b.2.cmp(&a.2))
            .then(b.1.cmp(&a.1))
            .then(a.0.cmp(&b.0)),
        LeaderboardSort::Skips => b
            .2
            .cmp(&a.2)
            .then(b.3.cmp(&a.3))
            .then(b.1.cmp(&a.1))
            .then(a.0.cmp(&b.0)),
    });
    list.truncate(100);

    let top_uids: Vec<String> = list.iter().map(|(u, _, _, _)| u.clone()).collect();
    let profiles = load_display_profiles_for_contributors(
        conn,
        &policy.trust,
        policy.self_bridge_pubkey.as_deref(),
        &top_uids,
    )?;
    let genesis_names = lookup_genesis_user_names(conn, &top_uids, service_filter)?;

    let mut user_names = Vec::with_capacity(list.len());
    let mut view_counts = Vec::with_capacity(list.len());
    let mut total_submissions = Vec::with_capacity(list.len());
    let mut minutes_saved = Vec::with_capacity(list.len());
    for (uid, subs, skips, saved_ms) in list {
        let (uname, _) = profiles.resolve_user_display(&uid, genesis_names.get(&uid).map(String::as_str));
        user_names.push(uname);
        view_counts.push(skips);
        total_submissions.push(subs);
        minutes_saved.push(if is_chapter {
            0.0
        } else {
            (saved_ms as f64) / 60_000.0
        });
    }

    Ok(TopUsersQueryOutcome::Ok(SponsorBlockTopUsersResponse {
        user_names,
        view_counts,
        total_submissions,
        minutes_saved,
        category_stats: None,
    }))
}

/// Mainline-compatible `GET /api/communityStats` (backs today's community stats on `/stats/`).
pub fn query_bsb_community_stats<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    collection_enabled: bool,
    collection_started_date: &str,
    now_ms: u64,
) -> Result<BsbCommunityStatsResponse> {
    query_bsb_community_stats_with_baseline(
        conn,
        policy,
        collection_enabled,
        collection_started_date,
        now_ms,
        None,
    )
}

/// `GET /api/communityStats` reusing preloaded `user_names` from `GenesisStatsBaseline` when present.
pub fn query_bsb_community_stats_with_baseline<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    collection_enabled: bool,
    collection_started_date: &str,
    now_ms: u64,
    baseline: Option<&GenesisStatsBaseline>,
) -> Result<BsbCommunityStatsResponse> {
    query_bsb_community_stats_for_service(
        conn,
        policy,
        collection_enabled,
        collection_started_date,
        now_ms,
        baseline,
        None,
        TODAY_BOARD_DEFAULT,
    )
}

/// How many people each of today's boards (`topSaved`, `topSubmissions`) lists when the client does
/// not ask for a number: 5, as on the original server, whose extension shows every entry it gets.
pub const TODAY_BOARD_DEFAULT: usize = 5;
/// The most a client may ask for (`?limit=`). Nodes and automated accounts are on the boards like
/// anyone else (the protocol favours no key); 20 leaves the dashboard ten people even after it hides
/// the nodes.
pub const TODAY_BOARD_MAX: usize = 20;

/// Site-filterable variant of [`query_bsb_community_stats_with_baseline`].
pub fn query_bsb_community_stats_for_service<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    collection_enabled: bool,
    collection_started_date: &str,
    now_ms: u64,
    baseline: Option<&GenesisStatsBaseline>,
    service_filter: Option<&str>,
    board_len: usize,
) -> Result<BsbCommunityStatsResponse> {
    let board_len = board_len.clamp(1, TODAY_BOARD_MAX);
    let today = unix_ms_to_cst_date(now_ms);
    let (today_start_ms, today_end_ms) = cst_date_bounds_ms(&today).unwrap_or((0, i64::MAX));
    let rollup_summary = query_stats_rollup_summary_for_service(conn, policy, service_filter)?;
    let node_ids = load_known_node_identities(conn, &policy.trust, Some(&policy.self_pubkey))?;
    let _ = baseline;
    let node_meta_of = |uid: &str| match node_ids.get(uid) {
        Some(m) => (true, Some(m.role.clone()), m.is_seed),
        None => (false, None, false),
    };

    // 1. Aggregate today's eligible skips per segment_id
    let mut today_skips_by_seg: HashMap<String, u64> = HashMap::new();
    let mut handle_today = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
        let node_pk: String = r.get(0)?;
        if !policy.is_node_eligible(&node_pk) {
            return Ok(());
        }
        let seg_id: String = r.get(1)?;
        let cnt = policy.clamp_skips(&node_pk, r.get::<i64>(2)?.max(0) as u64);
        if cnt > 0 {
            let e = today_skips_by_seg.entry(seg_id).or_insert(0);
            *e = e.saturating_add(cnt);
        }
        Ok(())
    };
    if let Some(req_svc) = service_filter {
        conn.query_each(
            "SELECT node_pubkey, segment_id, skip_count
             FROM daily_skip_counters
             WHERE service = ?1 AND stat_date = ?2 AND skip_count > 0",
            sql_params![req_svc, &today],
            &mut handle_today,
        )?;
    } else {
        conn.query_each(
            "SELECT node_pubkey, segment_id, skip_count
             FROM daily_skip_counters
             WHERE stat_date = ?1 AND skip_count > 0",
            sql_params![&today],
            &mut handle_today,
        )?;
    }

    // 2. Join with visible segments_view for topSegments, topSaved, and today's totals
    let mut total_skips = 0u64;
    let mut total_saved_ms = 0u64;
    let mut today_contributors: HashSet<String> = HashSet::new();
    let mut top_segments: Vec<BsbCommunityTopSegment> = Vec::new();
    let mut today_saved_by_user: HashMap<String, (u64, u64)> = HashMap::new();

    for (seg_id, skips) in &today_skips_by_seg {
        let row_opt = conn.query_opt(
            "SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type, author, contributor_id, service
             FROM segments_view
             WHERE segment_id = ?1 AND hidden = 0 AND votes > -2",
            sql_params![seg_id],
            |r| {
                Ok((
                    r.get::<String>(0)?,
                    r.get::<String>(1)?,
                    r.get::<String>(2)?,
                    r.get::<i64>(3)?,
                    r.get::<i64>(4)?,
                    r.get::<String>(5)?,
                    r.get::<String>(6)?,
                    r.get::<String>(7)?,
                    r.get::<String>(8)?,
                    r.get::<String>(9)?,
                ))
            },
        )?;
        let Some((
            uuid,
            video_id,
            cid,
            start_ms,
            end_ms,
            category,
            act,
            author,
            contrib_raw,
            seg_svc,
        )) = row_opt
        else {
            continue;
        };
        if service_filter.map(|req| req != seg_svc).unwrap_or(false) {
            continue;
        }
        let dur = skip_duration_ms(&act, start_ms, end_ms);
        let saved_ms = skips.saturating_mul(dur);
        total_skips = total_skips.saturating_add(*skips);
        total_saved_ms = total_saved_ms.saturating_add(saved_ms);

        let contrib = effective_contributor_id(contrib_raw, author);
        if !contrib.is_empty() {
            today_contributors.insert(contrib.clone());
            let u = today_saved_by_user.entry(contrib).or_insert((0, 0));
            u.0 = u.0.saturating_add(*skips);
            u.1 = u.1.saturating_add(saved_ms);
        }

        top_segments.push(BsbCommunityTopSegment {
            uuid,
            video_id,
            cid,
            start_time: start_ms as f64 / 1000.0,
            end_time: end_ms as f64 / 1000.0,
            category,
            skips: *skips,
            saved_ms,
            title: None,
            part: None,
        });
    }

    top_segments.sort_by(|a, b| {
        b.skips
            .cmp(&a.skips)
            .then(b.saved_ms.cmp(&a.saved_ms))
            .then(a.uuid.cmp(&b.uuid))
    });
    top_segments.truncate(10);

    let mut top_saved_raw: Vec<(String, u64, u64)> = today_saved_by_user
        .into_iter()
        .map(|(uid, (skips, saved_ms))| (uid, skips, saved_ms))
        .collect();
    top_saved_raw.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then(b.1.cmp(&a.1))
            .then(a.0.cmp(&b.0))
    });
    top_saved_raw.truncate(board_len);

    // 3. Today's top submissions (by time_submitted_ms in Asia/Shanghai today bounds).
    //    Always query using `idx_seg_submitted` (today's time window) and filter `service` in Rust:
    //    putting `service = ?1` in SQL causes SQLite (without `sqlite_stat1`) to pick the equality
    //    index `idx_seg_service_vis` and scan 19M+ YouTube genesis rows across disk.
    let mut subs_by_user: HashMap<String, (u64, HashSet<String>)> = HashMap::new();
    conn.query_each(
        "SELECT video_id, author, contributor_id, service
         FROM segments_view
         WHERE hidden = 0 AND votes > -2
           AND time_submitted_ms >= ?1 AND time_submitted_ms < ?2",
        sql_params![today_start_ms, today_end_ms],
        |r| {
            let seg_svc: String = r.get(3)?;
            if service_filter.map(|req| req != seg_svc).unwrap_or(false) {
                return Ok(());
            }
            let vid: String = r.get(0)?;
            let author: String = r.get(1)?;
            let contrib_raw: String = r.get(2)?;
            let contrib = effective_contributor_id(contrib_raw, author);
            if contrib.is_empty() {
                return Ok(());
            }
            today_contributors.insert(contrib.clone());
            let entry = subs_by_user
                .entry(contrib)
                .or_insert_with(|| (0, HashSet::new()));
            entry.0 += 1;
            entry.1.insert(vid);
            Ok(())
        },
    )?;

    let submitters_today = subs_by_user.len() as u64;
    let mut top_sub_raw: Vec<(String, u64, u64)> = subs_by_user
        .into_iter()
        .map(|(uid, (submissions, vids))| (uid, submissions, vids.len() as u64))
        .collect();
    top_sub_raw.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then(b.2.cmp(&a.2))
            .then(a.0.cmp(&b.0))
    });
    top_sub_raw.truncate(board_len);

    let top_uids: Vec<String> = top_saved_raw
        .iter()
        .map(|(u, _, _)| u.clone())
        .chain(top_sub_raw.iter().map(|(u, _, _)| u.clone()))
        .collect();
    let profiles = load_display_profiles_for_contributors(
        conn,
        &policy.trust,
        policy.self_bridge_pubkey.as_deref(),
        &top_uids,
    )?;
    // As before, a failed name lookup leaves the names out rather than the whole answer.
    let genesis_names =
        lookup_genesis_user_names(conn, &top_uids, service_filter).unwrap_or_default();
    let resolve_name = |uid: &str| -> (String, bool) {
        profiles.resolve_user_display(uid, genesis_names.get(uid).map(String::as_str))
    };
    let top_saved: Vec<BsbCommunityTopSaved> = top_saved_raw
        .into_iter()
        .map(|(uid, skips, saved_ms)| {
            let (user_name, has_custom_name) = resolve_name(&uid);
            let (is_node, node_role, is_seed) = node_meta_of(&uid);
            BsbCommunityTopSaved {
                user_name,
                has_custom_name,
                is_node,
                node_role,
                is_seed,
                public_user_id: uid,
                skips,
                saved_ms,
            }
        })
        .collect();
    let top_submissions: Vec<BsbCommunityTopSubmission> = top_sub_raw
        .into_iter()
        .map(|(uid, submissions, videos)| {
            let (user_name, has_custom_name) = resolve_name(&uid);
            let (is_node, node_role, is_seed) = node_meta_of(&uid);
            BsbCommunityTopSubmission {
                user_name,
                has_custom_name,
                is_node,
                node_role,
                is_seed,
                public_user_id: uid,
                submissions,
                videos,
            }
        })
        .collect();

    let collection_started_at = if collection_enabled && !collection_started_date.is_empty() {
        Some(format!("{collection_started_date}T00:00:00+08:00"))
    } else {
        None
    };

    Ok(BsbCommunityStatsResponse {
        api_version: 1,
        today,
        timezone: "Asia/Shanghai".to_string(),
        generated_at: unix_ms_to_rfc3339_utc(now_ms),
        collection_started_at,
        totals: BsbCommunityTotals {
            skips: total_skips,
            saved_ms: total_saved_ms,
            contributors: today_contributors.len() as u64,
            submitters_today,
        },
        top_segments,
        top_saved,
        top_submissions,
        federation: BsbStatsFederationMeta {
            reporting_nodes: rollup_summary.reporting_nodes,
            trusted_nodes_only: true,
            stats_root_hash: rollup_summary.stats_root_hash,
            events_root_xor: None,
            nodes_root_hash: None,
        },
    })
}

/// Query eligible federated skips strictly for ONE segment_id via `idx_daily_skips_seg`
/// (avoids full-table scans on single-user endpoints like `/api/contributionStats` & `/api/userInfo`).
fn query_eligible_skips_for_one_segment<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    segment_id: &str,
) -> Result<u64> {
    let mut total = 0u64;
    conn.query_each(
        "SELECT node_pubkey, skip_count
         FROM daily_skip_counters
         WHERE segment_id = ?1 AND skip_count > 0",
        sql_params![segment_id],
        |r| {
            let node_pk: String = r.get(0)?;
            if !policy.is_node_eligible(&node_pk) {
                return Ok(());
            }
            let cnt = policy.clamp_skips(&node_pk, r.get::<i64>(1)?.max(0) as u64);
            total = total.saturating_add(cnt);
            Ok(())
        },
    )?;
    Ok(total)
}

pub(crate) fn load_clamped_skips_map<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
) -> Result<HashMap<String, u64>> {
    let mut map: HashMap<String, u64> = HashMap::new();
    conn.query_each(
        "SELECT segment_id, node_pubkey, skip_count
         FROM daily_skip_counters
         WHERE skip_count > 0",
        sql_params![],
        |r| add_clamped_skips(&mut map, policy, r),
    )?;
    Ok(map)
}

/// Adds one row (`segment_id, node_pubkey, skip_count`) of the daily counters to `map`, if the node
/// that reported it counts.
fn add_clamped_skips(
    map: &mut HashMap<String, u64>,
    policy: &StatsPolicyFilter,
    r: &crate::db::backend::DbRow<'_>,
) -> Result<()> {
    let node_pk: String = r.get(1)?;
    if !policy.is_node_eligible(&node_pk) {
        return Ok(());
    }
    let seg_id: String = r.get(0)?;
    let cnt = policy.clamp_skips(&node_pk, r.get::<i64>(2)?.max(0) as u64);
    if cnt > 0 {
        let e = map.entry(seg_id).or_insert(0);
        *e = e.saturating_add(cnt);
    }
    Ok(())
}

/// Up to this many segments of one person are looked up one by one (`clamped_skips_of_person`).
const PERSON_LOOKUP_CAP: usize = 2_000;

/// The counted skips of one person's segments: the same numbers `load_clamped_skips_map` holds for
/// them. That one reads the counters of the whole network, which grow with every day and every
/// viewer; an answer about one person has no use for the rest. Only for somebody with very many
/// segments is reading everything once the shorter way, and for those it still does.
///
/// A person's segments are those the statistics below count: by contributor ID (the public ID and the
/// one this node's old interface files them under), and native ones by the key that signed them.
fn clamped_skips_of_person<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    public_user_id: &str,
    door_alias: &str,
    lookup_cap: usize,
) -> Result<HashMap<String, u64>> {
    let mut selections = vec![
        ("contributor_id = ?1", public_user_id),
        ("author = ?1 AND origin != 'genesis'", public_user_id),
    ];
    if door_alias != public_user_id {
        selections.push(("contributor_id = ?1", door_alias));
    }
    let limit = i64::try_from(lookup_cap).unwrap_or(i64::MAX - 1) + 1;
    // Counting is answered by the index alone. The rows themselves are not touched for an account
    // with hundreds of thousands of segments, which on a hard disk would take many seconds.
    for (which, id) in &selections {
        let many: i64 = conn.query_row(
            &format!("SELECT COUNT(*) FROM (SELECT 1 FROM segments_view WHERE {which} LIMIT ?2) AS p"),
            sql_params![*id, limit],
            |r| r.get(0),
        )?;
        if many >= limit {
            return load_clamped_skips_map(conn, policy);
        }
    }
    let mut ids: Vec<String> = Vec::new();
    for (which, id) in &selections {
        conn.query_each(
            &format!("SELECT segment_id FROM segments_view WHERE {which}"),
            sql_params![*id],
            |r| {
                ids.push(r.get(0)?);
                Ok(())
            },
        )?;
    }
    ids.sort_unstable();
    ids.dedup();
    let mut map: HashMap<String, u64> = HashMap::new();
    for chunk in ids.chunks(250) {
        let marks = (1..=chunk.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let params: Vec<SqlParam<'_>> = chunk.iter().map(|s| SqlParam::Text(s)).collect();
        conn.query_each(
            &format!(
                "SELECT segment_id, node_pubkey, skip_count
                 FROM daily_skip_counters
                 WHERE segment_id IN ({marks}) AND skip_count > 0"
            ),
            &params,
            |r| add_clamped_skips(&mut map, policy, r),
        )?;
    }
    Ok(map)
}

pub fn query_bsb_contribution_stats<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    public_user_id: &str,
    door_alias: &str,
    now_ms: u64,
) -> Result<BsbContributionStatsResponse> {
    query_bsb_contribution_stats_paginated(
        conn,
        policy,
        public_user_id,
        door_alias,
        now_ms,
        None,
        None,
        20,
        CONTRIBUTOR_ROWS_CAP,
    )
}

/// One day of the calendar of the other network's extension: visible submissions that day.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CompatCalendarDay {
    pub date: String,
    pub count: u64,
}

/// One of the last 90 days. `unavailable` (both figures `null`): no anchor node counted skips that
/// day; `partial`: today, still going; `complete`: the rest (zero when nothing was skipped).
#[derive(Debug, Clone, Serialize)]
pub struct CompatImpactDay {
    pub date: String,
    pub skips: Option<u64>,
    #[serde(rename = "savedMs")]
    pub saved_ms: Option<u64>,
    pub status: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompatCategoryDay {
    pub date: String,
    pub category: String,
    pub skips: u64,
    #[serde(rename = "savedMs")]
    pub saved_ms: u64,
}

/// A segment as their lists show it; no title or part, which this node does not know.
#[derive(Debug, Clone, Serialize)]
pub struct CompatTopSegment {
    pub uuid: String,
    #[serde(rename = "videoID")]
    pub video_id: String,
    pub cid: String,
    pub part: Option<u32>,
    pub title: Option<String>,
    #[serde(rename = "startTime")]
    pub start_time: f64,
    #[serde(rename = "endTime")]
    pub end_time: f64,
    pub category: String,
    pub skips: u64,
    #[serde(rename = "savedMs")]
    pub saved_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompatTopSegments {
    #[serde(rename = "bySkips")]
    pub by_skips: Vec<CompatTopSegment>,
    #[serde(rename = "bySavedMs")]
    pub by_saved_ms: Vec<CompatTopSegment>,
}

/// What `fields=calendar` leaves out.
#[derive(Debug, Clone, Serialize)]
pub struct CompatContributionDetails {
    #[serde(rename = "userName")]
    pub user_name: String,
    #[serde(rename = "todaySubmissions")]
    pub today_submissions: u64,
    pub timezone: &'static str,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    #[serde(rename = "collectionStartedAt")]
    pub collection_started_at: String,
    /// A name their extension insists on. Here it means: segments that are still visible.
    #[serde(rename = "submissionBasis")]
    pub submission_basis: &'static str,
    #[serde(rename = "detailStart")]
    pub detail_start: String,
    pub lifetime: BsbContributionLifetime,
    #[serde(rename = "recentSubmissions")]
    pub recent_submissions: Vec<BsbRecentSubmission>,
    pub impact: Vec<CompatImpactDay>,
    pub categories: Vec<CompatCategoryDay>,
    #[serde(rename = "topSegments")]
    pub top_segments: CompatTopSegments,
}

/// `GET /api/contributionStats?publicUserID=…&year=…` in the shape the other Bilibili network's
/// extension checks before it shows its "我的贡献" page (BilibiliSponsorBlock/plugin
/// `src/contributions/model.ts`: `isContributionStats`, and `isContributionCalendar` for
/// `fields=calendar`). Calendar, daily figures, categories and top segments count Bilibili only,
/// as their server does (it has nothing else); lifetime, newest submissions and the name are this
/// node's own figures for the person.
#[derive(Debug, Clone, Serialize)]
pub struct BsbContributionCompatResponse {
    #[serde(rename = "apiVersion")]
    pub api_version: u32,
    #[serde(rename = "publicUserID")]
    pub public_user_id: String,
    pub year: i32,
    pub today: String,
    pub submissions: Vec<CompatCalendarDay>,
    #[serde(flatten)]
    pub details: Option<CompatContributionDetails>,
}

/// A day goes into the calendar for a visible segment submitted on it.
fn count_submission_day(days: &mut BTreeMap<String, u64>, time_ms: i64, hidden: i64, votes: i64) {
    if hidden == 0 && votes > -2 && time_ms >= 0 {
        *days.entry(unix_ms_to_cst_date(time_ms as u64)).or_default() += 1;
    }
}

/// Visible Bilibili submissions of `owners` (and, on the main network itself, of what `owners[0]`
/// signed under its own key) per `Asia/Shanghai` day in `[from_ms, until_ms)`. With `whole` false
/// only what was submitted on the main network is read: genesis rows are then left out.
fn compat_submission_days<C: DbConn + ?Sized>(
    conn: &C,
    owners: &[&str],
    from_ms: i64,
    until_ms: i64,
    whole: bool,
) -> Result<BTreeMap<String, u64>> {
    let mut days = BTreeMap::new();
    if until_ms <= from_ms {
        return Ok(days);
    }
    let by_contributor = if whole {
        "SELECT time_submitted_ms, hidden, votes FROM segments_view
         WHERE contributor_id = ?1 AND service = 'Bilibili'
           AND time_submitted_ms >= ?2 AND time_submitted_ms < ?3"
    } else {
        "SELECT time_submitted_ms, hidden, votes FROM segments_view
         WHERE contributor_id = ?1 AND origin != 'genesis' AND service = 'Bilibili'
           AND time_submitted_ms >= ?2 AND time_submitted_ms < ?3"
    };
    for owner in owners {
        conn.query_each(by_contributor, sql_params![*owner, from_ms, until_ms], |r| {
            count_submission_day(&mut days, r.get(0)?, r.get(1)?, r.get(2)?);
            Ok(())
        })?;
    }
    let door = owners.get(1).copied().unwrap_or(owners[0]);
    conn.query_each(
        "SELECT time_submitted_ms, hidden, votes FROM segments_view
         WHERE author = ?1 AND origin != 'genesis' AND service = 'Bilibili'
           AND contributor_id != ?1 AND contributor_id != ?2
           AND time_submitted_ms >= ?3 AND time_submitted_ms < ?4",
        sql_params![owners[0], door, from_ms, until_ms],
        |r| {
            count_submission_day(&mut days, r.get(0)?, r.get(1)?, r.get(2)?);
            Ok(())
        },
    )?;
    Ok(days)
}

/// The Bilibili segments of `owners` (see [`compat_submission_days`]), possibly with some of other
/// sites among those signed under the person's own key (sorted out by whoever reads them).
fn compat_segment_ids<C: DbConn + ?Sized>(
    conn: &C,
    owners: &[&str],
    whole: bool,
) -> Result<HashSet<String>> {
    let mut ids = HashSet::new();
    let by_contributor = if whole {
        "SELECT segment_id FROM segments_view WHERE contributor_id = ?1 AND service = 'Bilibili'"
    } else {
        "SELECT segment_id FROM segments_view
         WHERE contributor_id = ?1 AND origin != 'genesis' AND service = 'Bilibili'"
    };
    for owner in owners {
        conn.query_each(by_contributor, sql_params![*owner], |r| {
            ids.insert(r.get::<String>(0)?);
            Ok(())
        })?;
    }
    conn.query_each(
        "SELECT segment_id FROM segments_view WHERE author = ?1 AND origin != 'genesis'",
        sql_params![owners[0]],
        |r| {
            ids.insert(r.get::<String>(0)?);
            Ok(())
        },
    )?;
    Ok(ids)
}

/// See [`BsbContributionCompatResponse`]. `contributor_index`: `idx_seg_bili_contrib` was there
/// when last looked. Without it (a few minutes after an update), a person with more than
/// `rows_cap` segments gets the calendar and daily figures of the main network's own submissions
/// only, because their genesis segments could only be read one by one.
#[allow(clippy::too_many_arguments)]
pub fn query_bsb_contribution_compat<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    public_user_id: &str,
    door_alias: &str,
    now_ms: u64,
    year: i32,
    calendar_only: bool,
    baseline: Option<&GenesisStatsBaseline>,
    rows_cap: i64,
    contributor_index: bool,
) -> Result<BsbContributionCompatResponse> {
    // This node's own figures for the person first (they hold their own read snapshot).
    let own = if calendar_only {
        None
    } else {
        Some(query_bsb_contribution_stats_paginated(
            conn,
            policy,
            public_user_id,
            door_alias,
            now_ms,
            baseline,
            None,
            10,
            rows_cap,
        )?)
    };
    let _snap = ReadSnapshotGuard::enter(conn)?;
    let today = unix_ms_to_cst_date(now_ms);
    let owners: Vec<&str> = if door_alias != public_user_id {
        vec![public_user_id, door_alias]
    } else {
        vec![public_user_id]
    };
    let whole = contributor_index || {
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM (
                 SELECT 1 FROM segments_view WHERE contributor_id = ?1 LIMIT ?2
             ) AS p",
            sql_params![public_user_id, rows_cap + 1],
            |r| r.get(0),
        )?;
        n <= rows_cap
    };

    let bounds = |y: i32| cst_date_bounds_ms(&format!("{y:04}-01-01")).map(|b| b.0);
    let (Some(year_start), Some(next_year)) = (bounds(year), bounds(year + 1)) else {
        anyhow::bail!("year out of range: {year}");
    };
    let until = next_year.min(now_ms as i64 + 1);
    let calendar = compat_submission_days(conn, &owners, year_start, until, whole)?;
    let submissions: Vec<CompatCalendarDay> = calendar
        .iter()
        .map(|(date, &count)| CompatCalendarDay { date: date.clone(), count })
        .collect();
    let mut out = BsbContributionCompatResponse {
        api_version: 1,
        public_user_id: public_user_id.to_string(),
        year,
        today: today.clone(),
        submissions,
        details: None,
    };
    let Some(own) = own else {
        return Ok(out);
    };

    let today_submissions = if today.starts_with(&format!("{year:04}-")) {
        calendar.get(&today).copied().unwrap_or(0)
    } else {
        let (start, end) = cst_date_bounds_ms(&today).unwrap_or((0, 0));
        compat_submission_days(conn, &owners, start, end.min(now_ms as i64 + 1), whole)?
            .get(&today)
            .copied()
            .unwrap_or(0)
    };

    // Skips of the person's skip segments over the last 90 days, from the anchor nodes' counts.
    let days90 = last_n_cst_dates(now_ms, 90);
    let first_day = days90[0].clone();
    let detail_start = days90[days90.len() - 7].clone();
    let mine = compat_segment_ids(conn, &owners, whole)?;
    let mut counted_days: HashSet<String> = HashSet::new();
    let mut skips_by_segment: HashMap<String, BTreeMap<String, u64>> = HashMap::new();
    conn.query_each(
        "SELECT stat_date, node_pubkey, segment_id, skip_count FROM daily_skip_counters
         WHERE service = 'Bilibili' AND stat_date >= ?1 AND stat_date <= ?2",
        sql_params![&first_day, &today],
        |r| {
            let node: String = r.get(1)?;
            if !policy.is_node_eligible(&node) {
                return Ok(());
            }
            let day: String = r.get(0)?;
            let segment: String = r.get(2)?;
            let skips = policy.clamp_skips(&node, r.get::<i64>(3)?.max(0) as u64);
            if mine.contains(&segment) && skips > 0 {
                *skips_by_segment
                    .entry(segment)
                    .or_default()
                    .entry(day.clone())
                    .or_default() += skips;
            }
            counted_days.insert(day);
            Ok(())
        },
    )?;

    struct Segment {
        video_id: String,
        cid: String,
        start_ms: i64,
        end_ms: i64,
        category: String,
        visible: bool,
    }
    let mut segments: HashMap<String, Segment> = HashMap::new();
    for id in skips_by_segment.keys() {
        let found = conn.query_opt(
            "SELECT action_type, start_ms, end_ms, category, hidden, votes, video_id, cid
             FROM segments_view WHERE segment_id = ?1 AND service = 'Bilibili'",
            sql_params![id],
            |r| {
                Ok((
                    r.get::<String>(0)?,
                    Segment {
                        start_ms: r.get(1)?,
                        end_ms: r.get(2)?,
                        category: r.get(3)?,
                        visible: r.get::<i64>(4)? == 0 && r.get::<i64>(5)? > -2,
                        video_id: r.get(6)?,
                        cid: r.get(7)?,
                    },
                ))
            },
        )?;
        // Only skips count, as on their server: a mute or a label saves no time.
        if let Some((_, segment)) = found.filter(|(action, _)| action == "skip") {
            segments.insert(id.clone(), segment);
        }
    }

    let saved = |s: &Segment, skips: u64| skips.saturating_mul(skip_duration_ms("skip", s.start_ms, s.end_ms));
    let mut by_day: HashMap<&str, (u64, u64)> = HashMap::new();
    let mut by_day_category: BTreeMap<(&str, &str), (u64, u64)> = BTreeMap::new();
    let mut week_totals: Vec<(&str, &Segment, u64, u64)> = Vec::new();
    for (id, per_day) in &skips_by_segment {
        let Some(segment) = segments.get(id) else { continue };
        let (mut skips_7, mut saved_7) = (0u64, 0u64);
        for (day, &skips) in per_day {
            let ms = saved(segment, skips);
            let e = by_day.entry(day.as_str()).or_default();
            e.0 = e.0.saturating_add(skips);
            e.1 = e.1.saturating_add(ms);
            if day.as_str() >= detail_start.as_str() {
                let c = by_day_category.entry((day.as_str(), segment.category.as_str())).or_default();
                c.0 = c.0.saturating_add(skips);
                c.1 = c.1.saturating_add(ms);
                skips_7 = skips_7.saturating_add(skips);
                saved_7 = saved_7.saturating_add(ms);
            }
        }
        if segment.visible && skips_7 > 0 {
            week_totals.push((id.as_str(), segment, skips_7, saved_7));
        }
    }

    let impact = days90
        .iter()
        .map(|day| {
            if counted_days.contains(day) {
                let (skips, saved_ms) = by_day.get(day.as_str()).copied().unwrap_or((0, 0));
                CompatImpactDay {
                    date: day.clone(),
                    skips: Some(skips),
                    saved_ms: Some(saved_ms),
                    status: if *day == today { "partial" } else { "complete" },
                }
            } else {
                CompatImpactDay { date: day.clone(), skips: None, saved_ms: None, status: "unavailable" }
            }
        })
        .collect();
    let categories = by_day_category
        .into_iter()
        .map(|((date, category), (skips, saved_ms))| CompatCategoryDay {
            date: date.to_string(),
            category: category.to_string(),
            skips,
            saved_ms,
        })
        .collect();
    let top = |key: &dyn Fn(&(&str, &Segment, u64, u64)) -> (u64, u64)| -> Vec<CompatTopSegment> {
        let mut rows: Vec<&(&str, &Segment, u64, u64)> = week_totals.iter().collect();
        rows.sort_by(|a, b| key(b).cmp(&key(a)).then_with(|| a.0.cmp(b.0)));
        rows.into_iter()
            .take(10)
            .map(|&(id, s, skips, saved_ms)| CompatTopSegment {
                uuid: id.to_string(),
                video_id: s.video_id.clone(),
                cid: s.cid.clone(),
                part: None,
                title: None,
                start_time: s.start_ms as f64 / 1000.0,
                end_time: s.end_ms as f64 / 1000.0,
                category: s.category.clone(),
                skips,
                saved_ms,
            })
            .collect()
    };
    let top_segments = CompatTopSegments {
        by_skips: top(&|r| (r.2, r.3)),
        by_saved_ms: top(&|r| (r.3, r.2)),
    };

    // Their extension wants used <= skip segments <= submissions and two kinds of status.
    let mut lifetime = own.lifetime;
    lifetime.skip_segments = lifetime.skip_segments.min(lifetime.submissions);
    lifetime.used_segments = lifetime.used_segments.min(lifetime.skip_segments);
    let recent_submissions = own
        .recent_submissions
        .into_iter()
        .take(10)
        .map(|mut s| {
            if s.status != "visible" {
                s.status = "hidden".to_string();
            }
            s
        })
        .collect();
    let started = collection_started_date(conn, policy, now_ms)?;
    out.details = Some(CompatContributionDetails {
        user_name: own.user_name,
        today_submissions,
        timezone: "Asia/Shanghai",
        generated_at: unix_ms_to_rfc3339_utc(now_ms),
        collection_started_at: format!("{started}T00:00:00+08:00"),
        submission_basis: "existing_segments",
        detail_start,
        lifetime,
        recent_submissions,
        impact,
        categories,
        top_segments,
    });
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn query_bsb_contribution_stats_paginated<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    public_user_id: &str,
    door_alias: &str,
    now_ms: u64,
    baseline: Option<&GenesisStatsBaseline>,
    cursor: Option<&(i64, String)>,
    limit: usize,
    rows_cap: i64,
) -> Result<BsbContributionStatsResponse> {
    let _snap = ReadSnapshotGuard::enter(conn)?;
    let limit = limit.clamp(1, 50);
    let today = unix_ms_to_cst_date(now_ms);
    let (today_start_ms, today_end_ms) = cst_date_bounds_ms(&today).unwrap_or((0, i64::MAX));
    let skips_map =
        clamped_skips_of_person(conn, policy, public_user_id, door_alias, PERSON_LOOKUP_CAP)?;

    let mut today_submissions = 0u64;
    let mut lifetime = BsbContributionLifetime {
        submissions: 0,
        skip_segments: 0,
        used_segments: 0,
        skips: 0,
        saved_ms: 0,
        positive_segments: 0,
    };
    let mut recent_submissions = Vec::with_capacity(limit);
    let mut has_more = false;
    let mut next_cursor: Option<String> = None;
    let mut mainnet_submissions = 0u64;
    let mut total_listed_submissions = 0u64;
    let mut genesis_capped = false;

    // Fast index-only probe: check whether this account is a 5,000+ segment genesis mega-account
    // (such as 770k-segment YouTube importers) so we avoid 770k random heap page reads.
    let probe_cnt: i64 = if baseline.is_some() {
        conn.query_row(
            "SELECT COUNT(*) FROM (
                 SELECT 1 FROM segments_view WHERE contributor_id = ?1 LIMIT ?2
             ) AS p",
            sql_params![public_user_id, rows_cap + 1],
            |r| r.get(0),
        )?
    } else {
        0
    };

    let push_sub_row = |uuid: String,
                        video_id: String,
                        cid: String,
                        start_ms: i64,
                        end_ms: i64,
                        category: String,
                        action_type: String,
                        votes: i64,
                        hidden: i64,
                        eff_skips: u64,
                        time_submitted: i64|
     -> BsbRecentSubmission {
        let status = if hidden != 0 {
            "hidden"
        } else if votes <= -2 {
            "downvoted"
        } else {
            "visible"
        };
        BsbRecentSubmission {
            uuid,
            video_id,
            cid,
            start_time: start_ms as f64 / 1000.0,
            end_time: end_ms as f64 / 1000.0,
            category,
            title: None,
            part: None,
            time_submitted,
            action_type,
            skips: eff_skips,
            status: status.to_string(),
            positive: votes > 0,
        }
    };

    if let (true, Some(b_all)) = (probe_cnt > rows_cap, baseline) {
        // O(1) precomputed genesis summary + exact mainnet non-genesis scan via partial index
        let scope_key = b_all.contributors_scope_key(None);
        let (b_sub, b_sk, b_sv) = b_all
            .lookup_genesis_contrib_totals(conn, scope_key, public_user_id)?
            .unwrap_or((0, 0, 0));
        let delta = b_all.cached_view_delta(conn, None)?;
        let (d_sub1, d_sk1, d_sv1) = delta
            .contrib_deltas
            .get(public_user_id)
            .copied()
            .unwrap_or((0, 0, 0));
        let (d_sub2, d_sk2, d_sv2) = if door_alias != public_user_id {
            delta.contrib_deltas.get(door_alias).copied().unwrap_or((0, 0, 0))
        } else {
            (0, 0, 0)
        };

        let mut fed_extra_skips = 0u64;
        let mut fed_extra_saved_ms = 0u64;
        for (seg_id, &sk) in &skips_map {
            if sk == 0 {
                continue;
            }
            if let Some((act, s_ms, e_ms, hid, vt, c_id, auth, orig)) = conn.query_opt(
                "SELECT action_type, start_ms, end_ms, hidden, votes, contributor_id, author, origin
                 FROM segments_view WHERE segment_id = ?1",
                sql_params![seg_id],
                |r| {
                    Ok((
                        r.get::<String>(0)?,
                        r.get::<i64>(1)?,
                        r.get::<i64>(2)?,
                        r.get::<i64>(3)?,
                        r.get::<i64>(4)?,
                        r.get::<String>(5)?,
                        r.get::<String>(6)?,
                        r.get::<String>(7)?,
                    ))
                },
            )? {
                let belongs = c_id == public_user_id
                    || c_id == door_alias
                    || (orig != "genesis" && auth == public_user_id);
                if belongs && hid == 0 && vt > -2 {
                    fed_extra_skips = fed_extra_skips.saturating_add(sk);
                    let dur = skip_duration_ms(&act, s_ms, e_ms);
                    fed_extra_saved_ms = fed_extra_saved_ms.saturating_add(sk.saturating_mul(dur));
                }
            }
        }

        let tot_subs = (b_sub as i64 + d_sub1 + d_sub2).max(0) as u64;
        let tot_skips = ((b_sk as i128 + d_sk1 + d_sk2).max(0) as u64).saturating_add(fed_extra_skips);
        let tot_saved =
            ((b_sv as i128 + d_sv1 + d_sv2).max(0) as u64).saturating_add(fed_extra_saved_ms);
        lifetime.submissions = tot_subs;
        lifetime.skip_segments = tot_subs;
        lifetime.used_segments = if tot_skips > 0 { tot_subs.min(tot_skips) } else { 0 };
        lifetime.skips = tot_skips;
        lifetime.saved_ms = tot_saved;

        // Scan ONLY mainnet (`origin != 'genesis'`) rows via partial indexes
        conn.query_each(
            "SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                    votes, hidden, views, time_submitted_ms
             FROM (
                 SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                        votes, hidden, views, time_submitted_ms
                 FROM segments_view WHERE origin != 'genesis' AND contributor_id = ?1
                 UNION
                 SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                        votes, hidden, views, time_submitted_ms
                 FROM segments_view WHERE origin != 'genesis' AND author = ?1
                 UNION
                 SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                        votes, hidden, views, time_submitted_ms
                 FROM segments_view WHERE origin != 'genesis' AND contributor_id = ?2
             ) AS u
             ORDER BY time_submitted_ms DESC, segment_id ASC",
            sql_params![public_user_id, door_alias],
            |r| {
                let uuid: String = r.get(0)?;
                let video_id: String = r.get(1)?;
                let cid: String = r.get(2)?;
                let start_ms: i64 = r.get(3)?;
                let end_ms: i64 = r.get(4)?;
                let category: String = r.get(5)?;
                let action_type: String = r.get(6)?;
                let votes: i64 = r.get(7)?;
                let hidden: i64 = r.get(8)?;
                let base_views = r.get::<i64>(9)?.max(0) as u64;
                let time_submitted: i64 = r.get(10)?;

                mainnet_submissions += 1;
                let visible = hidden == 0 && votes > -2;
                if visible {
                    if votes > 0 {
                        lifetime.positive_segments += 1;
                    }
                    if time_submitted >= today_start_ms && time_submitted < today_end_ms {
                        today_submissions += 1;
                    }
                }

                let after_cursor = match cursor {
                    None => true,
                    Some((c_ts, ref c_id)) => {
                        time_submitted < *c_ts
                            || (time_submitted == *c_ts && uuid.as_str() > c_id.as_str())
                    }
                };
                if after_cursor {
                    if recent_submissions.len() < limit {
                        let eff_skips = base_views
                            .saturating_add(skips_map.get(&uuid).copied().unwrap_or(0));
                        recent_submissions.push(push_sub_row(
                            uuid,
                            video_id,
                            cid,
                            start_ms,
                            end_ms,
                            category,
                            action_type,
                            votes,
                            hidden,
                            eff_skips,
                            time_submitted,
                        ));
                    } else if !has_more {
                        has_more = true;
                    }
                }
                Ok(())
            },
        )?;

        if has_more {
            if let Some(last) = recent_submissions.last() {
                next_cursor = Some(format_segment_cursor(last.time_submitted, &last.uuid));
            }
        }

        // On page 1, if mainnet submissions < limit, fill remaining preview slots from genesis in O(limit)
        genesis_capped = b_sub > 0;
        let mut preview_added = 0u64;
        if cursor.is_none() && recent_submissions.len() < limit {
            let need = (limit - recent_submissions.len()) as i64;
            conn.query_each(
                "SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                        votes, hidden, views, time_submitted_ms
                 FROM segments_view
                 WHERE contributor_id = ?1 AND origin = 'genesis'
                 LIMIT ?2",
                sql_params![public_user_id, need],
                |r| {
                    let uuid: String = r.get(0)?;
                    let base_views = r.get::<i64>(9)?.max(0) as u64;
                    let eff_skips =
                        base_views.saturating_add(skips_map.get(&uuid).copied().unwrap_or(0));
                    recent_submissions.push(push_sub_row(
                        uuid,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        eff_skips,
                        r.get(10)?,
                    ));
                    preview_added += 1;
                    Ok(())
                },
            )?;
        }
        total_listed_submissions = if mainnet_submissions > 0 {
            mainnet_submissions
        } else {
            preview_added
        };
    } else {
        conn.query_each(
            "SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                    votes, hidden, views, time_submitted_ms, origin
             FROM (
                 SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                        votes, hidden, views, time_submitted_ms, origin
                 FROM segments_view WHERE contributor_id = ?1
                 UNION
                 SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                        votes, hidden, views, time_submitted_ms, origin
                 FROM segments_view WHERE author = ?1 AND origin != 'genesis'
                 UNION
                 SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                        votes, hidden, views, time_submitted_ms, origin
                 FROM segments_view WHERE contributor_id = ?2
             ) AS u
             ORDER BY time_submitted_ms DESC, segment_id ASC",
            sql_params![public_user_id, door_alias],
            |r| {
                let uuid: String = r.get(0)?;
                let video_id: String = r.get(1)?;
                let cid: String = r.get(2)?;
                let start_ms: i64 = r.get(3)?;
                let end_ms: i64 = r.get(4)?;
                let category: String = r.get(5)?;
                let action_type: String = r.get(6)?;
                let votes: i64 = r.get(7)?;
                let hidden: i64 = r.get(8)?;
                let base_views = r.get::<i64>(9)?.max(0) as u64;
                let time_submitted: i64 = r.get(10)?;
                let origin: String = r.get(11)?;

                total_listed_submissions += 1;
                if origin != "genesis" {
                    mainnet_submissions += 1;
                }

                let visible = hidden == 0 && votes > -2;
                let fed_skips = skips_map.get(&uuid).copied().unwrap_or(0);
                let eff_skips = base_views.saturating_add(fed_skips);
                let dur = skip_duration_ms(&action_type, start_ms, end_ms);

                if visible {
                    lifetime.submissions += 1;
                    if action_type == "skip" {
                        lifetime.skip_segments += 1;
                    }
                    if eff_skips > 0 {
                        lifetime.used_segments += 1;
                    }
                    if votes > 0 {
                        lifetime.positive_segments += 1;
                    }
                    lifetime.skips = lifetime.skips.saturating_add(eff_skips);
                    lifetime.saved_ms = lifetime.saved_ms.saturating_add(eff_skips.saturating_mul(dur));
                    if time_submitted >= today_start_ms && time_submitted < today_end_ms {
                        today_submissions += 1;
                    }
                }

                let after_cursor = match cursor {
                    None => true,
                    Some((c_ts, ref c_id)) => {
                        time_submitted < *c_ts
                            || (time_submitted == *c_ts && uuid.as_str() > c_id.as_str())
                    }
                };
                if after_cursor {
                    if recent_submissions.len() < limit {
                        recent_submissions.push(push_sub_row(
                            uuid,
                            video_id,
                            cid,
                            start_ms,
                            end_ms,
                            category,
                            action_type,
                            votes,
                            hidden,
                            eff_skips,
                            time_submitted,
                        ));
                    } else if !has_more {
                        has_more = true;
                    }
                }
                Ok(())
            },
        )?;
        if has_more {
            if let Some(last) = recent_submissions.last() {
                next_cursor = Some(format_segment_cursor(last.time_submitted, &last.uuid));
            }
        }
    }

    let user_name = query_bsb_username_with_local(
        conn,
        &policy.trust,
        public_user_id,
        policy.self_bridge_pubkey.as_deref(),
    )?;
    let has_custom_name = user_name != public_user_id;
    let node_ids = load_known_node_identities(conn, &policy.trust, Some(&policy.self_pubkey))?;
    let (is_node, node_role, is_seed) = match node_ids.get(public_user_id) {
        Some(m) => (true, Some(m.role.clone()), m.is_seed),
        None => (false, None, false),
    };

    Ok(BsbContributionStatsResponse {
        api_version: 1,
        user_name,
        has_custom_name,
        is_node,
        node_role,
        is_seed,
        today_submissions,
        lifetime,
        recent_submissions,
        has_more,
        next_cursor,
        mainnet_submissions,
        total_listed_submissions,
        genesis_capped,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbUserInfoSummary {
    pub user_id: String,
    pub user_name: String,
    pub minutes_saved: f64,
    pub segment_count: u64,
    pub ignored_segment_count: u64,
    pub view_count: u64,
    pub ignored_view_count: u64,
    pub warnings: u64,
    pub warning_reason: String,
    pub reputation: f64,
    pub vip: bool,
    pub banned: bool,
    pub last_segment_id: Option<String>,
}

pub fn is_genesis_vip<C: DbConn + ?Sized>(conn: &C, public_user_id: &str) -> Result<bool> {
    Ok(conn
        .query_opt(
            "SELECT 1 FROM genesis_vip_users WHERE legacy_user_id = ?1 LIMIT 1",
            sql_params![public_user_id],
            |_| Ok(true),
        )?
        .unwrap_or(false))
}

/// Mainline-compatible user profile query backing `GET /api/userInfo` & `GET /api/getUsername`.
/// Precedence: signed dynamic `display_profiles` (explicit `""` clears) > immutable genesis `user_names` > raw `public_user_id`.
pub fn query_bsb_username<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    public_user_id: &str,
) -> Result<String> {
    query_bsb_username_with_local(conn, trust, public_user_id, None)
}

/// Same as [`query_bsb_username`], also honoring an optional local `own_bridge` fallback.
pub fn query_bsb_username_with_local<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    public_user_id: &str,
    own_bridge: Option<&str>,
) -> Result<String> {
    if let Some(dyn_name) =
        query_one_dynamic_display_name_with_local(conn, trust, own_bridge, public_user_id)?
    {
        if dyn_name.is_empty() {
            return Ok(public_user_id.to_string());
        }
        return Ok(dyn_name);
    }
    let uname: Option<String> = conn.query_opt(
        "SELECT user_name FROM user_names WHERE public_user_id = ?1
         ORDER BY CASE WHEN scope = 'Bilibili' THEN 0 ELSE 1 END, scope ASC LIMIT 1",
        sql_params![public_user_id],
        |r| r.get(0),
    )?;
    Ok(uname
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| public_user_id.to_string()))
}

/// Mainline-compatible `GET /api/userInfo`. For `door_alias` see `query_bsb_contribution_stats`.
pub fn query_bsb_user_info<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    public_user_id: &str,
    door_alias: &str,
) -> Result<BsbUserInfoSummary> {
    let user_name = query_bsb_username_with_local(
        conn,
        &policy.trust,
        public_user_id,
        policy.self_bridge_pubkey.as_deref(),
    )?;
    let is_genesis_vip: bool = conn
        .query_opt(
            "SELECT 1 FROM genesis_vip_users WHERE legacy_user_id = ?1 LIMIT 1",
            sql_params![public_user_id],
            |_| Ok(true),
        )?
        .unwrap_or(false);
    let vip = is_genesis_vip || policy.trust.is_trusted(public_user_id);
    let banned = policy.trust.is_banned(public_user_id)
        || policy.trust.is_legacy_user_banned(public_user_id)
        || policy.trust.is_legacy_user_banned(door_alias);

    let mut segment_count = 0u64;
    let mut ignored_segment_count = 0u64;
    let mut view_count = 0u64;
    let mut ignored_view_count = 0u64;
    let mut saved_ms = 0u64;
    let mut last_segment_id: Option<String> = None;
    let skips_map =
        clamped_skips_of_person(conn, policy, public_user_id, door_alias, PERSON_LOOKUP_CAP)?;

    conn.query_each(
        "SELECT segment_id, start_ms, end_ms, action_type, votes, hidden, views, time_submitted_ms
         FROM (
             SELECT segment_id, start_ms, end_ms, action_type, votes, hidden, views, time_submitted_ms
             FROM segments_view WHERE contributor_id = ?1
             UNION
             SELECT segment_id, start_ms, end_ms, action_type, votes, hidden, views, time_submitted_ms
             FROM segments_view WHERE author = ?1 AND origin != 'genesis'
             UNION
             SELECT segment_id, start_ms, end_ms, action_type, votes, hidden, views, time_submitted_ms
             FROM segments_view WHERE contributor_id = ?2
         ) AS u
         ORDER BY time_submitted_ms DESC, segment_id ASC",
        sql_params![public_user_id, door_alias],
        |r| {
            let seg_id: String = r.get(0)?;
            if last_segment_id.is_none() {
                last_segment_id = Some(seg_id.clone());
            }
            let start_ms: i64 = r.get(1)?;
            let end_ms: i64 = r.get(2)?;
            let action_type: String = r.get(3)?;
            let votes: i64 = r.get(4)?;
            let hidden: i64 = r.get(5)?;
            let base_views = r.get::<i64>(6)?.max(0) as u64;
            let fed_skips = skips_map.get(&seg_id).copied().unwrap_or(0);
            let eff_skips = base_views.saturating_add(fed_skips);

            if hidden == 0 && votes > -2 {
                segment_count += 1;
                view_count = view_count.saturating_add(eff_skips);
                let dur = skip_duration_ms(&action_type, start_ms, end_ms);
                saved_ms = saved_ms.saturating_add(eff_skips.saturating_mul(dur));
            } else {
                ignored_segment_count += 1;
                ignored_view_count = ignored_view_count.saturating_add(eff_skips);
            }
            Ok(())
        },
    )?;

    Ok(BsbUserInfoSummary {
        user_id: public_user_id.to_string(),
        user_name,
        minutes_saved: saved_ms as f64 / 60_000.0,
        segment_count,
        ignored_segment_count,
        view_count,
        ignored_view_count,
        warnings: 0,
        warning_reason: String::new(),
        reputation: if vip { 10.0 } else { 0.0 },
        vip,
        banned,
        last_segment_id,
    })
}

/// Mainline-compatible VIP check (`GET /api/isUserVIP`).
pub fn query_is_user_vip<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    public_user_id: &str,
) -> Result<bool> {
    let is_genesis_vip: bool = conn
        .query_opt(
            "SELECT 1 FROM genesis_vip_users WHERE legacy_user_id = ?1 LIMIT 1",
            sql_params![public_user_id],
            |_| Ok(true),
        )?
        .unwrap_or(false);
    Ok(is_genesis_vip || trust.is_trusted(public_user_id))
}

#[derive(Debug, Clone)]
pub struct BsbUserViewsSaved {
    pub has_views_row: bool,
    pub view_count: u64,
    pub has_saved_row: bool,
    pub minutes_saved: f64,
}

/// Mainline-compatible `GET /api/getViewsForUser` & `GET /api/getSavedTimeForUser`.
pub fn query_bsb_user_views_and_saved<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    public_user_id: &str,
    door_alias: &str,
) -> Result<BsbUserViewsSaved> {
    let mut has_views_row = false;
    let mut view_count = 0u64;
    let mut has_saved_row = false;
    let mut saved_ms = 0u64;
    let skips_map =
        clamped_skips_of_person(conn, policy, public_user_id, door_alias, PERSON_LOOKUP_CAP)?;

    conn.query_each(
        "SELECT segment_id, start_ms, end_ms, action_type, votes, hidden, views, base_shadow_hidden
         FROM (
             SELECT segment_id, start_ms, end_ms, action_type, votes, hidden, views, base_shadow_hidden
             FROM segments_view WHERE contributor_id = ?1
             UNION
             SELECT segment_id, start_ms, end_ms, action_type, votes, hidden, views, base_shadow_hidden
             FROM segments_view WHERE author = ?1 AND origin != 'genesis'
             UNION
             SELECT segment_id, start_ms, end_ms, action_type, votes, hidden, views, base_shadow_hidden
             FROM segments_view WHERE contributor_id = ?2
         ) AS u",
        sql_params![public_user_id, door_alias],
        |r| {
            let seg_id: String = r.get(0)?;
            let start_ms: i64 = r.get(1)?;
            let end_ms: i64 = r.get(2)?;
            let action_type: String = r.get(3)?;
            let votes: i64 = r.get(4)?;
            let hidden: i64 = r.get(5)?;
            let base_views = r.get::<i64>(6)?.max(0) as u64;
            let shadow_hidden: i64 = r.get(7)?;
            let fed_skips = skips_map.get(&seg_id).copied().unwrap_or(0);
            let eff_skips = base_views.saturating_add(fed_skips);

            has_views_row = true;
            if shadow_hidden != 1 {
                view_count = view_count.saturating_add(eff_skips);
            }
            if votes > -1 && hidden == 0 && shadow_hidden != 1 {
                has_saved_row = true;
                let dur = skip_duration_ms(&action_type, start_ms, end_ms);
                saved_ms = saved_ms.saturating_add(eff_skips.saturating_mul(dur));
            }
            Ok(())
        },
    )?;

    Ok(BsbUserViewsSaved {
        has_views_row,
        view_count,
        has_saved_row,
        minutes_saved: saved_ms as f64 / 60_000.0,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbUserIdLookupItem {
    #[serde(rename = "userName")]
    pub user_name: String,
    #[serde(rename = "userID")]
    pub user_id: String,
}

fn escape_like_bang(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        if matches!(ch, '!' | '%' | '_') {
            out.push('!');
        }
        out.push(ch);
    }
    out
}

/// Mainline-compatible `GET /api/userID?username=<name>&exact=true|false`, searching both dynamic
/// `display_profiles` (honoring renames & explicit clears) and immutable genesis `user_names`.
pub fn query_user_ids_by_username<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    username: &str,
    exact: bool,
) -> Result<Vec<BsbUserIdLookupItem>> {
    query_user_ids_by_username_with_local(conn, trust, None, username, exact)
}

/// Same as [`query_user_ids_by_username`], also honoring an optional local `own_bridge` fallback
/// and using bounded SQL lookups instead of full-table scans of `display_profiles`.
pub fn query_user_ids_by_username_with_local<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    own_bridge: Option<&str>,
    username: &str,
    exact: bool,
) -> Result<Vec<BsbUserIdLookupItem>> {
    // Every match with its name and whether the name is a dynamic profile (true) or a genesis one.
    let mut by_uid: BTreeMap<String, (String, bool)> = BTreeMap::new();
    let needle_lower = username.to_lowercase();
    let anywhere = format!("%{}%", escape_like_bang(&needle_lower));

    // 1. Query candidate subjects directly from `display_profiles` (bounded SQL query) and resolve
    // each candidate's true winning profile across signers so stale lower-rev/banned rows never match.
    // The table is small (names people set themselves); a name that starts with the text is asked for
    // on its own first, because the general search stops at 200 subjects in no particular order.
    let mut cand_pks: Vec<String> = Vec::new();
    let mut cand_legacy: Vec<String> = Vec::new();
    let mut seen_subjects: HashSet<(String, String)> = HashSet::new();
    let mut take_subject = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
        let kind: String = r.get(0)?;
        let sid: String = r.get(1)?;
        if seen_subjects.insert((kind.clone(), sid.clone())) {
            match kind.as_str() {
                "pubkey" => cand_pks.push(sid),
                "legacy_user" => cand_legacy.push(sid),
                _ => {}
            }
        }
        Ok(())
    };
    if exact {
        conn.query_each(
            "SELECT DISTINCT subject_kind, subject_id
             FROM display_profiles
             WHERE display_name = ?1
             LIMIT 200",
            sql_params![username],
            &mut take_subject,
        )?;
    } else {
        let starts = format!("{}%", escape_like_bang(&needle_lower));
        conn.query_each(
            "SELECT DISTINCT subject_kind, subject_id
             FROM display_profiles
             WHERE LOWER(display_name) LIKE ?1 ESCAPE '!'
             LIMIT 50",
            sql_params![&starts],
            &mut take_subject,
        )?;
        conn.query_each(
            "SELECT DISTINCT subject_kind, subject_id
             FROM display_profiles
             WHERE LOWER(display_name) LIKE ?1 ESCAPE '!'
             LIMIT 200",
            sql_params![&anywhere],
            &mut take_subject,
        )?;
    }
    if !cand_pks.is_empty() || !cand_legacy.is_empty() {
        let resolved = load_display_profiles_for_subjects(
            conn,
            trust,
            own_bridge,
            &cand_pks,
            &cand_legacy,
        )?;
        for (sid, name) in resolved.pubkey.into_iter().chain(resolved.legacy.into_iter()) {
            if !name.is_empty()
                && ((exact && name == username)
                    || (!exact && name.to_lowercase().contains(&needle_lower)))
            {
                by_uid.entry(sid).or_insert((name, true));
            }
        }
    }

    // 2. Immutable genesis `user_names` fallback (targeted check for dynamically overridden/cleared users)
    let mut gen_rows: Vec<(String, String)> = Vec::new();
    let mut seen_gen: HashSet<String> = HashSet::new();
    let mut take_gen = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
        let uid: String = r.get(0)?;
        let name: String = r.get(1)?;
        if !trust.is_legacy_user_banned(&uid)
            && !by_uid.contains_key(&uid)
            && seen_gen.insert(uid.clone())
        {
            gen_rows.push((uid, name));
        }
        Ok(())
    };
    // The name exactly as typed, and (for a search) names that start with the text in its usual
    // spellings: short ranges of `idx_unames_name`, so that they are found however many names
    // merely contain the text. Only once that index is there (it is built after the start): without
    // it each of them would read the whole table.
    let name_index = name_index_ready(conn);
    if exact || name_index {
        conn.query_each(
            "SELECT public_user_id, user_name
             FROM user_names
             WHERE user_name = ?1
             ORDER BY user_name ASC, public_user_id ASC
             LIMIT 100",
            sql_params![username],
            &mut take_gen,
        )?;
    }
    if !exact {
        if name_index {
            for start in name_start_spellings(username) {
                let mut end = start.clone();
                end.push(char::MAX);
                conn.query_each(
                    "SELECT public_user_id, user_name
                     FROM user_names
                     WHERE user_name >= ?1 AND user_name < ?2
                     ORDER BY user_name ASC, public_user_id ASC
                     LIMIT 50",
                    sql_params![&start, &end],
                    &mut take_gen,
                )?;
            }
        }
        // Anywhere in the name: the first 100 in name order, as before.
        conn.query_each(
            "SELECT public_user_id, user_name
             FROM user_names
             WHERE LOWER(user_name) LIKE ?1 ESCAPE '!'
             ORDER BY user_name ASC, public_user_id ASC
             LIMIT 100",
            sql_params![&anywhere],
            &mut take_gen,
        )?;
    }
    if !gen_rows.is_empty() {
        let gen_uids: Vec<String> = gen_rows.iter().map(|(u, _)| u.clone()).collect();
        let gen_overrides =
            load_display_profiles_for_subjects(conn, trust, own_bridge, &[], &gen_uids)?;
        for (uid, name) in gen_rows {
            if !gen_overrides.legacy.contains_key(&uid) {
                by_uid.entry(uid).or_insert((name, false));
            }
        }
    }

    // 3. The best ten: the name exactly as typed, then the same name in other letter case, then
    // names that start with the text, then names that contain it; within each, names people set
    // themselves before genesis names, then by name and ID.
    let closeness = |name: &str| -> u8 {
        if name == username {
            return 0;
        }
        let lower = name.to_lowercase();
        if lower == needle_lower {
            1
        } else if lower.starts_with(&needle_lower) {
            2
        } else {
            3
        }
    };
    let mut ranked: Vec<(u8, bool, String, String)> = by_uid
        .into_iter()
        .map(|(user_id, (user_name, dynamic))| (closeness(&user_name), !dynamic, user_name, user_id))
        .collect();
    ranked.sort();
    ranked.truncate(10);
    Ok(ranked
        .into_iter()
        .map(|(_, _, user_name, user_id)| BsbUserIdLookupItem { user_name, user_id })
        .collect())
}

/// Whether the name index `idx_unames_name` can be used: it is one of the indexes a node builds
/// after the start (`LATE_INDEXES`), and on PostgreSQL it exists before it is usable (`CONCURRENTLY`).
fn name_index_ready<C: DbConn + ?Sized>(conn: &C) -> bool {
    let sql = match conn.dialect() {
        SqlDialect::Sqlite => {
            "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_unames_name'"
        }
        SqlDialect::Postgres => {
            "SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE c.relname = 'idx_unames_name' AND n.nspname = current_schema() AND i.indisvalid"
        }
    };
    matches!(conn.query_opt(sql, sql_params![], |r| r.get::<i64>(0)), Ok(Some(_)))
}

/// How names that start with a search text usually spell it: as typed, in lower case, capitalised
/// and in upper case (no repeats).
fn name_start_spellings(text: &str) -> Vec<String> {
    let lower = text.to_lowercase();
    let mut capitalised = String::with_capacity(lower.len());
    let mut rest = lower.chars();
    if let Some(first) = rest.next() {
        capitalised.extend(first.to_uppercase());
        capitalised.push_str(rest.as_str());
    }
    let mut out: Vec<String> = Vec::with_capacity(4);
    for s in [text.to_string(), lower, capitalised, text.to_uppercase()] {
        if !s.is_empty() && !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbLockReasonItem {
    pub category: String,
    pub locked: i64,
    pub reason: String,
    #[serde(rename = "userID")]
    pub user_id: String,
    #[serde(rename = "userName")]
    pub user_name: String,
}

/// Mainline-compatible `GET /api/lockReason?videoID=<vid>&categories=[...]&actionTypes=[...]&service=<svc>`.
pub fn query_lock_reasons<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    video_id: &str,
    categories: &[String],
    action_types: &[String],
    service: &str,
) -> Result<Vec<BsbLockReasonItem>> {
    let mut locked_map: BTreeMap<String, String> = BTreeMap::new();

    conn.query_each(
        "SELECT category, action_type, reason FROM genesis_lock_categories
         WHERE scope = ?1 AND video_id = ?2",
        sql_params![service, video_id],
        |r| {
            let cat: String = r.get(0)?;
            let act: String = r.get(1)?;
            let reason: String = r.get(2)?;
            if !action_types.is_empty() && !action_types.iter().any(|a| a == &act) {
                return Ok(());
            }
            let entry = locked_map.entry(cat).or_default();
            if reason.len() > entry.len() || (reason.len() == entry.len() && reason > *entry) {
                *entry = reason;
            }
            Ok(())
        },
    )?;

    for ((svc, vid, cat), &is_locked) in &trust.locked_video_categories {
        if is_locked && svc == service && vid == video_id {
            locked_map.entry(cat.clone()).or_default();
        }
    }

    if categories.is_empty() {
        return Ok(locked_map
            .into_iter()
            .map(|(category, reason)| BsbLockReasonItem {
                category,
                locked: 1,
                reason,
                user_id: String::new(),
                user_name: String::new(),
            })
            .collect());
    }

    let mut out = Vec::with_capacity(categories.len());
    for cat in categories {
        if let Some(reason) = locked_map.get(cat) {
            out.push(BsbLockReasonItem {
                category: cat.clone(),
                locked: 1,
                reason: reason.clone(),
                user_id: String::new(),
                user_name: String::new(),
            });
        } else {
            out.push(BsbLockReasonItem {
                category: cat.clone(),
                locked: 0,
                reason: String::new(),
                user_id: String::new(),
                user_name: String::new(),
            });
        }
    }
    Ok(out)
}

/// Mainline-compatible `GET /api/lockCategories?videoID=<vid>&service=<svc>` merging genesis locks
/// + Web-of-Trust locks.
pub fn query_lock_categories<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    video_id: &str,
    action_types: &[String],
    service: &str,
) -> Result<(String, Vec<String>)> {
    let mut cats: HashSet<String> = HashSet::new();
    let mut best_reason = String::new();

    conn.query_each(
        "SELECT category, action_type, reason FROM genesis_lock_categories
         WHERE scope = ?1 AND video_id = ?2",
        sql_params![service, video_id],
        |r| {
            let cat: String = r.get(0)?;
            let act: String = r.get(1)?;
            let reason: String = r.get(2)?;
            if !action_types.is_empty() && !action_types.iter().any(|a| a == &act) {
                return Ok(());
            }
            cats.insert(cat);
            if reason.len() > best_reason.len() {
                best_reason = reason;
            }
            Ok(())
        },
    )?;

    for ((svc, vid, cat), &locked) in &trust.locked_video_categories {
        if locked && svc == service && vid == video_id {
            cats.insert(cat.clone());
        }
    }

    let mut out: Vec<String> = cats.into_iter().collect();
    out.sort();
    Ok((best_reason, out))
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbLockCategoriesByHashItem {
    #[serde(rename = "videoID")]
    pub video_id: String,
    pub hash: String,
    pub reason: String,
    pub categories: Vec<String>,
}

/// Mainline-compatible `GET /api/lockCategories/{prefix}?service=<svc>` merging indexed genesis
/// locks + anchor `trust.attest` video-category locks.
pub fn query_lock_categories_by_hash<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    prefix: &str,
    action_types: &[String],
    service: &str,
) -> Result<Vec<BsbLockCategoriesByHashItem>> {
    let p4 = &prefix[..4];
    let mut by_video: BTreeMap<String, (String, String, BTreeSet<String>)> = BTreeMap::new();

    conn.query_each(
        "SELECT l.video_id, h.hash_full, l.category, l.action_type, l.reason
         FROM lock_category_hashes h
         JOIN genesis_lock_categories l ON l.video_id = h.video_id
         WHERE h.hash_prefix4 = ?1 AND l.scope = ?2",
        sql_params![p4, service],
        |r| {
            let vid: String = r.get(0)?;
            let hash_full: String = r.get(1)?;
            if !hash_full.starts_with(prefix) {
                return Ok(());
            }
            let cat: String = r.get(2)?;
            let act: String = r.get(3)?;
            let reason: String = r.get(4)?;
            if !action_types.is_empty() && !action_types.iter().any(|a| a == &act) {
                return Ok(());
            }
            let entry = by_video
                .entry(vid)
                .or_insert_with(|| (hash_full, String::new(), BTreeSet::new()));
            if reason.len() > entry.1.len()
                || (reason.len() == entry.1.len() && reason > entry.1)
            {
                entry.1 = reason;
            }
            entry.2.insert(cat);
            Ok(())
        },
    )?;

    for ((svc, vid, cat), &locked) in &trust.locked_video_categories {
        if !locked || svc != service {
            continue;
        }
        let h = crate::crypto::video_id_sha256_hex(vid);
        if !h.starts_with(prefix) {
            continue;
        }
        let entry = by_video
            .entry(vid.clone())
            .or_insert_with(|| (h, String::new(), BTreeSet::new()));
        entry.2.insert(cat.clone());
    }

    Ok(by_video
        .into_iter()
        .filter(|(_, (_, _, cats))| !cats.is_empty())
        .map(|(video_id, (hash, reason, cats))| BsbLockCategoriesByHashItem {
            video_id,
            hash,
            reason,
            categories: cats.into_iter().collect(),
        })
        .collect())
}

/// Pure in-memory counterpart of [`query_lock_categories_by_hash`] used when
/// [`crate::db::ServicePrefixBitmaps::genesis_lock_may_contain`] proves no genesis lock row exists
/// in `prefix[..4]` for `service`, avoiding any database acquisition or disk seek.
pub fn query_runtime_only_lock_categories_by_hash(
    trust: &TrustSnapshot,
    prefix: &str,
    service: &str,
) -> Vec<BsbLockCategoriesByHashItem> {
    let mut by_video: BTreeMap<String, (String, BTreeSet<String>)> = BTreeMap::new();
    for ((svc, vid, cat), &locked) in &trust.locked_video_categories {
        if !locked || svc != service {
            continue;
        }
        let h = crate::crypto::video_id_sha256_hex(vid);
        if !h.starts_with(prefix) {
            continue;
        }
        let entry = by_video
            .entry(vid.clone())
            .or_insert_with(|| (h, BTreeSet::new()));
        entry.1.insert(cat.clone());
    }
    by_video
        .into_iter()
        .filter(|(_, (_, cats))| !cats.is_empty())
        .map(|(video_id, (hash, cats))| BsbLockCategoriesByHashItem {
            video_id,
            hash,
            reason: String::new(),
            categories: cats.into_iter().collect(),
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbSegmentInfoItem {
    #[serde(rename = "videoID")]
    pub video_id: String,
    pub cid: String,
    #[serde(rename = "startTime")]
    pub start_time: f64,
    #[serde(rename = "endTime")]
    pub end_time: f64,
    pub votes: i64,
    pub locked: i64,
    #[serde(rename = "UUID")]
    pub uuid: String,
    #[serde(rename = "userID")]
    pub user_id: String,
    #[serde(rename = "timeSubmitted")]
    pub time_submitted: i64,
    pub views: u64,
    pub category: String,
    #[serde(rename = "actionType")]
    pub action_type: String,
    pub service: String,
    #[serde(rename = "videoDuration")]
    pub video_duration: f64,
    pub hidden: i64,
    pub reputation: f64,
    #[serde(rename = "shadowHidden")]
    pub shadow_hidden: i64,
    #[serde(rename = "hashedVideoID")]
    pub hashed_video_id: String,
    #[serde(rename = "userAgent")]
    pub user_agent: String,
    pub description: String,
}

/// Mainline-compatible `GET /api/segmentInfo` lookup for up to 10 segment UUIDs.
pub fn query_bsb_segment_info<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    uuids: &[String],
    own_bridge_pubkey: &str,
) -> Result<Vec<BsbSegmentInfoItem>> {
    let own_bridge_prefix = format!(
        "bridge:{}:",
        &own_bridge_pubkey[..own_bridge_pubkey.len().min(24)]
    );

    let mut out = Vec::with_capacity(uuids.len());
    for uuid in uuids {
        let row = conn.query_opt(
            "SELECT segment_id, video_id, cid, hash_full, start_ms, end_ms,
                    video_duration_ms, category, action_type, description, service,
                    author, contributor_id, votes, locked, hidden, views,
                    time_submitted_ms, base_hidden, base_shadow_hidden
             FROM segments_view
             WHERE segment_id = ?1",
            sql_params![uuid],
            |r| {
                Ok((
                    r.get::<String>(0)?,
                    r.get::<String>(1)?,
                    r.get::<String>(2)?,
                    r.get::<String>(3)?,
                    r.get::<i64>(4)?,
                    r.get::<i64>(5)?,
                    r.get::<i64>(6)?,
                    r.get::<String>(7)?,
                    r.get::<String>(8)?,
                    r.get::<String>(9)?,
                    r.get::<String>(10)?,
                    r.get::<String>(11)?,
                    r.get::<String>(12)?,
                    r.get::<i64>(13)?,
                    r.get::<i64>(14)?,
                    r.get::<i64>(15)?,
                    r.get::<i64>(16)?,
                    r.get::<i64>(17)?,
                    r.get::<i64>(18)?,
                    r.get::<i64>(19)?,
                ))
            },
        )?;
        let Some((
            seg_id,
            video_id,
            cid,
            hash_full,
            start_ms,
            end_ms,
            video_duration_ms,
            category,
            action_type,
            description,
            service,
            author,
            contributor_id,
            votes,
            locked,
            v_hidden,
            base_views,
            time_submitted_ms,
            base_hidden,
            base_shadow_hidden,
        )) = row
        else {
            continue;
        };

        let fed_skips = query_eligible_skips_for_one_segment(conn, policy, &seg_id)?;
        let views = (base_views.max(0) as u64).saturating_add(fed_skips);
        let user_id = contributor_id
            .strip_prefix(&own_bridge_prefix)
            .unwrap_or(&contributor_id)
            .to_string();
        let vip = is_genesis_vip(conn, &user_id)?
            || policy.trust.is_trusted(&author)
            || policy.trust.is_trusted(&user_id);
        let reputation = if vip { 10.0 } else { 0.0 };
        let is_banned = policy.trust.is_banned(&author)
            || policy.trust.is_legacy_user_banned(&contributor_id)
            || policy.trust.is_legacy_user_banned(&user_id);
        let shadow_hidden = if v_hidden != 0 && (base_shadow_hidden != 0 || is_banned) {
            1
        } else {
            0
        };
        let hidden = if v_hidden != 0 && shadow_hidden == 0 {
            1
        } else if v_hidden != 0 && base_hidden != 0 {
            1
        } else {
            0
        };

        out.push(BsbSegmentInfoItem {
            video_id,
            cid,
            start_time: start_ms as f64 / 1000.0,
            end_time: end_ms as f64 / 1000.0,
            votes,
            locked,
            uuid: seg_id,
            user_id,
            time_submitted: time_submitted_ms,
            views,
            category,
            action_type,
            service,
            video_duration: video_duration_ms as f64 / 1000.0,
            hidden,
            reputation,
            shadow_hidden,
            hashed_video_id: hash_full,
            user_agent: String::new(),
            description,
        });
    }

    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchSortField {
    TimeSubmitted,
    StartTime,
    EndTime,
    Votes,
    Views,
}

#[derive(Debug, Clone)]
pub struct BsbSearchSegmentsSpec {
    pub video_id: String,
    pub service: String,
    pub categories: Vec<String>,
    pub action_types: Vec<String>,
    pub page: usize,
    pub limit: usize,
    pub sort_by: SearchSortField,
    pub sort_desc: bool,
    pub min_votes: i64,
    pub max_votes: i64,
    pub min_views: u64,
    pub max_views: u64,
    pub include_locked: bool,
    pub include_hidden: bool,
    pub include_ignored: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbSearchSegmentsResult {
    #[serde(rename = "segmentCount")]
    pub segment_count: usize,
    pub page: usize,
    pub segments: Vec<BsbSegmentInfoItem>,
}

/// Mainline-compatible `GET /api/searchSegments?videoID=<vid>&...`.
/// Returns `Ok(None)` when no segments exist for `(video_id, service)` (mainline answers 404).
pub fn query_bsb_search_segments<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    spec: &BsbSearchSegmentsSpec,
    own_bridge_pubkey: &str,
) -> Result<Option<BsbSearchSegmentsResult>> {
    let own_bridge_prefix = format!(
        "bridge:{}:",
        &own_bridge_pubkey[..own_bridge_pubkey.len().min(24)]
    );
    let mut raw_rows = Vec::new();
    conn.query_each(
        "SELECT segment_id, video_id, cid, hash_full, start_ms, end_ms,
                video_duration_ms, category, action_type, description, service,
                author, contributor_id, votes, locked, hidden, views,
                time_submitted_ms, base_hidden, base_shadow_hidden
         FROM segments_view
         WHERE video_id = ?1
         ORDER BY time_submitted_ms ASC, segment_id ASC",
        sql_params![&spec.video_id],
        |r| {
            let seg_service: String = r.get(10)?;
            if !crate::db::repo::service_matches(&seg_service, &spec.service) {
                return Ok(());
            }
            raw_rows.push((
                r.get::<String>(0)?,
                r.get::<String>(1)?,
                r.get::<String>(2)?,
                r.get::<String>(3)?,
                r.get::<i64>(4)?,
                r.get::<i64>(5)?,
                r.get::<i64>(6)?,
                r.get::<String>(7)?,
                r.get::<String>(8)?,
                r.get::<String>(9)?,
                seg_service,
                r.get::<String>(11)?,
                r.get::<String>(12)?,
                r.get::<i64>(13)?,
                r.get::<i64>(14)?,
                r.get::<i64>(15)?,
                r.get::<i64>(16)?,
                r.get::<i64>(17)?,
                r.get::<i64>(18)?,
                r.get::<i64>(19)?,
            ));
            Ok(())
        },
    )?;

    if raw_rows.is_empty() {
        return Ok(None);
    }

    let mut items = Vec::with_capacity(raw_rows.len());
    for (
        seg_id,
        video_id,
        cid,
        hash_full,
        start_ms,
        end_ms,
        video_duration_ms,
        category,
        action_type,
        description,
        service,
        author,
        contributor_id,
        votes,
        locked,
        v_hidden,
        base_views,
        time_submitted_ms,
        base_hidden,
        base_shadow_hidden,
    ) in raw_rows
    {
        if !spec.categories.is_empty() && !spec.categories.iter().any(|c| c == &category) {
            continue;
        }
        if !spec.action_types.is_empty() && !spec.action_types.iter().any(|a| a == &action_type) {
            continue;
        }
        let fed_skips = query_eligible_skips_for_one_segment(conn, policy, &seg_id)?;
        let views = (base_views.max(0) as u64).saturating_add(fed_skips);
        let user_id = contributor_id
            .strip_prefix(&own_bridge_prefix)
            .unwrap_or(&contributor_id)
            .to_string();
        let is_banned = policy.trust.is_banned(&author)
            || policy.trust.is_legacy_user_banned(&contributor_id)
            || policy.trust.is_legacy_user_banned(&user_id);
        let shadow_hidden = if v_hidden != 0 && (base_shadow_hidden != 0 || is_banned) {
            1
        } else {
            0
        };
        let hidden = if v_hidden != 0 && shadow_hidden == 0 {
            1
        } else if v_hidden != 0 && base_hidden != 0 {
            1
        } else {
            0
        };

        let is_ignored = votes <= -2 || hidden != 0 || shadow_hidden != 0;
        if votes < spec.min_votes
            || votes > spec.max_votes
            || views < spec.min_views
            || views > spec.max_views
            || (!spec.include_locked && locked != 0)
            || (!spec.include_hidden && hidden != 0)
            || (!spec.include_ignored && is_ignored)
        {
            continue;
        }

        let vip = is_genesis_vip(conn, &user_id)?
            || policy.trust.is_trusted(&author)
            || policy.trust.is_trusted(&user_id);
        items.push(BsbSegmentInfoItem {
            video_id,
            cid,
            start_time: start_ms as f64 / 1000.0,
            end_time: end_ms as f64 / 1000.0,
            votes,
            locked,
            uuid: seg_id,
            user_id,
            time_submitted: time_submitted_ms,
            views,
            category,
            action_type,
            service,
            video_duration: video_duration_ms as f64 / 1000.0,
            hidden,
            reputation: if vip { 10.0 } else { 0.0 },
            shadow_hidden,
            hashed_video_id: hash_full,
            user_agent: String::new(),
            description,
        });
    }

    items.sort_by(|a, b| {
        let ord = match spec.sort_by {
            SearchSortField::TimeSubmitted => a.time_submitted.cmp(&b.time_submitted),
            SearchSortField::StartTime => a
                .start_time
                .partial_cmp(&b.start_time)
                .unwrap_or(std::cmp::Ordering::Equal),
            SearchSortField::EndTime => a
                .end_time
                .partial_cmp(&b.end_time)
                .unwrap_or(std::cmp::Ordering::Equal),
            SearchSortField::Votes => a.votes.cmp(&b.votes),
            SearchSortField::Views => a.views.cmp(&b.views),
        };
        let directed = if spec.sort_desc { ord.reverse() } else { ord };
        directed.then_with(|| a.uuid.cmp(&b.uuid))
    });

    let segment_count = items.len();
    let start = spec.page.saturating_mul(spec.limit);
    let page_items = if start >= segment_count {
        Vec::new()
    } else {
        items.into_iter().skip(start).take(spec.limit).collect()
    };

    Ok(Some(BsbSearchSegmentsResult {
        segment_count,
        page: spec.page,
        segments: page_items,
    }))
}

/// Mainline-compatible `GET /api/userStats` returning overall saved time & segment count plus
/// optional per-category (`fetchCategoryStats`) and per-action-type (`fetchActionTypeStats`) maps.
pub fn query_bsb_user_stats<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    public_user_id: &str,
    door_alias: &str,
    include_categories: bool,
    include_actions: bool,
) -> Result<serde_json::Value> {
    let user_name = query_bsb_username_with_local(
        conn,
        &policy.trust,
        public_user_id,
        policy.self_bridge_pubkey.as_deref(),
    )?;

    let mut category_counts: BTreeMap<String, u64> = crate::protocol::VALID_CATEGORIES
        .iter()
        .map(|&c| (c.to_string(), 0u64))
        .collect();
    let mut action_counts: BTreeMap<String, u64> = crate::protocol::VALID_ACTION_TYPES
        .iter()
        .map(|&a| (a.to_string(), 0u64))
        .collect();
    let mut segment_count = 0u64;
    let mut saved_ms = 0u64;
    let skips_map =
        clamped_skips_of_person(conn, policy, public_user_id, door_alias, PERSON_LOOKUP_CAP)?;

    conn.query_each(
        "SELECT segment_id, start_ms, end_ms, category, action_type, votes, hidden, views
         FROM (
             SELECT segment_id, start_ms, end_ms, category, action_type, votes, hidden, views
             FROM segments_view WHERE contributor_id = ?1
             UNION
             SELECT segment_id, start_ms, end_ms, category, action_type, votes, hidden, views
             FROM segments_view WHERE author = ?1 AND origin != 'genesis'
             UNION
             SELECT segment_id, start_ms, end_ms, category, action_type, votes, hidden, views
             FROM segments_view WHERE contributor_id = ?2
         ) AS u",
        sql_params![public_user_id, door_alias],
        |r| {
            let seg_id: String = r.get(0)?;
            let start_ms: i64 = r.get(1)?;
            let end_ms: i64 = r.get(2)?;
            let category: String = r.get(3)?;
            let action_type: String = r.get(4)?;
            let votes: i64 = r.get(5)?;
            let hidden: i64 = r.get(6)?;
            if hidden != 0 || votes <= -2 {
                return Ok(());
            }
            let base_views = r.get::<i64>(7)?.max(0) as u64;
            let fed_skips = skips_map.get(&seg_id).copied().unwrap_or(0);
            let eff_skips = base_views.saturating_add(fed_skips);

            segment_count += 1;
            let dur = skip_duration_ms(&action_type, start_ms, end_ms);
            saved_ms = saved_ms.saturating_add(eff_skips.saturating_mul(dur));
            *category_counts.entry(category).or_insert(0) += 1;
            *action_counts.entry(action_type).or_insert(0) += 1;
            Ok(())
        },
    )?;

    let mut obj = serde_json::Map::new();
    obj.insert("userID".into(), serde_json::json!(public_user_id));
    obj.insert("userName".into(), serde_json::json!(user_name));
    obj.insert(
        "overallStats".into(),
        serde_json::json!({
            "minutesSaved": saved_ms as f64 / 60_000.0,
            "segmentCount": segment_count,
        }),
    );
    if include_categories {
        obj.insert("categoryCount".into(), serde_json::json!(category_counts));
    }
    if include_actions {
        obj.insert("actionTypeCount".into(), serde_json::json!(action_counts));
    }
    Ok(serde_json::Value::Object(obj))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::crypto::NodeKeyPair;
    use crate::db::{genesis, repo, IngestSource, SegmentIdSet};
    use crate::protocol::{
        now_unix_ms, DailySkipEntry, EventKind, EventOrigin, SegmentSubmitPayload,
        SegmentVotePayload, SignedEvent, SignedStatsRollup, TrustAction, TrustAttestPayload,
        TrustSubjectType, VoteType,
    };
    use crate::state::AppState;
    use std::io::Write;
    use std::path::Path;

    fn write_test_zip(path: &Path, files: &[(&str, String)]) {
        let f = std::fs::File::create(path).unwrap();
        let mut zip = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        for (name, body) in files {
            zip.start_file(*name, opts).unwrap();
            zip.write_all(body.as_bytes()).unwrap();
        }
        zip.finish().unwrap();
    }

    /// The batched genesis-name lookup gives every id exactly what the one-by-one lookup gives:
    /// with a site, the name under that site; without one, Bilibili first, else the lowest scope.
    #[test]
    fn batched_genesis_names_match_the_single_lookup() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE user_names (scope TEXT NOT NULL DEFAULT 'Bilibili', public_user_id TEXT NOT NULL,
                 user_name TEXT NOT NULL, PRIMARY KEY (scope, public_user_id));
             CREATE INDEX idx_unames_uid ON user_names(public_user_id);
             INSERT INTO user_names VALUES ('YouTube', 'a', 'a-yt'), ('Bilibili', 'a', 'a-bili'),
                 ('YouTube', 'b', 'b-yt'), ('Akari', 'b', 'b-akari'), ('YouTube', 'c', 'c-yt');",
        )
        .unwrap();
        // 600 ids: three chunks of up to 250, with names among them, a repeat and an empty id.
        let mut ids: Vec<String> = (0..597).map(|i| format!("nobody-{i}")).collect();
        ids.extend(["a", "b", "c", "a", ""].map(String::from));
        for site in [None, Some("Bilibili"), Some("YouTube")] {
            let batch = lookup_genesis_user_names(&conn, &ids, site).unwrap();
            for id in ids.iter().filter(|s| !s.is_empty()) {
                let one = lookup_genesis_user_name(&conn, id, site).unwrap();
                assert_eq!(batch.get(id), one.as_ref(), "id {id} site {site:?}");
            }
            assert_eq!(batch.len(), if site == Some("Bilibili") { 1 } else { 3 }, "site {site:?}");
        }
        assert_eq!(lookup_genesis_user_names(&conn, &ids, None).unwrap()["b"], "b-akari");
    }

    /// Looking up one person's skips gives exactly what the counters of the whole network hold for
    /// that person's segments, and somebody with very many segments still gets the whole.
    #[test]
    fn skips_of_one_person_match_those_of_the_whole_network() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE segments_view (segment_id TEXT PRIMARY KEY, contributor_id TEXT NOT NULL,
                 author TEXT NOT NULL, origin TEXT NOT NULL);
             CREATE TABLE daily_skip_counters (service TEXT NOT NULL, stat_date TEXT NOT NULL,
                 node_pubkey TEXT NOT NULL, segment_id TEXT NOT NULL, skip_count INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY (service, stat_date, node_pubkey, segment_id));",
        )
        .unwrap();
        let mut segments: Vec<(String, &str, &str, &str)> = Vec::new();
        // 600 segments of one person: three lookups of up to 250.
        segments.extend((0..600).map(|i| (format!("many-{i}"), "many", "bridge-key", "bridge")));
        segments.extend((0..3).map(|i| (format!("door-{i}"), "door-name-of-many", "b", "bridge")));
        segments.extend((0..4).map(|i| (format!("old-{i}"), "old", "", "genesis")));
        segments.extend((0..5).map(|i| (format!("own-{i}"), "native", "native", "native")));
        // Signed by `native` for somebody else, and a genesis row that only looks like it.
        segments.push(("for-other".into(), "other", "native", "native"));
        segments.push(("not-signed".into(), "other", "native", "genesis"));
        for (id, contributor, author, origin) in &segments {
            conn.execute(
                "INSERT INTO segments_view VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![id, contributor, author, origin],
            )
            .unwrap();
        }
        let too_many = ROLLUP_MAX_SKIPS_PER_SEGMENT as i64 + 7;
        for (i, (id, ..)) in segments.iter().enumerate() {
            for (day, node, skips) in [
                ("2026-12-20", "anchor-1", (i % 4) as i64),
                ("2026-12-21", "anchor-1", if i % 50 == 0 { too_many } else { 2 }),
                ("2026-12-21", "anchor-2", 3),
                ("2026-12-21", "stranger", 1_000),
            ] {
                conn.execute(
                    "INSERT INTO daily_skip_counters VALUES ('Bilibili', ?1, ?2, ?3, ?4, 0)",
                    rusqlite::params![day, node, id, skips],
                )
                .unwrap();
            }
        }
        let trust = TrustSnapshot {
            anchors: ["anchor-1", "anchor-2"].map(String::from).into(),
            ..Default::default()
        };
        let policy = StatsPolicyFilter::new("anchor-1".into(), trust);
        let whole = load_clamped_skips_map(&conn, &policy).unwrap();
        assert_eq!(whole.len(), segments.len());

        for (person, alias, count) in [
            ("many", "many", 600),
            ("many", "door-name-of-many", 603),
            ("old", "old-at-this-door", 4),
            ("native", "native", 6),
            ("nobody", "nobody", 0),
        ] {
            let expected: HashMap<String, u64> = segments
                .iter()
                .filter(|(_, contributor, author, origin)| {
                    [person, alias].contains(contributor)
                        || (*author == person && *origin != "genesis")
                })
                .map(|(id, ..)| (id.clone(), whole[id]))
                .collect();
            assert_eq!(expected.len(), count, "{person}");
            let got = clamped_skips_of_person(&conn, &policy, person, alias, 2_000).unwrap();
            assert_eq!(got, expected, "{person}");
            // Exactly at the limit it is still looked up; one segment more, and all is read.
            let own = segments.iter().filter(|(_, c, ..)| *c == person).count();
            if own > 1 {
                let at = clamped_skips_of_person(&conn, &policy, person, person, own.max(6)).unwrap();
                assert!(at.len() < whole.len(), "{person}");
                let over = clamped_skips_of_person(&conn, &policy, person, person, own - 1).unwrap();
                assert_eq!(over, whole, "{person}");
            }
        }
    }

    #[test]
    fn p0_defaults_segment_id_set_and_fast_genesis_fingerprint() {
        let cfg = Config::default();
        assert_eq!(cfg.legacy_bridge.max_submits_per_ip_per_min, 60);
        assert_eq!(cfg.legacy_bridge.max_votes_per_ip_per_min, 120);
        assert_eq!(cfg.stats.max_views_per_ip_per_min, 120);

        let mut set = SegmentIdSet::with_capacity(4);
        assert!(set.is_empty());
        assert!(set.insert("seg-alpha"));
        assert!(!set.insert("seg-alpha"));
        assert!(set.contains("seg-alpha"));
        assert!(!set.contains("seg-beta"));
        assert_eq!(set.len(), 1);

        let tmp = std::env::temp_dir().join(format!(
            "bsb-mesh-p0-fp-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        let db_path = tmp.join("test.db");
        let zip_path = tmp.join("genesis.zip");
        let csv = "videoID,cid,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,reputation,shadowHidden,hashedVideoID,description\n\
                   BV1fp0001,101,10,25,2,0,g-seg-b,userA,1700000000000,5,sponsor,skip,Bilibili,120,0,0,0,,\n\
                   BV1fp0002,102,5,15,1,0,g-seg-a,userB,1700000001000,3,intro,skip,Bilibili,120,0,0,0,,\n";
        write_test_zip(&zip_path, &[("sponsorTimes.csv", csv.to_string())]);
        let rep = genesis::import_database_zip(&db_path, &zip_path, None).unwrap();

        let ro = rusqlite::Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        assert_eq!(
            genesis::read_stored_genesis_fingerprint(&ro).unwrap().as_deref(),
            Some(rep.genesis_hash.as_str())
        );
        assert_eq!(
            genesis::read_or_compute_genesis_fingerprint_readonly(&ro).unwrap(),
            rep.genesis_hash
        );
        // Tamper directly in SQLite and verify explicit full compute detects it while stored stays old.
        drop(ro);
        {
            let rw = rusqlite::Connection::open(&db_path).unwrap();
            rw.execute("UPDATE segments_view SET base_views = 999 WHERE segment_id = 'g-seg-a'", [])
                .unwrap();
            let actual = genesis::compute_genesis_fingerprint(&rw).unwrap().unwrap();
            assert_ne!(actual, rep.genesis_hash);
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn genesis_baseline_matches_full_scan_under_all_mutations() {
        let now_ms = now_unix_ms();
        let today = unix_ms_to_cst_date(now_ms);
        let two_days_ago_ms = now_ms.saturating_sub(2 * 86_400_000);
        let old_ms = 1_650_000_000_000u64;

        let tmp = std::env::temp_dir().join(format!(
            "bsb-mesh-baseline-eq-{}-{}",
            std::process::id(),
            now_ms
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let db_path = tmp.join("node.db");
        let zip_path = tmp.join("db.zip");

        let u1 = "1".repeat(64);
        let u2 = "2".repeat(64);
        let u3 = "3".repeat(64);
        let u99 = "9".repeat(64);

        let sponsor_csv = format!(
            "videoID,cid,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,reputation,shadowHidden,hashedVideoID,description\n\
             BV1vid0001,1,10,30,1,0,g-vis-1,{u1},{two_days_ago_ms},12,sponsor,skip,Bilibili,300,0,0,0,,\n\
             BV1vid0001,1,40,55,0,0,g-mute-1,{u1},{old_ms},5,music_offtopic,mute,Bilibili,300,0,0,0,,\n\
             BV1vid0002,2,5,25,-1,0,g-borderline,{u2},{two_days_ago_ms},7,intro,skip,Bilibili,200,0,0,0,,\n\
             BV1vid0002,2,30,50,-2,0,g-downvoted,{u2},{old_ms},4,outro,skip,Bilibili,200,0,0,0,,\n\
             BV1vid0003,3,15,45,2,0,g-sole-vid3,{u1},{two_days_ago_ms},9,sponsor,skip,Bilibili,250,0,0,0,,\n\
             BV1vid0004,4,20,40,1,0,g-u3-ban,{u3},{two_days_ago_ms},6,selfpromo,skip,Bilibili,250,0,0,0,,\n\
             BV1vid0005,5,10,20,1,0,g-hidden-base,{u1},{old_ms},3,preview,skip,Bilibili,100,1,0,0,,\n\
             BV1vid0005,5,25,35,1,0,g-shadow-base,{u2},{old_ms},2,filler,skip,Bilibili,100,0,0,1,,\n\
             BV1vid0006,6,0,10,1,0,g-anon-user,,{two_days_ago_ms},4,poi_highlight,poi,Bilibili,100,0,0,0,,\n\
             BV1vid0007,7,5,25,1,0,g-hide-revoke,{u2},{old_ms},8,sponsor,skip,Bilibili,180,0,0,0,,\n"
        );
        let user_names_csv = format!("userID,userName\n{u1},Alice\n{u2},Bob\n{u3},Charlie\n");
        let vip_csv = format!("userID\n{u1}\n");
        write_test_zip(
            &zip_path,
            &[
                ("sponsorTimes.csv", sponsor_csv),
                ("userNames.csv", user_names_csv),
                ("vipUsers.csv", vip_csv),
            ],
        );
        let rep = genesis::import_database_zip(&db_path, &zip_path, None).unwrap();

        let anchor_kp = NodeKeyPair::generate();
        let bridge_kp = NodeKeyPair::generate();
        let untrusted_bridge_kp = NodeKeyPair::generate();
        let native_kp = NodeKeyPair::generate();

        let node_key_path = tmp.join("node.key");
        let bridge_key_path = tmp.join("bridge.key");
        anchor_kp.save_to_file(&node_key_path).unwrap();
        bridge_kp.save_to_file(&bridge_key_path).unwrap();

        let mut cfg = Config::default();
        cfg.node.db_path = db_path.clone();
        cfg.node.node_key_path = node_key_path;
        cfg.node.bridge_key_path = bridge_key_path;
        cfg.node.read_pool_size = 2;
        cfg.federation.enabled = false;
        cfg.network.genesis_hash = rep.genesis_hash;
        cfg.network.seed_keys = vec![anchor_kp.pubkey_hex()];
        cfg.network.submit_pow_bits = 0;
        cfg.network.vote_pow_bits = 0;
        cfg.network.council_notice_secs = 0;

        let state = AppState::build(cfg).unwrap();
        assert!(
            state.db.current_genesis_baseline().is_some(),
            "GenesisStatsBaseline must be populated for real genesis DB"
        );
        assert!(state.db.has_segment("g-vis-1"));
        assert!(!state.db.has_segment("nonexistent-seg"));

        // Vouch anchor <-> bridge so vouched bridge submissions map to plain legacy IDs
        let mut events = Vec::new();
        for (signer, subj) in [
            (&anchor_kp, bridge_kp.pubkey_hex()),
            (&bridge_kp, anchor_kp.pubkey_hex()),
        ] {
            events.push(
                SignedEvent::build_and_sign(
                    signer,
                    EventOrigin::Native,
                    EventKind::TrustAttest,
                    serde_json::to_value(TrustAttestPayload {
                        subject_type: TrustSubjectType::Pubkey,
                        subject_id: subj,
                        action: TrustAction::Trust,
                        category: None,
                        service: None,
                        reason: "unit".into(),
                        expires_at: None,
                        subject_ids: Vec::new(),
                    })
                    .unwrap(),
                    now_ms.saturating_sub(5_000),
                    0,
                )
                .unwrap(),
            );
        }

        // Federated submissions: native (new video), vouched bridge (existing user u1), untrusted bridge
        let fed_native = SignedEvent::build_and_sign(
            &native_kp,
            EventOrigin::Native,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                video_id: "BV1newFed1".into(),
                cid: "9".into(),
                start_ms: 10_000,
                end_ms: 40_000,
                video_duration_ms: 120_000,
                category: "sponsor".into(),
                action_type: "skip".into(),
                description: "".into(),
                service: "Bilibili".into(),
                legacy_user_hash: None,
            })
            .unwrap(),
            now_ms.saturating_sub(4_000),
            0,
        )
        .unwrap();
        let fed_native_id = fed_native.event_id.clone();
        events.push(fed_native);

        events.push(
            SignedEvent::build_and_sign(
                &bridge_kp,
                EventOrigin::Bridge,
                EventKind::SegmentSubmit,
                serde_json::to_value(SegmentSubmitPayload {
                    video_id: "BV1vid0001".into(),
                    cid: "1".into(),
                    start_ms: 60_000,
                    end_ms: 80_000,
                    video_duration_ms: 300_000,
                    category: "interaction".into(),
                    action_type: "skip".into(),
                    description: "".into(),
                    service: "Bilibili".into(),
                    legacy_user_hash: Some(u1.clone()),
                })
                .unwrap(),
                now_ms.saturating_sub(3_500),
                0,
            )
            .unwrap(),
        );

        events.push(
            SignedEvent::build_and_sign(
                &untrusted_bridge_kp,
                EventOrigin::Bridge,
                EventKind::SegmentSubmit,
                serde_json::to_value(SegmentSubmitPayload {
                    video_id: "BV1newFed2".into(),
                    cid: "10".into(),
                    start_ms: 5_000,
                    end_ms: 15_000,
                    video_duration_ms: 100_000,
                    category: "intro".into(),
                    action_type: "skip".into(),
                    description: "".into(),
                    service: "Bilibili".into(),
                    legacy_user_hash: Some(u99.clone()),
                })
                .unwrap(),
                now_ms.saturating_sub(3_000),
                0,
            )
            .unwrap(),
        );

        // Votes mutating genesis segments:
        // 1) Downvote g-borderline (-1 -> <= -2, becomes invisible)
        events.push(
            SignedEvent::build_and_sign(
                &anchor_kp,
                EventOrigin::Native,
                EventKind::SegmentVote,
                serde_json::to_value(SegmentVotePayload {
                    target_uuid: "g-borderline".into(),
                    rev: 1,
                    vote_type: VoteType::Down,
                    category: None,
                    service: "Bilibili".into(),
                    legacy_user_hash: None,
                })
                .unwrap(),
                now_ms.saturating_sub(2_500),
                0,
            )
            .unwrap(),
        );
        // 2) Upvote g-downvoted (-2 -> >= 0, resurrects into visible!)
        events.push(
            SignedEvent::build_and_sign(
                &anchor_kp,
                EventOrigin::Native,
                EventKind::SegmentVote,
                serde_json::to_value(SegmentVotePayload {
                    target_uuid: "g-downvoted".into(),
                    rev: 1,
                    vote_type: VoteType::Up,
                    category: None,
                    service: "Bilibili".into(),
                    legacy_user_hash: None,
                })
                .unwrap(),
                now_ms.saturating_sub(2_400),
                0,
            )
            .unwrap(),
        );
        // 3) Re-categorize g-vis-1 (sponsor -> intro)
        events.push(
            SignedEvent::build_and_sign(
                &anchor_kp,
                EventOrigin::Native,
                EventKind::SegmentVote,
                serde_json::to_value(SegmentVotePayload {
                    target_uuid: "g-vis-1".into(),
                    rev: 1,
                    vote_type: VoteType::Category,
                    category: Some("intro".into()),
                    service: "Bilibili".into(),
                    legacy_user_hash: None,
                })
                .unwrap(),
                now_ms.saturating_sub(2_300),
                0,
            )
            .unwrap(),
        );

        // Trust mutations on genesis rows:
        // 4) Hide sole visible segment of BV1vid0003 (visible_videos drops by 1)
        events.push(
            SignedEvent::build_and_sign(
                &anchor_kp,
                EventOrigin::Native,
                EventKind::TrustAttest,
                serde_json::to_value(TrustAttestPayload {
                    subject_type: TrustSubjectType::Segment,
                    subject_id: "g-sole-vid3".into(),
                    action: TrustAction::Hide,
                    category: None,
                    service: None,
                    reason: "hide test".into(),
                    expires_at: None,
                    subject_ids: Vec::new(),
                })
                .unwrap(),
                now_ms.saturating_sub(2_200),
                0,
            )
            .unwrap(),
        );
        // 5) Hide then revoke g-hide-revoke (net no-op: tests -g + v == 0 cancellation)
        events.push(
            SignedEvent::build_and_sign(
                &anchor_kp,
                EventOrigin::Native,
                EventKind::TrustAttest,
                serde_json::to_value(TrustAttestPayload {
                    subject_type: TrustSubjectType::Segment,
                    subject_id: "g-hide-revoke".into(),
                    action: TrustAction::Hide,
                    category: None,
                    service: None,
                    reason: "temp hide".into(),
                    expires_at: None,
                    subject_ids: Vec::new(),
                })
                .unwrap(),
                now_ms.saturating_sub(2_100),
                0,
            )
            .unwrap(),
        );
        events.push(
            SignedEvent::build_and_sign(
                &anchor_kp,
                EventOrigin::Native,
                EventKind::TrustAttest,
                serde_json::to_value(TrustAttestPayload {
                    subject_type: TrustSubjectType::Segment,
                    subject_id: "g-hide-revoke".into(),
                    action: TrustAction::Revoke,
                    category: None,
                    service: None,
                    reason: "unhide".into(),
                    expires_at: None,
                    subject_ids: Vec::new(),
                })
                .unwrap(),
                now_ms.saturating_sub(2_000),
                0,
            )
            .unwrap(),
        );
        // 6) Ban legacy user u3 (removes u3 from contributors & leaderboard)
        events.push(
            SignedEvent::build_and_sign(
                &anchor_kp,
                EventOrigin::Native,
                EventKind::TrustAttest,
                serde_json::to_value(TrustAttestPayload {
                    subject_type: TrustSubjectType::LegacyUser,
                    subject_id: u3.clone(),
                    action: TrustAction::Ban,
                    category: None,
                    service: None,
                    reason: "ban u3".into(),
                    expires_at: None,
                    subject_ids: Vec::new(),
                })
                .unwrap(),
                now_ms.saturating_sub(1_900),
                0,
            )
            .unwrap(),
        );

        let ingest = state
            .verify_and_ingest_batch(events, IngestSource::Local)
            .await
            .unwrap();
        assert_eq!(ingest.rejected, 0, "errors: {:?}", ingest.errors);
        assert!(state.db.has_segment(&fed_native_id));

        // Merge daily stats rollup covering untouched genesis, hidden genesis, and federated segment
        let rollup = SignedStatsRollup::build_and_sign(
            &anchor_kp,
            today.clone(),
            1,
            now_ms.saturating_sub(1_000),
            vec![
                DailySkipEntry {
                    segment_id: "g-vis-1".into(),
                    skips: 15,
                },
                DailySkipEntry {
                    segment_id: "g-sole-vid3".into(), // hidden -> must be ignored!
                    skips: 99,
                },
                DailySkipEntry {
                    segment_id: fed_native_id.clone(),
                    skips: 25,
                },
            ],
            0,
        )
        .unwrap();
        let rm = state.verify_and_merge_rollups(vec![rollup]).await.unwrap();
        assert_eq!(rm.accepted, 1);

        let policy = state.stats_policy();
        let baseline = state.db.current_genesis_baseline().unwrap();
        let (_, _, root_xor) = state.db.reconcile_index.read().unwrap().summary();

        state
            .db
            .reader
            .with_conn(move |conn| {
                let b_net = repo::query_network_breakdown_with_baseline(conn, Some(&baseline))?;
                let f_net = repo::query_network_breakdown_with_baseline(conn, None)?;
                assert_eq!(
                    serde_json::to_value(&b_net)?,
                    serde_json::to_value(&f_net)?,
                    "network_breakdown mismatch"
                );

                let b_tot = query_total_stats_with_baseline(conn, &policy, Some(&baseline))?;
                let f_tot = query_total_stats_with_baseline(conn, &policy, None)?;
                assert_eq!(
                    serde_json::to_value(&b_tot)?,
                    serde_json::to_value(&f_tot)?,
                    "total_stats mismatch"
                );

                let started = collection_started_date(conn, &policy, now_ms)?;
                let b_ov = query_bsb_overview_with_baseline(
                    conn,
                    &policy,
                    true,
                    &started,
                    now_ms,
                    14,
                    root_xor.clone(),
                    Some(&baseline),
                )?;
                let f_ov = query_bsb_overview_with_baseline(
                    conn,
                    &policy,
                    true,
                    &started,
                    now_ms,
                    14,
                    root_xor,
                    None,
                )?;
                assert_eq!(
                    serde_json::to_value(&b_ov)?,
                    serde_json::to_value(&f_ov)?,
                    "overview mismatch"
                );

                for sort in [
                    LeaderboardSort::Submissions,
                    LeaderboardSort::Saved,
                    LeaderboardSort::Skips,
                ] {
                    for page in [1, 2] {
                        let b_lb = query_bsb_leaderboard_with_baseline(
                            conn,
                            &policy,
                            sort,
                            LeaderboardFilter::All,
                            page,
                            2,
                            now_ms,
                            Some(&baseline),
                        )?;
                        let f_lb = query_bsb_leaderboard_with_baseline(
                            conn,
                            &policy,
                            sort,
                            LeaderboardFilter::All,
                            page,
                            2,
                            now_ms,
                            None,
                        )?;
                        assert_eq!(
                            serde_json::to_value(&b_lb)?,
                            serde_json::to_value(&f_lb)?,
                            "leaderboard mismatch sort={sort:?} page={page}"
                        );
                    }
                }

                let b_cs = query_bsb_community_stats_with_baseline(
                    conn,
                    &policy,
                    true,
                    &started,
                    now_ms,
                    Some(&baseline),
                )?;
                let f_cs = query_bsb_community_stats_with_baseline(
                    conn,
                    &policy,
                    true,
                    &started,
                    now_ms,
                    None,
                )?;
                assert_eq!(
                    serde_json::to_value(&b_cs)?,
                    serde_json::to_value(&f_cs)?,
                    "community_stats mismatch"
                );

                Ok(())
            })
            .await
            .unwrap();

        drop(state);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn dual_site_persisted_baseline_matches_full_scan_and_hot_cache() {
        let now_ms = now_unix_ms();
        let today = unix_ms_to_cst_date(now_ms);
        let two_days_ago_ms = now_ms.saturating_sub(2 * 86_400_000);

        let tmp = std::env::temp_dir().join(format!(
            "bsb-mesh-dual-baseline-{}-{}",
            std::process::id(),
            now_ms
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let db_path = tmp.join("node.db");
        let bili_zip = tmp.join("bili.zip");
        let yt_dir = tmp.join("yt_csv");
        std::fs::create_dir_all(&yt_dir).unwrap();

        let u_b1 = "a".repeat(64);
        let u_shared = "b".repeat(64);
        let u_y1 = "c".repeat(64);

        let bili_csv = format!(
            "videoID,cid,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,reputation,shadowHidden,hashedVideoID,description\n\
             BV1Dual00001,10,10,30,2,0,bili-g-1,{u_b1},{two_days_ago_ms},11,sponsor,skip,YouTube,200,0,0,0,,\n\
             BV1Dual00002,20,5,15,1,0,bili-g-2,{u_shared},{two_days_ago_ms},4,intro,skip,YouTube,120,0,0,0,,\n\
             BV1Dual00002,20,25,35,-3,0,bili-g-down,{u_b1},{two_days_ago_ms},2,outro,skip,YouTube,120,0,0,0,,\n"
        );
        write_test_zip(
            &bili_zip,
            &[
                ("sponsorTimes.csv", bili_csv),
                (
                    "userNames.csv",
                    format!("userID,userName\n{u_b1},BiliAlice\n{u_shared},SharedBili\n"),
                ),
            ],
        );

        std::fs::write(
            yt_dir.join("sponsorTimes.csv"),
            format!(
                "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,reputation,shadowHidden,hashedVideoID,description\n\
                 dQw4w9WgXcQ,10,25,3,0,yt-g-1,{u_y1},{two_days_ago_ms},20,hook,skip,YouTube,213,0,0,0,,\n\
                 9bZkp7q19f0,30,60,1,0,yt-g-2,{u_shared},{two_days_ago_ms},9,sponsor,skip,YouTube,252,0,0,0,,\n\
                 9bZkp7q19f0,70,80,1,0,yt-g-hid,{u_y1},{two_days_ago_ms},5,outro,skip,YouTube,252,1,0,0,,\n"
            ),
        )
        .unwrap();
        std::fs::write(
            yt_dir.join("userNames.csv"),
            format!("userID,userName\n{u_y1},YtBob\n{u_shared},SharedYT\n"),
        )
        .unwrap();

        let rep_b = genesis::import_database_zip_for_service(&db_path, &bili_zip, None, "Bilibili")
            .unwrap();
        let rep_y = genesis::import_database_zip_for_service(&db_path, &yt_dir, None, "YouTube")
            .unwrap();
        assert_eq!(rep_b.segments_imported, 3);
        assert_eq!(rep_y.segments_imported, 3);

        let anchor_kp = NodeKeyPair::generate();
        let bridge_kp = NodeKeyPair::generate();
        let node_key_path = tmp.join("node.key");
        let bridge_key_path = tmp.join("bridge.key");
        anchor_kp.save_to_file(&node_key_path).unwrap();
        bridge_kp.save_to_file(&bridge_key_path).unwrap();

        let mut cfg = Config::default();
        cfg.node.db_path = db_path.clone();
        cfg.node.node_key_path = node_key_path;
        cfg.node.bridge_key_path = bridge_key_path;
        cfg.node.read_pool_size = 2;
        cfg.federation.enabled = false;
        cfg.network.genesis_hash = String::new();
        cfg.network
            .genesis_hashes
            .insert("Bilibili".into(), rep_b.genesis_hash.clone());
        cfg.network
            .genesis_hashes
            .insert("YouTube".into(), rep_y.genesis_hash.clone());
        cfg.network.seed_keys = vec![anchor_kp.pubkey_hex()];
        cfg.network.submit_pow_bits = 0;
        cfg.network.vote_pow_bits = 0;
        cfg.network.council_notice_secs = 0;

        let state = AppState::build(cfg).unwrap();
        let baseline = state
            .db
            .current_genesis_baseline()
            .expect("persisted dual-site GenesisStatsBaseline must load in O(1)");
        assert_eq!(baseline.scope_for(Some("Bilibili")).unwrap().all_segments, 3);
        assert_eq!(baseline.scope_for(Some("YouTube")).unwrap().all_segments, 3);
        assert_eq!(baseline.scope_for(None).unwrap().all_segments, 6);

        // Mutate both sites: federated submit on YouTube, hide one Bilibili genesis segment, merge rollups.
        let yt_submit = SignedEvent::build_and_sign(
            &anchor_kp,
            EventOrigin::Native,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                video_id: "jNQXAC9IVRw".into(),
                cid: String::new(),
                start_ms: 1_000,
                end_ms: 6_000,
                video_duration_ms: 19_000,
                category: "sponsor".into(),
                action_type: "skip".into(),
                description: String::new(),
                service: "YouTube".into(),
                legacy_user_hash: None,
            })
            .unwrap(),
            now_ms.saturating_sub(2_000),
            0,
        )
        .unwrap();
        let hide_bili = SignedEvent::build_and_sign(
            &anchor_kp,
            EventOrigin::Native,
            EventKind::TrustAttest,
            serde_json::to_value(TrustAttestPayload {
                subject_type: TrustSubjectType::Segment,
                subject_id: "bili-g-2".into(),
                action: TrustAction::Hide,
                category: None,
                service: None,
                reason: "hide".into(),
                expires_at: None,
                subject_ids: Vec::new(),
            })
            .unwrap(),
            now_ms.saturating_sub(1_500),
            0,
        )
        .unwrap();
        let ingest = state
            .verify_and_ingest_batch(vec![yt_submit.clone(), hide_bili], IngestSource::Local)
            .await
            .unwrap();
        assert_eq!(ingest.accepted, 2);

        let r_bili = SignedStatsRollup::build_and_sign_for_service(
            &anchor_kp,
            "Bilibili".into(),
            today.clone(),
            1,
            now_ms.saturating_sub(1_000),
            vec![DailySkipEntry {
                segment_id: "bili-g-1".into(),
                skips: 7,
            }],
            0,
        )
        .unwrap();
        let r_yt = SignedStatsRollup::build_and_sign_for_service(
            &anchor_kp,
            "YouTube".into(),
            today.clone(),
            1,
            now_ms.saturating_sub(900),
            vec![DailySkipEntry {
                segment_id: yt_submit.event_id.clone(),
                skips: 13,
            }],
            0,
        )
        .unwrap();
        assert_eq!(
            state
                .verify_and_merge_rollups(vec![r_bili, r_yt])
                .await
                .unwrap()
                .accepted,
            2
        );

        // Verify hot-cache SegmentIdSet mode matches PK index lookups & caches misses/hits cleanly.
        {
            *state.db.known_segment_ids.write().unwrap() = SegmentIdSet::new_hot_cache();
        }
        assert!(!state.db.known_segment_ids.read().unwrap().is_complete());
        assert!(state.db.has_segment("bili-g-1"));
        assert!(state.db.has_segment("yt-g-1"));
        assert!(state.db.has_segment(&yt_submit.event_id));
        assert!(!state.db.has_segment("definitely-not-a-segment"));
        assert_eq!(
            state
                .db
                .known_segment_ids
                .read()
                .unwrap()
                .lookup_cached("yt-g-1"),
            Some(true)
        );
        assert_eq!(
            state
                .db
                .known_segment_ids
                .read()
                .unwrap()
                .lookup_cached("definitely-not-a-segment"),
            Some(false)
        );

        let policy = state.stats_policy();
        let (_, _, root_xor) = state.db.reconcile_index.read().unwrap().summary();

        state
            .db
            .reader
            .with_conn(move |conn| {
                let b_net = repo::query_network_breakdown_with_baseline(conn, Some(&baseline))?;
                let f_net = repo::query_network_breakdown_with_baseline(conn, None)?;
                assert_eq!(serde_json::to_value(&b_net)?, serde_json::to_value(&f_net)?);

                let started = collection_started_date(conn, &policy, now_ms)?;
                for svc_filter in [None, Some("Bilibili"), Some("YouTube")] {
                    let b_tot =
                        query_total_stats_for_service(conn, &policy, Some(&baseline), svc_filter)?;
                    let f_tot = query_total_stats_for_service(conn, &policy, None, svc_filter)?;
                    assert_eq!(
                        serde_json::to_value(&b_tot)?,
                        serde_json::to_value(&f_tot)?,
                        "total_stats mismatch for service={svc_filter:?}"
                    );

                    let b_ov = query_bsb_overview_for_service(
                        conn,
                        &policy,
                        true,
                        &started,
                        now_ms,
                        7,
                        root_xor.clone(),
                        Some(&baseline),
                        svc_filter,
                    )?;
                    let f_ov = query_bsb_overview_for_service(
                        conn,
                        &policy,
                        true,
                        &started,
                        now_ms,
                        7,
                        root_xor.clone(),
                        None,
                        svc_filter,
                    )?;
                    assert_eq!(
                        serde_json::to_value(&b_ov)?,
                        serde_json::to_value(&f_ov)?,
                        "overview mismatch for service={svc_filter:?}"
                    );

                    for sort in [
                        LeaderboardSort::Submissions,
                        LeaderboardSort::Saved,
                        LeaderboardSort::Skips,
                    ] {
                        for filter in [
                            LeaderboardFilter::All,
                            LeaderboardFilter::Users,
                            LeaderboardFilter::Nodes,
                        ] {
                            for page in [1, 2] {
                                let b_lb = query_bsb_leaderboard_for_service(
                                    conn,
                                    &policy,
                                    sort,
                                    filter,
                                    page,
                                    2,
                                    now_ms,
                                    Some(&baseline),
                                    svc_filter,
                                )?;
                                let f_lb = query_bsb_leaderboard_for_service(
                                    conn,
                                    &policy,
                                    sort,
                                    filter,
                                    page,
                                    2,
                                    now_ms,
                                    None,
                                    svc_filter,
                                )?;
                                assert_eq!(
                                    serde_json::to_value(&b_lb)?,
                                    serde_json::to_value(&f_lb)?,
                                    "leaderboard mismatch svc={svc_filter:?} sort={sort:?} filter={filter:?} page={page}"
                                );
                            }
                        }
                    }
                    let b_cs = query_bsb_community_stats_for_service(
                        conn,
                        &policy,
                        true,
                        &started,
                        now_ms,
                        Some(&baseline),
                        svc_filter,
                        TODAY_BOARD_MAX,
                    )?;
                    let f_cs = query_bsb_community_stats_for_service(
                        conn,
                        &policy,
                        true,
                        &started,
                        now_ms,
                        None,
                        svc_filter,
                        TODAY_BOARD_MAX,
                    )?;
                    assert_eq!(
                        serde_json::to_value(&b_cs)?,
                        serde_json::to_value(&f_cs)?,
                        "community_stats mismatch for service={svc_filter:?}"
                    );
                    // A client that does not ask gets the first five of each board, the rest unchanged.
                    let short = query_bsb_community_stats_for_service(
                        conn,
                        &policy,
                        true,
                        &started,
                        now_ms,
                        None,
                        svc_filter,
                        TODAY_BOARD_DEFAULT,
                    )?;
                    let first = |v: serde_json::Value| -> serde_json::Value {
                        serde_json::Value::Array(
                            v.as_array().unwrap().iter().take(TODAY_BOARD_DEFAULT).cloned().collect(),
                        )
                    };
                    let (long, short) = (serde_json::to_value(&f_cs)?, serde_json::to_value(&short)?);
                    for board in ["topSaved", "topSubmissions"] {
                        assert_eq!(short[board], first(long[board].clone()), "{board} svc={svc_filter:?}");
                    }
                    for same in ["totals", "topSegments", "today"] {
                        assert_eq!(short[same], long[same], "{same} svc={svc_filter:?}");
                    }
                }
                // Regression guard: ensure the today-submissions query plan uses `idx_seg_submitted`
                // rather than scanning `idx_seg_service_vis`.
                let plan_details: Vec<String> = conn
                    .prepare(
                        "EXPLAIN QUERY PLAN
                         SELECT video_id, author, contributor_id, service
                         FROM segments_view
                         WHERE hidden = 0 AND votes > -2
                           AND time_submitted_ms >= ?1 AND time_submitted_ms < ?2",
                    )?
                    .query_map([0i64, i64::MAX], |r| r.get::<_, String>(3))?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                assert!(
                    plan_details.iter().any(|d| d.contains("idx_seg_submitted")),
                    "expected idx_seg_submitted in EXPLAIN QUERY PLAN, got {plan_details:?}"
                );
                Ok(())
            })
            .await
            .unwrap();

        drop(state);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
