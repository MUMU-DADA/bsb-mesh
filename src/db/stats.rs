use crate::network::{ROLLUP_MAX_SKIPS_PER_NODE_DAY, ROLLUP_MAX_SKIPS_PER_SEGMENT};
use crate::protocol::{
    cst_date_bounds_ms, last_n_cst_dates, unix_ms_to_cst_date, unix_ms_to_rfc3339_utc,
    SignedStatsRollup,
};
use crate::trust::TrustSnapshot;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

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
    pub trust: TrustSnapshot,
    pub max_seg_skips: u64,
    pub max_node_daily_skips: u64,
    /// First day covered by `stats_root_hash`. Reports of every day count and are synced, so this
    /// is the beginning of time: the root hash covers exactly what the totals are computed from.
    pub active_since_date: String,
}

impl StatsPolicyFilter {
    pub fn new(self_pubkey: String, trust: TrustSnapshot) -> Self {
        let active_since_date = EARLIEST_STAT_DATE.to_string();
        Self {
            self_pubkey,
            trust,
            max_seg_skips: ROLLUP_MAX_SKIPS_PER_SEGMENT,
            max_node_daily_skips: ROLLUP_MAX_SKIPS_PER_NODE_DAY,
            active_since_date,
        }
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
pub fn collection_started_date(
    conn: &Connection,
    policy: &StatsPolicyFilter,
    now_ms: u64,
) -> Result<String> {
    let mut stmt =
        conn.prepare("SELECT node_pubkey, MIN(stat_date) FROM stats_rollups GROUP BY node_pubkey")?;
    let mut rows = stmt.query([])?;
    let mut earliest: Option<String> = None;
    while let Some(r) = rows.next()? {
        let node: String = r.get(0)?;
        let Some(day) = r.get::<_, Option<String>>(1)? else {
            continue;
        };
        if !policy.is_node_eligible(&node) {
            continue;
        }
        if earliest.as_deref().map(|e| day.as_str() < e).unwrap_or(true) {
            earliest = Some(day);
        }
    }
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

#[derive(Debug, Clone, Serialize)]
pub struct BsbLeaderboardRow {
    pub rank: usize,
    #[serde(rename = "publicUserID")]
    pub public_user_id: String,
    #[serde(rename = "userName")]
    pub user_name: String,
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
    pub rows: Vec<BsbLeaderboardRow>,
    pub pagination: BsbLeaderboardPagination,
    pub federation: BsbStatsFederationMeta,
}

#[derive(Debug, Clone, Serialize)]
pub struct BsbCommunityTotals {
    pub skips: u64,
    #[serde(rename = "savedMs")]
    pub saved_ms: u64,
    pub contributors: u64,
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
    #[serde(rename = "todaySubmissions")]
    pub today_submissions: u64,
    pub lifetime: BsbContributionLifetime,
    #[serde(rename = "recentSubmissions")]
    pub recent_submissions: Vec<BsbRecentSubmission>,
}

/// Deterministic duration contributing to `savedMs` (only `action_type == "skip"` saves watch time).
#[inline]
fn skip_duration_ms(action_type: &str, start_ms: i64, end_ms: i64) -> u64 {
    if action_type == "skip" && end_ms > start_ms {
        (end_ms - start_ms).min(MAX_VALID_SEG_DURATION_MS) as u64
    } else {
        0
    }
}

#[inline]
fn effective_contributor_id(contributor_id: String, author: String) -> String {
    if !contributor_id.is_empty() {
        contributor_id
    } else if let Some(stripped) = author.strip_prefix("genesis:") {
        stripped.to_string()
    } else {
        author
    }
}

fn load_user_names_map(conn: &Connection) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();
    let mut stmt = conn.prepare("SELECT public_user_id, user_name FROM user_names")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        map.insert(r.get::<_, String>(0)?, r.get::<_, String>(1)?);
    }
    Ok(map)
}

fn display_name(user_names: &HashMap<String, String>, public_user_id: &str) -> String {
    user_names
        .get(public_user_id)
        .cloned()
        .unwrap_or_else(|| public_user_id.to_string())
}

/// Deterministic `stats_root_hash` over all policy-eligible rollups inside the active sync window
/// (`stat_date >= policy.active_since_date`), plus the reporting nodes and rollup count.
/// Reads only the small `stats_rollups` table, so it is cheap enough for every sync request.
fn scan_stats_root(
    conn: &Connection,
    policy: &StatsPolicyFilter,
) -> Result<(String, HashSet<String>, usize)> {
    let mut hasher = Sha256::new();
    let mut nodes: HashSet<String> = HashSet::new();
    let mut total_rollups = 0usize;
    let mut stmt = conn.prepare(
        "SELECT stat_date, node_pubkey, rev, rollup_hash
         FROM stats_rollups
         WHERE stat_date >= ?1
         ORDER BY stat_date ASC, node_pubkey ASC",
    )?;
    let mut rows = stmt.query([&policy.active_since_date])?;
    while let Some(r) = rows.next()? {
        let stat_date: String = r.get(0)?;
        let node_pk: String = r.get(1)?;
        let rev: i64 = r.get(2)?;
        let rhash: String = r.get(3)?;
        if !policy.is_node_eligible(&node_pk) {
            continue;
        }
        nodes.insert(node_pk.clone());
        total_rollups += 1;
        hasher.update(stat_date.as_bytes());
        hasher.update(b"|");
        hasher.update(node_pk.as_bytes());
        hasher.update(b"|");
        hasher.update(rev.to_le_bytes());
        hasher.update(b"|");
        hasher.update(rhash.as_bytes());
        hasher.update(b"\n");
    }
    Ok((hex::encode(hasher.finalize()), nodes, total_rollups))
}

pub fn query_stats_root_hash(conn: &Connection, policy: &StatsPolicyFilter) -> Result<String> {
    Ok(scan_stats_root(conn, policy)?.0)
}

/// Root hash plus local/federated skip totals (telemetry; scans the skip counters).
pub fn query_stats_rollup_summary(
    conn: &Connection,
    policy: &StatsPolicyFilter,
) -> Result<StatsRollupSummary> {
    let (stats_root_hash, mut nodes, total_rollups) = scan_stats_root(conn, policy)?;

    let mut local_skips = 0u64;
    let mut federated_skips = 0u64;
    let mut per_node_day: HashMap<(String, String), u64> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT d.stat_date, d.node_pubkey, d.segment_id, d.skip_count
             FROM daily_skip_counters d
             INNER JOIN segments_view s ON s.segment_id = d.segment_id
             WHERE s.hidden = 0 AND s.votes > -2
             ORDER BY d.stat_date ASC, d.node_pubkey ASC, d.segment_id ASC",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let stat_date: String = r.get(0)?;
            let node_pk: String = r.get(1)?;
            if !policy.is_node_eligible(&node_pk) {
                continue;
            }
            let cnt = apply_daily_budgets(
                policy,
                &stat_date,
                &node_pk,
                r.get::<_, i64>(3)?.max(0) as u64,
                &mut per_node_day,
            );
            if cnt == 0 {
                continue;
            }
            if node_pk == policy.self_pubkey {
                local_skips = local_skips.saturating_add(cnt);
            } else {
                federated_skips = federated_skips.saturating_add(cnt);
            }
            nodes.insert(node_pk);
        }
    }

    Ok(StatsRollupSummary {
        reporting_nodes: nodes.len(),
        total_rollups,
        local_skips,
        federated_skips,
        stats_root_hash,
    })
}

/// Apply the per-entry and per-node-per-day caps (in the caller's deterministic row order).
fn apply_daily_budgets(
    policy: &StatsPolicyFilter,
    stat_date: &str,
    node_pk: &str,
    raw_skips: u64,
    per_node_day: &mut HashMap<(String, String), u64>,
) -> u64 {
    let mut cnt = policy.clamp_skips(node_pk, raw_skips);
    if cnt == 0 {
        return 0;
    }
    let used = per_node_day
        .entry((stat_date.to_string(), node_pk.to_string()))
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
pub fn query_eligible_rollups_page(
    conn: &Connection,
    since_date: &str,
    since_seq: u64,
    policy: &StatsPolicyFilter,
    limit: usize,
) -> Result<RollupPage> {
    let stats_root_hash = query_stats_root_hash(conn, policy)?;
    let latest_seq: i64 =
        conn.query_row("SELECT COALESCE(MAX(recv_seq), 0) FROM stats_rollups", [], |r| r.get(0))?;
    let limit = limit.clamp(1, 500);
    let mut rollups = Vec::new();
    let mut seen_authors: HashSet<String> = HashSet::new();
    let mut last_seq = since_seq;
    let mut bytes = 0usize;
    let mut has_more = false;
    let mut key_stmt = conn.prepare("SELECT pubkey FROM keys WHERE key_id = ?1")?;
    let mut stmt = conn.prepare(
        "SELECT recv_seq, node_pubkey, raw_json
         FROM stats_rollups
         WHERE recv_seq > ?1 AND stat_date >= ?2
         ORDER BY recv_seq ASC",
    )?;
    let mut rows = stmt.query(rusqlite::params![since_seq as i64, since_date])?;
    while let Some(r) = rows.next()? {
        if rollups.len() >= limit || (!rollups.is_empty() && bytes >= ROLLUP_PAGE_BYTE_BUDGET) {
            has_more = true;
            break;
        }
        last_seq = r.get::<_, i64>(0)?.max(0) as u64;
        let node_pk: String = r.get(1)?;
        if !policy.is_node_eligible(&node_pk) {
            continue;
        }
        let raw: String = r.get(2)?;
        if let Ok(mut rollup) = serde_json::from_str::<SignedStatsRollup>(&raw) {
            // Never hand out a rollup in a format the receiver cannot verify.
            if rollup.v != crate::protocol::ROLLUP_FORMAT_VERSION {
                continue;
            }
            // Self-contained page (`docs/SIGNATURES.md` §4): attach `pubkey` on the first rollup
            // of each distinct author in the page, and omit it on subsequent rollups of that author.
            if seen_authors.insert(node_pk.clone()) {
                if rollup.pubkey.as_deref().map(str::is_empty).unwrap_or(true) {
                    if let Some(pk_blob) = key_stmt
                        .query_row([&node_pk], |kr| kr.get::<_, Vec<u8>>(0))
                        .optional()?
                    {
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
    }
    Ok(RollupPage {
        stats_root_hash,
        rollups,
        last_seq,
        latest_seq: latest_seq.max(0) as u64,
        has_more,
    })
}

/// Aggregate eligible federated daily skips grouped by `segment_id` -> total_skips
/// (enforcing deterministic per-entry, per-node-day, and global-untrusted-day budgets).
fn load_eligible_skips_by_segment(
    conn: &Connection,
    policy: &StatsPolicyFilter,
) -> Result<HashMap<String, u64>> {
    let mut by_seg: HashMap<String, u64> = HashMap::new();
    let mut per_node_day: HashMap<(String, String), u64> = HashMap::new();
    let mut stmt = conn.prepare(
        "SELECT stat_date, node_pubkey, segment_id, skip_count
         FROM daily_skip_counters
         WHERE skip_count > 0
         ORDER BY stat_date ASC, node_pubkey ASC, segment_id ASC",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let stat_date: String = r.get(0)?;
        let node_pk: String = r.get(1)?;
        if !policy.is_node_eligible(&node_pk) {
            continue;
        }
        let seg_id: String = r.get(2)?;
        let cnt = apply_daily_budgets(
            policy,
            &stat_date,
            &node_pk,
            r.get::<_, i64>(3)?.max(0) as u64,
            &mut per_node_day,
        );
        if cnt > 0 {
            let e = by_seg.entry(seg_id).or_insert(0);
            *e = e.saturating_add(cnt);
        }
    }
    Ok(by_seg)
}

/// Aggregate real network-wide totals (used by `/api/getTotalStats` and `/api/status`).
pub fn query_total_stats_with_policy(
    conn: &Connection,
    policy: &StatsPolicyFilter,
) -> Result<TotalStatsSummary> {
    let daily_by_seg = load_eligible_skips_by_segment(conn, policy)?;
    let mut contributors: HashSet<String> = HashSet::new();
    let mut videos: HashSet<String> = HashSet::new();
    let mut segments = 0u64;
    let mut skips = 0u64;
    let mut saved_ms = 0u64;

    {
        let mut stmt = conn.prepare(
            "SELECT segment_id, video_id, author, contributor_id, action_type, start_ms, end_ms, views
             FROM segments_view
             WHERE hidden = 0 AND votes > -2",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let seg_id: String = r.get(0)?;
            let vid: String = r.get(1)?;
            let author: String = r.get(2)?;
            let cid: String = r.get(3)?;
            let act: String = r.get(4)?;
            let start_ms: i64 = r.get(5)?;
            let end_ms: i64 = r.get(6)?;
            let base_views = r.get::<_, i64>(7)?.max(0) as u64;

            let contrib = effective_contributor_id(cid, author);
            if !contrib.is_empty() {
                contributors.insert(contrib);
            }
            videos.insert(vid);
            segments += 1;

            let eff_skips = base_views.saturating_add(daily_by_seg.get(&seg_id).copied().unwrap_or(0));
            skips = skips.saturating_add(eff_skips);
            let dur = skip_duration_ms(&act, start_ms, end_ms);
            saved_ms = saved_ms.saturating_add(eff_skips.saturating_mul(dur));
        }
    }

    let total_events: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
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
pub fn query_bsb_overview(
    conn: &Connection,
    policy: &StatsPolicyFilter,
    collection_enabled: bool,
    collection_started_date: &str,
    now_ms: u64,
    days: usize,
    events_root_xor: String,
) -> Result<BsbOverviewResponse> {
    let days = days.clamp(1, 90);
    let dates = last_n_cst_dates(now_ms, days);
    let first_date = dates.first().cloned().unwrap_or_default();
    let window_start_ms = cst_date_bounds_ms(&first_date).map(|(s, _)| s).unwrap_or(0);

    let rollup_summary = query_stats_rollup_summary(conn, policy)?;
    let daily_by_seg = load_eligible_skips_by_segment(conn, policy)?;

    let mut contributors: HashSet<String> = HashSet::new();
    let mut videos: HashSet<String> = HashSet::new();
    let mut total_segments = 0u64;
    let mut total_skips = 0u64;
    let mut total_saved_ms = 0u64;
    let mut cat_counts: HashMap<String, u64> = HashMap::new();
    let mut daily_submissions: HashMap<String, u64> = HashMap::new();
    let mut seg_dur_map: HashMap<String, u64> = HashMap::new();

    {
        let mut stmt = conn.prepare(
            "SELECT segment_id, video_id, author, contributor_id, category, action_type,
                    start_ms, end_ms, views, time_submitted_ms
             FROM segments_view
             WHERE hidden = 0 AND votes > -2",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let seg_id: String = r.get(0)?;
            let vid: String = r.get(1)?;
            let author: String = r.get(2)?;
            let cid: String = r.get(3)?;
            let cat: String = r.get(4)?;
            let act: String = r.get(5)?;
            let start_ms: i64 = r.get(6)?;
            let end_ms: i64 = r.get(7)?;
            let base_views = r.get::<_, i64>(8)?.max(0) as u64;
            let submitted_ms: i64 = r.get(9)?;

            let contrib = effective_contributor_id(cid, author);
            if !contrib.is_empty() {
                contributors.insert(contrib);
            }
            videos.insert(vid);
            total_segments += 1;
            *cat_counts.entry(cat).or_insert(0) += 1;

            let dur = skip_duration_ms(&act, start_ms, end_ms);
            let eff_skips = base_views.saturating_add(daily_by_seg.get(&seg_id).copied().unwrap_or(0));
            total_skips = total_skips.saturating_add(eff_skips);
            total_saved_ms = total_saved_ms.saturating_add(eff_skips.saturating_mul(dur));
            seg_dur_map.insert(seg_id, dur);

            if submitted_ms >= window_start_ms && submitted_ms > 0 {
                let d = unix_ms_to_cst_date(submitted_ms as u64);
                *daily_submissions.entry(d).or_insert(0) += 1;
            }
        }
    }

    // Aggregate daily skips & savedMs over the requested CST date window
    let mut daily_skips_saved: HashMap<String, (u64, u64)> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT stat_date, node_pubkey, segment_id, skip_count
             FROM daily_skip_counters
             WHERE stat_date >= ?1 AND skip_count > 0",
        )?;
        let mut rows = stmt.query([&first_date])?;
        while let Some(r) = rows.next()? {
            let d: String = r.get(0)?;
            let node_pk: String = r.get(1)?;
            if !policy.is_node_eligible(&node_pk) {
                continue;
            }
            let seg_id: String = r.get(2)?;
            let Some(&dur) = seg_dur_map.get(&seg_id) else {
                // Hidden, downvoted, or non-existent segment -> ignored!
                continue;
            };
            let cnt = policy.clamp_skips(&node_pk, r.get::<_, i64>(3)?.max(0) as u64);
            let entry = daily_skips_saved.entry(d).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(cnt);
            entry.1 = entry.1.saturating_add(cnt.saturating_mul(dur));
        }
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
        },
    })
}

/// Mainline-compatible `GET /api/leaderboard?sort={submissions|saved|skips}&page=&limit=` (backs `/stats/`).
pub fn query_bsb_leaderboard(
    conn: &Connection,
    policy: &StatsPolicyFilter,
    sort: LeaderboardSort,
    page: usize,
    limit: usize,
    now_ms: u64,
) -> Result<BsbLeaderboardResponse> {
    let page = page.max(1);
    let limit = limit.clamp(1, 50);

    let rollup_summary = query_stats_rollup_summary(conn, policy)?;
    let daily_by_seg = load_eligible_skips_by_segment(conn, policy)?;
    let user_names = load_user_names_map(conn)?;

    // contributor_id -> (submissions, skips, saved_ms)
    let mut agg: HashMap<String, (u64, u64, u64)> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT segment_id, author, contributor_id, action_type, start_ms, end_ms, views
             FROM segments_view
             WHERE hidden = 0 AND votes > -2",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let seg_id: String = r.get(0)?;
            let author: String = r.get(1)?;
            let cid: String = r.get(2)?;
            let act: String = r.get(3)?;
            let start_ms: i64 = r.get(4)?;
            let end_ms: i64 = r.get(5)?;
            let base_views = r.get::<_, i64>(6)?.max(0) as u64;

            let contrib = effective_contributor_id(cid, author);
            if contrib.is_empty() {
                continue;
            }
            let eff_skips = base_views.saturating_add(daily_by_seg.get(&seg_id).copied().unwrap_or(0));
            let dur = skip_duration_ms(&act, start_ms, end_ms);
            let saved = eff_skips.saturating_mul(dur);

            let e = agg.entry(contrib).or_insert((0, 0, 0));
            e.0 = e.0.saturating_add(1);
            e.1 = e.1.saturating_add(eff_skips);
            e.2 = e.2.saturating_add(saved);
        }
    }

    let mut list: Vec<(String, u64, u64, u64)> = agg
        .into_iter()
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
    let rows: Vec<BsbLeaderboardRow> = list
        .into_iter()
        .skip(offset)
        .take(limit)
        .enumerate()
        .map(|(idx, (uid, submissions, skips, saved_ms))| BsbLeaderboardRow {
            rank: offset + idx + 1,
            user_name: display_name(&user_names, &uid),
            public_user_id: uid,
            submissions,
            skips,
            saved_ms,
        })
        .collect();

    Ok(BsbLeaderboardResponse {
        api_version: 1,
        generated_at: unix_ms_to_rfc3339_utc(now_ms),
        sort: sort.as_str().to_string(),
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
        },
    })
}

/// Mainline-compatible `GET /api/communityStats` (backs today's community stats on `/stats/`).
pub fn query_bsb_community_stats(
    conn: &Connection,
    policy: &StatsPolicyFilter,
    collection_enabled: bool,
    collection_started_date: &str,
    now_ms: u64,
) -> Result<BsbCommunityStatsResponse> {
    let today = unix_ms_to_cst_date(now_ms);
    let (today_start_ms, today_end_ms) = cst_date_bounds_ms(&today).unwrap_or((0, i64::MAX));
    let rollup_summary = query_stats_rollup_summary(conn, policy)?;
    let user_names = load_user_names_map(conn)?;

    // 1. Aggregate today's eligible skips per segment_id
    let mut today_skips_by_seg: HashMap<String, u64> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT node_pubkey, segment_id, skip_count
             FROM daily_skip_counters
             WHERE stat_date = ?1 AND skip_count > 0",
        )?;
        let mut rows = stmt.query([&today])?;
        while let Some(r) = rows.next()? {
            let node_pk: String = r.get(0)?;
            if !policy.is_node_eligible(&node_pk) {
                continue;
            }
            let seg_id: String = r.get(1)?;
            let cnt = policy.clamp_skips(&node_pk, r.get::<_, i64>(2)?.max(0) as u64);
            if cnt > 0 {
                let e = today_skips_by_seg.entry(seg_id).or_insert(0);
                *e = e.saturating_add(cnt);
            }
        }
    }

    // 2. Join with visible segments_view for topSegments, topSaved, and today's totals
    let mut total_skips = 0u64;
    let mut total_saved_ms = 0u64;
    let mut today_contributors: HashSet<String> = HashSet::new();
    let mut top_segments: Vec<BsbCommunityTopSegment> = Vec::new();
    // contributor_id -> (skips, saved_ms)
    let mut today_saved_by_user: HashMap<String, (u64, u64)> = HashMap::new();

    if !today_skips_by_seg.is_empty() {
        let mut stmt = conn.prepare(
            "SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type, author, contributor_id
             FROM segments_view
             WHERE segment_id = ?1 AND hidden = 0 AND votes > -2",
        )?;
        for (seg_id, skips) in &today_skips_by_seg {
            let row_opt = stmt
                .query_row([seg_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                    ))
                })
                .ok();
            let Some((uuid, video_id, cid, start_ms, end_ms, category, act, author, contrib_raw)) =
                row_opt
            else {
                continue;
            };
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
    }

    top_segments.sort_by(|a, b| {
        b.skips
            .cmp(&a.skips)
            .then(b.saved_ms.cmp(&a.saved_ms))
            .then(a.uuid.cmp(&b.uuid))
    });
    top_segments.truncate(10);

    let mut top_saved: Vec<BsbCommunityTopSaved> = today_saved_by_user
        .into_iter()
        .map(|(uid, (skips, saved_ms))| BsbCommunityTopSaved {
            user_name: display_name(&user_names, &uid),
            public_user_id: uid,
            skips,
            saved_ms,
        })
        .collect();
    top_saved.sort_by(|a, b| {
        b.saved_ms
            .cmp(&a.saved_ms)
            .then(b.skips.cmp(&a.skips))
            .then(a.public_user_id.cmp(&b.public_user_id))
    });
    top_saved.truncate(5);

    // 3. Today's top submissions (by time_submitted_ms in Asia/Shanghai today bounds)
    let mut subs_by_user: HashMap<String, (u64, HashSet<String>)> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT video_id, author, contributor_id
             FROM segments_view
             WHERE hidden = 0 AND votes > -2
               AND time_submitted_ms >= ?1 AND time_submitted_ms < ?2",
        )?;
        let mut rows = stmt.query(rusqlite::params![today_start_ms, today_end_ms])?;
        while let Some(r) = rows.next()? {
            let vid: String = r.get(0)?;
            let author: String = r.get(1)?;
            let contrib_raw: String = r.get(2)?;
            let contrib = effective_contributor_id(contrib_raw, author);
            if contrib.is_empty() {
                continue;
            }
            today_contributors.insert(contrib.clone());
            let entry = subs_by_user
                .entry(contrib)
                .or_insert_with(|| (0, HashSet::new()));
            entry.0 += 1;
            entry.1.insert(vid);
        }
    }

    let mut top_submissions: Vec<BsbCommunityTopSubmission> = subs_by_user
        .into_iter()
        .map(|(uid, (submissions, vids))| BsbCommunityTopSubmission {
            user_name: display_name(&user_names, &uid),
            public_user_id: uid,
            submissions,
            videos: vids.len() as u64,
        })
        .collect();
    top_submissions.sort_by(|a, b| {
        b.submissions
            .cmp(&a.submissions)
            .then(b.videos.cmp(&a.videos))
            .then(a.public_user_id.cmp(&b.public_user_id))
    });
    top_submissions.truncate(5);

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
        },
        top_segments,
        top_saved,
        top_submissions,
        federation: BsbStatsFederationMeta {
            reporting_nodes: rollup_summary.reporting_nodes,
            trusted_nodes_only: true,
            stats_root_hash: rollup_summary.stats_root_hash,
            events_root_xor: None,
        },
    })
}

/// Query eligible federated skips strictly for ONE segment_id via `idx_daily_skips_seg`
/// (avoids full-table scans on single-user endpoints like `/api/contributionStats` & `/api/userInfo`).
fn query_eligible_skips_for_one_segment(
    conn: &Connection,
    policy: &StatsPolicyFilter,
    segment_id: &str,
) -> Result<u64> {
    let mut stmt = conn.prepare(
        "SELECT node_pubkey, skip_count
         FROM daily_skip_counters
         WHERE segment_id = ?1 AND skip_count > 0",
    )?;
    let mut total = 0u64;
    let mut rows = stmt.query([segment_id])?;
    while let Some(r) = rows.next()? {
        let node_pk: String = r.get(0)?;
        if !policy.is_node_eligible(&node_pk) {
            continue;
        }
        let cnt = policy.clamp_skips(&node_pk, r.get::<_, i64>(1)?.max(0) as u64);
        total = total.saturating_add(cnt);
    }
    Ok(total)
}

/// Mainline-compatible `GET /api/contributionStats?publicUserID=<id>`.
/// Uses indexed `UNION` + per-segment skip lookups so single-user queries stay O(user_segments).
///
/// `door_alias` is the ID this node's own bridge files the same user under while no anchor node
/// answers for the bridge (see `repo::bridge_namespaced_id`). The bridge checked that user's private ID
/// itself, so at its own door those submissions are shown as the user's; no other node does this
/// for them, and no network-wide table (segments, votes, leaderboards, totals) is affected.
pub fn query_bsb_contribution_stats(
    conn: &Connection,
    policy: &StatsPolicyFilter,
    public_user_id: &str,
    door_alias: &str,
    now_ms: u64,
) -> Result<BsbContributionStatsResponse> {
    let today = unix_ms_to_cst_date(now_ms);
    let (today_start_ms, today_end_ms) = cst_date_bounds_ms(&today).unwrap_or((0, i64::MAX));

    let legacy_prefixed = format!("genesis:{public_user_id}");
    let mut stmt = conn.prepare(
        "SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                votes, hidden, views, time_submitted_ms
         FROM (
             SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                    votes, hidden, views, time_submitted_ms
             FROM segments_view WHERE contributor_id = ?1
             UNION
             SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                    votes, hidden, views, time_submitted_ms
             FROM segments_view WHERE author = ?1
             UNION
             SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                    votes, hidden, views, time_submitted_ms
             FROM segments_view WHERE author = ?2
             UNION
             SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                    votes, hidden, views, time_submitted_ms
             FROM segments_view WHERE contributor_id = ?3
         )
         ORDER BY time_submitted_ms DESC, segment_id ASC",
    )?;

    let mut today_submissions = 0u64;
    let mut lifetime = BsbContributionLifetime {
        submissions: 0,
        skip_segments: 0,
        used_segments: 0,
        skips: 0,
        saved_ms: 0,
        positive_segments: 0,
    };
    let mut recent_submissions = Vec::new();

    let mut rows = stmt.query(rusqlite::params![public_user_id, legacy_prefixed, door_alias])?;
    while let Some(r) = rows.next()? {
        let uuid: String = r.get(0)?;
        let video_id: String = r.get(1)?;
        let cid: String = r.get(2)?;
        let start_ms: i64 = r.get(3)?;
        let end_ms: i64 = r.get(4)?;
        let category: String = r.get(5)?;
        let action_type: String = r.get(6)?;
        let votes: i64 = r.get(7)?;
        let hidden: i64 = r.get(8)?;
        let base_views = r.get::<_, i64>(9)?.max(0) as u64;
        let time_submitted: i64 = r.get(10)?;

        let visible = hidden == 0 && votes > -2;
        let fed_skips = query_eligible_skips_for_one_segment(conn, policy, &uuid)?;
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

        if recent_submissions.len() < 20 {
            let status = if hidden != 0 {
                "hidden"
            } else if votes <= -2 {
                "downvoted"
            } else {
                "visible"
            };
            recent_submissions.push(BsbRecentSubmission {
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
            });
        }
    }

    Ok(BsbContributionStatsResponse {
        api_version: 1,
        today_submissions,
        lifetime,
        recent_submissions,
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

pub fn is_genesis_vip(conn: &Connection, public_user_id: &str) -> Result<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM genesis_vip_users WHERE legacy_user_id = ?1 LIMIT 1",
            [public_user_id],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false))
}

/// Mainline-compatible user profile query backing `GET /api/userInfo` & `GET /api/getUsername`.
pub fn query_bsb_username(conn: &Connection, public_user_id: &str) -> Result<String> {
    let uname: Option<String> = conn
        .query_row(
            "SELECT user_name FROM user_names WHERE public_user_id = ?1",
            [public_user_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(uname.unwrap_or_else(|| public_user_id.to_string()))
}

/// Mainline-compatible `GET /api/userInfo`. For `door_alias` see `query_bsb_contribution_stats`.
pub fn query_bsb_user_info(
    conn: &Connection,
    policy: &StatsPolicyFilter,
    public_user_id: &str,
    door_alias: &str,
) -> Result<BsbUserInfoSummary> {
    let user_name = query_bsb_username(conn, public_user_id)?;
    let is_genesis_vip: bool = conn
        .query_row(
            "SELECT 1 FROM genesis_vip_users WHERE legacy_user_id = ?1 LIMIT 1",
            [public_user_id],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    let vip = is_genesis_vip || policy.trust.is_trusted(public_user_id);
    let banned = policy.trust.is_banned(public_user_id)
        || policy.trust.is_legacy_user_banned(public_user_id)
        || policy.trust.is_legacy_user_banned(door_alias);

    let legacy_prefixed = format!("genesis:{public_user_id}");
    let mut stmt = conn.prepare(
        "SELECT segment_id, start_ms, end_ms, action_type, votes, hidden, views, time_submitted_ms
         FROM (
             SELECT segment_id, start_ms, end_ms, action_type, votes, hidden, views, time_submitted_ms
             FROM segments_view WHERE contributor_id = ?1
             UNION
             SELECT segment_id, start_ms, end_ms, action_type, votes, hidden, views, time_submitted_ms
             FROM segments_view WHERE author = ?1
             UNION
             SELECT segment_id, start_ms, end_ms, action_type, votes, hidden, views, time_submitted_ms
             FROM segments_view WHERE author = ?2
             UNION
             SELECT segment_id, start_ms, end_ms, action_type, votes, hidden, views, time_submitted_ms
             FROM segments_view WHERE contributor_id = ?3
         )
         ORDER BY time_submitted_ms DESC, segment_id ASC",
    )?;

    let mut segment_count = 0u64;
    let mut ignored_segment_count = 0u64;
    let mut view_count = 0u64;
    let mut ignored_view_count = 0u64;
    let mut saved_ms = 0u64;
    let mut last_segment_id: Option<String> = None;

    let mut rows = stmt.query(rusqlite::params![public_user_id, legacy_prefixed, door_alias])?;
    while let Some(r) = rows.next()? {
        let seg_id: String = r.get(0)?;
        if last_segment_id.is_none() {
            last_segment_id = Some(seg_id.clone());
        }
        let start_ms: i64 = r.get(1)?;
        let end_ms: i64 = r.get(2)?;
        let action_type: String = r.get(3)?;
        let votes: i64 = r.get(4)?;
        let hidden: i64 = r.get(5)?;
        let base_views = r.get::<_, i64>(6)?.max(0) as u64;
        let fed_skips = query_eligible_skips_for_one_segment(conn, policy, &seg_id)?;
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
    }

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

/// Mainline-compatible `GET /api/lockCategories?videoID=<vid>` merging genesis locks + Web-of-Trust locks.
pub fn query_lock_categories(
    conn: &Connection,
    trust: &TrustSnapshot,
    video_id: &str,
    action_types: &[String],
) -> Result<(String, Vec<String>)> {
    let mut cats: HashSet<String> = HashSet::new();
    let mut best_reason = String::new();

    {
        let mut stmt = conn.prepare(
            "SELECT category, action_type, reason FROM genesis_lock_categories WHERE video_id = ?1",
        )?;
        let mut rows = stmt.query([video_id])?;
        while let Some(r) = rows.next()? {
            let cat: String = r.get(0)?;
            let act: String = r.get(1)?;
            let reason: String = r.get(2)?;
            if !action_types.is_empty() && !action_types.iter().any(|a| a == &act) {
                continue;
            }
            cats.insert(cat);
            if reason.len() > best_reason.len() {
                best_reason = reason;
            }
        }
    }

    for ((vid, cat), &locked) in &trust.locked_video_categories {
        if locked && vid == video_id {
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

/// Mainline-compatible `GET /api/lockCategories/{prefix}` merging indexed genesis locks +
/// anchor `trust.attest` video-category locks.
pub fn query_lock_categories_by_hash(
    conn: &Connection,
    trust: &TrustSnapshot,
    prefix: &str,
    action_types: &[String],
) -> Result<Vec<BsbLockCategoriesByHashItem>> {
    let p4 = &prefix[..4];
    let mut by_video: BTreeMap<String, (String, String, BTreeSet<String>)> = BTreeMap::new();

    {
        let mut stmt = conn.prepare(
            "SELECT l.video_id, h.hash_full, l.category, l.action_type, l.reason
             FROM lock_category_hashes h
             JOIN genesis_lock_categories l ON l.video_id = h.video_id
             WHERE h.hash_prefix4 = ?1",
        )?;
        let mut rows = stmt.query([p4])?;
        while let Some(r) = rows.next()? {
            let vid: String = r.get(0)?;
            let hash_full: String = r.get(1)?;
            if !hash_full.starts_with(prefix) {
                continue;
            }
            let cat: String = r.get(2)?;
            let act: String = r.get(3)?;
            let reason: String = r.get(4)?;
            if !action_types.is_empty() && !action_types.iter().any(|a| a == &act) {
                continue;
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
        }
    }

    for ((vid, cat), &locked) in &trust.locked_video_categories {
        if !locked {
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
pub fn query_bsb_segment_info(
    conn: &Connection,
    policy: &StatsPolicyFilter,
    uuids: &[String],
    own_bridge_pubkey: &str,
) -> Result<Vec<BsbSegmentInfoItem>> {
    let own_bridge_prefix = format!(
        "bridge:{}:",
        &own_bridge_pubkey[..own_bridge_pubkey.len().min(24)]
    );
    let mut stmt = conn.prepare(
        "SELECT v.segment_id, v.video_id, v.cid, v.hash_full, v.start_ms, v.end_ms,
                v.video_duration_ms, v.category, v.action_type, v.description, v.service,
                v.author, v.contributor_id, v.votes, v.locked, v.hidden, v.views,
                v.time_submitted_ms, COALESCE(g.base_hidden, 0), COALESCE(g.base_shadow_hidden, 0)
         FROM segments_view v
         LEFT JOIN genesis_segments g ON g.segment_id = v.segment_id
         WHERE v.segment_id = ?1",
    )?;

    let mut out = Vec::with_capacity(uuids.len());
    for uuid in uuids {
        let row = stmt
            .query_row([uuid], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?,
                    r.get::<_, i64>(13)?,
                    r.get::<_, i64>(14)?,
                    r.get::<_, i64>(15)?,
                    r.get::<_, i64>(16)?,
                    r.get::<_, i64>(17)?,
                    r.get::<_, i64>(18)?,
                    r.get::<_, i64>(19)?,
                ))
            })
            .optional()?;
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

/// Mainline-compatible `GET /api/userStats` returning overall saved time & segment count plus
/// optional per-category (`fetchCategoryStats`) and per-action-type (`fetchActionTypeStats`) maps.
pub fn query_bsb_user_stats(
    conn: &Connection,
    policy: &StatsPolicyFilter,
    public_user_id: &str,
    door_alias: &str,
    include_categories: bool,
    include_actions: bool,
) -> Result<serde_json::Value> {
    let user_name = query_bsb_username(conn, public_user_id)?;
    let legacy_prefixed = format!("genesis:{public_user_id}");
    let mut stmt = conn.prepare(
        "SELECT segment_id, start_ms, end_ms, category, action_type, votes, hidden, views
         FROM (
             SELECT segment_id, start_ms, end_ms, category, action_type, votes, hidden, views
             FROM segments_view WHERE contributor_id = ?1
             UNION
             SELECT segment_id, start_ms, end_ms, category, action_type, votes, hidden, views
             FROM segments_view WHERE author = ?1
             UNION
             SELECT segment_id, start_ms, end_ms, category, action_type, votes, hidden, views
             FROM segments_view WHERE author = ?2
             UNION
             SELECT segment_id, start_ms, end_ms, category, action_type, votes, hidden, views
             FROM segments_view WHERE contributor_id = ?3
         )",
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

    let mut rows = stmt.query(rusqlite::params![public_user_id, legacy_prefixed, door_alias])?;
    while let Some(r) = rows.next()? {
        let seg_id: String = r.get(0)?;
        let start_ms: i64 = r.get(1)?;
        let end_ms: i64 = r.get(2)?;
        let category: String = r.get(3)?;
        let action_type: String = r.get(4)?;
        let votes: i64 = r.get(5)?;
        let hidden: i64 = r.get(6)?;
        if hidden != 0 || votes <= -2 {
            continue;
        }
        let base_views = r.get::<_, i64>(7)?.max(0) as u64;
        let fed_skips = query_eligible_skips_for_one_segment(conn, policy, &seg_id)?;
        let eff_skips = base_views.saturating_add(fed_skips);

        segment_count += 1;
        let dur = skip_duration_ms(&action_type, start_ms, end_ms);
        saved_ms = saved_ms.saturating_add(eff_skips.saturating_mul(dur));
        *category_counts.entry(category).or_insert(0) += 1;
        *action_counts.entry(action_type).or_insert(0) += 1;
    }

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
