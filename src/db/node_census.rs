use crate::db::backend::{DbConn, DbConnExt, SqlParam};
use crate::db::stats::{
    apply_daily_budgets, effective_contributor_id, skip_duration_ms, ReadSnapshotGuard,
    StatsPolicyFilter,
};
use crate::db::RollupMergeOutcome;
use crate::protocol::{
    last_n_cst_dates, parse_cst_date, unix_ms_to_cst_date, unix_ms_to_rfc3339_utc,
    verify_node_bridge_bind, NodeCensusEntry, NodeReachability, SignedNodeCensusRollup,
    NODE_CENSUS_FORMAT_VERSION,
};
use crate::sql_params;
use crate::trust::TrustSnapshot;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// Approximate byte budget for a single `/fed/v1/stats/nodes` response page (under 2 MB sync cap).
const CENSUS_PAGE_BYTE_BUDGET: usize = 900 * 1024;

const UPSERT_NODE_CENSUS_SQL: &str =
    "INSERT INTO node_census_rollups (stat_date, anchor_pubkey, rev, updated_at, rollup_hash, raw_json, recv_seq)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, (SELECT COALESCE(MAX(recv_seq), 0) + 1 FROM node_census_rollups))
     ON CONFLICT(stat_date, anchor_pubkey) DO UPDATE SET
       rev = excluded.rev,
       updated_at = excluded.updated_at,
       rollup_hash = excluded.rollup_hash,
       raw_json = excluded.raw_json,
       recv_seq = excluded.recv_seq";

#[derive(Debug, Clone)]
pub struct LocalNodeCensusDraft {
    pub stat_date: String,
    pub rev: u64,
    pub entries: Vec<NodeCensusEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeCensusSummary {
    pub nodes_root_hash: String,
    pub reporting_anchors: usize,
    pub total_rollups: usize,
    pub today_active_nodes: usize,
    pub lifetime_verified_nodes: usize,
}

#[derive(Debug, Clone)]
pub struct NodeCensusRollupPage {
    pub nodes_root_hash: String,
    pub rollups: Vec<SignedNodeCensusRollup>,
    pub last_seq: u64,
    pub latest_seq: u64,
    pub has_more: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeLeaderboardSort {
    Skips,
    Saved,
    Submissions,
    ActiveDays,
}

impl NodeLeaderboardSort {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.unwrap_or("skips") {
            "skips" => Ok(Self::Skips),
            "saved" => Ok(Self::Saved),
            "submissions" => Ok(Self::Submissions),
            "active_days" | "activeDays" => Ok(Self::ActiveDays),
            other => Err(format!(
                "invalid sort '{other}' (expected skips | saved | submissions | active_days)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Skips => "skips",
            Self::Saved => "saved",
            Self::Submissions => "submissions",
            Self::ActiveDays => "active_days",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeStatsTotals {
    #[serde(rename = "todayActiveNodes")]
    pub today_active_nodes: usize,
    #[serde(rename = "todayAnchorNodes")]
    pub today_anchor_nodes: usize,
    #[serde(rename = "todayPublicCommunityNodes")]
    pub today_public_community_nodes: usize,
    #[serde(rename = "todayNatCommunityNodes")]
    pub today_nat_community_nodes: usize,
    #[serde(rename = "lifetimeVerifiedNodes")]
    pub lifetime_verified_nodes: usize,
    #[serde(rename = "activeAnchors")]
    pub active_anchors: usize,
    #[serde(rename = "totalValidSubmissions")]
    pub total_valid_submissions: u64,
    #[serde(rename = "totalVotesRelayed")]
    pub total_votes_relayed: u64,
    #[serde(rename = "totalSkipsReported")]
    pub total_skips_reported: u64,
    #[serde(rename = "totalSavedMsReported")]
    pub total_saved_ms_reported: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeDailyHistoryRow {
    pub date: String,
    #[serde(rename = "totalActiveNodes")]
    pub total_active_nodes: usize,
    #[serde(rename = "anchorNodes")]
    pub anchor_nodes: usize,
    #[serde(rename = "publicCommunityNodes")]
    pub public_community_nodes: usize,
    #[serde(rename = "natCommunityNodes")]
    pub nat_community_nodes: usize,
    #[serde(rename = "writingNodes")]
    pub writing_nodes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeDistributionItem {
    pub label: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeLeaderboardRow {
    pub rank: usize,
    #[serde(rename = "nodePubkey")]
    pub node_pubkey: String,
    #[serde(rename = "nodeName")]
    pub node_name: String,
    /// What the node says about itself; filled in lists only.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bio: String,
    pub role: String,
    #[serde(rename = "isAnchor")]
    pub is_anchor: bool,
    #[serde(rename = "isSeed")]
    pub is_seed: bool,
    pub reachability: String,
    #[serde(rename = "publicUrl")]
    pub public_url: String,
    pub version: String,
    pub suite: u8,
    #[serde(rename = "boundBridges")]
    pub bound_bridges: Vec<String>,
    #[serde(rename = "witnessAnchorsToday")]
    pub witness_anchors_today: usize,
    #[serde(rename = "activeDays")]
    pub active_days: usize,
    #[serde(rename = "firstSeenDate")]
    pub first_seen_date: String,
    #[serde(rename = "lastSeenDate")]
    pub last_seen_date: String,
    #[serde(rename = "validSubmissions")]
    pub valid_submissions: u64,
    #[serde(rename = "bridgedSubmissions")]
    pub bridged_submissions: u64,
    #[serde(rename = "nativeSubmissions")]
    pub native_submissions: u64,
    #[serde(rename = "votesRelayed")]
    pub votes_relayed: u64,
    #[serde(rename = "contributorsServed")]
    pub contributors_served: u64,
    #[serde(rename = "videosCovered")]
    pub videos_covered: u64,
    #[serde(rename = "skipsReported")]
    pub skips_reported: u64,
    #[serde(rename = "savedMsReported")]
    pub saved_ms_reported: u64,
    #[serde(rename = "todaySkips")]
    pub today_skips: u64,
    #[serde(rename = "todaySubmissions")]
    pub today_submissions: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeTodayHighlight {
    #[serde(rename = "nodePubkey")]
    pub node_pubkey: String,
    #[serde(rename = "nodeName")]
    pub node_name: String,
    pub role: String,
    #[serde(rename = "isSeed")]
    pub is_seed: bool,
    pub reachability: String,
    #[serde(rename = "publicUrl")]
    pub public_url: String,
    pub version: String,
    #[serde(rename = "witnessAnchors")]
    pub witness_anchors: usize,
    #[serde(rename = "todaySkips")]
    pub today_skips: u64,
    #[serde(rename = "todaySavedMs")]
    pub today_saved_ms: u64,
    #[serde(rename = "todaySubmissions")]
    pub today_submissions: u64,
    #[serde(rename = "todayVotes")]
    pub today_votes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeLeaderboardPagination {
    pub page: usize,
    pub limit: usize,
    pub total: usize,
    #[serde(rename = "totalPages")]
    pub total_pages: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeStatsFederationMeta {
    #[serde(rename = "reportingAnchors")]
    pub reporting_anchors: usize,
    #[serde(rename = "totalCensusRollups")]
    pub total_census_rollups: usize,
    #[serde(rename = "nodesRootHash")]
    pub nodes_root_hash: String,
    #[serde(rename = "statsRootHash")]
    pub stats_root_hash: String,
    #[serde(rename = "eventsRootXor")]
    pub events_root_xor: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeStatsResponse {
    #[serde(rename = "apiVersion")]
    pub api_version: u32,
    pub today: String,
    pub timezone: String,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    pub sort: String,
    pub totals: NodeStatsTotals,
    pub history: Vec<NodeDailyHistoryRow>,
    pub versions: Vec<NodeDistributionItem>,
    pub suites: Vec<NodeDistributionItem>,
    #[serde(rename = "todayActiveList")]
    pub today_active_list: Vec<NodeTodayHighlight>,
    pub rows: Vec<NodeLeaderboardRow>,
    pub pagination: NodeLeaderboardPagination,
    pub federation: NodeStatsFederationMeta,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeDailyContribRow {
    pub date: String,
    pub online: bool,
    pub reachability: String,
    #[serde(rename = "witnessCount")]
    pub witness_count: usize,
    pub submissions: u64,
    pub votes: u64,
    pub skips: u64,
    #[serde(rename = "savedMs")]
    pub saved_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeRecentSegment {
    pub uuid: String,
    #[serde(rename = "videoID")]
    pub video_id: String,
    pub cid: String,
    #[serde(rename = "startTime")]
    pub start_time: f64,
    #[serde(rename = "endTime")]
    pub end_time: f64,
    pub category: String,
    #[serde(rename = "actionType")]
    pub action_type: String,
    pub origin: String,
    #[serde(rename = "timeSubmitted")]
    pub time_submitted: i64,
    pub skips: u64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeContributionResponse {
    #[serde(rename = "apiVersion")]
    pub api_version: u32,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    pub node: NodeLeaderboardRow,
    #[serde(rename = "totalActiveAnchors")]
    pub total_active_anchors: usize,
    pub history: Vec<NodeDailyContribRow>,
    #[serde(rename = "recentSegments")]
    pub recent_segments: Vec<NodeRecentSegment>,
    #[serde(rename = "hasMore")]
    pub has_more: bool,
    #[serde(rename = "nextCursor", skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    #[serde(rename = "totalSegments")]
    pub total_segments: u64,
}

// ---------------------------------------------------------------------------
// Writer-side persistence helpers (called inside single-writer transactions)
// ---------------------------------------------------------------------------

fn publish_census_entries<C: DbConn + ?Sized>(tx: &C, rollup: &SignedNodeCensusRollup) -> Result<()> {
    tx.execute(
        "DELETE FROM daily_node_census WHERE stat_date = ?1 AND anchor_pubkey = ?2",
        sql_params![rollup.stat_date, rollup.anchor_pubkey],
    )?;
    for chunk in rollup.entries.chunks(250) {
        let mut sql = String::from(
            "INSERT INTO daily_node_census (
                stat_date, anchor_pubkey, node_pubkey, bridge_pubkey,
                suite, version, reachability, public_url, last_seen_ms,
                bridge_pubkey_b64, bridge_bind_sig
             ) VALUES ",
        );
        let mut params: Vec<SqlParam<'_>> = Vec::with_capacity(chunk.len() * 11);
        for (i, e) in chunk.iter().enumerate() {
            if i > 0 {
                sql.push(',');
            }
            let b = i * 11;
            sql.push_str(&format!(
                "(?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{})",
                b + 1,
                b + 2,
                b + 3,
                b + 4,
                b + 5,
                b + 6,
                b + 7,
                b + 8,
                b + 9,
                b + 10,
                b + 11
            ));
            params.push(SqlParam::Text(rollup.stat_date.as_str()));
            params.push(SqlParam::Text(rollup.anchor_pubkey.as_str()));
            params.push(SqlParam::Text(e.node_pubkey.as_str()));
            params.push(SqlParam::Text(e.bridge_pubkey.as_str()));
            params.push(SqlParam::Int(e.suite as i64));
            params.push(SqlParam::Text(e.version.as_str()));
            params.push(SqlParam::Text(e.reachability.as_str()));
            params.push(SqlParam::Text(e.public_url.as_str()));
            params.push(SqlParam::Int(e.last_seen_ms as i64));
            params.push(SqlParam::Text(e.bridge_pubkey_b64.as_str()));
            params.push(SqlParam::Text(e.bridge_bind_sig.as_str()));
        }
        sql.push_str(
            " ON CONFLICT(stat_date, anchor_pubkey, node_pubkey) DO UPDATE SET
                bridge_pubkey = excluded.bridge_pubkey,
                suite = excluded.suite,
                version = excluded.version,
                reachability = excluded.reachability,
                public_url = excluded.public_url,
                last_seen_ms = excluded.last_seen_ms,
                bridge_pubkey_b64 = excluded.bridge_pubkey_b64,
                bridge_bind_sig = excluded.bridge_bind_sig",
        );
        tx.execute(&sql, &params)?;
    }
    Ok(())
}

fn build_local_census_draft_tx<C: DbConn + ?Sized>(
    tx: &C,
    stat_date: &str,
    anchor_pubkey: &str,
    max_entries: usize,
) -> Result<Option<LocalNodeCensusDraft>> {
    let mut entries = Vec::new();
    tx.query_each(
        "SELECT node_pubkey, bridge_pubkey, suite, version, reachability, public_url, last_seen_ms,
                bridge_pubkey_b64, bridge_bind_sig
         FROM local_node_witnesses
         WHERE stat_date = ?1
         ORDER BY CASE WHEN reachability = 'public' THEN 0 ELSE 1 END ASC, node_pubkey ASC
         LIMIT ?2",
        sql_params![stat_date, max_entries as i64],
        |r| {
            let reach = NodeReachability::from_db_str(&r.get::<String>(4)?);
            let pub_url: String = if reach == NodeReachability::Public {
                r.get(5)?
            } else {
                String::new()
            };
            entries.push(NodeCensusEntry {
                node_pubkey: r.get(0)?,
                bridge_pubkey: r.get(1)?,
                suite: r.get::<i64>(2)?.clamp(1, 2) as u8,
                version: r.get(3)?,
                reachability: reach,
                public_url: pub_url,
                last_seen_ms: r.get::<i64>(6)?.max(0) as u64,
                bridge_pubkey_b64: r.get(7)?,
                bridge_bind_sig: r.get(8)?,
            });
            Ok(())
        },
    )?;
    if entries.is_empty() {
        return Ok(None);
    }
    entries.sort_by(|a, b| a.node_pubkey.cmp(&b.node_pubkey));
    let prev_rev: i64 = tx
        .query_opt(
            "SELECT COALESCE(rev, 0) FROM node_census_rollups
             WHERE stat_date = ?1 AND anchor_pubkey = ?2",
            sql_params![stat_date, anchor_pubkey],
            |r| r.get(0),
        )?
        .unwrap_or(0);
    Ok(Some(LocalNodeCensusDraft {
        stat_date: stat_date.to_string(),
        rev: (prev_rev.max(0) as u64) + 1,
        entries,
    }))
}

pub fn upsert_local_node_witnesses_tx<C: DbConn + ?Sized>(
    conn: &C,
    anchor_pubkey: &str,
    items: Vec<(String, NodeCensusEntry)>,
    sign_now: bool,
    max_entries: usize,
) -> Result<Vec<LocalNodeCensusDraft>> {
    let max_entries = max_entries.max(1);
    // Deduplicate incoming batch per `(stat_date, node_pubkey)` preserving `Public` dominance
    // and latest `last_seen_ms` so multi-row PG `ON CONFLICT DO UPDATE` never collides within a batch.
    let mut dedup: BTreeMap<(String, String), NodeCensusEntry> = BTreeMap::new();
    let mut touched_dates: BTreeSet<String> = BTreeSet::new();
    for (stat_date, mut entry) in items {
        if parse_cst_date(&stat_date).is_none() {
            continue;
        }
        if entry.reachability == NodeReachability::Nat {
            entry.public_url.clear();
        }
        touched_dates.insert(stat_date.clone());
        let key = (stat_date, entry.node_pubkey.clone());
        match dedup.get_mut(&key) {
            Some(prev) => {
                if prev.reachability == NodeReachability::Public
                    && entry.reachability == NodeReachability::Nat
                {
                    entry.reachability = NodeReachability::Public;
                    entry.public_url = prev.public_url.clone();
                }
                entry.last_seen_ms = prev.last_seen_ms.max(entry.last_seen_ms);
                *prev = entry;
            }
            None => {
                dedup.insert(key, entry);
            }
        }
    }
    if touched_dates.is_empty() {
        return Ok(Vec::new());
    }

    conn.with_tx(|tx| {
        // Preload existing rows for all touched dates in 1 query per date instead of N+1 queries.
        type ExistingRow = (String, u8, String, NodeReachability, String, u64, bool, String, String);
        let mut existing_map: HashMap<(String, String), ExistingRow> = HashMap::new();
        for stat_date in &touched_dates {
            tx.query_each(
                "SELECT node_pubkey, bridge_pubkey, suite, version, reachability, public_url,
                        last_seen_ms, dirty, bridge_pubkey_b64, bridge_bind_sig
                 FROM local_node_witnesses
                 WHERE stat_date = ?1",
                sql_params![stat_date],
                |r| {
                    let npk: String = r.get(0)?;
                    existing_map.insert(
                        (stat_date.clone(), npk),
                        (
                            r.get::<String>(1)?,
                            r.get::<i64>(2)? as u8,
                            r.get::<String>(3)?,
                            NodeReachability::from_db_str(&r.get::<String>(4)?),
                            r.get::<String>(5)?,
                            r.get::<i64>(6)? as u64,
                            r.get::<i64>(7)? != 0,
                            r.get::<String>(8)?,
                            r.get::<String>(9)?,
                        ),
                    );
                    Ok(())
                },
            )?;
        }

        let mut merged_rows: Vec<(String, NodeCensusEntry, bool)> = Vec::with_capacity(dedup.len());
        // Track dates that saw a structural witness change (new node, bridge/suite change, or
        // reachability/URL change). Pure `version` flips mark `dirty = 1` for periodic signing
        // without triggering immediate rollup re-sign amplification.
        let mut urgent_dates: BTreeSet<String> = BTreeSet::new();
        for ((stat_date, _), mut entry) in dedup {
            let next_dirty = if let Some((eb, es, ev, er, eu, el, edirty, eb64, ebsig)) =
                existing_map.get(&(stat_date.clone(), entry.node_pubkey.clone()))
            {
                let (reach, url) = if *er == NodeReachability::Public
                    && entry.reachability == NodeReachability::Nat
                {
                    (NodeReachability::Public, eu.clone())
                } else {
                    (entry.reachability, entry.public_url.clone())
                };
                if entry.bridge_pubkey_b64.is_empty() && !eb64.is_empty() && entry.bridge_pubkey == *eb {
                    entry.bridge_pubkey_b64 = eb64.clone();
                    entry.bridge_bind_sig = ebsig.clone();
                }
                let structural_changed = *eb != entry.bridge_pubkey
                    || *es != entry.suite
                    || *er != reach
                    || *eu != url
                    || (*ebsig != entry.bridge_bind_sig && !entry.bridge_bind_sig.is_empty());
                if structural_changed {
                    urgent_dates.insert(stat_date.clone());
                }
                let changed = structural_changed || *ev != entry.version;
                entry.reachability = reach;
                entry.public_url = url;
                entry.last_seen_ms = (*el).max(entry.last_seen_ms);
                *edirty || changed
            } else {
                urgent_dates.insert(stat_date.clone());
                true
            };
            merged_rows.push((stat_date, entry, next_dirty));
        }

        for chunk in merged_rows.chunks(250) {
            let mut sql = String::from(
                "INSERT INTO local_node_witnesses (
                    stat_date, node_pubkey, bridge_pubkey, suite, version,
                    reachability, public_url, last_seen_ms, dirty,
                    bridge_pubkey_b64, bridge_bind_sig
                 ) VALUES ",
            );
            let mut params: Vec<SqlParam<'_>> = Vec::with_capacity(chunk.len() * 11);
            for (i, (stat_date, entry, next_dirty)) in chunk.iter().enumerate() {
                if i > 0 {
                    sql.push(',');
                }
                let b = i * 11;
                sql.push_str(&format!(
                    "(?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{})",
                    b + 1,
                    b + 2,
                    b + 3,
                    b + 4,
                    b + 5,
                    b + 6,
                    b + 7,
                    b + 8,
                    b + 9,
                    b + 10,
                    b + 11
                ));
                params.push(SqlParam::Text(stat_date.as_str()));
                params.push(SqlParam::Text(entry.node_pubkey.as_str()));
                params.push(SqlParam::Text(entry.bridge_pubkey.as_str()));
                params.push(SqlParam::Int(entry.suite as i64));
                params.push(SqlParam::Text(entry.version.as_str()));
                params.push(SqlParam::Text(entry.reachability.as_str()));
                params.push(SqlParam::Text(entry.public_url.as_str()));
                params.push(SqlParam::Int(entry.last_seen_ms as i64));
                params.push(SqlParam::Int(if *next_dirty { 1 } else { 0 }));
                params.push(SqlParam::Text(entry.bridge_pubkey_b64.as_str()));
                params.push(SqlParam::Text(entry.bridge_bind_sig.as_str()));
            }
            sql.push_str(
                " ON CONFLICT(stat_date, node_pubkey) DO UPDATE SET
                   bridge_pubkey = excluded.bridge_pubkey,
                   suite = excluded.suite,
                   version = excluded.version,
                   reachability = excluded.reachability,
                   public_url = excluded.public_url,
                   last_seen_ms = excluded.last_seen_ms,
                   dirty = excluded.dirty,
                   bridge_pubkey_b64 = excluded.bridge_pubkey_b64,
                   bridge_bind_sig = excluded.bridge_bind_sig",
            );
            tx.execute(&sql, &params)?;
        }

        let mut drafts = Vec::new();
        for stat_date in touched_dates {
            let has_signed = tx
                .query_opt(
                    "SELECT 1 FROM node_census_rollups WHERE stat_date = ?1 AND anchor_pubkey = ?2 LIMIT 1",
                    sql_params![&stat_date, anchor_pubkey],
                    |_| Ok(true),
                )?
                .unwrap_or(false);
            if (sign_now && urgent_dates.contains(&stat_date)) || !has_signed {
                if let Some(d) =
                    build_local_census_draft_tx(tx, &stat_date, anchor_pubkey, max_entries)?
                {
                    drafts.push(d);
                }
            }
        }
        Ok(drafts)
    })
}

pub fn recover_unsigned_local_node_census_tx<C: DbConn + ?Sized>(
    conn: &C,
    anchor_pubkey: &str,
    max_entries: usize,
) -> Result<Vec<LocalNodeCensusDraft>> {
    let max_entries = max_entries.max(1);
    conn.with_tx(|tx| {
        let dirty_dates: Vec<String> = tx.query_collect(
            "SELECT DISTINCT w.stat_date
             FROM local_node_witnesses w
             LEFT JOIN node_census_rollups r
               ON r.stat_date = w.stat_date AND r.anchor_pubkey = ?1
             WHERE w.dirty != 0 OR r.stat_date IS NULL
             ORDER BY w.stat_date ASC",
            sql_params![anchor_pubkey],
            |r| r.get(0),
        )?;
        let mut drafts = Vec::new();
        for stat_date in dirty_dates {
            if let Some(d) =
                build_local_census_draft_tx(tx, &stat_date, anchor_pubkey, max_entries)?
            {
                drafts.push(d);
            }
        }
        Ok(drafts)
    })
}

pub fn store_local_node_census_rollup_tx<C: DbConn + ?Sized>(
    conn: &C,
    rollup: &SignedNodeCensusRollup,
    suite: u8,
    pubkey: &[u8],
) -> Result<bool> {
    conn.with_tx(|tx| {
        let existing: Option<(i64, i64, String)> = tx.query_opt(
            "SELECT rev, updated_at, rollup_hash FROM node_census_rollups
             WHERE stat_date = ?1 AND anchor_pubkey = ?2",
            sql_params![rollup.stat_date, rollup.anchor_pubkey],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let incoming_key = (rollup.rev, rollup.updated_at, rollup.rollup_hash.as_str());
        if let Some((er, eu, eh)) = existing {
            if (er as u64, eu as u64, eh.as_str()) >= incoming_key {
                tx.execute(
                    "UPDATE local_node_witnesses SET dirty = 0 WHERE stat_date = ?1",
                    sql_params![&rollup.stat_date],
                )?;
                return Ok(false);
            }
        }
        let raw = serde_json::to_string(rollup)?;
        tx.execute(
            "INSERT INTO keys (key_id, suite, pubkey) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
            sql_params![rollup.anchor_pubkey, suite as i64, pubkey],
        )?;
        tx.execute(
            UPSERT_NODE_CENSUS_SQL,
            sql_params![
                rollup.stat_date,
                rollup.anchor_pubkey,
                rollup.rev as i64,
                rollup.updated_at as i64,
                rollup.rollup_hash,
                raw,
            ],
        )?;
        publish_census_entries(tx, rollup)?;
        tx.execute(
            "UPDATE local_node_witnesses SET dirty = 0 WHERE stat_date = ?1",
            sql_params![&rollup.stat_date],
        )?;
        Ok(true)
    })
}

pub fn merge_node_census_rollups_tx<C: DbConn + ?Sized>(
    conn: &C,
    self_pubkey: &str,
    rollups: Vec<(SignedNodeCensusRollup, u8, Vec<u8>)>,
) -> Result<(RollupMergeOutcome, Vec<(String, u8, Vec<u8>)>)> {
    conn.with_tx(|tx| {
        let mut out = RollupMergeOutcome::default();
        let mut new_keys: Vec<(String, u8, Vec<u8>)> = Vec::new();
        for (rollup, suite, pubkey) in rollups {
            let existing: Option<(i64, i64, String)> = tx.query_opt(
                "SELECT rev, updated_at, rollup_hash FROM node_census_rollups
                 WHERE stat_date = ?1 AND anchor_pubkey = ?2",
                sql_params![rollup.stat_date, rollup.anchor_pubkey],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let incoming_key = (rollup.rev, rollup.updated_at, rollup.rollup_hash.as_str());
            if let Some((er, eu, eh)) = existing {
                if er as u64 == rollup.rev && eh != rollup.rollup_hash {
                    out.equivocations += 1;
                }
                if (er as u64, eu as u64, eh.as_str()) >= incoming_key {
                    out.duplicates += 1;
                    continue;
                }
            }
            let raw = serde_json::to_string(&rollup)?;
            tx.execute(
                "INSERT INTO keys (key_id, suite, pubkey) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
                sql_params![rollup.anchor_pubkey, suite as i64, pubkey.as_slice()],
            )?;
            new_keys.push((rollup.anchor_pubkey.clone(), suite, pubkey));
            tx.execute(
                UPSERT_NODE_CENSUS_SQL,
                sql_params![
                    rollup.stat_date,
                    rollup.anchor_pubkey,
                    rollup.rev as i64,
                    rollup.updated_at as i64,
                    rollup.rollup_hash,
                    raw,
                ],
            )?;
            publish_census_entries(tx, &rollup)?;
            if rollup.anchor_pubkey == self_pubkey {
                for chunk in rollup.entries.chunks(300) {
                    let mut sql = String::from(
                        "INSERT INTO local_node_witnesses (
                            stat_date, node_pubkey, bridge_pubkey, suite, version,
                            reachability, public_url, last_seen_ms, dirty
                         ) VALUES ",
                    );
                    let mut params: Vec<SqlParam<'_>> = Vec::with_capacity(chunk.len() * 8);
                    for (i, e) in chunk.iter().enumerate() {
                        if i > 0 {
                            sql.push(',');
                        }
                        let b = i * 8;
                        sql.push_str(&format!(
                            "(?{},?{},?{},?{},?{},?{},?{},?{},0)",
                            b + 1,
                            b + 2,
                            b + 3,
                            b + 4,
                            b + 5,
                            b + 6,
                            b + 7,
                            b + 8
                        ));
                        params.push(SqlParam::Text(rollup.stat_date.as_str()));
                        params.push(SqlParam::Text(e.node_pubkey.as_str()));
                        params.push(SqlParam::Text(e.bridge_pubkey.as_str()));
                        params.push(SqlParam::Int(e.suite as i64));
                        params.push(SqlParam::Text(e.version.as_str()));
                        params.push(SqlParam::Text(e.reachability.as_str()));
                        params.push(SqlParam::Text(e.public_url.as_str()));
                        params.push(SqlParam::Int(e.last_seen_ms as i64));
                    }
                    sql.push_str(" ON CONFLICT(stat_date, node_pubkey) DO NOTHING");
                    tx.execute(&sql, &params)?;
                }
            }
            out.accepted += 1;
        }
        Ok((out, new_keys))
    })
}

// ---------------------------------------------------------------------------
// Read-side root hash, sync paging & node scale / contribution queries
// ---------------------------------------------------------------------------

fn scan_node_census_root<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
) -> Result<(String, HashSet<String>, usize)> {
    let mut hasher = Sha256::new();
    let mut anchors: HashSet<String> = HashSet::new();
    let mut total_rollups = 0usize;
    conn.query_each(
        "SELECT stat_date, anchor_pubkey, rev, rollup_hash
         FROM node_census_rollups
         WHERE stat_date >= ?1
         ORDER BY stat_date ASC, anchor_pubkey ASC",
        sql_params![&policy.active_since_date],
        |r| {
            let stat_date: String = r.get(0)?;
            let anchor_pk: String = r.get(1)?;
            let rev: i64 = r.get(2)?;
            let rhash: String = r.get(3)?;
            if !policy.is_node_eligible(&anchor_pk) {
                return Ok(());
            }
            anchors.insert(anchor_pk.clone());
            total_rollups += 1;
            hasher.update(stat_date.as_bytes());
            hasher.update(b"|");
            hasher.update(anchor_pk.as_bytes());
            hasher.update(b"|");
            hasher.update(rev.to_le_bytes());
            hasher.update(b"|");
            hasher.update(rhash.as_bytes());
            hasher.update(b"\n");
            Ok(())
        },
    )?;
    Ok((hex::encode(hasher.finalize()), anchors, total_rollups))
}

pub fn query_nodes_root_hash<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
) -> Result<String> {
    Ok(scan_node_census_root(conn, policy)?.0)
}

pub fn query_node_census_summary<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    now_ms: u64,
) -> Result<NodeCensusSummary> {
    let (nodes_root_hash, anchors, total_rollups) = scan_node_census_root(conn, policy)?;
    let today = unix_ms_to_cst_date(now_ms);
    let mut today_nodes: HashSet<String> = HashSet::new();
    let mut lifetime_nodes: HashSet<String> = HashSet::new();

    for a in &policy.trust.anchors {
        if !policy.trust.is_banned(a) {
            lifetime_nodes.insert(a.clone());
        }
    }

    conn.query_each(
        "SELECT stat_date, anchor_pubkey, node_pubkey, bridge_pubkey
         FROM daily_node_census",
        sql_params![],
        |r| {
            let stat_date: String = r.get(0)?;
            let anchor_pk: String = r.get(1)?;
            if !policy.is_node_eligible(&anchor_pk) {
                return Ok(());
            }
            let node_pk: String = r.get(2)?;
            let bridge_pk: String = r.get(3)?;
            if policy.trust.is_banned(&node_pk) || policy.trust.is_banned(&bridge_pk) {
                return Ok(());
            }
            lifetime_nodes.insert(node_pk.clone());
            if stat_date == today {
                today_nodes.insert(node_pk);
            }
            Ok(())
        },
    )?;

    Ok(NodeCensusSummary {
        nodes_root_hash,
        reporting_anchors: anchors.len(),
        total_rollups,
        today_active_nodes: today_nodes.len(),
        lifetime_verified_nodes: lifetime_nodes.len(),
    })
}

/// Nodes that anchor nodes in force have seen at work since `since_date`.
pub fn recently_witnessed_nodes<C: DbConn + ?Sized>(
    conn: &C,
    trust: &TrustSnapshot,
    since_date: &str,
) -> Result<HashSet<String>> {
    let mut out = HashSet::new();
    conn.query_each(
        "SELECT DISTINCT anchor_pubkey, node_pubkey FROM daily_node_census WHERE stat_date >= ?1",
        sql_params![since_date],
        |r| {
            let (anchor, node): (String, String) = (r.get(0)?, r.get(1)?);
            if trust.is_anchor(&anchor) && !trust.is_banned(&node) {
                out.insert(node);
            }
            Ok(())
        },
    )?;
    Ok(out)
}

pub fn query_node_census_latest_seq<C: DbConn + ?Sized>(conn: &C) -> Result<u64> {
    let latest_seq: i64 = conn.query_row(
        "SELECT COALESCE(MAX(recv_seq), 0) FROM node_census_rollups",
        sql_params![],
        |r| r.get(0),
    )?;
    Ok(latest_seq.max(0) as u64)
}

pub fn query_eligible_node_census_page<C: DbConn + ?Sized>(
    conn: &C,
    since_date: &str,
    since_seq: u64,
    policy: &StatsPolicyFilter,
    limit: usize,
) -> Result<NodeCensusRollupPage> {
    let nodes_root_hash = query_nodes_root_hash(conn, policy)?;
    let latest_seq = query_node_census_latest_seq(conn)?;
    let limit = limit.clamp(1, 500);
    let mut rollups = Vec::new();
    let mut seen_authors: HashSet<String> = HashSet::new();
    let mut last_seq = since_seq;
    let mut bytes = 0usize;
    let mut has_more = false;

    conn.query_each(
        "SELECT recv_seq, anchor_pubkey, raw_json
         FROM node_census_rollups
         WHERE recv_seq > ?1 AND stat_date >= ?2
         ORDER BY recv_seq ASC",
        sql_params![since_seq as i64, since_date],
        |r| {
            if has_more {
                return Ok(());
            }
            if rollups.len() >= limit || (!rollups.is_empty() && bytes >= CENSUS_PAGE_BYTE_BUDGET)
            {
                has_more = true;
                return Ok(());
            }
            last_seq = r.get::<i64>(0)?.max(0) as u64;
            let anchor_pk: String = r.get(1)?;
            if !policy.is_node_eligible(&anchor_pk) {
                return Ok(());
            }
            let raw: String = r.get(2)?;
            if let Ok(mut rollup) = serde_json::from_str::<SignedNodeCensusRollup>(&raw) {
                if rollup.v != NODE_CENSUS_FORMAT_VERSION {
                    return Ok(());
                }
                if seen_authors.insert(anchor_pk.clone()) {
                    if rollup.pubkey.as_deref().map(str::is_empty).unwrap_or(true) {
                        if let Some(pk_blob) = conn.query_opt(
                            "SELECT pubkey FROM keys WHERE key_id = ?1",
                            sql_params![&anchor_pk],
                            |kr| kr.get::<Vec<u8>>(0),
                        )? {
                            rollup.pubkey = Some(crate::crypto::base64url_encode(&pk_blob));
                        }
                    }
                } else {
                    rollup.pubkey = None;
                }
                let est_bytes =
                    raw.len() + rollup.pubkey.as_ref().map(|p| p.len() + 14).unwrap_or(0);
                bytes += est_bytes;
                rollups.push(rollup);
            }
            Ok(())
        },
    )?;

    Ok(NodeCensusRollupPage {
        nodes_root_hash,
        rollups,
        last_seq,
        latest_seq: latest_seq.max(0) as u64,
        has_more,
    })
}

struct NodeAgg {
    node_pubkey: String,
    is_anchor: bool,
    is_seed: bool,
    was_anchor: bool,
    suite: u8,
    version: String,
    reachability: NodeReachability,
    public_url: String,
    last_seen_ms: u64,
    first_seen_date: String,
    last_seen_date: String,
    /// `stat_date -> (reachability, witness_anchors_set)`
    days_seen: BTreeMap<String, (NodeReachability, BTreeSet<String>)>,
    bound_bridges: BTreeSet<String>,
    valid_submissions: u64,
    bridged_submissions: u64,
    native_submissions: u64,
    votes_relayed: u64,
    contributors: HashSet<String>,
    videos: HashSet<String>,
    skips_reported: u64,
    saved_ms_reported: u64,
    daily_submissions: HashMap<String, u64>,
    daily_votes: HashMap<String, u64>,
    daily_skips: HashMap<String, (u64, u64)>,
}

impl NodeAgg {
    fn new(node_pubkey: String, is_anchor: bool, is_seed: bool, was_anchor: bool) -> Self {
        Self {
            node_pubkey,
            is_anchor,
            is_seed,
            was_anchor,
            suite: 1,
            version: String::new(),
            reachability: NodeReachability::Nat,
            public_url: String::new(),
            last_seen_ms: 0,
            first_seen_date: String::new(),
            last_seen_date: String::new(),
            days_seen: BTreeMap::new(),
            bound_bridges: BTreeSet::new(),
            valid_submissions: 0,
            bridged_submissions: 0,
            native_submissions: 0,
            votes_relayed: 0,
            contributors: HashSet::new(),
            videos: HashSet::new(),
            skips_reported: 0,
            saved_ms_reported: 0,
            daily_submissions: HashMap::new(),
            daily_votes: HashMap::new(),
            daily_skips: HashMap::new(),
        }
    }

    fn role_str(&self) -> &'static str {
        if self.is_anchor {
            "anchor"
        } else if self.was_anchor {
            "former_anchor"
        } else {
            "community"
        }
    }

    fn to_row(&self, rank: usize, today: &str, node_name: String) -> NodeLeaderboardRow {
        let witness_today = self
            .days_seen
            .get(today)
            .map(|(_, set)| set.len())
            .unwrap_or(0);
        let today_skips = self.daily_skips.get(today).map(|x| x.0).unwrap_or(0);
        let today_submissions = self.daily_submissions.get(today).copied().unwrap_or(0);
        NodeLeaderboardRow {
            rank,
            node_pubkey: self.node_pubkey.clone(),
            node_name,
            bio: String::new(),
            role: self.role_str().to_string(),
            is_anchor: self.is_anchor,
            is_seed: self.is_seed,
            reachability: self.reachability.as_str().to_string(),
            public_url: self.public_url.clone(),
            version: if self.version.is_empty() {
                "-".to_string()
            } else {
                self.version.clone()
            },
            suite: self.suite,
            bound_bridges: self.bound_bridges.iter().cloned().collect(),
            witness_anchors_today: witness_today,
            active_days: self.days_seen.len(),
            first_seen_date: self.first_seen_date.clone(),
            last_seen_date: self.last_seen_date.clone(),
            valid_submissions: self.valid_submissions,
            bridged_submissions: self.bridged_submissions,
            native_submissions: self.native_submissions,
            votes_relayed: self.votes_relayed,
            contributors_served: self.contributors.len() as u64,
            videos_covered: self.videos.len() as u64,
            skips_reported: self.skips_reported,
            saved_ms_reported: self.saved_ms_reported,
            today_skips,
            today_submissions,
        }
    }
}

/// Core deterministic state loader for `/api/nodeStats` & `/api/nodeContribution`.
/// Never scans untouched genesis rows: reads `daily_node_census`, `segments_view WHERE origin != 'genesis'`,
/// `events WHERE kind = 'segment.vote'`, and `daily_skip_counters` + PK lookups on `segments_view`.
fn build_all_node_aggregates<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
) -> Result<(BTreeMap<String, NodeAgg>, HashMap<String, String>)> {
    let mut nodes: BTreeMap<String, NodeAgg> = BTreeMap::new();

    // Collect keys that ever served as an anchor (starting list, historical rollups, or council actions)
    // so stepped-down anchors are labeled `former_anchor` accurately without conflating with `is_seed`.
    let mut ever_anchor_pks: HashSet<String> = policy.trust.seed_pubkeys.iter().cloned().collect();
    for sql in [
        "SELECT DISTINCT anchor_pubkey FROM node_census_rollups",
        "SELECT DISTINCT node_pubkey FROM stats_rollups",
        "SELECT DISTINCT author FROM events WHERE kind IN ('council.propose', 'council.vote')",
    ] {
        conn.query_each(sql, sql_params![], |r| {
            ever_anchor_pks.insert(r.get::<String>(0)?);
            Ok(())
        })?;
    }

    // 1. Seed known anchor & seed roster keys (excluding banned keys)
    for a in &policy.trust.anchors {
        if !policy.trust.is_banned(a) {
            let is_seed = policy.trust.seed_pubkeys.contains(a);
            nodes
                .entry(a.clone())
                .or_insert_with(|| NodeAgg::new(a.clone(), true, is_seed, true));
        }
    }
    for s in &policy.trust.seed_pubkeys {
        if !policy.trust.is_banned(s) {
            let is_anchor = policy.trust.is_anchor(s);
            nodes
                .entry(s.clone())
                .or_insert_with(|| NodeAgg::new(s.clone(), is_anchor, true, true));
        }
    }

    // 2. Fold all policy-eligible witnessed rows from `daily_node_census`
    // Track canonical 1-to-1 bridge ownership: `bridge_pk -> (stat_date, last_seen_ms, node_pk)`
    // Only entries carrying a valid bilateral `bridge_bind_sig` (or vouched in `trust.unit_of`)
    // may bind `bridge_pubkey -> node_pubkey`, preventing a rogue anchor from stealing attribution.
    let mut bridge_claims: HashMap<String, (String, u64, String)> = HashMap::new();
    let mut verified_binds: HashMap<(String, String, String), bool> = HashMap::new();
    conn.query_each(
        "SELECT stat_date, anchor_pubkey, node_pubkey, bridge_pubkey,
                suite, version, reachability, public_url, last_seen_ms,
                bridge_pubkey_b64, bridge_bind_sig
         FROM daily_node_census
         ORDER BY stat_date ASC, anchor_pubkey ASC, node_pubkey ASC",
        sql_params![],
        |r| {
            let stat_date: String = r.get(0)?;
            let anchor_pk: String = r.get(1)?;
            if !policy.is_node_eligible(&anchor_pk) {
                return Ok(());
            }
            let node_pk: String = r.get(2)?;
            let bridge_pk: String = r.get(3)?;
            if policy.trust.is_banned(&node_pk) || policy.trust.is_banned(&bridge_pk) {
                return Ok(());
            }
            let suite = r.get::<i64>(4)?.clamp(1, 2) as u8;
            let version: String = r.get(5)?;
            let reach = NodeReachability::from_db_str(&r.get::<String>(6)?);
            let pub_url: String = if reach == NodeReachability::Public {
                r.get(7)?
            } else {
                String::new()
            };
            let last_seen_ms = r.get::<i64>(8)?.max(0) as u64;
            let bridge_pk_b64: String = r.get(9)?;
            let bridge_bind_sig: String = r.get(10)?;

            let is_anchor = policy.trust.is_anchor(&node_pk);
            let is_seed = policy.trust.seed_pubkeys.contains(&node_pk);
            let was_anchor = is_anchor || ever_anchor_pks.contains(&node_pk);
            let agg = nodes
                .entry(node_pk.clone())
                .or_insert_with(|| NodeAgg::new(node_pk.clone(), is_anchor, is_seed, was_anchor));

            if agg.first_seen_date.is_empty() || stat_date < agg.first_seen_date {
                agg.first_seen_date = stat_date.clone();
            }
            let day_entry = agg
                .days_seen
                .entry(stat_date.clone())
                .or_insert_with(|| (NodeReachability::Nat, BTreeSet::new()));
            if reach > day_entry.0 {
                day_entry.0 = reach;
            }
            day_entry.1.insert(anchor_pk);

            let newer = stat_date > agg.last_seen_date
                || (stat_date == agg.last_seen_date
                    && (reach, last_seen_ms, &version, &pub_url)
                        > (
                            agg.reachability,
                            agg.last_seen_ms,
                            &agg.version,
                            &agg.public_url,
                        ));
            if newer || agg.last_seen_date.is_empty() {
                agg.last_seen_date = stat_date.clone();
                agg.reachability = reach;
                agg.last_seen_ms = last_seen_ms;
                agg.suite = suite;
                agg.version = version;
                agg.public_url = pub_url;
            }

            if !policy.trust.is_anchor(&bridge_pk) {
                let vouched_unit = policy
                    .trust
                    .unit_of
                    .get(&bridge_pk)
                    .map(String::as_str)
                    == Some(node_pk.as_str());
                let bind_verified = vouched_unit
                    || (!bridge_pk_b64.is_empty()
                        && !bridge_bind_sig.is_empty()
                        && !policy.network_id.is_empty()
                        && *verified_binds
                            .entry((bridge_pk.clone(), node_pk.clone(), bridge_bind_sig.clone()))
                            .or_insert_with(|| {
                                verify_node_bridge_bind(
                                    &bridge_pk_b64,
                                    &bridge_pk,
                                    &policy.network_id,
                                    &node_pk,
                                    &bridge_bind_sig,
                                )
                                .is_ok()
                            }));
                if bind_verified {
                    let cand = (stat_date, last_seen_ms, node_pk);
                    let replace = match bridge_claims.get(&bridge_pk) {
                        None => true,
                        Some(cur) => cand > *cur,
                    };
                    if replace {
                        bridge_claims.insert(bridge_pk, cand);
                    }
                }
            }
            Ok(())
        },
    )?;

    // 3. Finalize canonical 1-to-1 `bridge_pubkey -> node_pubkey` map (zero double-counting!)
    let mut bridge_owner: HashMap<String, String> = HashMap::new();
    for (bridge_pk, (_, _, node_pk)) in bridge_claims {
        bridge_owner.insert(bridge_pk, node_pk);
    }
    for (key, anchor) in &policy.trust.unit_of {
        if key != anchor && !policy.trust.is_banned(key) && !policy.trust.is_banned(anchor) {
            bridge_owner.insert(key.clone(), anchor.clone());
        }
    }
    for (bridge_pk, owner_pk) in &bridge_owner {
        if let Some(agg) = nodes.get_mut(owner_pk) {
            agg.bound_bridges.insert(bridge_pk.clone());
        }
    }

    // 4. Attribute valid federated submissions via partial index `idx_seg_non_genesis` (0 genesis rows scanned).
    // Filter `hidden` and `votes` in Rust so SQLite never picks `idx_seg_service_vis` (19M+ genesis rows)
    // over `idx_seg_non_genesis` when `sqlite_stat1` is absent.
    conn.query_each(
        "SELECT video_id, author, contributor_id, origin, time_submitted_ms, hidden, votes
         FROM segments_view
         WHERE origin != 'genesis'",
        sql_params![],
        |r| {
            let hidden: i64 = r.get(5)?;
            let votes: i64 = r.get(6)?;
            if hidden != 0 || votes <= -2 {
                return Ok(());
            }
            let vid: String = r.get(0)?;
            let author: String = r.get(1)?;
            let cid: String = r.get(2)?;
            let origin: String = r.get(3)?;
            let sub_ms: i64 = r.get(4)?;
            let owner = if nodes.contains_key(&author) {
                author.clone()
            } else if let Some(o) = bridge_owner.get(&author) {
                o.clone()
            } else {
                return Ok(());
            };
            if let Some(agg) = nodes.get_mut(&owner) {
                agg.valid_submissions += 1;
                if origin == "bridge" {
                    agg.bridged_submissions += 1;
                } else {
                    agg.native_submissions += 1;
                }
                let contrib = effective_contributor_id(cid, author);
                if !contrib.is_empty() {
                    agg.contributors.insert(contrib);
                }
                agg.videos.insert(vid);
                if sub_ms > 0 {
                    let d = unix_ms_to_cst_date(sub_ms as u64);
                    *agg.daily_submissions.entry(d).or_insert(0) += 1;
                }
            }
            Ok(())
        },
    )?;

    // 5. Attribute relayed votes from `events WHERE kind = 'segment.vote'`
    conn.query_each(
        "SELECT author, created_at FROM events WHERE kind = 'segment.vote'",
        sql_params![],
        |r| {
            let author: String = r.get(0)?;
            if policy.trust.is_banned(&author) {
                return Ok(());
            }
            let created_at = r.get::<i64>(1)?.max(0) as u64;
            let owner = if nodes.contains_key(&author) {
                author.clone()
            } else if let Some(o) = bridge_owner.get(&author) {
                o.clone()
            } else {
                return Ok(());
            };
            if let Some(agg) = nodes.get_mut(&owner) {
                agg.votes_relayed += 1;
                if created_at > 0 {
                    let d = unix_ms_to_cst_date(created_at);
                    *agg.daily_votes.entry(d).or_insert(0) += 1;
                }
            }
            Ok(())
        },
    )?;

    // 6. Attribute eligible skips & savedMs from `daily_skip_counters` strictly under `StatsPolicyFilter`
    {
        let mut seg_dur_cache: HashMap<String, Option<u64>> = HashMap::new();
        let mut per_node_day: HashMap<(String, String, String), u64> = HashMap::new();
        conn.query_each(
            "SELECT service, stat_date, node_pubkey, segment_id, skip_count
             FROM daily_skip_counters
             WHERE skip_count > 0
             ORDER BY service ASC, stat_date ASC, node_pubkey ASC, segment_id ASC",
            sql_params![],
            |r| {
                let svc: String = r.get(0)?;
                let stat_date: String = r.get(1)?;
                let node_pk: String = r.get(2)?;
                if !policy.is_node_eligible(&node_pk) {
                    return Ok(());
                }
                let seg_id: String = r.get(3)?;
                let raw_skips = r.get::<i64>(4)?.max(0) as u64;
                let cnt = apply_daily_budgets(
                    policy,
                    &svc,
                    &stat_date,
                    &node_pk,
                    raw_skips,
                    &mut per_node_day,
                );
                if cnt == 0 {
                    return Ok(());
                }
                let dur_opt = if let Some(&cached) = seg_dur_cache.get(&seg_id) {
                    cached
                } else {
                    let found = conn.query_opt(
                        "SELECT action_type, start_ms, end_ms
                         FROM segments_view
                         WHERE segment_id = ?1 AND hidden = 0 AND votes > -2",
                        sql_params![&seg_id],
                        |sr| {
                            Ok(skip_duration_ms(
                                &sr.get::<String>(0)?,
                                sr.get::<i64>(1)?,
                                sr.get::<i64>(2)?,
                            ))
                        },
                    )?;
                    seg_dur_cache.insert(seg_id, found);
                    found
                };
                let Some(dur) = dur_opt else {
                    return Ok(());
                };
                let saved = cnt.saturating_mul(dur);
                if let Some(agg) = nodes.get_mut(&node_pk) {
                    agg.skips_reported = agg.skips_reported.saturating_add(cnt);
                    agg.saved_ms_reported = agg.saved_ms_reported.saturating_add(saved);
                    let de = agg.daily_skips.entry(stat_date).or_insert((0, 0));
                    de.0 = de.0.saturating_add(cnt);
                    de.1 = de.1.saturating_add(saved);
                }
                Ok(())
            },
        )?;
    }

    Ok((nodes, bridge_owner))
}

#[allow(clippy::too_many_arguments)]
pub fn query_node_stats<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    now_ms: u64,
    days: usize,
    sort: NodeLeaderboardSort,
    page: usize,
    limit: usize,
    events_root_xor: String,
    stats_root_hash: String,
) -> Result<NodeStatsResponse> {
    query_node_stats_shared(
        conn, policy, now_ms, days, sort, page, limit, events_root_xor, stats_root_hash, None,
    )
}

/// The per-node sums behind the node list and every single node's page. They take a pass over all
/// events and segments, so they are computed once for each state of the data and then shared.
#[derive(Default)]
pub struct NodeAggregateCache {
    #[allow(clippy::type_complexity)]
    kept: std::sync::Mutex<Option<(u64, std::time::Instant, Arc<BTreeMap<String, NodeAgg>>)>>,
}

/// The cache, and the `stats_epoch` read before the database was asked.
pub type SharedNodeAggregates<'a> = Option<(&'a NodeAggregateCache, u64)>;

const NODE_AGGREGATES_TTL: std::time::Duration = std::time::Duration::from_secs(60);

fn node_aggregates<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    shared: SharedNodeAggregates<'_>,
) -> Result<Arc<BTreeMap<String, NodeAgg>>> {
    let Some((cache, epoch)) = shared else {
        return Ok(Arc::new(build_all_node_aggregates(conn, policy)?.0));
    };
    // (Held while computing: whoever asks meanwhile waits for this result.)
    let mut kept = cache.kept.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((e, at, nodes)) = kept.as_ref() {
        if *e == epoch && at.elapsed() < NODE_AGGREGATES_TTL {
            return Ok(nodes.clone());
        }
    }
    let nodes = Arc::new(build_all_node_aggregates(conn, policy)?.0);
    *kept = Some((epoch, std::time::Instant::now(), nodes.clone()));
    Ok(nodes)
}

#[allow(clippy::too_many_arguments)]
pub fn query_node_stats_shared<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    now_ms: u64,
    days: usize,
    sort: NodeLeaderboardSort,
    page: usize,
    limit: usize,
    events_root_xor: String,
    stats_root_hash: String,
    shared: SharedNodeAggregates<'_>,
) -> Result<NodeStatsResponse> {
    let _snap = ReadSnapshotGuard::enter(conn)?;
    let days = days.clamp(1, 90);
    let page = page.max(1);
    let limit = limit.clamp(1, 50);
    let today = unix_ms_to_cst_date(now_ms);
    let dates = last_n_cst_dates(now_ms, days);

    let (nodes_root_hash, reporting_anchors, total_census_rollups) =
        scan_node_census_root(conn, policy)?;
    let nodes = node_aggregates(conn, policy, shared)?;
    let node_pks: Vec<String> = nodes.keys().cloned().collect();
    let profiles = crate::db::profiles::load_display_profiles_for_subjects(
        conn,
        &policy.trust,
        None,
        &node_pks,
        &[],
    )?;

    let mut today_active_nodes = 0usize;
    let mut today_anchor_nodes = 0usize;
    let mut today_public_community_nodes = 0usize;
    let mut today_nat_community_nodes = 0usize;
    let mut total_valid_submissions = 0u64;
    let mut total_votes_relayed = 0u64;
    let mut total_skips_reported = 0u64;
    let mut total_saved_ms_reported = 0u64;

    let mut version_counts: HashMap<String, usize> = HashMap::new();
    let mut suite_counts: HashMap<u8, usize> = HashMap::new();
    let mut today_active_list: Vec<NodeTodayHighlight> = Vec::new();

    for agg in nodes.values() {
        total_valid_submissions = total_valid_submissions.saturating_add(agg.valid_submissions);
        total_votes_relayed = total_votes_relayed.saturating_add(agg.votes_relayed);
        total_skips_reported = total_skips_reported.saturating_add(agg.skips_reported);
        total_saved_ms_reported = total_saved_ms_reported.saturating_add(agg.saved_ms_reported);

        if !agg.version.is_empty() {
            *version_counts.entry(agg.version.clone()).or_insert(0) += 1;
        }
        if !agg.days_seen.is_empty() || agg.is_anchor {
            *suite_counts.entry(agg.suite).or_insert(0) += 1;
        }

        if let Some((day_reach, witnesses)) = agg.days_seen.get(&today) {
            today_active_nodes += 1;
            if agg.is_anchor {
                today_anchor_nodes += 1;
            } else if *day_reach == NodeReachability::Public {
                today_public_community_nodes += 1;
            } else {
                today_nat_community_nodes += 1;
            }
            let (t_skips, t_saved) = agg.daily_skips.get(&today).copied().unwrap_or((0, 0));
            let t_subs = agg.daily_submissions.get(&today).copied().unwrap_or(0);
            let t_votes = agg.daily_votes.get(&today).copied().unwrap_or(0);
            today_active_list.push(NodeTodayHighlight {
                node_pubkey: agg.node_pubkey.clone(),
                node_name: profiles.resolve_node_name(&agg.node_pubkey),
                role: agg.role_str().to_string(),
                is_seed: agg.is_seed,
                reachability: day_reach.as_str().to_string(),
                public_url: agg.public_url.clone(),
                version: if agg.version.is_empty() {
                    "-".to_string()
                } else {
                    agg.version.clone()
                },
                witness_anchors: witnesses.len(),
                today_skips: t_skips,
                today_saved_ms: t_saved,
                today_submissions: t_subs,
                today_votes: t_votes,
            });
        }
    }

    today_active_list.sort_by(|a, b| {
        b.today_skips
            .cmp(&a.today_skips)
            .then(b.today_submissions.cmp(&a.today_submissions))
            .then(b.today_votes.cmp(&a.today_votes))
            .then(b.witness_anchors.cmp(&a.witness_anchors))
            .then(a.node_pubkey.cmp(&b.node_pubkey))
    });
    today_active_list.truncate(10);

    let history: Vec<NodeDailyHistoryRow> = dates
        .into_iter()
        .map(|d| {
            let mut total = 0usize;
            let mut anchors = 0usize;
            let mut pub_comm = 0usize;
            let mut nat_comm = 0usize;
            let mut writing = 0usize;
            for agg in nodes.values() {
                if let Some((reach, _)) = agg.days_seen.get(&d) {
                    total += 1;
                    if agg.is_anchor {
                        anchors += 1;
                    } else if *reach == NodeReachability::Public {
                        pub_comm += 1;
                    } else {
                        nat_comm += 1;
                    }
                }
                let wrote = agg.daily_submissions.get(&d).copied().unwrap_or(0) > 0
                    || agg.daily_votes.get(&d).copied().unwrap_or(0) > 0;
                if wrote {
                    writing += 1;
                }
            }
            NodeDailyHistoryRow {
                date: d,
                total_active_nodes: total,
                anchor_nodes: anchors,
                public_community_nodes: pub_comm,
                nat_community_nodes: nat_comm,
                writing_nodes: writing,
            }
        })
        .collect();

    let mut versions: Vec<NodeDistributionItem> = version_counts
        .into_iter()
        .map(|(label, count)| NodeDistributionItem {
            label: format!("v{label}"),
            count,
        })
        .collect();
    versions.sort_by(|a, b| b.count.cmp(&a.count).then(a.label.cmp(&b.label)));

    let mut suites: Vec<NodeDistributionItem> = suite_counts
        .into_iter()
        .map(|(suite, count)| NodeDistributionItem {
            label: if suite == 2 {
                "Suite 2 (Ed25519+ML-DSA-87)".to_string()
            } else {
                "Suite 1 (Ed25519+ML-DSA-44)".to_string()
            },
            count,
        })
        .collect();
    suites.sort_by(|a, b| b.count.cmp(&a.count).then(a.label.cmp(&b.label)));

    let mut ranked: Vec<&NodeAgg> = nodes.values().collect();
    ranked.sort_by(|a, b| match sort {
        NodeLeaderboardSort::Skips => b
            .skips_reported
            .cmp(&a.skips_reported)
            .then(b.saved_ms_reported.cmp(&a.saved_ms_reported))
            .then(b.valid_submissions.cmp(&a.valid_submissions))
            .then(b.days_seen.len().cmp(&a.days_seen.len()))
            .then(b.is_anchor.cmp(&a.is_anchor))
            .then(a.node_pubkey.cmp(&b.node_pubkey)),
        NodeLeaderboardSort::Saved => b
            .saved_ms_reported
            .cmp(&a.saved_ms_reported)
            .then(b.skips_reported.cmp(&a.skips_reported))
            .then(b.valid_submissions.cmp(&a.valid_submissions))
            .then(b.days_seen.len().cmp(&a.days_seen.len()))
            .then(b.is_anchor.cmp(&a.is_anchor))
            .then(a.node_pubkey.cmp(&b.node_pubkey)),
        NodeLeaderboardSort::Submissions => b
            .valid_submissions
            .cmp(&a.valid_submissions)
            .then(b.votes_relayed.cmp(&a.votes_relayed))
            .then(b.skips_reported.cmp(&a.skips_reported))
            .then(b.days_seen.len().cmp(&a.days_seen.len()))
            .then(b.is_anchor.cmp(&a.is_anchor))
            .then(a.node_pubkey.cmp(&b.node_pubkey)),
        NodeLeaderboardSort::ActiveDays => b
            .days_seen
            .len()
            .cmp(&a.days_seen.len())
            .then(b.skips_reported.cmp(&a.skips_reported))
            .then(b.valid_submissions.cmp(&a.valid_submissions))
            .then(b.is_anchor.cmp(&a.is_anchor))
            .then(a.node_pubkey.cmp(&b.node_pubkey)),
    });

    let total = ranked.len();
    let total_pages = if total == 0 {
        0
    } else {
        total.div_ceil(limit)
    };
    let offset = (page - 1).saturating_mul(limit);
    let mut rows: Vec<NodeLeaderboardRow> = ranked
        .into_iter()
        .skip(offset)
        .take(limit)
        .enumerate()
        .map(|(idx, agg)| {
            agg.to_row(
                offset + idx + 1,
                &today,
                profiles.resolve_node_name(&agg.node_pubkey),
            )
        })
        .collect();
    let on_page: Vec<&str> = rows.iter().map(|r| r.node_pubkey.as_str()).collect();
    let mut bios = crate::db::statements::bios_of(conn, &policy.trust, &on_page)?;
    for r in &mut rows {
        r.bio = bios.remove(&r.node_pubkey).unwrap_or_default();
    }

    Ok(NodeStatsResponse {
        api_version: 1,
        today,
        timezone: "Asia/Shanghai".to_string(),
        generated_at: unix_ms_to_rfc3339_utc(now_ms),
        sort: sort.as_str().to_string(),
        totals: NodeStatsTotals {
            today_active_nodes,
            today_anchor_nodes,
            today_public_community_nodes,
            today_nat_community_nodes,
            lifetime_verified_nodes: total,
            active_anchors: policy.trust.anchors.len(),
            total_valid_submissions,
            total_votes_relayed,
            total_skips_reported,
            total_saved_ms_reported,
        },
        history,
        versions,
        suites,
        today_active_list,
        rows,
        pagination: NodeLeaderboardPagination {
            page,
            limit,
            total,
            total_pages,
        },
        federation: NodeStatsFederationMeta {
            reporting_anchors: reporting_anchors.len(),
            total_census_rollups,
            nodes_root_hash,
            stats_root_hash,
            events_root_xor,
        },
    })
}

/// Lightweight lookup of witnessed census node pubkeys and canonical `bridge_pubkey -> owner_node_pubkey`
/// mappings (used by `/api/localMonitor` to resolve bridge event authors & clickable drawer targets).
pub fn resolve_census_nodes_and_bridges<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
) -> Result<(HashSet<String>, HashMap<String, String>)> {
    let mut known_nodes: HashSet<String> = HashSet::new();
    for a in &policy.trust.anchors {
        if !policy.trust.is_banned(a) {
            known_nodes.insert(a.clone());
        }
    }
    for s in &policy.trust.seed_pubkeys {
        if !policy.trust.is_banned(s) {
            known_nodes.insert(s.clone());
        }
    }
    let mut bridge_claims: HashMap<String, (String, u64, String)> = HashMap::new();
    let mut verified_binds: HashMap<(String, String, String), bool> = HashMap::new();
    conn.query_each(
        "SELECT stat_date, anchor_pubkey, node_pubkey, bridge_pubkey,
                last_seen_ms, bridge_pubkey_b64, bridge_bind_sig
         FROM daily_node_census
         ORDER BY stat_date ASC, anchor_pubkey ASC, node_pubkey ASC",
        sql_params![],
        |r| {
            let stat_date: String = r.get(0)?;
            let anchor_pk: String = r.get(1)?;
            if !policy.is_node_eligible(&anchor_pk) {
                return Ok(());
            }
            let node_pk: String = r.get(2)?;
            let bridge_pk: String = r.get(3)?;
            if policy.trust.is_banned(&node_pk) || policy.trust.is_banned(&bridge_pk) {
                return Ok(());
            }
            known_nodes.insert(node_pk.clone());
            let last_seen_ms = r.get::<i64>(4)?.max(0) as u64;
            let bridge_pk_b64: String = r.get(5)?;
            let bridge_bind_sig: String = r.get(6)?;
            if !bridge_pk.is_empty() && !policy.trust.is_anchor(&bridge_pk) {
                let vouched_unit = policy
                    .trust
                    .unit_of
                    .get(&bridge_pk)
                    .map(String::as_str)
                    == Some(node_pk.as_str());
                let bind_verified = vouched_unit
                    || (!bridge_pk_b64.is_empty()
                        && !bridge_bind_sig.is_empty()
                        && !policy.network_id.is_empty()
                        && *verified_binds
                            .entry((bridge_pk.clone(), node_pk.clone(), bridge_bind_sig.clone()))
                            .or_insert_with(|| {
                                verify_node_bridge_bind(
                                    &bridge_pk_b64,
                                    &bridge_pk,
                                    &policy.network_id,
                                    &node_pk,
                                    &bridge_bind_sig,
                                )
                                .is_ok()
                            }));
                if bind_verified {
                    let cand = (stat_date, last_seen_ms, node_pk);
                    let replace = match bridge_claims.get(&bridge_pk) {
                        None => true,
                        Some(cur) => cand > *cur,
                    };
                    if replace {
                        bridge_claims.insert(bridge_pk, cand);
                    }
                }
            }
            Ok(())
        },
    )?;

    let mut bridge_owner: HashMap<String, String> = HashMap::new();
    for (bpk, (_, _, npk)) in bridge_claims {
        bridge_owner.insert(bpk, npk);
    }
    for (key, anchor) in &policy.trust.unit_of {
        if key != anchor && !policy.trust.is_banned(key) && !policy.trust.is_banned(anchor) {
            bridge_owner.insert(key.clone(), anchor.clone());
        }
    }
    Ok((known_nodes, bridge_owner))
}

pub fn query_node_contribution<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    node_pubkey: &str,
    now_ms: u64,
    days: usize,
) -> Result<Option<NodeContributionResponse>> {
    query_node_contribution_paginated(conn, policy, node_pubkey, now_ms, days, None, 20, None)
}

#[allow(clippy::too_many_arguments)]
pub fn query_node_contribution_paginated<C: DbConn + ?Sized>(
    conn: &C,
    policy: &StatsPolicyFilter,
    node_pubkey: &str,
    now_ms: u64,
    days: usize,
    cursor: Option<&(i64, String)>,
    limit: usize,
    shared: SharedNodeAggregates<'_>,
) -> Result<Option<NodeContributionResponse>> {
    let _snap = ReadSnapshotGuard::enter(conn)?;
    let days = days.clamp(1, 90);
    let limit = limit.clamp(1, 50);
    let today = unix_ms_to_cst_date(now_ms);
    let dates = last_n_cst_dates(now_ms, days);
    let nodes = node_aggregates(conn, policy, shared)?;
    let Some(agg) = nodes.get(node_pubkey) else {
        return Ok(None);
    };
    let profiles = crate::db::profiles::load_display_profiles_for_subjects(
        conn,
        &policy.trust,
        None,
        &[node_pubkey.to_string()],
        &[],
    )?;

    let history: Vec<NodeDailyContribRow> = dates
        .into_iter()
        .map(|d| {
            let (online, reach, wcnt) = match agg.days_seen.get(&d) {
                Some((r, set)) => (true, r.as_str().to_string(), set.len()),
                None => (false, "-".to_string(), 0),
            };
            let (skips, saved_ms) = agg.daily_skips.get(&d).copied().unwrap_or((0, 0));
            NodeDailyContribRow {
                date: d.clone(),
                online,
                reachability: reach,
                witness_count: wcnt,
                submissions: agg.daily_submissions.get(&d).copied().unwrap_or(0),
                votes: agg.daily_votes.get(&d).copied().unwrap_or(0),
                skips,
                saved_ms,
            }
        })
        .collect();

    let mut author_keys: HashSet<String> = HashSet::new();
    author_keys.insert(agg.node_pubkey.clone());
    for b in &agg.bound_bridges {
        author_keys.insert(b.clone());
    }

    let skips_map = crate::db::stats::load_clamped_skips_map(conn, policy)?;
    let mut total_segments = 0u64;
    let fetch_per_key = (limit + 1) as i64;
    let mut recent_segments: Vec<NodeRecentSegment> = Vec::new();

    for key in &author_keys {
        let cnt_for_key: i64 = conn.query_row(
            "SELECT COUNT(*) FROM segments_view WHERE origin != 'genesis' AND author = ?1",
            sql_params![key],
            |r| r.get(0),
        )?;
        total_segments = total_segments.saturating_add(cnt_for_key.max(0) as u64);

        let mut push_row = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
            let uuid: String = r.get(0)?;
            let video_id: String = r.get(1)?;
            let cid: String = r.get(2)?;
            let start_ms: i64 = r.get(3)?;
            let end_ms: i64 = r.get(4)?;
            let category: String = r.get(5)?;
            let action_type: String = r.get(6)?;
            let origin: String = r.get(7)?;
            let votes: i64 = r.get(8)?;
            let hidden: i64 = r.get(9)?;
            let base_views = r.get::<i64>(10)?.max(0) as u64;
            let time_submitted: i64 = r.get(11)?;

            let fed_skips = skips_map.get(&uuid).copied().unwrap_or(0);
            let status = if hidden != 0 {
                "hidden"
            } else if votes <= -2 {
                "downvoted"
            } else {
                "visible"
            };
            recent_segments.push(NodeRecentSegment {
                uuid,
                video_id,
                cid,
                start_time: start_ms as f64 / 1000.0,
                end_time: end_ms as f64 / 1000.0,
                category,
                action_type,
                origin,
                time_submitted,
                skips: base_views.saturating_add(fed_skips),
                status: status.to_string(),
            });
            Ok(())
        };

        if let Some((c_ts, ref c_id)) = cursor {
            conn.query_each(
                "SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                        origin, votes, hidden, views, time_submitted_ms
                 FROM segments_view
                 WHERE origin != 'genesis'
                   AND author = ?1
                   AND time_submitted_ms <= ?2
                   AND (time_submitted_ms < ?2 OR segment_id > ?3)
                 ORDER BY time_submitted_ms DESC, segment_id ASC
                 LIMIT ?4",
                sql_params![key, *c_ts, c_id, fetch_per_key],
                &mut push_row,
            )?;
        } else {
            conn.query_each(
                "SELECT segment_id, video_id, cid, start_ms, end_ms, category, action_type,
                        origin, votes, hidden, views, time_submitted_ms
                 FROM segments_view
                 WHERE origin != 'genesis' AND author = ?1
                 ORDER BY time_submitted_ms DESC, segment_id ASC
                 LIMIT ?2",
                sql_params![key, fetch_per_key],
                &mut push_row,
            )?;
        }
    }

    recent_segments.sort_by(|a, b| {
        b.time_submitted
            .cmp(&a.time_submitted)
            .then(a.uuid.cmp(&b.uuid))
    });
    let has_more = recent_segments.len() > limit;
    recent_segments.truncate(limit);
    let next_cursor = if has_more {
        recent_segments
            .last()
            .map(|last| crate::db::stats::format_segment_cursor(last.time_submitted, &last.uuid))
    } else {
        None
    };

    let node_name = profiles.resolve_node_name(&agg.node_pubkey);
    Ok(Some(NodeContributionResponse {
        api_version: 1,
        generated_at: unix_ms_to_rfc3339_utc(now_ms),
        node: agg.to_row(1, &today, node_name),
        total_active_anchors: policy.trust.anchors.len(),
        history,
        recent_segments,
        has_more,
        next_cursor,
        total_segments,
    }))
}
