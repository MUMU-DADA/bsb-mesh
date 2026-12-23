pub mod backend;
pub mod export;
pub mod genesis;
pub mod node_census;
pub mod profiles;
pub mod repo;
pub mod statements;
pub mod stats;
pub mod traits;

use crate::config::Config;
use crate::council::{ChainState, CouncilEvent, CouncilRules};
use crate::crypto::{parse_hex_32, NodeKeyPair};
use crate::db::backend::{DbConn, DbConnExt, SqlDialect, SqlParam, StorageBackendKind};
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
use crate::db::traits::{
    CouncilStore, EventStore, GenesisStore, NodeCensusStore, ProfileStore, RecentEventRow,
    SegmentViewStore, StatsStore,
};
use crate::logging::{RequestPart, RequestTimer};
use crate::network::NetworkParams;
use crate::protocol::{
    now_unix_ms, parse_cst_date, unix_ms_to_cst_date, DailySkipEntry, EventKind, EventOrigin,
    NodeCensusEntry, ProfileSubjectKind, ScopedReconcileIndex, SignedDisplayProfile, SignedEvent,
    SignedNodeCensusRollup, SignedStatsRollup, TrustAction,
};
use crate::sql_params;
use crate::trust::{MembershipRules, TrustSnapshot};
use anyhow::{bail, Context, Result};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::{mpsc, oneshot, Semaphore};
use tracing::{error, info, warn};

pub fn apply_pragmas(conn: &Connection, read_only: bool) -> rusqlite::Result<()> {
    conn.busy_timeout(std::time::Duration::from_millis(5000))?;
    let low_mem = crate::config::is_low_memory_host();
    match (read_only, low_mem) {
        (true, true) => {
            conn.execute_batch(
                "PRAGMA query_only = ON;
                 PRAGMA temp_store = FILE;
                 PRAGMA mmap_size = 0;
                 PRAGMA cache_size = -2048;",
            )?;
        }
        (false, true) => {
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA temp_store = FILE;
                 PRAGMA mmap_size = 0;
                 PRAGMA cache_size = -4096;
                 PRAGMA foreign_keys = OFF;",
            )?;
        }
        (true, false) => {
            conn.execute_batch(
                "PRAGMA query_only = ON;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA mmap_size = 67108864;
                 PRAGMA cache_size = -8192;",
            )?;
        }
        (false, false) => {
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA mmap_size = 67108864;
                 PRAGMA cache_size = -8192;
                 PRAGMA foreign_keys = OFF;",
            )?;
        }
    }
    Ok(())
}

/// Create all SQLite base tables with primary keys only (no secondary indexes).
///
/// Used both by [`init_schema`] and by the fresh-database `import-genesis` staging path, which
/// bulk-loads 480k+ rows before creating the secondary indexes sequentially via sorted B-tree
/// builds.
pub(crate) fn init_base_tables_sqlite(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS genesis_lock_categories (
            scope TEXT NOT NULL DEFAULT 'Bilibili',
            video_id TEXT NOT NULL,
            category TEXT NOT NULL,
            action_type TEXT NOT NULL DEFAULT 'skip',
            reason TEXT NOT NULL DEFAULT '',
            service TEXT NOT NULL DEFAULT 'Bilibili',
            PRIMARY KEY (scope, video_id, category, action_type, service)
        );

        -- Derived lookup index for `/api/lockCategories/{prefix}` (kept outside genesis tables so
        -- `genesis_hash` v2 remains byte-for-byte unchanged).
        CREATE TABLE IF NOT EXISTS lock_category_hashes (
            video_id TEXT PRIMARY KEY,
            hash_full TEXT NOT NULL,
            hash_prefix4 TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS genesis_vip_users (
            scope TEXT NOT NULL DEFAULT 'Bilibili',
            legacy_user_id TEXT NOT NULL,
            PRIMARY KEY (scope, legacy_user_id)
        );

        -- Public keys by key_id (`SHA-256("bsb-mesh:key-id:v2:" || pk)`).
        -- Invariant: every author stored in `events`, `events_set_aside`, or `stats_rollups` has a row here.
        CREATE TABLE IF NOT EXISTS keys (
            key_id TEXT PRIMARY KEY,
            suite INTEGER NOT NULL,
            pubkey BLOB NOT NULL
        );

        -- Append-only signed protocol event log
        CREATE TABLE IF NOT EXISTS events (
            ingest_seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            v INTEGER NOT NULL,
            kind TEXT NOT NULL,
            origin TEXT NOT NULL,
            author TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            received_at INTEGER NOT NULL DEFAULT 0,
            bucket4 TEXT NOT NULL DEFAULT '',
            payload_json TEXT NOT NULL,
            pow_nonce INTEGER NOT NULL,
            sig TEXT NOT NULL,
            target_uuid TEXT,
            video_id TEXT,
            legacy_user_hash TEXT,
            scope TEXT NOT NULL DEFAULT 'Bilibili'
        );

        -- Events that do not satisfy the network definition the node works under (see
        -- `repo::align_events_with_network_pow`). Not read by anything else.
        CREATE TABLE IF NOT EXISTS events_set_aside (
            event_id TEXT PRIMARY KEY,
            v INTEGER NOT NULL,
            kind TEXT NOT NULL,
            origin TEXT NOT NULL,
            author TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            received_at INTEGER NOT NULL DEFAULT 0,
            bucket4 TEXT NOT NULL DEFAULT '',
            payload_json TEXT NOT NULL,
            pow_nonce INTEGER NOT NULL,
            sig TEXT NOT NULL,
            target_uuid TEXT,
            video_id TEXT,
            legacy_user_hash TEXT,
            scope TEXT NOT NULL DEFAULT 'Bilibili'
        );

        -- (Databases written before rule set 3 also hold `trust_source_snapshots`, the cache of
        -- subscribed trust lists. Nothing reads it any more; it is left alone.)

        -- Deterministic materialized query view for millisecond BSB reads.
        -- Genesis rows (`has_genesis_base = 1`) carry read-only `base_*` baseline columns so
        -- `genesis_hash` v2 and deterministic recomputation work without a duplicate physical table.
        CREATE TABLE IF NOT EXISTS segments_view (
            segment_id TEXT PRIMARY KEY,
            video_id TEXT NOT NULL,
            cid TEXT NOT NULL DEFAULT '',
            hash_full TEXT NOT NULL,
            hash_prefix4 TEXT NOT NULL,
            start_ms INTEGER NOT NULL,
            end_ms INTEGER NOT NULL,
            video_duration_ms INTEGER NOT NULL DEFAULT 0,
            category TEXT NOT NULL,
            action_type TEXT NOT NULL DEFAULT 'skip',
            description TEXT NOT NULL DEFAULT '',
            service TEXT NOT NULL DEFAULT 'Bilibili',
            author TEXT NOT NULL DEFAULT '',
            contributor_id TEXT NOT NULL DEFAULT '',
            origin TEXT NOT NULL DEFAULT 'genesis',
            votes INTEGER NOT NULL DEFAULT 0,
            vote_score REAL NOT NULL DEFAULT 0.0,
            locked INTEGER NOT NULL DEFAULT 0,
            hidden INTEGER NOT NULL DEFAULT 0,
            views INTEGER NOT NULL DEFAULT 0,
            time_submitted_ms INTEGER NOT NULL DEFAULT 0,
            has_genesis_base INTEGER NOT NULL DEFAULT 0,
            base_cid TEXT NOT NULL DEFAULT '',
            base_category TEXT NOT NULL DEFAULT '',
            base_service TEXT NOT NULL DEFAULT '',
            base_votes INTEGER NOT NULL DEFAULT 0,
            base_locked INTEGER NOT NULL DEFAULT 0,
            base_hidden INTEGER NOT NULL DEFAULT 0,
            base_shadow_hidden INTEGER NOT NULL DEFAULT 0,
            base_views INTEGER NOT NULL DEFAULT 0
        );

        -- Optional contributor display names (imported from userNames.csv if present)
        CREATE TABLE IF NOT EXISTS user_names (
            scope TEXT NOT NULL DEFAULT 'Bilibili',
            public_user_id TEXT NOT NULL,
            user_name TEXT NOT NULL,
            PRIMARY KEY (scope, public_user_id)
        );

        -- Persisted immutable genesis stats baseline aggregates (rebuilt at import-genesis /
        -- first migration so 10M+ row databases start in O(1) without scanning `segments_view`).
        CREATE TABLE IF NOT EXISTS genesis_stats_scalars (
            scope TEXT PRIMARY KEY,
            all_segments INTEGER NOT NULL,
            not_hidden_segments INTEGER NOT NULL,
            all_base_views TEXT NOT NULL,
            visible_segments INTEGER NOT NULL,
            visible_base_skips INTEGER NOT NULL,
            visible_base_saved_ms INTEGER NOT NULL,
            all_videos_count INTEGER NOT NULL,
            visible_videos_count INTEGER NOT NULL,
            visible_contributors_count INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS genesis_stats_categories (
            scope TEXT NOT NULL,
            category TEXT NOT NULL,
            visible_segments INTEGER NOT NULL,
            PRIMARY KEY (scope, category)
        );

        CREATE TABLE IF NOT EXISTS genesis_stats_daily (
            scope TEXT NOT NULL,
            stat_date TEXT NOT NULL,
            visible_submissions INTEGER NOT NULL,
            PRIMARY KEY (scope, stat_date)
        );

        -- How many genesis segments a video has, for the videos the statistics asked about.
        -- Only a cache: filled while running, dropped when the genesis data changes.
        CREATE TABLE IF NOT EXISTS genesis_video_counts (
            scope TEXT NOT NULL,
            video_id TEXT NOT NULL,
            all_cnt INTEGER NOT NULL,
            visible_cnt INTEGER NOT NULL,
            PRIMARY KEY (scope, video_id)
        ) WITHOUT ROWID;

        CREATE TABLE IF NOT EXISTS genesis_stats_contributors (
            scope TEXT NOT NULL,
            contributor_id TEXT NOT NULL,
            visible_submissions INTEGER NOT NULL,
            base_skips INTEGER NOT NULL,
            base_saved_ms INTEGER NOT NULL,
            PRIMARY KEY (scope, contributor_id)
        ) WITHOUT ROWID;

        -- This node's own raw skip counters. They only become part of any total once they are
        -- published in a signed rollup; `daily_skip_counters` holds exactly what was published, for
        -- this node like for every other, so a node counts of itself what its peers count of it.
        CREATE TABLE IF NOT EXISTS local_skip_counters (
            service TEXT NOT NULL DEFAULT 'Bilibili',
            stat_date TEXT NOT NULL,
            segment_id TEXT NOT NULL,
            skip_count INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (service, stat_date, segment_id)
        );

        -- Verified signed daily stats rollups (LWW-CRDT per (service, stat_date, node_pubkey))
        CREATE TABLE IF NOT EXISTS stats_rollups (
            service TEXT NOT NULL DEFAULT 'Bilibili',
            stat_date TEXT NOT NULL,
            node_pubkey TEXT NOT NULL,
            rev INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            rollup_hash TEXT NOT NULL,
            raw_json TEXT NOT NULL,
            recv_seq INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (service, stat_date, node_pubkey)
        );

        -- Per-site, per-node, per-day, per-segment skip counters (authoritative federated G-Counter state)
        CREATE TABLE IF NOT EXISTS daily_skip_counters (
            service TEXT NOT NULL DEFAULT 'Bilibili',
            stat_date TEXT NOT NULL,
            node_pubkey TEXT NOT NULL,
            segment_id TEXT NOT NULL,
            skip_count INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (service, stat_date, node_pubkey, segment_id)
        );

        -- Local anchor's raw witnessed live nodes before/after daily census signing
        CREATE TABLE IF NOT EXISTS local_node_witnesses (
            stat_date TEXT NOT NULL,
            node_pubkey TEXT NOT NULL,
            bridge_pubkey TEXT NOT NULL,
            suite INTEGER NOT NULL,
            version TEXT NOT NULL,
            reachability TEXT NOT NULL,
            public_url TEXT NOT NULL DEFAULT '',
            last_seen_ms INTEGER NOT NULL,
            dirty INTEGER NOT NULL DEFAULT 1,
            bridge_pubkey_b64 TEXT NOT NULL DEFAULT '',
            bridge_bind_sig TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (stat_date, node_pubkey)
        );

        -- Verified signed daily node census rollups (LWW-CRDT per (stat_date, anchor_pubkey))
        CREATE TABLE IF NOT EXISTS node_census_rollups (
            stat_date TEXT NOT NULL,
            anchor_pubkey TEXT NOT NULL,
            rev INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            rollup_hash TEXT NOT NULL,
            raw_json TEXT NOT NULL,
            recv_seq INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (stat_date, anchor_pubkey)
        );

        -- Materialized per-day, per-anchor witnessed node entries (authoritative federated state)
        CREATE TABLE IF NOT EXISTS daily_node_census (
            stat_date TEXT NOT NULL,
            anchor_pubkey TEXT NOT NULL,
            node_pubkey TEXT NOT NULL,
            bridge_pubkey TEXT NOT NULL,
            suite INTEGER NOT NULL,
            version TEXT NOT NULL,
            reachability TEXT NOT NULL,
            public_url TEXT NOT NULL DEFAULT '',
            last_seen_ms INTEGER NOT NULL,
            bridge_pubkey_b64 TEXT NOT NULL DEFAULT '',
            bridge_bind_sig TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (stat_date, anchor_pubkey, node_pubkey)
        );

        -- Mutable signed display-name overlay (presentation-only; never mutates genesis user_names)
        CREATE TABLE IF NOT EXISTS display_profiles (
            subject_kind TEXT NOT NULL,
            subject_id TEXT NOT NULL,
            display_name TEXT NOT NULL,
            rev INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            signer_pubkey TEXT NOT NULL,
            profile_hash TEXT NOT NULL,
            raw_json TEXT NOT NULL,
            recv_seq INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (subject_kind, subject_id, signer_pubkey)
        );

        -- Signed statements (presentation only): the latest one per kind and signer
        CREATE TABLE IF NOT EXISTS statements (
            kind TEXT NOT NULL,
            signer TEXT NOT NULL,
            rev INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL DEFAULT 0,
            live INTEGER NOT NULL DEFAULT 1,
            hash TEXT NOT NULL,
            raw_json TEXT NOT NULL,
            recv_seq INTEGER NOT NULL,
            PRIMARY KEY (kind, signer)
        );

        -- Federation peer sync cursor & health state
        CREATE TABLE IF NOT EXISTS peer_cursors (
            peer_url TEXT PRIMARY KEY,
            peer_pubkey TEXT NOT NULL DEFAULT '',
            last_seq INTEGER NOT NULL DEFAULT 0,
            last_sync_ms INTEGER NOT NULL DEFAULT 0,
            fail_count INTEGER NOT NULL DEFAULT 0,
            bad_score INTEGER NOT NULL DEFAULT 0
        );

        -- Which unpinned peer a record of an unknown author first came from (this node's own
        -- notes; never passed on, no part of what nodes agree on)
        CREATE TABLE IF NOT EXISTS event_sources (
            event_id TEXT PRIMARY KEY,
            peer_url TEXT NOT NULL,
            received_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_event_sources_peer ON event_sources(peer_url);
        "#,
    )
}

/// Create all secondary and partial indexes on a SQLite database (idempotent).
pub(crate) fn init_secondary_indexes_sqlite(conn: &Connection) -> rusqlite::Result<()> {
    init_secondary_indexes_sqlite_with_progress(conn, detect_sqlite_covering_index(conn)?, false)
}

pub(crate) fn detect_sqlite_covering_index(conn: &Connection) -> rusqlite::Result<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_seg_prefix_cover'",
            [],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false))
}

pub(crate) fn init_secondary_indexes_sqlite_with_progress(
    conn: &Connection,
    hdd_covering_index: bool,
    log_progress: bool,
) -> rusqlite::Result<()> {
    conn.execute_batch(
        "DROP INDEX IF EXISTS idx_gen_vid;
         DROP INDEX IF EXISTS idx_gen_legacy_user;
         DROP INDEX IF EXISTS idx_seg_contributor;",
    )?;
    let old_author_idx: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_seg_author_all'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if matches!(old_author_idx, Some(ref s) if !s.contains("origin != 'genesis'")) {
        conn.execute("DROP INDEX idx_seg_author_all", [])?;
    }

    conn.execute_batch(
        r#"
        CREATE INDEX IF NOT EXISTS idx_glc_video ON genesis_lock_categories(video_id);
        CREATE INDEX IF NOT EXISTS idx_gvip_uid ON genesis_vip_users(legacy_user_id);
        CREATE INDEX IF NOT EXISTS idx_unames_uid ON user_names(public_user_id);
        CREATE INDEX IF NOT EXISTS idx_gsc_subs
            ON genesis_stats_contributors(scope, visible_submissions DESC, base_saved_ms DESC, base_skips DESC, contributor_id ASC);
        CREATE INDEX IF NOT EXISTS idx_gsc_saved
            ON genesis_stats_contributors(scope, base_saved_ms DESC, base_skips DESC, visible_submissions DESC, contributor_id ASC);
        CREATE INDEX IF NOT EXISTS idx_gsc_skips
            ON genesis_stats_contributors(scope, base_skips DESC, base_saved_ms DESC, visible_submissions DESC, contributor_id ASC);

        CREATE INDEX IF NOT EXISTS idx_lock_hash4 ON lock_category_hashes(hash_prefix4);

        CREATE INDEX IF NOT EXISTS idx_ev_author ON events(author);
        CREATE INDEX IF NOT EXISTS idx_ev_origin ON events(origin);
        CREATE INDEX IF NOT EXISTS idx_ev_target ON events(target_uuid);
        CREATE INDEX IF NOT EXISTS idx_ev_kind_author ON events(kind, author);
        CREATE INDEX IF NOT EXISTS idx_ev_video ON events(video_id);
        CREATE INDEX IF NOT EXISTS idx_ev_author_kind_recv
            ON events(author, kind, received_at);
        CREATE INDEX IF NOT EXISTS idx_ev_bucket_eid
            ON events(bucket4, event_id);
        CREATE INDEX IF NOT EXISTS idx_ev_scope_seq
            ON events(scope, ingest_seq);
        CREATE INDEX IF NOT EXISTS idx_ev_scope_bucket_eid
            ON events(scope, bucket4, event_id);
        CREATE INDEX IF NOT EXISTS idx_ev_target_author ON events(target_uuid, author);
        CREATE INDEX IF NOT EXISTS idx_ev_legacy_user
            ON events(legacy_user_hash) WHERE legacy_user_hash IS NOT NULL;

        CREATE INDEX IF NOT EXISTS idx_seg_non_genesis
            ON segments_view(segment_id) WHERE origin != 'genesis';
        CREATE INDEX IF NOT EXISTS idx_seg_author_all
            ON segments_view(author) WHERE origin != 'genesis';
        CREATE INDEX IF NOT EXISTS idx_seg_contrib_fed_time
            ON segments_view(contributor_id, time_submitted_ms DESC, segment_id ASC)
            WHERE origin != 'genesis';
        CREATE INDEX IF NOT EXISTS idx_seg_author_fed_time
            ON segments_view(author, time_submitted_ms DESC, segment_id ASC)
            WHERE origin != 'genesis';

        CREATE INDEX IF NOT EXISTS idx_rollups_date ON stats_rollups(stat_date);
        CREATE INDEX IF NOT EXISTS idx_rollups_service_date ON stats_rollups(service, stat_date);
        CREATE INDEX IF NOT EXISTS idx_rollups_recv_seq ON stats_rollups(recv_seq);
        CREATE INDEX IF NOT EXISTS idx_daily_skips_date ON daily_skip_counters(stat_date);
        CREATE INDEX IF NOT EXISTS idx_daily_skips_service_date ON daily_skip_counters(service, stat_date);
        CREATE INDEX IF NOT EXISTS idx_daily_skips_seg ON daily_skip_counters(segment_id);

        CREATE INDEX IF NOT EXISTS idx_node_census_rollups_date ON node_census_rollups(stat_date);
        CREATE INDEX IF NOT EXISTS idx_node_census_rollups_seq ON node_census_rollups(recv_seq);
        CREATE INDEX IF NOT EXISTS idx_daily_node_census_date ON daily_node_census(stat_date);
        CREATE INDEX IF NOT EXISTS idx_daily_node_census_node ON daily_node_census(node_pubkey);

        CREATE INDEX IF NOT EXISTS idx_display_profiles_seq ON display_profiles(recv_seq);
        CREATE INDEX IF NOT EXISTS idx_display_profiles_subject ON display_profiles(subject_kind, subject_id);
        CREATE INDEX IF NOT EXISTS idx_display_profiles_signer ON display_profiles(signer_pubkey);
        CREATE INDEX IF NOT EXISTS idx_statements_seq ON statements(recv_seq);
        "#,
    )?;

    // Upgrade legacy rule-set-5 `idx_ev_council` if it does not cover `council.propose`.
    let old_council_idx: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_ev_council'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if matches!(old_council_idx, Some(ref s) if !s.contains("council.propose")) {
        conn.execute("DROP INDEX idx_ev_council", [])?;
    }
    // The records about the anchor list (`council.appoint` and `council.propose`), indexed by
    // (kind, author, network, epoch, created_at); `council.vote` uses `idx_ev_target_author`.
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_ev_council
            ON events(kind, author, json_extract(payload_json, '$.network'), json_extract(payload_json, '$.epoch'), created_at)
            WHERE kind IN ('council.appoint', 'council.propose')",
        [],
    )?;

    if hdd_covering_index {
        conn.execute_batch(
            "DROP INDEX IF EXISTS idx_seg_hash4;
             DROP INDEX IF EXISTS idx_seg_hash8;",
        )?;
    } else {
        let old_hash4_sql: Option<String> = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_seg_hash4'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if matches!(old_hash4_sql, Some(ref s) if !s.contains("service")) {
            conn.execute("DROP INDEX idx_seg_hash4", [])?;
        }
    }

    // Major multi-million-row `segments_view` secondary indexes (built sequentially with optional
    // per-index timing logs during bulk genesis import / P2P bootstrap).
    let mut segment_indexes: Vec<(&str, &str)> = vec![
        (
            "idx_seg_vid_cid",
            "CREATE INDEX IF NOT EXISTS idx_seg_vid_cid
                ON segments_view(video_id, cid) WHERE hidden = 0 AND votes > -2",
        ),
        (
            "idx_seg_category",
            "CREATE INDEX IF NOT EXISTS idx_seg_category
                ON segments_view(category) WHERE hidden = 0 AND votes > -2",
        ),
        (
            "idx_seg_submitted",
            "CREATE INDEX IF NOT EXISTS idx_seg_submitted
                ON segments_view(time_submitted_ms) WHERE hidden = 0 AND votes > -2",
        ),
        (
            "idx_seg_service_vis",
            "CREATE INDEX IF NOT EXISTS idx_seg_service_vis
                ON segments_view(service) WHERE hidden = 0 AND votes > -2",
        ),
        (
            "idx_seg_contributor_all",
            "CREATE INDEX IF NOT EXISTS idx_seg_contributor_all ON segments_view(contributor_id)",
        ),
        (
            "idx_seg_video_all",
            "CREATE INDEX IF NOT EXISTS idx_seg_video_all ON segments_view(video_id, cid)",
        ),
    ];
    if hdd_covering_index {
        segment_indexes.push((
            "idx_seg_prefix_cover",
            "CREATE INDEX IF NOT EXISTS idx_seg_prefix_cover
                ON segments_view(
                    hash_prefix4, action_type, service, video_id, segment_id,
                    cid, hash_full, start_ms, end_ms, video_duration_ms,
                    category, description, votes, vote_score, locked
                ) WHERE hidden = 0 AND votes > -2",
        ));
    } else {
        segment_indexes.push((
            "idx_seg_hash4",
            "CREATE INDEX IF NOT EXISTS idx_seg_hash4
                ON segments_view(hash_prefix4, service, action_type) WHERE hidden = 0 AND votes > -2",
        ));
    }
    // (A database that already served a hard-disk node gets it after the start, see `LATE_INDEXES`:
    // here nobody is answered yet.)
    let labels = format!("CREATE INDEX IF NOT EXISTS {LABEL_INDEX}");
    if !hdd_covering_index || log_progress {
        segment_indexes.push((LABEL_INDEX_NAME, &labels));
    }
    for (idx, (name, ddl)) in segment_indexes.iter().enumerate() {
        let t0 = std::time::Instant::now();
        conn.execute(ddl, [])?;
        if log_progress {
            info!(
                "  ... [{}/{}] built {} in {:.1}s",
                idx + 1,
                segment_indexes.len(),
                name,
                t0.elapsed().as_secs_f64()
            );
        }
    }
    Ok(())
}

/// Synchronize the optional HDD covering index (`idx_seg_prefix_cover`) with `[storage] hdd_covering_index`.
///
/// - When `enabled == true`: drops the redundant `idx_seg_hash4` and creates `idx_seg_prefix_cover`
///   covering all columns read by `/api/skipSegments/{prefix}` across every site so mechanical HDDs
///   perform a single contiguous index scan. The small `idx_seg_full_labels` stays (or is built after
///   the start, see [`LATE_INDEXES`]): in the wide index the labels of one three-digit prefix lie in
///   sixteen places.
/// - When `enabled == false` (default): drops `idx_seg_prefix_cover` if present and ensures composite
///   `idx_seg_hash4(hash_prefix4, service, action_type)` plus compact partial covering index
///   `idx_seg_full_labels` (`action_type = 'full'`) exist so SSD / low-RAM nodes filter cross-site rows
///   purely in the B-tree key and serve `/api/videoLabels/{prefix}` with zero table lookups.
/// - No-op (`0 ms`) when the database is already in the requested state.
pub(crate) fn sync_hdd_covering_index<C: DbConn + ?Sized>(conn: &C, enabled: bool) -> Result<()> {
    let index_def = |name: &str| -> Result<Option<String>> {
        let sql = match conn.dialect() {
            SqlDialect::Sqlite => {
                "SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'index' AND name = ?1 LIMIT 1"
            }
            SqlDialect::Postgres => {
                "SELECT COALESCE(indexdef, '') FROM pg_indexes WHERE schemaname = current_schema() AND indexname = ?1 LIMIT 1"
            }
        };
        conn.query_opt(sql, sql_params![name], |r| r.get::<String>(0))
    };

    let has_cover = index_def("idx_seg_prefix_cover")?.is_some();
    let hash4_def = index_def("idx_seg_hash4")?;
    let has_hash4 = hash4_def.is_some();
    let hash4_has_service = hash4_def
        .as_deref()
        .map(|s| s.contains("service"))
        .unwrap_or(false);
    let has_full_lbl = index_def("idx_seg_full_labels")?.is_some();

    if enabled {
        conn.execute("DROP INDEX IF EXISTS idx_seg_hash8", sql_params![])?;
        if has_cover && !has_hash4 {
            return Ok(());
        }
        let t0 = std::time::Instant::now();
        if has_hash4 {
            conn.execute("DROP INDEX IF EXISTS idx_seg_hash4", sql_params![])?;
        }
        if !has_cover {
            let ddl = match conn.dialect() {
                SqlDialect::Sqlite => {
                    "CREATE INDEX IF NOT EXISTS idx_seg_prefix_cover
                        ON segments_view(
                            hash_prefix4, action_type, service, video_id, segment_id,
                            cid, hash_full, start_ms, end_ms, video_duration_ms,
                            category, description, votes, vote_score, locked
                        ) WHERE hidden = 0 AND votes > -2"
                }
                SqlDialect::Postgres => {
                    "CREATE INDEX IF NOT EXISTS idx_seg_prefix_cover
                        ON segments_view(hash_prefix4, action_type, service)
                        INCLUDE (
                            video_id, segment_id, cid, hash_full, start_ms, end_ms,
                            video_duration_ms, category, description, votes, vote_score, locked
                        ) WHERE hidden = 0 AND votes > -2"
                }
            };
            conn.execute(ddl, sql_params![])?;
            info!(
                "Built optional HDD covering index `idx_seg_prefix_cover` in {:.2}s",
                t0.elapsed().as_secs_f64()
            );
        }
    } else {
        if !has_cover && has_hash4 && hash4_has_service && has_full_lbl {
            return Ok(());
        }
        if has_cover {
            conn.execute("DROP INDEX IF EXISTS idx_seg_prefix_cover", sql_params![])?;
            info!("Dropped optional HDD covering index `idx_seg_prefix_cover`");
        }
        if !has_hash4 || !hash4_has_service {
            let t0 = std::time::Instant::now();
            if has_hash4 {
                conn.execute("DROP INDEX IF EXISTS idx_seg_hash4", sql_params![])?;
            }
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_seg_hash4
                    ON segments_view(hash_prefix4, service, action_type) WHERE hidden = 0 AND votes > -2",
                sql_params![],
            )?;
            info!(
                "Built composite prefix index `idx_seg_hash4(hash_prefix4, service, action_type)` in {:.2}s",
                t0.elapsed().as_secs_f64()
            );
        }
        if !has_full_lbl {
            let t0 = std::time::Instant::now();
            let ddl = match conn.dialect() {
                SqlDialect::Sqlite => LABEL_INDEX,
                SqlDialect::Postgres => LABEL_INDEX_POSTGRES,
            };
            conn.execute(&format!("CREATE INDEX IF NOT EXISTS {ddl}"), sql_params![])?;
            info!(
                "Built partial covering index `idx_seg_full_labels` in {:.2}s",
                t0.elapsed().as_secs_f64()
            );
        }
    }
    Ok(())
}

/// Finds the segments under a prefix of five to eight digits without reading the whole four-digit
/// bucket. `idx_seg_hash4` stays next to it for now, so that the previous version still finds what
/// it needs.
const LONG_PREFIX_INDEX: &str = "idx_seg_hash8
    ON segments_view(hash_prefix4, service, substr(hash_full, 5, 4)) WHERE hidden = 0 AND votes > -2";

/// Finds contributors by their name (`/api/userID`). Without it the whole table is read, page by
/// page all over the disk: more than a minute on a hard disk. A part of a name is still looked for
/// in every name, but the index holds them side by side.
const NAME_INDEX: &str = "idx_unames_name ON user_names(user_name, public_user_id)";

/// A Bilibili contributor's segments in the order they came, with what decides whether they count:
/// the calendar the other network's extension shows (`/api/contributionStats` with `year`) and
/// the list of the person's segments for its skip figures, read in one stretch of the index
/// instead of row by row all over the disk (the biggest account has 27,000 segments).
/// About 71 MB for the main network's half a million Bilibili segments (measured, 2026-12).
const CONTRIBUTOR_INDEX: &str = "idx_seg_bili_contrib
    ON segments_view(contributor_id, time_submitted_ms, hidden, votes, segment_id) WHERE service = 'Bilibili'";

/// The whole-video labels and nothing else, with every column the label endpoints read. The labels
/// of one site under neighbouring hash prefixes lie side by side, so a three-digit prefix is one
/// short piece of it. 43 MB on the main network, 7.6 MB of them Bilibili's (measured, 2026-12).
const LABEL_INDEX: &str = "idx_seg_full_labels
    ON segments_view(
        action_type, service, hash_prefix4, video_id, cid, hash_full,
        category, segment_id, locked, votes, video_duration_ms, hidden
    ) WHERE action_type = 'full' AND hidden = 0 AND votes > -2";
const LABEL_INDEX_POSTGRES: &str = "idx_seg_full_labels
    ON segments_view(action_type, service, hash_prefix4)
    INCLUDE (
        video_id, cid, hash_full, category, segment_id,
        locked, votes, video_duration_ms, hidden
    ) WHERE action_type = 'full' AND hidden = 0 AND votes > -2";
const LABEL_INDEX_NAME: &str = "idx_seg_full_labels";

/// Indexes that are not made at the start, because that means reading large tables while nobody is
/// answered: [`DbHandle::build_late_index`] adds them while the node is running. (The label index
/// is only ever missing where version 0.2.3 or an older one ran with `hdd_covering_index`.)
const LATE_INDEXES: [(&str, &str); 4] = [
    ("idx_seg_hash8", LONG_PREFIX_INDEX),
    ("idx_unames_name", NAME_INDEX),
    ("idx_seg_bili_contrib", CONTRIBUTOR_INDEX),
    (LABEL_INDEX_NAME, LABEL_INDEX),
];

/// Tell SQLite what a new index is like. An index without statistics makes the next `PRAGMA
/// optimize` examine the whole table it belongs to, which on a slow disk keeps the writer busy for
/// more than ten minutes. The numbers are the rows, and how many share the first column, the first
/// two, and so on.
fn note_index_statistics(tx: &dyn DbConn, index: &str) -> Result<()> {
    let there = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_stat1'";
    if tx.query_opt(there, sql_params![], |_| Ok(()))?.is_none() {
        // Nothing was examined yet, so that is still to come for everything.
        return Ok(());
    }
    let (table, stat) = if index == LATE_INDEXES[0].0 {
        // The groups of `idx_seg_hash4`, divided by one more digit.
        let old: Option<String> = tx.query_opt(
            "SELECT stat FROM sqlite_stat1 WHERE idx = 'idx_seg_hash4'",
            sql_params![],
            |r| r.get(0),
        )?;
        let n: Vec<u64> = old.iter().flat_map(|s| s.split(' ')).filter_map(|n| n.parse().ok()).collect();
        let [rows, bucket, site, ..] = n[..] else { return Ok(()) };
        ("segments_view", format!("{rows} {bucket} {site} {}", (site / 16).max(1)))
    } else if index == LATE_INDEXES[2].0 {
        // The Bilibili segments and how many a contributor has on average (read from the new
        // index itself, so the table is not read again).
        let (rows, people): (i64, i64) = tx.query_row(
            "SELECT COUNT(*), COUNT(DISTINCT contributor_id) FROM segments_view INDEXED BY idx_seg_bili_contrib
             WHERE service = 'Bilibili'",
            sql_params![],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let rows = rows.max(1);
        ("segments_view", format!("{rows} {} 1 1 1 1", (rows / people.max(1)).max(1)))
    } else if index == LABEL_INDEX_NAME {
        // The labels, how many a site has, and how many share one four-digit bucket of a site.
        let (rows, sites): (i64, i64) = tx.query_row(
            "SELECT COUNT(*), COUNT(DISTINCT service) FROM segments_view INDEXED BY idx_seg_full_labels
             WHERE action_type = 'full' AND hidden = 0 AND votes > -2",
            sql_params![],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let (rows, a_site) = (rows.max(1), (rows / sites.max(1)).max(1));
        let bucket = (a_site / 65_536).max(1) + 1;
        ("segments_view", format!("{rows} {rows} {a_site} {bucket}{}", " 1".repeat(9)))
    } else {
        let rows = tx.query_opt("SELECT COUNT(*) FROM user_names", sql_params![], |r| r.get::<i64>(0))?;
        ("user_names", format!("{} 2 1", rows.unwrap_or(0)))
    };
    tx.execute("DELETE FROM sqlite_stat1 WHERE idx = ?1", sql_params![index])?;
    tx.execute("INSERT INTO sqlite_stat1(tbl, idx, stat) VALUES (?1, ?2, ?3)", sql_params![table, index, &stat])?;
    Ok(())
}

/// Records that came through a bridge before the column for the user's hash existed.
const UNFILLED_RECORDS: &str = "idx_ev_unfilled";
const IS_UNFILLED: &str = "origin = 'bridge' AND legacy_user_hash IS NULL
        AND json_extract(payload_json, '$.legacy_user_hash') IS NOT NULL";

/// Records in a format other than the present one. (The number is written out, because an index is
/// only used for a condition that is word for word its own.)
fn is_other_format() -> String {
    format!("v != {}", crate::protocol::PROTOCOL_VERSION)
}

fn other_format_index() -> String {
    format!("idx_ev_not_v{}", crate::protocol::PROTOCOL_VERSION)
}

/// What [`init_schema`] does about the two kinds of records at every start. The index is named, so
/// that these can never go back to reading everything unnoticed.
pub fn sql_fill_records() -> String {
    format!(
        "UPDATE events INDEXED BY {UNFILLED_RECORDS}
         SET legacy_user_hash = json_extract(payload_json, '$.legacy_user_hash') WHERE {IS_UNFILLED}"
    )
}

pub fn sql_drop_records_of_other_formats() -> String {
    format!("DELETE FROM events INDEXED BY {} WHERE {}", other_format_index(), is_other_format())
}

pub fn init_schema(conn: &Connection) -> rusqlite::Result<()> {
    apply_pragmas(conn, false)?;
    init_base_tables_sqlite(conn)?;

    // Backward-compatible column migrations for existing v0.1 databases
    let table_has_col = |table: &str, col: &str| -> rusqlite::Result<bool> {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            if r.get::<_, String>(1)? == col {
                return Ok(true);
            }
        }
        Ok(false)
    };

    if !table_has_col("events", "received_at")? {
        conn.execute(
            "ALTER TABLE events ADD COLUMN received_at INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
        conn.execute(
            "UPDATE events SET received_at = created_at WHERE received_at = 0",
            [],
        )?;
    }
    if !table_has_col("events", "bucket4")? {
        conn.execute(
            "ALTER TABLE events ADD COLUMN bucket4 TEXT NOT NULL DEFAULT ''",
            [],
        )?;
        conn.execute(
            "UPDATE events SET bucket4 = substr(event_id, 61, 4) WHERE bucket4 = '' AND length(event_id) = 64",
            [],
        )?;
    }
    if !table_has_col("peer_cursors", "peer_pubkey")? {
        conn.execute(
            "ALTER TABLE peer_cursors ADD COLUMN peer_pubkey TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    if !table_has_col("events", "legacy_user_hash")? {
        conn.execute("ALTER TABLE events ADD COLUMN legacy_user_hash TEXT", [])?;
    }
    if !table_has_col("events", "scope")? {
        conn.execute(
            "ALTER TABLE events ADD COLUMN scope TEXT NOT NULL DEFAULT 'Bilibili'",
            [],
        )?;
    }
    if !table_has_col("events_set_aside", "scope")? {
        conn.execute(
            "ALTER TABLE events_set_aside ADD COLUMN scope TEXT NOT NULL DEFAULT 'Bilibili'",
            [],
        )?;
    }
    if !table_has_col("stats_rollups", "recv_seq")? {
        conn.execute(
            "ALTER TABLE stats_rollups ADD COLUMN recv_seq INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    // Upgrade pre-scope genesis tables to include leading `scope` PK column (atomic via SAVEPOINT).
    let needs_lock_scope = !table_has_col("genesis_lock_categories", "scope")?;
    let needs_vip_scope = !table_has_col("genesis_vip_users", "scope")?;
    let needs_uname_scope = !table_has_col("user_names", "scope")?;
    if needs_lock_scope || needs_vip_scope || needs_uname_scope {
        let primary_scope = genesis::read_genesis_primary_service(conn);
        conn.execute_batch("SAVEPOINT v8_genesis_scope;")?;
        let mig_res = (|| -> rusqlite::Result<()> {
            if needs_lock_scope {
                conn.execute_batch(
                    r#"
                    CREATE TABLE genesis_lock_categories_v8 (
                        scope TEXT NOT NULL DEFAULT 'Bilibili',
                        video_id TEXT NOT NULL,
                        category TEXT NOT NULL,
                        action_type TEXT NOT NULL DEFAULT 'skip',
                        reason TEXT NOT NULL DEFAULT '',
                        service TEXT NOT NULL DEFAULT 'Bilibili',
                        PRIMARY KEY (scope, video_id, category, action_type, service)
                    );
                    "#,
                )?;
                conn.execute(
                    "INSERT INTO genesis_lock_categories_v8 (scope, video_id, category, action_type, reason, service)
                     SELECT ?1, video_id, category, action_type, reason, service FROM genesis_lock_categories",
                    [&primary_scope],
                )?;
                conn.execute_batch(
                    "DROP TABLE genesis_lock_categories;
                     ALTER TABLE genesis_lock_categories_v8 RENAME TO genesis_lock_categories;",
                )?;
            }
            if needs_vip_scope {
                conn.execute_batch(
                    r#"
                    CREATE TABLE genesis_vip_users_v8 (
                        scope TEXT NOT NULL DEFAULT 'Bilibili',
                        legacy_user_id TEXT NOT NULL,
                        PRIMARY KEY (scope, legacy_user_id)
                    );
                    "#,
                )?;
                conn.execute(
                    "INSERT INTO genesis_vip_users_v8 (scope, legacy_user_id)
                     SELECT ?1, legacy_user_id FROM genesis_vip_users",
                    [&primary_scope],
                )?;
                conn.execute_batch(
                    "DROP TABLE genesis_vip_users;
                     ALTER TABLE genesis_vip_users_v8 RENAME TO genesis_vip_users;",
                )?;
            }
            if needs_uname_scope {
                conn.execute_batch(
                    r#"
                    CREATE TABLE user_names_v8 (
                        scope TEXT NOT NULL DEFAULT 'Bilibili',
                        public_user_id TEXT NOT NULL,
                        user_name TEXT NOT NULL,
                        PRIMARY KEY (scope, public_user_id)
                    );
                    "#,
                )?;
                conn.execute(
                    "INSERT INTO user_names_v8 (scope, public_user_id, user_name)
                     SELECT ?1, public_user_id, user_name FROM user_names",
                    [&primary_scope],
                )?;
                conn.execute_batch(
                    "DROP TABLE user_names;
                     ALTER TABLE user_names_v8 RENAME TO user_names;",
                )?;
            }
            Ok(())
        })();
        match mig_res {
            Ok(()) => conn.execute_batch("RELEASE SAVEPOINT v8_genesis_scope;")?,
            Err(e) => {
                let _ = conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT v8_genesis_scope; RELEASE SAVEPOINT v8_genesis_scope;",
                );
                return Err(e);
            }
        }
    }
    // Upgrade pre-v8 stats tables to include leading `service` PK column (atomic via SAVEPOINT).
    let needs_local_svc = !table_has_col("local_skip_counters", "service")?;
    let needs_rollups_svc = !table_has_col("stats_rollups", "service")?;
    let needs_daily_svc = !table_has_col("daily_skip_counters", "service")?;
    if needs_local_svc || needs_rollups_svc || needs_daily_svc {
        conn.execute_batch("SAVEPOINT v8_stats_service;")?;
        let mig_res = (|| -> rusqlite::Result<()> {
            if needs_local_svc {
                conn.execute_batch(
                    r#"
                    CREATE TABLE local_skip_counters_v8 (
                        service TEXT NOT NULL DEFAULT 'Bilibili',
                        stat_date TEXT NOT NULL,
                        segment_id TEXT NOT NULL,
                        skip_count INTEGER NOT NULL DEFAULT 0,
                        updated_at INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY (service, stat_date, segment_id)
                    );
                    INSERT INTO local_skip_counters_v8 (service, stat_date, segment_id, skip_count, updated_at)
                    SELECT 'Bilibili', stat_date, segment_id, skip_count, updated_at FROM local_skip_counters;
                    DROP TABLE local_skip_counters;
                    ALTER TABLE local_skip_counters_v8 RENAME TO local_skip_counters;
                    "#,
                )?;
            }
            if needs_rollups_svc {
                conn.execute_batch(
                    r#"
                    CREATE TABLE stats_rollups_v8 (
                        service TEXT NOT NULL DEFAULT 'Bilibili',
                        stat_date TEXT NOT NULL,
                        node_pubkey TEXT NOT NULL,
                        rev INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL,
                        rollup_hash TEXT NOT NULL,
                        raw_json TEXT NOT NULL,
                        recv_seq INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY (service, stat_date, node_pubkey)
                    );
                    INSERT INTO stats_rollups_v8 (service, stat_date, node_pubkey, rev, updated_at, rollup_hash, raw_json, recv_seq)
                    SELECT 'Bilibili', stat_date, node_pubkey, rev, updated_at, rollup_hash, raw_json, recv_seq FROM stats_rollups;
                    DROP TABLE stats_rollups;
                    ALTER TABLE stats_rollups_v8 RENAME TO stats_rollups;
                    "#,
                )?;
            }
            if needs_daily_svc {
                conn.execute_batch(
                    r#"
                    CREATE TABLE daily_skip_counters_v8 (
                        service TEXT NOT NULL DEFAULT 'Bilibili',
                        stat_date TEXT NOT NULL,
                        node_pubkey TEXT NOT NULL,
                        segment_id TEXT NOT NULL,
                        skip_count INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL,
                        PRIMARY KEY (service, stat_date, node_pubkey, segment_id)
                    );
                    INSERT INTO daily_skip_counters_v8 (service, stat_date, node_pubkey, segment_id, skip_count, updated_at)
                    SELECT 'Bilibili', stat_date, node_pubkey, segment_id, skip_count, updated_at FROM daily_skip_counters;
                    DROP TABLE daily_skip_counters;
                    ALTER TABLE daily_skip_counters_v8 RENAME TO daily_skip_counters;
                    "#,
                )?;
            }
            Ok(())
        })();
        match mig_res {
            Ok(()) => conn.execute_batch("RELEASE SAVEPOINT v8_stats_service;")?,
            Err(e) => {
                let _ = conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT v8_stats_service; RELEASE SAVEPOINT v8_stats_service;",
                );
                return Err(e);
            }
        }
    }
    // Upgrade legacy 2-column PK `display_profiles(subject_kind, subject_id)` to the commutative
    // 3-column PK `(subject_kind, subject_id, signer_pubkey)` (idempotent).
    {
        let mut signer_is_pk = false;
        let mut stmt = conn.prepare("PRAGMA table_info(display_profiles)")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let name: String = r.get(1)?;
            let pk_pos: i64 = r.get(5)?;
            if name == "signer_pubkey" && pk_pos > 0 {
                signer_is_pk = true;
                break;
            }
        }
        drop(rows);
        drop(stmt);
        if !signer_is_pk {
            conn.execute_batch("SAVEPOINT v8_display_profiles_pk;")?;
            let mig_res = conn.execute_batch(
                r#"
                CREATE TABLE display_profiles_v2 (
                    subject_kind TEXT NOT NULL,
                    subject_id TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    rev INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    signer_pubkey TEXT NOT NULL,
                    profile_hash TEXT NOT NULL,
                    raw_json TEXT NOT NULL,
                    recv_seq INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (subject_kind, subject_id, signer_pubkey)
                );
                INSERT OR REPLACE INTO display_profiles_v2
                    (subject_kind, subject_id, display_name, rev, updated_at, signer_pubkey, profile_hash, raw_json, recv_seq)
                SELECT subject_kind, subject_id, display_name, rev, updated_at, signer_pubkey, profile_hash, raw_json, recv_seq
                FROM display_profiles;
                DROP TABLE display_profiles;
                ALTER TABLE display_profiles_v2 RENAME TO display_profiles;
                "#,
            );
            match mig_res {
                Ok(()) => conn.execute_batch("RELEASE SAVEPOINT v8_display_profiles_pk;")?,
                Err(e) => {
                    let _ = conn.execute_batch(
                        "ROLLBACK TO SAVEPOINT v8_display_profiles_pk; RELEASE SAVEPOINT v8_display_profiles_pk;",
                    );
                    return Err(e);
                }
            }
        }
    }
    // Add bilateral bridge-binding proof columns to node census tables (idempotent).
    for (tbl, col) in [
        ("local_node_witnesses", "bridge_pubkey_b64"),
        ("local_node_witnesses", "bridge_bind_sig"),
        ("daily_node_census", "bridge_pubkey_b64"),
        ("daily_node_census", "bridge_bind_sig"),
    ] {
        if !table_has_col(tbl, col)? {
            conn.execute(
                &format!("ALTER TABLE {tbl} ADD COLUMN {col} TEXT NOT NULL DEFAULT ''"),
                [],
            )?;
        }
    }
    // Two questions about the records are asked at every start (this one and the one about old
    // formats below), and on a database in use the answer is always "none". To find that out, every
    // record was read from the disk, signature and all: with the main network's 92,000 records two
    // and a half minutes on a hard disk before the node answered anybody. Now an index holds just
    // the records each question is about. Both are empty, cost nothing when a record is added, and
    // SQLite itself keeps them right. (Making them reads the records one last time.)
    conn.execute_batch(&format!(
        "CREATE INDEX IF NOT EXISTS {UNFILLED_RECORDS} ON events(ingest_seq) WHERE {IS_UNFILLED};
         CREATE INDEX IF NOT EXISTS {} ON events(ingest_seq) WHERE {};",
        other_format_index(),
        is_other_format()
    ))?;
    // Backfills are idempotent and run on every start, so a crash between adding a column and
    // filling it cannot leave the new column empty for good.
    conn.execute(&sql_fill_records(), [])?;
    conn.execute("UPDATE stats_rollups SET recv_seq = rowid WHERE recv_seq = 0", [])?;
    // Backfill derived hash-prefix lookup index for `genesis_lock_categories` (idempotent).
    {
        let mut missing_vids: Vec<String> = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT video_id FROM genesis_lock_categories
                 WHERE video_id NOT IN (SELECT video_id FROM lock_category_hashes)",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                missing_vids.push(r.get(0)?);
            }
        }
        if !missing_vids.is_empty() {
            let mut ins = conn.prepare(
                "INSERT OR IGNORE INTO lock_category_hashes (video_id, hash_full, hash_prefix4)
                 VALUES (?1, ?2, ?3)",
            )?;
            for vid in missing_vids {
                let h = crate::crypto::video_id_sha256_hex(&vid);
                ins.execute(rusqlite::params![&vid, &h, &h[..4]])?;
            }
        }
    }
    // Rollups signed in an older format (or pre-v8 rollups lacking `"service"`) can no longer be
    // verified under Rule Set 8. Mark them stale so this node re-signs its own days (see
    // `RecoverUnsignedLocalDrafts`) and any current-format rollup replaces a remote one.
    conn.execute(
        &format!(
            "UPDATE stats_rollups SET updated_at = 0
             WHERE updated_at != 0
               AND (json_extract(raw_json, '$.v') != {} OR json_extract(raw_json, '$.service') IS NULL)",
            crate::protocol::ROLLUP_FORMAT_VERSION
        ),
        [],
    )?;
    // Pre-v2 (legacy Ed25519-only) events are not valid under Rule Set 6 and have no hybrid public
    // key row in `keys`. Drop them if an older pre-launch test database is opened.
    let purged_legacy_events = conn.execute(&sql_drop_records_of_other_formats(), [])?;
    conn.execute(
        "DELETE FROM events_set_aside WHERE v != ?1",
        [crate::protocol::PROTOCOL_VERSION as i64],
    )?;
    if purged_legacy_events > 0 {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('rematerialize_all_on_start', '1')
             ON CONFLICT(key) DO UPDATE SET value = '1'",
            [],
        )?;
    }
    if !table_has_col("segments_view", "contributor_id")? {
        conn.execute(
            "ALTER TABLE segments_view ADD COLUMN contributor_id TEXT NOT NULL DEFAULT ''",
            [],
        )?;
        conn.execute(
            "UPDATE segments_view SET contributor_id = CASE
                WHEN author LIKE 'genesis:%' THEN substr(author, 9)
                ELSE author
             END WHERE contributor_id = ''",
            [],
        )?;
    }
    for (col, ddl) in [
        ("has_genesis_base", "INTEGER NOT NULL DEFAULT 0"),
        ("base_cid", "TEXT NOT NULL DEFAULT ''"),
        ("base_category", "TEXT NOT NULL DEFAULT ''"),
        ("base_service", "TEXT NOT NULL DEFAULT ''"),
        ("base_votes", "INTEGER NOT NULL DEFAULT 0"),
        ("base_locked", "INTEGER NOT NULL DEFAULT 0"),
        ("base_hidden", "INTEGER NOT NULL DEFAULT 0"),
        ("base_shadow_hidden", "INTEGER NOT NULL DEFAULT 0"),
        ("base_views", "INTEGER NOT NULL DEFAULT 0"),
    ] {
        if !table_has_col("segments_view", col)? {
            conn.execute(&format!("ALTER TABLE segments_view ADD COLUMN {col} {ddl}"), [])?;
        }
    }
    let has_legacy_genesis_table: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'genesis_segments'",
            [],
            |_| Ok(true),
        )
        .optional()?
        .is_some();
    if has_legacy_genesis_table {
        conn.execute_batch("SAVEPOINT l2_merge_genesis;")?;
        let mig_res: rusqlite::Result<()> = (|| {
            let old_cnt: i64 =
                conn.query_row("SELECT COUNT(*) FROM genesis_segments", [], |r| r.get(0))?;
            conn.execute_batch(
                r#"
                INSERT INTO segments_view (
                    segment_id, video_id, cid, hash_full, hash_prefix4,
                    start_ms, end_ms, video_duration_ms, category, action_type,
                    description, service, author, contributor_id, origin,
                    votes, vote_score, locked, hidden, views, time_submitted_ms,
                    has_genesis_base, base_cid, base_category, base_service,
                    base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
                )
                SELECT
                    g.segment_id, g.video_id, g.cid, g.hash_full, g.hash_prefix4,
                    g.start_ms, g.end_ms, g.video_duration_ms, g.category, g.action_type,
                    g.description, g.service, '', g.legacy_user_id, 'genesis',
                    g.base_votes, CAST(g.base_votes AS REAL),
                    CASE WHEN g.base_locked != 0 THEN 1 ELSE 0 END,
                    CASE WHEN g.base_hidden != 0 OR g.base_shadow_hidden != 0 THEN 1 ELSE 0 END,
                    g.base_views, g.time_submitted_ms,
                    1, g.cid, g.category, g.service,
                    g.base_votes, g.base_locked, g.base_hidden, g.base_shadow_hidden, g.base_views
                FROM genesis_segments g
                WHERE true
                ON CONFLICT(segment_id) DO UPDATE SET
                    author = '',
                    contributor_id = excluded.contributor_id,
                    origin = 'genesis',
                    has_genesis_base = 1,
                    base_cid = excluded.base_cid,
                    base_category = excluded.base_category,
                    base_service = excluded.base_service,
                    base_votes = excluded.base_votes,
                    base_locked = excluded.base_locked,
                    base_hidden = excluded.base_hidden,
                    base_shadow_hidden = excluded.base_shadow_hidden,
                    base_views = excluded.base_views;
                "#,
            )?;
            let merged_cnt: i64 = conn.query_row(
                "SELECT COUNT(*) FROM segments_view WHERE has_genesis_base = 1",
                [],
                |r| r.get(0),
            )?;
            if merged_cnt < old_cnt {
                return Err(rusqlite::Error::InvalidParameterName(format!(
                    "legacy genesis merge row count mismatch: expected >= {old_cnt}, got {merged_cnt}"
                )));
            }
            if old_cnt > 0 {
                // Verify the merged `segments_view` rows yield a valid non-"none" genesis fingerprint
                // BEFORE irreversibly dropping the legacy `genesis_segments` table.
                let refreshed_fp = genesis::load_or_refresh_genesis_fingerprint(conn).map_err(|e| {
                    rusqlite::Error::InvalidParameterName(format!(
                        "failed verifying merged genesis fingerprint before dropping genesis_segments: {e}"
                    ))
                })?;
                if refreshed_fp.is_empty() || refreshed_fp == "none" {
                    return Err(rusqlite::Error::InvalidParameterName(
                        "merged genesis fingerprint unexpectedly evaluated to 'none'".into(),
                    ));
                }
            }
            conn.execute_batch(
                r#"
                DROP INDEX IF EXISTS idx_gen_vid;
                DROP INDEX IF EXISTS idx_gen_legacy_user;
                DROP TABLE genesis_segments;
                RELEASE SAVEPOINT l2_merge_genesis;
                "#,
            )?;
            Ok(())
        })();
        if let Err(e) = mig_res {
            let _ = conn.execute_batch(
                "ROLLBACK TO SAVEPOINT l2_merge_genesis; RELEASE SAVEPOINT l2_merge_genesis;",
            );
            return Err(e);
        }
    }

    backfill_event_scopes_if_needed(conn)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
    normalize_legacy_genesis_service_if_needed(conn)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;

    init_secondary_indexes_sqlite(conn)?;
    Ok(())
}

/// One-time idempotent backfill computing canonical `scope` (`"global"` or canonical built-in site
/// name) on every row of `events` and `events_set_aside` for databases upgraded from pre-v8 schemas.
pub(crate) fn backfill_event_scopes_if_needed<C: DbConn + ?Sized>(conn: &C) -> Result<()> {
    let done = conn
        .query_opt(
            "SELECT 1 FROM meta WHERE key = 'multisite_events_scope_v1'",
            sql_params![],
            |_| Ok(true),
        )?
        .unwrap_or(false);
    if done {
        return Ok(());
    }
    conn.with_tx(|tx| {
        for table in ["events", "events_set_aside"] {
            let rows: Vec<(String, String, String, String, String)> = tx.query_collect(
                &format!("SELECT event_id, kind, origin, payload_json, scope FROM {table}"),
                sql_params![],
                |r| {
                    Ok((
                        r.get::<String>(0)?,
                        r.get::<String>(1)?,
                        r.get::<String>(2)?,
                        r.get::<String>(3)?,
                        r.get::<String>(4)?,
                    ))
                },
            )?;
            let upd = format!("UPDATE {table} SET scope = ?1 WHERE event_id = ?2");
            for (eid, kind_s, origin_s, payload_json, cur_scope) in rows {
                let derived = derive_event_scope_from_raw(&kind_s, &origin_s, &payload_json);
                if cur_scope != derived {
                    tx.execute(&upd, sql_params![derived, &eid])?;
                }
            }
        }
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('multisite_events_scope_v1', '1')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            sql_params![],
        )?;
        Ok(())
    })
}

fn derive_event_scope_from_raw(kind_s: &str, origin_s: &str, payload_json: &str) -> &'static str {
    let kind: Option<EventKind> = serde_json::from_value(serde_json::Value::String(kind_s.to_string())).ok();
    let origin: Option<EventOrigin> =
        serde_json::from_value(serde_json::Value::String(origin_s.to_string())).ok();
    let payload: Option<serde_json::Value> = serde_json::from_str(payload_json).ok();
    if let (Some(k), Some(o), Some(val)) = (kind, origin, payload) {
        if let Ok(parsed) = crate::protocol::validate_payload(k, o, &val) {
            return SignedEvent::logical_scope_from_parsed(&parsed);
        }
        return match k {
            EventKind::CouncilAppoint | EventKind::CouncilPropose | EventKind::CouncilVote => {
                crate::sites::GLOBAL_SCOPE
            }
            EventKind::TrustAttest => {
                let st = val
                    .get("subject_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if st == "video_category" {
                    val.get("service")
                        .and_then(|v| v.as_str())
                        .and_then(crate::sites::lookup_site)
                        .map(|s| s.name)
                        .unwrap_or(crate::sites::DEFAULT_SITE)
                } else if st == "segment" {
                    val.get("service")
                        .and_then(|v| v.as_str())
                        .and_then(crate::sites::lookup_site)
                        .map(|s| s.name)
                        .unwrap_or(crate::sites::GLOBAL_SCOPE)
                } else {
                    crate::sites::GLOBAL_SCOPE
                }
            }
            EventKind::SegmentSubmit | EventKind::SegmentVote | EventKind::SegmentCidMigrate => val
                .get("service")
                .and_then(|v| v.as_str())
                .and_then(crate::sites::lookup_site)
                .map(|s| s.name)
                .unwrap_or(crate::sites::DEFAULT_SITE),
        };
    }
    crate::sites::DEFAULT_SITE
}

/// One-time idempotent migration for pre-v8 Bilibili genesis databases: normalizes live
/// `segments_view.service` to `"Bilibili"` on `has_genesis_base = 1` rows (whose historical CSV
/// rows may carry `service = 'YouTube'`) WITHOUT mutating `base_service`, preserving `genesis_hash`
/// v2 byte-for-byte while isolating native YouTube queries.
pub(crate) fn normalize_legacy_genesis_service_if_needed<C: DbConn + ?Sized>(conn: &C) -> Result<()> {
    let done = conn
        .query_opt(
            "SELECT 1 FROM meta WHERE key = 'multisite_genesis_service_v1'",
            sql_params![],
            |_| Ok(true),
        )?
        .unwrap_or(false);
    if done {
        return Ok(());
    }
    conn.with_tx(|tx| {
        tx.execute(
            "UPDATE segments_view
             SET service = 'Bilibili'
             WHERE has_genesis_base = 1
               AND (service = '' OR LOWER(service) IN ('bilibili', 'youtube'))",
            sql_params![],
        )?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('multisite_genesis_service_v1', '1')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            sql_params![],
        )?;
        Ok(())
    })
}

enum ReadPoolInner {
    Sqlite {
        path: PathBuf,
        conns: Arc<Mutex<Vec<Connection>>>,
        sem: Arc<Semaphore>,
    },
    #[cfg(feature = "postgres")]
    Postgres(backend::pg::PostgresPool),
}

/// SQLite connections reserved for [`DbHandle::quick_read`].
const QUICK_READ_CONNECTIONS: usize = 4;

/// SQLite connections reserved for [`DbHandle::read_labels`]. One such query takes well under a
/// millisecond, because its pages are kept in memory; one more connection keeps them there.
const LABEL_READ_CONNECTIONS: usize = 3;

/// Backend-agnostic pool of read connections (SQLite read-only pool or PostgreSQL connection pool).
pub struct ReadPool {
    inner: ReadPoolInner,
}

fn open_read_conn(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("failed to open read-only sqlite at {}", path.display()))?;
    apply_pragmas(&conn, true)?;
    Ok(conn)
}

/// Returns its connection to the pool when dropped, including during a panic unwind.
struct PooledConn {
    conn: Option<Connection>,
    pool: Arc<Mutex<Vec<Connection>>>,
}

impl Drop for PooledConn {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            self.pool
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(conn);
        }
    }
}

impl ReadPool {
    pub fn open(path: &Path, size: usize) -> Result<Self> {
        let size = size.max(2);
        let mut conns = Vec::with_capacity(size);
        for _ in 0..size {
            conns.push(open_read_conn(path)?);
        }
        Ok(Self {
            inner: ReadPoolInner::Sqlite {
                path: path.to_path_buf(),
                conns: Arc::new(Mutex::new(conns)),
                sem: Arc::new(Semaphore::new(size)),
            },
        })
    }

    pub fn open_for_config(cfg: &Config) -> Result<Self> {
        let size = cfg.effective_max_connections();
        match cfg.storage_backend_kind()? {
            StorageBackendKind::Sqlite => Self::open(&cfg.node.db_path, size),
            #[cfg(feature = "postgres")]
            StorageBackendKind::Postgres => {
                let pg = backend::pg::PostgresPool::open(&cfg.storage.url, size)?;
                Ok(Self {
                    inner: ReadPoolInner::Postgres(pg),
                })
            }
            #[cfg(not(feature = "postgres"))]
            StorageBackendKind::Postgres => unreachable!(),
        }
    }

    pub fn backend_kind(&self) -> StorageBackendKind {
        match &self.inner {
            ReadPoolInner::Sqlite { .. } => StorageBackendKind::Sqlite,
            #[cfg(feature = "postgres")]
            ReadPoolInner::Postgres(_) => StorageBackendKind::Postgres,
        }
    }

    /// Run `f` on a pooled backend-agnostic [`DbConn`] inside a blocking task.
    ///
    /// The semaphore permit and the connection are both owned by the blocking task itself, so a
    /// caller that goes away mid-query (client disconnect, timeout, cancelled future) can no longer
    /// strand a connection outside the pool.
    ///
    /// Until `f` has its connection, the time counts as the request's waiting (`RequestPart::Queue`).
    pub async fn with_db<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&dyn DbConn) -> Result<R> + Send + 'static,
        R: Send + 'static,
    {
        let waiting = RequestTimer::start(RequestPart::Queue);
        let f = move |conn: &dyn DbConn| {
            drop(waiting);
            f(conn)
        };
        match &self.inner {
            ReadPoolInner::Sqlite { path, conns, sem } => {
                let permit = sem.clone().acquire_owned().await?;
                let pool = conns.clone();
                let path = path.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    let existing = pool
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .pop();
                    let conn = match existing {
                        Some(c) => c,
                        None => open_read_conn(&path)?,
                    };
                    let guard = PooledConn {
                        conn: Some(conn),
                        pool,
                    };
                    match guard.conn.as_ref() {
                        Some(c) => f(c),
                        None => Err(anyhow::anyhow!("read connection unavailable")),
                    }
                })
                .await;
                match res {
                    Ok(out) => out,
                    Err(join_err) => Err(anyhow::anyhow!("blocking sqlite task panicked: {join_err}")),
                }
            }
            #[cfg(feature = "postgres")]
            ReadPoolInner::Postgres(pg) => pg.with_db(f).await,
        }
    }

    /// Run `f` directly on a pooled SQLite [`Connection`] (for SQLite-specific white-box tests).
    pub async fn with_conn<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&Connection) -> Result<R> + Send + 'static,
        R: Send + 'static,
    {
        match &self.inner {
            ReadPoolInner::Sqlite { path, conns, sem } => {
                let permit = sem.clone().acquire_owned().await?;
                let pool = conns.clone();
                let path = path.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    let existing = pool
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .pop();
                    let conn = match existing {
                        Some(c) => c,
                        None => open_read_conn(&path)?,
                    };
                    let guard = PooledConn {
                        conn: Some(conn),
                        pool,
                    };
                    match guard.conn.as_ref() {
                        Some(c) => f(c),
                        None => Err(anyhow::anyhow!("read connection unavailable")),
                    }
                })
                .await;
                match res {
                    Ok(out) => out,
                    Err(join_err) => Err(anyhow::anyhow!("blocking sqlite task panicked: {join_err}")),
                }
            }
            #[cfg(feature = "postgres")]
            ReadPoolInner::Postgres(_) => {
                bail!("ReadPool::with_conn is SQLite-only; use ReadPool::with_db for backend-agnostic access")
            }
        }
    }

    /// Run a short synchronous point query on a read connection (used for bounded hot-cache misses
    /// in `DbHandle::has_segment` on 10M+ row databases without allocating a 500 MiB in-memory set).
    pub fn with_db_sync<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&dyn DbConn) -> Result<R> + Send + 'static,
        R: Send + 'static,
    {
        match &self.inner {
            ReadPoolInner::Sqlite { path, conns, .. } => {
                let existing = conns
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .pop();
                match existing {
                    Some(c) => {
                        let guard = PooledConn {
                            conn: Some(c),
                            pool: conns.clone(),
                        };
                        match guard.conn.as_ref() {
                            Some(conn) => f(conn),
                            None => Err(anyhow::anyhow!("read connection unavailable")),
                        }
                    }
                    None => {
                        let conn = open_read_conn(path)?;
                        f(&conn)
                    }
                }
            }
            #[cfg(feature = "postgres")]
            ReadPoolInner::Postgres(pg) => pg.with_db_sync(f),
        }
    }

    pub fn idle_count(&self) -> usize {
        match &self.inner {
            ReadPoolInner::Sqlite { conns, .. } => {
                conns.lock().unwrap_or_else(|e| e.into_inner()).len()
            }
            #[cfg(feature = "postgres")]
            ReadPoolInner::Postgres(pg) => pg.idle_count(),
        }
    }
}

/// Where a batch of events came from. Local policy (daily quotas, surge proof-of-work) is applied
/// only to `DirectPost`; events we pull from a peer were already admitted by that peer and must not
/// be re-judged by rules that depend on when or how fast *we* happen to receive them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestSource {
    /// Created and signed by this node itself (its own bridge or admin actions).
    Local,
    /// Pushed to this node by an arbitrary client or peer (`POST /fed/v1/events`, `signed_event`).
    DirectPost,
    /// Pulled by this node from a federation peer (cursor sync, reconciliation, announce follow-up).
    PeerPull,
}

#[derive(Debug, Clone)]
pub struct IngestOutcome {
    pub inserted: usize,
    pub duplicates: usize,
    pub quota_rejected: usize,
    pub quota_errors: Vec<String>,
    /// Votes refused because what they vote on is not stored here (or belongs to another site).
    pub parentless_rejected: usize,
    pub parentless_errors: Vec<String>,
    pub new_event_ids: Vec<String>,
    pub latest_seq: u64,
    pub touched_prefixes: Vec<u16>,
    pub invalidate_all_segments: bool,
}

/// Lock-free per-4-hex-prefix (`0x0000..=0xffff`) plus global epoch tracker for the optional
/// in-memory `/api/skipSegments` response cache (fixed 256 KiB footprint).
pub struct SegmentEpochTracker {
    global: AtomicU64,
    buckets: Box<[AtomicU32]>,
}

impl SegmentEpochTracker {
    pub fn new() -> Self {
        let mut v = Vec::with_capacity(65_536);
        for _ in 0..65_536 {
            v.push(AtomicU32::new(0));
        }
        Self {
            global: AtomicU64::new(1),
            buckets: v.into_boxed_slice(),
        }
    }

    #[inline]
    pub fn version_for(&self, prefix4: u16) -> (u64, u32) {
        (
            self.global.load(Ordering::Acquire),
            self.buckets[prefix4 as usize].load(Ordering::Acquire),
        )
    }

    /// The version of a run of buckets taken together (a three-digit prefix covers sixteen). It
    /// changes whenever one of them changes, because every bucket only ever counts up. For a
    /// single bucket it is `version_for`.
    #[inline]
    pub fn version_for_buckets(&self, buckets: std::ops::RangeInclusive<u16>) -> (u64, u32) {
        let global = self.global.load(Ordering::Acquire);
        let sum = buckets.fold(0u32, |sum, p| {
            sum.wrapping_add(self.buckets[p as usize].load(Ordering::Acquire))
        });
        (global, sum)
    }

    #[inline]
    pub fn bump_prefixes(&self, prefixes: &[u16]) {
        for &p in prefixes {
            self.buckets[p as usize].fetch_add(1, Ordering::Release);
        }
    }

    #[inline]
    pub fn bump_all(&self) {
        self.global.fetch_add(1, Ordering::Release);
    }
}

impl Default for SegmentEpochTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct LocalRollupDraft {
    pub service: String,
    pub stat_date: String,
    pub rev: u64,
    pub entries: Vec<DailySkipEntry>,
}

/// Active anchor-promotion notice raised when a community node is named in an open council
/// resolution (`add: [self_pubkey]`). While active, the node proactively expands its hosted
/// sites to all built-in sites and rewinds peer cursors to backfill missing sites during the
/// notice window before promotion takes effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionNoticeStatus {
    pub resolution_id: String,
    pub status: String,
    pub ripe_at_ms: Option<u64>,
    pub missing_services: Vec<String>,
    pub backfilling_services: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct RollupMergeOutcome {
    pub accepted: usize,
    pub duplicates: usize,
    pub equivocations: usize,
}

fn purge_non_anchor_rollup_rows_tx<C: DbConn + ?Sized>(
    tx: &C,
    trust: &TrustSnapshot,
    self_node_pubkey: &str,
) -> Result<u64> {
    let mut keep: Vec<&str> = trust.anchors.iter().map(String::as_str).collect();
    if !self_node_pubkey.is_empty() && !keep.contains(&self_node_pubkey) {
        keep.push(self_node_pubkey);
    }
    if keep.is_empty() {
        return Ok(0);
    }
    let placeholders = (1..=keep.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let params: Vec<backend::SqlParam<'_>> =
        keep.iter().map(|s| backend::SqlParam::Text(s)).collect();
    let mut total = 0u64;
    for (tbl, col) in [
        ("stats_rollups", "node_pubkey"),
        ("daily_skip_counters", "node_pubkey"),
        ("node_census_rollups", "anchor_pubkey"),
        ("daily_node_census", "anchor_pubkey"),
    ] {
        let sql = format!("DELETE FROM {tbl} WHERE {col} NOT IN ({placeholders})");
        total += tx.execute(&sql, &params)?;
    }
    Ok(total)
}

#[derive(Debug, Clone, Default)]
pub struct MaintenanceReport {
    pub pruned_skip_drafts: u64,
    pub pruned_witness_drafts: u64,
    pub pruned_non_anchor_rollups: u64,
}

pub(crate) const META_COUNCIL_CHAIN_JSON: &str = "council_chain_json";

/// Mirror a [`ChainState`] snapshot into the database `meta` table (never touches the 4 genesis
/// tables or `genesis_hash`), returning its serialized JSON string.
pub(crate) fn mirror_council_chain_to_meta<C: DbConn + ?Sized>(
    conn: &C,
    chain: &ChainState,
) -> Result<String> {
    let raw = serde_json::to_string(chain)?;
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        sql_params![META_COUNCIL_CHAIN_JSON, &raw],
    )?;
    Ok(raw)
}

/// Best-effort mirror of an offline CLI council chain update (`adopt` / `establish` / `import`)
/// into the configured SQLite or PostgreSQL database's `meta` table.
pub fn mirror_council_chain_for_config(cfg: &Config, chain: &ChainState) -> Result<()> {
    backend::run_outside_tokio(|| match cfg.storage_backend_kind()? {
        StorageBackendKind::Sqlite => {
            if !cfg.node.db_path.exists() {
                return Ok(());
            }
            let conn = Connection::open(&cfg.node.db_path)?;
            apply_pragmas(&conn, false)?;
            let _ = mirror_council_chain_to_meta(&conn, chain)?;
            Ok(())
        }
        #[cfg(feature = "postgres")]
        StorageBackendKind::Postgres => {
            let conn = backend::pg::PgConn::connect(&cfg.storage.url)?;
            backend::pg::init_postgres_schema(&conn)?;
            let _ = mirror_council_chain_to_meta(&conn, chain)?;
            Ok(())
        }
        #[cfg(not(feature = "postgres"))]
        StorageBackendKind::Postgres => unreachable!(),
    })
}

/// Upsert a signed rollup and stamp it with a fresh local `recv_seq`, the cursor peers page by.
/// (A rollup's own `updated_at` is the author's clock and can arrive out of order over several hops.)
const UPSERT_ROLLUP_SQL: &str =
    "INSERT INTO stats_rollups (service, stat_date, node_pubkey, rev, updated_at, rollup_hash, raw_json, recv_seq)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, (SELECT COALESCE(MAX(recv_seq), 0) + 1 FROM stats_rollups))
     ON CONFLICT(service, stat_date, node_pubkey) DO UPDATE SET
       rev = excluded.rev,
       updated_at = excluded.updated_at,
       rollup_hash = excluded.rollup_hash,
       raw_json = excluded.raw_json,
       recv_seq = excluded.recv_seq";

pub enum WriteCommand {
    IngestEvents {
        events: Vec<(SignedEvent, u8, Vec<u8>)>,
        source: IngestSource,
        /// Authors the fixed daily quota is not asked of (see `Database::ingest_events_exempting`).
        quota_exempt: Vec<String>,
        reply: oneshot::Sender<Result<IngestOutcome>>,
    },
    RefreshTrustExpiry {
        reply: oneshot::Sender<Result<usize>>,
    },
    FlushViews {
        /// `(stat_date_cst, segment_id, delta)`
        items: Vec<(String, String, u64)>,
        max_entries: usize,
        reply: oneshot::Sender<Result<Vec<LocalRollupDraft>>>,
    },
    RecoverUnsignedLocalDrafts {
        max_entries: usize,
        reply: oneshot::Sender<Result<Vec<LocalRollupDraft>>>,
    },
    StoreLocalRollup {
        rollup: SignedStatsRollup,
        suite: u8,
        pubkey: Vec<u8>,
        reply: oneshot::Sender<Result<bool>>,
    },
    MergeStatsRollups {
        rollups: Vec<(SignedStatsRollup, u8, Vec<u8>)>,
        reply: oneshot::Sender<Result<RollupMergeOutcome>>,
    },
    UpsertLocalNodeWitnesses {
        items: Vec<(String, NodeCensusEntry)>,
        sign_now: bool,
        max_entries: usize,
        reply: oneshot::Sender<Result<Vec<node_census::LocalNodeCensusDraft>>>,
    },
    RecoverUnsignedLocalNodeCensus {
        max_entries: usize,
        reply: oneshot::Sender<Result<Vec<node_census::LocalNodeCensusDraft>>>,
    },
    StoreLocalNodeCensusRollup {
        rollup: SignedNodeCensusRollup,
        suite: u8,
        pubkey: Vec<u8>,
        reply: oneshot::Sender<Result<bool>>,
    },
    MergeNodeCensusRollups {
        rollups: Vec<(SignedNodeCensusRollup, u8, Vec<u8>)>,
        reply: oneshot::Sender<Result<RollupMergeOutcome>>,
    },
    MergeDisplayProfiles {
        profiles: Vec<(SignedDisplayProfile, u8, Vec<u8>)>,
        reply: oneshot::Sender<Result<RollupMergeOutcome>>,
    },
    MergeStatements {
        statements: Vec<crate::statements::SignedStatement>,
        reply: oneshot::Sender<Result<RollupMergeOutcome>>,
    },
    SyncConfiguredNodeName {
        kp: Arc<NodeKeyPair>,
        raw_name: String,
        pow_bits: u32,
        reply: oneshot::Sender<Result<Option<SignedDisplayProfile>>>,
    },
    UpdatePeerCursor {
        peer_url: String,
        peer_pubkey: String,
        last_seq: u64,
        fail_count: u32,
        bad_score: u32,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Note from which unpinned peer these records came (`event_sources`).
    NoteEventSources {
        peer_url: String,
        event_ids: Vec<String>,
        now_ms: u64,
        reply: oneshot::Sender<Result<()>>,
    },
    RunMaintenance {
        reply: oneshot::Sender<Result<MaintenanceReport>>,
    },
    BootstrapGenesisSites {
        cfg: Box<Config>,
        missing_sites: Vec<(String, String)>,
        reply: oneshot::Sender<Result<Vec<(String, String)>>>,
    },
    PersistMeta {
        key: String,
        value: String,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Keep per-video genesis counts that `baseline` had to look up.
    KeepVideoCounts {
        baseline: Arc<stats::GenesisStatsBaseline>,
        rows: Vec<stats::VideoCountRow>,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Add one of [`LATE_INDEXES`] (SQLite). Nothing else is written meanwhile.
    BuildLateIndex { name: &'static str, definition: &'static str, reply: oneshot::Sender<Result<()>> },
    /// Finish what was queued before this, close the database and answer.
    Close { reply: oneshot::Sender<()> },
}

struct WriterInner {
    tx: Option<mpsc::Sender<WriteCommand>>,
    join: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// Exclusive advisory lock file `<db_path>.active.lock` held for SQLite databases until after
    /// the writer thread has cleanly exited and closed SQLite.
    _active_lock: Option<std::fs::File>,
}

impl Drop for WriterInner {
    fn drop(&mut self) {
        // Close sender FIRST so rx.blocking_recv() returns None and writer_loop exits.
        drop(self.tx.take());
        if let Some(h) = self.join.lock().unwrap_or_else(|e| e.into_inner()).take() {
            if h.thread().id() != std::thread::current().id() {
                let _ = h.join();
            }
        }
    }
}

/// Maximum number of segments held eagerly in [`SegmentIdSet`]. Larger databases (e.g. 22.7M
/// YouTube SponsorBlock genesis) automatically switch to bounded hot-cache mode backed by O(log N)
/// PK index probes, eliminating ~540 MiB RAM allocation and full-table scans on startup.
pub const EAGER_SEGMENT_SET_MAX: u64 = 1_000_000;
const HOT_CACHE_MAX_TAGS: usize = 65_536;
/// Maximum number of event IDs held eagerly in [`EventIdCache`] (~4.5 MiB) before switching to
/// bounded hot-cache mode backed by PK index lookups on `events`.
pub const EAGER_EVENT_ID_CACHE_MAX: usize = 131_072;
/// Maximum number of non-pinned public keys cached in [`KeyCache`] (~20 MiB even for ML-DSA-65).
pub const EAGER_KEY_CACHE_MAX: usize = 8_192;

/// Bounded 32-byte event-ID cache backed by `events` PK index probes when the database exceeds
/// [`EAGER_EVENT_ID_CACHE_MAX`] rows (prevents unbounded RAM growth under 1M+ disposable events).
#[derive(Debug)]
pub struct EventIdCache {
    complete: bool,
    present: HashSet<[u8; 32]>,
    absent: HashSet<[u8; 32]>,
}

impl Default for EventIdCache {
    fn default() -> Self {
        Self {
            complete: true,
            present: HashSet::new(),
            absent: HashSet::new(),
        }
    }
}

impl EventIdCache {
    #[inline]
    fn key(event_id: &str) -> [u8; 32] {
        parse_hex_32(event_id).unwrap_or_else(|_| crate::crypto::sha256_bytes(event_id.as_bytes()))
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    pub fn insert(&mut self, event_id: &str) -> bool {
        let k = Self::key(event_id);
        if self.complete {
            if self.present.len() >= EAGER_EVENT_ID_CACHE_MAX && !self.present.contains(&k) {
                self.complete = false;
                self.present.clear();
                self.absent.clear();
            }
        } else {
            self.absent.remove(&k);
            if self.present.len() >= HOT_CACHE_MAX_TAGS {
                self.present.clear();
            }
        }
        self.present.insert(k)
    }

    pub fn lookup_cached(&self, event_id: &str) -> Option<bool> {
        let k = Self::key(event_id);
        if self.complete {
            return Some(self.present.contains(&k));
        }
        if self.present.contains(&k) {
            Some(true)
        } else if self.absent.contains(&k) {
            Some(false)
        } else {
            None
        }
    }

    pub fn cache_probe_result(&mut self, event_id: &str, exists: bool) {
        if self.complete {
            if exists {
                self.insert(event_id);
            }
            return;
        }
        let k = Self::key(event_id);
        if exists {
            self.absent.remove(&k);
            if self.present.len() >= HOT_CACHE_MAX_TAGS {
                self.present.clear();
            }
            self.present.insert(k);
        } else if !self.present.contains(&k) {
            if self.absent.len() >= HOT_CACHE_MAX_TAGS {
                self.absent.clear();
            }
            self.absent.insert(k);
        }
    }

    pub fn contains(&self, event_id: &str) -> bool {
        self.present.contains(&Self::key(event_id))
    }

    pub fn len(&self) -> usize {
        self.present.len()
    }

    pub fn is_empty(&self) -> bool {
        self.present.is_empty()
    }
}

/// Bounded hybrid public-key cache: pins own + authority/genesis/seed keys permanently and bounds
/// regular keys to [`EAGER_KEY_CACHE_MAX`], falling back to `keys` PK index lookups on cold misses.
#[derive(Debug)]
pub struct KeyCache {
    complete: bool,
    pinned: HashMap<String, (u8, Vec<u8>)>,
    hot: HashMap<String, (u8, Vec<u8>)>,
}

impl Default for KeyCache {
    fn default() -> Self {
        Self {
            complete: true,
            pinned: HashMap::new(),
            hot: HashMap::new(),
        }
    }
}

impl KeyCache {
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    pub fn insert_pinned(&mut self, key_id: String, val: (u8, Vec<u8>)) {
        self.hot.remove(&key_id);
        self.pinned.insert(key_id, val);
    }

    pub fn insert(&mut self, key_id: String, val: (u8, Vec<u8>)) {
        if self.pinned.contains_key(&key_id) || self.hot.contains_key(&key_id) {
            return;
        }
        if self.hot.len() >= EAGER_KEY_CACHE_MAX {
            self.complete = false;
            self.hot.clear();
        }
        self.hot.insert(key_id, val);
    }

    pub fn get_cached(&self, key_id: &str) -> Option<(u8, Vec<u8>)> {
        self.pinned
            .get(key_id)
            .or_else(|| self.hot.get(key_id))
            .cloned()
    }

    pub fn contains_key(&self, key_id: &str) -> bool {
        self.pinned.contains_key(key_id) || self.hot.contains_key(key_id)
    }

    pub fn mark_incomplete(&mut self) {
        self.complete = false;
    }

    pub fn hot_len(&self) -> usize {
        self.hot.len()
    }
}

/// Compact 128-bit cryptographic tag set for O(1) `has_segment` pre-filtering.
/// Stores up to 1M segment IDs eagerly in contiguous memory (~18 MB max), or switches to a bounded
/// two-set hot cache (`< 2.5 MB`) backed by primary-key index probes on 10M+ segment databases.
#[derive(Debug)]
pub struct SegmentIdSet {
    complete: bool,
    tags: HashSet<[u8; 16]>,
    absent: HashSet<[u8; 16]>,
}

impl Default for SegmentIdSet {
    fn default() -> Self {
        Self {
            complete: true,
            tags: HashSet::new(),
            absent: HashSet::new(),
        }
    }
}

impl SegmentIdSet {
    #[inline]
    fn tag(segment_id: &str) -> [u8; 16] {
        let digest = crate::crypto::sha256_bytes(segment_id.as_bytes());
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        out
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            complete: true,
            tags: HashSet::with_capacity(cap),
            absent: HashSet::new(),
        }
    }

    /// Bounded hot-cache mode for 10M+ databases: newly ingested and recently probed IDs are cached
    /// in memory (capped at 65,536 tags per polarity), while cold misses probe `segments_view` PK.
    pub fn new_hot_cache() -> Self {
        Self {
            complete: false,
            tags: HashSet::new(),
            absent: HashSet::new(),
        }
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    pub fn insert(&mut self, segment_id: &str) -> bool {
        let t = Self::tag(segment_id);
        if !self.complete {
            self.absent.remove(&t);
            if self.tags.len() >= HOT_CACHE_MAX_TAGS {
                self.tags.clear();
            }
        }
        self.tags.insert(t)
    }

    /// Lookup without DB access: returns `Some(bool)` on authoritative answer (always `Some` when
    /// `complete == true`, or cached hit/miss when in hot-cache mode) and `None` on cold miss.
    pub fn lookup_cached(&self, segment_id: &str) -> Option<bool> {
        let t = Self::tag(segment_id);
        if self.complete {
            return Some(self.tags.contains(&t));
        }
        if self.tags.contains(&t) {
            Some(true)
        } else if self.absent.contains(&t) {
            Some(false)
        } else {
            None
        }
    }

    pub fn cache_probe_result(&mut self, segment_id: &str, exists: bool) {
        if self.complete {
            if exists {
                self.tags.insert(Self::tag(segment_id));
            }
            return;
        }
        let t = Self::tag(segment_id);
        if exists {
            self.absent.remove(&t);
            if self.tags.len() >= HOT_CACHE_MAX_TAGS {
                self.tags.clear();
            }
            self.tags.insert(t);
        } else if !self.tags.contains(&t) {
            if self.absent.len() >= HOT_CACHE_MAX_TAGS {
                self.absent.clear();
            }
            self.absent.insert(t);
        }
    }

    pub fn contains(&self, segment_id: &str) -> bool {
        self.tags.contains(&Self::tag(segment_id))
    }

    pub fn len(&self) -> usize {
        self.tags.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tags.is_empty()
    }
}

const META_GENESIS_PREFIX_BITMAPS_V1: &str = "genesis_prefix_bitmaps_v1";
const META_FULL_LABEL_OVERLAY_V1: &str = "full_label_overlay_v1";

/// Lock-free 65,536-bit (`8 KB`) prefix4 existence bitmap (`0x0000..=0xffff`).
/// While `ready` is `false`, [`Self::may_contain`] conservatively returns `true` so callers fall
/// back to database queries without false negatives during async first-boot HDD warmup.
pub struct PrefixBitmap64k {
    words: Box<[AtomicU64; 1024]>,
    ready: AtomicBool,
}

impl Default for PrefixBitmap64k {
    fn default() -> Self {
        Self::new_unready()
    }
}

impl PrefixBitmap64k {
    pub fn new_unready() -> Self {
        let words: Vec<AtomicU64> = (0..1024).map(|_| AtomicU64::new(0)).collect();
        let boxed: Box<[AtomicU64; 1024]> = words
            .into_boxed_slice()
            .try_into()
            .expect("1024 AtomicU64 words");
        Self {
            words: boxed,
            ready: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn set(&self, prefix4: u16) {
        let idx = (prefix4 >> 6) as usize;
        let bit = 1u64 << (prefix4 & 63);
        self.words[idx].fetch_or(bit, Ordering::Relaxed);
    }

    #[inline]
    pub fn may_contain(&self, prefix4: u16) -> bool {
        if !self.ready.load(Ordering::Acquire) {
            return true;
        }
        let idx = (prefix4 >> 6) as usize;
        let bit = 1u64 << (prefix4 & 63);
        (self.words[idx].load(Ordering::Relaxed) & bit) != 0
    }

    #[inline]
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub fn mark_ready(&self) {
        self.ready.store(true, Ordering::Release);
    }

    fn words(&self) -> [u64; 1024] {
        std::array::from_fn(|i| self.words[i].load(Ordering::Relaxed))
    }

    pub fn or_words(&self, src: &[u64; 1024]) {
        for (i, &w) in src.iter().enumerate() {
            if w != 0 {
                self.words[i].fetch_or(w, Ordering::Relaxed);
            }
        }
    }

    fn encode_words_hex(words: &[u64; 1024]) -> String {
        let mut bytes = [0u8; 8192];
        for (i, &w) in words.iter().enumerate() {
            bytes[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
        }
        hex::encode(bytes)
    }

    fn decode_words_hex(s: &str) -> Option<[u64; 1024]> {
        if s.len() != 16_384 {
            return None;
        }
        let raw = hex::decode(s).ok()?;
        if raw.len() != 8192 {
            return None;
        }
        let mut out = [0u64; 1024];
        for (i, slot) in out.iter_mut().enumerate() {
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&raw[i * 8..(i + 1) * 8]);
            *slot = u64::from_le_bytes(arr);
        }
        Some(out)
    }
}

struct SitePrefixBitmaps {
    full_labels: PrefixBitmap64k,
    genesis_locks: PrefixBitmap64k,
}

#[derive(Serialize, Deserialize)]
struct PersistedGenesisPrefixBitmaps {
    genesis_hash: String,
    ready_sites: Vec<String>,
    full_hex: BTreeMap<String, String>,
    lock_hex: BTreeMap<String, String>,
}

/// The `full` labels that events brought in, up to and including `upto_seq`. Whether a segment is a
/// `full` label and which prefix it belongs to never changes after it is stored, so a later start
/// only has to look at the events after `upto_seq`.
#[derive(Serialize, Deserialize)]
struct PersistedFullLabelOverlay {
    genesis_hash: String,
    ready_sites: Vec<String>,
    upto_seq: i64,
    full_hex: BTreeMap<String, String>,
}

/// Per-site 8 KB `hash_prefix4` existence bitmaps for `/api/videoLabels` (`action_type = 'full'`)
/// and `/api/lockCategories` (`genesis_lock_categories`), eliminating cold empty-bucket disk seeks.
pub struct ServicePrefixBitmaps {
    sites: Vec<(&'static str, SitePrefixBitmaps)>,
}

impl Default for ServicePrefixBitmaps {
    fn default() -> Self {
        Self::new()
    }
}

impl ServicePrefixBitmaps {
    pub fn new() -> Self {
        let sites = crate::sites::BUILTIN_SITES
            .iter()
            .map(|s| {
                (
                    s.name,
                    SitePrefixBitmaps {
                        full_labels: PrefixBitmap64k::new_unready(),
                        genesis_locks: PrefixBitmap64k::new_unready(),
                    },
                )
            })
            .collect();
        Self { sites }
    }

    #[inline]
    fn entry(&self, service: &str) -> Option<&SitePrefixBitmaps> {
        let canon = crate::sites::lookup_site(service)?.name;
        self.sites
            .iter()
            .find_map(|(name, b)| (*name == canon).then_some(b))
    }

    #[inline]
    pub fn record_full_label(&self, service: &str, prefix4: u16) {
        if let Some(e) = self.entry(service) {
            e.full_labels.set(prefix4);
        }
    }

    #[inline]
    pub fn full_label_may_contain(&self, service: &str, prefix4: u16) -> bool {
        self.entry(service)
            .map_or(true, |e| e.full_labels.may_contain(prefix4))
    }

    #[inline]
    pub fn genesis_lock_may_contain(&self, service: &str, prefix4: u16) -> bool {
        self.entry(service)
            .map_or(true, |e| e.genesis_locks.may_contain(prefix4))
    }

    pub fn is_all_ready(&self) -> bool {
        self.sites
            .iter()
            .all(|(_, b)| b.full_labels.is_ready() && b.genesis_locks.is_ready())
    }

    /// Mark the prefixes of all `full` labels that events refer to. Every one of them costs a
    /// random read in the largest table (minutes on a hard disk, with the port still closed), so
    /// what was found is kept and the next start continues from there.
    /// Returns how many events it had to look at.
    pub(crate) fn overlay_event_touched_full_labels(
        &self,
        conn: &dyn DbConn,
        genesis_hash: &str,
        ready_sites: &BTreeSet<String>,
    ) -> Result<u64> {
        let keep = !genesis_hash.is_empty() && genesis_hash != "none";
        let newest: i64 = conn.query_row(
            "SELECT COALESCE(MAX(ingest_seq), 0) FROM events",
            sql_params![],
            |r| r.get(0),
        )?;
        let known = if keep {
            Self::load_overlay(conn, genesis_hash, ready_sites)?.filter(|(upto, _)| *upto <= newest)
        } else {
            None
        };
        let mut mark = |r: &backend::DbRow<'_>| -> Result<()> {
            let svc: String = r.get(0)?;
            let p4_s: String = r.get(1)?;
            if let Ok(p4) = u16::from_str_radix(&p4_s, 16) {
                self.record_full_label(&svc, p4);
            }
            Ok(())
        };
        let looked_at = match known {
            Some((upto, words)) => {
                for (name, b) in &self.sites {
                    if let Some(w) = words.get(name) {
                        b.full_labels.or_words(w);
                    }
                }
                if upto == newest {
                    return Ok(0);
                }
                conn.query_each(
                    "SELECT s.service, s.hash_prefix4
                     FROM segments_view s
                     WHERE s.segment_id IN (
                         SELECT DISTINCT target_uuid FROM events
                         WHERE ingest_seq > ?1 AND target_uuid IS NOT NULL
                     ) AND s.action_type = 'full'",
                    sql_params![upto],
                    &mut mark,
                )?;
                (newest - upto) as u64
            }
            None => {
                conn.query_each(
                    "SELECT s.service, s.hash_prefix4
                     FROM segments_view s
                     WHERE s.segment_id IN (SELECT DISTINCT target_uuid FROM events WHERE target_uuid IS NOT NULL)
                       AND s.action_type = 'full'",
                    sql_params![],
                    &mut mark,
                )?;
                newest as u64
            }
        };
        if keep {
            let state = PersistedFullLabelOverlay {
                genesis_hash: genesis_hash.to_string(),
                ready_sites: ready_sites.iter().cloned().collect(),
                upto_seq: newest,
                full_hex: self
                    .sites
                    .iter()
                    .map(|(name, b)| {
                        (name.to_string(), PrefixBitmap64k::encode_words_hex(&b.full_labels.words()))
                    })
                    .collect(),
            };
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                sql_params![META_FULL_LABEL_OVERLAY_V1, &serde_json::to_string(&state)?],
            )?;
        }
        Ok(looked_at)
    }

    /// What an earlier start kept, if it belongs to the same genesis data and the same sites.
    #[allow(clippy::type_complexity)]
    fn load_overlay(
        conn: &dyn DbConn,
        genesis_hash: &str,
        ready_sites: &BTreeSet<String>,
    ) -> Result<Option<(i64, BTreeMap<&'static str, [u64; 1024]>)>> {
        let raw: Option<String> = conn.query_opt(
            "SELECT value FROM meta WHERE key = ?1",
            sql_params![META_FULL_LABEL_OVERLAY_V1],
            |r| r.get(0),
        )?;
        let Some(p) = raw.and_then(|s| serde_json::from_str::<PersistedFullLabelOverlay>(&s).ok())
        else {
            return Ok(None);
        };
        if p.genesis_hash != genesis_hash
            || !p.ready_sites.iter().eq(ready_sites.iter())
            || p.upto_seq < 0
        {
            return Ok(None);
        }
        let mut words = BTreeMap::new();
        for s in crate::sites::BUILTIN_SITES {
            match p.full_hex.get(s.name).and_then(|h| PrefixBitmap64k::decode_words_hex(h)) {
                Some(w) => words.insert(s.name, w),
                None => return Ok(None),
            };
        }
        Ok(Some((p.upto_seq, words)))
    }

    pub(crate) fn compute_genesis_bitmaps_from_conn(
        conn: &dyn DbConn,
        hdd_covering_index: bool,
    ) -> Result<(
        BTreeMap<&'static str, [u64; 1024]>,
        BTreeMap<&'static str, [u64; 1024]>,
    )> {
        let mut full_map: BTreeMap<&'static str, [u64; 1024]> = BTreeMap::new();
        let mut lock_map: BTreeMap<&'static str, [u64; 1024]> = BTreeMap::new();
        for s in crate::sites::BUILTIN_SITES {
            full_map.insert(s.name, [0u64; 1024]);
            lock_map.insert(s.name, [0u64; 1024]);
        }

        let set_word = |map: &mut BTreeMap<&'static str, [u64; 1024]>, svc: &str, p4: u16| {
            if let Some(site) = crate::sites::lookup_site(svc) {
                if let Some(words) = map.get_mut(site.name) {
                    words[(p4 >> 6) as usize] |= 1u64 << (p4 & 63);
                }
            }
        };

        conn.query_each(
            "SELECT l.scope, h.hash_prefix4
             FROM genesis_lock_categories l
             JOIN lock_category_hashes h ON h.video_id = l.video_id",
            sql_params![],
            |r| {
                let scope: String = r.get(0)?;
                let p4_s: String = r.get(1)?;
                if let Ok(p4) = u16::from_str_radix(&p4_s, 16) {
                    set_word(&mut lock_map, &scope, p4);
                }
                Ok(())
            },
        )?;

        if hdd_covering_index {
            // Seek monotonically forward (`0000..=ffff`) on `idx_seg_prefix_cover(hash_prefix4, action_type, service)
            // WHERE hidden = 0 AND votes > -2`, skipping 99%+ non-'full' rows inside each prefix bucket.
            for p4 in 0u16..=u16::MAX {
                let p4_hex = format!("{p4:04x}");
                conn.query_each(
                    "SELECT DISTINCT service
                     FROM segments_view
                     WHERE hash_prefix4 = ?1 AND action_type = 'full' AND hidden = 0 AND votes > -2",
                    sql_params![&p4_hex],
                    |r| {
                        let svc: String = r.get(0)?;
                        set_word(&mut full_map, &svc, p4);
                        Ok(())
                    },
                )?;
            }
        } else {
            // 100% index-only scan on compact partial index `idx_seg_full_labels`.
            conn.query_each(
                "SELECT DISTINCT service, hash_prefix4
                 FROM segments_view
                 WHERE action_type = 'full' AND hidden = 0 AND votes > -2",
                sql_params![],
                |r| {
                    let svc: String = r.get(0)?;
                    let p4_s: String = r.get(1)?;
                    if let Ok(p4) = u16::from_str_radix(&p4_s, 16) {
                        set_word(&mut full_map, &svc, p4);
                    }
                    Ok(())
                },
            )?;
        }

        Ok((full_map, lock_map))
    }

    pub(crate) fn apply_computed_and_mark_ready(
        &self,
        full_map: &BTreeMap<&'static str, [u64; 1024]>,
        lock_map: &BTreeMap<&'static str, [u64; 1024]>,
    ) {
        for (name, b) in &self.sites {
            if let Some(words) = full_map.get(name) {
                b.full_labels.or_words(words);
            }
            if let Some(words) = lock_map.get(name) {
                b.genesis_locks.or_words(words);
            }
            b.full_labels.mark_ready();
            b.genesis_locks.mark_ready();
        }
    }

    fn encode_persisted_json(
        genesis_hash: &str,
        ready_sites: &BTreeSet<String>,
        full_map: &BTreeMap<&'static str, [u64; 1024]>,
        lock_map: &BTreeMap<&'static str, [u64; 1024]>,
    ) -> Result<String> {
        let persisted = PersistedGenesisPrefixBitmaps {
            genesis_hash: genesis_hash.to_string(),
            ready_sites: ready_sites.iter().cloned().collect(),
            full_hex: full_map
                .iter()
                .map(|(k, w)| ((*k).to_string(), PrefixBitmap64k::encode_words_hex(w)))
                .collect(),
            lock_hex: lock_map
                .iter()
                .map(|(k, w)| ((*k).to_string(), PrefixBitmap64k::encode_words_hex(w)))
                .collect(),
        };
        Ok(serde_json::to_string(&persisted)?)
    }

    fn try_load_persisted(
        &self,
        conn: &dyn DbConn,
        genesis_hash: &str,
        ready_sites: &BTreeSet<String>,
    ) -> Result<bool> {
        if genesis_hash.is_empty() || genesis_hash == "none" {
            return Ok(false);
        }
        let Some(raw): Option<String> = conn.query_opt(
            "SELECT value FROM meta WHERE key = ?1",
            sql_params![META_GENESIS_PREFIX_BITMAPS_V1],
            |r| r.get(0),
        )?
        else {
            return Ok(false);
        };
        let Ok(p) = serde_json::from_str::<PersistedGenesisPrefixBitmaps>(&raw) else {
            return Ok(false);
        };
        let expected_ready: Vec<String> = ready_sites.iter().cloned().collect();
        if p.genesis_hash != genesis_hash || p.ready_sites != expected_ready {
            return Ok(false);
        }
        let mut full_map = BTreeMap::new();
        let mut lock_map = BTreeMap::new();
        for s in crate::sites::BUILTIN_SITES {
            let Some(fh) = p.full_hex.get(s.name) else {
                return Ok(false);
            };
            let Some(lh) = p.lock_hex.get(s.name) else {
                return Ok(false);
            };
            let Some(fw) = PrefixBitmap64k::decode_words_hex(fh) else {
                return Ok(false);
            };
            let Some(lw) = PrefixBitmap64k::decode_words_hex(lh) else {
                return Ok(false);
            };
            full_map.insert(s.name, fw);
            lock_map.insert(s.name, lw);
        }
        self.apply_computed_and_mark_ready(&full_map, &lock_map);
        Ok(true)
    }

    pub(crate) fn rebuild_and_persist_sync(
        &self,
        conn: &dyn DbConn,
        genesis_hash: &str,
        ready_sites: &BTreeSet<String>,
        hdd_covering_index: bool,
    ) -> Result<()> {
        // New genesis rows: events that came first may refer to them, so nothing kept counts.
        conn.execute("DELETE FROM meta WHERE key = ?1", sql_params![META_FULL_LABEL_OVERLAY_V1])?;
        self.overlay_event_touched_full_labels(conn, genesis_hash, ready_sites)?;
        let (full_map, lock_map) =
            Self::compute_genesis_bitmaps_from_conn(conn, hdd_covering_index)?;
        self.apply_computed_and_mark_ready(&full_map, &lock_map);
        if !genesis_hash.is_empty() && genesis_hash != "none" {
            let json = Self::encode_persisted_json(genesis_hash, ready_sites, &full_map, &lock_map)?;
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                sql_params![META_GENESIS_PREFIX_BITMAPS_V1, &json],
            )?;
        }
        Ok(())
    }

    pub(crate) fn load_or_init_on_open(
        &self,
        conn: &dyn DbConn,
        genesis_hash: &str,
        ready_sites: &BTreeSet<String>,
        hdd_covering_index: bool,
    ) -> Result<()> {
        let started = std::time::Instant::now();
        let looked_at = self.overlay_event_touched_full_labels(conn, genesis_hash, ready_sites)?;
        if looked_at > 0 {
            info!(
                "Checked {looked_at} event(s) for full-video labels in {:.1}s",
                started.elapsed().as_secs_f64()
            );
        }
        if self.try_load_persisted(conn, genesis_hash, ready_sites)? {
            return Ok(());
        }
        if !hdd_covering_index || genesis_hash.is_empty() || genesis_hash == "none" {
            let (full_map, lock_map) = Self::compute_genesis_bitmaps_from_conn(conn, false)?;
            self.apply_computed_and_mark_ready(&full_map, &lock_map);
            if !genesis_hash.is_empty() && genesis_hash != "none" {
                let json =
                    Self::encode_persisted_json(genesis_hash, ready_sites, &full_map, &lock_map)?;
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    sql_params![META_GENESIS_PREFIX_BITMAPS_V1, &json],
                )?;
            }
        }
        Ok(())
    }
}

/// Dedicated single-writer database Actor: serializes writes deterministically while keeping
/// in-memory per-scope 65,536-bucket XOR reconcile indexes and TrustSnapshot strictly consistent
/// across both SQLite and PostgreSQL backends.
#[derive(Clone)]
pub struct DbHandle {
    pub reader: Arc<ReadPool>,
    /// Connections for lookups that read a handful of rows (see [`Self::quick_read`]).
    /// On PostgreSQL the same pool as `reader`.
    quick_reader: Arc<ReadPool>,
    /// How many wide prefix lookups may run at once (see [`Self::read_by_prefix`]).
    wide_reads: Arc<Semaphore>,
    /// [`LONG_PREFIX_INDEX`] was seen to be there.
    long_prefix_ready: Arc<AtomicBool>,
    /// [`CONTRIBUTOR_INDEX`] was seen to be there.
    contributor_index_ready: Arc<AtomicBool>,
    /// Connections for whole-video labels only (see [`Self::read_labels`]).
    label_reader: Arc<ReadPool>,
    /// The writer is busy for minutes: new submissions are refused instead of left waiting.
    writes_paused: Arc<AtomicBool>,
    writer: Arc<WriterInner>,
    pub reconcile_index: Arc<RwLock<ScopedReconcileIndex>>,
    pub trust_snapshot: Arc<RwLock<TrustSnapshot>>,
    pub known_event_ids: Arc<RwLock<EventIdCache>>,
    pub known_segment_ids: Arc<RwLock<SegmentIdSet>>,
    pub known_keys: Arc<RwLock<KeyCache>>,
    pub latest_seq: Arc<AtomicU64>,
    pub stats_epoch: Arc<AtomicU64>,
    pub segment_epochs: Arc<SegmentEpochTracker>,
    pub prefix_bitmaps: Arc<ServicePrefixBitmaps>,
    hdd_covering_index: bool,
    pub stats_collection_started_date: Arc<RwLock<String>>,
    pub genesis_hash: Arc<String>,
    pub genesis_primary_service: Arc<String>,
    /// Precomputed aggregates over `genesis_segments` & `user_names` (refreshed atomically on online P2P genesis backfill).
    pub genesis_baseline: Arc<RwLock<Option<Arc<stats::GenesisStatsBaseline>>>>,
    /// The network definition this node works under (same on every node of the network).
    pub network: Arc<NetworkParams>,
    /// Who the anchor nodes are: the rule's inputs from the definition, and this node's chain.
    pub membership: MembershipRules,
    /// Simulated wall-clock advance in milliseconds (0 in production; shared in tests).
    pub clock_offset_ms: Arc<AtomicU64>,
    /// Local node public key id (for anchor-role & promotion-notice scope checks).
    pub node_pubkey: Arc<String>,
    /// Validated `[node] enabled_services` configured by the operator (used when non-anchor).
    pub configured_services: Arc<BTreeSet<String>>,
    /// Active promotion notice when this community node is proposed as an anchor in an open resolution.
    pub promotion_notice: Arc<RwLock<Option<PromotionNoticeStatus>>>,
    /// Sites last synced into this DB (`meta['active_synced_services']`), used to detect scope expansion.
    pub active_synced_services: Arc<RwLock<BTreeSet<String>>>,
    /// Sites whose pinned genesis snapshot (if any) is verified and ready to serve.
    pub ready_genesis_services: Arc<RwLock<BTreeSet<String>>>,
    /// Monotonically incremented whenever effective hosted sites expand (triggers rollup cursor rewind).
    pub service_scope_epoch: Arc<AtomicU64>,
    deactivated_keys: Arc<RwLock<Arc<HashSet<String>>>>,
    /// The fingerprint of the statements, computed once per change.
    pub statements_root: Arc<statements::RootCache>,
}

impl DbHandle {
    pub fn open(
        cfg: &Config,
        node_kp: &crate::crypto::NodeKeyPair,
        bridge_kp: &crate::crypto::NodeKeyPair,
    ) -> Result<Self> {
        if cfg.storage_backend_kind()? == StorageBackendKind::Postgres {
            backend::run_outside_tokio(|| Self::open_inner(cfg, node_kp, bridge_kp))
        } else {
            Self::open_inner(cfg, node_kp, bridge_kp)
        }
    }

    fn open_inner(
        cfg: &Config,
        node_kp: &crate::crypto::NodeKeyPair,
        bridge_kp: &crate::crypto::NodeKeyPair,
    ) -> Result<Self> {
        let node_pubkey = node_kp.pubkey_hex();
        let configured_services = Arc::new(cfg.node.validated_enabled_services()?);
        let db_path: &Path = &cfg.node.db_path;
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let backend_kind = cfg.storage_backend_kind()?;
        let active_lock = if backend_kind == StorageBackendKind::Sqlite {
            Some(genesis::acquire_sqlite_active_lock(db_path)?)
        } else {
            None
        };
        let mut conn: Box<dyn DbConn + Send> = match backend_kind {
            StorageBackendKind::Sqlite => {
                let c = Connection::open(db_path)
                    .with_context(|| format!("failed to open sqlite db at {}", db_path.display()))?;
                init_schema(&c)?;
                Box::new(c)
            }
            #[cfg(feature = "postgres")]
            StorageBackendKind::Postgres => {
                let c = backend::pg::PgConn::connect(&cfg.storage.url)?;
                backend::pg::init_postgres_schema(&c)?;
                Box::new(c)
            }
            #[cfg(not(feature = "postgres"))]
            StorageBackendKind::Postgres => unreachable!(),
        };

        // Zero-touch P2P genesis bootstrap: if pinned genesis data is absent locally and pinned
        // federation peers are configured, automatically stream, verify, and stage it before opening.
        let missing_genesis = genesis::required_missing_genesis_sites(
            cfg,
            conn.as_ref(),
            &node_pubkey,
            &configured_services,
        )?;
        if !missing_genesis.is_empty()
            && cfg.federation.enabled
            && !cfg.federation.pinned_peers.is_empty()
        {
            match backend_kind {
                StorageBackendKind::Sqlite => {
                    drop(conn);
                    genesis::bootstrap_genesis_from_peers_sqlite_already_locked(
                        cfg,
                        &missing_genesis,
                        genesis::DEFAULT_BOOTSTRAP_CHUNK_LIMIT,
                    )?;
                    let c = Connection::open(db_path).with_context(|| {
                        format!(
                            "failed to reopen sqlite db after P2P genesis bootstrap at {}",
                            db_path.display()
                        )
                    })?;
                    init_schema(&c)?;
                    conn = Box::new(c);
                }
                #[cfg(feature = "postgres")]
                StorageBackendKind::Postgres => {
                    genesis::bootstrap_genesis_from_peers_pg(conn.as_ref(), cfg, &missing_genesis)?;
                }
                #[cfg(not(feature = "postgres"))]
                StorageBackendKind::Postgres => unreachable!(),
            }
        }

        sync_hdd_covering_index(conn.as_ref(), cfg.storage.hdd_covering_index)?;

        // Persist this node's own node and bridge public keys so they are always known locally.
        for own_kp in [node_kp, bridge_kp] {
            conn.execute(
                "INSERT INTO keys (key_id, suite, pubkey) VALUES (?1, ?2, ?3)
                 ON CONFLICT(key_id) DO NOTHING",
                sql_params![
                    own_kp.pubkey_hex(),
                    own_kp.suite() as i64,
                    own_kp.public_key_bytes(),
                ],
            )?;
        }

        // Load the stored v2 genesis fingerprint (recomputing only when missing/older format or
        // when empty/"none" disagrees with table presence); full verification is `verify-genesis`.
        let genesis_hash: String = genesis::load_or_refresh_genesis_fingerprint(conn.as_ref())?;
        let genesis_primary_service: String = genesis::read_genesis_primary_service(conn.as_ref());
        let network = NetworkParams::resolve(&cfg.network, &genesis_hash)?;
        if !network.genesis_hashes.is_empty() {
            // Strict partial pinning: any built-in site NOT listed in `[network.genesis_hashes]`
            // (or pinned to `"none"`) must hold 0 genesis rows.
            for site in crate::sites::BUILTIN_SITES {
                let svc = site.name;
                let per_site_key = format!("genesis_hash:{svc}");
                let actual: Option<String> = conn.query_opt(
                    "SELECT value FROM meta WHERE key = ?1",
                    sql_params![&per_site_key],
                    |r| r.get(0),
                )?;
                let effective_actual = match actual {
                    Some(v) if !v.is_empty() => v,
                    _ if genesis_hash != "none" && genesis_primary_service == svc => {
                        genesis_hash.clone()
                    }
                    _ => "none".to_string(),
                };
                match network.genesis_hashes.get(svc) {
                    Some(expected_site_hash)
                        if !expected_site_hash.is_empty() && expected_site_hash != "none" =>
                    {
                        if configured_services.contains(svc)
                            && effective_actual != *expected_site_hash
                        {
                            bail!(
                                "this node enables '{svc}' and [network.genesis_hashes] pins\n  {expected_site_hash}\n\
                                 but the database holds\n  {effective_actual}\n\
                                 Import the genesis data for '{svc}' (`bsb-mesh import-genesis --service {svc}`), \
                                 or correct `[network.genesis_hashes]`."
                            );
                        }
                    }
                    _ => {
                        let has_unpinned_rows = conn
                            .query_opt(
                                "SELECT 1 FROM segments_view WHERE has_genesis_base = 1 AND service = ?1 LIMIT 1",
                                sql_params![svc],
                                |_| Ok(true),
                            )?
                            .unwrap_or(false);
                        if effective_actual != "none" || has_unpinned_rows {
                            bail!(
                                "network pins [network.genesis_hashes] without site '{svc}', but the database holds unpinned genesis data ({effective_actual})"
                            );
                        }
                    }
                }
            }
        }
        let mat = repo::MaterializeParams::from_network(&network);
        // This node's memory of how the anchor list came about: a file of its own next to the
        // database, so that it survives the database being rebuilt (council.rs).
        // When the local file is missing (e.g. remote PostgreSQL / container disk recreation),
        // restore it from the `meta` mirror if one was recorded for this network.
        let chain_path = crate::council::ChainStore::path_for(db_path);
        let mut rules = MembershipRules::from_network(&network);
        if !chain_path.exists() {
            if let Ok(Some(raw)) = conn.query_opt(
                "SELECT value FROM meta WHERE key = ?1",
                sql_params![META_COUNCIL_CHAIN_JSON],
                |r| r.get::<String>(0),
            ) {
                if let Ok(mirrored) = serde_json::from_str::<ChainState>(&raw) {
                    let is_creator_stub = mirrored.network_id.is_empty()
                        && mirrored.epoch == 0
                        && mirrored.decided.is_empty()
                        && !mirrored.creator_of.is_empty()
                        && mirrored.creator_of == network.definition_id;
                    let verified = if is_creator_stub {
                        mirrored.check().is_ok()
                    } else if mirrored.network_id == network.network_id {
                        match repo::load_all_council_records(conn.as_ref()) {
                            Ok(council_events) => {
                                mirrored.verify_mirrored_chain(&rules.council, &council_events)
                            }
                            Err(e) => {
                                warn!("Could not load governance events to verify council mirror: {e:#}");
                                false
                            }
                        }
                    } else {
                        false
                    };
                    if verified {
                        if let Err(e) = crate::council::ChainStore::write_file(&chain_path, &mirrored) {
                            warn!(
                                "Could not restore council chain file {} from database mirror: {e:#}",
                                chain_path.display()
                            );
                        } else {
                            info!(
                                "Restored verified council chain file {} from database mirror (epoch {}, established={})",
                                chain_path.display(),
                                mirrored.epoch,
                                mirrored.established
                            );
                        }
                    } else {
                        warn!(
                            "Discarding unverified or tampered council chain mirror in database for network {}; starting fresh",
                            &network.network_id[..network.network_id.len().min(12)]
                        );
                    }
                }
            }
        }
        rules.chain = Arc::new(crate::council::ChainStore::open(&chain_path)?);
        // The peers whose word it takes about the list (before the chain is first brought up to
        // date below: a restarted node must not decide by its own clock what it would otherwise
        // have asked them about).
        let self_url = crate::state::normalize_peer_url(&cfg.node.public_url).unwrap_or_default();
        let pinned: Vec<String> = if cfg.federation.enabled {
            cfg.federation
                .pinned_peers
                .iter()
                .filter_map(|p| crate::state::normalize_peer_url(p))
                .filter(|u| !u.is_empty() && *u != self_url)
                .collect()
        } else {
            Vec::new()
        };
        // A node decides about the list with its pinned peers. Without pinned peers it decides
        // by itself only when nobody else can have a say: it does not federate, or it is the
        // only anchor node (council.rs). Peers it merely discovered play no part.
        rules.chain.configure_peers(&pinned, !cfg.federation.enabled);
        rules.chain.configure_node(&node_pubkey, &network.definition_id);
        let membership = rules.clone();

        // Did the rules that turn records into results change since this database was last
        // written (another network definition, a newer rule set)?
        let mat_fingerprint =
            format!("rules={}|net={}", crate::network::RULES_VERSION, network.network_id);
        let stored_fingerprint: Option<String> = conn.query_opt(
            "SELECT value FROM meta WHERE key = 'materialize_fingerprint'",
            sql_params![],
            |r| r.get(0),
        )?;
        let mut rules_changed = stored_fingerprint.as_deref() != Some(mat_fingerprint.as_str());
        if !rules_changed {
            // Events that sit aside although this definition allows them (left behind by a start
            // under another definition that never completed) are put back, and the view redone.
            let (_, put_back) =
                repo::align_events_with_network_pow(conn.as_ref(), &network, false)?;
            if put_back > 0 {
                info!("Put back {put_back} event(s) that satisfy the network's proof-of-work");
                rules_changed = true;
            }
        }
        if rules_changed {
            // From here until the view has been repaired the database is in between two
            // definitions. Say so first: if this start is interrupted (or the operator stops it
            // and puts the old definition back), the next start must redo all of it, including
            // putting back events that were set aside.
            conn.execute(
                "INSERT INTO meta (key, value) VALUES ('materialize_fingerprint', 'changing')
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                sql_params![],
            )?;
            // Stored events must satisfy the network definition this node now works under.
            let (set_aside, put_back) =
                repo::align_events_with_network_pow(conn.as_ref(), &network, true)?;
            if set_aside > 0 {
                warn!(
                    "Set aside {set_aside} stored event(s) that lack the proof-of-work this network \
                     requires ({} bits for submissions and attestations, {} for votes). No other node \
                     of the network would accept them, so they no longer count here either. If this \
                     node used to run with a lower level, set `[network] submit_pow_bits` / \
                     `vote_pow_bits` to it (on every node of your network) and restart: nothing was \
                     deleted, the events are put back.",
                    network.submit_pow_bits, network.vote_pow_bits
                );
            }
            if put_back > 0 {
                info!("Put back {put_back} event(s) that satisfy the network's proof-of-work again");
            }
        }
        migrate_local_skip_counters(conn.as_ref(), &node_pubkey)?;

        // Hydrate in-memory scoped reconcile index, bounded EventIdCache & latest_seq
        let mut reconcile = ScopedReconcileIndex::new();
        let mut known_ids = EventIdCache::default();
        let mut max_seq: u64 = 0;
        conn.query_stream(
            "SELECT ingest_seq, scope, event_id FROM events",
            sql_params![],
            |row| {
                let seq: i64 = row.get(0)?;
                let scope: String = row.get(1)?;
                let eid: String = row.get(2)?;
                if seq as u64 > max_seq {
                    max_seq = seq as u64;
                }
                if let Ok(arr) = parse_hex_32(&eid) {
                    reconcile.insert(&scope, &arr);
                }
                known_ids.insert(&eid);
                Ok(())
            },
        )?;
        // (`ingest_seq` is AUTOINCREMENT / BIGSERIAL, so a purge of the newest rows never lets a number be reused.)
        match conn.dialect() {
            SqlDialect::Sqlite => {
                if let Ok(Some(seq)) = conn.query_opt(
                    "SELECT seq FROM sqlite_sequence WHERE name = 'events'",
                    sql_params![],
                    |r| r.get::<i64>(0),
                ) {
                    max_seq = max_seq.max(seq.max(0) as u64);
                }
            }
            SqlDialect::Postgres => {
                if let Ok(Some(seq)) = conn.query_opt(
                    "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM events_ingest_seq_seq",
                    sql_params![],
                    |r| r.get::<i64>(0),
                ) {
                    max_seq = max_seq.max(seq.max(0) as u64);
                }
            }
        }

        let clock_offset_ms = cfg.clock_offset_ms.clone();
        let open_now_ms = || now_unix_ms().saturating_add(clock_offset_ms.load(Ordering::Relaxed));

        // Initialize or load Asia/Shanghai stats collection start date
        let default_today = unix_ms_to_cst_date(open_now_ms());
        let mut started_date: String = if parse_cst_date(&cfg.stats.collection_started_date).is_some()
        {
            cfg.stats.collection_started_date.clone()
        } else {
            conn.query_opt(
                "SELECT value FROM meta WHERE key = 'stats_collection_started_date'",
                sql_params![],
                |r| r.get::<String>(0),
            )
            .ok()
            .flatten()
            .filter(|d: &String| parse_cst_date(d).is_some())
            .unwrap_or_else(|| default_today.clone())
        };
        if let Ok(Some(Some(min_date))) = conn.query_opt(
            "SELECT MIN(stat_date) FROM stats_rollups WHERE node_pubkey = ?1",
            sql_params![&node_pubkey],
            |r| r.get::<Option<String>>(0),
        ) {
            if parse_cst_date(&min_date).is_some() && min_date < started_date {
                started_date = min_date;
            }
        }
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('stats_collection_started_date', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            sql_params![&started_date],
        )?;

        // Is `segments_view` in line with the records and the rules? It is if nothing says
        // otherwise: the rules are the ones it was computed under, no genesis re-import is waiting
        // to be folded in, and the trust snapshot is the one it was last brought in line with.
        let trust_snap = repo::compile_trust(conn.as_ref(), &rules, open_now_ms())?;
        let initial_chain_json = mirror_council_chain_to_meta(conn.as_ref(), &rules.chain.chain())
            .unwrap_or_default();

        // Hydrate previously synced site scopes, evaluate anchor role / open promotion notice, and
        // rewind peer cursors automatically if the effective hosted site set expanded.
        let stored_synced: Option<String> = conn.query_opt(
            "SELECT value FROM meta WHERE key = 'active_synced_services'",
            sql_params![],
            |r| r.get(0),
        )?;
        let initial_synced_set: BTreeSet<String> = match stored_synced {
            Some(raw) => raw
                .split(',')
                .filter_map(|s| crate::sites::lookup_site_exact(s.trim()).map(|sp| sp.name.to_string()))
                .collect(),
            None => {
                let has_cursors = conn
                    .query_opt("SELECT 1 FROM peer_cursors LIMIT 1", sql_params![], |_| Ok(true))?
                    .unwrap_or(false);
                if has_cursors {
                    (*configured_services).clone()
                } else if trust_snap.is_anchor(&node_pubkey) {
                    crate::sites::supported_service_names().into_iter().collect()
                } else {
                    (*configured_services).clone()
                }
            }
        };
        let promotion_notice: Arc<RwLock<Option<PromotionNoticeStatus>>> =
            Arc::new(RwLock::new(None));
        let active_synced_services: Arc<RwLock<BTreeSet<String>>> =
            Arc::new(RwLock::new(initial_synced_set));
        let service_scope_epoch = Arc::new(AtomicU64::new(0));
        evaluate_promotion_and_sync_scope(
            conn.as_ref(),
            &node_pubkey,
            &configured_services,
            &trust_snap,
            &rules,
            open_now_ms(),
            &promotion_notice,
            &active_synced_services,
            &service_scope_epoch,
        )?;
        let mut ready_genesis_set: BTreeSet<String> = BTreeSet::new();
        for site in crate::sites::BUILTIN_SITES {
            let svc = site.name;
            let expected_opt = network
                .genesis_hashes
                .get(svc)
                .filter(|h| !h.is_empty() && h.as_str() != "none");
            if let Some(expected_fp) = expected_opt {
                let meta_key = format!("genesis_hash:{svc}");
                let actual_fp = conn
                    .query_opt(
                        "SELECT value FROM meta WHERE key = ?1",
                        sql_params![&meta_key],
                        |r| r.get::<String>(0),
                    )?
                    .or_else(|| {
                        (svc == genesis_primary_service && genesis_hash != "none")
                            .then(|| genesis_hash.clone())
                    })
                    .unwrap_or_else(|| "none".to_string());
                if actual_fp == *expected_fp {
                    ready_genesis_set.insert(svc.to_string());
                } else {
                    let effective_now = active_synced_services.read().unwrap().clone();
                    if effective_now.contains(svc) {
                        let is_anchor_now = trust_snap.is_anchor(&node_pubkey);
                        let can_online_backfill = cfg.federation.enabled
                            && !cfg.federation.pinned_peers.is_empty()
                            && actual_fp == "none"
                            && !configured_services.contains(svc);
                        let must_hard_fail = actual_fp != "none"
                            || configured_services.contains(svc)
                            || (is_anchor_now && !can_online_backfill);
                        if must_hard_fail {
                            bail!(
                                "this node hosts site '{svc}' and [network.genesis_hashes] pins\n  {expected_fp}\n\
                                 but the database holds\n  {actual_fp}\n\
                                 Import the genesis snapshot with `bsb-mesh import-genesis --service {svc} ...`."
                            );
                        } else {
                            warn!(
                                "Hosted site '{svc}' is missing pinned genesis {expected_fp} (currently {actual_fp}); \
                                 serving 503 service_backfilling for '{svc}' until automatic P2P genesis backfill completes."
                            );
                        }
                    }
                }
            } else {
                ready_genesis_set.insert(svc.to_string());
            }
        }
        let ready_genesis_services = Arc::new(RwLock::new(ready_genesis_set));
        let trust_digest = trust_snap.digest();
        let import_pending: bool = conn
            .query_opt(
                "SELECT 1 FROM meta WHERE key = 'rematerialize_all_on_start'",
                sql_params![],
                |_| Ok(true),
            )?
            .unwrap_or(false);
        let view_digest = repo::get_view_trust_digest(conn.as_ref())?;
        if rules_changed || import_pending || view_digest.as_deref() != Some(trust_digest.as_str()) {
            repo::set_view_trust_digest(conn.as_ref(), repo::VIEW_DIGEST_PENDING)?;
            let remat = repo::repair_view_fully(conn.as_ref(), &trust_snap, &mat)?;
            conn.execute(
                "INSERT INTO meta (key, value) VALUES ('materialize_fingerprint', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                sql_params![&mat_fingerprint],
            )?;
            conn.execute(
                "DELETE FROM meta WHERE key = 'rematerialize_all_on_start'",
                sql_params![],
            )?;
            repo::set_view_trust_digest(conn.as_ref(), &trust_digest)?;
            if remat > 0 {
                info!("Brought the served view in line with the records and rules: recomputed {remat} segments");
            }
        }
        warn_if_own_statements_do_not_count(
            conn.as_ref(),
            &node_pubkey,
            &trust_snap,
            &rules,
            open_now_ms(),
        )?;

        // Hydrate bounded KeyCache (pinning own + authority/genesis/seed keys and capping regular
        // keys to EAGER_KEY_CACHE_MAX so 1M disposable keys cannot exhaust RAM on startup).
        let mut keys_cache = KeyCache::default();
        let mut pinned_ids: BTreeSet<String> = BTreeSet::new();
        pinned_ids.insert(node_kp.pubkey_hex());
        pinned_ids.insert(bridge_kp.pubkey_hex());
        pinned_ids.extend(network.genesis_keys.iter().cloned());
        pinned_ids.extend(network.seed_keys.iter().cloned());
        pinned_ids.extend(trust_snap.anchors.iter().cloned());
        pinned_ids.extend(trust_snap.trusted_pubkeys.iter().cloned());
        for kid in &pinned_ids {
            if let Ok(Some((suite, pk))) = conn.query_opt(
                "SELECT suite, pubkey FROM keys WHERE key_id = ?1",
                sql_params![kid],
                |row| Ok((row.get::<i64>(0)? as u8, row.get::<Vec<u8>>(1)?)),
            ) {
                keys_cache.insert_pinned(kid.clone(), (suite, pk));
            }
        }
        let mut loaded_keys = 0usize;
        let limit_keys = (EAGER_KEY_CACHE_MAX + 1) as i64;
        conn.query_each(
            "SELECT key_id, suite, pubkey FROM keys LIMIT ?1",
            sql_params![limit_keys],
            |row| {
                loaded_keys += 1;
                if loaded_keys <= EAGER_KEY_CACHE_MAX {
                    let kid: String = row.get(0)?;
                    let suite = row.get::<i64>(1)? as u8;
                    let pk: Vec<u8> = row.get(2)?;
                    keys_cache.insert(kid, (suite, pk));
                } else {
                    keys_cache.mark_incomplete();
                }
                Ok(())
            },
        )?;
        for (role, list) in [
            ("genesis_keys", &network.genesis_keys),
            ("seed_keys", &network.seed_keys),
        ] {
            for kid in list {
                if !keys_cache.contains_key(kid) {
                    info!(
                        "Configured [network] {role} key id {kid} has not been seen with a public key yet \
                         (if this config still lists a pre-v2 32-byte Ed25519 public key, no key will ever match it)"
                    );
                }
            }
        }

        // Load persisted per-site + global GenesisStatsBaseline in O(1) when present & matching
        // `genesis_hash`, otherwise build & persist it once. Also avoid scanning 10M+ segments_view
        // rows for `known_segment_ids` by switching automatically to bounded hot-cache mode.
        let genesis_baseline_opt =
            stats::GenesisStatsBaseline::load_or_build_persisted(conn.as_ref(), &genesis_hash)?;
        let prefix_bitmaps = Arc::new(ServicePrefixBitmaps::new());
        prefix_bitmaps.load_or_init_on_open(
            conn.as_ref(),
            &genesis_hash,
            &ready_genesis_services.read().unwrap(),
            cfg.storage.hdd_covering_index,
        )?;

        let count = |sql: &str| -> Result<u64> {
            Ok(conn.query_row(sql, sql_params![], |r| r.get::<i64>(0))?.max(0) as u64)
        };
        // (Only whether there are too many matters here, and the genesis alone may settle that.)
        let seg_count: u64 = match genesis_baseline_opt.as_ref().map(|base| base.all_segments()) {
            Some(genesis) if genesis > EAGER_SEGMENT_SET_MAX => genesis,
            Some(genesis) => genesis
                .saturating_add(count("SELECT COUNT(*) FROM segments_view WHERE origin != 'genesis'")?),
            None => count("SELECT COUNT(*) FROM segments_view")?,
        };

        let known_segs = if seg_count <= EAGER_SEGMENT_SET_MAX {
            let mut set = SegmentIdSet::with_capacity(seg_count as usize);
            conn.query_stream("SELECT segment_id FROM segments_view", sql_params![], |row| {
                set.insert(row.get_str(0)?);
                Ok(())
            })?;
            set
        } else {
            info!(
                "Segment count (at least {seg_count}) exceeds eager threshold ({EAGER_SEGMENT_SET_MAX}); \
                 using bounded hot-cache SegmentIdSet backed by PK index lookups"
            );
            SegmentIdSet::new_hot_cache()
        };

        let reader = Arc::new(ReadPool::open_for_config(cfg)?);
        let quick_reader = match cfg.storage_backend_kind()? {
            StorageBackendKind::Sqlite => {
                Arc::new(ReadPool::open(&cfg.node.db_path, QUICK_READ_CONNECTIONS)?)
            }
            StorageBackendKind::Postgres => reader.clone(),
        };
        let label_reader = match cfg.storage_backend_kind()? {
            StorageBackendKind::Sqlite => {
                Arc::new(ReadPool::open(&cfg.node.db_path, LABEL_READ_CONNECTIONS)?)
            }
            StorageBackendKind::Postgres => reader.clone(),
        };
        let slow_disk = cfg.storage.hdd_covering_index || crate::config::is_low_memory_host();
        let wide_reads = Arc::new(Semaphore::new(if slow_disk {
            1
        } else {
            (cfg.effective_max_connections() / 2).max(2)
        }));
        let reconcile_index = Arc::new(RwLock::new(reconcile));
        let trust_snapshot = Arc::new(RwLock::new(trust_snap));
        let known_event_ids = Arc::new(RwLock::new(known_ids));
        let known_segment_ids = Arc::new(RwLock::new(known_segs));
        let known_keys = Arc::new(RwLock::new(keys_cache));
        let latest_seq = Arc::new(AtomicU64::new(max_seq));
        let stats_epoch = Arc::new(AtomicU64::new(1));
        if let Some(ref base) = genesis_baseline_opt {
            base.attach_stats_epoch(stats_epoch.clone());
        }
        let segment_epochs = Arc::new(SegmentEpochTracker::new());
        let stats_collection_started_date = Arc::new(RwLock::new(started_date));

        let (tx, rx) = mpsc::channel::<WriteCommand>(512);
        let max_daily_submits = cfg.pow.max_daily_submits_per_untrusted;
        let max_daily_votes = cfg.pow.max_daily_votes_per_untrusted;

        let genesis_baseline = Arc::new(RwLock::new(genesis_baseline_opt));
        let w_genesis_baseline = genesis_baseline.clone();
        let w_reconcile = reconcile_index.clone();
        let w_trust = trust_snapshot.clone();
        let w_known = known_event_ids.clone();
        let w_known_segs = known_segment_ids.clone();
        let w_known_keys = known_keys.clone();
        let w_seq = latest_seq.clone();
        let w_epoch = stats_epoch.clone();
        let w_seg_epochs = segment_epochs.clone();
        let w_prefix_bitmaps = prefix_bitmaps.clone();
        let w_genesis_hash = genesis_hash.clone();
        let w_hdd_index = cfg.storage.hdd_covering_index;
        let w_started = stats_collection_started_date.clone();
        let w_node_pk = node_pubkey.clone();
        let w_configured_services = configured_services.clone();
        let w_promotion_notice = promotion_notice.clone();
        let w_active_synced = active_synced_services.clone();
        let w_ready_genesis = ready_genesis_services.clone();
        let w_scope_epoch = service_scope_epoch.clone();
        let w_mat = mat;
        let w_rules = rules;
        let w_db_path = PathBuf::from(db_path);
        let w_clock = clock_offset_ms.clone();
        let w_chain_json = initial_chain_json;

        let join = std::thread::Builder::new()
            .name("bsb-mesh-writer".into())
            .spawn(move || {
                let run = std::panic::AssertUnwindSafe(|| {
                    writer_loop(
                        conn,
                        w_db_path,
                        rx,
                        w_reconcile,
                        w_trust,
                        w_known,
                        w_known_segs,
                        w_known_keys,
                        w_seq,
                        w_epoch,
                        w_seg_epochs,
                        w_prefix_bitmaps,
                        w_genesis_hash,
                        w_hdd_index,
                        w_started,
                        w_node_pk,
                        w_configured_services,
                        w_promotion_notice,
                        w_active_synced,
                        w_ready_genesis,
                        w_genesis_baseline,
                        w_scope_epoch,
                        w_rules,
                        w_mat,
                        max_daily_submits,
                        max_daily_votes,
                        w_clock,
                        w_chain_json,
                    );
                });
                if std::panic::catch_unwind(run).is_err() {
                    // Without its single writer the node would keep serving reads while silently
                    // failing every write. Stop the whole process so a supervisor can restart it.
                    error!("bsb-mesh writer thread panicked; aborting the process");
                    std::process::abort();
                }
            })?;

        let deactivated_keys = Arc::new(RwLock::new(Arc::new(
            reader.with_db_sync(|conn| statements::load_deactivated(conn))?,
        )));

        Ok(Self {
            reader,
            quick_reader,
            wide_reads,
            long_prefix_ready: Arc::default(),
            contributor_index_ready: Arc::default(),
            label_reader,
            writes_paused: Arc::default(),
            writer: Arc::new(WriterInner {
                tx: Some(tx),
                join: Mutex::new(Some(join)),
                _active_lock: active_lock,
            }),
            reconcile_index,
            trust_snapshot,
            known_event_ids,
            known_segment_ids,
            known_keys,
            latest_seq,
            stats_epoch,
            segment_epochs,
            prefix_bitmaps,
            hdd_covering_index: cfg.storage.hdd_covering_index,
            stats_collection_started_date,
            genesis_hash: Arc::new(genesis_hash),
            genesis_primary_service: Arc::new(genesis_primary_service),
            genesis_baseline,
            network: Arc::new(network),
            membership,
            clock_offset_ms,
            node_pubkey: Arc::new(node_pubkey),
            configured_services,
            promotion_notice,
            active_synced_services,
            ready_genesis_services,
            service_scope_epoch,
            deactivated_keys,
            statements_root: Arc::default(),
        })
    }

    /// Run a lookup that reads only a few rows: one video, the labels of a prefix, locks. These are
    /// nearly all of the requests of viewers, so they have connections of their own and never
    /// stand in line behind statistics or wide prefix lookups.
    pub async fn quick_read<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&dyn DbConn) -> Result<R> + Send + 'static,
        R: Send + 'static,
    {
        self.quick_reader.with_db(f).await
    }

    /// Run a lookup of whole-video labels. Labels are asked for more than anything else (one
    /// request per cover, dozens at once from one page), and [`Self::keep_labels_in_memory`] sees
    /// to it that they need not wait for the disk. So they have connections of their own: in
    /// `quick_read` they would stand in line behind lookups that do.
    pub async fn read_labels<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&dyn DbConn, &ServicePrefixBitmaps) -> Result<R> + Send + 'static,
        R: Send + 'static,
    {
        let bitmaps = self.prefix_bitmaps.clone();
        self.label_reader.with_db(move |conn| f(conn, &bitmaps)).await
    }

    /// Read the Bilibili labels once from end to end (7.6 MB on the main network). They are nothing
    /// but pages of the database file, and pages that are read again and again stay in the system's
    /// file cache, so nobody who asks for labels has to wait for the disk. There is no second copy
    /// of anything that could fall behind the database. Returns how long it took: milliseconds
    /// while the pages are in memory, longer after something else pushed them out.
    /// `None`: nothing to do here (PostgreSQL has a cache of its own; or the index is still missing).
    pub async fn keep_labels_in_memory(&self) -> Result<Option<std::time::Duration>> {
        self.label_reader
            .with_db(|conn| {
                let started = std::time::Instant::now();
                let labels = repo::read_all_labels_once(conn, crate::sites::DEFAULT_SITE)?;
                Ok(labels.map(|_| started.elapsed()))
            })
            .await
    }

    /// Run a lookup of all segments under one hash prefix on `services`. For a site with hundreds
    /// of segments per prefix that means hundreds of reads all over the disk, so on a slow disk
    /// those run one after the other and leave it free for everybody else in between. With more
    /// than four digits it is a small part of them, once an index can find that part.
    pub async fn read_by_prefix<F, R>(&self, services: &[&str], digits: usize, f: F) -> Result<R>
    where
        F: FnOnce(&dyn DbConn) -> Result<R> + Send + 'static,
        R: Send + 'static,
    {
        let finds_part = self.hdd_covering_index || self.long_prefix_ready.load(Ordering::Acquire);
        let wide = services.iter().any(|s| crate::sites::has_wide_prefixes(s));
        if !wide || (digits > 4 && finds_part) {
            return self.quick_read(f).await;
        }
        let waiting = RequestTimer::start(RequestPart::Queue);
        let permit = self.wide_reads.clone().acquire_owned().await?;
        drop(waiting);
        self.reader
            .with_db(move |conn| {
                // (Held until the query is over, also when nobody waits for the answer any more.)
                let _permit = permit;
                f(conn)
            })
            .await
    }

    pub fn current_genesis_baseline(&self) -> Option<Arc<stats::GenesisStatsBaseline>> {
        self.genesis_baseline.read().unwrap().clone()
    }

    /// Asynchronously build and persist `genesis_prefix_bitmaps_v1` if deferred at startup (e.g.
    /// first boot after upgrade on an `hdd_covering_index = true` mechanical HDD node).
    pub async fn warm_and_persist_prefix_bitmaps(&self) {
        if self.prefix_bitmaps.is_all_ready() {
            return;
        }
        let hdd = self.hdd_covering_index;
        let bitmaps = self.prefix_bitmaps.clone();
        let g_hash = (*self.genesis_hash).clone();
        let ready_sites = self.ready_genesis_services.read().unwrap().clone();
        let res = self
            .reader
            .with_db(move |conn| {
                ServicePrefixBitmaps::compute_genesis_bitmaps_from_conn(conn, hdd)
            })
            .await;
        match res {
            Ok((full_map, lock_map)) => {
                bitmaps.apply_computed_and_mark_ready(&full_map, &lock_map);
                if !g_hash.is_empty() && g_hash != "none" {
                    if let Ok(json) = ServicePrefixBitmaps::encode_persisted_json(
                        &g_hash,
                        &ready_sites,
                        &full_map,
                        &lock_map,
                    ) {
                        let (tx, rx) = oneshot::channel();
                        if self
                            .writer_tx()
                            .send(WriteCommand::PersistMeta {
                                key: META_GENESIS_PREFIX_BITMAPS_V1.to_string(),
                                value: json,
                                reply: tx,
                            })
                            .await
                            .is_ok()
                        {
                            let _ = rx.await;
                        }
                    }
                }
                info!("Warmed and persisted prefix4 existence bitmaps in background");
            }
            Err(e) => {
                warn!("Background prefix4 existence bitmap warmup failed (continuing with DB fallback): {e:#}");
            }
        }
    }

    /// Keep the per-video genesis counts looked up since the last call, so that they are there
    /// after a restart. In small portions: other writes do not wait behind them.
    pub async fn keep_video_counts(&self) -> Result<usize> {
        let Some(baseline) = self.genesis_baseline.read().unwrap().clone() else {
            return Ok(0);
        };
        let rows = baseline.take_new_video_counts();
        for part in rows.chunks(1_000) {
            let (tx, rx) = oneshot::channel();
            self.writer_tx()
                .send(WriteCommand::KeepVideoCounts {
                    baseline: baseline.clone(),
                    rows: part.to_vec(),
                    reply: tx,
                })
                .await
                .map_err(|_| anyhow::anyhow!("writer channel closed"))?;
            rx.await.map_err(|_| anyhow::anyhow!("writer channel closed"))??;
        }
        Ok(rows.len())
    }

    pub fn writes_paused(&self) -> bool {
        self.writes_paused.load(Ordering::Acquire)
    }

    /// Whether [`CONTRIBUTOR_INDEX`] was there when [`Self::missing_late_indexes`] last looked.
    pub fn contributor_index_ready(&self) -> bool {
        self.contributor_index_ready.load(Ordering::Acquire)
    }

    /// The names of those [`LATE_INDEXES`] that are still to be built. The one for longer prefixes
    /// is not needed next to the covering index, which holds the hash itself.
    pub async fn missing_late_indexes(&self) -> Result<Vec<&'static str>> {
        let there: Vec<bool> = self
            .reader
            .with_db(|conn| {
                let sql = match conn.dialect() {
                    SqlDialect::Sqlite => "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?1",
                    SqlDialect::Postgres => {
                        "SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
                         JOIN pg_namespace n ON n.oid = c.relnamespace
                         WHERE c.relname = ?1 AND n.nspname = current_schema() AND i.indisvalid"
                    }
                };
                LATE_INDEXES
                    .iter()
                    .map(|(name, _)| Ok(conn.query_opt(sql, sql_params![*name], |_| Ok(()))?.is_some()))
                    .collect()
            })
            .await?;
        self.long_prefix_ready.store(there[0], Ordering::Release);
        self.contributor_index_ready.store(there[2], Ordering::Release);
        Ok(LATE_INDEXES
            .iter()
            .zip(there)
            .filter(|((name, _), there)| !there && !(self.hdd_covering_index && *name == LATE_INDEXES[0].0))
            .map(|((name, _), _)| *name)
            .collect())
    }

    /// Add one of [`LATE_INDEXES`] while the node keeps answering. On SQLite nothing can be written
    /// until it is done (`writes_paused`); PostgreSQL builds it next to everything else.
    /// Broken off in the middle, it leaves nothing behind that counts as finished.
    pub async fn build_late_index(&self, cfg: &Config, name: &str) -> Result<()> {
        let Some((name, definition)) = LATE_INDEXES.into_iter().find(|i| i.0 == name) else {
            anyhow::bail!("unknown index {name}");
        };
        match cfg.storage_backend_kind()? {
            StorageBackendKind::Sqlite => {
                struct Pause(Arc<AtomicBool>);
                impl Drop for Pause {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::Release);
                    }
                }
                self.writes_paused.store(true, Ordering::Release);
                let _pause = Pause(self.writes_paused.clone());
                let (tx, rx) = oneshot::channel();
                self.writer_tx()
                    .send(WriteCommand::BuildLateIndex { name, definition, reply: tx })
                    .await
                    .map_err(|_| anyhow::anyhow!("writer channel closed"))?;
                rx.await.map_err(|_| anyhow::anyhow!("writer channel closed"))?
            }
            #[cfg(feature = "postgres")]
            StorageBackendKind::Postgres => {
                let url = cfg.storage.url.clone();
                tokio::task::spawn_blocking(move || {
                    backend::run_outside_tokio(move || {
                        let conn = backend::pg::PgConn::connect(&url)?;
                        let definition = if name == LABEL_INDEX_NAME { LABEL_INDEX_POSTGRES } else { definition };
                        // (What an earlier attempt left unfinished would count as existing.)
                        conn.execute_batch(&format!("DROP INDEX CONCURRENTLY IF EXISTS {name}"))?;
                        conn.execute_batch(&format!("CREATE INDEX CONCURRENTLY {definition}"))
                    })
                })
                .await?
            }
            #[cfg(not(feature = "postgres"))]
            StorageBackendKind::Postgres => unreachable!(),
        }
    }

    /// Finish the queued writes and close the writing connection. Every later write fails, so
    /// this is the last thing before the process ends.
    pub async fn close_writer(&self) {
        let (tx, rx) = oneshot::channel();
        if self.writer_tx().send(WriteCommand::Close { reply: tx }).await.is_ok() {
            let _ = rx.await;
        }
    }

    fn writer_tx(&self) -> &mpsc::Sender<WriteCommand> {
        self.writer.tx.as_ref().expect("writer channel open")
    }

    pub fn now_ms(&self) -> u64 {
        now_unix_ms().saturating_add(self.clock_offset_ms.load(Ordering::Relaxed))
    }

    pub fn advance_clock_ms(&self, delta_ms: u64) {
        self.clock_offset_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    /// Does this node apply an anchor list at all? (A node that joined a network with a notice
    /// period does not until it has the list's history from its pinned peers.)
    pub fn is_established(&self) -> bool {
        self.trust_snapshot.read().unwrap().council.established
    }

    /// Active in-network rules version enacted by governance (`>= RULES_VERSION`).
    pub fn active_rules_version(&self) -> u32 {
        self.trust_snapshot
            .read()
            .unwrap()
            .active_rules_version
            .max(crate::network::RULES_VERSION)
    }

    /// Whether this binary supports the network's currently enacted `active_rules_version`.
    pub fn is_rules_version_supported(&self) -> bool {
        self.active_rules_version() <= crate::network::MAX_SUPPORTED_RULES_VERSION
    }

    /// Whether pinned genesis data (if required by `[network.genesis_hashes]`) for `site` is
    /// verified and ready to serve.
    pub fn is_service_genesis_ready(&self, site: &str) -> bool {
        self.ready_genesis_services.read().unwrap().contains(site)
    }

    /// Any currently hosted site whose pinned `[network.genesis_hashes]` snapshot has not been
    /// imported/verified locally yet.
    pub fn missing_genesis_sites_for_hosted(&self) -> Vec<(String, String)> {
        if self.network.genesis_hashes.is_empty() {
            return Vec::new();
        }
        let hosted = self.effective_enabled_services();
        let ready = self.ready_genesis_services.read().unwrap();
        let mut out = Vec::new();
        for svc in hosted {
            if ready.contains(&svc) {
                continue;
            }
            if let Some(expected) = self
                .network
                .genesis_hashes
                .get(&svc)
                .filter(|h| !h.is_empty() && h.as_str() != "none")
            {
                out.push((svc, expected.clone()));
            }
        }
        out
    }

    /// Online P2P genesis backfill into the live writer connection (e.g. after runtime anchor
    /// promotion expands hosted sites to a pinned site not previously hosted).
    pub async fn bootstrap_genesis_sites_online(
        &self,
        cfg: Config,
        missing_sites: Vec<(String, String)>,
    ) -> Result<Vec<(String, String)>> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::BootstrapGenesisSites {
                cfg: Box::new(cfg),
                missing_sites,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn ingest_events(
        &self,
        events: Vec<(SignedEvent, u8, Vec<u8>)>,
        source: IngestSource,
    ) -> Result<IngestOutcome> {
        self.ingest_events_exempting(events, source, Vec::new()).await
    }

    /// Like `ingest_events`, without the fixed daily quota of `[pow]` for `quota_exempt`: the
    /// regular contributors of a door that enforces its own limits (`[risk]`), which give them
    /// a larger day than the fixed quota has for everybody.
    pub async fn ingest_events_exempting(
        &self,
        events: Vec<(SignedEvent, u8, Vec<u8>)>,
        source: IngestSource,
        quota_exempt: Vec<String>,
    ) -> Result<IngestOutcome> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::IngestEvents {
                events,
                source,
                quota_exempt,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    /// Note that these records of unknown authors came from the unpinned peer `peer_url`.
    pub async fn note_event_sources(&self, peer_url: String, event_ids: Vec<String>, now_ms: u64) -> Result<()> {
        if event_ids.is_empty() {
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::NoteEventSources { peer_url, event_ids, now_ms, reply: tx })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn refresh_trust_expiry(&self) -> Result<usize> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::RefreshTrustExpiry { reply: tx })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn flush_views(
        &self,
        items: Vec<(String, String, u64)>,
        max_entries: usize,
    ) -> Result<Vec<LocalRollupDraft>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::FlushViews {
                items,
                max_entries,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn recover_unsigned_local_drafts(
        &self,
        max_entries: usize,
    ) -> Result<Vec<LocalRollupDraft>> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::RecoverUnsignedLocalDrafts {
                max_entries,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn store_local_rollup(
        &self,
        rollup: SignedStatsRollup,
        suite: u8,
        pubkey: Vec<u8>,
    ) -> Result<bool> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::StoreLocalRollup {
                rollup,
                suite,
                pubkey,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn merge_stats_rollups(
        &self,
        rollups: Vec<(SignedStatsRollup, u8, Vec<u8>)>,
    ) -> Result<RollupMergeOutcome> {
        if rollups.is_empty() {
            return Ok(RollupMergeOutcome::default());
        }
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::MergeStatsRollups { rollups, reply: tx })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn upsert_local_node_witnesses(
        &self,
        items: Vec<(String, NodeCensusEntry)>,
        sign_now: bool,
        max_entries: usize,
    ) -> Result<Vec<node_census::LocalNodeCensusDraft>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::UpsertLocalNodeWitnesses {
                items,
                sign_now,
                max_entries,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn recover_unsigned_local_node_census(
        &self,
        max_entries: usize,
    ) -> Result<Vec<node_census::LocalNodeCensusDraft>> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::RecoverUnsignedLocalNodeCensus {
                max_entries,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn store_local_node_census_rollup(
        &self,
        rollup: SignedNodeCensusRollup,
        suite: u8,
        pubkey: Vec<u8>,
    ) -> Result<bool> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::StoreLocalNodeCensusRollup {
                rollup,
                suite,
                pubkey,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn merge_node_census_rollups(
        &self,
        rollups: Vec<(SignedNodeCensusRollup, u8, Vec<u8>)>,
    ) -> Result<RollupMergeOutcome> {
        if rollups.is_empty() {
            return Ok(RollupMergeOutcome::default());
        }
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::MergeNodeCensusRollups { rollups, reply: tx })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub fn collection_started_date(&self) -> String {
        self.stats_collection_started_date.read().unwrap().clone()
    }

    pub async fn update_peer_cursor(
        &self,
        peer_url: String,
        peer_pubkey: String,
        last_seq: u64,
        fail_count: u32,
        bad_score: u32,
    ) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::UpdatePeerCursor {
                peer_url,
                peer_pubkey,
                last_seq,
                fail_count,
                bad_score,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn run_maintenance(&self) -> Result<MaintenanceReport> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::RunMaintenance { reply: tx })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn merge_display_profiles(
        &self,
        profiles: Vec<(SignedDisplayProfile, u8, Vec<u8>)>,
    ) -> Result<RollupMergeOutcome> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::MergeDisplayProfiles {
                profiles,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    /// Store verified statements, then refresh what is derived from them.
    pub async fn merge_statements(
        &self,
        statements: Vec<crate::statements::SignedStatement>,
    ) -> Result<RollupMergeOutcome> {
        let reload = statements.iter().any(statements::concerns_statistics);
        let (tx, rx) = oneshot::channel();
        self.writer_tx()
            .send(WriteCommand::MergeStatements { statements, reply: tx })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        let out = rx.await??;
        if out.accepted > 0 && reload {
            let set = self.reader.with_db(|conn| statements::load_deactivated(conn)).await?;
            *self.deactivated_keys.write().unwrap() = Arc::new(set);
        }
        Ok(out)
    }

    /// Keys whose owners switched them off (`statements`, kind `account`).
    pub fn deactivated_keys(&self) -> Arc<HashSet<String>> {
        self.deactivated_keys.read().unwrap().clone()
    }

    /// Synchronously sign & store `[node] name` during `AppState::build` if non-empty and changed.
    /// Runs the blocking channel handshake on a scoped OS thread so it is safe from both sync
    /// callers and async Tokio runtimes.
    pub fn sync_configured_node_name_blocking(
        &self,
        kp: Arc<NodeKeyPair>,
        raw_name: String,
        pow_bits: u32,
    ) -> Result<Option<SignedDisplayProfile>> {
        let wtx = self.writer_tx();
        std::thread::scope(|s| {
            s.spawn(move || {
                let (tx, rx) = oneshot::channel();
                wtx.blocking_send(WriteCommand::SyncConfiguredNodeName {
                    kp,
                    raw_name,
                    pow_bits,
                    reply: tx,
                })
                .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
                rx.blocking_recv()?
            })
            .join()
            .map_err(|_| anyhow::anyhow!("sync_configured_node_name thread panicked"))?
        })
    }

    pub fn has_event(&self, event_id: &str) -> bool {
        if let Some(hit) = self.known_event_ids.read().unwrap().lookup_cached(event_id) {
            return hit;
        }
        let eid = event_id.to_string();
        let exists = self
            .reader
            .with_db_sync(move |conn| {
                Ok(conn
                    .query_opt(
                        "SELECT 1 FROM events WHERE event_id = ?1 LIMIT 1",
                        sql_params![&eid],
                        |_| Ok(true),
                    )?
                    .unwrap_or(false))
            })
            .unwrap_or(false);
        self.known_event_ids
            .write()
            .unwrap()
            .cache_probe_result(event_id, exists);
        exists
    }

    pub fn has_segment(&self, segment_id: &str) -> bool {
        if let Some(hit) = self.known_segment_ids.read().unwrap().lookup_cached(segment_id) {
            return hit;
        }
        let sid = segment_id.to_string();
        let exists = self
            .reader
            .with_db_sync(move |conn| {
                Ok(conn
                    .query_opt(
                        "SELECT 1 FROM segments_view WHERE segment_id = ?1 LIMIT 1",
                        sql_params![&sid],
                        |_| Ok(true),
                    )?
                    .unwrap_or(false))
            })
            .unwrap_or(false);
        self.known_segment_ids
            .write()
            .unwrap()
            .cache_probe_result(segment_id, exists);
        exists
    }

    pub fn get_key(&self, key_id: &str) -> Option<(u8, Vec<u8>)> {
        {
            let guard = self.known_keys.read().unwrap();
            if let Some(hit) = guard.get_cached(key_id) {
                return Some(hit);
            }
            if guard.is_complete() {
                return None;
            }
        }
        let kid = key_id.to_string();
        let found = self
            .reader
            .with_db_sync(move |conn| {
                conn.query_opt(
                    "SELECT suite, pubkey FROM keys WHERE key_id = ?1 LIMIT 1",
                    sql_params![&kid],
                    |r| Ok((r.get::<i64>(0)? as u8, r.get::<Vec<u8>>(1)?)),
                )
            })
            .ok()
            .flatten();
        if let Some((suite, ref pk)) = found {
            self.known_keys
                .write()
                .unwrap()
                .insert(key_id.to_string(), (suite, pk.clone()));
        }
        found
    }

    pub fn current_trust(&self) -> TrustSnapshot {
        self.trust_snapshot.read().unwrap().clone()
    }

    /// True when this node is currently in the active anchor set.
    pub fn is_anchor(&self) -> bool {
        self.trust_snapshot.read().unwrap().is_anchor(&self.node_pubkey)
    }

    /// Validated `[node] enabled_services` configured by the operator, in registry order.
    pub fn configured_enabled_services(&self) -> Vec<String> {
        crate::sites::BUILTIN_SITES
            .iter()
            .filter(|s| self.configured_services.contains(s.name))
            .map(|s| s.name.to_string())
            .collect()
    }

    /// Effective hosted sites right now:
    /// - Anchor nodes ALWAYS host every built-in site automatically.
    /// - Community nodes undergoing an active anchor-promotion resolution proactively host every
    ///   built-in site so missing sites backfill during the notice window.
    /// - Regular community nodes host their configured `[node] enabled_services`.
    pub fn effective_enabled_services(&self) -> Vec<String> {
        if self.is_anchor() || self.promotion_notice.read().unwrap().is_some() {
            crate::sites::supported_service_names()
        } else {
            self.configured_enabled_services()
        }
    }

    pub fn is_service_enabled(&self, service: &str) -> bool {
        let Some(spec) = crate::sites::lookup_site_exact(service) else {
            return false;
        };
        if self.is_anchor() || self.promotion_notice.read().unwrap().is_some() {
            true
        } else {
            self.configured_services.contains(spec.name)
        }
    }

    pub fn current_promotion_notice(&self) -> Option<PromotionNoticeStatus> {
        self.promotion_notice.read().unwrap().clone()
    }

    pub fn service_scope_epoch(&self) -> u64 {
        self.service_scope_epoch.load(Ordering::Acquire)
    }
}

/// Evaluate whether this community node is named in an open council promotion resolution, keep
/// `promotion_notice` in sync, and automatically rewind peer sync cursors (`peer_cursors.last_seq
/// = 0` + bump `service_scope_epoch`) whenever the effective hosted site set gains a new site.
#[allow(clippy::too_many_arguments)]
fn evaluate_promotion_and_sync_scope<C: DbConn + ?Sized>(
    conn: &C,
    node_pubkey: &str,
    configured_services: &BTreeSet<String>,
    trust_snap: &TrustSnapshot,
    rules: &MembershipRules,
    now_ms: u64,
    promotion_notice: &Arc<RwLock<Option<PromotionNoticeStatus>>>,
    active_synced_services: &Arc<RwLock<BTreeSet<String>>>,
    service_scope_epoch: &Arc<AtomicU64>,
) -> Result<()> {
    let is_anchor = trust_snap.is_anchor(node_pubkey);
    let mut new_notice: Option<PromotionNoticeStatus> = None;

    if !is_anchor {
        let chain = rules.chain.chain();
        if chain.established {
            if let Ok(history) = repo::load_council_history(conn, &rules.council, &chain) {
                let gov = crate::council::inspect_governance(
                    &rules.council,
                    &chain,
                    &history,
                    now_ms,
                    None,
                );
                if let Some(res) = gov
                    .resolutions
                    .into_iter()
                    .find(|r| r.status.is_open() && r.add.iter().any(|k| k == node_pubkey))
                {
                    let all_sites: Vec<String> = crate::sites::supported_service_names();
                    let missing: Vec<String> = all_sites
                        .iter()
                        .filter(|s| !configured_services.contains(s.as_str()))
                        .cloned()
                        .collect();
                    let status_s = match res.status {
                        crate::council::ResolutionStatus::Voting => "voting",
                        crate::council::ResolutionStatus::Notice => "notice",
                        crate::council::ResolutionStatus::Settling => "settling",
                        _ => "open",
                    }
                    .to_string();
                    let msg = if missing.is_empty() {
                        format!(
                            "Anchor promotion resolution {} is currently {status_s}; all built-in sites are already enabled.",
                            &res.resolution_id[..res.resolution_id.len().min(12)]
                        )
                    } else {
                        format!(
                            "Anchor promotion resolution {} is currently {status_s}: automatically backfilling missing site(s) [{}] so this node holds full multi-site state before anchor role takes effect.",
                            &res.resolution_id[..res.resolution_id.len().min(12)],
                            missing.join(", ")
                        )
                    };
                    new_notice = Some(PromotionNoticeStatus {
                        resolution_id: res.resolution_id,
                        status: status_s,
                        ripe_at_ms: res.ripe_at_ms,
                        missing_services: missing.clone(),
                        backfilling_services: missing,
                        message: msg,
                    });
                }
            }
        }
    }

    {
        let mut guard = promotion_notice.write().unwrap();
        let changed = match (guard.as_ref(), new_notice.as_ref()) {
            (Some(a), Some(b)) => a.resolution_id != b.resolution_id || a.status != b.status,
            (None, Some(_)) => true,
            _ => false,
        };
        if changed {
            if let Some(ref notice) = new_notice {
                warn!("{}", notice.message);
            }
        }
        *guard = new_notice.clone();
    }

    let effective_set: BTreeSet<String> = if is_anchor || new_notice.is_some() {
        crate::sites::supported_service_names().into_iter().collect()
    } else {
        configured_services.clone()
    };

    let prev_synced = active_synced_services.read().unwrap().clone();
    let expanded = effective_set.iter().any(|s| !prev_synced.contains(s));
    if expanded {
        conn.execute("UPDATE peer_cursors SET last_seq = 0", sql_params![])?;
        service_scope_epoch.fetch_add(1, Ordering::SeqCst);
        info!(
            "Hosted site scope expanded ({:?} -> {:?}); rewound peer sync cursors for automatic backfill",
            prev_synced, effective_set
        );
    }

    let serialized: String = crate::sites::BUILTIN_SITES
        .iter()
        .filter(|s| effective_set.contains(s.name))
        .map(|s| s.name)
        .collect::<Vec<_>>()
        .join(",");
    if expanded || effective_set != prev_synced {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('active_synced_services', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            sql_params![&serialized],
        )?;
        *active_synced_services.write().unwrap() = effective_set;
    } else {
        // Ensure first run persists `active_synced_services` so future restarts detect expansions.
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('active_synced_services', ?1)
             ON CONFLICT(key) DO NOTHING",
            sql_params![&serialized],
        )?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn writer_loop(
    conn: Box<dyn DbConn + Send>,
    _db_path: PathBuf,
    mut rx: mpsc::Receiver<WriteCommand>,
    reconcile_index: Arc<RwLock<ScopedReconcileIndex>>,
    trust_snapshot: Arc<RwLock<TrustSnapshot>>,
    known_event_ids: Arc<RwLock<EventIdCache>>,
    known_segment_ids: Arc<RwLock<SegmentIdSet>>,
    known_keys: Arc<RwLock<KeyCache>>,
    latest_seq: Arc<AtomicU64>,
    stats_epoch: Arc<AtomicU64>,
    segment_epochs: Arc<SegmentEpochTracker>,
    prefix_bitmaps: Arc<ServicePrefixBitmaps>,
    genesis_hash: String,
    hdd_covering_index: bool,
    stats_collection_started_date: Arc<RwLock<String>>,
    node_pubkey: String,
    configured_services: Arc<BTreeSet<String>>,
    promotion_notice: Arc<RwLock<Option<PromotionNoticeStatus>>>,
    active_synced_services: Arc<RwLock<BTreeSet<String>>>,
    ready_genesis_services: Arc<RwLock<BTreeSet<String>>>,
    genesis_baseline: Arc<RwLock<Option<Arc<stats::GenesisStatsBaseline>>>>,
    service_scope_epoch: Arc<AtomicU64>,
    rules: MembershipRules,
    mat: repo::MaterializeParams,
    max_daily_submits: u32,
    max_daily_votes: u32,
    clock_offset_ms: Arc<AtomicU64>,
    mut last_mirrored_chain_json: String,
) {
    let clock_now = || now_unix_ms().saturating_add(clock_offset_ms.load(Ordering::Relaxed));
    while let Some(cmd) = rx.blocking_recv() {
        match cmd {
            WriteCommand::IngestEvents {
                events,
                source,
                quota_exempt,
                reply,
            } => {
                // The chain may advance on records of this batch; if the batch is not stored
                // after all, the chain goes back with it.
                rules.chain.mark();
                let seq_before = latest_seq.load(Ordering::Relaxed);
                let res = repo::ingest_batch_tx(
                    conn.as_ref(),
                    &events,
                    source,
                    &reconcile_index,
                    &trust_snapshot,
                    &known_event_ids,
                    &known_segment_ids,
                    &known_keys,
                    &latest_seq,
                    &node_pubkey,
                    &rules,
                    &mat,
                    max_daily_submits,
                    max_daily_votes,
                    &quota_exempt,
                    clock_now(),
                    Some(prefix_bitmaps.as_ref()),
                );
                if res.is_err() {
                    rules.chain.rollback();
                    if latest_seq.load(Ordering::Relaxed) != seq_before {
                        // The records are stored; what failed is recomputing the results that depend
                        // on them. How far that got nobody knows, so no kept answer may survive it.
                        stats_epoch.fetch_add(1, Ordering::Relaxed);
                        segment_epochs.bump_all();
                    }
                }
                if let Ok(ref out) = res {
                    if out.inserted > 0 {
                        stats_epoch.fetch_add(1, Ordering::Relaxed);
                        if out.invalidate_all_segments {
                            segment_epochs.bump_all();
                        } else if !out.touched_prefixes.is_empty() {
                            segment_epochs.bump_prefixes(&out.touched_prefixes);
                        }
                    }
                    let cur_chain = rules.chain.chain();
                    if let Ok(cur_json) = serde_json::to_string(&cur_chain) {
                        if cur_json != last_mirrored_chain_json {
                            if mirror_council_chain_to_meta(conn.as_ref(), &cur_chain).is_ok() {
                                last_mirrored_chain_json = cur_json;
                            }
                        }
                    }
                    let had_council = out.inserted > 0
                        && events.iter().any(|(e, _, _)| {
                            matches!(
                                e.kind,
                                EventKind::CouncilAppoint
                                    | EventKind::CouncilPropose
                                    | EventKind::CouncilVote
                            )
                        });
                    if had_council {
                        let snap = trust_snapshot.read().unwrap().clone();
                        let _ = evaluate_promotion_and_sync_scope(
                            conn.as_ref(),
                            &node_pubkey,
                            &configured_services,
                            &snap,
                            &rules,
                            clock_now(),
                            &promotion_notice,
                            &active_synced_services,
                            &service_scope_epoch,
                        );
                    }
                }
                let _ = reply.send(res);
            }
            WriteCommand::RefreshTrustExpiry { reply } => {
                let res = (|| -> Result<usize> {
                    let old_snap = trust_snapshot.read().unwrap().clone();
                    let new_snap = repo::compile_trust(conn.as_ref(), &rules, clock_now())?;
                    let cur_chain = rules.chain.chain();
                    if let Ok(cur_json) = serde_json::to_string(&cur_chain) {
                        if cur_json != last_mirrored_chain_json {
                            if mirror_council_chain_to_meta(conn.as_ref(), &cur_chain).is_ok() {
                                last_mirrored_chain_json = cur_json;
                            }
                        }
                    }
                    let diff = old_snap.diff_affected(&new_snap);
                    // A change that was committed but whose segments were never recomputed (the
                    // recomputation failed, or this is the first sweep after such a failure), or
                    // a genesis re-import that reset view rows under the running node.
                    let reimported: bool = conn
                        .query_opt(
                            "SELECT 1 FROM meta WHERE key = 'rematerialize_all_on_start'",
                            sql_params![],
                            |_| Ok(true),
                        )?
                        .unwrap_or(false);
                    let pending = reimported
                        || repo::get_view_trust_digest(conn.as_ref())?.as_deref()
                            != Some(old_snap.digest().as_str());
                    if diff.is_empty() && !pending {
                        // Nothing that results depend on changed, but the snapshot also carries
                        // which appointment is in force and who signed it: keep that current.
                        *trust_snapshot.write().unwrap() = new_snap.clone();
                        let _ = evaluate_promotion_and_sync_scope(
                            conn.as_ref(),
                            &node_pubkey,
                            &configured_services,
                            &new_snap,
                            &rules,
                            clock_now(),
                            &promotion_notice,
                            &active_synced_services,
                            &service_scope_epoch,
                        );
                        return Ok(0);
                    }
                    repo::set_view_trust_digest(conn.as_ref(), repo::VIEW_DIGEST_PENDING)?;
                    *trust_snapshot.write().unwrap() = new_snap.clone();
                    stats_epoch.fetch_add(1, Ordering::Relaxed);
                    segment_epochs.bump_all();
                    let count = if pending {
                        repo::repair_view_fully_with_bitmaps(
                            conn.as_ref(),
                            &new_snap,
                            &mat,
                            Some(prefix_bitmaps.as_ref()),
                        )
                    } else {
                        repo::rematerialize_dirty_from_trust_diff_with_bitmaps(
                            conn.as_ref(),
                            &diff,
                            &new_snap,
                            &mat,
                            Some(prefix_bitmaps.as_ref()),
                        )
                    };
                    // Again, whether it worked or not: an answer made while the results were being
                    // recomputed may hold some of the old ones, and would be kept for good.
                    segment_epochs.bump_all();
                    let count = count?;
                    if reimported {
                        conn.execute(
                            "DELETE FROM meta WHERE key = 'rematerialize_all_on_start'",
                            sql_params![],
                        )?;
                    }
                    repo::set_view_trust_digest(conn.as_ref(), &new_snap.digest())?;
                    let _ = evaluate_promotion_and_sync_scope(
                        conn.as_ref(),
                        &node_pubkey,
                        &configured_services,
                        &new_snap,
                        &rules,
                        clock_now(),
                        &promotion_notice,
                        &active_synced_services,
                        &service_scope_epoch,
                    );
                    Ok(count)
                })();
                let _ = reply.send(res);
            }
            WriteCommand::FlushViews {
                items,
                max_entries,
                reply,
            } => {
                let res = (|| -> Result<Vec<LocalRollupDraft>> {
                    let now = clock_now() as i64;
                    let max_entries = max_entries.max(1);
                    let drafts = conn.with_tx(|tx| {
                        let mut seg_svc_cache: HashMap<String, &'static str> = HashMap::new();
                        let mut aggregated: BTreeMap<(&'static str, String, String), u64> =
                            BTreeMap::new();
                        let mut touched_keys: BTreeSet<(&'static str, String)> = BTreeSet::new();
                        for (stat_date, uuid, delta) in &items {
                            if *delta > 0
                                && !uuid.is_empty()
                                && uuid.len() <= 128
                                && parse_cst_date(stat_date).is_some()
                            {
                                let svc = if let Some(&cached) = seg_svc_cache.get(uuid) {
                                    cached
                                } else {
                                    let found = tx
                                        .query_opt(
                                            "SELECT service FROM segments_view WHERE segment_id = ?1",
                                            sql_params![uuid],
                                            |r| r.get::<String>(0),
                                        )?
                                        .and_then(|s| crate::sites::lookup_site(&s).map(|sp| sp.name))
                                        .unwrap_or(crate::sites::DEFAULT_SITE);
                                    seg_svc_cache.insert(uuid.clone(), found);
                                    found
                                };
                                let entry = aggregated
                                    .entry((svc, stat_date.clone(), uuid.clone()))
                                    .or_insert(0);
                                *entry = entry.saturating_add(*delta);
                                touched_keys.insert((svc, stat_date.clone()));
                            }
                        }
                        if touched_keys.is_empty() {
                            return Ok(Vec::new());
                        }
                        let rows: Vec<((&'static str, String, String), u64)> =
                            aggregated.into_iter().collect();
                        for chunk in rows.chunks(400) {
                            let mut sql = String::from(
                                "INSERT INTO local_skip_counters (service, stat_date, segment_id, skip_count, updated_at) VALUES ",
                            );
                            let mut params: Vec<SqlParam<'_>> = Vec::with_capacity(chunk.len() * 5);
                            for (i, ((svc, stat_date, uuid), delta)) in chunk.iter().enumerate() {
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
                                params.push(SqlParam::Text(*svc));
                                params.push(SqlParam::Text(stat_date.as_str()));
                                params.push(SqlParam::Text(uuid.as_str()));
                                params.push(SqlParam::Int(*delta as i64));
                                params.push(SqlParam::Int(now));
                            }
                            sql.push_str(
                                " ON CONFLICT(service, stat_date, segment_id) DO UPDATE SET
                                    skip_count = local_skip_counters.skip_count + excluded.skip_count,
                                    updated_at = CASE
                                      WHEN local_skip_counters.updated_at >= excluded.updated_at
                                      THEN local_skip_counters.updated_at
                                      ELSE excluded.updated_at
                                    END",
                            );
                            tx.execute(&sql, &params)?;
                        }

                        let mut out = Vec::with_capacity(touched_keys.len());
                        for (svc, stat_date) in touched_keys {
                            let draft = build_local_rollup_draft_tx(
                                tx,
                                svc,
                                &stat_date,
                                &node_pubkey,
                                max_entries,
                                &stats_collection_started_date,
                            )?;
                            out.push(draft);
                        }
                        Ok(out)
                    })?;
                    if !drafts.is_empty() {
                        stats_epoch.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(drafts)
                })();
                let _ = reply.send(res);
            }
            WriteCommand::RecoverUnsignedLocalDrafts { max_entries, reply } => {
                let res = (|| -> Result<Vec<LocalRollupDraft>> {
                    let max_entries = max_entries.max(1);
                    conn.with_tx(|tx| {
                        let dirty_keys: Vec<(String, String)> = tx.query_collect(
                            "SELECT d.service, d.stat_date, MAX(d.updated_at), COALESCE(r.updated_at, 0)
                             FROM local_skip_counters d
                             LEFT JOIN stats_rollups r
                               ON r.service = d.service AND r.stat_date = d.stat_date AND r.node_pubkey = ?1
                             WHERE d.skip_count > 0
                             GROUP BY d.service, d.stat_date, r.updated_at
                             HAVING r.updated_at IS NULL OR MAX(d.updated_at) > r.updated_at
                             ORDER BY d.service ASC, d.stat_date ASC",
                            sql_params![&node_pubkey],
                            |r| Ok((r.get::<String>(0)?, r.get::<String>(1)?)),
                        )?;
                        let mut drafts = Vec::with_capacity(dirty_keys.len());
                        for (service, stat_date) in dirty_keys {
                            let draft = build_local_rollup_draft_tx(
                                tx,
                                &service,
                                &stat_date,
                                &node_pubkey,
                                max_entries,
                                &stats_collection_started_date,
                            )?;
                            drafts.push(draft);
                        }
                        Ok(drafts)
                    })
                })();
                let _ = reply.send(res);
            }
            WriteCommand::StoreLocalRollup {
                rollup,
                suite,
                pubkey,
                reply,
            } => {
                let res = (|| -> Result<bool> {
                    let stored = conn.with_tx(|tx| {
                        let existing: Option<(i64, i64, String)> = tx.query_opt(
                            "SELECT rev, updated_at, rollup_hash FROM stats_rollups
                             WHERE service = ?1 AND stat_date = ?2 AND node_pubkey = ?3",
                            sql_params![&rollup.service, &rollup.stat_date, &rollup.node_pubkey],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )?;
                        let incoming_key =
                            (rollup.rev, rollup.updated_at, rollup.rollup_hash.as_str());
                        if let Some((er, eu, eh)) = existing {
                            if (er as u64, eu as u64, eh.as_str()) >= incoming_key {
                                return Ok(false);
                            }
                        }
                        let raw = serde_json::to_string(&rollup)?;
                        tx.execute(
                            "INSERT INTO keys (key_id, suite, pubkey) VALUES (?1, ?2, ?3)
                             ON CONFLICT(key_id) DO NOTHING",
                            sql_params![&rollup.node_pubkey, suite as i64, pubkey.as_slice()],
                        )?;
                        tx.execute(
                            UPSERT_ROLLUP_SQL,
                            sql_params![
                                &rollup.service,
                                &rollup.stat_date,
                                &rollup.node_pubkey,
                                rollup.rev as i64,
                                rollup.updated_at as i64,
                                &rollup.rollup_hash,
                                &raw,
                            ],
                        )?;
                        // What this node counts of itself is what it just signed, nothing more: the
                        // same entries its peers will hold once they have this rollup.
                        publish_rollup_entries(tx, &rollup)?;
                        Ok(true)
                    })?;
                    if stored {
                        known_keys
                            .write()
                            .unwrap()
                            .insert(rollup.node_pubkey.clone(), (suite, pubkey));
                        stats_epoch.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(stored)
                })();
                let _ = reply.send(res);
            }
            WriteCommand::MergeStatsRollups { rollups, reply } => {
                let res = (|| -> Result<RollupMergeOutcome> {
                    let (out, new_keys) = conn.with_tx(|tx| {
                        let mut out = RollupMergeOutcome::default();
                        let mut new_keys: Vec<(String, u8, Vec<u8>)> = Vec::new();
                        for (rollup, suite, pubkey) in &rollups {
                            // A rollup signed by this node's own key, handed back by a peer.
                            if rollup.node_pubkey == node_pubkey {
                                let existing: Option<(i64, i64, String)> = tx.query_opt(
                                    "SELECT rev, updated_at, rollup_hash FROM stats_rollups
                                     WHERE service = ?1 AND stat_date = ?2 AND node_pubkey = ?3",
                                    sql_params![
                                        &rollup.service,
                                        &rollup.stat_date,
                                        &rollup.node_pubkey
                                    ],
                                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                                )?;
                                let newer = match &existing {
                                    Some((er, eu, eh)) => {
                                        (*er as u64, *eu as u64, eh.as_str())
                                            < (
                                                rollup.rev,
                                                rollup.updated_at,
                                                rollup.rollup_hash.as_str(),
                                            )
                                    }
                                    None => true,
                                };
                                if !newer {
                                    out.duplicates += 1;
                                    continue;
                                }
                                let raw = serde_json::to_string(rollup)?;
                                tx.execute(
                                    "INSERT INTO keys (key_id, suite, pubkey) VALUES (?1, ?2, ?3)
                                     ON CONFLICT(key_id) DO NOTHING",
                                    sql_params![
                                        &rollup.node_pubkey,
                                        *suite as i64,
                                        pubkey.as_slice()
                                    ],
                                )?;
                                new_keys.push((rollup.node_pubkey.clone(), *suite, pubkey.clone()));
                                tx.execute(
                                    UPSERT_ROLLUP_SQL,
                                    sql_params![
                                        &rollup.service,
                                        &rollup.stat_date,
                                        &rollup.node_pubkey,
                                        rollup.rev as i64,
                                        rollup.updated_at as i64,
                                        &rollup.rollup_hash,
                                        &raw,
                                    ],
                                )?;
                                publish_rollup_entries(tx, rollup)?;
                                // Raw counters never fall below what was published (batched).
                                for chunk in rollup.entries.chunks(400) {
                                    let mut sql = String::from(
                                        "INSERT INTO local_skip_counters (service, stat_date, segment_id, skip_count, updated_at) VALUES ",
                                    );
                                    let mut params: Vec<SqlParam<'_>> =
                                        Vec::with_capacity(chunk.len() * 5);
                                    for (i, e) in chunk.iter().enumerate() {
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
                                        params.push(SqlParam::Text(rollup.service.as_str()));
                                        params.push(SqlParam::Text(rollup.stat_date.as_str()));
                                        params.push(SqlParam::Text(e.segment_id.as_str()));
                                        params.push(SqlParam::Int(e.skips as i64));
                                        params.push(SqlParam::Int(rollup.updated_at as i64));
                                    }
                                    sql.push_str(
                                        " ON CONFLICT(service, stat_date, segment_id) DO UPDATE SET
                                            skip_count = CASE
                                              WHEN local_skip_counters.skip_count >= excluded.skip_count
                                              THEN local_skip_counters.skip_count
                                              ELSE excluded.skip_count
                                            END",
                                    );
                                    tx.execute(&sql, &params)?;
                                }
                                maybe_lower_collection_started_date(
                                    tx,
                                    &rollup.stat_date,
                                    &stats_collection_started_date,
                                )?;
                                out.accepted += 1;
                                continue;
                            }
                            let existing: Option<(i64, i64, String)> = tx.query_opt(
                                "SELECT rev, updated_at, rollup_hash FROM stats_rollups
                                 WHERE service = ?1 AND stat_date = ?2 AND node_pubkey = ?3",
                                sql_params![&rollup.service, &rollup.stat_date, &rollup.node_pubkey],
                                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                            )?;
                            let incoming_key = (
                                rollup.rev,
                                rollup.updated_at,
                                rollup.rollup_hash.as_str(),
                            );
                            if let Some((er, eu, eh)) = existing {
                                // Detect same-revision equivocation
                                if er as u64 == rollup.rev && eh != rollup.rollup_hash {
                                    out.equivocations += 1;
                                }
                                if (er as u64, eu as u64, eh.as_str()) >= incoming_key {
                                    out.duplicates += 1;
                                    continue;
                                }
                                // Monotonicity check across revisions
                                if er as u64 != rollup.rev {
                                    let mut prev_map: HashMap<String, u64> = HashMap::new();
                                    tx.query_each(
                                        "SELECT segment_id, skip_count FROM daily_skip_counters
                                         WHERE service = ?1 AND stat_date = ?2 AND node_pubkey = ?3",
                                        sql_params![
                                            &rollup.service,
                                            &rollup.stat_date,
                                            &rollup.node_pubkey
                                        ],
                                        |r| {
                                            prev_map.insert(r.get(0)?, r.get::<i64>(1)? as u64);
                                            Ok(())
                                        },
                                    )?;
                                    let lowered = rollup.entries.iter().any(|e| {
                                        prev_map
                                            .get(&e.segment_id)
                                            .map(|&old_cnt| e.skips < old_cnt)
                                            .unwrap_or(false)
                                    });
                                    if lowered {
                                        out.equivocations += 1;
                                    }
                                }
                            }

                            // Deterministic LWW-CRDT replacement for (service, stat_date, node_pubkey)
                            let raw = serde_json::to_string(rollup)?;
                            tx.execute(
                                "INSERT INTO keys (key_id, suite, pubkey) VALUES (?1, ?2, ?3)
                                 ON CONFLICT(key_id) DO NOTHING",
                                sql_params![
                                    &rollup.node_pubkey,
                                    *suite as i64,
                                    pubkey.as_slice()
                                ],
                            )?;
                            new_keys.push((rollup.node_pubkey.clone(), *suite, pubkey.clone()));
                            tx.execute(
                                UPSERT_ROLLUP_SQL,
                                sql_params![
                                    &rollup.service,
                                    &rollup.stat_date,
                                    &rollup.node_pubkey,
                                    rollup.rev as i64,
                                    rollup.updated_at as i64,
                                    &rollup.rollup_hash,
                                    &raw,
                                ],
                            )?;
                            publish_rollup_entries(tx, rollup)?;
                            out.accepted += 1;
                        }
                        Ok((out, new_keys))
                    })?;
                    if !new_keys.is_empty() {
                        let mut kk = known_keys.write().unwrap();
                        for (kid, suite, pk) in new_keys {
                            kk.insert(kid, (suite, pk));
                        }
                    }
                    if out.accepted > 0 {
                        stats_epoch.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(out)
                })();
                let _ = reply.send(res);
            }
            WriteCommand::UpsertLocalNodeWitnesses {
                items,
                sign_now,
                max_entries,
                reply,
            } => {
                let res = node_census::upsert_local_node_witnesses_tx(
                    conn.as_ref(),
                    &node_pubkey,
                    items,
                    sign_now,
                    max_entries,
                );
                let _ = reply.send(res);
            }
            WriteCommand::RecoverUnsignedLocalNodeCensus { max_entries, reply } => {
                let res = node_census::recover_unsigned_local_node_census_tx(
                    conn.as_ref(),
                    &node_pubkey,
                    max_entries,
                );
                let _ = reply.send(res);
            }
            WriteCommand::StoreLocalNodeCensusRollup {
                rollup,
                suite,
                pubkey,
                reply,
            } => {
                let res = (|| -> Result<bool> {
                    let stored = node_census::store_local_node_census_rollup_tx(
                        conn.as_ref(),
                        &rollup,
                        suite,
                        &pubkey,
                    )?;
                    if stored {
                        known_keys
                            .write()
                            .unwrap()
                            .insert(rollup.anchor_pubkey.clone(), (suite, pubkey));
                        stats_epoch.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(stored)
                })();
                let _ = reply.send(res);
            }
            WriteCommand::MergeNodeCensusRollups { rollups, reply } => {
                let res = (|| -> Result<RollupMergeOutcome> {
                    let (out, new_keys) = node_census::merge_node_census_rollups_tx(
                        conn.as_ref(),
                        &node_pubkey,
                        rollups,
                    )?;
                    if !new_keys.is_empty() {
                        let mut kk = known_keys.write().unwrap();
                        for (kid, suite, pk) in new_keys {
                            kk.insert(kid, (suite, pk));
                        }
                    }
                    if out.accepted > 0 {
                        stats_epoch.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(out)
                })();
                let _ = reply.send(res);
            }
            WriteCommand::NoteEventSources { peer_url, event_ids, now_ms, reply } => {
                let res = (|| -> Result<()> {
                    for id in &event_ids {
                        // (Only what is stored, and only the first peer it came from.)
                        conn.execute(
                            "INSERT INTO event_sources (event_id, peer_url, received_at)
                             SELECT ?1, ?2, ?3 WHERE EXISTS (SELECT 1 FROM events WHERE event_id = ?1)
                             ON CONFLICT(event_id) DO NOTHING",
                            sql_params![id.as_str(), peer_url.as_str(), now_ms as i64],
                        )?;
                    }
                    Ok(())
                })();
                let _ = reply.send(res);
            }
            WriteCommand::UpdatePeerCursor {
                peer_url,
                peer_pubkey,
                last_seq,
                fail_count,
                bad_score,
                reply,
            } => {
                let res = (|| -> Result<()> {
                    conn.execute(
                        "INSERT INTO peer_cursors (peer_url, peer_pubkey, last_seq, last_sync_ms, fail_count, bad_score)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                         ON CONFLICT(peer_url) DO UPDATE SET
                           peer_pubkey = excluded.peer_pubkey,
                           last_seq = excluded.last_seq,
                           last_sync_ms = excluded.last_sync_ms,
                           fail_count = excluded.fail_count,
                           bad_score = excluded.bad_score",
                        sql_params![
                            &peer_url,
                            &peer_pubkey,
                            last_seq as i64,
                            clock_now() as i64,
                            fail_count as i64,
                            bad_score as i64,
                        ],
                    )?;
                    Ok(())
                })();
                if let Err(ref e) = res {
                    error!("failed updating peer cursor: {e}");
                }
                let _ = reply.send(res);
            }
            WriteCommand::RunMaintenance { reply } => {
                let res = (|| -> Result<MaintenanceReport> {
                    let cutoff_date = crate::protocol::last_n_cst_dates(clock_now(), 8)
                        .into_iter()
                        .next()
                        .unwrap_or_default();
                    let cur_trust = trust_snapshot.read().unwrap().clone();
                    let report = conn.with_tx(|tx| {
                        let pruned_non_anchor_rollups = if cur_trust.council.established {
                            purge_non_anchor_rollup_rows_tx(tx, &cur_trust, &node_pubkey)?
                        } else {
                            0
                        };
                        let pruned_skip_drafts = if cutoff_date.is_empty() {
                            0
                        } else {
                            tx.execute(
                                "DELETE FROM local_skip_counters
                                 WHERE stat_date < ?1
                                   AND EXISTS (
                                     SELECT 1 FROM stats_rollups r
                                     WHERE r.service = local_skip_counters.service
                                       AND r.stat_date = local_skip_counters.stat_date
                                       AND r.node_pubkey = ?2
                                       AND r.updated_at >= local_skip_counters.updated_at
                                       AND r.updated_at > 0
                                   )",
                                sql_params![&cutoff_date, &node_pubkey],
                            )?
                        };
                        let pruned_witness_drafts = if cutoff_date.is_empty() {
                            0
                        } else {
                            tx.execute(
                                "DELETE FROM local_node_witnesses
                                 WHERE stat_date < ?1
                                   AND dirty = 0
                                   AND EXISTS (
                                     SELECT 1 FROM node_census_rollups r
                                     WHERE r.stat_date = local_node_witnesses.stat_date
                                       AND r.anchor_pubkey = ?2
                                   )",
                                sql_params![&cutoff_date, &node_pubkey],
                            )?
                        };
                        Ok(MaintenanceReport {
                            pruned_skip_drafts,
                            pruned_witness_drafts,
                            pruned_non_anchor_rollups,
                        })
                    })?;
                    if conn.dialect() == SqlDialect::Sqlite {
                        let _ = conn.execute_batch(
                            "PRAGMA wal_checkpoint(PASSIVE); PRAGMA analysis_limit = 1000; PRAGMA optimize;",
                        );
                    }
                    Ok(report)
                })();
                let _ = reply.send(res);
            }
            WriteCommand::MergeDisplayProfiles { profiles, reply } => {
                let res = profiles::merge_display_profiles_tx(conn.as_ref(), &profiles);
                if let Ok(ref out) = res {
                    if out.accepted > 0 {
                        stats_epoch.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let _ = reply.send(res);
            }
            WriteCommand::MergeStatements { statements, reply } => {
                let res = statements::merge_statements_tx(conn.as_ref(), &statements);
                // Only switching a key off or on changes anything the cached statistics show.
                if matches!(res, Ok(ref out) if out.accepted > 0)
                    && statements.iter().any(statements::concerns_statistics)
                {
                    stats_epoch.fetch_add(1, Ordering::Relaxed);
                }
                let _ = reply.send(res);
            }
            WriteCommand::SyncConfiguredNodeName {
                kp,
                raw_name,
                pow_bits,
                reply,
            } => {
                let res = (|| -> Result<Option<SignedDisplayProfile>> {
                    let norm = crate::protocol::normalize_display_name(&raw_name)?;
                    if norm.is_empty() {
                        return Ok(None);
                    }
                    let trust = trust_snapshot.read().unwrap().clone();
                    let pk_hex = kp.pubkey_hex();
                    let existing = profiles::query_subject_profile_state(
                        conn.as_ref(),
                        &trust,
                        ProfileSubjectKind::Pubkey,
                        &pk_hex,
                    )?;
                    let cur_rev = match existing {
                        Some((_, ref cur_name)) if cur_name == &norm => return Ok(None),
                        Some((r, _)) => r,
                        None => 0,
                    };
                    let prof = SignedDisplayProfile::build_and_sign_pubkey(
                        &kp,
                        &norm,
                        cur_rev.saturating_add(1),
                        clock_now(),
                        pow_bits,
                    )?;
                    let out = profiles::merge_display_profiles_tx(
                        conn.as_ref(),
                        &[(prof.clone(), kp.suite(), kp.public_key_bytes().to_vec())],
                    )?;
                    if out.accepted > 0 {
                        stats_epoch.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(Some(prof))
                })();
                let _ = reply.send(res);
            }
            WriteCommand::BootstrapGenesisSites {
                cfg,
                missing_sites,
                reply,
            } => {
                let res = (|| -> Result<Vec<(String, String)>> {
                    let imported = genesis::bootstrap_genesis_from_peers_into_conn(
                        conn.as_ref(),
                        &cfg,
                        &missing_sites,
                    )?;
                    if !imported.is_empty() {
                        let trust = trust_snapshot.read().unwrap().clone();
                        let _ = repo::repair_view_fully_with_bitmaps(
                            conn.as_ref(),
                            &trust,
                            &mat,
                            Some(prefix_bitmaps.as_ref()),
                        )?;
                        if let Ok(reloaded) = stats::GenesisStatsBaseline::load_persisted(conn.as_ref()) {
                            if let Some(ref base) = reloaded {
                                base.attach_stats_epoch(stats_epoch.clone());
                            }
                            *genesis_baseline.write().unwrap() = reloaded;
                        }
                        let ready_snapshot = {
                            let mut rg = ready_genesis_services.write().unwrap();
                            for (svc, _) in &imported {
                                rg.insert(svc.clone());
                            }
                            rg.clone()
                        };
                        let _ = prefix_bitmaps.rebuild_and_persist_sync(
                            conn.as_ref(),
                            &genesis_hash,
                            &ready_snapshot,
                            hdd_covering_index,
                        );
                        segment_epochs.bump_all();
                        stats_epoch.fetch_add(1, Ordering::Relaxed);
                        service_scope_epoch.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(imported)
                })();
                if res.is_err() {
                    // (The import may have been stored before something after it failed.)
                    segment_epochs.bump_all();
                }
                let _ = reply.send(res);
            }
            WriteCommand::PersistMeta { key, value, reply } => {
                let res = conn
                    .execute(
                        "INSERT INTO meta (key, value) VALUES (?1, ?2)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        sql_params![&key, &value],
                    )
                    .map(|_| ());
                let _ = reply.send(res);
            }
            WriteCommand::KeepVideoCounts { baseline, rows, reply } => {
                // Counts of genesis data that was replaced meanwhile are worth nothing.
                let current = genesis_baseline
                    .read()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|b| Arc::ptr_eq(b, &baseline));
                let res = if current {
                    stats::GenesisStatsBaseline::store_video_counts(conn.as_ref(), &rows)
                } else {
                    Ok(())
                };
                let _ = reply.send(res);
            }
            WriteCommand::BuildLateIndex { name, definition, reply } => {
                // The sorting goes to a file: on a small machine there is no memory for it.
                let keep = if crate::config::is_low_memory_host() { "FILE" } else { "MEMORY" };
                let res = conn.execute_batch("PRAGMA temp_store = FILE;").and_then(|_| {
                    conn.with_tx(|tx| {
                        tx.execute_batch(&format!("CREATE INDEX IF NOT EXISTS {definition};"))?;
                        note_index_statistics(tx, name)
                    })
                });
                // (The second statement only reads the statistics again.)
                let _ = conn.execute_batch(&format!("PRAGMA temp_store = {keep}; ANALYZE sqlite_schema;"));
                let _ = reply.send(res);
            }
            WriteCommand::Close { reply } => {
                drop(conn);
                let _ = reply.send(());
                return;
            }
        }
    }
}

/// Make `daily_skip_counters` for `(service, stat_date, node)` hold exactly the entries of a
/// signed rollup. Uses multi-row batched `VALUES` chunks (400 rows/statement) to eliminate
/// thousands of per-row round-trips on remote PostgreSQL deployments.
fn publish_rollup_entries<C: DbConn + ?Sized>(
    tx: &C,
    rollup: &SignedStatsRollup,
) -> Result<()> {
    tx.execute(
        "DELETE FROM daily_skip_counters WHERE service = ?1 AND stat_date = ?2 AND node_pubkey = ?3",
        sql_params![&rollup.service, &rollup.stat_date, &rollup.node_pubkey],
    )?;
    for chunk in rollup.entries.chunks(400) {
        let mut sql = String::from(
            "INSERT INTO daily_skip_counters (service, stat_date, node_pubkey, segment_id, skip_count, updated_at) VALUES ",
        );
        let mut params: Vec<SqlParam<'_>> = Vec::with_capacity(chunk.len() * 6);
        for (i, e) in chunk.iter().enumerate() {
            if i > 0 {
                sql.push(',');
            }
            let b = i * 6;
            sql.push_str(&format!(
                "(?{},?{},?{},?{},?{},?{})",
                b + 1,
                b + 2,
                b + 3,
                b + 4,
                b + 5,
                b + 6
            ));
            params.push(SqlParam::Text(rollup.service.as_str()));
            params.push(SqlParam::Text(rollup.stat_date.as_str()));
            params.push(SqlParam::Text(rollup.node_pubkey.as_str()));
            params.push(SqlParam::Text(e.segment_id.as_str()));
            params.push(SqlParam::Int(e.skips as i64));
            params.push(SqlParam::Int(rollup.updated_at as i64));
        }
        sql.push_str(
            " ON CONFLICT(service, stat_date, node_pubkey, segment_id) DO UPDATE SET
                skip_count = excluded.skip_count,
                updated_at = excluded.updated_at",
        );
        tx.execute(&sql, &params)?;
    }
    Ok(())
}

/// One-time step for a database written before raw and published counters were kept apart: this
/// node's rows in `daily_skip_counters` were its raw counters. They move to `local_skip_counters`,
/// and its published rows are rebuilt from the rollups it actually signed.
fn migrate_local_skip_counters<C: DbConn + ?Sized>(conn: &C, node_pubkey: &str) -> Result<()> {
    let done: bool = conn
        .query_opt(
            "SELECT 1 FROM meta WHERE key = 'local_skip_counters_v'",
            sql_params![],
            |_| Ok(true),
        )?
        .unwrap_or(false);
    if done {
        return Ok(());
    }
    conn.with_tx(|tx| {
        tx.execute(
            "INSERT INTO local_skip_counters (service, stat_date, segment_id, skip_count, updated_at)
             SELECT service, stat_date, segment_id, skip_count, updated_at
             FROM daily_skip_counters WHERE node_pubkey = ?1
             ON CONFLICT(service, stat_date, segment_id) DO NOTHING",
            sql_params![node_pubkey],
        )?;
        tx.execute(
            "DELETE FROM daily_skip_counters WHERE node_pubkey = ?1",
            sql_params![node_pubkey],
        )?;
        let mut own: Vec<SignedStatsRollup> = Vec::new();
        tx.query_each(
            "SELECT raw_json FROM stats_rollups WHERE node_pubkey = ?1",
            sql_params![node_pubkey],
            |r| {
                let raw: String = r.get(0)?;
                if let Ok(rollup) = serde_json::from_str::<SignedStatsRollup>(&raw) {
                    if rollup.v == crate::protocol::ROLLUP_FORMAT_VERSION {
                        own.push(rollup);
                    }
                }
                Ok(())
            },
        )?;
        for rollup in &own {
            if rollup.max_entry_skips() > crate::network::ROLLUP_MAX_SKIPS_PER_SEGMENT
                || rollup.total_skips() > crate::network::ROLLUP_MAX_SKIPS_PER_NODE_DAY
                || rollup.entries.len() > crate::network::ROLLUP_MAX_ENTRIES
            {
                tx.execute(
                    "UPDATE stats_rollups SET updated_at = 0
                     WHERE service = ?1 AND stat_date = ?2 AND node_pubkey = ?3",
                    sql_params![&rollup.service, &rollup.stat_date, &rollup.node_pubkey],
                )?;
                continue;
            }
            publish_rollup_entries(tx, rollup)?;
        }
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('local_skip_counters_v', '1')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            sql_params![],
        )?;
        Ok(())
    })
}

/// Say so at start when this node's own key signed attestations that do not count, or when the
/// database still holds trust lists an earlier version subscribed to.
fn warn_if_own_statements_do_not_count<C: DbConn + ?Sized>(
    conn: &C,
    node_pubkey: &str,
    trust: &TrustSnapshot,
    rules: &MembershipRules,
    now_ms: u64,
) -> Result<()> {
    let appointments = crate::council::Wanted {
        genesis_keys: rules.council.genesis_keys.clone(),
        ..Default::default()
    };
    let other_network = repo::load_council_wanted(conn, &appointments)?
        .into_iter()
        .filter(|a| {
            matches!(a, crate::council::CouncilEvent::Appoint { network, .. } if network != &rules.council.network_id)
        })
        .count();
    if other_network > 0 && trust.council.epoch == 0 {
        warn!(
            "The database holds {other_network} appointment(s) of this network's genesis key(s) made for \
             another network id (an earlier network definition). They do not apply under this \
             definition: the anchor nodes are the {} of `[network] seed_keys` until the genesis key \
             appoints again (docs/ANCHORS.md section 7).",
            trust.anchors.len()
        );
    }
    if !trust.council.established {
        warn!(
            "This node is NOT ESTABLISHED: it does not know how this network's anchor list came \
             about, so it applies no anchor list and serves no segments yet. It takes the list's \
             history from more than half of its `[federation] pinned_peers` as soon as they answer \
             ({}). To take the history from one named node: `bsb-mesh council adopt --from URL`; \
             from a backup of this node's own chain file: `bsb-mesh council import FILE`. If \
             nothing has been decided about the list in this network yet (this node starts it, or \
             leads the move to a new network definition): `bsb-mesh council establish` \
             (docs/ANCHORS.md section 3.5).",
            rules.chain.waiting().unwrap_or_else(|| "waiting".into())
        );
    } else if !rules.council.immediate() {
        let (chain, view) = (rules.chain.chain(), rules.chain.view(now_ms));
        if view.pinned_total == 0 && !chain.tip_list().is_empty() && !chain.on_its_own(&view) {
            warn!(
                "This node has NO PINNED PEERS and is not the only anchor node of its network: it \
                 does NOT follow changes of the anchor list, and nodes that pin only this node stop \
                 following them too. Add the other anchor nodes (at least three nodes run by \
                 different people) to `[federation] pinned_peers` (docs/ANCHORS.md section 3.4)."
            );
        }
    }
    if !trust.is_anchor(node_pubkey) {
        let own: i64 = conn.query_row(
            "SELECT COUNT(*) FROM events WHERE kind = 'trust.attest' AND author = ?1",
            sql_params![node_pubkey],
            |r| r.get(0),
        )?;
        if own > 0 {
            warn!(
                "This node's key signed {own} attestation(s) that do not count, because the node is \
                 not an anchor node of this network at the moment (see `bsb-mesh network` and \
                 docs/ANCHORS.md for how a node becomes one)."
            );
        }
    }
    if conn.dialect() == SqlDialect::Sqlite {
        let has_old_lists: bool = conn
            .query_opt(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'trust_source_snapshots'",
                sql_params![],
                |_| Ok(true),
            )?
            .unwrap_or(false);
        if has_old_lists {
            let lists: i64 = conn.query_row(
                "SELECT COUNT(*) FROM trust_source_snapshots",
                sql_params![],
                |r| r.get(0),
            )?;
            if lists > 0 {
                warn!(
                    "The database holds {lists} trust list(s) an earlier version subscribed to. They are \
                     no longer applied: what they hid or banned is served again unless the anchor \
                     nodes publish it as attestations (`bsb-mesh sign-attest`)."
                );
            }
        }
    }
    Ok(())
}

/// Read this node's raw counters for `(service, stat_date)` and return the next monotonic draft.
fn build_local_rollup_draft_tx<C: DbConn + ?Sized>(
    tx: &C,
    service: &str,
    stat_date: &str,
    node_pubkey: &str,
    max_entries: usize,
    stats_collection_started_date: &Arc<RwLock<String>>,
) -> Result<LocalRollupDraft> {
    let prev_rev: i64 = tx
        .query_opt(
            "SELECT rev FROM stats_rollups WHERE service = ?1 AND stat_date = ?2 AND node_pubkey = ?3",
            sql_params![service, stat_date, node_pubkey],
            |r| r.get(0),
        )?
        .unwrap_or(0);

    let mut entries = Vec::new();
    tx.query_each(
        "SELECT segment_id, skip_count
         FROM local_skip_counters
         WHERE service = ?1 AND stat_date = ?2 AND skip_count > 0
         ORDER BY segment_id ASC",
        sql_params![service, stat_date],
        |r| {
            entries.push(DailySkipEntry {
                segment_id: r.get(0)?,
                skips: (r.get::<i64>(1)?.max(0) as u64)
                    .min(crate::network::ROLLUP_MAX_SKIPS_PER_SEGMENT),
            });
            Ok(())
        },
    )?;

    entries.sort_by(|a, b| b.skips.cmp(&a.skips).then(a.segment_id.cmp(&b.segment_id)));
    entries.truncate(max_entries);
    let mut published: HashMap<String, u64> = HashMap::new();
    tx.query_each(
        "SELECT segment_id, skip_count FROM daily_skip_counters
         WHERE service = ?1 AND stat_date = ?2 AND node_pubkey = ?3",
        sql_params![service, stat_date, node_pubkey],
        |r| {
            published.insert(r.get(0)?, r.get::<i64>(1)?.max(0) as u64);
            Ok(())
        },
    )?;
    let floors: Vec<u64> = entries
        .iter()
        .map(|e| published.get(&e.segment_id).copied().unwrap_or(0).min(e.skips))
        .collect();
    let mut budget =
        crate::network::ROLLUP_MAX_SKIPS_PER_NODE_DAY.saturating_sub(floors.iter().sum::<u64>());
    for (e, floor) in entries.iter_mut().zip(floors) {
        let extra = (e.skips - floor).min(budget);
        e.skips = floor + extra;
        budget -= extra;
    }
    entries.retain(|e| e.skips > 0);
    entries.sort_by(|a, b| a.segment_id.cmp(&b.segment_id));

    maybe_lower_collection_started_date(tx, stat_date, stats_collection_started_date)?;
    Ok(LocalRollupDraft {
        service: service.to_string(),
        stat_date: stat_date.to_string(),
        rev: (prev_rev as u64).saturating_add(1),
        entries,
    })
}

fn maybe_lower_collection_started_date<C: DbConn + ?Sized>(
    tx: &C,
    candidate: &str,
    shared: &Arc<RwLock<String>>,
) -> Result<()> {
    let cur = shared.read().unwrap().clone();
    if parse_cst_date(candidate).is_some() && candidate < cur.as_str() {
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('stats_collection_started_date', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            sql_params![candidate],
        )?;
        *shared.write().unwrap() = candidate.to_string();
    }
    Ok(())
}

// ===========================================================================
// Domain Repository Trait Implementations on `DbHandle`
// ===========================================================================

impl GenesisStore for DbHandle {
    fn import_genesis(
        cfg: &Config,
        zip_path: &Path,
        expected: Option<&str>,
    ) -> Result<GenesisImportReport> {
        genesis::import_genesis_for_config(cfg, zip_path, expected)
    }

    fn verify_genesis(cfg: &Config) -> Result<GenesisVerifyReport> {
        genesis::verify_genesis_for_config(cfg)
    }

    fn read_genesis_fingerprint(cfg: &Config) -> Result<Option<String>> {
        genesis::read_genesis_fingerprint_for_config(cfg)
    }
}

impl EventStore for DbHandle {
    async fn store_ingest_events(
        &self,
        events: Vec<(SignedEvent, u8, Vec<u8>)>,
        source: IngestSource,
    ) -> Result<IngestOutcome> {
        self.ingest_events(events, source).await
    }

    async fn store_query_events_since_seq(
        &self,
        since_seq: u64,
        limit: usize,
    ) -> Result<EventPage> {
        self.reader
            .with_db(move |db| repo::query_events_since_seq(db, since_seq, limit))
            .await
    }

    async fn store_query_events_by_ids(&self, ids: Vec<String>) -> Result<Vec<SignedEvent>> {
        self.reader
            .with_db(move |db| repo::query_events_by_ids(db, &ids))
            .await
    }

    async fn store_query_events_by_bucket(
        &self,
        bucket_prefix: String,
        after_id: Option<String>,
        limit: usize,
    ) -> Result<EventPage> {
        self.reader
            .with_db(move |db| {
                repo::query_events_by_bucket(db, &bucket_prefix, after_id.as_deref(), limit)
            })
            .await
    }

    async fn store_query_recent_events_monitor(
        &self,
        limit: usize,
    ) -> Result<Vec<RecentEventRow>> {
        self.reader
            .with_db(move |db| repo::query_recent_events(db, limit))
            .await
    }

    async fn store_query_network_breakdown(&self) -> Result<DbNetworkBreakdown> {
        let base = self.current_genesis_baseline();
        self.reader
            .with_db(move |db| repo::query_network_breakdown_with_baseline(db, base.as_deref()))
            .await
    }

    async fn store_load_peer_cursor(&self, peer_url: String) -> Result<(String, u64, u32, u32)> {
        self.reader
            .with_db(move |db| repo::load_peer_cursor(db, &peer_url))
            .await
    }

    async fn store_update_peer_cursor(
        &self,
        peer_url: String,
        peer_pubkey: String,
        last_seq: u64,
        fail_count: u32,
        bad_score: u32,
    ) -> Result<()> {
        self.update_peer_cursor(peer_url, peer_pubkey, last_seq, fail_count, bad_score)
            .await
    }
}

impl SegmentViewStore for DbHandle {
    async fn store_query_by_hash_prefix(
        &self,
        prefix: String,
        categories: Vec<String>,
        action_types: Vec<String>,
        service: String,
    ) -> Result<Vec<(String, String, Vec<BsbSegmentDto>)>> {
        self.reader
            .with_db(move |db| {
                repo::query_by_hash_prefix(db, &prefix, &categories, &action_types, &service)
            })
            .await
    }

    async fn store_query_by_video_id(
        &self,
        video_id: String,
        cid: Option<String>,
        categories: Vec<String>,
        action_types: Vec<String>,
        service: String,
    ) -> Result<Vec<BsbSegmentDto>> {
        self.reader
            .with_db(move |db| {
                repo::query_by_video_id(
                    db,
                    &video_id,
                    cid.as_deref(),
                    &categories,
                    &action_types,
                    &service,
                )
            })
            .await
    }

    async fn store_query_segment_info(
        &self,
        policy: StatsPolicyFilter,
        uuids: Vec<String>,
        own_bridge_pubkey: String,
    ) -> Result<Vec<BsbSegmentInfoItem>> {
        self.reader
            .with_db(move |db| {
                stats::query_bsb_segment_info(db, &policy, &uuids, &own_bridge_pubkey)
            })
            .await
    }

    async fn store_query_lock_categories(
        &self,
        trust: TrustSnapshot,
        video_id: String,
        action_types: Vec<String>,
        service: String,
    ) -> Result<(String, Vec<String>)> {
        self.reader
            .with_db(move |db| {
                stats::query_lock_categories(db, &trust, &video_id, &action_types, &service)
            })
            .await
    }

    async fn store_query_lock_categories_by_hash(
        &self,
        trust: TrustSnapshot,
        prefix: String,
        action_types: Vec<String>,
        service: String,
    ) -> Result<Vec<BsbLockCategoriesByHashItem>> {
        self.reader
            .with_db(move |db| {
                stats::query_lock_categories_by_hash(db, &trust, &prefix, &action_types, &service)
            })
            .await
    }

    async fn store_segment_brief(&self, segment_id: String) -> Result<Option<SegmentBrief>> {
        self.reader
            .with_db(move |db| repo::segment_brief(db, &segment_id))
            .await
    }

    async fn store_voter_state(
        &self,
        author: String,
        target_uuid: String,
        legacy_user_hash: Option<String>,
    ) -> Result<VoterState> {
        self.reader
            .with_db(move |db| {
                repo::voter_state(db, &author, &target_uuid, legacy_user_hash.as_deref())
            })
            .await
    }
}

impl StatsStore for DbHandle {
    async fn store_flush_views(
        &self,
        items: Vec<(String, String, u64)>,
        max_entries: usize,
    ) -> Result<Vec<LocalRollupDraft>> {
        self.flush_views(items, max_entries).await
    }

    async fn store_recover_unsigned_local_drafts(
        &self,
        max_entries: usize,
    ) -> Result<Vec<LocalRollupDraft>> {
        self.recover_unsigned_local_drafts(max_entries).await
    }

    async fn store_local_stats_rollup(
        &self,
        rollup: SignedStatsRollup,
        suite: u8,
        pubkey: Vec<u8>,
    ) -> Result<bool> {
        self.store_local_rollup(rollup, suite, pubkey).await
    }

    async fn store_merge_stats_rollups(
        &self,
        rollups: Vec<(SignedStatsRollup, u8, Vec<u8>)>,
    ) -> Result<RollupMergeOutcome> {
        self.merge_stats_rollups(rollups).await
    }

    async fn store_query_stats_root_hash(&self, policy: StatsPolicyFilter) -> Result<String> {
        self.reader
            .with_db(move |db| stats::query_stats_root_hash(db, &policy))
            .await
    }

    async fn store_query_stats_rollup_summary(
        &self,
        policy: StatsPolicyFilter,
    ) -> Result<StatsRollupSummary> {
        self.reader
            .with_db(move |db| stats::query_stats_rollup_summary(db, &policy))
            .await
    }

    async fn store_query_eligible_rollups_page(
        &self,
        since_date: String,
        since_seq: u64,
        policy: StatsPolicyFilter,
        limit: usize,
    ) -> Result<RollupPage> {
        self.reader
            .with_db(move |db| {
                stats::query_eligible_rollups_page(db, &since_date, since_seq, &policy, limit)
            })
            .await
    }

    async fn store_query_total_stats(
        &self,
        policy: StatsPolicyFilter,
    ) -> Result<TotalStatsSummary> {
        let base = self.current_genesis_baseline();
        self.reader
            .with_db(move |db| stats::query_total_stats_with_baseline(db, &policy, base.as_deref()))
            .await
    }

    async fn store_query_bsb_overview(
        &self,
        policy: StatsPolicyFilter,
        collection_enabled: bool,
        collection_started_date: String,
        now_ms: u64,
        days: usize,
        events_root_xor: String,
    ) -> Result<BsbOverviewResponse> {
        let base = self.current_genesis_baseline();
        self.reader
            .with_db(move |db| {
                stats::query_bsb_overview_with_baseline(
                    db,
                    &policy,
                    collection_enabled,
                    &collection_started_date,
                    now_ms,
                    days,
                    events_root_xor,
                    base.as_deref(),
                )
            })
            .await
    }

    async fn store_query_bsb_leaderboard(
        &self,
        policy: StatsPolicyFilter,
        sort: LeaderboardSort,
        filter: LeaderboardFilter,
        page: usize,
        limit: usize,
        now_ms: u64,
    ) -> Result<BsbLeaderboardResponse> {
        let base = self.current_genesis_baseline();
        self.reader
            .with_db(move |db| {
                stats::query_bsb_leaderboard_with_baseline(
                    db,
                    &policy,
                    sort,
                    filter,
                    page,
                    limit,
                    now_ms,
                    base.as_deref(),
                )
            })
            .await
    }

    async fn store_query_bsb_community_stats(
        &self,
        policy: StatsPolicyFilter,
        collection_enabled: bool,
        collection_started_date: String,
        now_ms: u64,
    ) -> Result<BsbCommunityStatsResponse> {
        let base = self.current_genesis_baseline();
        self.reader
            .with_db(move |db| {
                stats::query_bsb_community_stats_with_baseline(
                    db,
                    &policy,
                    collection_enabled,
                    &collection_started_date,
                    now_ms,
                    base.as_deref(),
                )
            })
            .await
    }

    async fn store_query_bsb_contribution_stats(
        &self,
        policy: StatsPolicyFilter,
        public_user_id: String,
        door_alias: String,
        now_ms: u64,
    ) -> Result<BsbContributionStatsResponse> {
        self.reader
            .with_db(move |db| {
                stats::query_bsb_contribution_stats(
                    db,
                    &policy,
                    &public_user_id,
                    &door_alias,
                    now_ms,
                )
            })
            .await
    }

    async fn store_query_bsb_username(
        &self,
        trust: TrustSnapshot,
        public_user_id: String,
    ) -> Result<String> {
        self.reader
            .with_db(move |db| stats::query_bsb_username(db, &trust, &public_user_id))
            .await
    }

    async fn store_query_bsb_user_info(
        &self,
        policy: StatsPolicyFilter,
        public_user_id: String,
        door_alias: String,
    ) -> Result<BsbUserInfoSummary> {
        self.reader
            .with_db(move |db| {
                stats::query_bsb_user_info(db, &policy, &public_user_id, &door_alias)
            })
            .await
    }

    async fn store_query_bsb_user_stats(
        &self,
        policy: StatsPolicyFilter,
        public_user_id: String,
        door_alias: String,
        include_categories: bool,
        include_actions: bool,
    ) -> Result<serde_json::Value> {
        self.reader
            .with_db(move |db| {
                stats::query_bsb_user_stats(
                    db,
                    &policy,
                    &public_user_id,
                    &door_alias,
                    include_categories,
                    include_actions,
                )
            })
            .await
    }
}

impl NodeCensusStore for DbHandle {
    async fn store_upsert_local_node_witnesses(
        &self,
        items: Vec<(String, NodeCensusEntry)>,
        sign_now: bool,
        max_entries: usize,
    ) -> Result<Vec<LocalNodeCensusDraft>> {
        self.upsert_local_node_witnesses(items, sign_now, max_entries)
            .await
    }

    async fn store_recover_unsigned_local_node_census(
        &self,
        max_entries: usize,
    ) -> Result<Vec<LocalNodeCensusDraft>> {
        self.recover_unsigned_local_node_census(max_entries).await
    }

    async fn store_local_node_census_rollup(
        &self,
        rollup: SignedNodeCensusRollup,
        suite: u8,
        pubkey: Vec<u8>,
    ) -> Result<bool> {
        self.store_local_node_census_rollup(rollup, suite, pubkey)
            .await
    }

    async fn store_merge_node_census_rollups(
        &self,
        rollups: Vec<(SignedNodeCensusRollup, u8, Vec<u8>)>,
    ) -> Result<RollupMergeOutcome> {
        self.merge_node_census_rollups(rollups).await
    }

    async fn store_query_nodes_root_hash(&self, policy: StatsPolicyFilter) -> Result<String> {
        self.reader
            .with_db(move |db| node_census::query_nodes_root_hash(db, &policy))
            .await
    }

    async fn store_query_node_census_summary(
        &self,
        policy: StatsPolicyFilter,
        now_ms: u64,
    ) -> Result<NodeCensusSummary> {
        self.reader
            .with_db(move |db| node_census::query_node_census_summary(db, &policy, now_ms))
            .await
    }

    async fn store_query_eligible_node_census_page(
        &self,
        since_date: String,
        since_seq: u64,
        policy: StatsPolicyFilter,
        limit: usize,
    ) -> Result<NodeCensusRollupPage> {
        self.reader
            .with_db(move |db| {
                node_census::query_eligible_node_census_page(
                    db,
                    &since_date,
                    since_seq,
                    &policy,
                    limit,
                )
            })
            .await
    }

    async fn store_query_node_stats(
        &self,
        policy: StatsPolicyFilter,
        now_ms: u64,
        days: usize,
        sort: NodeLeaderboardSort,
        page: usize,
        limit: usize,
        events_root_xor: String,
        stats_root_hash: String,
    ) -> Result<NodeStatsResponse> {
        self.reader
            .with_db(move |db| {
                node_census::query_node_stats(
                    db,
                    &policy,
                    now_ms,
                    days,
                    sort,
                    page,
                    limit,
                    events_root_xor,
                    stats_root_hash,
                )
            })
            .await
    }

    async fn store_query_node_contribution(
        &self,
        policy: StatsPolicyFilter,
        node_pubkey: String,
        now_ms: u64,
        days: usize,
    ) -> Result<Option<NodeContributionResponse>> {
        self.reader
            .with_db(move |db| {
                node_census::query_node_contribution(db, &policy, &node_pubkey, now_ms, days)
            })
            .await
    }
}

impl CouncilStore for DbHandle {
    async fn store_refresh_trust_expiry(&self) -> Result<usize> {
        self.refresh_trust_expiry().await
    }

    async fn store_latest_pubkey_attestation(
        &self,
        author: String,
        subject: String,
    ) -> Result<Option<(u64, TrustAction)>> {
        self.reader
            .with_db(move |db| repo::latest_pubkey_attestation(db, &author, &subject))
            .await
    }

    async fn store_load_council_wanted(
        &self,
        wanted: crate::council::Wanted,
    ) -> Result<Vec<CouncilEvent>> {
        self.reader
            .with_db(move |db| repo::load_council_wanted(db, &wanted))
            .await
    }

    async fn store_load_council_history(
        &self,
        rules: CouncilRules,
        chain: ChainState,
    ) -> Result<Vec<CouncilEvent>> {
        self.reader
            .with_db(move |db| repo::load_council_history(db, &rules, &chain))
            .await
    }

    async fn store_load_all_council_records(&self) -> Result<Vec<CouncilEvent>> {
        self.reader
            .with_db(|db| repo::load_all_council_records(db))
            .await
    }
}

impl ProfileStore for DbHandle {
    async fn store_merge_display_profiles(
        &self,
        profiles: Vec<(SignedDisplayProfile, u8, Vec<u8>)>,
    ) -> Result<RollupMergeOutcome> {
        self.merge_display_profiles(profiles).await
    }

    async fn store_query_subject_profile_state(
        &self,
        trust: TrustSnapshot,
        kind: ProfileSubjectKind,
        subject_id: String,
    ) -> Result<Option<(u32, String)>> {
        self.reader
            .with_db(move |db| profiles::query_subject_profile_state(db, &trust, kind, &subject_id))
            .await
    }

    async fn store_query_profiles_since_seq(
        &self,
        trust: TrustSnapshot,
        since_seq: u64,
        limit: usize,
    ) -> Result<DisplayProfilePage> {
        self.reader
            .with_db(move |db| profiles::query_profiles_since_seq(db, &trust, since_seq, limit))
            .await
    }

    async fn store_query_profiles_summary(
        &self,
        trust: TrustSnapshot,
    ) -> Result<(usize, String)> {
        self.reader
            .with_db(move |db| profiles::query_profiles_summary(db, &trust))
            .await
    }

    async fn store_load_display_profiles_map(
        &self,
        trust: TrustSnapshot,
    ) -> Result<DisplayProfileMap> {
        self.reader
            .with_db(move |db| profiles::load_display_profiles_map(db, &trust))
            .await
    }
}
