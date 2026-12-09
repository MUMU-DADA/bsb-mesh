pub mod genesis;
pub mod repo;
pub mod stats;

use crate::config::Config;
use crate::crypto::parse_hex_32;
use crate::protocol::{
    now_unix_ms, parse_cst_date, unix_ms_to_cst_date, DailySkipEntry, ReconcileIndex, SignedEvent,
    SignedStatsRollup, SignedTrustList,
};
use crate::trust::{LoadedTrustSource, TrustSnapshot};
use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::{mpsc, oneshot, Semaphore};
use tracing::{error, info};

pub fn apply_pragmas(conn: &Connection, read_only: bool) -> rusqlite::Result<()> {
    conn.busy_timeout(std::time::Duration::from_millis(5000))?;
    if read_only {
        conn.execute_batch(
            "PRAGMA query_only = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA mmap_size = 268435456;",
        )?;
    } else {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;
             PRAGMA mmap_size = 268435456;
             PRAGMA foreign_keys = OFF;",
        )?;
    }
    Ok(())
}

pub fn init_schema(conn: &Connection) -> rusqlite::Result<()> {
    apply_pragmas(conn, false)?;
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        -- Immutable genesis snapshot imported from official database.zip
        CREATE TABLE IF NOT EXISTS genesis_segments (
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
            legacy_user_id TEXT NOT NULL DEFAULT '',
            time_submitted_ms INTEGER NOT NULL DEFAULT 0,
            base_votes INTEGER NOT NULL DEFAULT 0,
            base_locked INTEGER NOT NULL DEFAULT 0,
            base_hidden INTEGER NOT NULL DEFAULT 0,
            base_shadow_hidden INTEGER NOT NULL DEFAULT 0,
            base_views INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_gen_vid ON genesis_segments(video_id);
        CREATE INDEX IF NOT EXISTS idx_gen_legacy_user ON genesis_segments(legacy_user_id);

        CREATE TABLE IF NOT EXISTS genesis_lock_categories (
            video_id TEXT NOT NULL,
            category TEXT NOT NULL,
            action_type TEXT NOT NULL DEFAULT 'skip',
            reason TEXT NOT NULL DEFAULT '',
            service TEXT NOT NULL DEFAULT 'Bilibili',
            PRIMARY KEY (video_id, category, action_type, service)
        );

        CREATE TABLE IF NOT EXISTS genesis_vip_users (
            legacy_user_id TEXT PRIMARY KEY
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
            legacy_user_hash TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_ev_author ON events(author);
        CREATE INDEX IF NOT EXISTS idx_ev_target ON events(target_uuid);
        CREATE INDEX IF NOT EXISTS idx_ev_kind_author ON events(kind, author);
        CREATE INDEX IF NOT EXISTS idx_ev_video ON events(video_id);

        -- Persisted snapshots of external subscribed TrustLists (survives upstream 404/outage)
        CREATE TABLE IF NOT EXISTS trust_source_snapshots (
            source_name TEXT PRIMARY KEY,
            source_pubkey TEXT NOT NULL,
            weight REAL NOT NULL,
            updated_at INTEGER NOT NULL,
            raw_json TEXT NOT NULL
        );

        -- Deterministic materialized query view for millisecond BSB reads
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
            time_submitted_ms INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_seg_hash4
            ON segments_view(hash_prefix4) WHERE hidden = 0 AND votes > -2;
        CREATE INDEX IF NOT EXISTS idx_seg_vid_cid
            ON segments_view(video_id, cid) WHERE hidden = 0 AND votes > -2;

        -- Optional contributor display names (imported from userNames.csv if present)
        CREATE TABLE IF NOT EXISTS user_names (
            public_user_id TEXT PRIMARY KEY,
            user_name TEXT NOT NULL
        );

        -- Verified signed daily stats rollups (LWW-CRDT per (stat_date, node_pubkey))
        CREATE TABLE IF NOT EXISTS stats_rollups (
            stat_date TEXT NOT NULL,
            node_pubkey TEXT NOT NULL,
            rev INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            rollup_hash TEXT NOT NULL,
            raw_json TEXT NOT NULL,
            recv_seq INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (stat_date, node_pubkey)
        );
        CREATE INDEX IF NOT EXISTS idx_rollups_date ON stats_rollups(stat_date);

        -- Per-node, per-day, per-segment skip counters (authoritative federated G-Counter state)
        CREATE TABLE IF NOT EXISTS daily_skip_counters (
            stat_date TEXT NOT NULL,
            node_pubkey TEXT NOT NULL,
            segment_id TEXT NOT NULL,
            skip_count INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (stat_date, node_pubkey, segment_id)
        );
        CREATE INDEX IF NOT EXISTS idx_daily_skips_date ON daily_skip_counters(stat_date);
        CREATE INDEX IF NOT EXISTS idx_daily_skips_seg ON daily_skip_counters(segment_id);

        -- Federation peer sync cursor & health state
        CREATE TABLE IF NOT EXISTS peer_cursors (
            peer_url TEXT PRIMARY KEY,
            peer_pubkey TEXT NOT NULL DEFAULT '',
            last_seq INTEGER NOT NULL DEFAULT 0,
            last_sync_ms INTEGER NOT NULL DEFAULT 0,
            fail_count INTEGER NOT NULL DEFAULT 0,
            bad_score INTEGER NOT NULL DEFAULT 0
        );
        "#,
    )?;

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
    if !table_has_col("stats_rollups", "recv_seq")? {
        conn.execute(
            "ALTER TABLE stats_rollups ADD COLUMN recv_seq INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    // Backfills are idempotent and run on every start, so a crash between adding a column and
    // filling it cannot leave the new column empty for good.
    conn.execute(
        "UPDATE events SET legacy_user_hash = json_extract(payload_json, '$.legacy_user_hash')
         WHERE origin = 'bridge' AND legacy_user_hash IS NULL
           AND json_extract(payload_json, '$.legacy_user_hash') IS NOT NULL",
        [],
    )?;
    conn.execute("UPDATE stats_rollups SET recv_seq = rowid WHERE recv_seq = 0", [])?;
    // Rollups signed in an older format can no longer be verified by anyone. Mark them stale so
    // this node re-signs its own days (see `RecoverUnsignedLocalDrafts`) and any current-format
    // rollup replaces a remote one; they are never served (`query_eligible_rollups_page`).
    conn.execute(
        &format!(
            "UPDATE stats_rollups SET updated_at = 0
             WHERE updated_at != 0 AND json_extract(raw_json, '$.v') != {}",
            crate::protocol::ROLLUP_FORMAT_VERSION
        ),
        [],
    )?;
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

    conn.execute_batch(
        r#"
        CREATE INDEX IF NOT EXISTS idx_ev_author_kind_recv
            ON events(author, kind, received_at);
        CREATE INDEX IF NOT EXISTS idx_ev_bucket_eid
            ON events(bucket4, event_id);
        CREATE INDEX IF NOT EXISTS idx_seg_contributor
            ON segments_view(contributor_id) WHERE hidden = 0 AND votes > -2;
        CREATE INDEX IF NOT EXISTS idx_seg_category
            ON segments_view(category) WHERE hidden = 0 AND votes > -2;
        CREATE INDEX IF NOT EXISTS idx_seg_submitted
            ON segments_view(time_submitted_ms) WHERE hidden = 0 AND votes > -2;
        -- Full (non-partial) indexes: lookups that must also see hidden/downvoted rows
        -- (per-user pages, trust-change rematerialization, CID migration) cannot use the partial ones.
        CREATE INDEX IF NOT EXISTS idx_seg_contributor_all ON segments_view(contributor_id);
        CREATE INDEX IF NOT EXISTS idx_seg_author_all ON segments_view(author);
        CREATE INDEX IF NOT EXISTS idx_seg_video_all ON segments_view(video_id, cid);
        CREATE INDEX IF NOT EXISTS idx_ev_target_author ON events(target_uuid, author);
        CREATE INDEX IF NOT EXISTS idx_ev_legacy_user
            ON events(legacy_user_hash) WHERE legacy_user_hash IS NOT NULL;
        CREATE INDEX IF NOT EXISTS idx_rollups_recv_seq ON stats_rollups(recv_seq);
        "#,
    )?;
    Ok(())
}

/// Lightweight zero-dependency pool of read-only SQLite connections.
pub struct ReadPool {
    path: PathBuf,
    conns: Arc<Mutex<Vec<Connection>>>,
    sem: Arc<Semaphore>,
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
            path: path.to_path_buf(),
            conns: Arc::new(Mutex::new(conns)),
            sem: Arc::new(Semaphore::new(size)),
        })
    }

    /// Run `f` on a pooled read-only connection inside a blocking task.
    ///
    /// The semaphore permit and the connection are both owned by the blocking task itself, so a
    /// caller that goes away mid-query (client disconnect, timeout, cancelled future) can no longer
    /// strand a connection outside the pool.
    pub async fn with_conn<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&Connection) -> Result<R> + Send + 'static,
        R: Send + 'static,
    {
        let permit = self.sem.clone().acquire_owned().await?;
        let pool = self.conns.clone();
        let path = self.path.clone();
        let res = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let existing = pool
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .pop();
            let conn = match existing {
                Some(c) => c,
                // Only reachable if a connection was lost to a hard failure; reopen instead of failing.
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
    pub new_event_ids: Vec<String>,
    pub latest_seq: u64,
}

#[derive(Debug, Clone)]
pub struct LocalRollupDraft {
    pub stat_date: String,
    pub rev: u64,
    pub entries: Vec<DailySkipEntry>,
}

#[derive(Debug, Clone, Default)]
pub struct RollupMergeOutcome {
    pub accepted: usize,
    pub duplicates: usize,
    pub equivocations: usize,
}

/// Upsert a signed rollup and stamp it with a fresh local `recv_seq`, the cursor peers page by.
/// (A rollup's own `updated_at` is the author's clock and can arrive out of order over several hops.)
const UPSERT_ROLLUP_SQL: &str =
    "INSERT INTO stats_rollups (stat_date, node_pubkey, rev, updated_at, rollup_hash, raw_json, recv_seq)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, (SELECT COALESCE(MAX(recv_seq), 0) + 1 FROM stats_rollups))
     ON CONFLICT(stat_date, node_pubkey) DO UPDATE SET
       rev = excluded.rev,
       updated_at = excluded.updated_at,
       rollup_hash = excluded.rollup_hash,
       raw_json = excluded.raw_json,
       recv_seq = excluded.recv_seq";

pub enum WriteCommand {
    IngestEvents {
        events: Vec<SignedEvent>,
        source: IngestSource,
        reply: oneshot::Sender<Result<IngestOutcome>>,
    },
    UpdateTrustSource {
        name: String,
        weight: f64,
        list: SignedTrustList,
        reply: oneshot::Sender<Result<usize>>,
    },
    SyncConfiguredTrustSources {
        active_names: HashSet<String>,
        reply: oneshot::Sender<Result<usize>>,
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
        reply: oneshot::Sender<Result<bool>>,
    },
    MergeStatsRollups {
        rollups: Vec<SignedStatsRollup>,
        reply: oneshot::Sender<Result<RollupMergeOutcome>>,
    },
    UpdatePeerCursor {
        peer_url: String,
        peer_pubkey: String,
        last_seq: u64,
        fail_count: u32,
        bad_score: u32,
        reply: oneshot::Sender<Result<()>>,
    },
}

/// Dedicated single-writer SQLite Actor: eliminates SQLITE_BUSY completely while keeping
/// in-memory 65,536-bucket XOR reconcile index and TrustSnapshot strictly consistent.
#[derive(Clone)]
pub struct DbHandle {
    pub reader: Arc<ReadPool>,
    writer_tx: mpsc::Sender<WriteCommand>,
    pub reconcile_index: Arc<RwLock<ReconcileIndex>>,
    pub trust_snapshot: Arc<RwLock<TrustSnapshot>>,
    pub known_event_ids: Arc<RwLock<HashSet<String>>>,
    pub known_segment_ids: Arc<RwLock<HashSet<String>>>,
    pub latest_seq: Arc<AtomicU64>,
    pub stats_epoch: Arc<AtomicU64>,
    pub stats_collection_started_date: Arc<RwLock<String>>,
    pub genesis_hash: Arc<String>,
}

impl DbHandle {
    pub fn open(cfg: &Config, node_pubkey: String, bridge_pubkey: String) -> Result<Self> {
        let db_path: &Path = &cfg.node.db_path;
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut conn = Connection::open(db_path)
            .with_context(|| format!("failed to open sqlite db at {}", db_path.display()))?;
        init_schema(&conn)?;

        // Hydrate in-memory reconcile index, known event IDs, known segment IDs, latest_seq & genesis_hash
        let mut reconcile = ReconcileIndex::new();
        let mut known_ids = HashSet::new();
        let mut max_seq: u64 = 0;
        {
            let mut stmt = conn.prepare("SELECT ingest_seq, event_id FROM events")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let seq: i64 = row.get(0)?;
                let eid: String = row.get(1)?;
                if seq as u64 > max_seq {
                    max_seq = seq as u64;
                }
                if let Ok(arr) = parse_hex_32(&eid) {
                    reconcile.insert(&arr);
                }
                known_ids.insert(eid);
            }
        }

        let mut known_segs = HashSet::new();
        {
            let mut stmt = conn.prepare("SELECT segment_id FROM segments_view")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                known_segs.insert(row.get::<_, String>(0)?);
            }
        }

        let genesis_hash: String = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'genesis_hash'",
                [],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| "none".to_string());

        // Initialize or load Asia/Shanghai stats collection start date
        let default_today = unix_ms_to_cst_date(now_unix_ms());
        let mut started_date: String = if parse_cst_date(&cfg.stats.collection_started_date).is_some()
        {
            cfg.stats.collection_started_date.clone()
        } else {
            conn.query_row(
                "SELECT value FROM meta WHERE key = 'stats_collection_started_date'",
                [],
                |r| r.get(0),
            )
            .ok()
            .filter(|d: &String| parse_cst_date(d).is_some())
            .unwrap_or_else(|| default_today.clone())
        };
        if let Ok(Some(min_date)) = conn.query_row::<Option<String>, _, _>(
            "SELECT MIN(stat_date) FROM stats_rollups WHERE node_pubkey = ?1",
            [&node_pubkey],
            |r| r.get(0),
        ) {
            if parse_cst_date(&min_date).is_some() && min_date < started_date {
                started_date = min_date;
            }
        }
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('stats_collection_started_date', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [&started_date],
        )?;

        let to_milli = |v: f64, max: f64| (v.clamp(0.0, max) * 1000.0).round() as i64;
        let mat = repo::MaterializeParams {
            local_bridge_pubkey: bridge_pubkey,
            bridge_weight_milli: to_milli(cfg.legacy_bridge.untrusted_bridge_vote_weight, 1.0),
            local_crowd_cap_milli: to_milli(cfg.votes.local_bridge_cap, 1000.0),
            remote_crowd_cap_milli: to_milli(cfg.votes.untrusted_remote_cap, 1000.0),
        };

        // Compile pre-prune snapshot (with now_ms=0 so rules that expired during downtime are detected too!),
        // then prune removed trust_sources and immediately rematerialize any affected segments on startup.
        let pre_local = load_local_trust_rules(&conn, &node_pubkey)?;
        let pre_sources = load_persisted_trust_sources(&conn)?;
        let pre_snap = TrustSnapshot::compile(&node_pubkey, &pre_local, &pre_sources, 0);

        let active_names: HashSet<String> = cfg
            .trust_sources
            .iter()
            .map(|s| s.name.clone())
            .collect();
        let (trust_snap, removed_any) =
            rebuild_trust_snapshot_with_prune(&conn, &node_pubkey, &active_names)?;
        let startup_diff = pre_snap.diff_affected(&trust_snap);
        if removed_any || !startup_diff.is_empty() {
            let remat = repo::rematerialize_dirty_from_trust_diff(
                &mut conn,
                &startup_diff,
                &trust_snap,
                &mat,
            )?;
            info!(
                "Startup trust reconciliation complete (removed_sources={}): rematerialized {} segments",
                removed_any, remat
            );
        }

        // Every segment touched by an event is recomputed once whenever the inputs of
        // materialization other than events and trust changed: a different vote-weight config, a
        // different bridge key, a newer materialization rule set, or a genesis re-import (which
        // rewrites `segments_view` without knowing this node's trust rules).
        let mat_fingerprint = format!(
            "rules=2|bridge={}|bw={}|lc={}|rc={}",
            mat.local_bridge_pubkey,
            mat.bridge_weight_milli,
            mat.local_crowd_cap_milli,
            mat.remote_crowd_cap_milli
        );
        let stored_fingerprint: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'materialize_fingerprint'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let import_pending: bool = conn
            .query_row(
                "SELECT 1 FROM meta WHERE key = 'rematerialize_all_on_start'",
                [],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if import_pending || stored_fingerprint.as_deref() != Some(mat_fingerprint.as_str()) {
            let mut remat = repo::rematerialize_all_event_targets(&mut conn, &trust_snap, &mat)?;
            // ...and everything any current trust rule is about (banned users' and hidden genesis
            // segments, locked videos), which no event necessarily points at.
            let all_rule_subjects = TrustSnapshot::default().diff_affected(&trust_snap);
            remat += repo::rematerialize_dirty_from_trust_diff(
                &mut conn,
                &all_rule_subjects,
                &trust_snap,
                &mat,
            )?;
            conn.execute(
                "INSERT INTO meta (key, value) VALUES ('materialize_fingerprint', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [&mat_fingerprint],
            )?;
            conn.execute("DELETE FROM meta WHERE key = 'rematerialize_all_on_start'", [])?;
            if remat > 0 {
                info!("Materialization inputs changed: recomputed {} event-touched segments", remat);
            }
        }

        let reader = Arc::new(ReadPool::open(db_path, cfg.node.read_pool_size)?);
        let reconcile_index = Arc::new(RwLock::new(reconcile));
        let trust_snapshot = Arc::new(RwLock::new(trust_snap));
        let known_event_ids = Arc::new(RwLock::new(known_ids));
        let known_segment_ids = Arc::new(RwLock::new(known_segs));
        let latest_seq = Arc::new(AtomicU64::new(max_seq));
        let stats_epoch = Arc::new(AtomicU64::new(1));
        let stats_collection_started_date = Arc::new(RwLock::new(started_date));

        let (tx, rx) = mpsc::channel::<WriteCommand>(512);
        let max_daily_submits = cfg.pow.max_daily_submits_per_untrusted;
        let max_daily_votes = cfg.pow.max_daily_votes_per_untrusted;

        let w_reconcile = reconcile_index.clone();
        let w_trust = trust_snapshot.clone();
        let w_known = known_event_ids.clone();
        let w_known_segs = known_segment_ids.clone();
        let w_seq = latest_seq.clone();
        let w_epoch = stats_epoch.clone();
        let w_started = stats_collection_started_date.clone();
        let w_node_pk = node_pubkey;
        let w_mat = mat;
        let w_db_path = PathBuf::from(db_path);

        std::thread::Builder::new()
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
                        w_seq,
                        w_epoch,
                        w_started,
                        w_node_pk,
                        w_mat,
                        max_daily_submits,
                        max_daily_votes,
                    );
                });
                if std::panic::catch_unwind(run).is_err() {
                    // Without its single writer the node would keep serving reads while silently
                    // failing every write. Stop the whole process so a supervisor can restart it.
                    error!("bsb-mesh writer thread panicked; aborting the process");
                    std::process::abort();
                }
            })?;

        Ok(Self {
            reader,
            writer_tx: tx,
            reconcile_index,
            trust_snapshot,
            known_event_ids,
            known_segment_ids,
            latest_seq,
            stats_epoch,
            stats_collection_started_date,
            genesis_hash: Arc::new(genesis_hash),
        })
    }

    pub async fn ingest_events(
        &self,
        events: Vec<SignedEvent>,
        source: IngestSource,
    ) -> Result<IngestOutcome> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx
            .send(WriteCommand::IngestEvents {
                events,
                source,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn update_trust_source(
        &self,
        name: String,
        weight: f64,
        list: SignedTrustList,
    ) -> Result<usize> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx
            .send(WriteCommand::UpdateTrustSource {
                name,
                weight,
                list,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn sync_configured_trust_sources(
        &self,
        active_names: HashSet<String>,
    ) -> Result<usize> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx
            .send(WriteCommand::SyncConfiguredTrustSources {
                active_names,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn refresh_trust_expiry(&self) -> Result<usize> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx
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
        self.writer_tx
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
        self.writer_tx
            .send(WriteCommand::RecoverUnsignedLocalDrafts {
                max_entries,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn store_local_rollup(&self, rollup: SignedStatsRollup) -> Result<bool> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx
            .send(WriteCommand::StoreLocalRollup { rollup, reply: tx })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn merge_stats_rollups(
        &self,
        rollups: Vec<SignedStatsRollup>,
    ) -> Result<RollupMergeOutcome> {
        if rollups.is_empty() {
            return Ok(RollupMergeOutcome::default());
        }
        let (tx, rx) = oneshot::channel();
        self.writer_tx
            .send(WriteCommand::MergeStatsRollups { rollups, reply: tx })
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
        self.writer_tx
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

    pub fn has_event(&self, event_id: &str) -> bool {
        self.known_event_ids.read().unwrap().contains(event_id)
    }

    pub fn has_segment(&self, segment_id: &str) -> bool {
        self.known_segment_ids.read().unwrap().contains(segment_id)
    }

    pub fn current_trust(&self) -> TrustSnapshot {
        self.trust_snapshot.read().unwrap().clone()
    }
}

fn load_local_trust_rules(conn: &Connection, node_pubkey: &str) -> Result<Vec<crate::protocol::TrustAttestPayload>> {
    let mut stmt = conn.prepare(
        "SELECT payload_json FROM events WHERE kind = 'trust.attest' AND author = ?1 ORDER BY ingest_seq ASC",
    )?;
    let mut rows = stmt.query([node_pubkey])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let raw: String = row.get(0)?;
        if let Ok(p) = serde_json::from_str::<crate::protocol::TrustAttestPayload>(&raw) {
            out.push(p);
        }
    }
    Ok(out)
}

fn load_persisted_trust_sources(conn: &Connection) -> Result<Vec<LoadedTrustSource>> {
    let mut stmt = conn.prepare(
        "SELECT source_name, source_pubkey, weight, raw_json FROM trust_source_snapshots",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let pubkey: String = row.get(1)?;
        let weight: f64 = row.get(2)?;
        let raw_json: String = row.get(3)?;
        if let Ok(list) = serde_json::from_str::<SignedTrustList>(&raw_json) {
            if list.verify(&pubkey).is_ok() {
                out.push(LoadedTrustSource {
                    name,
                    pubkey,
                    weight,
                    rules: list.rules,
                });
            }
        }
    }
    Ok(out)
}

fn rebuild_trust_snapshot_with_prune(
    conn: &Connection,
    node_pubkey: &str,
    active_names: &HashSet<String>,
) -> Result<(TrustSnapshot, bool)> {
    let mut existing = Vec::new();
    {
        let mut stmt = conn.prepare("SELECT source_name FROM trust_source_snapshots")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            existing.push(r.get::<_, String>(0)?);
        }
    }
    let mut removed = false;
    for name in existing {
        if !active_names.contains(&name) {
            conn.execute(
                "DELETE FROM trust_source_snapshots WHERE source_name = ?1",
                [&name],
            )?;
            removed = true;
        }
    }
    let local = load_local_trust_rules(conn, node_pubkey)?;
    let sources = load_persisted_trust_sources(conn)?;
    let snap = TrustSnapshot::compile(node_pubkey, &local, &sources, now_unix_ms());
    Ok((snap, removed))
}

#[allow(clippy::too_many_arguments)]
fn writer_loop(
    mut conn: Connection,
    _db_path: PathBuf,
    mut rx: mpsc::Receiver<WriteCommand>,
    reconcile_index: Arc<RwLock<ReconcileIndex>>,
    trust_snapshot: Arc<RwLock<TrustSnapshot>>,
    known_event_ids: Arc<RwLock<HashSet<String>>>,
    known_segment_ids: Arc<RwLock<HashSet<String>>>,
    latest_seq: Arc<AtomicU64>,
    stats_epoch: Arc<AtomicU64>,
    stats_collection_started_date: Arc<RwLock<String>>,
    node_pubkey: String,
    mat: repo::MaterializeParams,
    max_daily_submits: u32,
    max_daily_votes: u32,
) {
    while let Some(cmd) = rx.blocking_recv() {
        match cmd {
            WriteCommand::IngestEvents {
                events,
                source,
                reply,
            } => {
                let res = repo::ingest_batch_tx(
                    &mut conn,
                    &events,
                    source,
                    &reconcile_index,
                    &trust_snapshot,
                    &known_event_ids,
                    &known_segment_ids,
                    &latest_seq,
                    &node_pubkey,
                    &mat,
                    max_daily_submits,
                    max_daily_votes,
                );
                if let Ok(ref out) = res {
                    if out.inserted > 0 {
                        stats_epoch.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let _ = reply.send(res);
            }
            WriteCommand::UpdateTrustSource {
                name,
                weight,
                list,
                reply,
            } => {
                let res = (|| -> Result<usize> {
                    // Rollback protection: reject older `updated_at` for the same issuer pubkey
                    let existing: Option<(String, i64, String, f64)> = conn
                        .query_row(
                            "SELECT source_pubkey, updated_at, raw_json, weight FROM trust_source_snapshots WHERE source_name = ?1",
                            [&name],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                        )
                        .optional()?;
                    if let Some((ex_pk, ex_ts, ex_raw, ex_weight)) = existing {
                        if ex_pk == list.issuer {
                            if (list.updated_at as i64) < ex_ts {
                                anyhow::bail!(
                                    "trust source '{}' rollback rejected (got updated_at={} < stored {})",
                                    name,
                                    list.updated_at,
                                    ex_ts
                                );
                            }
                            if (list.updated_at as i64) == ex_ts {
                                if let Ok(prev_list) =
                                    serde_json::from_str::<SignedTrustList>(&ex_raw)
                                {
                                    if prev_list.list_hash != list.list_hash {
                                        anyhow::bail!(
                                            "trust source '{}' equivocation rejected at same updated_at={}",
                                            name,
                                            list.updated_at
                                        );
                                    }
                                    if (ex_weight - weight).abs() < f64::EPSILON {
                                        return Ok(0);
                                    }
                                    // Same list, but the operator changed this subscription's
                                    // weight in the config: fall through so it takes effect.
                                }
                            }
                        }
                    }

                    let old_snap = trust_snapshot.read().unwrap().clone();
                    let raw = serde_json::to_string(&list)?;
                    conn.execute(
                        "INSERT INTO trust_source_snapshots (source_name, source_pubkey, weight, updated_at, raw_json)
                         VALUES (?1, ?2, ?3, ?4, ?5)
                         ON CONFLICT(source_name) DO UPDATE SET
                           source_pubkey = excluded.source_pubkey,
                           weight = excluded.weight,
                           updated_at = excluded.updated_at,
                           raw_json = excluded.raw_json",
                        rusqlite::params![name, list.issuer, weight, list.updated_at as i64, raw],
                    )?;
                    let local = load_local_trust_rules(&conn, &node_pubkey)?;
                    let sources = load_persisted_trust_sources(&conn)?;
                    let new_snap = TrustSnapshot::compile(&node_pubkey, &local, &sources, now_unix_ms());
                    let diff = old_snap.diff_affected(&new_snap);
                    *trust_snapshot.write().unwrap() = new_snap.clone();
                    stats_epoch.fetch_add(1, Ordering::Relaxed);
                    if diff.is_empty() {
                        return Ok(0);
                    }
                    let count = repo::rematerialize_dirty_from_trust_diff(
                        &mut conn,
                        &diff,
                        &new_snap,
                        &mat,
                    )?;
                    Ok(count)
                })();
                let _ = reply.send(res);
            }
            WriteCommand::SyncConfiguredTrustSources {
                active_names,
                reply,
            } => {
                let res = (|| -> Result<usize> {
                    let old_snap = trust_snapshot.read().unwrap().clone();
                    let (new_snap, _) =
                        rebuild_trust_snapshot_with_prune(&conn, &node_pubkey, &active_names)?;
                    let diff = old_snap.diff_affected(&new_snap);
                    *trust_snapshot.write().unwrap() = new_snap.clone();
                    stats_epoch.fetch_add(1, Ordering::Relaxed);
                    if diff.is_empty() {
                        return Ok(0);
                    }
                    repo::rematerialize_dirty_from_trust_diff(
                        &mut conn,
                        &diff,
                        &new_snap,
                        &mat,
                    )
                })();
                let _ = reply.send(res);
            }
            WriteCommand::RefreshTrustExpiry { reply } => {
                let res = (|| -> Result<usize> {
                    let old_snap = trust_snapshot.read().unwrap().clone();
                    let local = load_local_trust_rules(&conn, &node_pubkey)?;
                    let sources = load_persisted_trust_sources(&conn)?;
                    let new_snap = TrustSnapshot::compile(&node_pubkey, &local, &sources, now_unix_ms());
                    let diff = old_snap.diff_affected(&new_snap);
                    if diff.is_empty() {
                        return Ok(0);
                    }
                    *trust_snapshot.write().unwrap() = new_snap.clone();
                    stats_epoch.fetch_add(1, Ordering::Relaxed);
                    repo::rematerialize_dirty_from_trust_diff(
                        &mut conn,
                        &diff,
                        &new_snap,
                        &mat,
                    )
                })();
                let _ = reply.send(res);
            }
            WriteCommand::FlushViews {
                items,
                max_entries,
                reply,
            } => {
                let res = (|| -> Result<Vec<LocalRollupDraft>> {
                    let now = now_unix_ms() as i64;
                    let max_entries = max_entries.max(1);
                    let mut touched_dates: HashSet<String> = HashSet::new();
                    let tx = conn.transaction()?;
                    {
                        let mut upsert = tx.prepare(
                            "INSERT INTO daily_skip_counters (stat_date, node_pubkey, segment_id, skip_count, updated_at)
                             VALUES (?1, ?2, ?3, ?4, ?5)
                             ON CONFLICT(stat_date, node_pubkey, segment_id) DO UPDATE SET
                               skip_count = daily_skip_counters.skip_count + excluded.skip_count,
                               updated_at = MAX(daily_skip_counters.updated_at, excluded.updated_at)",
                        )?;
                        for (stat_date, uuid, delta) in items {
                            if delta > 0
                                && !uuid.is_empty()
                                && uuid.len() <= 128
                                && parse_cst_date(&stat_date).is_some()
                            {
                                upsert.execute(rusqlite::params![
                                    stat_date,
                                    node_pubkey,
                                    uuid,
                                    delta as i64,
                                    now
                                ])?;
                                touched_dates.insert(stat_date);
                            }
                        }
                    }
                    if touched_dates.is_empty() {
                        tx.commit()?;
                        return Ok(Vec::new());
                    }

                    let mut sorted_dates: Vec<String> = touched_dates.into_iter().collect();
                    sorted_dates.sort();

                    let mut drafts = Vec::with_capacity(sorted_dates.len());
                    for stat_date in sorted_dates {
                        let draft = build_local_rollup_draft_tx(
                            &tx,
                            &stat_date,
                            &node_pubkey,
                            max_entries,
                            &stats_collection_started_date,
                        )?;
                        drafts.push(draft);
                    }
                    tx.commit()?;
                    stats_epoch.fetch_add(1, Ordering::Relaxed);
                    Ok(drafts)
                })();
                let _ = reply.send(res);
            }
            WriteCommand::RecoverUnsignedLocalDrafts { max_entries, reply } => {
                let res = (|| -> Result<Vec<LocalRollupDraft>> {
                    let max_entries = max_entries.max(1);
                    let tx = conn.transaction()?;
                    let mut dirty_dates = Vec::new();
                    {
                        let mut stmt = tx.prepare(
                            "SELECT d.stat_date, MAX(d.updated_at), COALESCE(r.updated_at, 0)
                             FROM daily_skip_counters d
                             LEFT JOIN stats_rollups r
                               ON r.stat_date = d.stat_date AND r.node_pubkey = d.node_pubkey
                             WHERE d.node_pubkey = ?1 AND d.skip_count > 0
                             GROUP BY d.stat_date
                             HAVING r.updated_at IS NULL OR MAX(d.updated_at) > r.updated_at",
                        )?;
                        let mut rows = stmt.query([&node_pubkey])?;
                        while let Some(r) = rows.next()? {
                            dirty_dates.push(r.get::<_, String>(0)?);
                        }
                    }
                    let mut drafts = Vec::new();
                    for stat_date in dirty_dates {
                        let draft = build_local_rollup_draft_tx(
                            &tx,
                            &stat_date,
                            &node_pubkey,
                            max_entries,
                            &stats_collection_started_date,
                        )?;
                        drafts.push(draft);
                    }
                    tx.commit()?;
                    Ok(drafts)
                })();
                let _ = reply.send(res);
            }
            WriteCommand::StoreLocalRollup { rollup, reply } => {
                let res = (|| -> Result<bool> {
                    let existing: Option<(i64, i64, String)> = conn
                        .query_row(
                            "SELECT rev, updated_at, rollup_hash FROM stats_rollups
                             WHERE stat_date = ?1 AND node_pubkey = ?2",
                            rusqlite::params![rollup.stat_date, rollup.node_pubkey],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()?;
                    let incoming_key = (rollup.rev, rollup.updated_at, rollup.rollup_hash.as_str());
                    if let Some((er, eu, eh)) = existing {
                        if (er as u64, eu as u64, eh.as_str()) >= incoming_key {
                            return Ok(false);
                        }
                    }
                    let raw = serde_json::to_string(&rollup)?;
                    conn.execute(
                        UPSERT_ROLLUP_SQL,
                        rusqlite::params![
                            rollup.stat_date,
                            rollup.node_pubkey,
                            rollup.rev as i64,
                            rollup.updated_at as i64,
                            rollup.rollup_hash,
                            raw,
                        ],
                    )?;
                    stats_epoch.fetch_add(1, Ordering::Relaxed);
                    Ok(true)
                })();
                let _ = reply.send(res);
            }
            WriteCommand::MergeStatsRollups { rollups, reply } => {
                let res = (|| -> Result<RollupMergeOutcome> {
                    let mut out = RollupMergeOutcome::default();
                    let cur_trust = trust_snapshot.read().unwrap().clone();
                    let tx = conn.transaction()?;
                    for rollup in rollups {
                        // Never let remote gossip overwrite our own local node's counters
                        if rollup.node_pubkey == node_pubkey {
                            out.duplicates += 1;
                            continue;
                        }
                        let existing: Option<(i64, i64, String)> = tx
                            .query_row(
                                "SELECT rev, updated_at, rollup_hash FROM stats_rollups
                                 WHERE stat_date = ?1 AND node_pubkey = ?2",
                                rusqlite::params![rollup.stat_date, rollup.node_pubkey],
                                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                            )
                            .optional()?;
                        let incoming_key = (
                            rollup.rev,
                            rollup.updated_at,
                            rollup.rollup_hash.as_str(),
                        );
                        if let Some((er, eu, eh)) = existing {
                            // Detect same-revision equivocation (two different rollup hashes for identical rev)
                            if er as u64 == rollup.rev && eh != rollup.rollup_hash {
                                out.equivocations += 1;
                            }
                            if (er as u64, eu as u64, eh.as_str()) >= incoming_key {
                                out.duplicates += 1;
                                continue;
                            }
                            // A newer revision that LOWERS the counter of a segment it still lists
                            // is not something an honest node produces. (A segment that merely
                            // drops out of the list is normal: only the most-skipped entries are
                            // published.) Counted as author-side misbehaviour; relays are not blamed.
                            if er as u64 != rollup.rev {
                                let mut prev_map: HashMap<String, u64> = HashMap::new();
                                {
                                    let mut stmt = tx.prepare(
                                        "SELECT segment_id, skip_count FROM daily_skip_counters
                                         WHERE stat_date = ?1 AND node_pubkey = ?2",
                                    )?;
                                    let mut rows = stmt.query(rusqlite::params![
                                        rollup.stat_date,
                                        rollup.node_pubkey
                                    ])?;
                                    while let Some(r) = rows.next()? {
                                        prev_map.insert(r.get(0)?, r.get::<_, i64>(1)? as u64);
                                    }
                                }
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

                        // Deterministic LWW-CRDT replacement for (stat_date, node_pubkey)
                        let raw = serde_json::to_string(&rollup)?;
                        tx.execute(
                            UPSERT_ROLLUP_SQL,
                            rusqlite::params![
                                rollup.stat_date,
                                rollup.node_pubkey,
                                rollup.rev as i64,
                                rollup.updated_at as i64,
                                rollup.rollup_hash,
                                raw,
                            ],
                        )?;
                        tx.execute(
                            "DELETE FROM daily_skip_counters WHERE stat_date = ?1 AND node_pubkey = ?2",
                            rusqlite::params![rollup.stat_date, rollup.node_pubkey],
                        )?;
                        {
                            let mut ins = tx.prepare(
                                "INSERT INTO daily_skip_counters (stat_date, node_pubkey, segment_id, skip_count, updated_at)
                                 VALUES (?1, ?2, ?3, ?4, ?5)",
                            )?;
                            for e in &rollup.entries {
                                ins.execute(rusqlite::params![
                                    rollup.stat_date,
                                    rollup.node_pubkey,
                                    e.segment_id,
                                    e.skips as i64,
                                    rollup.updated_at as i64,
                                ])?;
                            }
                        }
                        // Only allow trusted nodes (or self) to lower `stats_collection_started_date`
                        if cur_trust.is_trusted(&rollup.node_pubkey) {
                            maybe_lower_collection_started_date(
                                &tx,
                                &rollup.stat_date,
                                &stats_collection_started_date,
                            )?;
                        }
                        out.accepted += 1;
                    }
                    tx.commit()?;
                    if out.accepted > 0 {
                        stats_epoch.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(out)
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
                        rusqlite::params![
                            peer_url,
                            peer_pubkey,
                            last_seq as i64,
                            now_unix_ms() as i64,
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
        }
    }
}

/// Read local `daily_skip_counters` for `(stat_date, node_pubkey)` and return the next monotonic draft
/// (capped to the `max_entries` most-skipped segments for publication).
fn build_local_rollup_draft_tx(
    tx: &rusqlite::Transaction<'_>,
    stat_date: &str,
    node_pubkey: &str,
    max_entries: usize,
    stats_collection_started_date: &Arc<RwLock<String>>,
) -> Result<LocalRollupDraft> {
    let prev_rev: i64 = tx
        .query_row(
            "SELECT rev FROM stats_rollups WHERE stat_date = ?1 AND node_pubkey = ?2",
            rusqlite::params![stat_date, node_pubkey],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);

    let mut entries = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT segment_id, skip_count
             FROM daily_skip_counters
             WHERE stat_date = ?1 AND node_pubkey = ?2 AND skip_count > 0
             ORDER BY segment_id ASC",
        )?;
        let mut rows = stmt.query(rusqlite::params![stat_date, node_pubkey])?;
        while let Some(r) = rows.next()? {
            entries.push(DailySkipEntry {
                segment_id: r.get(0)?,
                skips: r.get::<_, i64>(1)? as u64,
            });
        }
    }

    if entries.len() > max_entries {
        // Publish only the `max_entries` most-skipped segments. The local counters are kept intact
        // (they used to be deleted here, which permanently lost the long tail of this node's own
        // statistics); peers simply see the top of the list.
        entries.sort_by(|a, b| b.skips.cmp(&a.skips).then(a.segment_id.cmp(&b.segment_id)));
        entries.truncate(max_entries);
        entries.sort_by(|a, b| a.segment_id.cmp(&b.segment_id));
    }

    maybe_lower_collection_started_date(tx, stat_date, stats_collection_started_date)?;
    Ok(LocalRollupDraft {
        stat_date: stat_date.to_string(),
        rev: (prev_rev as u64).saturating_add(1),
        entries,
    })
}

fn maybe_lower_collection_started_date(
    tx: &rusqlite::Transaction<'_>,
    candidate: &str,
    shared: &Arc<RwLock<String>>,
) -> Result<()> {
    let cur = shared.read().unwrap().clone();
    if parse_cst_date(candidate).is_some() && candidate < cur.as_str() {
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('stats_collection_started_date', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [candidate],
        )?;
        *shared.write().unwrap() = candidate.to_string();
    }
    Ok(())
}
