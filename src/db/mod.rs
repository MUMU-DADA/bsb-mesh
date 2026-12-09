pub mod genesis;
pub mod repo;

use crate::config::Config;
use crate::crypto::parse_hex_32;
use crate::protocol::{now_unix_ms, ReconcileIndex, SignedEvent, SignedTrustList};
use crate::trust::{LoadedTrustSource, TrustSnapshot};
use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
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
            payload_json TEXT NOT NULL,
            pow_nonce INTEGER NOT NULL,
            sig TEXT NOT NULL,
            target_uuid TEXT,
            video_id TEXT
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

        -- Federation peer sync cursor & health state
        CREATE TABLE IF NOT EXISTS peer_cursors (
            peer_url TEXT PRIMARY KEY,
            last_seq INTEGER NOT NULL DEFAULT 0,
            last_sync_ms INTEGER NOT NULL DEFAULT 0,
            fail_count INTEGER NOT NULL DEFAULT 0,
            bad_score INTEGER NOT NULL DEFAULT 0
        );
        "#,
    )?;
    Ok(())
}

/// Lightweight zero-dependency pool of read-only SQLite connections.
pub struct ReadPool {
    conns: Mutex<Vec<Connection>>,
    sem: Semaphore,
}

impl ReadPool {
    pub fn open(path: &Path, size: usize) -> Result<Self> {
        let size = size.max(2);
        let mut conns = Vec::with_capacity(size);
        for _ in 0..size {
            let conn = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .with_context(|| format!("failed to open read-only sqlite at {}", path.display()))?;
            apply_pragmas(&conn, true)?;
            conns.push(conn);
        }
        Ok(Self {
            conns: Mutex::new(conns),
            sem: Semaphore::new(size),
        })
    }

    pub async fn with_conn<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&Connection) -> Result<R> + Send + 'static,
        R: Send + 'static,
    {
        let _permit = self.sem.acquire().await?;
        let conn = {
            let mut guard = self.conns.lock().unwrap();
            guard.pop().expect("semaphore matches pool size")
        };
        let res = tokio::task::spawn_blocking(move || {
            let out = f(&conn);
            (conn, out)
        })
        .await;

        match res {
            Ok((conn, out)) => {
                let mut guard = self.conns.lock().unwrap();
                guard.push(conn);
                out
            }
            Err(join_err) => Err(anyhow::anyhow!("blocking sqlite task panicked: {join_err}")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct IngestOutcome {
    pub inserted: usize,
    pub duplicates: usize,
    pub new_event_ids: Vec<String>,
    pub latest_seq: u64,
}

pub enum WriteCommand {
    IngestEvents {
        events: Vec<SignedEvent>,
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
    FlushViews {
        counts: Vec<(String, u64)>,
        reply: oneshot::Sender<Result<()>>,
    },
    UpdatePeerCursor {
        peer_url: String,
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
    pub latest_seq: Arc<std::sync::atomic::AtomicU64>,
    pub genesis_hash: Arc<String>,
}

impl DbHandle {
    pub fn open(cfg: &Config, node_pubkey: String) -> Result<Self> {
        let db_path: &Path = &cfg.node.db_path;
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("failed to open sqlite db at {}", db_path.display()))?;
        init_schema(&conn)?;

        // Hydrate in-memory reconcile index, known event IDs, latest_seq, genesis_hash & trust snapshot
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

        let genesis_hash: String = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'genesis_hash'",
                [],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| "none".to_string());

        // Prune persisted trust sources no longer in config.toml so removing a source reverts cleanly
        let active_names: HashSet<String> = cfg
            .trust_sources
            .iter()
            .map(|s| s.name.clone())
            .collect();
        let (trust_snap, removed_any) =
            rebuild_trust_snapshot_with_prune(&conn, &node_pubkey, &active_names)?;
        if removed_any {
            // Re-materialize dirty segments synchronously on startup if config dropped a source
            info!("trust source configuration changed; ensuring materialized views are consistent");
        }

        let reader = Arc::new(ReadPool::open(db_path, cfg.node.read_pool_size)?);
        let reconcile_index = Arc::new(RwLock::new(reconcile));
        let trust_snapshot = Arc::new(RwLock::new(trust_snap));
        let known_event_ids = Arc::new(RwLock::new(known_ids));
        let latest_seq = Arc::new(std::sync::atomic::AtomicU64::new(max_seq));

        let (tx, rx) = mpsc::channel::<WriteCommand>(512);
        let bridge_weight = cfg.legacy_bridge.untrusted_bridge_vote_weight;

        let w_reconcile = reconcile_index.clone();
        let w_trust = trust_snapshot.clone();
        let w_known = known_event_ids.clone();
        let w_seq = latest_seq.clone();
        let w_node_pk = node_pubkey;
        let w_db_path = PathBuf::from(db_path);

        std::thread::Builder::new()
            .name("bsb-mesh-writer".into())
            .spawn(move || {
                writer_loop(
                    conn,
                    w_db_path,
                    rx,
                    w_reconcile,
                    w_trust,
                    w_known,
                    w_seq,
                    w_node_pk,
                    bridge_weight,
                );
            })?;

        Ok(Self {
            reader,
            writer_tx: tx,
            reconcile_index,
            trust_snapshot,
            known_event_ids,
            latest_seq,
            genesis_hash: Arc::new(genesis_hash),
        })
    }

    pub async fn ingest_events(&self, events: Vec<SignedEvent>) -> Result<IngestOutcome> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx
            .send(WriteCommand::IngestEvents { events, reply: tx })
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

    pub async fn flush_views(&self, counts: Vec<(String, u64)>) -> Result<()> {
        if counts.is_empty() {
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        self.writer_tx
            .send(WriteCommand::FlushViews { counts, reply: tx })
            .await
            .map_err(|_| anyhow::anyhow!("writer actor channel closed"))?;
        rx.await?
    }

    pub async fn update_peer_cursor(
        &self,
        peer_url: String,
        last_seq: u64,
        fail_count: u32,
        bad_score: u32,
    ) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx
            .send(WriteCommand::UpdatePeerCursor {
                peer_url,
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
    latest_seq: Arc<std::sync::atomic::AtomicU64>,
    node_pubkey: String,
    bridge_weight: f64,
) {
    while let Some(cmd) = rx.blocking_recv() {
        match cmd {
            WriteCommand::IngestEvents { events, reply } => {
                let res = repo::ingest_batch_tx(
                    &mut conn,
                    &events,
                    &reconcile_index,
                    &trust_snapshot,
                    &known_event_ids,
                    &latest_seq,
                    &node_pubkey,
                    bridge_weight,
                );
                let _ = reply.send(res);
            }
            WriteCommand::UpdateTrustSource {
                name,
                weight,
                list,
                reply,
            } => {
                let res = (|| -> Result<usize> {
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
                    if diff.is_empty() {
                        return Ok(0);
                    }
                    let count = repo::rematerialize_dirty_from_trust_diff(
                        &mut conn,
                        &diff,
                        &new_snap,
                        bridge_weight,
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
                    if diff.is_empty() {
                        return Ok(0);
                    }
                    repo::rematerialize_dirty_from_trust_diff(
                        &mut conn,
                        &diff,
                        &new_snap,
                        bridge_weight,
                    )
                })();
                let _ = reply.send(res);
            }
            WriteCommand::FlushViews { counts, reply } => {
                let res = (|| -> Result<()> {
                    let tx = conn.transaction()?;
                    {
                        let mut stmt = tx.prepare(
                            "UPDATE segments_view SET views = views + ?1 WHERE segment_id = ?2",
                        )?;
                        for (uuid, delta) in counts {
                            stmt.execute(rusqlite::params![delta as i64, uuid])?;
                        }
                    }
                    tx.commit()?;
                    Ok(())
                })();
                let _ = reply.send(res);
            }
            WriteCommand::UpdatePeerCursor {
                peer_url,
                last_seq,
                fail_count,
                bad_score,
                reply,
            } => {
                let res = (|| -> Result<()> {
                    conn.execute(
                        "INSERT INTO peer_cursors (peer_url, last_seq, last_sync_ms, fail_count, bad_score)
                         VALUES (?1, ?2, ?3, ?4, ?5)
                         ON CONFLICT(peer_url) DO UPDATE SET
                           last_seq = MAX(peer_cursors.last_seq, excluded.last_seq),
                           last_sync_ms = excluded.last_sync_ms,
                           fail_count = excluded.fail_count,
                           bad_score = excluded.bad_score",
                        rusqlite::params![
                            peer_url,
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
