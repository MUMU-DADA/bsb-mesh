use crate::config::Config;
use crate::crypto::video_id_sha256_hex;
use crate::db::backend::{open_cli_conn, DbConn, DbConnExt, SqlDialect, SqlParam, StorageBackendKind};
use crate::db::{init_base_tables_sqlite, init_schema, init_secondary_indexes_sqlite};
use crate::sql_params;
use anyhow::{bail, Context, Result};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use tracing::info;
use zip::ZipArchive;

#[derive(Debug, Default)]
pub struct GenesisImportReport {
    pub segments_imported: usize,
    pub locks_imported: usize,
    pub vips_imported: usize,
    pub genesis_hash: String,
}

#[derive(Debug, Clone)]
pub struct GenesisVerifyReport {
    pub actual: String,
    pub stored: String,
    pub stored_is_current_format: bool,
}

/// Version of the genesis fingerprint format (see [`compute_genesis_fingerprint`]).
pub const GENESIS_FINGERPRINT_VERSION: &str = "2";

/// Unary `+` on SQLite `ORDER BY` columns preserves SQLite's exact `BINARY` column collation while
/// forcing a sequential table scan + merge sort instead of walking the non-clustered `TEXT PRIMARY
/// KEY` index with 480k random rowid lookups on low-RAM hosts.
const FINGERPRINT_TABLES_SQLITE: [(&str, &str); 4] = [
    (
        "genesis_segments",
        "SELECT segment_id, video_id, cid, hash_full, hash_prefix4, start_ms, end_ms,
                video_duration_ms, category, action_type, description, service, legacy_user_id,
                time_submitted_ms, base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
         FROM genesis_segments ORDER BY +segment_id",
    ),
    (
        "genesis_vip_users",
        "SELECT legacy_user_id FROM genesis_vip_users ORDER BY +legacy_user_id",
    ),
    (
        "genesis_lock_categories",
        "SELECT video_id, category, action_type, reason, service
         FROM genesis_lock_categories ORDER BY +video_id, +category, +action_type, +service",
    ),
    (
        "user_names",
        "SELECT public_user_id, user_name FROM user_names ORDER BY +public_user_id",
    ),
];

/// PostgreSQL equivalent over `TEXT COLLATE "C"` columns (byte-wise order identical to SQLite).
const FINGERPRINT_TABLES_POSTGRES: [(&str, &str); 4] = [
    (
        "genesis_segments",
        "SELECT segment_id, video_id, cid, hash_full, hash_prefix4, start_ms, end_ms,
                video_duration_ms, category, action_type, description, service, legacy_user_id,
                time_submitted_ms, base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
         FROM genesis_segments ORDER BY segment_id",
    ),
    (
        "genesis_vip_users",
        "SELECT legacy_user_id FROM genesis_vip_users ORDER BY legacy_user_id",
    ),
    (
        "genesis_lock_categories",
        "SELECT video_id, category, action_type, reason, service
         FROM genesis_lock_categories ORDER BY video_id, category, action_type, service",
    ),
    (
        "user_names",
        "SELECT public_user_id, user_name FROM user_names ORDER BY public_user_id",
    ),
];

/// Fingerprint of the genesis data as it sits in the database: SHA-256 over every row of the four
/// genesis tables in primary-key order (byte-wise). Identical across SQLite and PostgreSQL.
pub fn compute_genesis_fingerprint<C: DbConn + ?Sized>(conn: &C) -> Result<Option<String>> {
    if conn.dialect() == SqlDialect::Sqlite {
        let has_schema = conn
            .query_opt(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'genesis_segments'",
                sql_params![],
                |_| Ok(true),
            )?
            .unwrap_or(false);
        if !has_schema {
            return Ok(None);
        }
    }
    let tables = match conn.dialect() {
        SqlDialect::Sqlite => &FINGERPRINT_TABLES_SQLITE,
        SqlDialect::Postgres => &FINGERPRINT_TABLES_POSTGRES,
    };
    let mut hasher = Sha256::new();
    hasher.update(b"bsb-mesh-genesis-fingerprint-v2\n");
    let mut total_rows = 0u64;
    for (name, sql) in tables {
        hasher.update(b"table:");
        hasher.update(name.as_bytes());
        hasher.update(b"\n");
        let mut n = 0u64;
        conn.query_stream(sql, sql_params![], |row| {
            let cols = row.col_count();
            for i in 0..cols {
                let bytes = row.raw_col_for_fingerprint(i)?;
                hasher.update((bytes.len() as u32).to_le_bytes());
                hasher.update(bytes.as_ref());
            }
            n += 1;
            Ok(())
        })?;
        hasher.update(b"rows:");
        hasher.update(n.to_le_bytes());
        total_rows += n;
    }
    if total_rows == 0 {
        return Ok(None);
    }
    Ok(Some(hex::encode(hasher.finalize())))
}

/// Fast O(1) check whether any of the four genesis tables contains at least one row.
pub fn genesis_tables_have_any_rows<C: DbConn + ?Sized>(conn: &C) -> Result<bool> {
    for table in [
        "genesis_segments",
        "genesis_vip_users",
        "genesis_lock_categories",
        "user_names",
    ] {
        let has = conn
            .query_opt(&format!("SELECT 1 FROM {table} LIMIT 1"), sql_params![], |_| Ok(true))?
            .unwrap_or(false);
        if has {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Read the cached v2 genesis fingerprint from `meta` if present, well-formed, and consistent with
/// whether the genesis tables hold any rows.
pub fn read_stored_genesis_fingerprint<C: DbConn + ?Sized>(conn: &C) -> Result<Option<String>> {
    let stored: Option<String> =
        conn.query_opt("SELECT value FROM meta WHERE key = 'genesis_hash'", sql_params![], |r| {
            r.get(0)
        })?;
    let version: Option<String> = conn.query_opt(
        "SELECT value FROM meta WHERE key = 'genesis_hash_v'",
        sql_params![],
        |r| r.get(0),
    )?;
    if version.as_deref() != Some(GENESIS_FINGERPRINT_VERSION) {
        return Ok(None);
    }
    let Some(fp) = stored else {
        return Ok(None);
    };
    let has_rows = genesis_tables_have_any_rows(conn)?;
    if fp == "none" && !has_rows {
        return Ok(Some(fp));
    }
    if has_rows
        && fp.len() == 64
        && fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Ok(Some(fp));
    }
    Ok(None)
}

/// Load the stored v2 genesis fingerprint in O(1), recomputing and persisting it only when `meta`
/// lacks a valid v2 entry or disagrees with table emptiness.
pub fn load_or_refresh_genesis_fingerprint<C: DbConn + ?Sized>(conn: &C) -> Result<String> {
    if let Some(fp) = read_stored_genesis_fingerprint(conn)? {
        return Ok(fp);
    }
    refresh_genesis_fingerprint(conn)
}

/// Read the stored v2 genesis fingerprint without writing to `meta`, falling back to full
/// computation only when `meta` lacks a valid v2 entry.
pub fn read_or_compute_genesis_fingerprint_readonly<C: DbConn + ?Sized>(
    conn: &C,
) -> Result<String> {
    if let Some(fp) = read_stored_genesis_fingerprint(conn)? {
        return Ok(fp);
    }
    Ok(compute_genesis_fingerprint(conn)?.unwrap_or_else(|| "none".to_string()))
}

/// Recompute the fingerprint from the tables, store it, and return it (`"none"` without genesis
/// data).
pub fn refresh_genesis_fingerprint<C: DbConn + ?Sized>(conn: &C) -> Result<String> {
    let fp = compute_genesis_fingerprint(conn)?.unwrap_or_else(|| "none".to_string());
    let stored: Option<String> =
        conn.query_opt("SELECT value FROM meta WHERE key = 'genesis_hash'", sql_params![], |r| {
            r.get(0)
        })?;
    let version: Option<String> = conn.query_opt(
        "SELECT value FROM meta WHERE key = 'genesis_hash_v'",
        sql_params![],
        |r| r.get(0),
    )?;
    if stored.as_deref() != Some(fp.as_str())
        || version.as_deref() != Some(GENESIS_FINGERPRINT_VERSION)
    {
        if version.as_deref() == Some(GENESIS_FINGERPRINT_VERSION) && stored.is_some() {
            tracing::warn!(
                "The genesis tables no longer match the fingerprint stored at import ({} -> {fp}). \
                 The node goes by what the tables hold.",
                stored.as_deref().unwrap_or("none")
            );
        }
        store_genesis_fingerprint(conn, &fp)?;
    }
    Ok(fp)
}

fn store_genesis_fingerprint<C: DbConn + ?Sized>(conn: &C, fp: &str) -> Result<()> {
    for (k, v) in [
        ("genesis_hash", fp),
        ("genesis_hash_v", GENESIS_FINGERPRINT_VERSION),
    ] {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            sql_params![k, v],
        )?;
    }
    Ok(())
}

/// Backend-agnostic `import-genesis` entry point respecting `[storage] backend`.
pub fn import_genesis_for_config(
    cfg: &Config,
    zip_path: &Path,
    expected: Option<&str>,
) -> Result<GenesisImportReport> {
    match cfg.storage_backend_kind()? {
        StorageBackendKind::Sqlite => import_database_zip(&cfg.node.db_path, zip_path, expected),
        #[cfg(feature = "postgres")]
        StorageBackendKind::Postgres => crate::db::backend::run_outside_tokio(|| {
            let conn = crate::db::backend::pg::PgConn::connect(&cfg.storage.url)?;
            crate::db::backend::pg::init_postgres_schema(&conn)?;
            import_database_zip_into_conn(&conn, zip_path, expected)
        }),
        #[cfg(not(feature = "postgres"))]
        StorageBackendKind::Postgres => unreachable!(),
    }
}

/// Backend-agnostic `verify-genesis` entry point respecting `[storage] backend`.
pub fn verify_genesis_for_config(cfg: &Config) -> Result<GenesisVerifyReport> {
    crate::db::backend::run_outside_tokio(|| {
        let conn = open_cli_conn(cfg)?.with_context(|| match cfg.storage_backend_kind() {
            Ok(StorageBackendKind::Postgres) => "failed to open PostgreSQL storage".to_string(),
            _ => format!("database {} does not exist yet", cfg.node.db_path.display()),
        })?;
        let actual =
            compute_genesis_fingerprint(conn.as_ref())?.unwrap_or_else(|| "none".to_string());
        let stored = conn
            .query_opt(
                "SELECT value FROM meta WHERE key = 'genesis_hash'",
                sql_params![],
                |r| r.get::<String>(0),
            )?
            .unwrap_or_else(|| "none".to_string());
        let stored_v = conn.query_opt(
            "SELECT value FROM meta WHERE key = 'genesis_hash_v'",
            sql_params![],
            |r| r.get::<String>(0),
        )?;
        Ok(GenesisVerifyReport {
            actual,
            stored,
            stored_is_current_format: stored_v.as_deref() == Some(GENESIS_FINGERPRINT_VERSION),
        })
    })
}

/// Backend-agnostic O(1) genesis fingerprint lookup for CLI commands (`network`, `appoint`, `council`).
pub fn read_genesis_fingerprint_for_config(cfg: &Config) -> Result<Option<String>> {
    crate::db::backend::run_outside_tokio(|| {
        let Some(conn) = open_cli_conn(cfg)? else {
            return Ok(None);
        };
        Ok(Some(read_or_compute_genesis_fingerprint_readonly(
            conn.as_ref(),
        )?))
    })
}

struct StagingCleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn cleanup_sidecars(path: &Path) {
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut os = OsString::from(path.as_os_str());
            os.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(os));
        }
    }
}

impl Drop for StagingCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
            Self::cleanup_sidecars(&self.path);
        }
    }
}

/// Stream-import an official BilibiliSponsorBlock `database.zip` into the SQLite genesis baseline
/// and initialize `segments_view` directly.
///
/// When `db_path` does not exist yet (fresh initial node setup), builds into an atomic sibling
/// staging file with `journal_mode = OFF` and deferred secondary indexes to eliminate the 2x WAL
/// disk peak and 5M+ random B-tree splits on low-RAM hosts, then switches to `WAL` and renames
/// atomically into place. When `db_path` already exists, imports in-place inside one transaction.
pub fn import_database_zip(
    db_path: &Path,
    zip_path: &Path,
    expected: Option<&str>,
) -> Result<GenesisImportReport> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let expected_norm = expected
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty());

    // Fresh DB fast path (missing or empty 0-byte stub): zero 2x WAL disk peak, sorted sequential
    // index builds, atomic rename.
    let is_fresh = match std::fs::metadata(db_path) {
        Ok(m) => m.len() == 0,
        Err(_) => true,
    };
    if is_fresh {
        return import_database_zip_fresh_sqlite(db_path, zip_path, expected_norm.as_deref());
    }

    // Existing DB in-place path: safe even for re-import under a running node or mismatch rollback.
    let conn = Connection::open(db_path)
        .with_context(|| format!("failed to open db {}", db_path.display()))?;
    init_schema(&conn)?;
    let cache_kb = if crate::config::is_low_memory_host() {
        -32768
    } else {
        -65536
    };
    let _ = conn.execute_batch(&format!("PRAGMA cache_size = {cache_kb};"));

    let result = import_database_zip_into_conn(&conn, zip_path, expected_norm.as_deref());
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    result
}

fn import_database_zip_fresh_sqlite(
    db_path: &Path,
    zip_path: &Path,
    expected: Option<&str>,
) -> Result<GenesisImportReport> {
    let mut tmp_os = OsString::from(db_path.as_os_str());
    tmp_os.push(format!(".importing.{}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);
    let _ = std::fs::remove_file(&tmp_path);
    StagingCleanupGuard::cleanup_sidecars(&tmp_path);
    let mut guard = StagingCleanupGuard::new(tmp_path.clone());

    let report = {
        let conn = Connection::open(&tmp_path)
            .with_context(|| format!("failed to open staging db {}", tmp_path.display()))?;
        let cache_kb = if crate::config::is_low_memory_host() {
            -32768
        } else {
            -65536
        };
        conn.execute_batch(&format!(
            "PRAGMA journal_mode = OFF;
             PRAGMA synchronous = OFF;
             PRAGMA locking_mode = EXCLUSIVE;
             PRAGMA temp_store = FILE;
             PRAGMA mmap_size = 0;
             PRAGMA cache_size = {cache_kb};
             PRAGMA foreign_keys = OFF;"
        ))?;

        // 1. Base tables + PKs only (defer the 11 secondary indexes on genesis_segments/segments_view).
        init_base_tables_sqlite(&conn)?;

        // 2. Bulk stream-import all CSVs inside a transaction.
        let mut report = conn.with_tx(|tx| import_tables(tx, zip_path))?;

        // 3. Compute & validate genesis fingerprint on contiguous unindexed pages before indexing.
        let fingerprint = compute_genesis_fingerprint(&conn)?
            .context("the file contained no usable genesis rows")?;
        if let Some(exp) = expected {
            if exp != fingerprint {
                bail!(
                    "this is not the genesis data the network was started from\n  \
                     fingerprint of {}:\n    {fingerprint}\n  expected:\n    {exp}\n\
                     Nothing was imported.",
                    zip_path.display()
                );
            }
        }
        report.genesis_hash = fingerprint;

        // 4. Build all secondary indexes sequentially via sorted B-tree construction.
        init_secondary_indexes_sqlite(&conn)?;

        // 5. Persist genesis fingerprint + startup rematerialize marker.
        conn.with_tx(|tx| {
            store_genesis_fingerprint(tx, &report.genesis_hash)?;
            tx.execute(
                "INSERT INTO meta (key, value) VALUES ('rematerialize_all_on_start', '1')
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                sql_params![],
            )?;
            Ok(())
        })?;

        // 6. Switch staging database cleanly into WAL mode and release exclusive lock.
        conn.execute_batch(
            "PRAGMA locking_mode = NORMAL;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA wal_checkpoint(TRUNCATE);",
        )?;
        report
    };

    // Remove empty WAL/SHM sidecars of the closed staging file before atomic rename.
    StagingCleanupGuard::cleanup_sidecars(&tmp_path);
    std::fs::rename(&tmp_path, db_path).with_context(|| {
        format!(
            "failed to move staged genesis db {} -> {}",
            tmp_path.display(),
            db_path.display()
        )
    })?;
    guard.disarm();

    info!(
        "Genesis import finished (atomic fast path): {} segments, {} locks, {} vips, hash={}",
        report.segments_imported, report.locks_imported, report.vips_imported, report.genesis_hash
    );
    Ok(report)
}

fn import_database_zip_into_conn<C: DbConn + ?Sized>(
    conn: &C,
    zip_path: &Path,
    expected: Option<&str>,
) -> Result<GenesisImportReport> {
    let expected = expected
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty());
    let already_there = compute_genesis_fingerprint(conn)?;

    let report = conn.with_tx(|tx| {
        let mut report = import_tables(tx, zip_path)?;
        let fingerprint = compute_genesis_fingerprint(tx)?
            .context("the file contained no usable genesis rows")?;
        if let Some(cur) = &already_there {
            if *cur != fingerprint {
                bail!(
                    "the database already holds different genesis data\n  \
                     in the database:\n    {cur}\n  with {} added it would be:\n    {fingerprint}\n\
                     Two snapshots cannot be mixed. Nothing was imported; start from an empty \
                     database to use this file.",
                    zip_path.display()
                );
            }
        }
        if let Some(exp) = &expected {
            if *exp != fingerprint {
                bail!(
                    "this is not the genesis data the network was started from\n  \
                     fingerprint of {}:\n    {fingerprint}\n  expected:\n    {exp}\n\
                     Nothing was imported.",
                    zip_path.display()
                );
            }
        }
        report.genesis_hash = fingerprint;
        store_genesis_fingerprint(tx, &report.genesis_hash)?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('rematerialize_all_on_start', '1')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            sql_params![],
        )?;
        Ok(report)
    })?;

    if already_there.is_some() {
        info!(
            "The database already held this genesis data; the file changed nothing in it (fingerprint {})",
            report.genesis_hash
        );
    } else {
        info!(
            "Genesis import finished: {} segments, {} locks, {} vips, hash={}",
            report.segments_imported, report.locks_imported, report.vips_imported, report.genesis_hash
        );
    }
    Ok(report)
}

/// Read the CSV files of a `database.zip` into the genesis tables and `segments_view`, inside the
/// caller's transaction.
fn import_tables<C: DbConn + ?Sized>(conn: &C, zip_path: &Path) -> Result<GenesisImportReport> {
    let file = File::open(zip_path)
        .with_context(|| format!("failed to open zip {}", zip_path.display()))?;
    let mut archive = ZipArchive::new(BufReader::new(file))?;

    let mut report = GenesisImportReport::default();

    // 1. Optional vipUsers.csv
    if let Ok(entry) = archive.by_name("vipUsers.csv") {
        let mut rdr = csv::ReaderBuilder::new().from_reader(entry);
        let headers = header_map(rdr.headers()?);
        for rec in rdr.records() {
            let rec = rec?;
            if let Some(uid) = get_col(&rec, &headers, "userID") {
                if !uid.is_empty() {
                    conn.execute(
                        "INSERT INTO genesis_vip_users (legacy_user_id) VALUES (?1)
                         ON CONFLICT DO NOTHING",
                        sql_params![uid],
                    )?;
                    report.vips_imported += 1;
                }
            }
        }
    }

    // 2. Optional lockCategories.csv
    if let Ok(entry) = archive.by_name("lockCategories.csv") {
        let mut rdr = csv::ReaderBuilder::new().from_reader(entry);
        let headers = header_map(rdr.headers()?);
        for rec in rdr.records() {
            let rec = rec?;
            let vid = get_col(&rec, &headers, "videoID").unwrap_or("");
            let cat = get_col(&rec, &headers, "category").unwrap_or("");
            if vid.is_empty() || cat.is_empty() {
                continue;
            }
            let act = get_col(&rec, &headers, "actionType").unwrap_or("skip");
            let reason = get_col(&rec, &headers, "reason").unwrap_or("");
            let svc = get_col(&rec, &headers, "service").unwrap_or("Bilibili");
            conn.execute(
                "INSERT INTO genesis_lock_categories (video_id, category, action_type, reason, service)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(video_id, category, action_type, service) DO UPDATE SET
                   reason = excluded.reason",
                sql_params![vid, cat, act, reason, svc],
            )?;
            let h = video_id_sha256_hex(vid);
            conn.execute(
                "INSERT INTO lock_category_hashes (video_id, hash_full, hash_prefix4)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT DO NOTHING",
                sql_params![vid, &h, &h[..4]],
            )?;
            report.locks_imported += 1;
        }
    }

    // 2b. Optional userNames.csv (contributor display names for /api/leaderboard)
    if let Ok(entry) = archive.by_name("userNames.csv") {
        let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(entry);
        let headers = header_map(rdr.headers()?);
        let mut batch: Vec<(String, String)> = Vec::with_capacity(500);
        for rec in rdr.records() {
            let rec = rec?;
            let uid = get_col(&rec, &headers, "userID").unwrap_or("").trim();
            let uname = get_col(&rec, &headers, "userName").unwrap_or("").trim();
            if !uid.is_empty() && !uname.is_empty() {
                if conn.dialect() == SqlDialect::Postgres {
                    batch.push((uid.to_string(), uname.to_string()));
                    if batch.len() >= 500 {
                        flush_user_names_batch(conn, &mut batch)?;
                    }
                } else {
                    conn.execute(
                        "INSERT INTO user_names (public_user_id, user_name) VALUES (?1, ?2)
                         ON CONFLICT(public_user_id) DO UPDATE SET user_name = excluded.user_name",
                        sql_params![uid, uname],
                    )?;
                }
            }
        }
        if !batch.is_empty() {
            flush_user_names_batch(conn, &mut batch)?;
        }
    }

    // 3. Required sponsorTimes.csv
    let entry = archive
        .by_name("sponsorTimes.csv")
        .context("database.zip missing sponsorTimes.csv")?;
    import_sponsor_times_stream(conn, entry, &mut report)?;

    Ok(report)
}

fn flush_user_names_batch<C: DbConn + ?Sized>(
    conn: &C,
    batch: &mut Vec<(String, String)>,
) -> Result<()> {
    // Deduplicate by PK within one multi-row VALUES statement (PostgreSQL forbids modifying the
    // same conflict target twice inside a single INSERT ... ON CONFLICT DO UPDATE command).
    let mut dedup: HashMap<String, usize> = HashMap::with_capacity(batch.len());
    let mut rows: Vec<(String, String)> = Vec::with_capacity(batch.len());
    for (uid, uname) in batch.drain(..) {
        if let Some(&idx) = dedup.get(&uid) {
            rows[idx].1 = uname;
        } else {
            dedup.insert(uid.clone(), rows.len());
            rows.push((uid, uname));
        }
    }
    if rows.is_empty() {
        return Ok(());
    }
    let mut sql = String::from("INSERT INTO user_names (public_user_id, user_name) VALUES ");
    let mut params: Vec<SqlParam<'_>> = Vec::with_capacity(rows.len() * 2);
    for (i, (uid, uname)) in rows.iter().enumerate() {
        if i > 0 {
            sql.push(',');
        }
        let p1 = i * 2 + 1;
        let p2 = i * 2 + 2;
        sql.push_str(&format!("(?{p1},?{p2})"));
        params.push(SqlParam::Text(uid.as_str()));
        params.push(SqlParam::Text(uname.as_str()));
    }
    sql.push_str(" ON CONFLICT(public_user_id) DO UPDATE SET user_name = excluded.user_name");
    conn.execute(&sql, &params)?;
    Ok(())
}

struct ParsedGenesisRow {
    uuid: String,
    video_id: String,
    cid: String,
    hash_full: String,
    hash_prefix4: String,
    start_ms: i64,
    end_ms: i64,
    dur_ms: i64,
    category: String,
    action_type: String,
    description: String,
    service: String,
    legacy_uid: String,
    time_submitted: i64,
    votes: i64,
    locked: i64,
    hidden: i64,
    shadow_hidden: i64,
    views: i64,
    eff_hidden: i64,
    virtual_author: String,
}

fn flush_pg_segment_batch<C: DbConn + ?Sized>(
    conn: &C,
    batch: &mut Vec<ParsedGenesisRow>,
) -> Result<()> {
    // Deduplicate by segment_id (last row wins) so Postgres ON CONFLICT never hits two identical
    // keys within one INSERT statement.
    let mut idx_map: HashMap<String, usize> = HashMap::with_capacity(batch.len());
    let mut rows: Vec<ParsedGenesisRow> = Vec::with_capacity(batch.len());
    for row in batch.drain(..) {
        if let Some(&pos) = idx_map.get(&row.uuid) {
            rows[pos] = row;
        } else {
            idx_map.insert(row.uuid.clone(), rows.len());
            rows.push(row);
        }
    }
    if rows.is_empty() {
        return Ok(());
    }

    // 1. Multi-row upsert into `genesis_segments` (19 cols/row * 300 rows = 5,700 params << 65,535)
    let mut sql_gen = String::from(
        "INSERT INTO genesis_segments (
            segment_id, video_id, cid, hash_full, hash_prefix4,
            start_ms, end_ms, video_duration_ms, category, action_type,
            description, service, legacy_user_id, time_submitted_ms,
            base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
         ) VALUES ",
    );
    let mut params_gen: Vec<SqlParam<'_>> = Vec::with_capacity(rows.len() * 19);
    for (i, r) in rows.iter().enumerate() {
        if i > 0 {
            sql_gen.push(',');
        }
        let b = i * 19;
        sql_gen.push_str(&format!(
            "(?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{})",
            b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7, b + 8, b + 9, b + 10,
            b + 11, b + 12, b + 13, b + 14, b + 15, b + 16, b + 17, b + 18, b + 19
        ));
        params_gen.extend_from_slice(&[
            SqlParam::Text(&r.uuid),
            SqlParam::Text(&r.video_id),
            SqlParam::Text(&r.cid),
            SqlParam::Text(&r.hash_full),
            SqlParam::Text(&r.hash_prefix4),
            SqlParam::Int(r.start_ms),
            SqlParam::Int(r.end_ms),
            SqlParam::Int(r.dur_ms),
            SqlParam::Text(&r.category),
            SqlParam::Text(&r.action_type),
            SqlParam::Text(&r.description),
            SqlParam::Text(&r.service),
            SqlParam::Text(&r.legacy_uid),
            SqlParam::Int(r.time_submitted),
            SqlParam::Int(r.votes),
            SqlParam::Int(r.locked),
            SqlParam::Int(r.hidden),
            SqlParam::Int(r.shadow_hidden),
            SqlParam::Int(r.views),
        ]);
    }
    sql_gen.push_str(
        " ON CONFLICT(segment_id) DO UPDATE SET
            video_id = excluded.video_id,
            cid = excluded.cid,
            hash_full = excluded.hash_full,
            hash_prefix4 = excluded.hash_prefix4,
            start_ms = excluded.start_ms,
            end_ms = excluded.end_ms,
            video_duration_ms = excluded.video_duration_ms,
            category = excluded.category,
            action_type = excluded.action_type,
            description = excluded.description,
            service = excluded.service,
            legacy_user_id = excluded.legacy_user_id,
            time_submitted_ms = excluded.time_submitted_ms,
            base_votes = excluded.base_votes,
            base_locked = excluded.base_locked,
            base_hidden = excluded.base_hidden,
            base_shadow_hidden = excluded.base_shadow_hidden,
            base_views = excluded.base_views",
    );
    conn.execute(&sql_gen, &params_gen)?;

    // 2. Multi-row upsert into `segments_view` (20 params/row * 300 rows = 6,000 params)
    let mut sql_view = String::from(
        "INSERT INTO segments_view (
            segment_id, video_id, cid, hash_full, hash_prefix4,
            start_ms, end_ms, video_duration_ms, category, action_type,
            description, service, author, contributor_id, origin, votes, vote_score,
            locked, hidden, views, time_submitted_ms
         ) VALUES ",
    );
    let mut params_view: Vec<SqlParam<'_>> = Vec::with_capacity(rows.len() * 20);
    for (i, r) in rows.iter().enumerate() {
        if i > 0 {
            sql_view.push(',');
        }
        let b = i * 20;
        sql_view.push_str(&format!(
            "(?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},'genesis',?{},?{},?{},?{},?{},?{})",
            b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7, b + 8, b + 9, b + 10,
            b + 11, b + 12, b + 13, b + 14, b + 15, b + 16, b + 17, b + 18, b + 19, b + 20
        ));
        params_view.extend_from_slice(&[
            SqlParam::Text(&r.uuid),
            SqlParam::Text(&r.video_id),
            SqlParam::Text(&r.cid),
            SqlParam::Text(&r.hash_full),
            SqlParam::Text(&r.hash_prefix4),
            SqlParam::Int(r.start_ms),
            SqlParam::Int(r.end_ms),
            SqlParam::Int(r.dur_ms),
            SqlParam::Text(&r.category),
            SqlParam::Text(&r.action_type),
            SqlParam::Text(&r.description),
            SqlParam::Text(&r.service),
            SqlParam::Text(&r.virtual_author),
            SqlParam::Text(&r.legacy_uid),
            SqlParam::Int(r.votes),
            SqlParam::Float(r.votes as f64),
            SqlParam::Int(r.locked),
            SqlParam::Int(r.eff_hidden),
            SqlParam::Int(r.views),
            SqlParam::Int(r.time_submitted),
        ]);
    }
    sql_view.push_str(
        " ON CONFLICT(segment_id) DO UPDATE SET
            video_id = excluded.video_id,
            cid = excluded.cid,
            hash_full = excluded.hash_full,
            hash_prefix4 = excluded.hash_prefix4,
            start_ms = excluded.start_ms,
            end_ms = excluded.end_ms,
            video_duration_ms = excluded.video_duration_ms,
            category = excluded.category,
            action_type = excluded.action_type,
            description = excluded.description,
            service = excluded.service,
            author = excluded.author,
            contributor_id = excluded.contributor_id,
            origin = excluded.origin,
            votes = excluded.votes,
            vote_score = excluded.vote_score,
            locked = excluded.locked,
            hidden = excluded.hidden,
            views = excluded.views,
            time_submitted_ms = excluded.time_submitted_ms",
    );
    conn.execute(&sql_view, &params_view)?;
    Ok(())
}

fn import_sponsor_times_stream<C: DbConn + ?Sized, R: Read>(
    conn: &C,
    reader: R,
    report: &mut GenesisImportReport,
) -> Result<()> {
    const INS_GEN_SQL: &str = "INSERT INTO genesis_segments (
            segment_id, video_id, cid, hash_full, hash_prefix4,
            start_ms, end_ms, video_duration_ms, category, action_type,
            description, service, legacy_user_id, time_submitted_ms,
            base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)
        ON CONFLICT(segment_id) DO UPDATE SET
            video_id = excluded.video_id,
            cid = excluded.cid,
            hash_full = excluded.hash_full,
            hash_prefix4 = excluded.hash_prefix4,
            start_ms = excluded.start_ms,
            end_ms = excluded.end_ms,
            video_duration_ms = excluded.video_duration_ms,
            category = excluded.category,
            action_type = excluded.action_type,
            description = excluded.description,
            service = excluded.service,
            legacy_user_id = excluded.legacy_user_id,
            time_submitted_ms = excluded.time_submitted_ms,
            base_votes = excluded.base_votes,
            base_locked = excluded.base_locked,
            base_hidden = excluded.base_hidden,
            base_shadow_hidden = excluded.base_shadow_hidden,
            base_views = excluded.base_views";

    const INS_VIEW_SQL: &str = "INSERT INTO segments_view (
            segment_id, video_id, cid, hash_full, hash_prefix4,
            start_ms, end_ms, video_duration_ms, category, action_type,
            description, service, author, contributor_id, origin, votes, vote_score,
            locked, hidden, views, time_submitted_ms
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,'genesis',?15,?16,?17,?18,?19,?20)
        ON CONFLICT(segment_id) DO UPDATE SET
            video_id = excluded.video_id,
            cid = excluded.cid,
            hash_full = excluded.hash_full,
            hash_prefix4 = excluded.hash_prefix4,
            start_ms = excluded.start_ms,
            end_ms = excluded.end_ms,
            video_duration_ms = excluded.video_duration_ms,
            category = excluded.category,
            action_type = excluded.action_type,
            description = excluded.description,
            service = excluded.service,
            author = excluded.author,
            contributor_id = excluded.contributor_id,
            origin = excluded.origin,
            votes = excluded.votes,
            vote_score = excluded.vote_score,
            locked = excluded.locked,
            hidden = excluded.hidden,
            views = excluded.views,
            time_submitted_ms = excluded.time_submitted_ms";

    const PG_BATCH_ROWS: usize = 300;
    let is_pg = conn.dialect() == SqlDialect::Postgres;
    let mut pg_batch: Vec<ParsedGenesisRow> = if is_pg {
        Vec::with_capacity(PG_BATCH_ROWS)
    } else {
        Vec::new()
    };

    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(reader);
    let headers = header_map(rdr.headers()?);

    for rec_res in rdr.records() {
        let rec = rec_res?;
        let uuid = get_col(&rec, &headers, "UUID").unwrap_or("").trim();
        let video_id = get_col(&rec, &headers, "videoID").unwrap_or("").trim();
        if uuid.is_empty() || video_id.is_empty() {
            continue;
        }
        let cid = get_col(&rec, &headers, "cid").unwrap_or("").trim();
        let start_s: f64 = get_col(&rec, &headers, "startTime")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0.0);
        let end_s: f64 = get_col(&rec, &headers, "endTime")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0.0);
        if !start_s.is_finite() || !end_s.is_finite() || start_s < 0.0 || end_s < start_s {
            continue;
        }
        let start_ms = (start_s * 1000.0).round() as i64;
        let end_ms = (end_s * 1000.0).round() as i64;
        let dur_s: f64 = get_col(&rec, &headers, "videoDuration")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0.0);
        let dur_ms = if dur_s.is_finite() && dur_s >= 0.0 {
            (dur_s * 1000.0).round() as i64
        } else {
            0
        };

        let category = get_col(&rec, &headers, "category").unwrap_or("sponsor");
        let action_type = get_col(&rec, &headers, "actionType").unwrap_or("skip");
        let description = get_col(&rec, &headers, "description").unwrap_or("");
        let service = get_col(&rec, &headers, "service").unwrap_or("Bilibili");
        let legacy_uid = get_col(&rec, &headers, "userID").unwrap_or("");
        let time_submitted: i64 = get_col(&rec, &headers, "timeSubmitted")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let votes: i64 = get_col(&rec, &headers, "votes")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let locked: i64 = get_col(&rec, &headers, "locked")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let hidden: i64 = get_col(&rec, &headers, "hidden")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let shadow_hidden: i64 = get_col(&rec, &headers, "shadowHidden")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let views: i64 = get_col(&rec, &headers, "views")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let hash_full = get_col(&rec, &headers, "hashedVideoID")
            .map(|h| h.trim())
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(|h| h.to_ascii_lowercase())
            .unwrap_or_else(|| video_id_sha256_hex(video_id));
        let hash_prefix4 = hash_full[..4].to_string();

        let eff_hidden = if hidden != 0 || shadow_hidden != 0 {
            1
        } else {
            0
        };
        let virtual_author = format!("genesis:{legacy_uid}");

        if is_pg {
            pg_batch.push(ParsedGenesisRow {
                uuid: uuid.to_string(),
                video_id: video_id.to_string(),
                cid: cid.to_string(),
                hash_full,
                hash_prefix4,
                start_ms,
                end_ms,
                dur_ms,
                category: category.to_string(),
                action_type: action_type.to_string(),
                description: description.to_string(),
                service: service.to_string(),
                legacy_uid: legacy_uid.to_string(),
                time_submitted,
                votes,
                locked,
                hidden,
                shadow_hidden,
                views,
                eff_hidden,
                virtual_author,
            });
            if pg_batch.len() >= PG_BATCH_ROWS {
                flush_pg_segment_batch(conn, &mut pg_batch)?;
            }
        } else {
            conn.execute(
                INS_GEN_SQL,
                sql_params![
                    uuid,
                    video_id,
                    cid,
                    hash_full,
                    hash_prefix4,
                    start_ms,
                    end_ms,
                    dur_ms,
                    category,
                    action_type,
                    description,
                    service,
                    legacy_uid,
                    time_submitted,
                    votes,
                    locked,
                    hidden,
                    shadow_hidden,
                    views,
                ],
            )?;
            conn.execute(
                INS_VIEW_SQL,
                sql_params![
                    uuid,
                    video_id,
                    cid,
                    hash_full,
                    hash_prefix4,
                    start_ms,
                    end_ms,
                    dur_ms,
                    category,
                    action_type,
                    description,
                    service,
                    virtual_author,
                    legacy_uid,
                    votes,
                    votes as f64,
                    locked,
                    eff_hidden,
                    views,
                    time_submitted,
                ],
            )?;
        }

        report.segments_imported += 1;
    }

    if !pg_batch.is_empty() {
        flush_pg_segment_batch(conn, &mut pg_batch)?;
    }
    Ok(())
}

fn header_map(headers: &csv::StringRecord) -> HashMap<String, usize> {
    let mut m = HashMap::new();
    for (idx, h) in headers.iter().enumerate() {
        let cleaned = h.trim().trim_start_matches('\u{feff}');
        m.insert(cleaned.to_string(), idx);
    }
    m
}

fn get_col<'a>(
    rec: &'a csv::StringRecord,
    headers: &HashMap<String, usize>,
    name: &str,
) -> Option<&'a str> {
    headers.get(name).and_then(|&i| rec.get(i))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn import_genesis_zip_populates_views() {
        let dir = std::env::temp_dir().join(format!("bsb_mesh_gen_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let zip_p = dir.join("database.zip");
        let db_p = dir.join("test.db");

        {
            let f = File::create(&zip_p).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("sponsorTimes.csv", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(
                b"videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n\
                  BV14741127BN,177.0,226.5,5,1,old-uuid-with-dashes-001,legacy_u1,1700000000000,42,sponsor,skip,Bilibili,952.8,0,0,,168885122,\n",
            )
            .unwrap();
            zw.finish().unwrap();
        }

        let rep = import_database_zip(&db_p, &zip_p, None).unwrap();
        assert_eq!(rep.segments_imported, 1);
        assert_eq!(rep.genesis_hash.len(), 64);

        let conn = Connection::open(&db_p).unwrap();
        let (sid, start_ms, end_ms, votes): (String, i64, i64, i64) = conn
            .query_row(
                "SELECT segment_id, start_ms, end_ms, votes FROM segments_view WHERE video_id='BV14741127BN'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(sid, "old-uuid-with-dashes-001");
        assert_eq!(start_ms, 177_000);
        assert_eq!(end_ms, 226_500);
        assert_eq!(votes, 5);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
