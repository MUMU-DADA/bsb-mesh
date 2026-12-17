use crate::config::Config;
use crate::crypto::video_id_sha256_hex;
use crate::db::backend::{
    open_cli_conn, run_outside_tokio, DbConn, DbConnExt, SqlDialect, SqlParam, StorageBackendKind,
};
use crate::db::{
    detect_sqlite_covering_index, init_base_tables_sqlite, init_schema,
    init_secondary_indexes_sqlite_with_progress,
};
use crate::sql_params;
use anyhow::{bail, Context, Result};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{info, warn};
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
/// KEY` index with random rowid lookups on low-RAM hosts.
const FINGERPRINT_TABLES_SQLITE_SCOPED: [(&str, &str); 4] = [
    (
        "genesis_segments",
        "SELECT segment_id, video_id, base_cid, hash_full, hash_prefix4, start_ms, end_ms,
                video_duration_ms, base_category, action_type, description, base_service, contributor_id,
                time_submitted_ms, base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
         FROM segments_view WHERE has_genesis_base = 1 ORDER BY +segment_id",
    ),
    (
        "genesis_vip_users",
        "SELECT legacy_user_id FROM genesis_vip_users ORDER BY +legacy_user_id, +scope",
    ),
    (
        "genesis_lock_categories",
        "SELECT video_id, category, action_type, reason, service
         FROM genesis_lock_categories ORDER BY +video_id, +category, +action_type, +service, +scope",
    ),
    (
        "user_names",
        "SELECT public_user_id, user_name FROM user_names ORDER BY +public_user_id, +scope",
    ),
];

const FINGERPRINT_TABLES_SQLITE_UNSCOPED: [(&str, &str); 4] = [
    (
        "genesis_segments",
        "SELECT segment_id, video_id, base_cid, hash_full, hash_prefix4, start_ms, end_ms,
                video_duration_ms, base_category, action_type, description, base_service, contributor_id,
                time_submitted_ms, base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
         FROM segments_view WHERE has_genesis_base = 1 ORDER BY +segment_id",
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
const FINGERPRINT_TABLES_POSTGRES_SCOPED: [(&str, &str); 4] = [
    (
        "genesis_segments",
        "SELECT segment_id, video_id, base_cid, hash_full, hash_prefix4, start_ms, end_ms,
                video_duration_ms, base_category, action_type, description, base_service, contributor_id,
                time_submitted_ms, base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
         FROM segments_view WHERE has_genesis_base = 1 ORDER BY segment_id",
    ),
    (
        "genesis_vip_users",
        "SELECT legacy_user_id FROM genesis_vip_users ORDER BY legacy_user_id, scope",
    ),
    (
        "genesis_lock_categories",
        "SELECT video_id, category, action_type, reason, service
         FROM genesis_lock_categories ORDER BY video_id, category, action_type, service, scope",
    ),
    (
        "user_names",
        "SELECT public_user_id, user_name FROM user_names ORDER BY public_user_id, scope",
    ),
];

const FINGERPRINT_TABLES_POSTGRES_UNSCOPED: [(&str, &str); 4] = [
    (
        "genesis_segments",
        "SELECT segment_id, video_id, base_cid, hash_full, hash_prefix4, start_ms, end_ms,
                video_duration_ms, base_category, action_type, description, base_service, contributor_id,
                time_submitted_ms, base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
         FROM segments_view WHERE has_genesis_base = 1 ORDER BY segment_id",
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

/// Per-site v2 fingerprint queries (identical wire format to single-site v2 so a single-site DB
/// produces the exact same 64-hex hash whether computed globally or scoped to its canonical site).
const SITE_FINGERPRINT_TABLES_SQLITE: [(&str, &str); 4] = [
    (
        "genesis_segments",
        "SELECT segment_id, video_id, base_cid, hash_full, hash_prefix4, start_ms, end_ms,
                video_duration_ms, base_category, action_type, description, base_service, contributor_id,
                time_submitted_ms, base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
         FROM segments_view WHERE has_genesis_base = 1 AND service = ?1 ORDER BY +segment_id",
    ),
    (
        "genesis_vip_users",
        "SELECT legacy_user_id FROM genesis_vip_users WHERE scope = ?1 ORDER BY +legacy_user_id",
    ),
    (
        "genesis_lock_categories",
        "SELECT video_id, category, action_type, reason, service
         FROM genesis_lock_categories WHERE scope = ?1
         ORDER BY +video_id, +category, +action_type, +service",
    ),
    (
        "user_names",
        "SELECT public_user_id, user_name FROM user_names WHERE scope = ?1 ORDER BY +public_user_id",
    ),
];

const SITE_FINGERPRINT_TABLES_POSTGRES: [(&str, &str); 4] = [
    (
        "genesis_segments",
        "SELECT segment_id, video_id, base_cid, hash_full, hash_prefix4, start_ms, end_ms,
                video_duration_ms, base_category, action_type, description, base_service, contributor_id,
                time_submitted_ms, base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
         FROM segments_view WHERE has_genesis_base = 1 AND service = ?1 ORDER BY segment_id",
    ),
    (
        "genesis_vip_users",
        "SELECT legacy_user_id FROM genesis_vip_users WHERE scope = ?1 ORDER BY legacy_user_id",
    ),
    (
        "genesis_lock_categories",
        "SELECT video_id, category, action_type, reason, service
         FROM genesis_lock_categories WHERE scope = ?1
         ORDER BY video_id, category, action_type, service",
    ),
    (
        "user_names",
        "SELECT public_user_id, user_name FROM user_names WHERE scope = ?1 ORDER BY public_user_id",
    ),
];

/// Read-only fallback queries for unmigrated pre-L2 databases that still hold a separate
/// `genesis_segments` physical table (e.g. `verify-genesis` CLI opened read-only before `serve`).
const LEGACY_GENESIS_SEGMENTS_SQL_SQLITE: &str =
    "SELECT segment_id, video_id, cid, hash_full, hash_prefix4, start_ms, end_ms,
            video_duration_ms, category, action_type, description, service, legacy_user_id,
            time_submitted_ms, base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
     FROM genesis_segments ORDER BY +segment_id";

const LEGACY_GENESIS_SEGMENTS_SQL_POSTGRES: &str =
    "SELECT segment_id, video_id, cid, hash_full, hash_prefix4, start_ms, end_ms,
            video_duration_ms, category, action_type, description, service, legacy_user_id,
            time_submitted_ms, base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
     FROM genesis_segments ORDER BY segment_id";

fn sqlite_has_table<C: DbConn + ?Sized>(conn: &C, table: &str) -> Result<bool> {
    Ok(conn
        .query_opt(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
            sql_params![table],
            |_| Ok(true),
        )?
        .unwrap_or(false))
}

fn has_legacy_genesis_segments_table<C: DbConn + ?Sized>(conn: &C) -> Result<bool> {
    match conn.dialect() {
        SqlDialect::Sqlite => sqlite_has_table(conn, "genesis_segments"),
        SqlDialect::Postgres => Ok(conn
            .query_opt(
                "SELECT 1 FROM information_schema.tables
                 WHERE table_schema = current_schema() AND table_name = 'genesis_segments'",
                sql_params![],
                |_| Ok(true),
            )?
            .unwrap_or(false)),
    }
}

fn table_has_scope_column<C: DbConn + ?Sized>(conn: &C, table: &str) -> Result<bool> {
    match conn.dialect() {
        SqlDialect::Sqlite => {
            if !sqlite_has_table(conn, table)? {
                return Ok(false);
            }
            let mut found = false;
            conn.query_each(&format!("PRAGMA table_info({table})"), sql_params![], |r| {
                if r.get::<String>(1)? == "scope" {
                    found = true;
                }
                Ok(())
            })?;
            Ok(found)
        }
        SqlDialect::Postgres => Ok(conn
            .query_opt(
                "SELECT 1 FROM information_schema.columns
                 WHERE table_schema = current_schema() AND table_name = ?1 AND column_name = 'scope'",
                sql_params![table],
                |_| Ok(true),
            )?
            .unwrap_or(false)),
    }
}

/// Fingerprint of the genesis data as it sits in the database: SHA-256 over every row of the four
/// logical genesis tables in primary-key order (byte-wise). Identical across SQLite and PostgreSQL
/// and across pre-L2 two-table vs L2 single-table physical layouts.
pub fn compute_genesis_fingerprint<C: DbConn + ?Sized>(conn: &C) -> Result<Option<String>> {
    let legacy_gen_table = has_legacy_genesis_segments_table(conn)?;
    if conn.dialect() == SqlDialect::Sqlite
        && !legacy_gen_table
        && !sqlite_has_table(conn, "segments_view")?
    {
        return Ok(None);
    }
    let has_scope = table_has_scope_column(conn, "genesis_lock_categories")?
        && table_has_scope_column(conn, "genesis_vip_users")?
        && table_has_scope_column(conn, "user_names")?;
    let tables = match (conn.dialect(), has_scope) {
        (SqlDialect::Sqlite, true) => &FINGERPRINT_TABLES_SQLITE_SCOPED,
        (SqlDialect::Sqlite, false) => &FINGERPRINT_TABLES_SQLITE_UNSCOPED,
        (SqlDialect::Postgres, true) => &FINGERPRINT_TABLES_POSTGRES_SCOPED,
        (SqlDialect::Postgres, false) => &FINGERPRINT_TABLES_POSTGRES_UNSCOPED,
    };
    let mut hasher = Sha256::new();
    hasher.update(b"bsb-mesh-genesis-fingerprint-v2\n");
    let mut total_rows = 0u64;
    for (idx, (name, default_sql)) in tables.iter().enumerate() {
        let sql = if idx == 0 && legacy_gen_table {
            match conn.dialect() {
                SqlDialect::Sqlite => LEGACY_GENESIS_SEGMENTS_SQL_SQLITE,
                SqlDialect::Postgres => LEGACY_GENESIS_SEGMENTS_SQL_POSTGRES,
            }
        } else {
            *default_sql
        };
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

/// Recompute the canonical v2 genesis fingerprint for one specific built-in site (`"Bilibili"`,
/// `"YouTube"`, etc.). Byte-for-byte identical to [`compute_genesis_fingerprint`] on a single-site
/// database and completely unaffected by importing additional sites into the same database.
pub fn compute_site_genesis_fingerprint<C: DbConn + ?Sized>(
    conn: &C,
    target_service: &str,
) -> Result<Option<String>> {
    let canonical = crate::sites::lookup_site(target_service)
        .map(|s| s.name)
        .unwrap_or(target_service);
    let legacy_gen_table = has_legacy_genesis_segments_table(conn)?;
    let has_scope = table_has_scope_column(conn, "genesis_lock_categories")?
        && table_has_scope_column(conn, "genesis_vip_users")?
        && table_has_scope_column(conn, "user_names")?;
    if legacy_gen_table || !has_scope {
        // Read-only fallback on unmigrated pre-v8 single-site databases.
        let primary = read_genesis_primary_service(conn);
        if canonical == primary {
            return compute_genesis_fingerprint(conn);
        }
        return Ok(None);
    }
    if conn.dialect() == SqlDialect::Sqlite && !sqlite_has_table(conn, "segments_view")? {
        return Ok(None);
    }
    let tables = match conn.dialect() {
        SqlDialect::Sqlite => &SITE_FINGERPRINT_TABLES_SQLITE,
        SqlDialect::Postgres => &SITE_FINGERPRINT_TABLES_POSTGRES,
    };
    let mut hasher = Sha256::new();
    hasher.update(b"bsb-mesh-genesis-fingerprint-v2\n");
    let mut total_rows = 0u64;
    for (name, sql) in tables {
        hasher.update(b"table:");
        hasher.update(name.as_bytes());
        hasher.update(b"\n");
        let mut n = 0u64;
        conn.query_stream(sql, sql_params![canonical], |row| {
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

/// Zero-sort per-site v2 genesis fingerprint fast path for freshly merge-sorted SQLite imports
/// where `target_service` had zero rows at `rowid <= max_rowid_before` and all new rows were
/// inserted in ascending `segment_id` (`BINARY`) order (`rowid > max_rowid_before`).
///
/// Streams `segments_view` linearly along the `rowid` B-tree (zero external disk re-sort and zero
/// touches of other sites' rows), checking strict byte-wise `prev_segment_id < cur_segment_id` on
/// every row. If monotonicity is ever violated, seamlessly falls back to the full
/// [`compute_site_genesis_fingerprint`].
fn compute_fresh_site_genesis_fingerprint_sqlite(
    conn: &Connection,
    target_service: &str,
    max_rowid_before: i64,
) -> Result<Option<String>> {
    let canonical = crate::sites::lookup_site(target_service)
        .map(|s| s.name)
        .unwrap_or(target_service);
    let mut hasher = Sha256::new();
    hasher.update(b"bsb-mesh-genesis-fingerprint-v2\n");
    let mut total_rows = 0u64;

    hasher.update(b"table:genesis_segments\n");
    let mut seg_n = 0u64;
    let mut prev_seg_id: Vec<u8> = Vec::with_capacity(64);
    let mut has_prev = false;
    let mut monotonic = true;
    conn.query_stream(
        "SELECT segment_id, video_id, base_cid, hash_full, hash_prefix4, start_ms, end_ms,
                video_duration_ms, base_category, action_type, description, base_service, contributor_id,
                time_submitted_ms, base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
         FROM segments_view
         WHERE rowid > ?1 AND has_genesis_base = 1 AND service = ?2
         ORDER BY rowid ASC",
        sql_params![max_rowid_before, canonical],
        |row| {
            let cols = row.col_count();
            for i in 0..cols {
                let bytes = row.raw_col_for_fingerprint(i)?;
                if i == 0 {
                    if has_prev && prev_seg_id.as_slice() >= bytes.as_ref() {
                        monotonic = false;
                    }
                    prev_seg_id.clear();
                    prev_seg_id.extend_from_slice(bytes.as_ref());
                    has_prev = true;
                }
                hasher.update((bytes.len() as u32).to_le_bytes());
                hasher.update(bytes.as_ref());
            }
            seg_n += 1;
            Ok(())
        },
    )?;
    if !monotonic {
        warn!(
            "Fresh-site fingerprint fast path detected non-monotonic rowid order for {canonical}; falling back to sorted verification"
        );
        return compute_site_genesis_fingerprint(conn, canonical);
    }
    hasher.update(b"rows:");
    hasher.update(seg_n.to_le_bytes());
    total_rows += seg_n;

    for (name, sql) in &SITE_FINGERPRINT_TABLES_SQLITE[1..] {
        hasher.update(b"table:");
        hasher.update(name.as_bytes());
        hasher.update(b"\n");
        let mut n = 0u64;
        conn.query_stream(sql, sql_params![canonical], |row| {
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

/// Fast O(1) check whether a specific site already has any genesis rows in the database.
fn site_has_any_genesis_rows<C: DbConn + ?Sized>(conn: &C, target_service: &str) -> Result<bool> {
    if has_legacy_genesis_segments_table(conn)? {
        if target_service == read_genesis_primary_service(conn) {
            return genesis_tables_have_any_rows(conn);
        }
        return Ok(false);
    }
    if conn.dialect() == SqlDialect::Sqlite && !sqlite_has_table(conn, "segments_view")? {
        return Ok(false);
    }
    if conn
        .query_opt(
            "SELECT 1 FROM segments_view WHERE has_genesis_base = 1 AND service = ?1 LIMIT 1",
            sql_params![target_service],
            |_| Ok(true),
        )?
        .unwrap_or(false)
    {
        return Ok(true);
    }
    let has_scope = table_has_scope_column(conn, "genesis_lock_categories")?;
    if !has_scope {
        return Ok(false);
    }
    for table in ["genesis_vip_users", "genesis_lock_categories", "user_names"] {
        if conn
            .query_opt(
                &format!("SELECT 1 FROM {table} WHERE scope = ?1 LIMIT 1"),
                sql_params![target_service],
                |_| Ok(true),
            )?
            .unwrap_or(false)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Discover all canonical built-in sites that have imported genesis data in this database.
pub fn imported_genesis_services<C: DbConn + ?Sized>(conn: &C) -> Result<Vec<String>> {
    let mut sites: BTreeSet<String> = BTreeSet::new();
    if let Ok(Some(raw)) = conn.query_opt(
        "SELECT value FROM meta WHERE key = 'genesis_imported_services'",
        sql_params![],
        |r| r.get::<String>(0),
    ) {
        for part in raw.split(',') {
            if let Some(spec) = crate::sites::lookup_site(part.trim()) {
                sites.insert(spec.name.to_string());
            }
        }
    }
    if let Ok(rows) = conn.query_collect(
        "SELECT key FROM meta WHERE key LIKE 'genesis_hash:%'",
        sql_params![],
        |r| r.get::<String>(0),
    ) {
        for k in rows {
            if let Some(svc) = k.strip_prefix("genesis_hash:") {
                if let Some(spec) = crate::sites::lookup_site(svc) {
                    sites.insert(spec.name.to_string());
                }
            }
        }
    }
    if sites.is_empty() && genesis_tables_have_any_rows(conn)? {
        if has_legacy_genesis_segments_table(conn)? {
            sites.insert(read_genesis_primary_service(conn));
        } else if conn.dialect() != SqlDialect::Sqlite || sqlite_has_table(conn, "segments_view")? {
            if let Ok(rows) = conn.query_collect(
                "SELECT DISTINCT service FROM segments_view WHERE has_genesis_base = 1",
                sql_params![],
                |r| r.get::<String>(0),
            ) {
                for s in rows {
                    if let Some(spec) = crate::sites::lookup_site(&s) {
                        sites.insert(spec.name.to_string());
                    }
                }
            }
            if sites.is_empty() {
                sites.insert(read_genesis_primary_service(conn));
            }
        }
    }
    Ok(sites.into_iter().collect())
}

/// Deterministic combined database genesis fingerprint from per-site fingerprints.
/// Single-site databases preserve the exact single-site v2 fingerprint unchanged.
pub(crate) fn combine_site_fingerprints(site_hashes: &BTreeMap<String, String>) -> String {
    if site_hashes.is_empty() {
        return "none".to_string();
    }
    if site_hashes.len() == 1 {
        return site_hashes.values().next().unwrap().clone();
    }
    let mut hasher = Sha256::new();
    hasher.update(b"bsb-mesh-multi-genesis-v2\n");
    for (site, fp) in site_hashes {
        hasher.update(site.as_bytes());
        hasher.update(b":");
        hasher.update(fp.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// Fast O(1) check whether any of the four logical genesis tables contains at least one row.
pub fn genesis_tables_have_any_rows<C: DbConn + ?Sized>(conn: &C) -> Result<bool> {
    if has_legacy_genesis_segments_table(conn)? {
        if conn
            .query_opt("SELECT 1 FROM genesis_segments LIMIT 1", sql_params![], |_| Ok(true))?
            .unwrap_or(false)
        {
            return Ok(true);
        }
    } else if (conn.dialect() != SqlDialect::Sqlite || sqlite_has_table(conn, "segments_view")?)
        && conn
            .query_opt(
                "SELECT 1 FROM segments_view WHERE has_genesis_base = 1 LIMIT 1",
                sql_params![],
                |_| Ok(true),
            )?
            .unwrap_or(false)
    {
        return Ok(true);
    }
    for table in ["genesis_vip_users", "genesis_lock_categories", "user_names"] {
        if conn.dialect() == SqlDialect::Sqlite && !sqlite_has_table(conn, table)? {
            continue;
        }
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

/// Read the canonical site name associated with the imported genesis baseline (defaults to
/// `"Bilibili"` for pre-v8 databases that predate multi-site scoping).
pub fn read_genesis_primary_service<C: DbConn + ?Sized>(conn: &C) -> String {
    conn.query_opt(
        "SELECT value FROM meta WHERE key = 'genesis_primary_service'",
        sql_params![],
        |r| r.get::<String>(0),
    )
    .ok()
    .flatten()
    .and_then(|s| crate::sites::lookup_site(&s).map(|spec| spec.name.to_string()))
    .unwrap_or_else(|| crate::sites::DEFAULT_SITE.to_string())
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

/// Persist per-site and aggregate genesis metadata in `meta`, returning the updated whole-DB
/// `genesis_hash` (identical to `site_fp` for single-site DBs, or a deterministic aggregate hash
/// across all imported sites for multi-site DBs).
fn store_genesis_metadata<C: DbConn + ?Sized>(
    conn: &C,
    site_fp: &str,
    target_service: &str,
) -> Result<String> {
    let existing_primary: Option<String> = conn
        .query_opt(
            "SELECT value FROM meta WHERE key = 'genesis_primary_service'",
            sql_params![],
            |r| r.get::<String>(0),
        )?
        .and_then(|s| crate::sites::lookup_site(&s).map(|sp| sp.name.to_string()));
    let primary_service = existing_primary
        .clone()
        .unwrap_or_else(|| target_service.to_string());

    let mut sites: BTreeSet<String> = imported_genesis_services(conn)?.into_iter().collect();
    sites.insert(target_service.to_string());
    let per_site_key = format!("genesis_hash:{target_service}");
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        sql_params![&per_site_key, site_fp],
    )?;

    let mut site_hashes: BTreeMap<String, String> = BTreeMap::new();
    for s in &sites {
        if s == target_service {
            site_hashes.insert(s.clone(), site_fp.to_string());
            continue;
        }
        let k = format!("genesis_hash:{s}");
        let stored_site: Option<String> = conn.query_opt(
            "SELECT value FROM meta WHERE key = ?1",
            sql_params![&k],
            |r| r.get(0),
        )?;
        let fp = match stored_site {
            Some(v) if v.len() == 64 && v != "none" => v,
            _ => {
                // Upgrade path: a pre-multi-site DB held only `genesis_hash` without `genesis_hash:<primary>`.
                let fallback = if s == &primary_service {
                    conn.query_opt(
                        "SELECT value FROM meta WHERE key = 'genesis_hash'",
                        sql_params![],
                        |r| r.get::<String>(0),
                    )?
                    .filter(|v| v.len() == 64 && v != "none")
                } else {
                    None
                };
                let resolved = match fallback {
                    Some(v) => v,
                    None => compute_site_genesis_fingerprint(conn, s)?
                        .unwrap_or_else(|| "none".to_string()),
                };
                if resolved != "none" {
                    conn.execute(
                        "INSERT INTO meta (key, value) VALUES (?1, ?2)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        sql_params![&k, &resolved],
                    )?;
                }
                resolved
            }
        };
        if fp != "none" {
            site_hashes.insert(s.clone(), fp);
        }
    }

    let whole_db_fp = combine_site_fingerprints(&site_hashes);
    store_genesis_fingerprint(conn, &whole_db_fp)?;
    let imported_csv = site_hashes.keys().cloned().collect::<Vec<_>>().join(",");
    for (k, v) in [
        ("genesis_primary_service", primary_service.as_str()),
        ("genesis_imported_services", imported_csv.as_str()),
        ("multisite_genesis_service_v1", "1"),
    ] {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            sql_params![k, v],
        )?;
    }

    // Cache small-table per-site genesis row counts for O(1) `/fed/v1/genesis/manifest` preflight reporting.
    let locks_cnt: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM genesis_lock_categories WHERE scope = ?1",
            sql_params![target_service],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let vips_cnt: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM genesis_vip_users WHERE scope = ?1",
            sql_params![target_service],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let unames_cnt: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM user_names WHERE scope = ?1",
            sql_params![target_service],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let counts_key = format!("genesis_counts:{target_service}");
    let counts_val = serde_json::json!({
        "locks": locks_cnt.max(0) as u64,
        "vips": vips_cnt.max(0) as u64,
        "usernames": unames_cnt.max(0) as u64,
    })
    .to_string();
    let _ = conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        sql_params![&counts_key, &counts_val],
    );
    Ok(whole_db_fp)
}

/// Backend-agnostic `import-genesis` entry point respecting `[storage] backend`.
pub fn import_genesis_for_config(
    cfg: &Config,
    zip_path: &Path,
    expected: Option<&str>,
) -> Result<GenesisImportReport> {
    import_genesis_for_config_service(cfg, zip_path, expected, crate::sites::DEFAULT_SITE)
}

/// Backend-agnostic `import-genesis` entry point for an explicit built-in site (`--service`).
pub fn import_genesis_for_config_service(
    cfg: &Config,
    zip_path: &Path,
    expected: Option<&str>,
    target_service: &str,
) -> Result<GenesisImportReport> {
    let canonical_service = crate::sites::lookup_site(target_service)
        .with_context(|| {
            format!(
                "unsupported --service '{}' (supported: {})",
                target_service,
                crate::sites::supported_service_names().join(", ")
            )
        })?
        .name;
    if !cfg.network.genesis_hashes.is_empty() {
        let pinned_for_site = cfg
            .network
            .genesis_hashes
            .iter()
            .find(|(raw, _)| {
                crate::sites::lookup_site(raw).map(|s| s.name) == Some(canonical_service)
            })
            .map(|(_, h)| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty() && h != "none");
        if pinned_for_site.is_none() {
            bail!(
                "network pins [network.genesis_hashes] without site '{canonical_service}'; importing arbitrary genesis for an unpinned site is forbidden"
            );
        }
    }
    match cfg.storage_backend_kind()? {
        StorageBackendKind::Sqlite => {
            import_database_zip_for_service(&cfg.node.db_path, zip_path, expected, canonical_service)
        }
        #[cfg(feature = "postgres")]
        StorageBackendKind::Postgres => crate::db::backend::run_outside_tokio(|| {
            let conn = crate::db::backend::pg::PgConn::connect(&cfg.storage.url)?;
            crate::db::backend::pg::init_postgres_schema(&conn)?;
            import_database_zip_into_conn(&conn, zip_path, expected, canonical_service)
        }),
        #[cfg(not(feature = "postgres"))]
        StorageBackendKind::Postgres => unreachable!(),
    }
}

/// Backend-agnostic per-site `verify-genesis --service <Site>` entry point.
pub fn verify_genesis_for_config_service(
    cfg: &Config,
    target_service: &str,
) -> Result<GenesisVerifyReport> {
    let canonical = crate::sites::lookup_site(target_service)
        .with_context(|| {
            format!(
                "unsupported --service '{}' (supported: {})",
                target_service,
                crate::sites::supported_service_names().join(", ")
            )
        })?
        .name;
    crate::db::backend::run_outside_tokio(|| {
        let conn = open_cli_conn(cfg)?.with_context(|| match cfg.storage_backend_kind() {
            Ok(StorageBackendKind::Postgres) => "failed to open PostgreSQL storage".to_string(),
            _ => format!("database {} does not exist yet", cfg.node.db_path.display()),
        })?;
        verify_one_site_conn(conn.as_ref(), canonical)
    })
}

/// Backend-agnostic multi-site verification over all sites actually imported in this database.
pub fn verify_all_sites_genesis_for_config(
    cfg: &Config,
) -> Result<Vec<(String, GenesisVerifyReport)>> {
    crate::db::backend::run_outside_tokio(|| {
        let conn = open_cli_conn(cfg)?.with_context(|| match cfg.storage_backend_kind() {
            Ok(StorageBackendKind::Postgres) => "failed to open PostgreSQL storage".to_string(),
            _ => format!("database {} does not exist yet", cfg.node.db_path.display()),
        })?;
        let sites = imported_genesis_services(conn.as_ref())?;
        let mut out = Vec::with_capacity(sites.len());
        for s in sites {
            out.push((s.clone(), verify_one_site_conn(conn.as_ref(), &s)?));
        }
        Ok(out)
    })
}

fn verify_one_site_conn<C: DbConn + ?Sized>(
    conn: &C,
    canonical_site: &str,
) -> Result<GenesisVerifyReport> {
    let actual = compute_site_genesis_fingerprint(conn, canonical_site)?
        .unwrap_or_else(|| "none".to_string());
    let per_site_key = format!("genesis_hash:{canonical_site}");
    let primary = read_genesis_primary_service(conn);
    let stored = conn
        .query_opt(
            "SELECT value FROM meta WHERE key = ?1",
            sql_params![&per_site_key],
            |r| r.get::<String>(0),
        )?
        .or_else(|| {
            if canonical_site == primary {
                conn.query_opt(
                    "SELECT value FROM meta WHERE key = 'genesis_hash'",
                    sql_params![],
                    |r| r.get::<String>(0),
                )
                .ok()
                .flatten()
            } else {
                None
            }
        })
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
}

/// Backend-agnostic `verify-genesis` entry point respecting `[storage] backend`.
pub fn verify_genesis_for_config(cfg: &Config) -> Result<GenesisVerifyReport> {
    crate::db::backend::run_outside_tokio(|| {
        let conn = open_cli_conn(cfg)?.with_context(|| match cfg.storage_backend_kind() {
            Ok(StorageBackendKind::Postgres) => "failed to open PostgreSQL storage".to_string(),
            _ => format!("database {} does not exist yet", cfg.node.db_path.display()),
        })?;
        let sites = imported_genesis_services(conn.as_ref())?;
        let actual = if sites.len() > 1 {
            let mut map = BTreeMap::new();
            for s in &sites {
                if let Some(fp) = compute_site_genesis_fingerprint(conn.as_ref(), s)? {
                    map.insert(s.clone(), fp);
                }
            }
            combine_site_fingerprints(&map)
        } else {
            compute_genesis_fingerprint(conn.as_ref())?.unwrap_or_else(|| "none".to_string())
        };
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

/// RAM-scaled SQLite page cache size (in KiB, negative value per SQLite `PRAGMA cache_size`)
/// used exclusively during bulk genesis import so 22M+ primary-key B-trees stay memory-resident on
/// larger hosts while constrained <=2 GiB VPSes remain well below OOM limits.
pub(crate) fn import_cache_kb() -> i64 {
    match crate::config::host_total_ram_mib() {
        Some(mb) if mb >= 6144 => -1_572_864, // 1.5 GiB
        Some(mb) if mb >= 2048 => -262_144,   // 256 MiB
        Some(_) => -32_768,                   // 32 MiB
        None => -262_144,                     // non-Linux/macOS fallback: 256 MiB
    }
}

/// Worker thread count for SQLite's built-in multi-threaded PMA external merge-sorter (`PRAGMA
/// threads`), accelerating multi-million-row `ORDER BY`, `GROUP BY`, and `CREATE INDEX` builds
/// while keeping low-RAM VPSes conservative.
pub(crate) fn sqlite_bulk_worker_threads() -> usize {
    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    if crate::config::is_low_memory_host() {
        avail.clamp(1, 2)
    } else {
        avail.clamp(1, 8)
    }
}

/// Drop secondary indexes on bulk-loaded tables so multi-million SQLite imports avoid random
/// secondary B-tree splits, then recreate them sequentially via [`init_secondary_indexes_sqlite`].
fn drop_bulk_secondary_indexes_sqlite(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "DROP INDEX IF EXISTS idx_seg_hash4;
         DROP INDEX IF EXISTS idx_seg_hash8;
         DROP INDEX IF EXISTS idx_seg_full_labels;
         DROP INDEX IF EXISTS idx_seg_prefix_cover;
         DROP INDEX IF EXISTS idx_seg_vid_cid;
         DROP INDEX IF EXISTS idx_seg_non_genesis;
         DROP INDEX IF EXISTS idx_seg_category;
         DROP INDEX IF EXISTS idx_seg_submitted;
         DROP INDEX IF EXISTS idx_seg_service_vis;
         DROP INDEX IF EXISTS idx_seg_contributor_all;
         DROP INDEX IF EXISTS idx_seg_author_all;
         DROP INDEX IF EXISTS idx_seg_contrib_fed_time;
         DROP INDEX IF EXISTS idx_seg_author_fed_time;
         DROP INDEX IF EXISTS idx_seg_video_all;
         DROP INDEX IF EXISTS idx_glc_video;
         DROP INDEX IF EXISTS idx_gvip_uid;
         DROP INDEX IF EXISTS idx_unames_uid;
         DROP INDEX IF EXISTS idx_unames_name;
         DROP INDEX IF EXISTS idx_lock_hash4;
         DROP INDEX IF EXISTS idx_gsc_subs;
         DROP INDEX IF EXISTS idx_gsc_saved;
         DROP INDEX IF EXISTS idx_gsc_skips;",
    )?;
    Ok(())
}

/// Stream-import an official SponsorBlock/BSB `database.zip` or unpacked CSV directory into the
/// SQLite genesis baseline and initialize `segments_view` directly.
///
/// For offline databases (either fresh or existing with no live concurrent writer), builds into an
/// atomic sibling staging file with `journal_mode = OFF`, deferred secondary indexes, RAM-scaled
/// page cache, and persisted `GenesisStatsBaseline` summary tables to eliminate 2x WAL disk peaks
/// and random B-tree thrashing across 20M+ rows, then switches to `WAL` and renames atomically into
/// place. If an existing database is currently held open by a live process, falls back safely to
/// transactional in-place import.
pub fn import_database_zip(
    db_path: &Path,
    zip_path: &Path,
    expected: Option<&str>,
) -> Result<GenesisImportReport> {
    import_database_zip_for_service(db_path, zip_path, expected, crate::sites::DEFAULT_SITE)
}

pub fn import_database_zip_for_service(
    db_path: &Path,
    zip_path: &Path,
    expected: Option<&str>,
    target_service: &str,
) -> Result<GenesisImportReport> {
    let canonical_service = crate::sites::lookup_site(target_service)
        .with_context(|| {
            format!(
                "unsupported genesis target service '{}' (supported: {})",
                target_service,
                crate::sites::supported_service_names().join(", ")
            )
        })?
        .name;
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let expected_norm = expected
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty());

    // Acquire exclusive `<db_path>.active.lock` before using the offline copy-and-rename fast path.
    // If a live `DbHandle` already holds the lock (e.g., an in-process server), never rename over
    // the live SQLite file; fall through cleanly to the transactional in-place WAL import below.
    if let Some(_active_lock) = try_acquire_sqlite_active_lock_opt(db_path)? {
        let is_fresh = match std::fs::metadata(db_path) {
            Ok(m) => m.len() == 0,
            Err(_) => true,
        };
        if is_fresh {
            return import_database_sqlite_staged(
                db_path,
                zip_path,
                expected_norm.as_deref(),
                canonical_service,
                false,
            );
        }
        if try_checkpoint_offline_sqlite(db_path)? {
            return import_database_sqlite_staged(
                db_path,
                zip_path,
                expected_norm.as_deref(),
                canonical_service,
                true,
            );
        }
    }

    // Existing live DB in-place fallback: safe even for re-import under a running node.
    let conn = Connection::open(db_path)
        .with_context(|| format!("failed to open db {}", db_path.display()))?;
    init_schema(&conn)?;
    let cache_kb = import_cache_kb();
    let threads = sqlite_bulk_worker_threads();
    let _ = conn.execute_batch(&format!(
        "PRAGMA cache_size = {cache_kb};
         PRAGMA threads = {threads};"
    ));

    let result = import_database_zip_into_conn(
        &conn,
        zip_path,
        expected_norm.as_deref(),
        canonical_service,
    );
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    result
}

/// Returns `Ok(true)` if `db_path` has no active external writer/readers and was cleanly
/// checkpointed to its main file, or `Ok(false)` if another connection holds it open (`SQLITE_BUSY`).
fn try_checkpoint_offline_sqlite(db_path: &Path) -> Result<bool> {
    let conn = Connection::open(db_path)
        .with_context(|| format!("failed to open db {}", db_path.display()))?;
    let _ = conn.execute_batch("PRAGMA busy_timeout = 100;");
    if conn
        .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE; ROLLBACK;")
        .is_err()
    {
        return Ok(false);
    }
    let ckpt_ok = conn
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA locking_mode = NORMAL;")
        .is_ok();
    Ok(ckpt_ok)
}

fn import_database_sqlite_staged(
    db_path: &Path,
    zip_path: &Path,
    expected: Option<&str>,
    target_service: &str,
    copy_existing: bool,
) -> Result<GenesisImportReport> {
    let mut tmp_os = OsString::from(db_path.as_os_str());
    tmp_os.push(format!(".importing.{}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);
    let mut stage_os = OsString::from(tmp_path.as_os_str());
    stage_os.push(".stage");
    let stage_path = PathBuf::from(stage_os);
    let _ = std::fs::remove_file(&tmp_path);
    let _ = std::fs::remove_file(&stage_path);
    StagingCleanupGuard::cleanup_sidecars(&tmp_path);
    StagingCleanupGuard::cleanup_sidecars(&stage_path);
    let mut guard = StagingCleanupGuard::new(tmp_path.clone());
    let mut guard_stage = StagingCleanupGuard::new(stage_path.clone());

    if copy_existing {
        std::fs::copy(db_path, &tmp_path).with_context(|| {
            format!(
                "failed to stage existing db {} -> {}",
                db_path.display(),
                tmp_path.display()
            )
        })?;
    }

    let report = {
        let conn = Connection::open(&tmp_path)
            .with_context(|| format!("failed to open staging db {}", tmp_path.display()))?;
        let cache_kb = import_cache_kb();
        let threads = sqlite_bulk_worker_threads();
        let fast_pragmas = format!(
            "PRAGMA journal_mode = OFF;
             PRAGMA synchronous = OFF;
             PRAGMA locking_mode = EXCLUSIVE;
             PRAGMA temp_store = FILE;
             PRAGMA mmap_size = 0;
             PRAGMA cache_size = {cache_kb};
             PRAGMA threads = {threads};
             PRAGMA foreign_keys = OFF;"
        );
        conn.execute_batch(&fast_pragmas)?;

        // 1. Ensure schema exists (fresh: base tables + PKs only; existing: upgrade schema if needed).
        let (already_for_site, had_cover) = if copy_existing {
            init_schema(&conn)?;
            // Re-apply fast staging pragmas since `init_schema` calls `apply_pragmas`.
            conn.execute_batch(&fast_pragmas)?;
            let cov = detect_sqlite_covering_index(&conn)?;
            let cur = if site_has_any_genesis_rows(&conn, target_service)? {
                compute_site_genesis_fingerprint(&conn, target_service)?
            } else {
                None
            };
            (cur, cov)
        } else {
            init_base_tables_sqlite(&conn)?;
            (None, false)
        };

        // Drop secondary indexes during bulk insert so 22M+ rows avoid random index page thrashing.
        drop_bulk_secondary_indexes_sqlite(&conn)?;

        // 2. Bulk stream-import all CSVs: append 22M+ random-UUID segments sequentially into an
        //    unindexed sibling staging DB (`stg.segments_stage`), then merge-sort once into
        //    `main.segments_view` in strictly ascending `(segment_id, seq)` order (zero random PK
        //    B-tree page splits even on external USB SSDs, HDDs, or low-RAM VPSes!).
        let (mut report, max_rowid_before) =
            import_tables_sqlite_staged(&conn, &stage_path, zip_path, target_service)?;
        let _ = std::fs::remove_file(&stage_path);
        StagingCleanupGuard::cleanup_sidecars(&stage_path);
        guard_stage.disarm();

        // 3. Compute & validate per-site genesis fingerprint on contiguous pages before indexing.
        //    When `target_service` had no prior rows in this DB, stream linearly along `rowid >
        //    max_rowid_before` (zero redundant 7+ GB external disk re-sort!).
        let t_fp = std::time::Instant::now();
        let fingerprint = if already_for_site.is_none() {
            compute_fresh_site_genesis_fingerprint_sqlite(&conn, target_service, max_rowid_before)?
        } else {
            compute_site_genesis_fingerprint(&conn, target_service)?
        }
        .context("the snapshot contained no usable genesis rows")?;
        info!(
            "Computed {target_service} genesis fingerprint ({fingerprint}) in {:.1}s",
            t_fp.elapsed().as_secs_f64()
        );
        if let Some(cur) = &already_for_site {
            if *cur != fingerprint {
                bail!(
                    "the database already holds different genesis data for site '{target_service}'\n  \
                     in the database:\n    {cur}\n  with {} added it would be:\n    {fingerprint}\n\
                     Two snapshots for the same site cannot be mixed. Nothing was imported.",
                    zip_path.display()
                );
            }
        }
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

        // 4. Persist per-site & aggregate genesis fingerprints and startup rematerialize marker.
        let whole_db_fp = conn.with_tx(|tx| {
            let agg = store_genesis_metadata(tx, &report.genesis_hash, target_service)?;
            tx.execute(
                "INSERT INTO meta (key, value) VALUES ('rematerialize_all_on_start', '1')
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                sql_params![],
            )?;
            Ok(agg)
        })?;

        // 5. Precompute and persist per-site + global GenesisStatsBaseline summary tables before
        //    secondary index construction so scans stay contiguous and contributor rows write fast.
        info!("Persisting GenesisStatsBaseline summary tables...");
        crate::db::stats::GenesisStatsBaseline::rebuild_and_persist(&conn, &whole_db_fp)?;

        // 6. Build all secondary indexes sequentially via sorted B-tree construction with worker
        //    threads enabled and bounded temp-file sorters.
        conn.execute_batch(&format!(
            "PRAGMA temp_store = FILE;
             PRAGMA threads = {threads};"
        ))?;
        info!(
            "Building secondary indexes sequentially for {target_service} genesis (threads={threads})..."
        );
        init_secondary_indexes_sqlite_with_progress(&conn, had_cover, true)?;

        // 7. Switch staging database cleanly into WAL mode and release exclusive lock.
        conn.execute_batch(
            "PRAGMA locking_mode = NORMAL;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA wal_checkpoint(TRUNCATE);",
        )?;
        report
    };

    // Remove empty WAL/SHM sidecars of the closed staging file and target before durable atomic rename.
    StagingCleanupGuard::cleanup_sidecars(&tmp_path);
    if copy_existing {
        StagingCleanupGuard::cleanup_sidecars(db_path);
    }
    sync_file_and_rename(&tmp_path, db_path).with_context(|| {
        format!(
            "failed to move staged genesis db {} -> {}",
            tmp_path.display(),
            db_path.display()
        )
    })?;
    guard.disarm();

    info!(
        "Genesis import finished (atomic fast path, service={}): {} segments, {} locks, {} vips, hash={}",
        target_service,
        report.segments_imported,
        report.locks_imported,
        report.vips_imported,
        report.genesis_hash
    );
    Ok(report)
}

fn import_database_zip_into_conn<C: DbConn + ?Sized>(
    conn: &C,
    zip_path: &Path,
    expected: Option<&str>,
    target_service: &str,
) -> Result<GenesisImportReport> {
    let expected = expected
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty());
    let already_there = if site_has_any_genesis_rows(conn, target_service)? {
        compute_site_genesis_fingerprint(conn, target_service)?
    } else {
        None
    };

    let (report, whole_db_fp) = conn.with_tx(|tx| {
        let mut report = import_tables(tx, zip_path, target_service)?;
        let fingerprint = compute_site_genesis_fingerprint(tx, target_service)?
            .context("the snapshot contained no usable genesis rows")?;
        if let Some(cur) = &already_there {
            if *cur != fingerprint {
                bail!(
                    "the database already holds different genesis data for site '{target_service}'\n  \
                     in the database:\n    {cur}\n  with {} added it would be:\n    {fingerprint}\n\
                     Two snapshots for the same site cannot be mixed. Nothing was imported; start from an empty \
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
        let whole_db_fp = store_genesis_metadata(tx, &report.genesis_hash, target_service)?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('rematerialize_all_on_start', '1')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            sql_params![],
        )?;
        Ok((report, whole_db_fp))
    })?;

    crate::db::stats::GenesisStatsBaseline::rebuild_and_persist(conn, &whole_db_fp)?;

    if already_there.is_some() {
        info!(
            "The database already held this genesis data for {target_service}; the file changed nothing in it (fingerprint {})",
            report.genesis_hash
        );
    } else {
        info!(
            "Genesis import finished (service={}): {} segments, {} locks, {} vips, hash={}",
            target_service,
            report.segments_imported,
            report.locks_imported,
            report.vips_imported,
            report.genesis_hash
        );
    }
    Ok(report)
}

enum GenesisInputSource {
    Zip(ZipArchive<BufReader<File>>),
    Dir(PathBuf),
}

impl GenesisInputSource {
    fn open(path: &Path) -> Result<Self> {
        if path.is_dir() {
            Ok(Self::Dir(path.to_path_buf()))
        } else {
            let file = File::open(path)
                .with_context(|| format!("failed to open genesis archive {}", path.display()))?;
            let archive = ZipArchive::new(BufReader::with_capacity(1 << 20, file))
                .with_context(|| format!("failed to read zip archive {}", path.display()))?;
            Ok(Self::Zip(archive))
        }
    }

    fn with_optional_entry<F>(&mut self, name: &str, f: F) -> Result<bool>
    where
        F: FnOnce(&mut dyn Read) -> Result<()>,
    {
        match self {
            Self::Zip(archive) => match archive.by_name(name) {
                Ok(mut entry) => {
                    f(&mut entry)?;
                    Ok(true)
                }
                Err(_) => Ok(false),
            },
            Self::Dir(dir) => {
                let p = dir.join(name);
                if !p.is_file() {
                    return Ok(false);
                }
                let file = File::open(&p)
                    .with_context(|| format!("failed to open {}", p.display()))?;
                let mut reader = BufReader::with_capacity(1 << 20, file);
                f(&mut reader)?;
                Ok(true)
            }
        }
    }
}

/// Fast SQLite staged CSV loader: imports small metadata tables directly into `main` using cached
/// native `rusqlite` statements, streams `sponsorTimes.csv` sequentially into an unindexed sibling
/// `stg.segments_stage` database (zero random PK B-tree page splits), and merge-sorts once into
/// `main.segments_view` ordered by `(+segment_id ASC, +seq ASC)` so duplicate CSV UUIDs preserve
/// exact last-row-wins semantics.
fn import_tables_sqlite_staged(
    conn: &Connection,
    stage_path: &Path,
    source_path: &Path,
    target_service: &str,
) -> Result<(GenesisImportReport, i64)> {
    let mut source = GenesisInputSource::open(source_path)?;
    let mut report = GenesisImportReport::default();

    // 1-2b. Small tables (`vipUsers.csv`, `lockCategories.csv`, `userNames.csv`) into `main`.
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let meta_res: Result<()> = (|| {
        source.with_optional_entry("vipUsers.csv", |reader| {
            let mut rdr = csv::ReaderBuilder::new().from_reader(reader);
            let headers = header_map(rdr.headers()?);
            let col_uid = headers.get("userID").copied();
            let mut stmt = conn.prepare_cached(
                "INSERT INTO genesis_vip_users (scope, legacy_user_id) VALUES (?1, ?2)
                 ON CONFLICT DO NOTHING",
            )?;
            for rec in rdr.records() {
                let rec = rec?;
                if let Some(uid) = col_uid.and_then(|i| rec.get(i)) {
                    if !uid.is_empty() {
                        stmt.execute(rusqlite::params![target_service, uid])?;
                        report.vips_imported += 1;
                    }
                }
            }
            Ok(())
        })?;

        source.with_optional_entry("lockCategories.csv", |reader| {
            let mut rdr = csv::ReaderBuilder::new().from_reader(reader);
            let headers = header_map(rdr.headers()?);
            let col_vid = headers.get("videoID").copied();
            let col_cat = headers.get("category").copied();
            let col_act = headers.get("actionType").copied();
            let col_reason = headers.get("reason").copied();
            let col_svc = headers.get("service").copied();
            let mut stmt_lock = conn.prepare_cached(
                "INSERT INTO genesis_lock_categories (scope, video_id, category, action_type, reason, service)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(scope, video_id, category, action_type, service) DO UPDATE SET
                   reason = excluded.reason",
            )?;
            let mut stmt_hash = conn.prepare_cached(
                "INSERT INTO lock_category_hashes (video_id, hash_full, hash_prefix4)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT DO NOTHING",
            )?;
            for rec in rdr.records() {
                let rec = rec?;
                let vid = col_vid.and_then(|i| rec.get(i)).unwrap_or("");
                let cat = col_cat.and_then(|i| rec.get(i)).unwrap_or("");
                if vid.is_empty() || cat.is_empty() {
                    continue;
                }
                let act = col_act.and_then(|i| rec.get(i)).unwrap_or("skip");
                let reason = col_reason.and_then(|i| rec.get(i)).unwrap_or("");
                let svc = col_svc.and_then(|i| rec.get(i)).unwrap_or("Bilibili");
                stmt_lock.execute(rusqlite::params![target_service, vid, cat, act, reason, svc])?;
                let h = video_id_sha256_hex(vid);
                stmt_hash.execute(rusqlite::params![vid, h.as_str(), &h[..4]])?;
                report.locks_imported += 1;
            }
            Ok(())
        })?;

        source.with_optional_entry("userNames.csv", |reader| {
            let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(reader);
            let headers = header_map(rdr.headers()?);
            let col_uid = headers.get("userID").copied();
            let col_uname = headers.get("userName").copied();
            let mut stmt = conn.prepare_cached(
                "INSERT INTO user_names (scope, public_user_id, user_name) VALUES (?1, ?2, ?3)
                 ON CONFLICT(scope, public_user_id) DO UPDATE SET user_name = excluded.user_name",
            )?;
            for rec in rdr.records() {
                let rec = rec?;
                let uid = col_uid.and_then(|i| rec.get(i)).unwrap_or("").trim();
                let uname = col_uname.and_then(|i| rec.get(i)).unwrap_or("").trim();
                if !uid.is_empty() && !uname.is_empty() {
                    stmt.execute(rusqlite::params![target_service, uid, uname])?;
                }
            }
            Ok(())
        })?;

        Ok(())
    })();
    if let Err(e) = meta_res {
        let _ = conn.execute_batch("ROLLBACK;");
        return Err(e);
    }
    conn.execute_batch("COMMIT;")?;

    // 3. Attach sibling unindexed stage DB for sequential `sponsorTimes.csv` append.
    let stage_path_str = stage_path.to_string_lossy().to_string();
    conn.execute("ATTACH DATABASE ?1 AS stg", [stage_path_str.as_str()])?;
    let seg_res: Result<i64> = (|| {
        conn.execute_batch(
            "PRAGMA stg.journal_mode = OFF;
             PRAGMA stg.synchronous = OFF;
             CREATE TABLE stg.segments_stage (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 segment_id TEXT NOT NULL,
                 video_id TEXT NOT NULL,
                 cid TEXT NOT NULL,
                 hash_full TEXT NOT NULL,
                 hash_prefix4 TEXT NOT NULL,
                 start_ms INTEGER NOT NULL,
                 end_ms INTEGER NOT NULL,
                 video_duration_ms INTEGER NOT NULL,
                 category TEXT NOT NULL,
                 action_type TEXT NOT NULL,
                 description TEXT NOT NULL,
                 service TEXT NOT NULL,
                 base_service TEXT NOT NULL,
                 contributor_id TEXT NOT NULL,
                 time_submitted_ms INTEGER NOT NULL,
                 base_votes INTEGER NOT NULL,
                 base_locked INTEGER NOT NULL,
                 base_hidden INTEGER NOT NULL,
                 base_shadow_hidden INTEGER NOT NULL,
                 base_views INTEGER NOT NULL,
                 eff_locked INTEGER NOT NULL,
                 eff_hidden INTEGER NOT NULL
             );",
        )?;

        let found_segments = source.with_optional_entry("sponsorTimes.csv", |reader| {
            let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(reader);
            let headers = header_map(rdr.headers()?);
            let col_uuid = headers.get("UUID").copied();
            let col_vid = headers.get("videoID").copied();
            let col_cid = headers.get("cid").copied();
            let col_start = headers.get("startTime").copied();
            let col_end = headers.get("endTime").copied();
            let col_dur = headers.get("videoDuration").copied();
            let col_cat = headers.get("category").copied();
            let col_act = headers.get("actionType").copied();
            let col_desc = headers.get("description").copied();
            let col_svc = headers.get("service").copied();
            let col_uid = headers.get("userID").copied();
            let col_ts = headers.get("timeSubmitted").copied();
            let col_votes = headers.get("votes").copied();
            let col_locked = headers.get("locked").copied();
            let col_hidden = headers.get("hidden").copied();
            let col_shadow = headers.get("shadowHidden").copied();
            let col_views = headers.get("views").copied();
            let col_hash = headers.get("hashedVideoID").copied();

            conn.execute_batch("BEGIN IMMEDIATE;")?;
            let load_res: Result<()> = (|| {
                let mut stmt = conn.prepare_cached(
                    "INSERT INTO stg.segments_stage (
                         segment_id, video_id, cid, hash_full, hash_prefix4,
                         start_ms, end_ms, video_duration_ms, category, action_type,
                         description, service, base_service, contributor_id, time_submitted_ms,
                         base_votes, base_locked, base_hidden, base_shadow_hidden, base_views,
                         eff_locked, eff_hidden
                     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)",
                )?;
                let mut rec = csv::StringRecord::new();
                while rdr.read_record(&mut rec)? {
                    let uuid = col_uuid.and_then(|i| rec.get(i)).unwrap_or("").trim();
                    let video_id = col_vid.and_then(|i| rec.get(i)).unwrap_or("").trim();
                    if uuid.is_empty() || video_id.is_empty() {
                        continue;
                    }
                    let cid = col_cid.and_then(|i| rec.get(i)).unwrap_or("").trim();
                    let start_s: f64 = col_start
                        .and_then(|i| rec.get(i))
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0.0);
                    let end_s: f64 = col_end
                        .and_then(|i| rec.get(i))
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0.0);
                    if !start_s.is_finite() || !end_s.is_finite() || start_s < 0.0 || end_s < start_s {
                        continue;
                    }
                    let start_ms = (start_s * 1000.0).round() as i64;
                    let end_ms = (end_s * 1000.0).round() as i64;
                    let dur_s: f64 = col_dur
                        .and_then(|i| rec.get(i))
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0.0);
                    let dur_ms = if dur_s.is_finite() && dur_s >= 0.0 {
                        (dur_s * 1000.0).round() as i64
                    } else {
                        0
                    };
                    let category = col_cat.and_then(|i| rec.get(i)).unwrap_or("sponsor");
                    let action_type = col_act.and_then(|i| rec.get(i)).unwrap_or("skip");
                    let description = col_desc.and_then(|i| rec.get(i)).unwrap_or("");
                    let raw_service = col_svc.and_then(|i| rec.get(i)).unwrap_or(target_service);
                    let legacy_uid = col_uid.and_then(|i| rec.get(i)).unwrap_or("");
                    let time_submitted: i64 = col_ts
                        .and_then(|i| rec.get(i))
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let votes: i64 = col_votes
                        .and_then(|i| rec.get(i))
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let locked: i64 = col_locked
                        .and_then(|i| rec.get(i))
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let hidden: i64 = col_hidden
                        .and_then(|i| rec.get(i))
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let shadow_hidden: i64 = col_shadow
                        .and_then(|i| rec.get(i))
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let views: i64 = col_views
                        .and_then(|i| rec.get(i))
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);

                    let pre_hash = col_hash
                        .and_then(|i| rec.get(i))
                        .map(|h| h.trim())
                        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
                    let owned_hash: String;
                    let hash_full: &str = match pre_hash {
                        Some(h) if h.bytes().all(|b| !b.is_ascii_uppercase()) => h,
                        Some(h) => {
                            owned_hash = h.to_ascii_lowercase();
                            owned_hash.as_str()
                        }
                        None => {
                            owned_hash = video_id_sha256_hex(video_id);
                            owned_hash.as_str()
                        }
                    };
                    let hash_prefix4 = &hash_full[..4];
                    let eff_locked = if locked != 0 { 1i64 } else { 0i64 };
                    let eff_hidden = if hidden != 0 || shadow_hidden != 0 { 1i64 } else { 0i64 };

                    stmt.execute(rusqlite::params![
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
                        target_service,
                        raw_service,
                        legacy_uid,
                        time_submitted,
                        votes,
                        locked,
                        hidden,
                        shadow_hidden,
                        views,
                        eff_locked,
                        eff_hidden,
                    ])?;

                    report.segments_imported += 1;
                    if report.segments_imported % 1_000_000 == 0 {
                        info!(
                            "  ... staged {}M genesis segments for {target_service}",
                            report.segments_imported / 1_000_000
                        );
                    }
                }
                Ok(())
            })();
            if let Err(e) = load_res {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(e);
            }
            conn.execute_batch("COMMIT;")?;
            Ok(())
        })?;
        if !found_segments {
            bail!("{} is missing sponsorTimes.csv", source_path.display());
        }

        // Merge-sort `stg.segments_stage` into `main.segments_view` in strictly ascending
        // `(segment_id, seq)` order: eliminates random PK B-tree page splits while preserving
        // last-row-wins semantics for any duplicate UUIDs in the source CSV.
        let max_rowid_before: i64 =
            conn.query_row("SELECT COALESCE(MAX(rowid), 0) FROM main.segments_view", [], |r| {
                r.get(0)
            })?;
        let t_merge = std::time::Instant::now();
        info!(
            "Merge-sorting {} staged {target_service} genesis segments into segments_view...",
            report.segments_imported
        );
        conn.execute_batch(
            "BEGIN IMMEDIATE;
             INSERT OR REPLACE INTO main.segments_view (
                 segment_id, video_id, cid, hash_full, hash_prefix4,
                 start_ms, end_ms, video_duration_ms, category, action_type,
                 description, service, author, contributor_id, origin, votes, vote_score,
                 locked, hidden, views, time_submitted_ms,
                 has_genesis_base, base_cid, base_category, base_service,
                 base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
             )
             SELECT
                 segment_id, video_id, cid, hash_full, hash_prefix4,
                 start_ms, end_ms, video_duration_ms, category, action_type,
                 description, service, '', contributor_id, 'genesis', base_votes, CAST(base_votes AS REAL),
                 eff_locked, eff_hidden, base_views, time_submitted_ms,
                 1, cid, category, base_service,
                 base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
             FROM stg.segments_stage
             ORDER BY +segment_id ASC, +seq ASC;
             COMMIT;",
        )?;
        info!(
            "Merge-sorted {} {target_service} genesis segments in {:.1}s",
            report.segments_imported,
            t_merge.elapsed().as_secs_f64()
        );
        Ok(max_rowid_before)
    })();
    let detach_res = conn.execute_batch("DETACH DATABASE stg;");
    let max_rowid_before = seg_res?;
    detach_res?;
    Ok((report, max_rowid_before))
}

/// Read the CSV files of a `database.zip` or CSV directory into the genesis tables and
/// `segments_view`, inside the caller's transaction.
fn import_tables<C: DbConn + ?Sized>(
    conn: &C,
    source_path: &Path,
    target_service: &str,
) -> Result<GenesisImportReport> {
    let mut source = GenesisInputSource::open(source_path)?;
    let mut report = GenesisImportReport::default();

    // 1. Optional vipUsers.csv
    source.with_optional_entry("vipUsers.csv", |reader| {
        let mut rdr = csv::ReaderBuilder::new().from_reader(reader);
        let headers = header_map(rdr.headers()?);
        for rec in rdr.records() {
            let rec = rec?;
            if let Some(uid) = get_col(&rec, &headers, "userID") {
                if !uid.is_empty() {
                    conn.execute(
                        "INSERT INTO genesis_vip_users (scope, legacy_user_id) VALUES (?1, ?2)
                         ON CONFLICT DO NOTHING",
                        sql_params![target_service, uid],
                    )?;
                    report.vips_imported += 1;
                }
            }
        }
        Ok(())
    })?;

    // 2. Optional lockCategories.csv
    source.with_optional_entry("lockCategories.csv", |reader| {
        let mut rdr = csv::ReaderBuilder::new().from_reader(reader);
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
                "INSERT INTO genesis_lock_categories (scope, video_id, category, action_type, reason, service)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(scope, video_id, category, action_type, service) DO UPDATE SET
                   reason = excluded.reason",
                sql_params![target_service, vid, cat, act, reason, svc],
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
        Ok(())
    })?;

    // 2b. Optional userNames.csv (contributor display names for /api/leaderboard)
    source.with_optional_entry("userNames.csv", |reader| {
        let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(reader);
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
                        flush_user_names_batch(conn, target_service, &mut batch)?;
                    }
                } else {
                    conn.execute(
                        "INSERT INTO user_names (scope, public_user_id, user_name) VALUES (?1, ?2, ?3)
                         ON CONFLICT(scope, public_user_id) DO UPDATE SET user_name = excluded.user_name",
                        sql_params![target_service, uid, uname],
                    )?;
                }
            }
        }
        if !batch.is_empty() {
            flush_user_names_batch(conn, target_service, &mut batch)?;
        }
        Ok(())
    })?;

    // 3. Required sponsorTimes.csv
    let found_segments = source.with_optional_entry("sponsorTimes.csv", |reader| {
        import_sponsor_times_stream(conn, reader, target_service, &mut report)
    })?;
    if !found_segments {
        bail!(
            "{} is missing sponsorTimes.csv",
            source_path.display()
        );
    }

    Ok(report)
}

fn flush_user_names_batch<C: DbConn + ?Sized>(
    conn: &C,
    target_service: &str,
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
    let mut sql = String::from("INSERT INTO user_names (scope, public_user_id, user_name) VALUES ");
    let mut params: Vec<SqlParam<'_>> = Vec::with_capacity(rows.len() * 3);
    for (i, (uid, uname)) in rows.iter().enumerate() {
        if i > 0 {
            sql.push(',');
        }
        let p1 = i * 3 + 1;
        let p2 = i * 3 + 2;
        let p3 = i * 3 + 3;
        sql.push_str(&format!("(?{p1},?{p2},?{p3})"));
        params.push(SqlParam::Text(target_service));
        params.push(SqlParam::Text(uid.as_str()));
        params.push(SqlParam::Text(uname.as_str()));
    }
    sql.push_str(" ON CONFLICT(scope, public_user_id) DO UPDATE SET user_name = excluded.user_name");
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
    live_service: String,
    base_service: String,
    legacy_uid: String,
    time_submitted: i64,
    votes: i64,
    locked: i64,
    hidden: i64,
    shadow_hidden: i64,
    views: i64,
    eff_locked: i64,
    eff_hidden: i64,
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

    // Single-table L2 multi-row upsert into `segments_view` (23 params/row * 300 rows = 6,900 << 65,535).
    // `service` receives the canonical target site (isolating legacy Bilibili rows labeled "YouTube"),
    // while `base_service` retains the exact CSV value so `genesis_hash` v2 remains byte-identical.
    let mut sql_view = String::from(
        "INSERT INTO segments_view (
            segment_id, video_id, cid, hash_full, hash_prefix4,
            start_ms, end_ms, video_duration_ms, category, action_type,
            description, service, author, contributor_id, origin, votes, vote_score,
            locked, hidden, views, time_submitted_ms,
            has_genesis_base, base_cid, base_category, base_service,
            base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
         ) VALUES ",
    );
    let mut params_view: Vec<SqlParam<'_>> = Vec::with_capacity(rows.len() * 23);
    for (i, r) in rows.iter().enumerate() {
        if i > 0 {
            sql_view.push(',');
        }
        let b = i * 23;
        sql_view.push_str(&format!(
            "(?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},'',?{},'genesis',?{},?{},?{},?{},?{},?{},1,?{},?{},?{},?{},?{},?{},?{},?{})",
            b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7, b + 8, b + 9, b + 10,
            b + 11, b + 12, b + 13, b + 14, b + 15, b + 16, b + 17, b + 18, b + 19,
            b + 3, b + 9, b + 23, b + 14, b + 20, b + 21, b + 22, b + 18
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
            SqlParam::Text(&r.live_service),
            SqlParam::Text(&r.legacy_uid),
            SqlParam::Int(r.votes),
            SqlParam::Float(r.votes as f64),
            SqlParam::Int(r.eff_locked),
            SqlParam::Int(r.eff_hidden),
            SqlParam::Int(r.views),
            SqlParam::Int(r.time_submitted),
            SqlParam::Int(r.locked),
            SqlParam::Int(r.hidden),
            SqlParam::Int(r.shadow_hidden),
            SqlParam::Text(&r.base_service),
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
            time_submitted_ms = excluded.time_submitted_ms,
            has_genesis_base = 1,
            base_cid = excluded.base_cid,
            base_category = excluded.base_category,
            base_service = excluded.base_service,
            base_votes = excluded.base_votes,
            base_locked = excluded.base_locked,
            base_hidden = excluded.base_hidden,
            base_shadow_hidden = excluded.base_shadow_hidden,
            base_views = excluded.base_views",
    );
    conn.execute(&sql_view, &params_view)?;
    Ok(())
}

const PG_STAGE_BATCH_ROWS: usize = 1_000;

/// Prepare a PostgreSQL transaction for high-throughput bulk genesis segment loading:
/// - Disables per-commit synchronous WAL waits for this transaction (`SET LOCAL synchronous_commit = OFF`).
/// - If `segments_view` is currently empty, preserves whether the optional covering index
///   `idx_seg_prefix_cover` was enabled and drops secondary indexes on `segments_view` so
///   multi-million-row loads rebuild them sequentially at the end.
/// - Creates an unlogged, unindexed transaction-local `TEMP TABLE bsb_pg_segments_stage` so
///   incoming batches append sequentially without WAL or random PK/secondary B-tree splits.
fn pg_begin_segments_bulk_stage<C: DbConn + ?Sized>(tx: &C) -> Result<(bool, bool)> {
    tx.execute_batch("SET LOCAL synchronous_commit = OFF;")?;
    let was_empty = tx
        .query_opt("SELECT 1 FROM segments_view LIMIT 1", sql_params![], |r| {
            r.get::<i64>(0)
        })?
        .is_none();
    let had_cover = if was_empty {
        let cov = tx
            .query_opt(
                "SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'idx_seg_prefix_cover'",
                sql_params![],
                |r| r.get::<i64>(0),
            )?
            .is_some();
        tx.execute_batch(
            "DROP INDEX IF EXISTS idx_seg_hash4;
             DROP INDEX IF EXISTS idx_seg_hash8;
             DROP INDEX IF EXISTS idx_seg_full_labels;
             DROP INDEX IF EXISTS idx_seg_prefix_cover;
             DROP INDEX IF EXISTS idx_seg_vid_cid;
             DROP INDEX IF EXISTS idx_seg_non_genesis;
             DROP INDEX IF EXISTS idx_seg_category;
             DROP INDEX IF EXISTS idx_seg_submitted;
             DROP INDEX IF EXISTS idx_seg_service_vis;
             DROP INDEX IF EXISTS idx_seg_contributor_all;
             DROP INDEX IF EXISTS idx_seg_video_all;",
        )?;
        cov
    } else {
        false
    };
    tx.execute_batch(
        "DROP TABLE IF EXISTS bsb_pg_segments_stage;
         CREATE TEMP TABLE bsb_pg_segments_stage (
             seq BIGSERIAL,
             segment_id TEXT COLLATE \"C\" NOT NULL,
             video_id TEXT COLLATE \"C\" NOT NULL,
             cid TEXT COLLATE \"C\" NOT NULL,
             hash_full TEXT COLLATE \"C\" NOT NULL,
             hash_prefix4 TEXT COLLATE \"C\" NOT NULL,
             start_ms BIGINT NOT NULL,
             end_ms BIGINT NOT NULL,
             video_duration_ms BIGINT NOT NULL,
             category TEXT COLLATE \"C\" NOT NULL,
             action_type TEXT COLLATE \"C\" NOT NULL,
             description TEXT COLLATE \"C\" NOT NULL,
             service TEXT COLLATE \"C\" NOT NULL,
             base_service TEXT COLLATE \"C\" NOT NULL,
             contributor_id TEXT COLLATE \"C\" NOT NULL,
             time_submitted_ms BIGINT NOT NULL,
             base_votes BIGINT NOT NULL,
             base_locked BIGINT NOT NULL,
             base_hidden BIGINT NOT NULL,
             base_shadow_hidden BIGINT NOT NULL,
             base_views BIGINT NOT NULL,
             eff_locked BIGINT NOT NULL,
             eff_hidden BIGINT NOT NULL
         ) ON COMMIT DROP;",
    )?;
    Ok((was_empty, had_cover))
}

fn pg_flush_segments_stage_batch<C: DbConn + ?Sized>(
    tx: &C,
    batch: &mut Vec<ParsedGenesisRow>,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let mut sql = String::with_capacity(512 + batch.len() * 96);
    sql.push_str(
        "INSERT INTO bsb_pg_segments_stage (
            segment_id, video_id, cid, hash_full, hash_prefix4,
            start_ms, end_ms, video_duration_ms, category, action_type,
            description, service, base_service, contributor_id,
            time_submitted_ms, base_votes, base_locked, base_hidden,
            base_shadow_hidden, base_views, eff_locked, eff_hidden
         ) VALUES ",
    );
    let mut params: Vec<SqlParam<'_>> = Vec::with_capacity(batch.len() * 22);
    for (i, r) in batch.iter().enumerate() {
        if i > 0 {
            sql.push(',');
        }
        let b = i * 22;
        use std::fmt::Write as _;
        let _ = write!(
            sql,
            "(?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{},?{})",
            b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7, b + 8, b + 9, b + 10, b + 11,
            b + 12, b + 13, b + 14, b + 15, b + 16, b + 17, b + 18, b + 19, b + 20, b + 21, b + 22
        );
        params.extend_from_slice(&[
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
            SqlParam::Text(&r.live_service),
            SqlParam::Text(&r.base_service),
            SqlParam::Text(&r.legacy_uid),
            SqlParam::Int(r.time_submitted),
            SqlParam::Int(r.votes),
            SqlParam::Int(r.locked),
            SqlParam::Int(r.hidden),
            SqlParam::Int(r.shadow_hidden),
            SqlParam::Int(r.views),
            SqlParam::Int(r.eff_locked),
            SqlParam::Int(r.eff_hidden),
        ]);
    }
    tx.execute(&sql, &params)?;
    batch.clear();
    Ok(())
}

/// Merge-sort `bsb_pg_segments_stage` into `segments_view` in ascending `segment_id` order
/// (preserving last-row-wins semantics for duplicate UUIDs via `DISTINCT ON (segment_id) ...
/// ORDER BY segment_id ASC, seq DESC`), drop the staging table to free temp space, and rebuild
/// any deferred secondary indexes sequentially when `was_empty` was true.
fn pg_commit_segments_bulk_stage<C: DbConn + ?Sized>(
    tx: &C,
    was_empty: bool,
    had_cover: bool,
) -> Result<()> {
    tx.execute_batch(
        "INSERT INTO segments_view (
             segment_id, video_id, cid, hash_full, hash_prefix4,
             start_ms, end_ms, video_duration_ms, category, action_type,
             description, service, author, contributor_id, origin, votes, vote_score,
             locked, hidden, views, time_submitted_ms,
             has_genesis_base, base_cid, base_category, base_service,
             base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
         )
         SELECT
             s.segment_id, s.video_id, s.cid, s.hash_full, s.hash_prefix4,
             s.start_ms, s.end_ms, s.video_duration_ms, s.category, s.action_type,
             s.description, s.service, '', s.contributor_id, 'genesis', s.base_votes,
             CAST(s.base_votes AS DOUBLE PRECISION),
             s.eff_locked, s.eff_hidden, s.base_views, s.time_submitted_ms,
             1, s.cid, s.category, s.base_service,
             s.base_votes, s.base_locked, s.base_hidden, s.base_shadow_hidden, s.base_views
         FROM (
             SELECT DISTINCT ON (segment_id)
                 segment_id, video_id, cid, hash_full, hash_prefix4,
                 start_ms, end_ms, video_duration_ms, category, action_type,
                 description, service, base_service, contributor_id,
                 time_submitted_ms, base_votes, base_locked, base_hidden,
                 base_shadow_hidden, base_views, eff_locked, eff_hidden
             FROM bsb_pg_segments_stage
             ORDER BY segment_id ASC, seq DESC
         ) s
         ORDER BY s.segment_id ASC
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
             time_submitted_ms = excluded.time_submitted_ms,
             has_genesis_base = 1,
             base_cid = excluded.base_cid,
             base_category = excluded.base_category,
             base_service = excluded.base_service,
             base_votes = excluded.base_votes,
             base_locked = excluded.base_locked,
             base_hidden = excluded.base_hidden,
             base_shadow_hidden = excluded.base_shadow_hidden,
             base_views = excluded.base_views;
         DROP TABLE IF EXISTS bsb_pg_segments_stage;",
    )?;

    if was_empty {
        if had_cover {
            tx.execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_seg_prefix_cover
                     ON segments_view(hash_prefix4, action_type, service)
                     INCLUDE (
                         video_id, segment_id, cid, hash_full, start_ms, end_ms,
                         video_duration_ms, category, description, votes, vote_score, locked
                     ) WHERE hidden = 0 AND votes > -2;",
            )?;
        } else {
            tx.execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_seg_hash4
                     ON segments_view(hash_prefix4, service, action_type) WHERE hidden = 0 AND votes > -2;
                 CREATE INDEX IF NOT EXISTS idx_seg_full_labels
                     ON segments_view(action_type, service, hash_prefix4)
                     INCLUDE (
                         video_id, cid, hash_full, category, segment_id,
                         locked, votes, video_duration_ms, hidden
                     ) WHERE action_type = 'full' AND hidden = 0 AND votes > -2;",
            )?;
        }
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_seg_vid_cid
                 ON segments_view(video_id, cid) WHERE hidden = 0 AND votes > -2;
             CREATE INDEX IF NOT EXISTS idx_seg_non_genesis
                 ON segments_view(segment_id) WHERE origin != 'genesis';
             CREATE INDEX IF NOT EXISTS idx_seg_category
                 ON segments_view(category) WHERE hidden = 0 AND votes > -2;
             CREATE INDEX IF NOT EXISTS idx_seg_submitted
                 ON segments_view(time_submitted_ms) WHERE hidden = 0 AND votes > -2;
             CREATE INDEX IF NOT EXISTS idx_seg_service_vis
                 ON segments_view(service) WHERE hidden = 0 AND votes > -2;
             CREATE INDEX IF NOT EXISTS idx_seg_contributor_all ON segments_view(contributor_id);
             CREATE INDEX IF NOT EXISTS idx_seg_author_all
                 ON segments_view(author) WHERE origin != 'genesis';
             CREATE INDEX IF NOT EXISTS idx_seg_contrib_fed_time
                 ON segments_view(contributor_id, time_submitted_ms DESC, segment_id ASC)
                 WHERE origin != 'genesis';
             CREATE INDEX IF NOT EXISTS idx_seg_author_fed_time
                 ON segments_view(author, time_submitted_ms DESC, segment_id ASC)
                 WHERE origin != 'genesis';
             CREATE INDEX IF NOT EXISTS idx_seg_video_all ON segments_view(video_id, cid);",
        )?;
    }
    Ok(())
}

fn import_sponsor_times_stream<C: DbConn + ?Sized, R: Read>(
    conn: &C,
    reader: R,
    target_service: &str,
    report: &mut GenesisImportReport,
) -> Result<()> {
    const INS_VIEW_SQL: &str = "INSERT INTO segments_view (
            segment_id, video_id, cid, hash_full, hash_prefix4,
            start_ms, end_ms, video_duration_ms, category, action_type,
            description, service, author, contributor_id, origin, votes, vote_score,
            locked, hidden, views, time_submitted_ms,
            has_genesis_base, base_cid, base_category, base_service,
            base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,'',?13,'genesis',?14,?15,?16,?17,?18,?19,1,?3,?9,?23,?14,?20,?21,?22,?18)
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
            time_submitted_ms = excluded.time_submitted_ms,
            has_genesis_base = 1,
            base_cid = excluded.base_cid,
            base_category = excluded.base_category,
            base_service = excluded.base_service,
            base_votes = excluded.base_votes,
            base_locked = excluded.base_locked,
            base_hidden = excluded.base_hidden,
            base_shadow_hidden = excluded.base_shadow_hidden,
            base_views = excluded.base_views";

    let is_pg = conn.dialect() == SqlDialect::Postgres;
    let pg_stage_state = if is_pg {
        Some(pg_begin_segments_bulk_stage(conn)?)
    } else {
        None
    };
    let mut pg_batch: Vec<ParsedGenesisRow> = if is_pg {
        Vec::with_capacity(PG_STAGE_BATCH_ROWS)
    } else {
        Vec::new()
    };

    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(reader);
    let headers = header_map(rdr.headers()?);
    let col_uuid = headers.get("UUID").copied();
    let col_vid = headers.get("videoID").copied();
    let col_cid = headers.get("cid").copied();
    let col_start = headers.get("startTime").copied();
    let col_end = headers.get("endTime").copied();
    let col_dur = headers.get("videoDuration").copied();
    let col_cat = headers.get("category").copied();
    let col_act = headers.get("actionType").copied();
    let col_desc = headers.get("description").copied();
    let col_svc = headers.get("service").copied();
    let col_uid = headers.get("userID").copied();
    let col_ts = headers.get("timeSubmitted").copied();
    let col_votes = headers.get("votes").copied();
    let col_locked = headers.get("locked").copied();
    let col_hidden = headers.get("hidden").copied();
    let col_shidden = headers.get("shadowHidden").copied();
    let col_views = headers.get("views").copied();
    let col_hash = headers.get("hashedVideoID").copied();

    let mut rec = csv::StringRecord::new();
    while rdr.read_record(&mut rec)? {
        let uuid = col_uuid.and_then(|i| rec.get(i)).unwrap_or("").trim();
        let video_id = col_vid.and_then(|i| rec.get(i)).unwrap_or("").trim();
        if uuid.is_empty() || video_id.is_empty() {
            continue;
        }
        let cid = col_cid.and_then(|i| rec.get(i)).unwrap_or("").trim();
        let start_s: f64 = col_start
            .and_then(|i| rec.get(i))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0.0);
        let end_s: f64 = col_end
            .and_then(|i| rec.get(i))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0.0);
        if !start_s.is_finite() || !end_s.is_finite() || start_s < 0.0 || end_s < start_s {
            continue;
        }
        let start_ms = (start_s * 1000.0).round() as i64;
        let end_ms = (end_s * 1000.0).round() as i64;
        let dur_s: f64 = col_dur
            .and_then(|i| rec.get(i))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0.0);
        let dur_ms = if dur_s.is_finite() && dur_s >= 0.0 {
            (dur_s * 1000.0).round() as i64
        } else {
            0
        };

        let category = col_cat.and_then(|i| rec.get(i)).unwrap_or("sponsor");
        let action_type = col_act.and_then(|i| rec.get(i)).unwrap_or("skip");
        let description = col_desc.and_then(|i| rec.get(i)).unwrap_or("");
        let raw_service = col_svc.and_then(|i| rec.get(i)).unwrap_or(target_service);
        let legacy_uid = col_uid.and_then(|i| rec.get(i)).unwrap_or("");
        let time_submitted: i64 = col_ts
            .and_then(|i| rec.get(i))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let votes: i64 = col_votes
            .and_then(|i| rec.get(i))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let locked: i64 = col_locked
            .and_then(|i| rec.get(i))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let hidden: i64 = col_hidden
            .and_then(|i| rec.get(i))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let shadow_hidden: i64 = col_shidden
            .and_then(|i| rec.get(i))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let views: i64 = col_views
            .and_then(|i| rec.get(i))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let hash_full = col_hash
            .and_then(|i| rec.get(i))
            .map(|h| h.trim())
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(|h| h.to_ascii_lowercase())
            .unwrap_or_else(|| video_id_sha256_hex(video_id));
        let hash_prefix4 = hash_full[..4].to_string();

        let eff_locked = if locked != 0 { 1 } else { 0 };
        let eff_hidden = if hidden != 0 || shadow_hidden != 0 {
            1
        } else {
            0
        };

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
                live_service: target_service.to_string(),
                base_service: raw_service.to_string(),
                legacy_uid: legacy_uid.to_string(),
                time_submitted,
                votes,
                locked,
                hidden,
                shadow_hidden,
                views,
                eff_locked,
                eff_hidden,
            });
            if pg_batch.len() >= PG_STAGE_BATCH_ROWS {
                pg_flush_segments_stage_batch(conn, &mut pg_batch)?;
            }
        } else {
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
                    target_service,
                    legacy_uid,
                    votes,
                    votes as f64,
                    eff_locked,
                    eff_hidden,
                    views,
                    time_submitted,
                    locked,
                    hidden,
                    shadow_hidden,
                    raw_service,
                ],
            )?;
        }

        report.segments_imported += 1;
        if report.segments_imported % 1_000_000 == 0 {
            info!(
                "  ... {} {}M genesis segments for {target_service}",
                if is_pg { "staged" } else { "imported" },
                report.segments_imported / 1_000_000
            );
        }
    }

    if !pg_batch.is_empty() {
        pg_flush_segments_stage_batch(conn, &mut pg_batch)?;
    }
    if let Some((was_empty, had_cover)) = pg_stage_state {
        info!(
            "Merge-sorting {} staged {target_service} genesis segments into PostgreSQL segments_view...",
            report.segments_imported
        );
        pg_commit_segments_bulk_stage(conn, was_empty, had_cover)?;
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

// ===========================================================================
// Exclusive SQLite Active Lock & Durable Atomic Rename Helpers
// ===========================================================================

pub fn sqlite_active_lock_path(db_path: &Path) -> PathBuf {
    let mut os = OsString::from(db_path.as_os_str());
    os.push(".active.lock");
    PathBuf::from(os)
}

fn try_acquire_sqlite_active_lock_opt(db_path: &Path) -> Result<Option<std::fs::File>> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let lock_path = sqlite_active_lock_path(db_path);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("failed to open SQLite active lock {}", lock_path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(anyhow::Error::new(e).context(format!(
            "failed to acquire SQLite active lock {}",
            lock_path.display()
        ))),
    }
}

/// Acquire the exclusive advisory lock `<db_path>.active.lock` guarding a SQLite database against
/// concurrent offline file replacement (`bootstrap-genesis` / `import-genesis`) while `serve` runs.
pub fn acquire_sqlite_active_lock(db_path: &Path) -> Result<std::fs::File> {
    match try_acquire_sqlite_active_lock_opt(db_path)? {
        Some(f) => Ok(f),
        None => bail!(
            "database {} is currently in use by another bsb-mesh process (stop `bsb-mesh serve` before running offline genesis import/bootstrap)",
            db_path.display()
        ),
    }
}

/// `fsync` a newly staged database file before atomically renaming it into place, then `fsync`
/// its parent directory so power loss cannot leave a torn rename or corrupt file header.
fn sync_file_and_rename(src: &Path, dst: &Path) -> Result<()> {
    let f = std::fs::File::open(src)
        .with_context(|| format!("failed opening staged file {} for fsync", src.display()))?;
    f.sync_all()
        .with_context(|| format!("failed fsyncing staged file {}", src.display()))?;
    drop(f);
    std::fs::rename(src, dst)?;
    #[cfg(unix)]
    if let Some(parent) = dst.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

// ===========================================================================
// Zero-Touch P2P Genesis Bootstrap (`/fed/v1/genesis/manifest` & `/chunk`)
// ===========================================================================

const GENESIS_CHUNK_MAGIC: &[u8; 8] = b"BSBGEN01";
const MAX_WIRE_STRING_BYTES: usize = 65_536;
const MAX_GENESIS_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_GENESIS_COMPRESSED_CHUNK_BYTES: usize = 32 * 1024 * 1024;
const MAX_GENESIS_DECOMPRESSED_CHUNK_BYTES: u64 = 128 * 1024 * 1024;
const SQLITE_SEGMENT_SCAN_STEP: i64 = 50_000;
const SQLITE_SEGMENT_MAX_SCAN_PER_CHUNK: usize = 2_000_000;
pub const DEFAULT_BOOTSTRAP_CHUNK_LIMIT: usize = 100_000;

async fn read_response_bytes_bounded(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            bail!("genesis HTTP response exceeds safety limit ({cl} > {max_bytes} bytes)");
        }
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            bail!("genesis HTTP response body exceeded {max_bytes} byte safety limit");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiteGenesisFootprint {
    pub genesis_segments: u64,
    pub genesis_locks: u64,
    pub genesis_vips: u64,
    pub genesis_usernames: u64,
    #[serde(default)]
    pub federated_events: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedGenesisManifestResponse {
    pub protocol: String,
    pub network_id: String,
    pub genesis_hash: String,
    pub site_hashes: BTreeMap<String, String>,
    #[serde(default)]
    pub site_footprints: BTreeMap<String, SiteGenesisFootprint>,
    #[serde(default)]
    pub global_events: u64,
}

/// Inspect an existing SQLite DB (if present) without creating or blocking it:
/// returns `(existing_db_and_wal_bytes, already_imported_genesis_sites)`.
pub fn inspect_local_sqlite_state(db_path: &Path) -> (u64, BTreeSet<String>) {
    let mut bytes = std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    let mut wal_os = OsString::from(db_path.as_os_str());
    wal_os.push("-wal");
    bytes = bytes.saturating_add(std::fs::metadata(&wal_os).map(|m| m.len()).unwrap_or(0));

    let mut imported = BTreeSet::new();
    if db_path.exists() && bytes > 0 {
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if let Ok(conn) = Connection::open_with_flags(db_path, flags) {
            let _ = conn.busy_timeout(Duration::from_millis(300));
            if let Ok(list) = imported_genesis_services(&conn) {
                for svc in list {
                    imported.insert(svc);
                }
            }
        }
    }
    (bytes, imported)
}

/// Check if an offline/startup genesis import or P2P bootstrap is currently active for `db_path`,
/// returning `(active_lock_or_staging_present, staging_bytes_written)`.
pub fn inspect_bootstrap_staging_progress(db_path: &Path) -> (bool, u64) {
    let mut lock_os = OsString::from(db_path.as_os_str());
    lock_os.push(".active.lock");
    let lock_exists = Path::new(&lock_os).exists();

    let mut staging_bytes = 0u64;
    let mut has_staging_file = false;
    if let (Some(parent), Some(fname)) = (
        db_path.parent().filter(|p| !p.as_os_str().is_empty()),
        db_path.file_name().and_then(|s| s.to_str()),
    ) {
        let prefix = format!("{fname}.importing.");
        if let Ok(rd) = std::fs::read_dir(parent) {
            for entry in rd.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name.starts_with(&prefix) {
                        has_staging_file = true;
                        if let Ok(meta) = entry.metadata() {
                            staging_bytes = staging_bytes.saturating_add(meta.len());
                        }
                    }
                }
            }
        }
    }
    (lock_exists && has_staging_file, staging_bytes)
}

fn write_u32<W: Write>(w: &mut W, v: u32) -> Result<()> {
    w.write_all(&v.to_le_bytes())?;
    Ok(())
}

fn write_i64<W: Write>(w: &mut W, v: i64) -> Result<()> {
    w.write_all(&v.to_le_bytes())?;
    Ok(())
}

fn write_str<W: Write>(w: &mut W, s: &str) -> Result<()> {
    let bytes = s.as_bytes();
    write_u32(w, u32::try_from(bytes.len()).context("genesis wire string too long")?)?;
    w.write_all(bytes)?;
    Ok(())
}

fn read_u8<R: Read>(r: &mut R) -> Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_u32<R: Read>(r: &mut R) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_i64<R: Read>(r: &mut R) -> Result<i64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(i64::from_le_bytes(b))
}

fn read_str<R: Read>(r: &mut R) -> Result<String> {
    let len = read_u32(r)? as usize;
    if len > MAX_WIRE_STRING_BYTES {
        bail!("genesis wire string exceeds safety cap ({len} bytes)");
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    String::from_utf8(buf).context("invalid UTF-8 in genesis wire chunk")
}

/// Build the peer-advertised genesis manifest (`GET /fed/v1/genesis/manifest`) in O(1).
pub fn build_genesis_manifest<C: DbConn + ?Sized>(
    conn: &C,
    network_id: &str,
    whole_db_genesis_hash: &str,
    primary_service: &str,
    enabled_services: &BTreeSet<String>,
) -> Result<FedGenesisManifestResponse> {
    let mut site_hashes = BTreeMap::new();
    let mut site_footprints = BTreeMap::new();
    for svc in imported_genesis_services(conn)? {
        if !enabled_services.contains(&svc) {
            continue;
        }
        let per_site_key = format!("genesis_hash:{svc}");
        let stored: Option<String> = conn.query_opt(
            "SELECT value FROM meta WHERE key = ?1",
            sql_params![&per_site_key],
            |r| r.get(0),
        )?;
        let fp = match stored {
            Some(v) if !v.is_empty() && v != "none" => v,
            _ if whole_db_genesis_hash != "none" && svc == primary_service => {
                whole_db_genesis_hash.to_string()
            }
            _ => continue,
        };
        let genesis_segments: u64 = conn
            .query_opt(
                "SELECT all_segments FROM genesis_stats_scalars WHERE scope = ?1",
                sql_params![&svc],
                |r| r.get::<i64>(0),
            )
            .ok()
            .flatten()
            .map(|n| n.max(0) as u64)
            .unwrap_or_else(|| {
                conn.query_row(
                    "SELECT COUNT(*) FROM segments_view WHERE has_genesis_base = 1 AND service = ?1",
                    sql_params![&svc],
                    |r| r.get::<i64>(0),
                )
                .unwrap_or(0)
                .max(0) as u64
            });
        let counts_key = format!("genesis_counts:{svc}");
        let cached_counts: Option<(u64, u64, u64)> = conn
            .query_opt(
                "SELECT value FROM meta WHERE key = ?1",
                sql_params![&counts_key],
                |r| r.get::<String>(0),
            )
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .map(|v| {
                (
                    v["locks"].as_u64().unwrap_or(0),
                    v["vips"].as_u64().unwrap_or(0),
                    v["usernames"].as_u64().unwrap_or(0),
                )
            });
        let (genesis_locks, genesis_vips, genesis_usernames) = match cached_counts {
            Some(triple) => triple,
            None => {
                let l = conn
                    .query_row(
                        "SELECT COUNT(*) FROM genesis_lock_categories WHERE scope = ?1",
                        sql_params![&svc],
                        |r| r.get::<i64>(0),
                    )
                    .unwrap_or(0)
                    .max(0) as u64;
                let v = conn
                    .query_row(
                        "SELECT COUNT(*) FROM genesis_vip_users WHERE scope = ?1",
                        sql_params![&svc],
                        |r| r.get::<i64>(0),
                    )
                    .unwrap_or(0)
                    .max(0) as u64;
                let u = conn
                    .query_row(
                        "SELECT COUNT(*) FROM user_names WHERE scope = ?1",
                        sql_params![&svc],
                        |r| r.get::<i64>(0),
                    )
                    .unwrap_or(0)
                    .max(0) as u64;
                (l, v, u)
            }
        };
        site_hashes.insert(svc.clone(), fp);
        site_footprints.insert(
            svc,
            SiteGenesisFootprint {
                genesis_segments,
                genesis_locks,
                genesis_vips,
                genesis_usernames,
                federated_events: 0,
            },
        );
    }
    Ok(FedGenesisManifestResponse {
        protocol: "bsb-mesh/v1".to_string(),
        network_id: network_id.to_string(),
        genesis_hash: whole_db_genesis_hash.to_string(),
        site_hashes,
        site_footprints,
        global_events: 0,
    })
}

/// Export one compressed binary cursor chunk (`BSBGEN01`, gzipped) of immutable genesis data for
/// `canonical_site` and `table` (`vips`, `locks`, `usernames`, `segments`).
pub fn export_genesis_chunk_compressed<C: DbConn + ?Sized>(
    conn: &C,
    canonical_site: &str,
    table: &str,
    cursor: &str,
    limit: usize,
) -> Result<Vec<u8>> {
    let limit = limit.clamp(1, DEFAULT_BOOTSTRAP_CHUNK_LIMIT);
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(GENESIS_CHUNK_MAGIC)?;

    match table {
        "vips" => {
            let fetch_limit = (limit + 1) as i64;
            let mut rows: Vec<String> = Vec::with_capacity(limit.min(4096));
            conn.query_each(
                "SELECT legacy_user_id FROM genesis_vip_users
                 WHERE scope = ?1 AND legacy_user_id > ?2
                 ORDER BY legacy_user_id ASC
                 LIMIT ?3",
                sql_params![canonical_site, cursor, fetch_limit],
                |r| {
                    rows.push(r.get(0)?);
                    Ok(())
                },
            )?;
            let has_more = rows.len() > limit;
            if has_more {
                rows.truncate(limit);
            }
            let next_cursor = rows.last().cloned().unwrap_or_default();
            enc.write_all(&[if has_more { 1 } else { 0 }])?;
            write_u32(&mut enc, rows.len() as u32)?;
            write_str(&mut enc, &next_cursor)?;
            for uid in &rows {
                write_str(&mut enc, uid)?;
            }
        }
        "locks" => {
            let fetch_limit = (limit + 1) as i64;
            let mut rows: Vec<(String, String, String, String, String)> =
                Vec::with_capacity(limit.min(8192));
            if cursor.is_empty() {
                conn.query_each(
                    "SELECT video_id, category, action_type, reason, service
                     FROM genesis_lock_categories
                     WHERE scope = ?1
                     ORDER BY video_id ASC, category ASC, action_type ASC, service ASC
                     LIMIT ?2",
                    sql_params![canonical_site, fetch_limit],
                    |r| {
                        rows.push((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?));
                        Ok(())
                    },
                )?;
            } else {
                let (cv, cc, ca, cs): (String, String, String, String) =
                    serde_json::from_str(cursor).context("invalid locks cursor JSON")?;
                conn.query_each(
                    "SELECT video_id, category, action_type, reason, service
                     FROM genesis_lock_categories
                     WHERE scope = ?1
                       AND (video_id, category, action_type, service) > (?2, ?3, ?4, ?5)
                     ORDER BY video_id ASC, category ASC, action_type ASC, service ASC
                     LIMIT ?6",
                    sql_params![canonical_site, cv, cc, ca, cs, fetch_limit],
                    |r| {
                        rows.push((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?));
                        Ok(())
                    },
                )?;
            }
            let has_more = rows.len() > limit;
            if has_more {
                rows.truncate(limit);
            }
            let next_cursor = rows
                .last()
                .map(|(v, c, a, _, s)| serde_json::to_string(&(v, c, a, s)).unwrap_or_default())
                .unwrap_or_default();
            enc.write_all(&[if has_more { 1 } else { 0 }])?;
            write_u32(&mut enc, rows.len() as u32)?;
            write_str(&mut enc, &next_cursor)?;
            for (v, c, a, rsn, s) in &rows {
                write_str(&mut enc, v)?;
                write_str(&mut enc, c)?;
                write_str(&mut enc, a)?;
                write_str(&mut enc, rsn)?;
                write_str(&mut enc, s)?;
            }
        }
        "usernames" => {
            let fetch_limit = (limit + 1) as i64;
            let mut rows: Vec<(String, String)> = Vec::with_capacity(limit.min(8192));
            conn.query_each(
                "SELECT public_user_id, user_name FROM user_names
                 WHERE scope = ?1 AND public_user_id > ?2
                 ORDER BY public_user_id ASC
                 LIMIT ?3",
                sql_params![canonical_site, cursor, fetch_limit],
                |r| {
                    rows.push((r.get(0)?, r.get(1)?));
                    Ok(())
                },
            )?;
            let has_more = rows.len() > limit;
            if has_more {
                rows.truncate(limit);
            }
            let next_cursor = rows.last().map(|(u, _)| u.clone()).unwrap_or_default();
            enc.write_all(&[if has_more { 1 } else { 0 }])?;
            write_u32(&mut enc, rows.len() as u32)?;
            write_str(&mut enc, &next_cursor)?;
            for (uid, uname) in &rows {
                write_str(&mut enc, uid)?;
                write_str(&mut enc, uname)?;
            }
        }
        "segments" => {
            #[allow(clippy::type_complexity)]
            struct ExportSeg {
                segment_id: String,
                video_id: String,
                base_cid: String,
                custom_hash_full: String,
                start_ms: i64,
                end_ms: i64,
                dur_ms: i64,
                base_category: String,
                action_type: String,
                description: String,
                base_service: String,
                contributor_id: String,
                time_submitted_ms: i64,
                base_votes: i64,
                base_locked: i64,
                base_hidden: i64,
                base_shadow_hidden: i64,
                base_views: i64,
            }

            let mut rows: Vec<ExportSeg> = Vec::with_capacity(limit.min(16_384));
            let (has_more, next_cursor) = if conn.dialect() == SqlDialect::Sqlite {
                // Walk SQLite's clustered `rowid` B-tree sequentially (100% contiguous page reads,
                // ~180x faster than non-clustered `ORDER BY segment_id`, and fast even on 119 IOPS HDD).
                let mut cur_rowid: i64 = cursor
                    .strip_prefix("r:")
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0);
                let mut total_scanned = 0usize;
                let mut hit_eof = false;
                let mut filled = false;

                while !filled && !hit_eof && total_scanned < SQLITE_SEGMENT_MAX_SCAN_PER_CHUNK {
                    let mut batch_count = 0usize;
                    let mut last_seen_rowid = cur_rowid;
                    let step = if limit < 10_000 {
                        (limit as i64 * 4).clamp(1, SQLITE_SEGMENT_SCAN_STEP)
                    } else {
                        SQLITE_SEGMENT_SCAN_STEP
                    };
                    conn.query_each(
                        "SELECT rowid, has_genesis_base, service,
                                segment_id, video_id, base_cid, hash_full,
                                start_ms, end_ms, video_duration_ms,
                                base_category, action_type, description, base_service,
                                contributor_id, time_submitted_ms,
                                base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
                         FROM segments_view
                         WHERE rowid > ?1
                         ORDER BY rowid ASC
                         LIMIT ?2",
                        sql_params![cur_rowid, step],
                        |r| {
                            batch_count += 1;
                            if filled {
                                return Ok(());
                            }
                            let rid: i64 = r.get(0)?;
                            last_seen_rowid = rid;
                            total_scanned += 1;
                            let has_gen: i64 = r.get(1)?;
                            if has_gen != 1 {
                                return Ok(());
                            }
                            let svc: String = r.get(2)?;
                            if svc != canonical_site {
                                return Ok(());
                            }
                            let video_id: String = r.get(4)?;
                            let hash_full: String = r.get(6)?;
                            let custom_hash_full = if hash_full == video_id_sha256_hex(&video_id) {
                                String::new()
                            } else {
                                hash_full
                            };
                            rows.push(ExportSeg {
                                segment_id: r.get(3)?,
                                video_id,
                                base_cid: r.get(5)?,
                                custom_hash_full,
                                start_ms: r.get(7)?,
                                end_ms: r.get(8)?,
                                dur_ms: r.get(9)?,
                                base_category: r.get(10)?,
                                action_type: r.get(11)?,
                                description: r.get(12)?,
                                base_service: r.get(13)?,
                                contributor_id: r.get(14)?,
                                time_submitted_ms: r.get(15)?,
                                base_votes: r.get(16)?,
                                base_locked: r.get(17)?,
                                base_hidden: r.get(18)?,
                                base_shadow_hidden: r.get(19)?,
                                base_views: r.get(20)?,
                            });
                            if rows.len() >= limit {
                                filled = true;
                            }
                            Ok(())
                        },
                    )?;
                    cur_rowid = last_seen_rowid;
                    if (batch_count as i64) < step && !filled {
                        hit_eof = true;
                    }
                }
                (!hit_eof, format!("r:{cur_rowid}"))
            } else {
                let fetch_limit = (limit + 1) as i64;
                conn.query_each(
                    "SELECT segment_id, video_id, base_cid, hash_full,
                            start_ms, end_ms, video_duration_ms,
                            base_category, action_type, description, base_service,
                            contributor_id, time_submitted_ms,
                            base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
                     FROM segments_view
                     WHERE segment_id > ?1 AND has_genesis_base = 1 AND service = ?2
                     ORDER BY segment_id ASC
                     LIMIT ?3",
                    sql_params![cursor, canonical_site, fetch_limit],
                    |r| {
                        let video_id: String = r.get(1)?;
                        let hash_full: String = r.get(3)?;
                        let custom_hash_full = if hash_full == video_id_sha256_hex(&video_id) {
                            String::new()
                        } else {
                            hash_full
                        };
                        rows.push(ExportSeg {
                            segment_id: r.get(0)?,
                            video_id,
                            base_cid: r.get(2)?,
                            custom_hash_full,
                            start_ms: r.get(4)?,
                            end_ms: r.get(5)?,
                            dur_ms: r.get(6)?,
                            base_category: r.get(7)?,
                            action_type: r.get(8)?,
                            description: r.get(9)?,
                            base_service: r.get(10)?,
                            contributor_id: r.get(11)?,
                            time_submitted_ms: r.get(12)?,
                            base_votes: r.get(13)?,
                            base_locked: r.get(14)?,
                            base_hidden: r.get(15)?,
                            base_shadow_hidden: r.get(16)?,
                            base_views: r.get(17)?,
                        });
                        Ok(())
                    },
                )?;
                let has_more = rows.len() > limit;
                if has_more {
                    rows.truncate(limit);
                }
                let next_c = rows
                    .last()
                    .map(|s| s.segment_id.clone())
                    .unwrap_or_default();
                (has_more, next_c)
            };

            enc.write_all(&[if has_more { 1 } else { 0 }])?;
            write_u32(&mut enc, rows.len() as u32)?;
            write_str(&mut enc, &next_cursor)?;
            for s in &rows {
                write_str(&mut enc, &s.segment_id)?;
                write_str(&mut enc, &s.video_id)?;
                write_str(&mut enc, &s.base_cid)?;
                write_str(&mut enc, &s.custom_hash_full)?;
                write_i64(&mut enc, s.start_ms)?;
                write_i64(&mut enc, s.end_ms)?;
                write_i64(&mut enc, s.dur_ms)?;
                write_str(&mut enc, &s.base_category)?;
                write_str(&mut enc, &s.action_type)?;
                write_str(&mut enc, &s.description)?;
                write_str(&mut enc, &s.base_service)?;
                write_str(&mut enc, &s.contributor_id)?;
                write_i64(&mut enc, s.time_submitted_ms)?;
                write_i64(&mut enc, s.base_votes)?;
                write_i64(&mut enc, s.base_locked)?;
                write_i64(&mut enc, s.base_hidden)?;
                write_i64(&mut enc, s.base_shadow_hidden)?;
                write_i64(&mut enc, s.base_views)?;
            }
        }
        other => bail!("unsupported genesis export table '{other}'"),
    }

    Ok(enc.finish()?)
}

/// Identify required pinned genesis sites that are currently completely absent (`"none"`) from `conn`.
/// Never marks mismatched existing genesis data for overwrite (existing mismatch errors still apply).
pub(crate) fn required_missing_genesis_sites<C: DbConn + ?Sized>(
    cfg: &Config,
    conn: &C,
    node_pubkey: &str,
    configured_services: &BTreeSet<String>,
) -> Result<Vec<(String, String)>> {
    let mut missing = Vec::new();
    let stored_whole = load_or_refresh_genesis_fingerprint(conn)?;
    let primary = read_genesis_primary_service(conn);

    if !cfg.network.genesis_hashes.is_empty() {
        // Normalize pinned map keys and check if this node is a founding seed anchor.
        let mut pinned_map: BTreeMap<String, String> = BTreeMap::new();
        for (raw_site, raw_hash) in &cfg.network.genesis_hashes {
            if let Some(site) = crate::sites::lookup_site(raw_site) {
                let h = raw_hash.trim().to_ascii_lowercase();
                if h.len() == 64 {
                    pinned_map.insert(site.name.to_string(), h);
                }
            }
        }
        let is_seed = cfg
            .network
            .seed_keys
            .iter()
            .any(|k| k.trim().eq_ignore_ascii_case(node_pubkey));
        let is_promoted_anchor = if !node_pubkey.is_empty() {
            let chain_path = crate::council::ChainStore::path_for(&cfg.node.db_path);
            let from_file = crate::council::ChainStore::read_file(&chain_path)
                .ok()
                .flatten();
            let from_meta = if from_file.is_none() {
                conn.query_opt(
                    "SELECT value FROM meta WHERE key = ?1",
                    sql_params![crate::db::META_COUNCIL_CHAIN_JSON],
                    |r| r.get::<String>(0),
                )
                .ok()
                .flatten()
                .and_then(|raw| serde_json::from_str::<crate::council::ChainState>(&raw).ok())
            } else {
                None
            };
            from_file.or(from_meta).is_some_and(|ch| {
                ch.applied_list().iter().any(|k| k.eq_ignore_ascii_case(node_pubkey))
                    || ch.tip_list().iter().any(|k| k.eq_ignore_ascii_case(node_pubkey))
            })
        } else {
            false
        };
        let mut required: BTreeSet<String> = configured_services.clone();
        if is_seed || is_promoted_anchor {
            for k in pinned_map.keys() {
                required.insert(k.clone());
            }
        }
        for svc in required {
            let Some(expected) = pinned_map.get(&svc) else {
                continue;
            };
            let per_site_key = format!("genesis_hash:{svc}");
            let stored_site: Option<String> = conn.query_opt(
                "SELECT value FROM meta WHERE key = ?1",
                sql_params![&per_site_key],
                |r| r.get(0),
            )?;
            let effective_actual = match stored_site {
                Some(v) if !v.is_empty() => v,
                _ if stored_whole != "none" && primary == svc => stored_whole.clone(),
                _ => "none".to_string(),
            };
            if effective_actual == "none" {
                missing.push((svc, expected.clone()));
            }
        }
    } else {
        let pinned = cfg.network.genesis_hash.trim().to_ascii_lowercase();
        if pinned.len() == 64 && stored_whole == "none" {
            missing.push((crate::sites::DEFAULT_SITE.to_string(), pinned));
        }
    }
    Ok(missing)
}

#[allow(clippy::type_complexity)]
async fn discover_genesis_peers(
    client: &reqwest::Client,
    cfg: &Config,
    missing_sites: &[(String, String)],
) -> Result<(
    BTreeMap<String, Vec<String>>,
    BTreeMap<String, SiteGenesisFootprint>,
    u64,
)> {
    let mut normalized_peers = Vec::new();
    let self_url = crate::state::normalize_peer_url(&cfg.node.public_url).unwrap_or_default();
    for raw in &cfg.federation.pinned_peers {
        let Some(u) = crate::state::normalize_peer_url(raw) else {
            continue;
        };
        if u == self_url {
            continue;
        }
        if !crate::state::is_allowed_peer_url(&u, cfg.federation.reject_private_peers) {
            warn!("P2P genesis bootstrap skipping disallowed peer URL {u}");
            continue;
        }
        if !normalized_peers.contains(&u) {
            normalized_peers.push(u);
        }
    }
    if normalized_peers.is_empty() {
        bail!("no eligible [federation] pinned_peers available for automatic P2P genesis bootstrap");
    }

    // Compute expected network_id when single-site or multi-site hashes are pinned.
    let expected_net_id = if cfg.federation.require_same_network {
        let probe_genesis = if !cfg.network.genesis_hash.trim().is_empty() {
            cfg.network.genesis_hash.trim().to_ascii_lowercase()
        } else {
            "none".to_string()
        };
        crate::network::NetworkParams::resolve(&cfg.network, &probe_genesis)
            .ok()
            .map(|p| p.network_id)
    } else {
        None
    };

    let mut per_site_peers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut discovered_footprints: BTreeMap<String, SiteGenesisFootprint> = BTreeMap::new();
    let mut max_global_events: u64 = 0;
    for (svc, _) in missing_sites {
        per_site_peers.insert(svc.clone(), Vec::new());
    }

    for peer in &normalized_peers {
        let url = format!("{peer}/fed/v1/genesis/manifest");
        let resp = match client.get(&url).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                warn!("P2P genesis manifest {url} returned HTTP {}", r.status());
                continue;
            }
            Err(e) => {
                warn!("P2P genesis manifest {url} failed: {e}");
                continue;
            }
        };
        let manifest_bytes = match read_response_bytes_bounded(resp, MAX_GENESIS_MANIFEST_BYTES).await {
            Ok(b) => b,
            Err(e) => {
                warn!("P2P genesis manifest {url} rejected: {e}");
                continue;
            }
        };
        let manifest: FedGenesisManifestResponse = match serde_json::from_slice(&manifest_bytes) {
            Ok(m) => m,
            Err(e) => {
                warn!("P2P genesis manifest {url} invalid JSON: {e}");
                continue;
            }
        };
        if manifest.protocol != "bsb-mesh/v1" {
            continue;
        }
        if let Some(ref exp_net) = expected_net_id {
            if manifest.network_id != *exp_net {
                warn!(
                    "P2P genesis bootstrap skipping peer {peer}: network_id mismatch ({} vs {exp_net})",
                    manifest.network_id
                );
                continue;
            }
        }
        max_global_events = max_global_events.max(manifest.global_events);
        for (svc, exp_hash) in missing_sites {
            let matches_site = manifest
                .site_hashes
                .get(svc)
                .map(|h| h == exp_hash)
                .unwrap_or(false)
                || (cfg.network.genesis_hashes.is_empty() && manifest.genesis_hash == *exp_hash);
            if matches_site {
                if let Some(list) = per_site_peers.get_mut(svc) {
                    list.push(peer.clone());
                }
                if let Some(fp) = manifest.site_footprints.get(svc) {
                    discovered_footprints
                        .entry(svc.clone())
                        .and_modify(|cur| {
                            if fp.genesis_segments > cur.genesis_segments {
                                *cur = fp.clone();
                            }
                        })
                        .or_insert_with(|| fp.clone());
                }
            }
        }
    }

    for (svc, exp_hash) in missing_sites {
        if per_site_peers.get(svc).map(|v| v.is_empty()).unwrap_or(true) {
            bail!(
                "automatic P2P genesis bootstrap could not find any pinned peer serving [{svc}] with \
                 fingerprint {exp_hash} (queried: {})",
                normalized_peers.join(", ")
            );
        }
    }
    Ok((per_site_peers, discovered_footprints, max_global_events))
}

async fn fetch_genesis_chunk_single_peer(
    client: &reqwest::Client,
    peer: &str,
    service: &str,
    table: &str,
    cursor: &str,
    limit: usize,
) -> Result<Vec<u8>> {
    let mut last_err = anyhow::anyhow!("peer {peer} unreachable");
    for attempt in 0..4usize {
        let mut url = reqwest::Url::parse(&format!("{peer}/fed/v1/genesis/chunk"))?;
        url.query_pairs_mut()
            .append_pair("service", service)
            .append_pair("table", table)
            .append_pair("cursor", cursor)
            .append_pair("limit", &limit.to_string());
        match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => {
                match read_response_bytes_bounded(resp, MAX_GENESIS_COMPRESSED_CHUNK_BYTES).await {
                    Ok(b) => return Ok(b),
                    Err(e) => last_err = anyhow::anyhow!("peer {peer} body read failed: {e}"),
                }
            }
            Ok(resp) => {
                let st = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                last_err = anyhow::anyhow!("peer {peer} returned HTTP {st}: {txt}");
            }
            Err(e) => {
                last_err = anyhow::anyhow!("peer {peer} request failed: {e}");
            }
        }
        if attempt + 1 < 4 {
            let backoff_ms = 500u64 << attempt.min(3);
            warn!(
                "P2P genesis chunk retry {}/4 on {peer} for [{service}/{table}] ({last_err}); sleeping {backoff_ms}ms",
                attempt + 1
            );
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
    }
    Err(last_err)
}

async fn fetch_genesis_chunk_with_retry(
    client: &reqwest::Client,
    peers: &[String],
    start_idx: usize,
    service: &str,
    table: &str,
    cursor: &str,
    limit: usize,
) -> Result<Vec<u8>> {
    let mut last_err = anyhow::anyhow!("no peers available");
    for attempt in 0..4usize {
        let peer = &peers[(start_idx + attempt) % peers.len()];
        let mut url = reqwest::Url::parse(&format!("{peer}/fed/v1/genesis/chunk"))?;
        url.query_pairs_mut()
            .append_pair("service", service)
            .append_pair("table", table)
            .append_pair("cursor", cursor)
            .append_pair("limit", &limit.to_string());
        match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => {
                match read_response_bytes_bounded(resp, MAX_GENESIS_COMPRESSED_CHUNK_BYTES).await {
                    Ok(b) => return Ok(b),
                    Err(e) => last_err = anyhow::anyhow!("peer {peer} body read failed: {e}"),
                }
            }
            Ok(resp) => {
                let st = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                last_err = anyhow::anyhow!("peer {peer} returned HTTP {st}: {txt}");
            }
            Err(e) => {
                last_err = anyhow::anyhow!("peer {peer} request failed: {e}");
            }
        }
        let backoff_ms = 500u64 << attempt.min(3);
        warn!(
            "P2P genesis chunk retry {}/4 for [{service}/{table}] ({last_err}); sleeping {backoff_ms}ms",
            attempt + 1
        );
        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
    }
    Err(last_err)
}

fn decode_chunk_header<R: Read>(r: &mut R, max_rows: usize) -> Result<(bool, u32, String)> {
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic)?;
    if &magic != GENESIS_CHUNK_MAGIC {
        bail!("invalid genesis chunk magic header");
    }
    let has_more = read_u8(r)? != 0;
    let row_count = read_u32(r)?;
    if row_count as usize > max_rows {
        bail!("genesis chunk row_count {row_count} exceeds requested limit {max_rows}");
    }
    let next_cursor = read_str(r)?;
    Ok((has_more, row_count, next_cursor))
}

/// Automatically download, cryptographically verify, index, and atomically activate missing pinned
/// genesis snapshots into SQLite from `[federation] pinned_peers`.
pub fn bootstrap_genesis_from_peers_sqlite(
    cfg: &Config,
    missing_sites: &[(String, String)],
) -> Result<Vec<(String, String)>> {
    bootstrap_genesis_from_peers_sqlite_with_chunk_limit(
        cfg,
        missing_sites,
        DEFAULT_BOOTSTRAP_CHUNK_LIMIT,
    )
}

pub fn bootstrap_genesis_from_peers_sqlite_with_chunk_limit(
    cfg: &Config,
    missing_sites: &[(String, String)],
    chunk_limit: usize,
) -> Result<Vec<(String, String)>> {
    if missing_sites.is_empty() {
        return Ok(Vec::new());
    }
    let _active_lock = acquire_sqlite_active_lock(&cfg.node.db_path)?;
    bootstrap_genesis_from_peers_sqlite_already_locked(cfg, missing_sites, chunk_limit)
}

pub(crate) fn bootstrap_genesis_from_peers_sqlite_already_locked(
    cfg: &Config,
    missing_sites: &[(String, String)],
    chunk_limit: usize,
) -> Result<Vec<(String, String)>> {
    if missing_sites.is_empty() {
        return Ok(Vec::new());
    }
    let cfg_owned = cfg.clone();
    let missing_owned = missing_sites.to_vec();
    let chunk_limit = chunk_limit.clamp(1, DEFAULT_BOOTSTRAP_CHUNK_LIMIT);

    run_outside_tokio(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let client = reqwest::Client::builder()
            .no_gzip()
            .timeout(Duration::from_secs(90))
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("bsb-mesh/{}", env!("CARGO_PKG_VERSION")))
            .build()?;

        let (per_site_peers, discovered_footprints, global_events) =
            rt.block_on(discover_genesis_peers(&client, &cfg_owned, &missing_owned))?;

        if !cfg_owned.skip_preflight
            && std::env::var("BSB_SKIP_PREFLIGHT").ok().as_deref() != Some("1")
        {
            crate::preflight::check_sqlite_bootstrap_disk_headroom(
                &cfg_owned,
                &missing_owned,
                &discovered_footprints,
                global_events,
            )?;
        }

        let db_path = &cfg_owned.node.db_path;
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        // Preserve existing DB contents only if the file already carries genesis rows, events, or keys.
        let copy_existing = if db_path.exists()
            && std::fs::metadata(db_path).map(|m| m.len() > 0).unwrap_or(false)
        {
            let probe = Connection::open(db_path)?;
            let has_gen = genesis_tables_have_any_rows(&probe).unwrap_or(false);
            let has_ev = probe
                .query_opt("SELECT 1 FROM events LIMIT 1", sql_params![], |_| Ok(true))
                .ok()
                .flatten()
                .unwrap_or(false);
            let has_keys = probe
                .query_opt("SELECT 1 FROM keys LIMIT 1", sql_params![], |_| Ok(true))
                .ok()
                .flatten()
                .unwrap_or(false);
            has_gen || has_ev || has_keys
        } else {
            false
        };

        let pid = std::process::id();
        let mut tmp_os = OsString::from(db_path.as_os_str());
        tmp_os.push(format!(".importing.{pid}"));
        let tmp_path = PathBuf::from(tmp_os);
        let mut stage_os = OsString::from(tmp_path.as_os_str());
        stage_os.push(".stage");
        let stage_path = PathBuf::from(stage_os);

        let _ = std::fs::remove_file(&tmp_path);
        let _ = std::fs::remove_file(&stage_path);
        StagingCleanupGuard::cleanup_sidecars(&tmp_path);
        StagingCleanupGuard::cleanup_sidecars(&stage_path);
        let mut guard_tmp = StagingCleanupGuard::new(tmp_path.clone());
        let mut guard_stage = StagingCleanupGuard::new(stage_path.clone());

        if copy_existing {
            let _ = try_checkpoint_offline_sqlite(db_path);
            std::fs::copy(db_path, &tmp_path).with_context(|| {
                format!(
                    "failed to copy existing db {} -> {}",
                    db_path.display(),
                    tmp_path.display()
                )
            })?;
        }

        let mut verified_out = Vec::with_capacity(missing_owned.len());
        let t_all = std::time::Instant::now();
        {
            let conn = Connection::open(&tmp_path)
                .with_context(|| format!("failed to open bootstrap staging db {}", tmp_path.display()))?;
            let cache_kb = import_cache_kb();
            let threads = sqlite_bulk_worker_threads();
            let fast_pragmas = format!(
                "PRAGMA journal_mode = OFF;
                 PRAGMA synchronous = OFF;
                 PRAGMA locking_mode = EXCLUSIVE;
                 PRAGMA temp_store = FILE;
                 PRAGMA mmap_size = 0;
                 PRAGMA cache_size = {cache_kb};
                 PRAGMA threads = {threads};
                 PRAGMA foreign_keys = OFF;"
            );
            conn.execute_batch(&fast_pragmas)?;
            if copy_existing {
                init_schema(&conn)?;
                conn.execute_batch(&fast_pragmas)?;
            } else {
                init_base_tables_sqlite(&conn)?;
            }
            drop_bulk_secondary_indexes_sqlite(&conn)?;

            // Attach a separate unindexed staging file so 22M+ segments append sequentially without
            // random PK B-tree thrashing on low-RAM / mechanical HDD nodes, then merge-sort cleanly
            // into `main.segments_view` leaving 0 freelist pages in `main`.
            let stage_path_str = stage_path.to_string_lossy().to_string();
            conn.execute("ATTACH DATABASE ?1 AS stg", [stage_path_str.as_str()])?;
            conn.execute_batch(
                "PRAGMA stg.journal_mode = OFF;
                 PRAGMA stg.synchronous = OFF;
                 CREATE TABLE stg.segments_stage (
                     seq INTEGER PRIMARY KEY AUTOINCREMENT,
                     segment_id TEXT NOT NULL,
                     video_id TEXT NOT NULL,
                     cid TEXT NOT NULL,
                     hash_full TEXT NOT NULL,
                     hash_prefix4 TEXT NOT NULL,
                     start_ms INTEGER NOT NULL,
                     end_ms INTEGER NOT NULL,
                     video_duration_ms INTEGER NOT NULL,
                     category TEXT NOT NULL,
                     action_type TEXT NOT NULL,
                     description TEXT NOT NULL,
                     service TEXT NOT NULL,
                     base_service TEXT NOT NULL,
                     contributor_id TEXT NOT NULL,
                     time_submitted_ms INTEGER NOT NULL,
                     base_votes INTEGER NOT NULL,
                     base_locked INTEGER NOT NULL,
                     base_hidden INTEGER NOT NULL,
                     base_shadow_hidden INTEGER NOT NULL,
                     base_views INTEGER NOT NULL,
                     eff_locked INTEGER NOT NULL,
                     eff_hidden INTEGER NOT NULL
                 );",
            )?;

            let mut whole_db_fp = String::new();
            for (svc, expected_hash) in &missing_owned {
                let peers = &per_site_peers[svc];
                let t_site = std::time::Instant::now();
                info!(
                    "P2P genesis bootstrap [{svc}]: starting from {} peer(s) ({}), expected={expected_hash}",
                    peers.len(),
                    peers.join(", ")
                );

                // 1. VIPs
                let mut cursor = String::new();
                let mut chunk_no = 0usize;
                let mut vips_n = 0usize;
                loop {
                    let raw = rt.block_on(fetch_genesis_chunk_with_retry(
                        &client, peers, chunk_no, svc, "vips", &cursor, chunk_limit,
                    ))?;
                    chunk_no += 1;
                    let mut dec = flate2::read::GzDecoder::new(&raw[..])
                        .take(MAX_GENESIS_DECOMPRESSED_CHUNK_BYTES);
                    let (has_more, count, next_cursor) =
                        decode_chunk_header(&mut dec, chunk_limit)?;
                    if count > 0 {
                        conn.with_tx(|tx| {
                            for _ in 0..count {
                                let uid = read_str(&mut dec)?;
                                tx.execute(
                                    "INSERT INTO genesis_vip_users (scope, legacy_user_id) VALUES (?1, ?2)
                                     ON CONFLICT DO NOTHING",
                                    sql_params![svc.as_str(), uid],
                                )?;
                            }
                            Ok(())
                        })?;
                        vips_n += count as usize;
                    }
                    if !has_more {
                        break;
                    }
                    if next_cursor == cursor {
                        bail!("P2P genesis bootstrap [{svc}/vips]: stalled cursor");
                    }
                    cursor = next_cursor;
                }

                // 2. Lock categories (+ derived lock_category_hashes)
                cursor.clear();
                let mut locks_n = 0usize;
                loop {
                    let raw = rt.block_on(fetch_genesis_chunk_with_retry(
                        &client, peers, chunk_no, svc, "locks", &cursor, chunk_limit,
                    ))?;
                    chunk_no += 1;
                    let mut dec = flate2::read::GzDecoder::new(&raw[..])
                        .take(MAX_GENESIS_DECOMPRESSED_CHUNK_BYTES);
                    let (has_more, count, next_cursor) =
                        decode_chunk_header(&mut dec, chunk_limit)?;
                    if count > 0 {
                        conn.with_tx(|tx| {
                            for _ in 0..count {
                                let vid = read_str(&mut dec)?;
                                let cat = read_str(&mut dec)?;
                                let act = read_str(&mut dec)?;
                                let reason = read_str(&mut dec)?;
                                let raw_svc = read_str(&mut dec)?;
                                tx.execute(
                                    "INSERT INTO genesis_lock_categories (scope, video_id, category, action_type, reason, service)
                                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                                     ON CONFLICT(scope, video_id, category, action_type, service) DO UPDATE SET reason = excluded.reason",
                                    sql_params![svc.as_str(), vid.as_str(), cat, act, reason, raw_svc],
                                )?;
                                let h = video_id_sha256_hex(&vid);
                                tx.execute(
                                    "INSERT INTO lock_category_hashes (video_id, hash_full, hash_prefix4)
                                     VALUES (?1, ?2, ?3)
                                     ON CONFLICT DO NOTHING",
                                    sql_params![vid.as_str(), h.as_str(), &h[..4]],
                                )?;
                            }
                            Ok(())
                        })?;
                        locks_n += count as usize;
                    }
                    if !has_more {
                        break;
                    }
                    if next_cursor == cursor {
                        bail!("P2P genesis bootstrap [{svc}/locks]: stalled cursor");
                    }
                    cursor = next_cursor;
                }

                // 3. User names
                cursor.clear();
                let mut unames_n = 0usize;
                loop {
                    let raw = rt.block_on(fetch_genesis_chunk_with_retry(
                        &client, peers, chunk_no, svc, "usernames", &cursor, chunk_limit,
                    ))?;
                    chunk_no += 1;
                    let mut dec = flate2::read::GzDecoder::new(&raw[..])
                        .take(MAX_GENESIS_DECOMPRESSED_CHUNK_BYTES);
                    let (has_more, count, next_cursor) =
                        decode_chunk_header(&mut dec, chunk_limit)?;
                    if count > 0 {
                        conn.with_tx(|tx| {
                            for _ in 0..count {
                                let uid = read_str(&mut dec)?;
                                let uname = read_str(&mut dec)?;
                                tx.execute(
                                    "INSERT INTO user_names (scope, public_user_id, user_name)
                                     VALUES (?1, ?2, ?3)
                                     ON CONFLICT(scope, public_user_id) DO UPDATE SET user_name = excluded.user_name",
                                    sql_params![svc.as_str(), uid, uname],
                                )?;
                            }
                            Ok(())
                        })?;
                        unames_n += count as usize;
                    }
                    if !has_more {
                        break;
                    }
                    if next_cursor == cursor {
                        bail!("P2P genesis bootstrap [{svc}/usernames]: stalled cursor");
                    }
                    cursor = next_cursor;
                }

                // 4. Segments -> unindexed `stg.segments_stage` (100% sequential writes!).
                // Stick to a single peer for the entire `segments` stream because SQLite peers emit
                // peer-local `r:<rowid>` cursors; on hard failure, clear stage and fail over cleanly
                // to the next eligible peer from cursor `""`.
                let mut segs_n = 0usize;
                let mut wire_bytes_total = 0u64;
                let mut seg_err: Option<anyhow::Error> = None;
                for (peer_attempt, seg_peer) in peers.iter().enumerate() {
                    if peer_attempt > 0 {
                        warn!(
                            "P2P genesis bootstrap [{svc}/segments]: failing over to peer {seg_peer} from start"
                        );
                        conn.execute_batch("DELETE FROM stg.segments_stage;")?;
                    }
                    cursor.clear();
                    segs_n = 0;
                    wire_bytes_total = 0;
                    let mut next_log_milestone = 1_000_000usize;
                    let peer_res: Result<()> = (|| {
                        loop {
                            let raw = rt.block_on(fetch_genesis_chunk_single_peer(
                                &client, seg_peer, svc, "segments", &cursor, chunk_limit,
                            ))?;
                            wire_bytes_total += raw.len() as u64;
                            let mut dec = flate2::read::GzDecoder::new(&raw[..])
                                .take(MAX_GENESIS_DECOMPRESSED_CHUNK_BYTES);
                            let (has_more, count, next_cursor) =
                                decode_chunk_header(&mut dec, chunk_limit)?;
                            if count > 0 {
                                let tx_sql = "INSERT INTO stg.segments_stage (
                                    segment_id, video_id, cid, hash_full, hash_prefix4,
                                    start_ms, end_ms, video_duration_ms, category, action_type,
                                    description, service, base_service, contributor_id, time_submitted_ms,
                                    base_votes, base_locked, base_hidden, base_shadow_hidden, base_views,
                                    eff_locked, eff_hidden
                                ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)";
                                conn.execute_batch("BEGIN IMMEDIATE;")?;
                                let insert_res: Result<()> = (|| {
                                    let mut stmt = conn.prepare_cached(tx_sql)?;
                                    for _ in 0..count {
                                        let segment_id = read_str(&mut dec)?;
                                        let video_id = read_str(&mut dec)?;
                                        let cid = read_str(&mut dec)?;
                                        let custom_hash = read_str(&mut dec)?;
                                        let hash_full = if custom_hash.is_empty() {
                                            video_id_sha256_hex(&video_id)
                                        } else {
                                            custom_hash
                                        };
                                        let hash_prefix4 = hash_full[..4].to_string();
                                        let start_ms = read_i64(&mut dec)?;
                                        let end_ms = read_i64(&mut dec)?;
                                        let dur_ms = read_i64(&mut dec)?;
                                        let category = read_str(&mut dec)?;
                                        let action_type = read_str(&mut dec)?;
                                        let description = read_str(&mut dec)?;
                                        let base_service = read_str(&mut dec)?;
                                        let contributor_id = read_str(&mut dec)?;
                                        let time_submitted_ms = read_i64(&mut dec)?;
                                        let base_votes = read_i64(&mut dec)?;
                                        let base_locked = read_i64(&mut dec)?;
                                        let base_hidden = read_i64(&mut dec)?;
                                        let base_shadow_hidden = read_i64(&mut dec)?;
                                        let base_views = read_i64(&mut dec)?;
                                        let eff_locked: i64 = if base_locked != 0 { 1 } else { 0 };
                                        let eff_hidden: i64 =
                                            if base_hidden != 0 || base_shadow_hidden != 0 { 1 } else { 0 };
                                        stmt.execute(rusqlite::params![
                                            segment_id,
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
                                            svc.as_str(),
                                            base_service,
                                            contributor_id,
                                            time_submitted_ms,
                                            base_votes,
                                            base_locked,
                                            base_hidden,
                                            base_shadow_hidden,
                                            base_views,
                                            eff_locked,
                                            eff_hidden,
                                        ])?;
                                    }
                                    Ok(())
                                })();
                                if let Err(e) = insert_res {
                                    let _ = conn.execute_batch("ROLLBACK;");
                                    return Err(e);
                                }
                                conn.execute_batch("COMMIT;")?;
                                segs_n += count as usize;
                                if segs_n >= next_log_milestone {
                                    info!(
                                        "P2P genesis bootstrap [{svc}]: downloaded {segs_n} segments ({:.1} MiB compressed, {:.1}s)...",
                                        wire_bytes_total as f64 / (1024.0 * 1024.0),
                                        t_site.elapsed().as_secs_f64()
                                    );
                                    next_log_milestone += 1_000_000;
                                }
                            }
                            if !has_more {
                                break;
                            }
                            if next_cursor == cursor {
                                bail!("P2P genesis bootstrap [{svc}/segments]: stalled cursor");
                            }
                            cursor = next_cursor;
                        }
                        Ok(())
                    })();
                    match peer_res {
                        Ok(()) => {
                            seg_err = None;
                            break;
                        }
                        Err(e) => {
                            warn!(
                                "P2P genesis bootstrap [{svc}/segments] failed on peer {seg_peer}: {e:#}"
                            );
                            seg_err = Some(e);
                        }
                    }
                }
                if let Some(e) = seg_err {
                    return Err(e);
                }

                info!(
                    "P2P genesis bootstrap [{svc}]: transfer complete ({segs_n} segments, {locks_n} locks, {vips_n} vips, {unames_n} usernames, {:.1} MiB wire in {:.1}s); sorting into segments_view...",
                    wire_bytes_total as f64 / (1024.0 * 1024.0),
                    t_site.elapsed().as_secs_f64()
                );

                // Merge-sort `stg.segments_stage` into `main.segments_view` in strictly ascending
                // `(segment_id, seq)` order (0 random PK B-tree page splits!).
                let had_site_segments_before: bool = conn
                    .query_opt(
                        "SELECT 1 FROM main.segments_view WHERE has_genesis_base = 1 AND service = ?1 LIMIT 1",
                        sql_params![svc.as_str()],
                        |_| Ok(true),
                    )?
                    .unwrap_or(false);
                let max_rowid_before: i64 = conn.query_row(
                    "SELECT COALESCE(MAX(rowid), 0) FROM main.segments_view",
                    [],
                    |r| r.get(0),
                )?;
                conn.execute_batch(
                    "BEGIN IMMEDIATE;
                     INSERT OR REPLACE INTO main.segments_view (
                         segment_id, video_id, cid, hash_full, hash_prefix4,
                         start_ms, end_ms, video_duration_ms, category, action_type,
                         description, service, author, contributor_id, origin, votes, vote_score,
                         locked, hidden, views, time_submitted_ms,
                         has_genesis_base, base_cid, base_category, base_service,
                         base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
                     )
                     SELECT
                         segment_id, video_id, cid, hash_full, hash_prefix4,
                         start_ms, end_ms, video_duration_ms, category, action_type,
                         description, service, '', contributor_id, 'genesis', base_votes, CAST(base_votes AS REAL),
                         eff_locked, eff_hidden, base_views, time_submitted_ms,
                         1, cid, category, base_service,
                         base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
                     FROM stg.segments_stage
                     ORDER BY +segment_id ASC, +seq ASC;
                     DELETE FROM stg.segments_stage;
                     COMMIT;",
                )?;

                // Cryptographically verify exact SHA-256 parity BEFORE indexing or committing!
                let actual_fp = if !had_site_segments_before {
                    compute_fresh_site_genesis_fingerprint_sqlite(&conn, svc, max_rowid_before)?
                } else {
                    compute_site_genesis_fingerprint(&conn, svc)?
                }
                .with_context(|| format!("bootstrapped [{svc}] genesis contained no rows"))?;
                if actual_fp != *expected_hash {
                    bail!(
                        "P2P genesis bootstrap [{svc}] fingerprint mismatch!\n  \
                         computed: {actual_fp}\n  expected: {expected_hash}\n\
                         Staging database discarded; nothing was modified."
                    );
                }
                whole_db_fp = conn.with_tx(|tx| {
                    let agg = store_genesis_metadata(tx, &actual_fp, svc)?;
                    tx.execute(
                        "INSERT INTO meta (key, value) VALUES ('rematerialize_all_on_start', '1')
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        sql_params![],
                    )?;
                    Ok(agg)
                })?;
                info!(
                    "P2P genesis bootstrap [{svc}]: SHA-256 verified OK ({actual_fp}) in {:.1}s",
                    t_site.elapsed().as_secs_f64()
                );
                verified_out.push((svc.clone(), actual_fp));
            }

            // Detach and delete the temporary stage file before building secondary indexes.
            conn.execute_batch("DETACH DATABASE stg;")?;
            let _ = std::fs::remove_file(&stage_path);
            StagingCleanupGuard::cleanup_sidecars(&stage_path);
            guard_stage.disarm();

            info!("P2P genesis bootstrap: persisting GenesisStatsBaseline summary tables...");
            crate::db::stats::GenesisStatsBaseline::rebuild_and_persist(&conn, &whole_db_fp)?;

            conn.execute_batch(&format!(
                "PRAGMA temp_store = FILE;
                 PRAGMA threads = {threads};"
            ))?;
            info!(
                "P2P genesis bootstrap: building secondary indexes sequentially (hdd_covering_index={}, threads={threads})...",
                cfg_owned.storage.hdd_covering_index
            );
            init_secondary_indexes_sqlite_with_progress(
                &conn,
                cfg_owned.storage.hdd_covering_index,
                true,
            )?;

            conn.execute_batch(
                "PRAGMA locking_mode = NORMAL;
                 PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )?;
        }

        StagingCleanupGuard::cleanup_sidecars(&tmp_path);
        StagingCleanupGuard::cleanup_sidecars(db_path);
        sync_file_and_rename(&tmp_path, db_path).with_context(|| {
            format!(
                "failed to promote bootstrapped genesis db {} -> {}",
                tmp_path.display(),
                db_path.display()
            )
        })?;
        guard_tmp.disarm();

        info!(
            "P2P genesis bootstrap finished atomically ({} site(s)) in {:.1}s",
            verified_out.len(),
            t_all.elapsed().as_secs_f64()
        );
        Ok(verified_out)
    })
}

/// Backend-agnostic P2P genesis bootstrap into an open `DbConn` (runs inside a per-site
/// transaction so any mismatch rolls back cleanly without modifying committed tables). Used by
/// PostgreSQL startup bootstrap and live online backfill on both SQLite and PostgreSQL when a
/// community node is promoted to anchor.
pub fn bootstrap_genesis_from_peers_into_conn<C: DbConn + ?Sized>(
    conn: &C,
    cfg: &Config,
    missing_sites: &[(String, String)],
) -> Result<Vec<(String, String)>> {
    if missing_sites.is_empty() {
        return Ok(Vec::new());
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let client = reqwest::Client::builder()
        .no_gzip()
        .timeout(Duration::from_secs(90))
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(format!("bsb-mesh/{}", env!("CARGO_PKG_VERSION")))
        .build()?;
    let (per_site_peers, _, _) =
        rt.block_on(discover_genesis_peers(&client, cfg, missing_sites))?;
    let mut verified_out = Vec::with_capacity(missing_sites.len());

    for (svc, expected_hash) in missing_sites {
        let peers = &per_site_peers[svc];
        let mut whole_db_fp = String::new();
        let mut site_err: Option<anyhow::Error> = None;
        for seg_peer in peers {
            let tx_res = conn.with_tx(|tx| {
                let chunk_limit = DEFAULT_BOOTSTRAP_CHUNK_LIMIT;
                let mut chunk_no = 0usize;
                let mut cursor = String::new();
                loop {
                    let raw = rt.block_on(fetch_genesis_chunk_with_retry(
                        &client, peers, chunk_no, svc, "vips", &cursor, DEFAULT_BOOTSTRAP_CHUNK_LIMIT,
                    ))?;
                    chunk_no += 1;
                    let mut dec = flate2::read::GzDecoder::new(&raw[..])
                        .take(MAX_GENESIS_DECOMPRESSED_CHUNK_BYTES);
                    let (has_more, count, next_cursor) =
                        decode_chunk_header(&mut dec, chunk_limit)?;
                    for _ in 0..count {
                        let uid = read_str(&mut dec)?;
                        tx.execute(
                            "INSERT INTO genesis_vip_users (scope, legacy_user_id) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
                            sql_params![svc.as_str(), uid],
                        )?;
                    }
                    if !has_more {
                        break;
                    }
                    cursor = next_cursor;
                }
                cursor.clear();
                loop {
                    let raw = rt.block_on(fetch_genesis_chunk_with_retry(
                        &client, peers, chunk_no, svc, "locks", &cursor, DEFAULT_BOOTSTRAP_CHUNK_LIMIT,
                    ))?;
                    chunk_no += 1;
                    let mut dec = flate2::read::GzDecoder::new(&raw[..])
                        .take(MAX_GENESIS_DECOMPRESSED_CHUNK_BYTES);
                    let (has_more, count, next_cursor) =
                        decode_chunk_header(&mut dec, chunk_limit)?;
                    for _ in 0..count {
                        let vid = read_str(&mut dec)?;
                        let cat = read_str(&mut dec)?;
                        let act = read_str(&mut dec)?;
                        let reason = read_str(&mut dec)?;
                        let raw_svc = read_str(&mut dec)?;
                        tx.execute(
                            "INSERT INTO genesis_lock_categories (scope, video_id, category, action_type, reason, service)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                             ON CONFLICT(scope, video_id, category, action_type, service) DO UPDATE SET reason = excluded.reason",
                            sql_params![svc.as_str(), vid.as_str(), cat, act, reason, raw_svc],
                        )?;
                        let h = video_id_sha256_hex(&vid);
                        tx.execute(
                            "INSERT INTO lock_category_hashes (video_id, hash_full, hash_prefix4)
                             VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
                            sql_params![vid.as_str(), h.as_str(), &h[..4]],
                        )?;
                    }
                    if !has_more {
                        break;
                    }
                    cursor = next_cursor;
                }
                cursor.clear();
                let mut ubatch = Vec::with_capacity(500);
                loop {
                    let raw = rt.block_on(fetch_genesis_chunk_with_retry(
                        &client, peers, chunk_no, svc, "usernames", &cursor, DEFAULT_BOOTSTRAP_CHUNK_LIMIT,
                    ))?;
                    chunk_no += 1;
                    let mut dec = flate2::read::GzDecoder::new(&raw[..])
                        .take(MAX_GENESIS_DECOMPRESSED_CHUNK_BYTES);
                    let (has_more, count, next_cursor) =
                        decode_chunk_header(&mut dec, chunk_limit)?;
                    for _ in 0..count {
                        let uid = read_str(&mut dec)?;
                        let uname = read_str(&mut dec)?;
                        ubatch.push((uid, uname));
                        if ubatch.len() >= 500 {
                            flush_user_names_batch(tx, svc, &mut ubatch)?;
                        }
                    }
                    if !has_more {
                        break;
                    }
                    cursor = next_cursor;
                }
                if !ubatch.is_empty() {
                    flush_user_names_batch(tx, svc, &mut ubatch)?;
                }
                cursor.clear();
                let is_pg = tx.dialect() == SqlDialect::Postgres;
                let pg_stage_state = if is_pg {
                    Some(pg_begin_segments_bulk_stage(tx)?)
                } else {
                    None
                };
                let batch_limit = if is_pg { PG_STAGE_BATCH_ROWS } else { 300 };
                let mut sbatch = Vec::with_capacity(batch_limit);
                loop {
                    let raw = rt.block_on(fetch_genesis_chunk_single_peer(
                        &client, seg_peer, svc, "segments", &cursor, DEFAULT_BOOTSTRAP_CHUNK_LIMIT,
                    ))?;
                    let mut dec = flate2::read::GzDecoder::new(&raw[..])
                        .take(MAX_GENESIS_DECOMPRESSED_CHUNK_BYTES);
                    let (has_more, count, next_cursor) =
                        decode_chunk_header(&mut dec, chunk_limit)?;
                    for _ in 0..count {
                        let uuid = read_str(&mut dec)?;
                        let video_id = read_str(&mut dec)?;
                        let cid = read_str(&mut dec)?;
                        let custom_hash = read_str(&mut dec)?;
                        let hash_full = if custom_hash.is_empty() {
                            video_id_sha256_hex(&video_id)
                        } else {
                            custom_hash
                        };
                        let hash_prefix4 = hash_full[..4].to_string();
                        let start_ms = read_i64(&mut dec)?;
                        let end_ms = read_i64(&mut dec)?;
                        let dur_ms = read_i64(&mut dec)?;
                        let category = read_str(&mut dec)?;
                        let action_type = read_str(&mut dec)?;
                        let description = read_str(&mut dec)?;
                        let base_service = read_str(&mut dec)?;
                        let legacy_uid = read_str(&mut dec)?;
                        let time_submitted = read_i64(&mut dec)?;
                        let votes = read_i64(&mut dec)?;
                        let locked = read_i64(&mut dec)?;
                        let hidden = read_i64(&mut dec)?;
                        let shadow_hidden = read_i64(&mut dec)?;
                        let views = read_i64(&mut dec)?;
                        let eff_locked = if locked != 0 { 1 } else { 0 };
                        let eff_hidden = if hidden != 0 || shadow_hidden != 0 { 1 } else { 0 };
                        sbatch.push(ParsedGenesisRow {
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
                            live_service: svc.clone(),
                            base_service,
                            legacy_uid,
                            time_submitted,
                            votes,
                            locked,
                            hidden,
                            shadow_hidden,
                            views,
                            eff_locked,
                            eff_hidden,
                        });
                        if sbatch.len() >= batch_limit {
                            if is_pg {
                                pg_flush_segments_stage_batch(tx, &mut sbatch)?;
                            } else {
                                flush_pg_segment_batch(tx, &mut sbatch)?;
                            }
                        }
                    }
                    if !has_more {
                        break;
                    }
                    if next_cursor == cursor {
                        bail!("P2P genesis bootstrap [{svc}/segments]: stalled cursor");
                    }
                    cursor = next_cursor;
                }
                if !sbatch.is_empty() {
                    if is_pg {
                        pg_flush_segments_stage_batch(tx, &mut sbatch)?;
                    } else {
                        flush_pg_segment_batch(tx, &mut sbatch)?;
                    }
                }
                if let Some((was_empty, had_cover)) = pg_stage_state {
                    pg_commit_segments_bulk_stage(tx, was_empty, had_cover)?;
                }

                let actual_fp = compute_site_genesis_fingerprint(tx, svc)?
                    .with_context(|| format!("bootstrapped [{svc}] genesis contained no rows"))?;
                if actual_fp != *expected_hash {
                    bail!("P2P genesis bootstrap [{svc}] fingerprint mismatch ({actual_fp} != {expected_hash})");
                }
                whole_db_fp = store_genesis_metadata(tx, &actual_fp, svc)?;
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES ('rematerialize_all_on_start', '1')
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    sql_params![],
                )?;
                verified_out.push((svc.clone(), actual_fp));
                Ok(())
            });
            match tx_res {
                Ok(()) => {
                    site_err = None;
                    break;
                }
                Err(e) => {
                    warn!("P2P genesis PG bootstrap [{svc}] failed on peer {seg_peer}: {e:#}");
                    site_err = Some(e);
                }
            }
        }
        if let Some(e) = site_err {
            return Err(e);
        }
        crate::db::stats::GenesisStatsBaseline::rebuild_and_persist(conn, &whole_db_fp)?;
    }
    Ok(verified_out)
}

#[cfg(feature = "postgres")]
pub fn bootstrap_genesis_from_peers_pg<C: DbConn + ?Sized>(
    conn: &C,
    cfg: &Config,
    missing_sites: &[(String, String)],
) -> Result<Vec<(String, String)>> {
    bootstrap_genesis_from_peers_into_conn(conn, cfg, missing_sites)
}

/// Standalone CLI entry point for `bsb-mesh bootstrap-genesis --config config.toml`.
pub fn bootstrap_genesis_for_config(cfg: &Config) -> Result<Vec<(String, String)>> {
    let configured = cfg.node.validated_enabled_services()?;
    let node_pk = crate::crypto::NodeKeyPair::load(&cfg.node.node_key_path)
        .map(|kp| kp.pubkey_hex())
        .unwrap_or_default();
    match cfg.storage_backend_kind()? {
        StorageBackendKind::Sqlite => {
            if let Some(parent) = cfg.node.db_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let missing = {
                let conn = Connection::open(&cfg.node.db_path)?;
                init_schema(&conn)?;
                required_missing_genesis_sites(cfg, &conn, &node_pk, &configured)?
            };
            if missing.is_empty() {
                return Ok(Vec::new());
            }
            bootstrap_genesis_from_peers_sqlite(cfg, &missing)
        }
        #[cfg(feature = "postgres")]
        StorageBackendKind::Postgres => run_outside_tokio({
            let cfg = cfg.clone();
            move || {
                let conn = crate::db::backend::pg::PgConn::connect(&cfg.storage.url)?;
                crate::db::backend::pg::init_postgres_schema(&conn)?;
                let missing = required_missing_genesis_sites(&cfg, &conn, &node_pk, &configured)?;
                if missing.is_empty() {
                    return Ok(Vec::new());
                }
                bootstrap_genesis_from_peers_pg(&conn, &cfg, &missing)
            }
        }),
        #[cfg(not(feature = "postgres"))]
        StorageBackendKind::Postgres => unreachable!(),
    }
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

    #[test]
    fn staged_sqlite_import_matches_in_place_and_last_duplicate_uuid_wins() {
        let dir = std::env::temp_dir().join(format!("bsb_mesh_gen_staged_cmp_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let bili_dir = dir.join("bili_csv");
        let yt_dir = dir.join("yt_csv");
        std::fs::create_dir_all(&bili_dir).unwrap();
        std::fs::create_dir_all(&yt_dir).unwrap();

        // Include out-of-order UUIDs and a duplicate UUID whose second row MUST win.
        std::fs::write(
            bili_dir.join("sponsorTimes.csv"),
            "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n\
             BV1ZZZ,10,20,1,0,uuid-dup-001,u1,1700000000000,5,sponsor,skip,Bilibili,100,0,0,,111,\n\
             BV1AAA,5,15,3,0,uuid-aaa-002,u2,1700000001000,9,intro,skip,YouTube,200,0,0,,222,\n\
             BV1ZZZ,11,22,7,1,uuid-dup-001,u1,1700000002000,12,selfpromo,skip,Bilibili,100,0,0,,111,updated\n",
        )
        .unwrap();
        std::fs::write(bili_dir.join("vipUsers.csv"), "userID\nu1\n").unwrap();
        std::fs::write(
            bili_dir.join("lockCategories.csv"),
            "videoID,category,actionType,reason,service\nBV1AAA,intro,skip,locked,Bilibili\n",
        )
        .unwrap();
        std::fs::write(bili_dir.join("userNames.csv"), "userID,userName\nu1,Alice\n").unwrap();

        std::fs::write(
            yt_dir.join("sponsorTimes.csv"),
            "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,description\n\
             dQw4w9WgXcQ,40,60,9,0,yt-zzz-999,yt_u1,1700000005000,100,sponsor,skip,YouTube,212,0,0,,\n\
             dQw4w9WgXcQ,1,5,2,0,yt-aaa-001,yt_u2,1700000004000,3,intro,skip,YouTube,212,0,0,,\n",
        )
        .unwrap();

        // 1. Fast staged SQLite import (Bilibili fresh, then additive YouTube).
        let db_staged = dir.join("staged.db");
        let rep_b_staged = import_database_zip_for_service(&db_staged, &bili_dir, None, "Bilibili").unwrap();
        let rep_y_staged = import_database_zip_for_service(&db_staged, &yt_dir, None, "YouTube").unwrap();

        // 2. Reference in-place transactional import (`import_database_zip_into_conn`).
        let db_ref = dir.join("ref.db");
        let conn_ref = Connection::open(&db_ref).unwrap();
        init_schema(&conn_ref).unwrap();
        let rep_b_ref = import_database_zip_into_conn(&conn_ref, &bili_dir, None, "Bilibili").unwrap();
        let rep_y_ref = import_database_zip_into_conn(&conn_ref, &yt_dir, None, "YouTube").unwrap();
        drop(conn_ref);

        assert_eq!(rep_b_staged.genesis_hash, rep_b_ref.genesis_hash);
        assert_eq!(rep_y_staged.genesis_hash, rep_y_ref.genesis_hash);
        assert_eq!(rep_b_staged.segments_imported, rep_b_ref.segments_imported);
        assert_eq!(rep_y_staged.segments_imported, rep_y_ref.segments_imported);

        // Verify last duplicate UUID row won and verify-genesis passes on both sites.
        let conn_s = Connection::open(&db_staged).unwrap();
        let (votes, cat, desc): (i64, String, String) = conn_s
            .query_row(
                "SELECT votes, category, description FROM segments_view WHERE segment_id = 'uuid-dup-001'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((votes, cat.as_str(), desc.as_str()), (7, "selfpromo", "updated"));
        let v_b = verify_one_site_conn(&conn_s, "Bilibili").unwrap();
        let v_y = verify_one_site_conn(&conn_s, "YouTube").unwrap();
        assert_eq!(v_b.actual, rep_b_ref.genesis_hash);
        assert_eq!(v_y.actual, rep_y_ref.genesis_hash);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
