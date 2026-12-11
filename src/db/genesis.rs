use crate::crypto::video_id_sha256_hex;
use crate::db::init_schema;
use anyhow::{bail, Context, Result};
use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use tracing::info;
use zip::ZipArchive;

#[derive(Debug, Default)]
pub struct GenesisImportReport {
    pub segments_imported: usize,
    pub locks_imported: usize,
    pub vips_imported: usize,
    pub genesis_hash: String,
}

/// Version of the genesis fingerprint format (see [`compute_genesis_fingerprint`]).
pub const GENESIS_FINGERPRINT_VERSION: &str = "2";

/// The genesis tables and the order of their rows the fingerprint is taken over. Every column is
/// covered: what a segment is, who submitted it, its votes, views, locked and hidden state, the VIP
/// list, the locked categories and the user names.
///
/// Unary `+` on `ORDER BY` columns preserves SQLite's exact `BINARY` column collation while forcing
/// a sequential table scan + merge sort instead of walking the non-clustered `TEXT PRIMARY KEY`
/// index with 480k random rowid lookups on low-RAM hosts.
const FINGERPRINT_TABLES: [(&str, &str); 4] = [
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

/// Fingerprint of the genesis data as it sits in the database: SHA-256 over every row of the four
/// genesis tables in primary-key order (byte-wise). It does not depend on how the source file was
/// packed or in which order its rows came, and any node can recompute it at any time
/// (`bsb-mesh verify-genesis`).
///
/// Byte stream: `"bsb-mesh-genesis-fingerprint-v2\n"`, then for each table in the order above
/// `"table:" name "\n"`, every row as its columns each written as a 4-byte little-endian length
/// followed by the value (text as UTF-8, integers in decimal), then `"rows:"` and the row count as
/// 8 bytes little-endian.
///
/// Returns `None` when no genesis data was imported.
pub fn compute_genesis_fingerprint(conn: &Connection) -> Result<Option<String>> {
    let mut hasher = Sha256::new();
    hasher.update(b"bsb-mesh-genesis-fingerprint-v2\n");
    let mut total_rows = 0u64;
    for (name, sql) in FINGERPRINT_TABLES {
        hasher.update(b"table:");
        hasher.update(name.as_bytes());
        hasher.update(b"\n");
        let mut stmt = conn.prepare(sql)?;
        let cols = stmt.column_count();
        let mut rows = stmt.query([])?;
        let mut n = 0u64;
        while let Some(row) = rows.next()? {
            for i in 0..cols {
                let owned;
                let bytes: &[u8] = match row.get_ref(i)? {
                    rusqlite::types::ValueRef::Text(t) => t,
                    rusqlite::types::ValueRef::Blob(b) => b,
                    rusqlite::types::ValueRef::Integer(v) => {
                        owned = v.to_string();
                        owned.as_bytes()
                    }
                    rusqlite::types::ValueRef::Real(v) => {
                        owned = v.to_string();
                        owned.as_bytes()
                    }
                    rusqlite::types::ValueRef::Null => b"",
                };
                hasher.update((bytes.len() as u32).to_le_bytes());
                hasher.update(bytes);
            }
            n += 1;
        }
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
pub fn genesis_tables_have_any_rows(conn: &Connection) -> Result<bool> {
    for table in [
        "genesis_segments",
        "genesis_vip_users",
        "genesis_lock_categories",
        "user_names",
    ] {
        let has: bool = conn
            .query_row(&format!("SELECT 1 FROM {table} LIMIT 1"), [], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
        if has {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Read the cached v2 genesis fingerprint from `meta` if present, well-formed, and consistent with
/// whether the genesis tables hold any rows. Returns `None` if recomputation is needed (older
/// format, missing `genesis_hash_v`, or `"none"` disagreeing with table presence).
pub fn read_stored_genesis_fingerprint(conn: &Connection) -> Result<Option<String>> {
    let stored: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = 'genesis_hash'", [], |r| r.get(0))
        .optional()?;
    let version: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = 'genesis_hash_v'", [], |r| r.get(0))
        .optional()?;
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
/// lacks a valid v2 entry or disagrees with table emptiness. Full verification is `verify-genesis`.
pub fn load_or_refresh_genesis_fingerprint(conn: &Connection) -> Result<String> {
    if let Some(fp) = read_stored_genesis_fingerprint(conn)? {
        return Ok(fp);
    }
    refresh_genesis_fingerprint(conn)
}

/// Read the stored v2 genesis fingerprint on a read-only connection without writing to `meta`,
/// falling back to a full computation only when `meta` lacks a valid v2 entry.
pub fn read_or_compute_genesis_fingerprint_readonly(conn: &Connection) -> Result<String> {
    if let Some(fp) = read_stored_genesis_fingerprint(conn)? {
        return Ok(fp);
    }
    Ok(compute_genesis_fingerprint(conn)?.unwrap_or_else(|| "none".to_string()))
}

/// Recompute the fingerprint from the tables, store it, and return it (`"none"` without genesis
/// data).
pub fn refresh_genesis_fingerprint(conn: &Connection) -> Result<String> {
    let fp = compute_genesis_fingerprint(conn)?.unwrap_or_else(|| "none".to_string());
    let stored: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = 'genesis_hash'", [], |r| r.get(0))
        .optional()?;
    let version: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = 'genesis_hash_v'", [], |r| r.get(0))
        .optional()?;
    if stored.as_deref() != Some(fp.as_str()) || version.as_deref() != Some(GENESIS_FINGERPRINT_VERSION) {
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

fn store_genesis_fingerprint(conn: &Connection, fp: &str) -> Result<()> {
    for (k, v) in [("genesis_hash", fp), ("genesis_hash_v", GENESIS_FINGERPRINT_VERSION)] {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [k, v],
        )?;
    }
    Ok(())
}

/// Stream-import an official BilibiliSponsorBlock `database.zip` into the SQLite genesis baseline
/// and initialize `segments_view` directly.
///
/// The genesis data is the one root every node of a network continues from, so the import either
/// produces exactly that or nothing at all. Everything happens in ONE transaction, and the
/// fingerprint of the result is checked before it is committed:
/// - with `expected` (the fingerprint the network pins), any other result is rolled back;
/// - a database that already holds genesis data only accepts a file that changes nothing in it
///   (the same data again); two snapshots cannot be mixed;
/// - a failure halfway (bad file, full disk, killed process) leaves the database as it was.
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
    let mut conn = Connection::open(db_path)
        .with_context(|| format!("failed to open db {}", db_path.display()))?;
    init_schema(&conn)?;
    // Use 64 MB SQLite page cache during bulk 480k+ row import to eliminate B-Tree thrashing
    let _ = conn.execute_batch("PRAGMA cache_size = -65536;");

    let expected = expected.map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty());
    let already_there = compute_genesis_fingerprint(&conn)?;

    let result = (|| -> Result<GenesisImportReport> {
        let tx = conn.transaction()?;
        let mut report = import_tables(&tx, zip_path)?;
        let fingerprint = compute_genesis_fingerprint(&tx)?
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
        store_genesis_fingerprint(&tx, &report.genesis_hash)?;

        // The import rewrote `segments_view` rows to their plain genesis state without knowing any
        // rules, so the node recomputes what events and rules say about them the next time it starts.
        // (Set in the same transaction: an import can never be half-applied without this flag.)
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('rematerialize_all_on_start', '1')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [],
        )?;
        tx.commit()?;
        Ok(report)
    })();
    // Whether it was committed or rolled back, do not leave a write-ahead log the size of the
    // whole import lying next to the database.
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    let report = result?;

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
fn import_tables(conn: &Connection, zip_path: &Path) -> Result<GenesisImportReport> {
    let file = File::open(zip_path)
        .with_context(|| format!("failed to open zip {}", zip_path.display()))?;
    let mut archive = ZipArchive::new(BufReader::new(file))?;

    let mut report = GenesisImportReport::default();

    // 1. Optional vipUsers.csv
    if let Ok(entry) = archive.by_name("vipUsers.csv") {
        let tx = conn;
        let mut rdr = csv::ReaderBuilder::new().from_reader(entry);
        let headers = header_map(rdr.headers()?);
        let mut stmt =
            tx.prepare("INSERT OR IGNORE INTO genesis_vip_users (legacy_user_id) VALUES (?1)")?;
        for rec in rdr.records() {
            let rec = rec?;
            if let Some(uid) = get_col(&rec, &headers, "userID") {
                if !uid.is_empty() {
                    stmt.execute([uid])?;
                    report.vips_imported += 1;
                }
            }
        }
        drop(stmt);
    }

    // 2. Optional lockCategories.csv
    if let Ok(entry) = archive.by_name("lockCategories.csv") {
        let tx = conn;
        let mut rdr = csv::ReaderBuilder::new().from_reader(entry);
        let headers = header_map(rdr.headers()?);
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO genesis_lock_categories (video_id, category, action_type, reason, service)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        let mut hash_stmt = tx.prepare(
            "INSERT OR IGNORE INTO lock_category_hashes (video_id, hash_full, hash_prefix4)
             VALUES (?1, ?2, ?3)",
        )?;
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
            stmt.execute(rusqlite::params![vid, cat, act, reason, svc])?;
            let h = video_id_sha256_hex(vid);
            hash_stmt.execute(rusqlite::params![vid, &h, &h[..4]])?;
            report.locks_imported += 1;
        }
        drop(hash_stmt);
        drop(stmt);
    }

    // 2b. Optional userNames.csv (contributor display names for /api/leaderboard)
    if let Ok(entry) = archive.by_name("userNames.csv") {
        let tx = conn;
        let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(entry);
        let headers = header_map(rdr.headers()?);
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO user_names (public_user_id, user_name) VALUES (?1, ?2)",
        )?;
        for rec in rdr.records() {
            let rec = rec?;
            let uid = get_col(&rec, &headers, "userID").unwrap_or("").trim();
            let uname = get_col(&rec, &headers, "userName").unwrap_or("").trim();
            if !uid.is_empty() && !uname.is_empty() {
                stmt.execute(rusqlite::params![uid, uname])?;
            }
        }
        drop(stmt);
    }

    // 3. Required sponsorTimes.csv (streamed in 50k-row batches)
    let entry = archive
        .by_name("sponsorTimes.csv")
        .context("database.zip missing sponsorTimes.csv")?;
    import_sponsor_times_stream(conn, entry, &mut report)?;

    Ok(report)
}

fn import_sponsor_times_stream<R: Read>(
    conn: &Connection,
    reader: R,
    report: &mut GenesisImportReport,
) -> Result<()> {
    const BATCH_SIZE: usize = 50_000;
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(reader);
    let headers = header_map(rdr.headers()?);

    let mut records_iter = rdr.records().peekable();
    while records_iter.peek().is_some() {
        let tx = conn;
        {
            let mut ins_gen = tx.prepare(
                "INSERT OR REPLACE INTO genesis_segments (
                    segment_id, video_id, cid, hash_full, hash_prefix4,
                    start_ms, end_ms, video_duration_ms, category, action_type,
                    description, service, legacy_user_id, time_submitted_ms,
                    base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
                ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
            )?;
            let mut ins_view = tx.prepare(
                "INSERT OR REPLACE INTO segments_view (
                    segment_id, video_id, cid, hash_full, hash_prefix4,
                    start_ms, end_ms, video_duration_ms, category, action_type,
                    description, service, author, contributor_id, origin, votes, vote_score,
                    locked, hidden, views, time_submitted_ms
                ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,'genesis',?15,?16,?17,?18,?19,?20)",
            )?;

            let mut in_batch = 0usize;
            while in_batch < BATCH_SIZE {
                let Some(rec_res) = records_iter.next() else {
                    break;
                };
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

                // Strictly verify ASCII hex before slicing `[..4]` to prevent UTF-8 panic on malformed CSV
                let hash_full = get_col(&rec, &headers, "hashedVideoID")
                    .map(|h| h.trim())
                    .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                    .map(|h| h.to_ascii_lowercase())
                    .unwrap_or_else(|| video_id_sha256_hex(video_id));
                let hash_prefix4 = hash_full[..4].to_string();

                let eff_hidden = if hidden != 0 || shadow_hidden != 0 { 1 } else { 0 };
                let virtual_author = format!("genesis:{legacy_uid}");

                ins_gen.execute(rusqlite::params![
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
                ])?;

ins_view.execute(rusqlite::params![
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
                ])?;

                report.segments_imported += 1;
                in_batch += 1;
            }
        }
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
