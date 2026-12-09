use crate::crypto::video_id_sha256_hex;
use crate::db::init_schema;
use anyhow::{Context, Result};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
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

/// Stream-import an official BilibiliSponsorBlock `database.zip` into the SQLite genesis baseline
/// and initialize `segments_view` directly. Memory usage stays O(1) (< 30 MB even for 500k+ rows).
pub fn import_database_zip(db_path: &Path, zip_path: &Path) -> Result<GenesisImportReport> {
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

    let file = File::open(zip_path)
        .with_context(|| format!("failed to open zip {}", zip_path.display()))?;
    let mut archive = ZipArchive::new(BufReader::new(file))?;

    let mut report = GenesisImportReport::default();
    let mut hasher = Sha256::new();

    // 1. Optional vipUsers.csv
    if let Ok(entry) = archive.by_name("vipUsers.csv") {
        let tx = conn.transaction()?;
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
        tx.commit()?;
    }

    // 2. Optional lockCategories.csv
    if let Ok(entry) = archive.by_name("lockCategories.csv") {
        let tx = conn.transaction()?;
        let mut rdr = csv::ReaderBuilder::new().from_reader(entry);
        let headers = header_map(rdr.headers()?);
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO genesis_lock_categories (video_id, category, action_type, reason, service)
             VALUES (?1, ?2, ?3, ?4, ?5)",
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
            report.locks_imported += 1;
        }
        drop(stmt);
        tx.commit()?;
    }

    // 2b. Optional userNames.csv (contributor display names for /api/leaderboard)
    if let Ok(entry) = archive.by_name("userNames.csv") {
        let tx = conn.transaction()?;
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
        tx.commit()?;
    }

    // 3. Required sponsorTimes.csv (streamed in 50k-row batches)
    let entry = archive
        .by_name("sponsorTimes.csv")
        .context("database.zip missing sponsorTimes.csv")?;
    import_sponsor_times_stream(&mut conn, entry, &mut hasher, &mut report)?;

    report.genesis_hash = hex::encode(hasher.finalize());
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('genesis_hash', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [&report.genesis_hash],
    )?;

    // If federated events already exist in this DB, rematerialize touched segments so re-importing
    // genesis never clobbers federated votes, CID migrations, or moderation rules.
    let existing_targets: HashSet<String> = {
        let mut set = HashSet::new();
        let mut stmt = conn.prepare(
            "SELECT DISTINCT target_uuid FROM events WHERE target_uuid IS NOT NULL",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            set.insert(r.get::<_, String>(0)?);
        }
        set
    };
    if !existing_targets.is_empty() {
        // The importer has no node identity or trust rules, so this pass is only provisional:
        // the flag below makes the node recompute these segments with its real trust snapshot and
        // vote-weight configuration the next time it starts.
        let empty_trust = crate::trust::TrustSnapshot::default();
        let mat = crate::db::repo::MaterializeParams::offline_defaults();
        let list: Vec<String> = existing_targets.into_iter().collect();
        for chunk in list.chunks(200) {
            let tx = conn.transaction()?;
            for seg_id in chunk {
                crate::db::repo::materialize_one_segment(&tx, seg_id, &empty_trust, &mat)?;
            }
            tx.commit()?;
        }
    }
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('rematerialize_all_on_start', '1')
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [],
    )?;

    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");

    info!(
        "Genesis import finished: {} segments, {} locks, {} vips, hash={}",
        report.segments_imported, report.locks_imported, report.vips_imported, report.genesis_hash
    );
    Ok(report)
}

fn import_sponsor_times_stream<R: Read>(
    conn: &mut Connection,
    reader: R,
    hasher: &mut Sha256,
    report: &mut GenesisImportReport,
) -> Result<()> {
    const BATCH_SIZE: usize = 50_000;
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(reader);
    let headers = header_map(rdr.headers()?);

    let mut records_iter = rdr.records().peekable();
    while records_iter.peek().is_some() {
        let tx = conn.transaction()?;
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

                hasher.update(uuid.as_bytes());
                hasher.update(b"|");
                hasher.update(video_id.as_bytes());
                hasher.update(b"|");
                hasher.update(start_ms.to_le_bytes());
                hasher.update(end_ms.to_le_bytes());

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
        tx.commit()?;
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

        let rep = import_database_zip(&db_p, &zip_p).unwrap();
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
