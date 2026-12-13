//! Low-impact streaming snapshot exporter (`bsb-mesh export-snapshot`).
//!
//! Produces an upstream SponsorBlock / BilibiliSponsorBlock compatible `database.zip`
//! (`sponsorTimes.csv`, `lockCategories.csv`, `vipUsers.csv`, `userNames.csv`, plus `manifest.json`)
//! reflecting the merged latest state (genesis + federated submissions, votes, skips, anchor locks,
//! and verified display profiles) while staying safe to run alongside a live `bsb-mesh serve`:
//!
//! - Opens SQLite strictly read-only (`SQLITE_OPEN_READ_ONLY`, `PRAGMA query_only = ON`) with a
//!   bounded 8 MiB page cache (`PRAGMA cache_size = -8000`) and `PRAGMA temp_store = FILE`.
//! - Streams `segments_view` via short keyset-paginated chunks (`chunk_size` rows per query,
//!   default `10_000`) with configurable inter-chunk yield (`throttle_ms`, default `10` ms) so
//!   SQLite WAL checkpoints are never pinned and live `/api/skipSegments` latency stays undisturbed.
//! - Uses `idx_seg_service_vis(service, rowid)` on SQLite when exporting `--visible-only --service`
//!   so a Bilibili snapshot on a dual-site YouTube anchor never scans 19M+ YouTube rows.
//! - Streams CSV directly into a `ZipWriter` over a 256 KiB `BufWriter` (fast deflate level 1 by
//!   default) to a sibling temp file, fsyncs, computes a streaming SHA-256, and atomically renames.

use crate::config::Config;
use crate::council::{self, ChainState, ChainStore};
use crate::crypto::sha256_hex;
use crate::db::backend::{self, DbConn, DbConnExt, SqlDialect};
use crate::db::genesis::read_or_compute_genesis_fingerprint_readonly;
use crate::db::profiles::load_display_profiles_map;
use crate::db::repo;
use crate::db::stats::{load_eligible_skips_by_segment, StatsPolicyFilter};
use crate::network::NetworkParams;
use crate::protocol::{now_unix_ms, TrustAttestPayload};
use crate::sql_params;
use crate::trust::{Attestation, MembershipRules, TrustSnapshot};
use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// Options controlling `export_snapshot_for_config` / `export_snapshot_from_conn`.
#[derive(Debug, Clone)]
pub struct SnapshotExportOptions {
    /// Destination `.zip` path (written atomically via temp file + rename).
    pub out_path: PathBuf,
    /// Optional canonical site filter (`Some("Bilibili")`, `Some("YouTube")`, or `None` for all).
    pub service_filter: Option<String>,
    /// When true, omit hidden or downvoted (`hidden != 0 || votes <= -2`) segments.
    pub visible_only: bool,
    /// Rows fetched per short keyset-paginated query (clamped to `100..=100_000`, default `10_000`).
    pub chunk_size: usize,
    /// Inter-chunk yield in milliseconds to avoid starving live `bsb-mesh serve` (default `10`).
    pub throttle_ms: u64,
    /// ZIP compression level: `0` = Stored (no CPU), `1` = fastest deflate (default), `2..=9`.
    pub compression_level: u8,
    /// Also atomically write `<out>.sha256` alongside the exported ZIP archive.
    pub write_sha256: bool,
}

impl SnapshotExportOptions {
    pub fn new(out_path: PathBuf) -> Self {
        Self {
            out_path,
            service_filter: None,
            visible_only: false,
            chunk_size: 10_000,
            throttle_ms: 10,
            compression_level: 1,
            write_sha256: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SnapshotExportCounts {
    pub segments: u64,
    pub locks: u64,
    pub vips: u64,
    pub usernames: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotExportReport {
    pub out_path: PathBuf,
    pub sha256_path: Option<PathBuf>,
    pub sha256: String,
    pub bytes: u64,
    pub service: String,
    pub visible_only: bool,
    pub network_id: String,
    pub chain_digest: String,
    pub counts: SnapshotExportCounts,
    pub elapsed_ms: u64,
}

#[derive(Debug, Serialize)]
struct SnapshotManifest<'a> {
    #[serde(rename = "formatVersion")]
    format_version: u32,
    service: &'a str,
    #[serde(rename = "visibleOnly")]
    visible_only: bool,
    #[serde(rename = "networkId")]
    network_id: &'a str,
    #[serde(rename = "chainDigest")]
    chain_digest: &'a str,
    #[serde(rename = "exportedAtMs")]
    exported_at_ms: u64,
    #[serde(rename = "compressionLevel")]
    compression_level: u8,
    counts: &'a SnapshotExportCounts,
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }
    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

fn format_ms_as_secs(ms: i64) -> String {
    if ms <= 0 {
        return "0".to_string();
    }
    let whole = ms / 1000;
    let rem = ms % 1000;
    if rem == 0 {
        whole.to_string()
    } else {
        let frac = format!("{rem:03}");
        format!("{whole}.{}", frac.trim_end_matches('0'))
    }
}

fn effective_contributor_id<'a>(contributor_id: &'a str, author: &'a str) -> &'a str {
    if !contributor_id.is_empty() {
        contributor_id
    } else {
        author
    }
}

fn load_readonly_trust_and_chain(
    conn: &dyn DbConn,
    cfg: &Config,
    now_ms: u64,
) -> Result<(String, String, TrustSnapshot)> {
    let genesis = read_or_compute_genesis_fingerprint_readonly(conn)?;
    let net = NetworkParams::resolve(&cfg.network, &genesis)?;
    let rules = MembershipRules::from_network(&net);

    let chain_path = ChainStore::path_for(&cfg.node.db_path);
    let mut chain_opt = ChainStore::read_file(&chain_path).ok().flatten();
    if chain_opt
        .as_ref()
        .is_some_and(|c| c.network_id != rules.council.network_id || c.check().is_err())
    {
        chain_opt = None;
    }

    if chain_opt.is_none() {
        if let Ok(Some(raw)) = conn.query_opt(
            "SELECT value FROM meta WHERE key = 'council_chain_json'",
            sql_params![],
            |r| r.get::<String>(0),
        ) {
            if let Ok(candidate) = serde_json::from_str::<ChainState>(&raw) {
                let all_ev = repo::load_all_council_records(conn).unwrap_or_default();
                if candidate.verify_mirrored_chain(&rules.council, &all_ev) {
                    chain_opt = Some(candidate);
                }
            }
        }
    }

    let (council_state, chain_digest) = if let Some(chain) = chain_opt {
        (chain.council(), chain.digest())
    } else if rules.council.immediate() {
        let all_ev = repo::load_all_council_records(conn).unwrap_or_default();
        let resolved = council::resolve(&rules.council, &all_ev);
        let empty_chain = ChainState::new(&rules.council, true, now_ms);
        (resolved, empty_chain.digest())
    } else {
        let fresh = ChainState::new(&rules.council, false, now_ms);
        (fresh.council(), fresh.digest())
    };

    let trust = TrustSnapshot::compile_network(&rules, now_ms, council_state, |author| {
        let mut out = Vec::new();
        conn.query_each(
            "SELECT created_at, event_id, payload_json FROM events
             WHERE kind = 'trust.attest' AND author = ?1",
            sql_params![author],
            |r| {
                let raw: String = r.get(2)?;
                if let Ok(rule) = serde_json::from_str::<TrustAttestPayload>(&raw) {
                    out.push(Attestation {
                        created_at: r.get::<i64>(0)?.max(0) as u64,
                        event_id: r.get(1)?,
                        rule,
                    });
                }
                Ok(())
            },
        )?;
        Ok(out)
    })?;

    Ok((net.network_id, chain_digest, trust))
}

fn configure_gentle_readonly_pragmas(conn: &dyn DbConn) -> Result<()> {
    if conn.dialect() == SqlDialect::Sqlite {
        // Strict read-only + bounded 8 MiB page cache + file temp store so exporting 20M rows
        // never evicts OS/live-daemon caches or pins WAL checkpoints.
        conn.execute_batch(
            "PRAGMA query_only = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA cache_size = -8000;
             PRAGMA temp_store = FILE;",
        )?;
    }
    Ok(())
}

fn zip_entry_options(compression_level: u8) -> SimpleFileOptions {
    let base = SimpleFileOptions::default().large_file(true);
    if compression_level == 0 {
        base.compression_method(CompressionMethod::Stored)
    } else {
        let lvl = compression_level.clamp(1, 9) as i64;
        base.compression_method(CompressionMethod::Deflated)
            .compression_level(Some(lvl))
    }
}

fn hash_file_streaming(path: &Path) -> Result<(String, u64)> {
    let f = File::open(path).with_context(|| format!("cannot re-open {} for sha256", path.display()))?;
    let mut reader = BufReader::with_capacity(64 * 1024, f);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

/// Export an upstream-compatible `database.zip` snapshot from the node configured by `cfg`.
/// Opens the database read-only and never blocks a concurrently running `bsb-mesh serve`.
pub fn export_snapshot_for_config(
    cfg: &Config,
    opts: &SnapshotExportOptions,
) -> Result<SnapshotExportReport> {
    backend::run_outside_tokio(|| {
        let Some(conn) = backend::open_cli_conn(cfg)? else {
            bail!(
                "database {} does not exist yet: start the node or import genesis first",
                cfg.node.db_path.display()
            );
        };
        configure_gentle_readonly_pragmas(conn.as_ref())?;
        let now_ms = now_unix_ms();
        let (network_id, chain_digest, trust) =
            load_readonly_trust_and_chain(conn.as_ref(), cfg, now_ms)?;
        export_snapshot_from_conn(conn.as_ref(), &trust, &network_id, &chain_digest, now_ms, opts)
    })
}

/// Core streaming snapshot exporter operating over any read-only [`DbConn`].
pub fn export_snapshot_from_conn(
    conn: &dyn DbConn,
    trust: &TrustSnapshot,
    network_id: &str,
    chain_digest: &str,
    now_ms: u64,
    opts: &SnapshotExportOptions,
) -> Result<SnapshotExportReport> {
    let started = Instant::now();
    let service_filter: Option<&'static str> = match opts
        .service_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(s) if s.eq_ignore_ascii_case("all") => None,
        Some(s) => Some(
            crate::sites::lookup_site(s)
                .ok_or_else(|| anyhow!("unsupported --service '{s}' (supported: Bilibili, YouTube, all)"))?
                .name,
        ),
    };
    let service_label = service_filter.unwrap_or("all").to_string();
    let chunk_size = opts.chunk_size.clamp(100, 100_000);
    let throttle = Duration::from_millis(opts.throttle_ms);
    let file_opts = zip_entry_options(opts.compression_level);

    if let Some(parent) = opts.out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create output directory {}", parent.display()))?;
        }
    }
    let tmp_path = {
        let mut os = opts.out_path.as_os_str().to_os_string();
        os.push(format!(".tmp.{}", std::process::id()));
        PathBuf::from(os)
    };
    let mut guard = TempFileGuard::new(tmp_path.clone());

    let policy = StatsPolicyFilter::new(String::new(), trust.clone())
        .with_network_id(network_id.to_string());
    let extra_skips_by_seg = load_eligible_skips_by_segment(conn, &policy, service_filter)?;
    let profiles = load_display_profiles_map(conn, trust)?;
    let mut counts = SnapshotExportCounts::default();

    {
        let out_file = File::create(&tmp_path)
            .with_context(|| format!("cannot create temporary archive {}", tmp_path.display()))?;
        let mut zw = ZipWriter::new(BufWriter::with_capacity(256 * 1024, out_file));

        // 1. vipUsers.csv (genesis VIPs for scope + active council anchors)
        zw.start_file("vipUsers.csv", file_opts)?;
        {
            let mut wtr = csv::Writer::from_writer(&mut zw);
            wtr.write_record(["userID"])?;
            let mut vips: BTreeSet<String> = trust.anchors.iter().cloned().collect();
            if let Some(svc) = service_filter {
                conn.query_each(
                    "SELECT legacy_user_id FROM genesis_vip_users WHERE scope = ?1",
                    sql_params![svc],
                    |r| {
                        let uid: String = r.get(0)?;
                        if !uid.is_empty() {
                            vips.insert(uid);
                        }
                        Ok(())
                    },
                )?;
            } else {
                conn.query_each(
                    "SELECT legacy_user_id FROM genesis_vip_users",
                    sql_params![],
                    |r| {
                        let uid: String = r.get(0)?;
                        if !uid.is_empty() {
                            vips.insert(uid);
                        }
                        Ok(())
                    },
                )?;
            }
            for uid in vips {
                wtr.write_record([uid.as_str()])?;
                counts.vips += 1;
            }
            wtr.flush()?;
        }

        // 2. lockCategories.csv (genesis locks merged with active anchor-consensus trust locks)
        zw.start_file("lockCategories.csv", file_opts)?;
        {
            let mut wtr = csv::Writer::from_writer(&mut zw);
            wtr.write_record([
                "videoID",
                "userID",
                "actionType",
                "category",
                "hashedVideoID",
                "reason",
                "service",
            ])?;
            // Keyed by (service, video_id, category, action_type) -> reason
            let mut locks: BTreeMap<(String, String, String, String), String> = BTreeMap::new();
            let mut add_genesis_lock = |r: &crate::db::backend::DbRow<'_>| -> Result<()> {
                let vid: String = r.get(0)?;
                let cat: String = r.get(1)?;
                let act: String = r.get(2)?;
                let reason: String = r.get(3)?;
                let scope: String = r.get(4)?;
                let svc_col: String = r.get(5)?;
                let eff_svc = if !scope.is_empty() { scope } else { svc_col };
                locks.insert((eff_svc, vid, cat, act), reason);
                Ok(())
            };
            if let Some(svc) = service_filter {
                conn.query_each(
                    "SELECT video_id, category, action_type, reason, scope, service
                     FROM genesis_lock_categories
                     WHERE scope = ?1",
                    sql_params![svc],
                    &mut add_genesis_lock,
                )?;
            } else {
                conn.query_each(
                    "SELECT video_id, category, action_type, reason, scope, service
                     FROM genesis_lock_categories",
                    sql_params![],
                    &mut add_genesis_lock,
                )?;
            }
            // Apply live anchor-consensus lock / unlock overrides.
            for ((svc, vid, cat), &is_locked) in &trust.locked_video_categories {
                if service_filter.map(|req| req != svc.as_str()).unwrap_or(false) {
                    continue;
                }
                if !is_locked {
                    locks.retain(|(ls, lv, lc, _), _| !(ls == svc && lv == vid && lc == cat));
                } else {
                    let exists = locks
                        .keys()
                        .any(|(ls, lv, lc, _)| ls == svc && lv == vid && lc == cat);
                    if !exists {
                        locks.insert(
                            (svc.clone(), vid.clone(), cat.clone(), "skip".to_string()),
                            "council_lock".to_string(),
                        );
                    }
                }
            }
            for ((svc, vid, cat, act), reason) in locks {
                let hashed = sha256_hex(vid.as_bytes());
                wtr.write_record([
                    vid.as_str(),
                    "",
                    act.as_str(),
                    cat.as_str(),
                    hashed.as_str(),
                    reason.as_str(),
                    svc.as_str(),
                ])?;
                counts.locks += 1;
            }
            wtr.flush()?;
        }

        // 3. userNames.csv (genesis usernames overlaid with verified dynamic display profiles)
        zw.start_file("userNames.csv", file_opts)?;
        {
            let mut wtr = csv::Writer::from_writer(&mut zw);
            wtr.write_record(["userID", "userName", "locked"])?;
            let mut seen_dyn: BTreeSet<String> = BTreeSet::new();
            let mut emit_name = |uid: &str, gen_name: &str| -> Result<()> {
                let dyn_override = profiles
                    .pubkey
                    .get(uid)
                    .or_else(|| profiles.legacy.get(uid));
                let final_name = match dyn_override {
                    Some(n) => {
                        seen_dyn.insert(uid.to_string());
                        n.as_str()
                    }
                    None => gen_name,
                };
                if !final_name.trim().is_empty() {
                    wtr.write_record([uid, final_name, "0"])?;
                    counts.usernames += 1;
                }
                Ok(())
            };
            if let Some(svc) = service_filter {
                conn.query_stream(
                    "SELECT public_user_id, user_name
                     FROM user_names
                     WHERE scope = ?1
                     ORDER BY public_user_id ASC",
                    sql_params![svc],
                    |r| {
                        let uid = r.get_str(0)?.to_string();
                        let uname = r.get_str(1)?.to_string();
                        emit_name(&uid, &uname)
                    },
                )?;
            } else {
                // Deduplicate public_user_id across sites deterministically in streaming order.
                let mut prev_uid = String::new();
                conn.query_stream(
                    "SELECT public_user_id, user_name
                     FROM user_names
                     ORDER BY public_user_id ASC, scope ASC",
                    sql_params![],
                    |r| {
                        let uid = r.get_str(0)?;
                        if uid == prev_uid {
                            return Ok(());
                        }
                        prev_uid.clear();
                        prev_uid.push_str(uid);
                        let uname = r.get_str(1)?.to_string();
                        emit_name(&prev_uid, &uname)
                    },
                )?;
            }
            // Emit dynamic profiles that had no genesis row.
            let mut extra_profiles: BTreeMap<&str, &str> = BTreeMap::new();
            for (k, v) in &profiles.legacy {
                if !v.trim().is_empty() && !seen_dyn.contains(k) {
                    extra_profiles.insert(k.as_str(), v.as_str());
                }
            }
            for (k, v) in &profiles.pubkey {
                if !v.trim().is_empty() && !seen_dyn.contains(k) {
                    extra_profiles.insert(k.as_str(), v.as_str());
                }
            }
            for (uid, uname) in extra_profiles {
                wtr.write_record([uid, uname, "0"])?;
                counts.usernames += 1;
            }
            wtr.flush()?;
        }

        // 4. sponsorTimes.csv (chunked keyset-paginated streaming with inter-chunk WAL/IO yield)
        zw.start_file("sponsorTimes.csv", file_opts)?;
        {
            let mut wtr = csv::Writer::from_writer(&mut zw);
            wtr.write_record([
                "videoID",
                "cid",
                "startTime",
                "endTime",
                "votes",
                "locked",
                "incorrectVotes",
                "UUID",
                "userID",
                "timeSubmitted",
                "views",
                "category",
                "actionType",
                "service",
                "videoDuration",
                "hidden",
                "reputation",
                "shadowHidden",
                "hashedVideoID",
                "userAgent",
                "description",
            ])?;

            struct SegChunkRow {
                rowid: i64,
                segment_id: String,
                video_id: String,
                cid: String,
                hash_full: String,
                start_ms: i64,
                end_ms: i64,
                video_duration_ms: i64,
                category: String,
                action_type: String,
                description: String,
                service: String,
                author: String,
                contributor_id: String,
                votes: i64,
                locked: i64,
                hidden: i64,
                views: i64,
                time_submitted_ms: i64,
            }

            let use_sqlite_service_vis_idx = conn.dialect() == SqlDialect::Sqlite
                && opts.visible_only
                && service_filter.is_some();

            let mut last_rowid: i64 = 0;
            let mut last_seg_id = String::new();
            let mut batch: Vec<SegChunkRow> = Vec::with_capacity(chunk_size);
            let limit_i64 = chunk_size as i64;

            loop {
                batch.clear();
                if use_sqlite_service_vis_idx {
                    let svc = service_filter.unwrap();
                    conn.query_stream(
                        "SELECT rowid, segment_id, video_id, cid, hash_full,
                                start_ms, end_ms, video_duration_ms, category, action_type,
                                description, service, author, contributor_id,
                                votes, locked, hidden, views, time_submitted_ms
                         FROM segments_view
                         WHERE service = ?1 AND hidden = 0 AND votes > -2 AND rowid > ?2
                         ORDER BY rowid ASC
                         LIMIT ?3",
                        sql_params![svc, last_rowid, limit_i64],
                        |r| {
                            batch.push(SegChunkRow {
                                rowid: r.get(0)?,
                                segment_id: r.get(1)?,
                                video_id: r.get(2)?,
                                cid: r.get(3)?,
                                hash_full: r.get(4)?,
                                start_ms: r.get(5)?,
                                end_ms: r.get(6)?,
                                video_duration_ms: r.get(7)?,
                                category: r.get(8)?,
                                action_type: r.get(9)?,
                                description: r.get(10)?,
                                service: r.get(11)?,
                                author: r.get(12)?,
                                contributor_id: r.get(13)?,
                                votes: r.get(14)?,
                                locked: r.get(15)?,
                                hidden: r.get(16)?,
                                views: r.get(17)?,
                                time_submitted_ms: r.get(18)?,
                            });
                            Ok(())
                        },
                    )?;
                } else {
                    conn.query_stream(
                        "SELECT segment_id, video_id, cid, hash_full,
                                start_ms, end_ms, video_duration_ms, category, action_type,
                                description, service, author, contributor_id,
                                votes, locked, hidden, views, time_submitted_ms
                         FROM segments_view
                         WHERE segment_id > ?1
                         ORDER BY segment_id ASC
                         LIMIT ?2",
                        sql_params![last_seg_id.as_str(), limit_i64],
                        |r| {
                            batch.push(SegChunkRow {
                                rowid: 0,
                                segment_id: r.get(0)?,
                                video_id: r.get(1)?,
                                cid: r.get(2)?,
                                hash_full: r.get(3)?,
                                start_ms: r.get(4)?,
                                end_ms: r.get(5)?,
                                video_duration_ms: r.get(6)?,
                                category: r.get(7)?,
                                action_type: r.get(8)?,
                                description: r.get(9)?,
                                service: r.get(10)?,
                                author: r.get(11)?,
                                contributor_id: r.get(12)?,
                                votes: r.get(13)?,
                                locked: r.get(14)?,
                                hidden: r.get(15)?,
                                views: r.get(16)?,
                                time_submitted_ms: r.get(17)?,
                            });
                            Ok(())
                        },
                    )?;
                }
                // Statement is now dropped -> SQLite read snapshot released before writing/yielding!
                let fetched = batch.len();
                if fetched == 0 {
                    break;
                }
                if use_sqlite_service_vis_idx {
                    last_rowid = batch.last().unwrap().rowid;
                } else {
                    last_seg_id = batch.last().unwrap().segment_id.clone();
                }

                for row in &batch {
                    if let Some(req_svc) = service_filter {
                        if row.service != req_svc {
                            continue;
                        }
                    }
                    if opts.visible_only && (row.hidden != 0 || row.votes <= -2) {
                        continue;
                    }
                    let extra = extra_skips_by_seg
                        .get(&row.segment_id)
                        .copied()
                        .unwrap_or(0);
                    let total_views = (row.views.max(0) as u64).saturating_add(extra);
                    let uid = effective_contributor_id(&row.contributor_id, &row.author);
                    let start_s = format_ms_as_secs(row.start_ms);
                    let end_s = format_ms_as_secs(row.end_ms);
                    let dur_s = format_ms_as_secs(row.video_duration_ms);
                    let votes_s = row.votes.to_string();
                    let locked_s = if row.locked != 0 { "1" } else { "0" };
                    let hidden_s = if row.hidden != 0 { "1" } else { "0" };
                    let submitted_s = row.time_submitted_ms.to_string();
                    let views_s = total_views.to_string();
                    wtr.write_record([
                        row.video_id.as_str(),
                        row.cid.as_str(),
                        start_s.as_str(),
                        end_s.as_str(),
                        votes_s.as_str(),
                        locked_s,
                        "1",
                        row.segment_id.as_str(),
                        uid,
                        submitted_s.as_str(),
                        views_s.as_str(),
                        row.category.as_str(),
                        row.action_type.as_str(),
                        row.service.as_str(),
                        dur_s.as_str(),
                        hidden_s,
                        "0",
                        "0",
                        row.hash_full.as_str(),
                        "",
                        row.description.as_str(),
                    ])?;
                    counts.segments += 1;
                }

                if fetched < chunk_size {
                    break;
                }
                if !throttle.is_zero() {
                    wtr.flush()?;
                    std::thread::sleep(throttle);
                }
            }
            wtr.flush()?;
        }

        // 5. manifest.json (snapshot provenance & counts; ignored by upstream CSV importers)
        zw.start_file("manifest.json", file_opts)?;
        let manifest = SnapshotManifest {
            format_version: 1,
            service: &service_label,
            visible_only: opts.visible_only,
            network_id,
            chain_digest,
            exported_at_ms: now_ms,
            compression_level: opts.compression_level.min(9),
            counts: &counts,
        };
        serde_json::to_writer_pretty(&mut zw, &manifest)?;
        zw.write_all(b"\n")?;

        let mut buffered = zw.finish()?;
        buffered.flush()?;
        let inner_file = buffered
            .into_inner()
            .map_err(|e| anyhow!("failed to flush snapshot archive: {}", e.error()))?;
        inner_file.sync_all()?;
    }

    let (sha256, bytes) = hash_file_streaming(&tmp_path)?;
    fs::rename(&tmp_path, &opts.out_path).with_context(|| {
        format!(
            "failed to atomically move {} -> {}",
            tmp_path.display(),
            opts.out_path.display()
        )
    })?;
    guard.disarm();

    let sha256_path = if opts.write_sha256 {
        let mut os = opts.out_path.as_os_str().to_os_string();
        os.push(".sha256");
        let p = PathBuf::from(os);
        let fname = opts
            .out_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("database.zip");
        let tmp_sha = {
            let mut s = p.as_os_str().to_os_string();
            s.push(format!(".tmp.{}", std::process::id()));
            PathBuf::from(s)
        };
        fs::write(&tmp_sha, format!("{sha256}  {fname}\n"))?;
        fs::rename(&tmp_sha, &p)?;
        Some(p)
    } else {
        None
    };

    Ok(SnapshotExportReport {
        out_path: opts.out_path.clone(),
        sha256_path,
        sha256,
        bytes,
        service: service_label,
        visible_only: opts.visible_only,
        network_id: network_id.to_string(),
        chain_digest: chain_digest.to_string(),
        counts,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}
