//! Regression tests from the third independent review (2026-12-09), a focused look at the fixes
//! made after the second one. Each was written by the reviewer to assert the intended property
//! and failed (or, for the import checks, passed) against the code as it was then.

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::stats as db_stats;
use bsb_mesh::db::IngestSource;
use bsb_mesh::federation::sync_one_peer_stats_rollups;
use bsb_mesh::network::NetworkParams;
use bsb_mesh::protocol::{
    day_index_to_cst_date, now_unix_ms, unix_ms_to_cst_date, unix_ms_to_cst_day_index, EventKind,
    EventOrigin, SegmentSubmitPayload, SignedEvent, SignedStatsRollup, TrustAction,
    TrustAttestPayload, TrustSubjectType,
};
use bsb_mesh::state::AppState;
use std::fs::File;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;
use zip::write::SimpleFileOptions;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;
const SPONSOR_TIMES_HEADER: &str = "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n";

fn temp_dir(tag: &str) -> crate::common::TempDir {
    crate::common::temp_dir(&format!("r3_{tag}"))
}


fn node_cfg(dir: &Path, name: &str) -> Config {
    let mut cfg = Config::default();
    // (No notice period: the anchor list follows from the records alone, as these tests assume.)
    cfg.network.council_notice_secs = 0;
    let d = dir.join(name);
    std::fs::create_dir_all(&d).unwrap();
    cfg.node.db_path = d.join("bsb-mesh.db");
    cfg.node.node_key_path = d.join("node.key");
    cfg.node.bridge_key_path = d.join("bridge.key");
    cfg.node.read_pool_size = 4;
    cfg.federation.enabled = false;
    cfg.federation.reject_private_peers = false;
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg.network.submit_pow_bits = SUBMIT_BITS;
    cfg.network.vote_pow_bits = VOTE_BITS;
    cfg
}

fn member_node_cfg(root: &Path, name: &str, seeds: &[String]) -> Config {
    let mut cfg = node_cfg(root, name);
    cfg.network.seed_keys = seeds.to_vec();
    cfg
}

fn write_zip(path: &Path, files: &[(&str, String)]) {
    let f = File::create(path).unwrap();
    let mut zw = zip::ZipWriter::new(f);
    for (name, content) in files {
        zw.start_file(*name, SimpleFileOptions::default()).unwrap();
        zw.write_all(content.as_bytes()).unwrap();
    }
    zw.finish().unwrap();
}

fn hex_id(n: u64) -> String {
    format!("{n:064x}")
}

fn submit(kp: &NodeKeyPair, video: &str, start_ms: u64) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: video.into(),
            cid: "100".into(),
            start_ms,
            end_ms: start_ms + 20_000,
            video_duration_ms: 600_000,
            category: "sponsor".into(),
            action_type: "skip".into(),
            description: "".into(),
            service: "Bilibili".into(),
            legacy_user_hash: None,
        })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap()
}

fn attest(kp: &NodeKeyPair, subject_type: TrustSubjectType, subject_id: &str, action: TrustAction) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type,
            subject_id: subject_id.into(),
            action,
            category: None,
            service: (subject_type == TrustSubjectType::VideoCategory).then(|| "Bilibili".to_string()),
            reason: String::new(),
            expires_at: None,
            subject_ids: Vec::new(),
        })
        .unwrap(),
        crate::common::monotonic_now_ms(),
        SUBMIT_BITS,
    )
    .unwrap()
}

async fn ingest(state: &AppState, events: Vec<SignedEvent>) -> (usize, usize) {
    let res = state.verify_and_ingest_batch(events, IngestSource::PeerPull).await.unwrap();
    (res.accepted, res.rejected)
}

async fn dump_view(state: &AppState) -> Vec<String> {
    state
        .db
        .reader
        .with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT segment_id, video_id, cid, category, votes, vote_score, locked, hidden,
                        contributor_id, origin, author
                 FROM segments_view ORDER BY segment_id",
            )?;
            let cols = stmt.column_count();
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let mut line = String::new();
                for i in 0..cols {
                    line.push_str(&format!("{:?}|", r.get_ref(i)?));
                }
                out.push(line);
            }
            Ok(out)
        })
        .await
        .unwrap()
}

async fn hidden(state: &AppState, segment_id: &str) -> i64 {
    let id = segment_id.to_string();
    state
        .db
        .reader
        .with_conn(move |conn| Ok(conn.query_row("SELECT hidden FROM segments_view WHERE segment_id = ?1", [id], |r| r.get(0))?))
        .await
        .unwrap()
}

fn meta(db: &Path, key: &str) -> Option<String> {
    let conn = rusqlite::Connection::open(db).unwrap();
    conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).ok()
}

async fn close(state: AppState) {
    drop(state);
}

async fn total_skips(state: &AppState) -> u64 {
    let policy = state.stats_policy();
    state
        .db
        .reader
        .with_conn(move |conn| Ok(db_stats::query_total_stats_with_policy(conn, &policy)?.skips))
        .await
        .unwrap()
}

async fn stats_root(state: &AppState) -> String {
    let policy = state.stats_policy();
    state.db.reader.with_conn(move |conn| db_stats::query_stats_root_hash(conn, &policy)).await.unwrap()
}

async fn all_rollups(state: &AppState) -> Vec<SignedStatsRollup> {
    state
        .db
        .reader
        .with_conn(move |conn| {
            let mut stmt = conn.prepare("SELECT raw_json FROM stats_rollups ORDER BY stat_date, node_pubkey")?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(serde_json::from_str::<SignedStatsRollup>(&r.get::<_, String>(0)?)?);
            }
            Ok(out)
        })
        .await
        .unwrap()
}

fn day(offset_back: i64) -> String {
    day_index_to_cst_date(unix_ms_to_cst_day_index(now_unix_ms()) - offset_back)
}

// ---------------------------------------------------------------------------------------------
// 1. View consistency marker
// ---------------------------------------------------------------------------------------------

/// The marker `pending` is meant to survive until the view is repaired ("if the process dies in
/// between, or the recomputation fails, the next sweep or start sees it"). But a later trust change
/// that is recomputed successfully overwrites it with a digest, although the earlier change was
/// never applied to the view. From then on marker and snapshot agree and nothing repairs the row.
///
/// The failure of the first recomputation is injected with a trigger (stands for a full disk, an
/// I/O error, or SQLITE_BUSY because another process holds the database for more than 5 s).
#[tokio::test]
async fn a_failed_recomputation_is_not_forgotten_when_the_next_trust_change_succeeds() {
    let root = temp_dir("marker");
    let founder = NodeKeyPair::generate();
    let seeds = vec![founder.pubkey_hex()];
    let author = NodeKeyPair::generate();
    let seg_x = submit(&author, "BVmarkX", 30_000);
    let seg_y = submit(&author, "BVmarkY", 30_000);
    let hide_x = attest(&founder, TrustSubjectType::Segment, &seg_x.event_id, TrustAction::Hide);
    let hide_y = attest(&founder, TrustSubjectType::Segment, &seg_y.event_id, TrustAction::Hide);

    let reference = AppState::build(member_node_cfg(&root, "ref", &seeds)).unwrap();
    assert_eq!(ingest(&reference, vec![seg_x.clone(), seg_y.clone(), hide_x.clone(), hide_y.clone()]).await, (4, 0));

    let cfg = member_node_cfg(&root, "a", &seeds);
    let node = AppState::build(cfg.clone()).unwrap();
    assert_eq!(ingest(&node, vec![seg_x.clone(), seg_y.clone()]).await, (2, 0));

    {
        let conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
        conn.busy_timeout(Duration::from_secs(5)).unwrap();
        conn.execute_batch(&format!(
            "CREATE TRIGGER review3_fail BEFORE INSERT ON segments_view
             WHEN NEW.segment_id = '{}' AND NEW.hidden = 1
             BEGIN SELECT RAISE(ABORT, 'injected write failure'); END;",
            seg_x.event_id
        ))
        .unwrap();
    }
    let first = node.verify_and_ingest_batch(vec![hide_x.clone()], IngestSource::PeerPull).await;
    assert!(first.is_err(), "the injected failure did not fire: {first:?}");
    assert!(node.db.has_event(&hide_x.event_id), "the attestation itself is committed");
    assert_eq!(meta(&cfg.node.db_path, "view_trust_digest").as_deref(), Some("pending"));
    assert_eq!(hidden(&node, &seg_x.event_id).await, 0, "not recomputed yet");
    {
        let conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
        conn.busy_timeout(Duration::from_secs(5)).unwrap();
        conn.execute_batch("DROP TRIGGER review3_fail;").unwrap();
    }

    // Before the next once-a-minute sweep, another member attestation arrives (during a catch-up
    // sync attestations arrive page after page).
    assert_eq!(ingest(&node, vec![hide_y.clone()]).await, (1, 0));
    let marker = meta(&cfg.node.db_path, "view_trust_digest").unwrap_or_default();
    let digest = node.db.current_trust().digest();
    // The sweep, and a restart.
    let swept = node.db.refresh_trust_expiry().await.unwrap();
    let after_sweep = hidden(&node, &seg_x.event_id).await;
    close(node).await;
    let node = AppState::build(cfg).unwrap();
    let after_restart = hidden(&node, &seg_x.event_id).await;
    assert!(node.db.current_trust().is_segment_hidden(&seg_x.event_id));
    assert_eq!(
        dump_view(&node).await,
        dump_view(&reference).await,
        "same records on both nodes. After the second attestation the marker was {} (snapshot digest {}), \
         the sweep recomputed {swept} segments; hidden(X) after sweep = {after_sweep}, after restart = {after_restart}",
        if marker == "pending" { "still 'pending'".to_string() } else { format!("'{}…'", &marker[..12]) },
        &digest[..12],
    );
}

/// `import-genesis` rewrites `segments_view` rows to their plain genesis state and leaves a flag
/// that is only read at start. Run against the database of a running node (same file again, which
/// the importer accepts), the node serves the plain rows until it is restarted; the marker says
/// the view is fine and the sweep does nothing.
#[tokio::test]
async fn reimporting_the_same_genesis_under_a_running_node_keeps_the_view_right() {
    let root = temp_dir("reimport");
    let founder = NodeKeyPair::generate();
    let zip = root.join("database.zip");
    write_zip(
        &zip,
        &[(
            "sponsorTimes.csv",
            format!("{SPONSOR_TIMES_HEADER}BVone,10.0,40.0,0,0,one-1,{},1700000000000,0,sponsor,skip,Bilibili,600.0,0,0,,100,\n", hex_id(1)),
        )],
    );
    let cfg = member_node_cfg(&root, "a", &[founder.pubkey_hex()]);
    import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
    let node = AppState::build(cfg.clone()).unwrap();
    assert_eq!(ingest(&node, vec![attest(&founder, TrustSubjectType::Segment, "one-1", TrustAction::Hide)]).await, (1, 0));
    assert_eq!(hidden(&node, "one-1").await, 1);

    import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
    let swept = node.db.refresh_trust_expiry().await.unwrap();
    let marker_is_digest = meta(&cfg.node.db_path, "view_trust_digest") == Some(node.db.current_trust().digest());
    let running = hidden(&node, "one-1").await;
    close(node).await;
    let node = AppState::build(cfg).unwrap();
    let restarted = hidden(&node, "one-1").await;
    assert_eq!(
        (running, restarted),
        (1, 1),
        "a member hid the segment. After the re-import: hidden = {running} on the running node \
         (sweep recomputed {swept}, marker equals the snapshot digest: {marker_is_digest}), {restarted} after a restart"
    );
}

// ---------------------------------------------------------------------------------------------
// 2. Event log vs network proof-of-work
// ---------------------------------------------------------------------------------------------

/// Setting events aside is committed in its own transactions, long before the fingerprint of the
/// definition they were aligned to is written (after the whole view repair). If the start under a
/// mistaken definition is interrupted in between (the operator sees the warning and presses
/// Ctrl-C, a crash, a kill) and the old definition is restored, the stored fingerprint matches
/// again, nothing is put back, and nothing repairs the view.
///
/// The interrupted start is reproduced by running exactly the step it had completed.
#[tokio::test]
async fn an_interrupted_start_under_another_definition_leaves_no_trace_once_the_old_one_is_back() {
    let root = temp_dir("aside");
    let cfg = node_cfg(&root, "a"); // 8 / 6 bits
    let node = AppState::build(cfg.clone()).unwrap();
    let author = NodeKeyPair::generate();
    let seg = (0..)
        .map(|i| submit(&author, "BVaside", 1_000 + i * 50_000))
        .find(|e| {
            let id = hex::decode(&e.event_id).unwrap();
            (u32::from(id[0]) << 8 | u32::from(id[1])).leading_zeros() - 16 < 12
        })
        .unwrap();
    assert_eq!(ingest(&node, vec![seg.clone()]).await, (1, 0));
    close(node).await;

    let mut stricter = cfg.clone();
    stricter.network.submit_pow_bits = 12;
    {
        let mut conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
        let net = NetworkParams::resolve(&stricter.network, "none").unwrap();
        let moved = bsb_mesh::db::repo::align_events_with_network_pow(&mut conn, &net, true).unwrap();
        assert_eq!(moved, (1, 0));
        // ... and here the process stops: no repair, no `materialize_fingerprint`.
    }

    let node = AppState::build(cfg.clone()).unwrap();
    let (in_log, served) = (node.db.has_event(&seg.event_id), node.db.has_segment(&seg.event_id));
    let aside: i64 = {
        let conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
        conn.query_row("SELECT COUNT(*) FROM events_set_aside", [], |r| r.get(0)).unwrap()
    };
    assert!(
        in_log && aside == 0,
        "back under the definition the event satisfies: in the log = {in_log}, still set aside = {aside}, \
         segment row still in the served view = {served}"
    );
}

// ---------------------------------------------------------------------------------------------
// 3. Statistics
// ---------------------------------------------------------------------------------------------

/// A node refuses every rollup signed with its own key that a peer hands it. After its database is
/// rebuilt (lost disk; or "start from an empty database", which the genesis importer itself
/// advises) the node therefore never gets its own published history back: its peers keep counting
/// those days, it does not, and the two stats roots differ for good.
#[tokio::test]
async fn a_node_whose_database_was_rebuilt_ends_up_with_the_same_totals_as_its_peers() {
    let root = temp_dir("rebuilt");
    let key_a = NodeKeyPair::load_or_create(&node_cfg(&root, "a").node.node_key_path).unwrap();
    let seeds = vec![key_a.pubkey_hex()];
    let (cfg_a, cfg_b) = (member_node_cfg(&root, "a", &seeds), member_node_cfg(&root, "b", &seeds));
    let a = AppState::build(cfg_a.clone()).unwrap();
    let b = AppState::build(cfg_b).unwrap();
    let seg = submit(&NodeKeyPair::generate(), "BVrebuilt", 30_000);
    for n in [&a, &b] {
        assert_eq!(ingest(n, vec![seg.clone()]).await, (1, 0));
    }
    // Three days ago node A counted five skips and published them; B has the report.
    a.db.flush_views(vec![(day(3), seg.event_id.clone(), 5)], 2_000).await.unwrap();
    a.recover_unsigned_local_rollups().await;
    let res = b.verify_and_merge_rollups(all_rollups(&a).await).await.unwrap();
    assert_eq!((res.accepted, res.rejected), (1, 0));
    assert_eq!((total_skips(&a).await, total_skips(&b).await), (5, 5));
    close(a).await;

    // Node A's database is rebuilt; the node key is kept (it is what makes the node a member).
    for suffix in ["", "-wal", "-shm"] {
        let mut p = cfg_a.node.db_path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(p));
    }
    let a = AppState::build(cfg_a).unwrap();
    assert_eq!(a.node_kp.pubkey_hex(), key_a.pubkey_hex());
    assert_eq!(ingest(&a, vec![seg.clone()]).await, (1, 0));
    // A syncs with B and is handed everything B holds.
    let res = a.verify_and_merge_rollups(all_rollups(&b).await).await.unwrap();
    let (skips_a, skips_b) = (total_skips(&a).await, total_skips(&b).await);
    let roots_equal = stats_root(&a).await == stats_root(&b).await;
    assert_eq!(
        skips_a, skips_b,
        "A was offered B's whole rollup table (accepted {}, duplicates {}, rejected {}); \
         A shows {skips_a} skips, B shows {skips_b}; stats roots equal: {roots_equal}",
        res.accepted, res.duplicates, res.rejected
    );
}

/// What a node publishes for a day must never lower the counter of a segment it still lists:
/// peers count that as misbehaviour of the author ("equivocation"). With the daily cap clipping
/// the tail of the list, an honest busy node does exactly that as soon as one segment overtakes
/// another.
#[tokio::test]
async fn a_busy_honest_node_never_publishes_a_lower_counter_for_a_listed_segment() {
    let root = temp_dir("lowered");
    let key_a = NodeKeyPair::load_or_create(&node_cfg(&root, "a").node.node_key_path).unwrap();
    let seeds = vec![key_a.pubkey_hex()];
    let cfg_a = member_node_cfg(&root, "a", &seeds);
    let a = AppState::build(cfg_a.clone()).unwrap();
    let b = AppState::build(member_node_cfg(&root, "b", &seeds)).unwrap();
    let author = NodeKeyPair::generate();
    let segs: Vec<SignedEvent> = (0..11u64).map(|i| submit(&author, &format!("BVlow{i:02}"), 30_000)).collect();
    for n in [&a, &b] {
        assert_eq!(ingest(n, segs.clone()).await, (11, 0));
    }
    let today = unix_ms_to_cst_date(now_unix_ms());
    // Nine segments at the per-segment cap (450,000), one at 30,000, one at 25,000: 505,000 raw.
    let mut items: Vec<(String, String, u64)> = segs[..9].iter().map(|s| (today.clone(), s.event_id.clone(), 50_000)).collect();
    items.push((today.clone(), segs[9].event_id.clone(), 30_000));
    items.push((today.clone(), segs[10].event_id.clone(), 25_000));
    a.db.flush_views(items, 2_000).await.unwrap();
    a.recover_unsigned_local_rollups().await;
    let rev1 = all_rollups(&a).await.pop().unwrap();
    let of = |r: &SignedStatsRollup, id: &str| r.entries.iter().find(|e| e.segment_id == id).map(|e| e.skips).unwrap_or(0);
    let res = b.verify_and_merge_rollups(vec![rev1.clone()]).await.unwrap();
    assert_eq!((res.accepted, res.rejected, res.equivocations), (1, 0, 0), "{:?}", res.errors);

    // Ten thousand more skips of the tenth segment.
    tokio::time::sleep(Duration::from_millis(20)).await;
    a.db.flush_views(vec![(today.clone(), segs[9].event_id.clone(), 10_000)], 2_000).await.unwrap();
    a.recover_unsigned_local_rollups().await;
    let rev2 = all_rollups(&a).await.pop().unwrap();
    assert_eq!(rev2.rev, rev1.rev + 1);
    let res = b.verify_and_merge_rollups(vec![rev2.clone()]).await.unwrap();
    let (before, after) = (of(&rev1, &segs[10].event_id), of(&rev2, &segs[10].event_id));
    assert_eq!(
        res.equivocations, 0,
        "nobody skipped less: the eleventh segment was published as {before}, then as {after}; \
         the peer counted {} equivocation(s) against the honest node",
        res.equivocations
    );
}

async fn spawn_test_node(mut cfg: Config) -> (AppState, String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.node.listen = addr.to_string();
    cfg.node.public_url = url.clone();
    cfg.node.trusted_proxies = vec!["127.0.0.1".into()];
    let state = AppState::build(cfg).unwrap();
    let router = build_router(state.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    (state, url, handle)
}

/// With the 30-day window gone, "read the peer's rollups again from the start while the roots
/// differ" means the peer's whole history, every 30 minutes. And the roots differ in normal
/// operation: whenever this node has signed a report of its own that the peer has not fetched yet.
#[tokio::test]
async fn being_one_report_ahead_does_not_make_a_node_download_its_peers_whole_history_again() {
    let root = temp_dir("reread");
    let key_a = NodeKeyPair::load_or_create(&node_cfg(&root, "a").node.node_key_path).unwrap();
    let key_b = NodeKeyPair::load_or_create(&node_cfg(&root, "b").node.node_key_path).unwrap();
    let seeds = vec![key_a.pubkey_hex(), key_b.pubkey_hex()];
    let (a, url_a, h_a) = spawn_test_node(member_node_cfg(&root, "a", &seeds)).await;
    let (b, _url_b, h_b) = spawn_test_node(member_node_cfg(&root, "b", &seeds)).await;
    let seg = submit(&NodeKeyPair::generate(), "BVreread", 30_000);
    for n in [&a, &b] {
        assert_eq!(ingest(n, vec![seg.clone()]).await, (1, 0));
    }
    // Node A has published reports for forty past days (each signed on its own day).
    const DAYS: i64 = 40;
    let base_now = now_unix_ms();
    for d in 1..=DAYS {
        let past_ts = base_now.saturating_sub(((d + 60) as u64) * 86_400_000);
        let past_day = unix_ms_to_cst_date(past_ts);
        let r = SignedStatsRollup::build_and_sign(
            &a.node_kp,
            past_day,
            1,
            past_ts,
            vec![bsb_mesh::protocol::DailySkipEntry {
                segment_id: seg.event_id.clone(),
                skips: 3,
            }],
            0,
        )
        .unwrap();
        assert!(a
            .db
            .store_local_rollup(
                r,
                a.node_kp.suite(),
                a.node_kp.public_key_bytes().to_vec(),
            )
            .await
            .unwrap());
    }
    assert!(b.peers.add_discovered(&url_a));

    assert_eq!(sync_one_peer_stats_rollups(&b, &url_a).await.unwrap(), DAYS as usize);
    let cursor_caught_up = b.peers.rollup_cursor(&url_a);
    assert_eq!(sync_one_peer_stats_rollups(&b, &url_a).await.unwrap(), 0);
    assert_eq!(b.peers.rollup_cursor(&url_a), cursor_caught_up, "roots equal: nothing to do");

    // Node B signs a report of its own. A has not fetched it yet.
    b.db.flush_views(vec![(day(0), seg.event_id.clone(), 1)], 2_000).await.unwrap();
    b.recover_unsigned_local_rollups().await;
    let dup0 = b.metrics.rollups_duplicates.load(Ordering::Relaxed);
    assert_eq!(sync_one_peer_stats_rollups(&b, &url_a).await.unwrap(), 0);
    let cursor_after = b.peers.rollup_cursor(&url_a);
    assert_eq!(sync_one_peer_stats_rollups(&b, &url_a).await.unwrap(), 0);
    let reread = b.metrics.rollups_duplicates.load(Ordering::Relaxed) - dup0;
    h_a.abort();
    h_b.abort();
    assert_eq!(
        (cursor_after, reread),
        (cursor_caught_up, 0),
        "B had everything A has (cursor {cursor_caught_up}). One report of its own later its cursor on A \
         is {cursor_after} and the next round downloaded and verified {reread} of A's old reports again \
         (all days since the beginning; repeated every 30 minutes for as long as the roots differ)"
    );
}

// ---------------------------------------------------------------------------------------------
// 5. Membership rule
// ---------------------------------------------------------------------------------------------

/// After a rebuild the node numbers its reports from 1 again, while its peers hold a higher
/// revision for the same day: they ignore what it publishes until it has signed more often than
/// before, and then replace the larger numbers by the smaller ones.
#[tokio::test]
async fn after_a_rebuild_a_nodes_new_reports_reach_its_peers() {
    let root = temp_dir("rev");
    let key_a = NodeKeyPair::load_or_create(&node_cfg(&root, "a").node.node_key_path).unwrap();
    let seeds = vec![key_a.pubkey_hex()];
    let (cfg_a, cfg_b) = (member_node_cfg(&root, "a", &seeds), member_node_cfg(&root, "b", &seeds));
    let a = AppState::build(cfg_a.clone()).unwrap();
    let b = AppState::build(cfg_b).unwrap();
    let seg = submit(&NodeKeyPair::generate(), "BVrev", 30_000);
    for n in [&a, &b] {
        assert_eq!(ingest(n, vec![seg.clone()]).await, (1, 0));
    }
    for n in [5u64, 1, 1] {
        tokio::time::sleep(Duration::from_millis(15)).await;
        a.db.flush_views(vec![(day(0), seg.event_id.clone(), n)], 2_000).await.unwrap();
        a.recover_unsigned_local_rollups().await;
    }
    let before = all_rollups(&a).await;
    assert_eq!((before.len(), before[0].rev), (1, 3));
    b.verify_and_merge_rollups(before).await.unwrap();
    assert_eq!((total_skips(&a).await, total_skips(&b).await), (7, 7));
    close(a).await;
    for suffix in ["", "-wal", "-shm"] {
        let mut p = cfg_a.node.db_path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(p));
    }
    let a = AppState::build(cfg_a).unwrap();
    assert_eq!(ingest(&a, vec![seg.clone()]).await, (1, 0));
    // Two more skips today, counted and published by the rebuilt node as revision 1. Its peer
    // still holds revision 3 and ignores that; so far the two differ.
    a.db.flush_views(vec![(day(0), seg.event_id.clone(), 2)], 2_000).await.unwrap();
    a.recover_unsigned_local_rollups().await;
    assert_eq!(all_rollups(&a).await[0].rev, 1);
    // The next sync hands the node its own earlier report back. It takes its word back (never
    // counting less than it once published), signs the day again as revision 4, and its peer
    // accepts that.
    let own_old = all_rollups(&b).await;
    assert_eq!(a.verify_and_merge_rollups(own_old).await.unwrap().accepted, 1);
    a.recover_unsigned_local_rollups().await;
    let after = all_rollups(&a).await;
    assert_eq!(after[0].rev, 4);
    let res = b.verify_and_merge_rollups(after.clone()).await.unwrap();
    let (skips_a, skips_b) = (total_skips(&a).await, total_skips(&b).await);
    assert!(
        res.accepted == 1 && skips_a == skips_b && skips_a >= 7,
        "the rebuilt node published rev {} for today; its peer holds rev 3 and answered accepted={} duplicates={}; \
         A shows {skips_a} skips, B shows {skips_b}",
        after[0].rev, res.accepted, res.duplicates
    );
}

#[test]
fn import_refuses_other_values_and_more_rows_and_leaves_the_database_as_it_was() {
    let root = temp_dir("mix");
    let db = root.join("n").join("bsb-mesh.db");
    let row = |id: &str, votes: i64| {
        format!("BVm{id},10.0,40.0,{votes},0,{id},{},1700000000000,0,sponsor,skip,Bilibili,600.0,0,0,,100,\n", hex_id(1))
    };
    let mk = |name: &str, rows: &[(&str, i64)]| {
        let p = root.join(name);
        let mut csv = String::from(SPONSOR_TIMES_HEADER);
        for (id, votes) in rows {
            csv.push_str(&row(id, *votes));
        }
        write_zip(&p, &[("sponsorTimes.csv", csv)]);
        p
    };
    let full = mk("full.zip", &[("a", 1), ("b", 2)]);
    let changed = mk("changed.zip", &[("a", 1), ("b", 3)]);
    let more = mk("more.zip", &[("a", 1), ("b", 2), ("c", 0)]);
    let subset = mk("subset.zip", &[("a", 1)]);
    let state = |db: &Path| -> (i64, i64, i64, String) {
        let conn = rusqlite::Connection::open(db).unwrap();
        (
            conn.query_row("SELECT COUNT(*) FROM segments_view WHERE has_genesis_base = 1", [], |r| r.get(0)).unwrap(),
            conn.query_row("SELECT base_votes FROM segments_view WHERE segment_id = 'b' AND has_genesis_base = 1", [], |r| r.get(0)).unwrap(),
            conn.query_row("SELECT votes FROM segments_view WHERE segment_id = 'b'", [], |r| r.get(0)).unwrap(),
            bsb_mesh::db::genesis::compute_genesis_fingerprint(&conn).unwrap().unwrap(),
        )
    };
    let fp = import_database_zip(&db, &full, None).unwrap().genesis_hash;
    let before = state(&db);
    assert_eq!(before.3, fp);
    assert!(import_database_zip(&db, &changed, None).is_err(), "same rows, other values");
    assert_eq!(state(&db), before);
    assert!(import_database_zip(&db, &more, None).is_err(), "a superset");
    assert_eq!(state(&db), before);
    assert!(import_database_zip(&db, &changed, Some(&fp)).is_err());
    assert_eq!(state(&db), before);
    // A subset changes nothing in the tables and is taken as "the same data again".
    let again = import_database_zip(&db, &subset, Some(&fp)).unwrap();
    assert_eq!(again.genesis_hash, fp);
    assert_eq!(state(&db), before);
}

/// Upgrade leftover: the one-time migration republishes the rollups the node signed with the old
/// version as they are. The old version did not clamp what it signed, so a busy past day can be a
/// rollup no peer accepts (above the caps). The upgraded node goes on counting it (clamped at query
/// time), every other node counts nothing for that day, and nothing ever re-signs it.
#[tokio::test]
async fn an_upgraded_node_does_not_count_an_old_report_of_its_own_that_no_peer_accepts() {
    use bsb_mesh::protocol::DailySkipEntry;
    let root = temp_dir("oldrollup");
    let key_a = NodeKeyPair::load_or_create(&node_cfg(&root, "a").node.node_key_path).unwrap();
    let seeds = vec![key_a.pubkey_hex()];
    let cfg_a = member_node_cfg(&root, "a", &seeds);
    let a = AppState::build(cfg_a.clone()).unwrap();
    let b = AppState::build(member_node_cfg(&root, "b", &seeds)).unwrap();
    let seg = submit(&NodeKeyPair::generate(), "BVoldroll", 30_000);
    for n in [&a, &b] {
        assert_eq!(ingest(n, vec![seg.clone()]).await, (1, 0));
    }
    close(a).await;
    // The database as the old version left it: raw counters in `daily_skip_counters` under the
    // node's own key, and the rollup it signed from them (80,000 skips of one segment in a day).
    let old_day = day(2);
    let signed_at = now_unix_ms() - 2 * 86_400_000;
    let old = SignedStatsRollup::build_and_sign(
        &key_a,
        old_day.clone(),
        1,
        signed_at,
        vec![DailySkipEntry { segment_id: seg.event_id.clone(), skips: 80_000 }],
        0,
    )
    .unwrap();
    {
        let conn = rusqlite::Connection::open(&cfg_a.node.db_path).unwrap();
        conn.execute("DELETE FROM meta WHERE key = 'local_skip_counters_v'", []).unwrap();
        conn.execute(
            "INSERT INTO daily_skip_counters (stat_date, node_pubkey, segment_id, skip_count, updated_at) VALUES (?1, ?2, ?3, 80000, ?4)",
            rusqlite::params![old_day, key_a.pubkey_hex(), seg.event_id, signed_at as i64 - 1000],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO stats_rollups (stat_date, node_pubkey, rev, updated_at, rollup_hash, raw_json, recv_seq) VALUES (?1, ?2, 1, ?3, ?4, ?5, 1)",
            rusqlite::params![old_day, key_a.pubkey_hex(), signed_at as i64, old.rollup_hash, serde_json::to_string(&old).unwrap()],
        )
        .unwrap();
    }
    let a = AppState::build(cfg_a).unwrap();
    a.recover_unsigned_local_rollups().await;
    let res = b.verify_and_merge_rollups(all_rollups(&a).await).await.unwrap();
    let (skips_a, skips_b) = (total_skips(&a).await, total_skips(&b).await);
    assert_eq!(
        skips_a, skips_b,
        "B was offered everything A holds (accepted {}, rejected {}: {:?}); A shows {skips_a}, B shows {skips_b}",
        res.accepted, res.rejected, res.errors
    );
}

#[tokio::test]
async fn cursor_zero_with_matching_roots_advances_all_three_cursors_without_refetching() {
    use bsb_mesh::federation::{
        sync_one_peer_node_census, sync_one_peer_profiles, FedNodeCensusPage, FedProfilesPage,
        FedStatsRollupsPage,
    };
    use bsb_mesh::protocol::{
        DailySkipEntry, NodeCensusEntry, NodeReachability, SignedDisplayProfile,
        SignedNodeCensusRollup,
    };

    let root = temp_dir("cursor0_match");
    let key_a = NodeKeyPair::load_or_create(&node_cfg(&root, "a").node.node_key_path).unwrap();
    let key_b = NodeKeyPair::load_or_create(&node_cfg(&root, "b").node.node_key_path).unwrap();
    let seeds = vec![key_a.pubkey_hex(), key_b.pubkey_hex()];
    let (a, url_a, h_a) = spawn_test_node(member_node_cfg(&root, "a", &seeds)).await;
    let (b, _url_b, h_b) = spawn_test_node(member_node_cfg(&root, "b", &seeds)).await;

    let seg = submit(&NodeKeyPair::generate(), "BVcursor0", 30_000);
    for n in [&a, &b] {
        assert_eq!(ingest(n, vec![seg.clone()]).await, (1, 0));
    }

    let base_now = now_unix_ms();
    for d in 1..=5i64 {
        let ts = base_now.saturating_sub(((d + 10) as u64) * 86_400_000);
        let stat_day = unix_ms_to_cst_date(ts);
        let sr = SignedStatsRollup::build_and_sign(
            &a.node_kp,
            stat_day.clone(),
            1,
            ts,
            vec![DailySkipEntry {
                segment_id: seg.event_id.clone(),
                skips: 5,
            }],
            0,
        )
        .unwrap();
        assert!(a
            .db
            .store_local_rollup(
                sr,
                a.node_kp.suite(),
                a.node_kp.public_key_bytes().to_vec(),
            )
            .await
            .unwrap());

        let mut cr = SignedNodeCensusRollup::build_and_sign(
            &a.node_kp,
            stat_day,
            1,
            ts,
            vec![NodeCensusEntry {
                node_pubkey: a.node_kp.pubkey_hex(),
                bridge_pubkey: a.bridge_kp.pubkey_hex(),
                suite: a.node_kp.suite(),
                version: "0.1.1".into(),
                reachability: NodeReachability::Public,
                public_url: "https://a.example.com".into(),
                last_seen_ms: ts,
                bridge_pubkey_b64: String::new(),
                bridge_bind_sig: String::new(),
            }],
            0,
        )
        .unwrap();
        cr.pubkey = Some(a.node_kp.public_key_b64().to_string());
        assert_eq!(
            a.verify_and_merge_node_census_rollups(vec![cr])
                .await
                .unwrap()
                .accepted,
            1
        );
    }

    let prof_a =
        SignedDisplayProfile::build_and_sign_pubkey(&a.node_kp, "anchor-a", 1, base_now, SUBMIT_BITS)
            .unwrap();
    let prof_b =
        SignedDisplayProfile::build_and_sign_pubkey(&b.node_kp, "anchor-b", 1, base_now, SUBMIT_BITS)
            .unwrap();
    assert_eq!(
        a.verify_and_merge_remote_display_profiles(vec![prof_a, prof_b])
            .await
            .unwrap()
            .accepted,
        2
    );

    assert!(b.peers.add_discovered(&url_a));
    b.peers
        .record_peer_services(&url_a, vec!["Bilibili".to_string()]);

    // Initial catch-up populates B so both nodes share identical roots.
    assert_eq!(sync_one_peer_stats_rollups(&b, &url_a).await.unwrap(), 5);
    assert_eq!(sync_one_peer_node_census(&b, &url_a).await.unwrap(), 5);
    assert_eq!(sync_one_peer_profiles(&b, &url_a).await.unwrap(), 2);

    let caught_rollup_seq = b.peers.rollup_cursor(&url_a);
    let caught_census_seq = b.peers.census_cursor(&url_a);
    let caught_profiles_seq = b.peers.profiles_cursor(&url_a);
    assert!(caught_rollup_seq >= 5);
    assert!(caught_census_seq >= 5);
    assert!(caught_profiles_seq >= 2);

    // Simulate process restart / 24h rewind / 3-node mesh where cursors start at 0 while roots already match.
    b.peers.set_rollup_cursor(&url_a, 0);
    b.peers.set_census_cursor(&url_a, 0);
    b.peers.set_profiles_cursor(&url_a, 0);

    // Verify server-side conditional short-circuit returns 0 records under atomic snapshot when view & root match,
    // and refuses to short-circuit when `expect_view` differs.
    let trust_b = b.db.current_trust();
    let anchors_view = trust_b.members_digest();
    let profiles_view = trust_b.profiles_trust_digest();
    let policy_b = b.stats_policy();
    let stats_root = b
        .db
        .reader
        .with_db({
            let p = policy_b.clone();
            move |conn| {
                db_stats::query_stats_root_hash_for_services(
                    conn,
                    &p,
                    Some(&["Bilibili".to_string()]),
                )
            }
        })
        .await
        .unwrap();
    let census_root = b
        .db
        .reader
        .with_db(move |conn| bsb_mesh::db::node_census::query_nodes_root_hash(conn, &policy_b))
        .await
        .unwrap();
    let (_, profiles_root) = b
        .db
        .reader
        .with_db(move |conn| bsb_mesh::db::profiles::query_profiles_summary(conn, &trust_b))
        .await
        .unwrap();

    let sp: FedStatsRollupsPage = b
        .http
        .get(format!(
            "{url_a}/fed/v1/stats/rollups?since_date=2020-01-01&since_seq=0&services=Bilibili&if_none_match_root={stats_root}&expect_view={anchors_view}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(sp.snapshot_atomic);
    assert!(sp.rollups.is_empty(), "matching root + view must short-circuit to 0 rows");
    assert_eq!(sp.latest_seq, caught_rollup_seq);

    let sp_mismatch_view: FedStatsRollupsPage = b
        .http
        .get(format!(
            "{url_a}/fed/v1/stats/rollups?since_date=2020-01-01&since_seq=0&services=Bilibili&if_none_match_root={stats_root}&expect_view=mismatched"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sp_mismatch_view.rollups.len(), 5, "mismatched view must not short-circuit");

    let cp: FedNodeCensusPage = b
        .http
        .get(format!(
            "{url_a}/fed/v1/stats/nodes?since_date=2020-01-01&since_seq=0&if_none_match_root={census_root}&expect_view={anchors_view}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(cp.snapshot_atomic);
    assert!(cp.rollups.is_empty());
    assert_eq!(cp.latest_seq, caught_census_seq);

    let pp: FedProfilesPage = b
        .http
        .get(format!(
            "{url_a}/fed/v1/profiles?since_seq=0&limit=200&if_none_match_root={profiles_root}&expect_view={profiles_view}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(pp.snapshot_atomic);
    assert!(pp.profiles.is_empty());
    assert_eq!(pp.latest_seq, caught_profiles_seq);

    // Client sync passes from cursor=0 must advance cursors to `latest_seq` immediately with 0 duplicate merges.
    let dup_before = b.metrics.rollups_duplicates.load(Ordering::Relaxed);
    assert_eq!(sync_one_peer_stats_rollups(&b, &url_a).await.unwrap(), 0);
    assert_eq!(sync_one_peer_node_census(&b, &url_a).await.unwrap(), 0);
    assert_eq!(sync_one_peer_profiles(&b, &url_a).await.unwrap(), 0);
    let dup_after = b.metrics.rollups_duplicates.load(Ordering::Relaxed);

    assert_eq!(dup_after - dup_before, 0, "must not re-merge historical rollups");
    assert_eq!(b.peers.rollup_cursor(&url_a), caught_rollup_seq);
    assert_eq!(b.peers.census_cursor(&url_a), caught_census_seq);
    assert_eq!(b.peers.profiles_cursor(&url_a), caught_profiles_seq);

    // Verify profile cursor rewinds immediately when trust digest changes (e.g. bound bridge added).
    assert!(
        !b.peers.rewind_profiles_cursor(&url_a, 0, &format!("{profiles_view}|{profiles_view}")),
        "unchanged trust digest within 24h must not rewind"
    );
    assert!(
        b.peers.rewind_profiles_cursor(&url_a, 0, "changed_trust_digest"),
        "changed trust digest must immediately rewind profile cursor"
    );
    assert_eq!(b.peers.profiles_cursor(&url_a), 0);

    h_a.abort();
    h_b.abort();
}

#[tokio::test]
async fn dashboard_v012_pagination_mega_contributor_monitor_and_cache_warmup() {
    use bsb_mesh::protocol::{
        NodeCensusEntry, NodeReachability, SignedDisplayProfile, SignedNodeCensusRollup,
    };

    let root = temp_dir("v012_dash");
    let cfg_init = node_cfg(&root, "a");
    let key_a = NodeKeyPair::load_or_create(&cfg_init.node.node_key_path).unwrap();
    let seeds = vec![key_a.pubkey_hex()];
    let cfg_a = member_node_cfg(&root, "a", &seeds);

    // 1. Seed >5,000 genesis segments (5,100) for `mega_uid` so it exercises the >5,000-row
    // O(1) `genesis_stats_contributors` + cached `ViewDelta` fast-path!
    let mega_uid = hex_id(0xdead_beef);
    let mut csv_body = String::from(SPONSOR_TIMES_HEADER);
    for i in 0..5_100u32 {
        csv_body.push_str(&format!(
            "BVmega{:04},0.0,20.0,1,0,gen-mega-{i:04},{mega_uid},1700000000000,10,sponsor,skip,Bilibili,600.0,0,0,,100,\n",
            i % 200
        ));
    }
    let zip_path = root.join("mega_genesis.zip");
    write_zip(
        &zip_path,
        &[
            ("sponsorTimes.csv", csv_body),
            (
                "userNames.csv",
                format!("userID,userName\n{mega_uid},创世超级标注王\n"),
            ),
        ],
    );
    import_database_zip(&cfg_a.node.db_path, &zip_path, None).unwrap();

    let (a, url_a, h_a) = spawn_test_node(cfg_a).await;
    let base_now = a.now_ms();
    let today = unix_ms_to_cst_date(base_now);

    // 2. Register node `a` + its bound bridge in daily node census, plus signed display profiles
    // for node `a` ("bsb-mesh02") and bridged legacy contributor `bot_uid` ("主网自动标注bot").
    let mut cr = SignedNodeCensusRollup::build_and_sign(
        &a.node_kp,
        today,
        1,
        base_now,
        vec![NodeCensusEntry {
            node_pubkey: a.node_kp.pubkey_hex(),
            bridge_pubkey: a.bridge_kp.pubkey_hex(),
            suite: a.node_kp.suite(),
            version: "0.1.2".into(),
            reachability: NodeReachability::Public,
            public_url: "https://mesh02.example.com".into(),
            last_seen_ms: base_now,
            bridge_pubkey_b64: a.bridge_kp.public_key_b64().to_string(),
            bridge_bind_sig: a.own_bridge_bind_sig.clone(),
        }],
        0,
    )
    .unwrap();
    cr.pubkey = Some(a.node_kp.public_key_b64().to_string());
    assert_eq!(
        a.verify_and_merge_node_census_rollups(vec![cr])
            .await
            .unwrap()
            .accepted,
        1
    );

    // Vouch node `a`'s bridge key as a trusted bridge unit (same as mainnet anchors)
    assert_eq!(
        ingest(
            &a,
            vec![attest(
                &a.node_kp,
                TrustSubjectType::Pubkey,
                &a.bridge_kp.pubkey_hex(),
                TrustAction::Trust,
            )],
        )
        .await,
        (1, 0)
    );

    let mut prof_node =
        SignedDisplayProfile::build_and_sign_pubkey(&a.node_kp, "bsb-mesh02", 1, base_now, a.profile_pow_bits())
            .unwrap();
    prof_node.pubkey = Some(a.node_kp.public_key_b64().to_string());
    let bot_priv = "private-auto-labeler-secret-key-01";
    let mut prof_bot = SignedDisplayProfile::build_and_sign_legacy_user(
        &a.node_kp,
        bot_priv,
        "主网自动标注bot",
        1,
        base_now,
        a.profile_pow_bits(),
    )
    .unwrap();
    prof_bot.pubkey = Some(a.node_kp.public_key_b64().to_string());
    let bot_uid = prof_bot.subject_id.clone();
    let prof_res = a
        .verify_and_merge_remote_display_profiles(vec![prof_node, prof_bot])
        .await
        .unwrap();
    assert_eq!(prof_res.accepted, 2, "profile errors: {:?}", prof_res.errors);

    // 3. Submit 5 mainnet bridged segments for `mega_uid` (including an exact timestamp tie to test
    // keyset tie-breaking `(time_submitted_ms DESC, segment_id ASC)`), plus 1 bridged segment for `bot_uid`
    // and 1 native segment signed directly by `a.node_kp` (total 7 mainnet segments relayed/authored by node `a`).
    let mk_bridged = |uid: &str, vid: &str, start_ms: u64, ts_ms: u64| {
        SignedEvent::build_and_sign(
            &a.bridge_kp,
            EventOrigin::Bridge,
            EventKind::SegmentSubmit,
            serde_json::to_value(SegmentSubmitPayload {
                video_id: vid.into(),
                cid: "100".into(),
                start_ms,
                end_ms: start_ms + 15_000,
                video_duration_ms: 600_000,
                category: "sponsor".into(),
                action_type: "skip".into(),
                description: String::new(),
                service: "Bilibili".into(),
                legacy_user_hash: Some(uid.to_string()),
            })
            .unwrap(),
            ts_ms,
            SUBMIT_BITS,
        )
        .unwrap()
    };

    let t0 = base_now.saturating_sub(50_000);
    let mega_evs = vec![
        mk_bridged(&mega_uid, "BVmain01", 10_000, t0 + 1_000),
        mk_bridged(&mega_uid, "BVmain02", 20_000, t0 + 2_000),
        mk_bridged(&mega_uid, "BVmain03a", 30_000, t0 + 3_000),
        mk_bridged(&mega_uid, "BVmain03b", 40_000, t0 + 3_000), // exact timestamp tie!
        mk_bridged(&mega_uid, "BVmain04", 50_000, t0 + 4_000),
    ];
    assert_eq!(ingest(&a, mega_evs.clone()).await, (5, 0));

    let bot_ev = mk_bridged(&bot_uid, "BVbot999", 12_000, t0 + 5_000);
    let native_ev = SignedEvent::build_and_sign(
        &a.node_kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: "BVnative1".into(),
            cid: "100".into(),
            start_ms: 5_000,
            end_ms: 25_000,
            video_duration_ms: 600_000,
            category: "intro".into(),
            action_type: "skip".into(),
            description: String::new(),
            service: "Bilibili".into(),
            legacy_user_hash: None,
        })
        .unwrap(),
        t0 + 6_000,
        SUBMIT_BITS,
    )
    .unwrap();
    assert_eq!(ingest(&a, vec![bot_ev.clone(), native_ev.clone()]).await, (2, 0));

    // 4. Test Mega-Contributor (>5,000 genesis rows) fast-path + multi-page cursor pagination!
    let mut seen_mega_uuids = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0usize;
    loop {
        let cq = cursor
            .as_ref()
            .map(|c| format!("&cursor={c}"))
            .unwrap_or_default();
        let resp: serde_json::Value = a
            .http
            .get(format!(
                "{url_a}/api/contributionStats?publicUserID={mega_uid}&limit=2{cq}"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        pages += 1;
        assert_eq!(resp["userName"], "创世超级标注王");
        assert_eq!(resp["hasCustomName"], true);
        assert_eq!(resp["genesisCapped"], true);
        assert_eq!(resp["mainnetSubmissions"], 5);
        assert_eq!(resp["totalListedSubmissions"], 5);
        assert_eq!(resp["lifetime"]["submissions"], 5_105);
        assert_eq!(resp["lifetime"]["skips"], 51_000);
        // 5,100 genesis segments * 10 views * 20,000 ms = 1,020,000,000 ms
        assert_eq!(resp["lifetime"]["savedMs"], 1_020_000_000u64);

        let arr = resp["recentSubmissions"].as_array().unwrap();
        for item in arr {
            seen_mega_uuids.push(item["uuid"].as_str().unwrap().to_string());
        }
        if resp["hasMore"].as_bool().unwrap() {
            cursor = Some(resp["nextCursor"].as_str().unwrap().to_string());
        } else {
            assert!(resp.get("nextCursor").is_none());
            break;
        }
    }
    assert_eq!(pages, 3, "5 mainnet items at limit=2 must span 3 pages (2+2+1)");
    let mut expected_mega = mega_evs.clone();
    expected_mega.sort_by(|x, y| {
        y.created_at
            .cmp(&x.created_at)
            .then_with(|| x.event_id.cmp(&y.event_id))
    });
    let expected_mega_ids: Vec<String> = expected_mega.iter().map(|e| e.event_id.clone()).collect();
    assert_eq!(seen_mega_uuids, expected_mega_ids);

    // Invalid cursor must return 400 Bad Request
    let bad_cs = a
        .http
        .get(format!(
            "{url_a}/api/contributionStats?publicUserID={mega_uid}&cursor=badcursor"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_cs.status(), reqwest::StatusCode::BAD_REQUEST);

    // 5. Test Node Contribution cursor pagination across mixed native + bound-bridge segments & days=90!
    let node_pk = a.node_kp.pubkey_hex();
    let mut seen_node_uuids = Vec::new();
    let mut node_cursor: Option<String> = None;
    let mut node_pages = 0usize;
    loop {
        let cq = node_cursor
            .as_ref()
            .map(|c| format!("&cursor={c}"))
            .unwrap_or_default();
        let resp: serde_json::Value = a
            .http
            .get(format!(
                "{url_a}/api/nodeContribution?nodePubkey={node_pk}&days=90&limit=3{cq}"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        node_pages += 1;
        assert_eq!(resp["history"].as_array().unwrap().len(), 90);
        assert_eq!(resp["totalSegments"], 7);
        assert_eq!(resp["node"]["nodeName"], "bsb-mesh02");
        for item in resp["recentSegments"].as_array().unwrap() {
            seen_node_uuids.push(item["uuid"].as_str().unwrap().to_string());
        }
        if resp["hasMore"].as_bool().unwrap() {
            node_cursor = Some(resp["nextCursor"].as_str().unwrap().to_string());
        } else {
            assert!(resp.get("nextCursor").is_none());
            break;
        }
    }
    assert_eq!(node_pages, 3, "7 node segments at limit=3 must span 3 pages (3+3+1)");
    let mut expected_node = mega_evs;
    expected_node.push(bot_ev.clone());
    expected_node.push(native_ev.clone());
    expected_node.sort_by(|x, y| {
        y.created_at
            .cmp(&x.created_at)
            .then_with(|| x.event_id.cmp(&y.event_id))
    });
    let expected_node_ids: Vec<String> = expected_node.iter().map(|e| e.event_id.clone()).collect();
    assert_eq!(seen_node_uuids, expected_node_ids);

    // 6. Test Local Monitor (`GET /api/localMonitor`) recent_events author & relay bridge resolution!
    let mon: serde_json::Value = a
        .http
        .get(format!("{url_a}/api/localMonitor"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mon["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(mon["node_name"], "bsb-mesh02");
    let rec_evs = mon["recent_events"].as_array().unwrap();
    let bot_dto = rec_evs
        .iter()
        .find(|e| e["event_id"] == bot_ev.event_id)
        .expect("bridged bot event present in localMonitor");
    assert_eq!(bot_dto["actor_kind"], "user");
    assert_eq!(bot_dto["actor_id"], bot_uid);
    assert_eq!(bot_dto["actor_name"], "主网自动标注bot");
    assert_eq!(bot_dto["author_name"], "主网自动标注bot");
    assert_eq!(bot_dto["via_node_pubkey"], node_pk);
    assert_eq!(bot_dto["via_node_name"], "bsb-mesh02");

    let mega_dto = rec_evs
        .iter()
        .find(|e| e["video_id"] == "BVmain04")
        .expect("bridged genesis-named user event present in localMonitor");
    assert_eq!(mega_dto["actor_kind"], "user");
    assert_eq!(mega_dto["actor_id"], mega_uid);
    assert_eq!(mega_dto["actor_name"], "创世超级标注王");
    assert_eq!(mega_dto["via_node_pubkey"], node_pk);
    assert_eq!(mega_dto["via_node_name"], "bsb-mesh02");

    let nat_dto = rec_evs
        .iter()
        .find(|e| e["event_id"] == native_ev.event_id)
        .expect("native node event present in localMonitor");
    assert_eq!(nat_dto["actor_kind"], "node");
    assert_eq!(nat_dto["actor_id"], node_pk);
    assert_eq!(nat_dto["actor_name"], "bsb-mesh02");
    assert!(nat_dto.get("via_node_pubkey").is_none());

    // 7. Test background pre-warmer & immediate `stats_epoch` invalidation on `GenesisStatsBaseline` ViewDelta cache!
    bsb_mesh::api::stats::warm_dashboard_caches_once(&a).await;
    assert!(
        a.stats_cache.len() >= 10,
        "pre-warmer must populate hot dashboard cache keys (got {})",
        a.stats_cache.len()
    );
    let ov1: serde_json::Value = a
        .http
        .get(format!("{url_a}/api/overview?days=14"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ov1["totals"]["segments"], 5_107);

    // Ingesting one more segment bumps `stats_epoch`, which must immediately invalidate both
    // `AppState::stats_cache` and `GenesisStatsBaseline::view_delta_cache`!
    let extra_ev = mk_bridged(&bot_uid, "BVfresh01", 8_000, base_now);
    assert_eq!(ingest(&a, vec![extra_ev]).await, (1, 0));
    let ov2: serde_json::Value = a
        .http
        .get(format!("{url_a}/api/overview?days=14"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ov2["totals"]["segments"], 5_108);

    h_a.abort();
}
