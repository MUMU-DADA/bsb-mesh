//! Regression tests from the second independent review (2026-12-09) of the "one network, one
//! result" change. Each was written by the reviewer to assert the intended property and failed
//! against the code as first written; the doc comments describe the defect that was found.

use bsb_mesh::config::Config;
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::stats as db_stats;
use bsb_mesh::db::IngestSource;
use bsb_mesh::protocol::{
    event_bucket4, now_unix_ms, unix_ms_to_cst_date, CidMigratePayload, DailySkipEntry, EventKind,
    EventOrigin, SegmentSubmitPayload, SegmentVotePayload, SignedEvent, SignedStatsRollup,
    TrustAction, TrustAttestPayload, TrustSubjectType, VoteType,
};
use bsb_mesh::state::AppState;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zip::write::SimpleFileOptions;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;

const SPONSOR_TIMES_HEADER: &str = "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n";

fn temp_dir(tag: &str) -> crate::common::TempDir {
    crate::common::temp_dir(&format!("r2_{tag}"))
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

fn submit_at(kp: &NodeKeyPair, video: &str, start_ms: u64, created_at: u64, bits: u32) -> SignedEvent {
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
        created_at,
        bits,
    )
    .unwrap()
}

fn submit(kp: &NodeKeyPair, video: &str, start_ms: u64) -> SignedEvent {
    submit_at(kp, video, start_ms, now_unix_ms(), SUBMIT_BITS)
}

#[allow(clippy::too_many_arguments)]
fn attest_full(
    kp: &NodeKeyPair,
    subject_type: TrustSubjectType,
    subject_id: &str,
    action: TrustAction,
    created_at: u64,
    expires_at: Option<u64>,
    bits: u32,
) -> SignedEvent {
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
            expires_at,
            subject_ids: Vec::new(),
        })
        .unwrap(),
        created_at,
        bits,
    )
    .unwrap()
}

fn cid_migrate(kp: &NodeKeyPair, video: &str, old: &str, new: &str, created_at: u64) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::SegmentCidMigrate,
        serde_json::to_value(CidMigratePayload {
            video_id: video.into(),
            old_cid: old.into(),
            new_cid: new.into(),
            service: "Bilibili".into(),
            reason: String::new(),
        })
        .unwrap(),
        created_at,
        SUBMIT_BITS,
    )
    .unwrap()
}

async fn ingest(state: &AppState, events: Vec<SignedEvent>, source: IngestSource) -> (usize, usize) {
    let res = state.verify_and_ingest_batch(events, source).await.unwrap();
    (res.accepted, res.rejected)
}

/// Every row and every column of the materialized result a node serves from.
async fn dump_view(state: &AppState) -> Vec<String> {
    state
        .db
        .reader
        .with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT segment_id, video_id, cid, hash_full, hash_prefix4, start_ms, end_ms,
                        video_duration_ms, category, action_type, description, service, author,
                        contributor_id, origin, votes, vote_score, locked, hidden, views,
                        time_submitted_ms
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

async fn seg_row(state: &AppState, segment_id: &str) -> (i64, i64, String) {
    let id = segment_id.to_string();
    state
        .db
        .reader
        .with_conn(move |conn| {
            Ok(conn.query_row(
                "SELECT votes, hidden, cid FROM segments_view WHERE segment_id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .await
        .unwrap()
}

/// Close a node (its writer thread joins synchronously on last drop).
async fn close(state: AppState) {
    drop(state);
}

/// Write an event row the way `repo::ingest_batch_tx` does (same columns), without anything else.
fn raw_insert_event(db_path: &Path, ev: &SignedEvent, target_uuid: Option<&str>) {
    let conn = rusqlite::Connection::open(db_path).unwrap();
    conn.execute(
        "INSERT INTO events (
            event_id, v, kind, origin, author, created_at, received_at, bucket4,
            payload_json, pow_nonce, sig, target_uuid, video_id, legacy_user_hash
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,NULL,NULL)",
        rusqlite::params![
            ev.event_id,
            ev.v as i64,
            ev.kind.as_str(),
            ev.origin.as_str(),
            ev.author,
            ev.created_at as i64,
            now_unix_ms() as i64,
            event_bucket4(&ev.event_id),
            serde_json::to_string(&ev.payload).unwrap(),
            ev.pow_nonce as i64,
            ev.sig,
            target_uuid,
        ],
    )
    .unwrap();
    if let Some(ref pk_b64) = ev.pubkey {
        if let Ok((suite, pk_bytes)) = bsb_mesh::crypto::decode_pubkey_b64(pk_b64) {
            conn.execute(
                "INSERT OR IGNORE INTO keys (key_id, suite, pubkey) VALUES (?1, ?2, ?3)",
                rusqlite::params![ev.author, suite as i64, pk_bytes],
            )
            .unwrap();
        }
    }
}

/// F-A. Arrival order still decides the result: two `segment.cid_migrate` events of members that
/// start from the same `old_cid`. From scratch the older one wins (applied in `created_at` order);
/// incrementally, whichever ARRIVED first wins, because the second one only marks segments dirty
/// that still sit on `old_cid` in the already-migrated view (repo.rs, `dirty_cid_migrations`).
#[tokio::test]
async fn cid_migrations_give_the_same_result_in_any_arrival_order() {
    let root = temp_dir("cid");
    let founder = NodeKeyPair::generate();
    let mut nodes = Vec::new();
    for name in ["a", "b"] {
        let mut cfg = node_cfg(&root, name);
        cfg.network.seed_keys = vec![founder.pubkey_hex()];
        nodes.push(AppState::build(cfg).unwrap());
    }
    let t0 = now_unix_ms() - 60_000;
    let seg = submit_at(&NodeKeyPair::generate(), "BVmig", 30_000, t0, SUBMIT_BITS);
    let early = cid_migrate(&founder, "BVmig", "100", "200", t0 + 1_000);
    let late = cid_migrate(&founder, "BVmig", "100", "300", t0 + 2_000);

    for (node, order) in [(&nodes[0], [&early, &late]), (&nodes[1], [&late, &early])] {
        assert_eq!(ingest(node, vec![seg.clone()], IngestSource::PeerPull).await, (1, 0));
        for ev in order {
            assert_eq!(ingest(node, vec![(*ev).clone()], IngestSource::PeerPull).await, (1, 0));
        }
    }
    let (cid_a, cid_b) = (
        seg_row(&nodes[0], &seg.event_id).await.2,
        seg_row(&nodes[1], &seg.event_id).await.2,
    );
    assert_eq!(
        dump_view(&nodes[0]).await,
        dump_view(&nodes[1]).await,
        "same three records, other arrival order: node a serves cid {cid_a}, node b serves cid {cid_b}"
    );
}

/// F-B. A trust change is committed together with the event, but the segments it affects are
/// recomputed only AFTER the commit, in separate transactions (repo.rs: `tx.commit()` and then
/// `rematerialize_dirty_from_trust_diff`). If the process dies in between (power loss, kill, the
/// writer's abort-on-panic) or that second step returns an error, nothing ever redoes it: at the
/// next start the "previous" snapshot is recompiled from the log, which already contains the
/// attestation, so the diff is empty.
///
/// The crash is simulated by putting the attestation's row into the `events` table exactly as the
/// committed transaction leaves it (a `hide` attestation marks no segment dirty inside the
/// transaction), with the node stopped.
#[tokio::test]
async fn view_is_repaired_after_a_crash_between_commit_and_recomputation() {
    let root = temp_dir("crash");
    let founder = NodeKeyPair::generate();
    let mk = |name: &str| {
        let mut cfg = node_cfg(&root, name);
        cfg.network.seed_keys = vec![founder.pubkey_hex()];
        cfg
    };
    let seg = submit(&NodeKeyPair::generate(), "BVcrash", 30_000);
    let hide = attest_full(
        &founder,
        TrustSubjectType::Segment,
        &seg.event_id,
        TrustAction::Hide,
        now_unix_ms(),
        None,
        SUBMIT_BITS,
    );

    // Reference node: no crash.
    let reference = AppState::build(mk("ref")).unwrap();
    assert_eq!(ingest(&reference, vec![seg.clone()], IngestSource::PeerPull).await, (1, 0));
    assert_eq!(ingest(&reference, vec![hide.clone()], IngestSource::PeerPull).await, (1, 0));
    assert_eq!(seg_row(&reference, &seg.event_id).await.1, 1, "hidden on the reference node");

    // Crashing node: the event is committed, the process dies before the rematerialization.
    let cfg = mk("crashed");
    let node = AppState::build(cfg.clone()).unwrap();
    assert_eq!(ingest(&node, vec![seg.clone()], IngestSource::PeerPull).await, (1, 0));
    close(node).await;
    raw_insert_event(&cfg.node.db_path, &hide, Some(&seg.event_id));

    let node = AppState::build(cfg.clone()).unwrap();
    assert!(node.db.current_trust().is_segment_hidden(&seg.event_id), "the rule itself is known");
    // Even another restart and an expiry sweep change nothing.
    node.db.refresh_trust_expiry().await.unwrap();
    close(node).await;
    let node = AppState::build(cfg).unwrap();
    assert_eq!(
        dump_view(&node).await,
        dump_view(&reference).await,
        "both nodes hold the same two records; the restarted one still serves the hidden segment"
    );
}

/// F-C. Rules can stop (or start) applying while a node is down. At the next start the view has to
/// follow, whatever happened in between. (The first version guessed the previous snapshot by
/// compiling with `now = 0` and missed changes; now the database records which snapshot the view
/// was last brought in line with.)
/// Here, while the node is down: a temporary hide expires (the segment must be served again), and
/// the temporary ban of a key expires (what that key submitted must be served again).
#[tokio::test]
async fn restart_across_an_expiry_leaves_no_stale_row() {
    let root = temp_dir("expiry");
    let founder = NodeKeyPair::generate();
    let submitter = NodeKeyPair::generate();
    let mut cfg = node_cfg(&root, "a");
    cfg.network.seed_keys = vec![founder.pubkey_hex()];

    let node = AppState::build(cfg.clone()).unwrap();
    let seg1 = submit(&NodeKeyPair::generate(), "BVexp1", 30_000);
    let seg2 = submit(&submitter, "BVexp2", 30_000);
    let t0 = now_unix_ms();
    let expires = t0 + 2_500;
    let events = vec![
        seg1.clone(),
        seg2.clone(),
        // seg1: hidden by the anchor node until `expires`.
        attest_full(&founder, TrustSubjectType::Segment, &seg1.event_id, TrustAction::Hide, t0, Some(expires), SUBMIT_BITS),
        // seg2: its submitter is banned until `expires`.
        attest_full(&founder, TrustSubjectType::Pubkey, &submitter.pubkey_hex(), TrustAction::Ban, t0, Some(expires), SUBMIT_BITS),
    ];
    assert_eq!(ingest(&node, events, IngestSource::PeerPull).await, (4, 0));
    assert_eq!(seg_row(&node, &seg1.event_id).await.1, 1, "temporary hide in force");
    assert_eq!(seg_row(&node, &seg2.event_id).await.1, 1, "its submitter is banned for now");

    // The node is down while both expire.
    close(node).await;
    let jump = expires.saturating_add(600).saturating_sub(now_unix_ms()).max(1);
    cfg.clock_offset_ms.fetch_add(jump, std::sync::atomic::Ordering::SeqCst);
    let node = AppState::build(cfg).unwrap();
    let trust = node.db.current_trust();
    assert!(!trust.is_segment_hidden(&seg1.event_id) && !trust.is_banned(&submitter.pubkey_hex()));
    assert_eq!(seg_row(&node, &seg1.event_id).await.1, 0, "the temporary hide expired while the node was down");
    assert_eq!(seg_row(&node, &seg2.event_id).await.1, 0, "the ban expired too, the segment is served again");
}

/// F-D. Upgrade: an old database can hold events without the proof-of-work the network now asks
/// of everyone (the old version exempted the node's own key, trusted authors and a trusted own
/// bridge, and the level was a per-node setting). Such events stay in the upgraded node's log and
/// count there, while every other node declines them for good. Here the old operator key, now on
/// the starting list, had hidden a segment with a zero-work attestation.
#[tokio::test]
async fn upgraded_database_drops_events_the_network_refuses() {
    let root = temp_dir("oldpow");
    let founder = NodeKeyPair::generate();
    let mk = |name: &str| {
        let mut cfg = node_cfg(&root, name);
        cfg.network.seed_keys = vec![founder.pubkey_hex()];
        cfg
    };
    let seg = submit(&NodeKeyPair::generate(), "BVold", 30_000);
    // An attestation as the old version produced it for its own key: no proof-of-work.
    let old_hide = loop {
        let ev = attest_full(&founder, TrustSubjectType::Segment, &seg.event_id, TrustAction::Hide, now_unix_ms(), None, 0);
        if hex::decode(&ev.event_id).unwrap()[0] != 0 {
            break ev;
        }
        std::thread::sleep(Duration::from_millis(2));
    };

    // The upgraded node: the event is already in its database (written by the old version).
    let cfg_old = mk("upgraded");
    let node = AppState::build(cfg_old.clone()).unwrap();
    assert_eq!(ingest(&node, vec![seg.clone()], IngestSource::PeerPull).await, (1, 0));
    close(node).await;
    raw_insert_event(&cfg_old.node.db_path, &old_hide, Some(&seg.event_id));
    {
        let conn = rusqlite::Connection::open(&cfg_old.node.db_path).unwrap();
        conn.execute(
            "UPDATE meta SET value = 'rules=2|bridge=x|bw=300|lc=2000|rc=1000' WHERE key = 'materialize_fingerprint'",
            [],
        )
        .unwrap();
    }
    let upgraded = AppState::build(cfg_old).unwrap();

    // Any other node of the same network: offered the very same two events by the upgraded node.
    let other = AppState::build(mk("other")).unwrap();
    assert_eq!(upgraded.db.network.network_id, other.db.network.network_id);
    let res = other
        .verify_and_ingest_batch(vec![seg.clone(), old_hide.clone()], IngestSource::PeerPull)
        .await
        .unwrap();
    assert_eq!((res.accepted, res.declined), (1, 1), "the zero-work event is declined, as designed");

    let (hidden_upgraded, hidden_other) = (
        seg_row(&upgraded, &seg.event_id).await.1,
        seg_row(&other, &seg.event_id).await.1,
    );
    assert_eq!(
        hidden_upgraded, hidden_other,
        "same network id, and the other node was offered everything the upgraded one has: \
         hidden={hidden_upgraded} on the upgraded node, hidden={hidden_other} on the other"
    );
}

fn member_node_cfg(root: &Path, name: &str, seed: &str) -> Config {
    let mut cfg = node_cfg(root, name);
    cfg.network.seed_keys = vec![seed.to_string()];
    cfg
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
    state
        .db
        .reader
        .with_conn(move |conn| db_stats::query_stats_root_hash(conn, &policy))
        .await
        .unwrap()
}

async fn own_rollups(state: &AppState) -> Vec<SignedStatsRollup> {
    let pk = state.node_kp.pubkey_hex();
    state
        .db
        .reader
        .with_conn(move |conn| {
            let mut stmt = conn.prepare("SELECT raw_json FROM stats_rollups WHERE node_pubkey = ?1")?;
            let mut rows = stmt.query([pk])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(serde_json::from_str::<SignedStatsRollup>(&r.get::<_, String>(0)?)?);
            }
            Ok(out)
        })
        .await
        .unwrap()
}

/// F-E. Statistics, "every node shows the same totals": a member node counts ALL of its own skip
/// counters, but publishes only the 2,000 most-skipped segments of a day (`ROLLUP_MAX_ENTRIES`).
/// Every other node can only count what was published, so the reporting node shows more than
/// anybody else as soon as more than 2,000 different segments were skipped on it in one day.
#[tokio::test]
async fn a_member_counts_of_itself_what_it_publishes() {
    let root = temp_dir("tail");
    let n_segments = bsb_mesh::network::ROLLUP_MAX_ENTRIES + 25;
    let zip = root.join("database.zip");
    let mut csv = String::from(SPONSOR_TIMES_HEADER);
    for i in 0..n_segments {
        csv.push_str(&format!(
            "BVt{i},10.0,40.0,0,0,tail-{i:05},{},1700000000000,0,sponsor,skip,Bilibili,600.0,0,0,,100,\n",
            hex_id(1)
        ));
    }
    write_zip(&zip, &[("sponsorTimes.csv", csv)]);

    // Node A is a member: its node key is on the starting list.
    let cfg_a0 = node_cfg(&root, "a");
    let key_a = NodeKeyPair::generate();
    key_a.save_to_file(&cfg_a0.node.node_key_path).unwrap();
    let mut cfg_a = member_node_cfg(&root, "a", &key_a.pubkey_hex());
    cfg_a.stats.max_views_per_ip_per_min = 0; // a door setting: no per-IP limit in this test
    let cfg_b = member_node_cfg(&root, "b", &key_a.pubkey_hex());
    for cfg in [&cfg_a, &cfg_b] {
        import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
    }
    let a = AppState::build(cfg_a).unwrap();
    let b = AppState::build(cfg_b).unwrap();
    assert_eq!(a.db.network.network_id, b.db.network.network_id);
    assert!(a.db.current_trust().is_trusted(&a.node_kp.pubkey_hex()));

    for i in 0..n_segments {
        let ip = format!("198.{}.{}.7", 18 + (i / 250), i % 250);
        assert!(a.record_view(&ip, &format!("tail-{i:05}")));
    }
    a.flush_view_buffer().await;
    let rollups = own_rollups(&a).await;
    assert_eq!(rollups.len(), 1);
    assert_eq!(rollups[0].entries.len(), bsb_mesh::network::ROLLUP_MAX_ENTRIES);

    let res = b.verify_and_merge_rollups(rollups).await.unwrap();
    assert_eq!((res.accepted, res.rejected), (1, 0));
    let (skips_a, skips_b) = (total_skips(&a).await, total_skips(&b).await);
    let roots_equal = stats_root(&a).await == stats_root(&b).await;
    assert_eq!(
        skips_a, skips_b,
        "b holds everything a published; a shows {skips_a} skips, b shows {skips_b} \
         (and stats_root_hash, which is supposed to reveal such a difference, is equal on both: {roots_equal})"
    );
}

/// F-F. Statistics: lifetime totals are summed over all days, but reports travel only inside a
/// 30-day window (`ROLLUP_MAX_AGE_DAYS`, checked against the receiver's clock). A node that joins
/// (or comes back) later can never obtain older reports, so it shows smaller totals for ever.
#[tokio::test]
async fn a_node_that_joins_later_reaches_the_same_totals() {
    let root = temp_dir("late");
    let zip = root.join("database.zip");
    write_zip(
        &zip,
        &[(
            "sponsorTimes.csv",
            format!(
                "{SPONSOR_TIMES_HEADER}BVlate,10.0,40.0,0,0,late-1,{},1700000000000,0,sponsor,skip,Bilibili,600.0,0,0,,100,\n",
                hex_id(1)
            ),
        )],
    );
    let cfg_a0 = node_cfg(&root, "a");
    let key_a = NodeKeyPair::generate();
    key_a.save_to_file(&cfg_a0.node.node_key_path).unwrap();
    let cfg_a = member_node_cfg(&root, "a", &key_a.pubkey_hex());
    let cfg_b = member_node_cfg(&root, "b", &key_a.pubkey_hex());
    for cfg in [&cfg_a, &cfg_b] {
        import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
    }
    let a = AppState::build(cfg_a).unwrap();

    // Forty days ago the member node counted five skips and signed its report for that day.
    let forty_days_ago_ms = now_unix_ms() - 40 * 86_400_000;
    let old_day = unix_ms_to_cst_date(forty_days_ago_ms);
    let old_rollup = SignedStatsRollup::build_and_sign(
        &key_a,
        old_day.clone(),
        1,
        forty_days_ago_ms,
        vec![DailySkipEntry {
            segment_id: "late-1".to_string(),
            skips: 5,
        }],
        0,
    )
    .unwrap();
    a.db.store_local_rollup(
        old_rollup,
        key_a.suite(),
        key_a.public_key_bytes().to_vec(),
    )
    .await
    .unwrap();
    let rollups = own_rollups(&a).await;
    assert_eq!(rollups.len(), 1);
    assert_eq!(rollups[0].stat_date, old_day);
    assert_eq!(total_skips(&a).await, 5);

    // Today a new node joins and is offered everything the member has.
    let b = AppState::build(cfg_b).unwrap();
    let res = b.verify_and_merge_rollups(rollups).await.unwrap();
    let (skips_a, skips_b) = (total_skips(&a).await, total_skips(&b).await);
    let roots_equal = stats_root(&a).await == stats_root(&b).await;
    assert_eq!(
        skips_a, skips_b,
        "the member's 40-day-old report: accepted={} rejected={} ({:?}); totals {skips_a} vs {skips_b}; \
         stats_root_hash equal on both: {roots_equal}",
        res.accepted, res.rejected, res.errors
    );
}

/// F-G. Genesis import is not atomic and not resumable. A file that fails part-way (here: a zip
/// with a VIP list but no sponsorTimes.csv; an interrupted run or a CSV error after the first
/// 50,000 rows does the same) leaves its rows in the real database. From then on the guard
/// against "mixing two snapshots" refuses the correct file as well.
#[test]
fn a_failed_import_leaves_nothing_behind() {
    let root = temp_dir("partial");
    let db = root.join("node").join("bsb-mesh.db");
    let broken = root.join("broken.zip");
    let good = root.join("good.zip");
    write_zip(&broken, &[("vipUsers.csv", format!("userID\n{}\n", hex_id(9)))]);
    write_zip(
        &good,
        &[
            (
                "sponsorTimes.csv",
                format!(
                    "{SPONSOR_TIMES_HEADER}BVg,10.0,40.0,0,0,g-1,{},1700000000000,0,sponsor,skip,Bilibili,600.0,0,0,,100,\n",
                    hex_id(1)
                ),
            ),
            ("vipUsers.csv", format!("userID\n{}\n", hex_id(9))),
        ],
    );
    assert!(import_database_zip(&db, &broken, None).is_err(), "the broken file is refused");
    let second = import_database_zip(&db, &good, None);
    assert!(
        second.is_ok(),
        "after the failed attempt the correct file is refused too: {}",
        second.err().map(|e| e.to_string()).unwrap_or_default()
    );
}

/// F-H. The stored fingerprint is trusted at start-up instead of being recomputed. A node that
/// was started once without genesis data stores "none"; a failed import afterwards leaves genesis
/// rows behind (here the VIP list, which decides vote weights) while the node goes on to announce
/// the network of genesis "none".
#[tokio::test]
async fn fingerprint_follows_the_tables_at_startup() {
    let root = temp_dir("stalefp");
    let cfg = node_cfg(&root, "a");
    let node = AppState::build(cfg.clone()).unwrap();
    assert_eq!(*node.db.genesis_hash, "none");
    close(node).await;

    let broken = root.join("broken.zip");
    write_zip(&broken, &[("vipUsers.csv", format!("userID\n{}\n", hex_id(9)))]);
    assert!(import_database_zip(&cfg.node.db_path, &broken, None).is_err());

    let node = AppState::build(cfg.clone()).unwrap();
    let vips: i64 = {
        let conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
        conn.query_row("SELECT COUNT(*) FROM genesis_vip_users", [], |r| r.get(0)).unwrap()
    };
    let actual = {
        let conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
        bsb_mesh::db::genesis::compute_genesis_fingerprint(&conn)
            .unwrap()
            .unwrap_or_else(|| "none".to_string())
    };
    assert_eq!(
        *node.db.genesis_hash, actual,
        "the node announces genesis '{}' while its tables ({vips} VIP row) add up to another fingerprint",
        node.db.genesis_hash
    );
}

fn bridge_vote(bridge: &NodeKeyPair, target: &str, vt: VoteType, category: Option<&str>, legacy: &str) -> SignedEvent {
    SignedEvent::build_and_sign(
        bridge,
        EventOrigin::Bridge,
        EventKind::SegmentVote,
        serde_json::to_value(SegmentVotePayload {
            target_uuid: target.into(),
            service: "Bilibili".into(),
            rev: 1,
            vote_type: vt,
            category: category.map(|c| c.to_string()),
            legacy_user_hash: Some(legacy.to_string()),
        })
        .unwrap(),
        now_unix_ms(),
        VOTE_BITS,
    )
    .unwrap()
}

fn one_segment_zip(root: &Path, votes: i64) -> PathBuf {
    let zip = root.join("database.zip");
    write_zip(
        &zip,
        &[(
            "sponsorTimes.csv",
            format!(
                "{SPONSOR_TIMES_HEADER}BVone,10.0,40.0,{votes},0,one-1,{},1700000000000,0,sponsor,skip,Bilibili,600.0,0,0,,100,\n",
                hex_id(1)
            ),
        )],
    );
    zip
}

/// F-K. One legacy user, one vote? A legacy user is the same person at every bridge (the ID is
/// derived from their private ID, and `is_same_identity` already treats it that way for vouched
/// bridges), but votes are de-duplicated per `(bridge, legacy user)`. With two member bridges an
/// ordinary user who downvotes at both of them takes a fresh segment (0 votes) out of service
/// alone (2 x -1 = -2). The same goes for category votes (2 x 1000 beats the original's 1000).
#[tokio::test]
async fn one_legacy_user_is_one_voter_within_a_unit() {
    let root = temp_dir("dupvote");
    let founder = NodeKeyPair::generate();
    let zip = one_segment_zip(&root, 0);
    let cfg = member_node_cfg(&root, "a", &founder.pubkey_hex());
    import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
    let node = AppState::build(cfg).unwrap();

    let (bridge1, bridge2) = (NodeKeyPair::generate(), NodeKeyPair::generate());
    let user = hex_id(0x77); // an ordinary legacy user: not a VIP, not the submitter
    // Both bridges belong to the anchor node's unit: each side signed for the other.
    let mut events = vec![
        attest_full(&founder, TrustSubjectType::Pubkey, &bridge1.pubkey_hex(), TrustAction::Trust, now_unix_ms(), None, SUBMIT_BITS),
        attest_full(&founder, TrustSubjectType::Pubkey, &bridge2.pubkey_hex(), TrustAction::Trust, now_unix_ms(), None, SUBMIT_BITS),
        attest_full(&bridge1, TrustSubjectType::Pubkey, &founder.pubkey_hex(), TrustAction::Trust, now_unix_ms(), None, SUBMIT_BITS),
        attest_full(&bridge2, TrustSubjectType::Pubkey, &founder.pubkey_hex(), TrustAction::Trust, now_unix_ms(), None, SUBMIT_BITS),
    ];
    events.push(bridge_vote(&bridge1, "one-1", VoteType::Down, None, &user));
    assert_eq!(ingest(&node, events, IngestSource::PeerPull).await, (5, 0));
    assert_eq!(seg_row(&node, "one-1").await.0, -1, "one user, one downvote");

    // The same user repeats the downvote at the second member bridge.
    assert_eq!(
        ingest(&node, vec![bridge_vote(&bridge2, "one-1", VoteType::Down, None, &user)], IngestSource::PeerPull).await,
        (1, 0)
    );
    let votes = seg_row(&node, "one-1").await.0;
    assert_eq!(votes, -1, "the same legacy user counted once per bridge of one unit: votes = {votes} (-2 = no longer served)");
}

/// A freshly initialised node (`bsb-mesh init` puts the node's own key on the starting list of its
/// own network) behaves like a stand-alone server: it vouches for its own bridge, and a submitter's
/// own downvote through that bridge withdraws the segment at once, as in mainline.
#[tokio::test]
async fn freshly_initialised_node_lets_a_submitter_withdraw() {
    let root = temp_dir("defaults");
    let zip = one_segment_zip(&root, 0);
    let mut cfg = node_cfg(&root, "a");
    let own_key = NodeKeyPair::load_or_create(&cfg.node.node_key_path).unwrap();
    cfg.network.seed_keys = vec![own_key.pubkey_hex()]; // what `init` writes
    import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
    let node = AppState::build(cfg).unwrap();
    assert!(bsb_mesh::federation::vouch_for_own_bridge(&node).await.unwrap());
    let own_bridge = node.bridge_kp.clone();
    // The genesis submitter (legacy user 1), talking to this node's own bridge, downvotes their own segment.
    let ev = bridge_vote(&own_bridge, "one-1", VoteType::Down, None, &hex_id(1));
    assert_eq!(ingest(&node, vec![ev], IngestSource::Local).await, (1, 0));
    let votes = seg_row(&node, "one-1").await.0;
    assert!(votes <= -2, "the submitter's own downvote through the node's own bridge left votes = {votes}");
}

/// The marker that says "a trust change is committed but its segments are not recomputed yet" is
/// honoured by the periodic sweep and by the next start, whichever comes first. (This is the state
/// a node is in if it dies, or the recomputation fails, right after an attestation was committed.)
#[tokio::test]
async fn a_pending_view_is_repaired_by_the_sweep_and_by_the_next_start() {
    let root = temp_dir("pending");
    let founder = NodeKeyPair::generate();
    let cfg = member_node_cfg(&root, "a", &founder.pubkey_hex());
    let node = AppState::build(cfg.clone()).unwrap();
    let seg = submit(&NodeKeyPair::generate(), "BVpend", 30_000);
    let hide = attest_full(&founder, TrustSubjectType::Segment, &seg.event_id, TrustAction::Hide, now_unix_ms(), None, SUBMIT_BITS);
    assert_eq!(ingest(&node, vec![seg.clone(), hide], IngestSource::PeerPull).await, (2, 0));
    assert_eq!(seg_row(&node, &seg.event_id).await.1, 1);

    let break_view = |db: &Path| {
        let conn = rusqlite::Connection::open(db).unwrap();
        conn.execute("UPDATE segments_view SET hidden = 0 WHERE segment_id = ?1", [&seg.event_id]).unwrap();
        conn.execute("UPDATE meta SET value = 'pending' WHERE key = 'view_trust_digest'", []).unwrap();
    };

    // Running node: the next sweep repairs it.
    break_view(&cfg.node.db_path);
    assert_eq!(seg_row(&node, &seg.event_id).await.1, 0);
    assert!(node.db.refresh_trust_expiry().await.unwrap() >= 1);
    assert_eq!(seg_row(&node, &seg.event_id).await.1, 1);
    assert_eq!(node.db.refresh_trust_expiry().await.unwrap(), 0, "and then it is settled");

    // Stopped node: the next start repairs it.
    close(node).await;
    break_view(&cfg.node.db_path);
    let node = AppState::build(cfg).unwrap();
    assert_eq!(seg_row(&node, &seg.event_id).await.1, 1);
}

/// What a node signs is always something its peers accept: raw counters above the network's caps
/// are published clamped, and the node counts of itself exactly that.
#[tokio::test]
async fn a_busy_day_is_published_within_the_caps() {
    use bsb_mesh::network::{ROLLUP_MAX_SKIPS_PER_NODE_DAY, ROLLUP_MAX_SKIPS_PER_SEGMENT};
    let root = temp_dir("caps");
    let mut cfg_a = node_cfg(&root, "a");
    let key_a = NodeKeyPair::load_or_create(&cfg_a.node.node_key_path).unwrap();
    cfg_a.network.seed_keys = vec![key_a.pubkey_hex()];
    let mut cfg_b = node_cfg(&root, "b");
    cfg_b.network.seed_keys = vec![key_a.pubkey_hex()];
    let a = AppState::build(cfg_a.clone()).unwrap();
    let b = AppState::build(cfg_b).unwrap();

    let author = NodeKeyPair::generate();
    let segs: Vec<SignedEvent> = (0..12u64).map(|i| submit(&author, &format!("BVcap{i:02}"), 30_000)).collect();
    for n in [&a, &b] {
        assert_eq!(ingest(n, segs.clone(), IngestSource::PeerPull).await, (12, 0));
    }
    // Eleven segments at 49,000 skips each plus one at 80,000: one entry above the per-segment
    // cap, and 619,000 in total, above the per-node daily cap.
    let today = bsb_mesh::protocol::unix_ms_to_cst_date(now_unix_ms());
    {
        let conn = rusqlite::Connection::open(&cfg_a.node.db_path).unwrap();
        for (i, s) in segs.iter().enumerate() {
            let n: i64 = if i == 0 { 80_000 } else { 49_000 };
            conn.execute(
                "INSERT INTO local_skip_counters (stat_date, segment_id, skip_count, updated_at) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![today, s.event_id, n, now_unix_ms() as i64],
            )
            .unwrap();
        }
    }
    a.recover_unsigned_local_rollups().await;
    let published = own_rollups(&a).await;
    assert_eq!(published.len(), 1);
    assert!(published[0].max_entry_skips() <= ROLLUP_MAX_SKIPS_PER_SEGMENT);
    assert!(published[0].total_skips() <= ROLLUP_MAX_SKIPS_PER_NODE_DAY);
    assert_eq!(published[0].total_skips(), ROLLUP_MAX_SKIPS_PER_NODE_DAY, "as much as the cap allows");

    let res = b.verify_and_merge_rollups(published).await.unwrap();
    assert_eq!((res.accepted, res.rejected), (1, 0), "{:?}", res.errors);
    assert_eq!(total_skips(&a).await, total_skips(&b).await);
    assert_eq!(total_skips(&a).await, ROLLUP_MAX_SKIPS_PER_NODE_DAY);
    assert_eq!(stats_root(&a).await, stats_root(&b).await);
}

/// Events that do not carry the proof-of-work of the network definition a node switches to are set
/// aside, not deleted: they stop counting, and come back if the definition allows them again.
/// (Found on the upgrade test: a node that used to run with a lower level than the default must
/// not lose its log just because it was started once before its operator wrote `[network]`.)
#[tokio::test]
async fn events_set_aside_come_back_when_the_definition_allows_them() {
    let root = temp_dir("aside");
    let cfg = node_cfg(&root, "a"); // 8 / 6 bits
    let node = AppState::build(cfg.clone()).unwrap();
    // A submission with at least 8 but fewer than 12 leading zero bits.
    let author = NodeKeyPair::generate();
    let seg = (0..)
        .map(|i| submit(&author, "BVaside", 1_000 + i * 50_000))
        .find(|e| {
            let id = hex::decode(&e.event_id).unwrap();
            (u32::from(id[0]) << 8 | u32::from(id[1])).leading_zeros() - 16 < 12
        })
        .unwrap();
    assert_eq!(ingest(&node, vec![seg.clone()], IngestSource::PeerPull).await, (1, 0));
    assert!(node.db.has_event(&seg.event_id) && node.db.has_segment(&seg.event_id));
    close(node).await;

    let mut stricter = cfg.clone();
    stricter.network.submit_pow_bits = 12;
    let node = AppState::build(stricter).unwrap();
    assert!(!node.db.has_event(&seg.event_id), "not part of the log under this definition");
    assert!(!node.db.has_segment(&seg.event_id), "and not served");
    close(node).await;

    let node = AppState::build(cfg).unwrap();
    assert!(node.db.has_event(&seg.event_id) && node.db.has_segment(&seg.event_id), "put back");
    assert_eq!(seg_row(&node, &seg.event_id).await.1, 0);
}
