//! Review 5 (independent reviewer of the fixes made after review 4): the reviewer's targeted
//! probes, kept as regression tests (the findings are fixed).
//! Each test asserts what docs/ANCHORS.md says; the `OBSERVED` lines show what the node does.
//! Helpers copied from tests/review_round4.rs.
#![allow(unused_imports, dead_code)]

use bsb_mesh::config::Config;
use bsb_mesh::council::CouncilRules;
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::IngestSource;
use bsb_mesh::protocol::{
    now_unix_ms, unix_ms_to_cst_date, CidMigratePayload, CouncilAppointPayload, DailySkipEntry,
    EventKind, EventOrigin, SegmentSubmitPayload, SegmentVotePayload, SignedEvent,
    SignedStatsRollup, TrustAction, TrustAttestPayload, TrustSubjectType, VoteType,
};
use bsb_mesh::state::AppState;
use bsb_mesh::trust::{Attestation, MembershipRules, TrustSnapshot};
use std::fs::File;
use std::io::Write;
use std::path::Path;
use zip::write::SimpleFileOptions;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;
const HEADER: &str = "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n";

fn temp_dir(tag: &str) -> crate::common::TempDir {
    crate::common::temp_dir(&format!("r5_{tag}"))
}

fn node_cfg(dir: &Path, name: &str, genesis: &[&NodeKeyPair], seeds: &[&NodeKeyPair]) -> Config {
    let mut cfg = Config::default();
    // (No notice period: the anchor list follows from the records alone, as these tests assume.)
    cfg.network.council_notice_secs = 0;
    let d = dir.join(name);
    std::fs::create_dir_all(&d).unwrap();
    cfg.node.db_path = d.join("bsb-mesh.db");
    cfg.node.node_key_path = d.join("node.key");
    cfg.node.bridge_key_path = d.join("bridge.key");
    cfg.node.read_pool_size = 2;
    cfg.federation.enabled = false;
    cfg.federation.reject_private_peers = false;
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg.network.submit_pow_bits = SUBMIT_BITS;
    cfg.network.vote_pow_bits = VOTE_BITS;
    cfg.network.genesis_keys = genesis.iter().map(|k| k.pubkey_hex()).collect();
    cfg.network.seed_keys = seeds.iter().map(|k| k.pubkey_hex()).collect();
    cfg
}

fn submit(kp: &NodeKeyPair, video: &str, category: &str, start_ms: u64) -> SignedEvent {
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
            category: category.into(),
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

fn vote(kp: &NodeKeyPair, target: &str, vt: VoteType, category: Option<&str>) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::SegmentVote,
        serde_json::to_value(SegmentVotePayload {
            target_uuid: target.into(),
            service: "Bilibili".into(),
            rev: 1,
            vote_type: vt,
            category: category.map(|c| c.to_string()),
            legacy_user_hash: None,
        })
        .unwrap(),
        now_unix_ms(),
        VOTE_BITS,
    )
    .unwrap()
}

fn attest(kp: &NodeKeyPair, st: TrustSubjectType, subject: &str, action: TrustAction, category: Option<&str>) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: st,
            subject_id: subject.into(),
            action,
            category: category.map(|c| c.to_string()),
            service: (st == TrustSubjectType::VideoCategory).then(|| "Bilibili".to_string()),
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

fn appoint(genesis: &NodeKeyPair, network_id: &str, seq: u64, anchors: &[&NodeKeyPair]) -> SignedEvent {
    let mut list: Vec<String> = anchors.iter().map(|k| k.pubkey_hex()).collect();
    list.sort();
    SignedEvent::build_and_sign(
        genesis,
        EventOrigin::Native,
        EventKind::CouncilAppoint,
        serde_json::to_value(CouncilAppointPayload { network: network_id.to_string(), epoch: seq, sub_epoch: 0, seq: 0, anchors: list, rules_version: None, delegate_keys: vec![], delegates_required: 0 }).unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap()
}

fn migrate(kp: &NodeKeyPair, video: &str, old: &str, new: &str) -> SignedEvent {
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
        crate::common::monotonic_now_ms(),
        SUBMIT_BITS,
    )
    .unwrap()
}

/// Ingest as records pulled from a peer; every one of them must be stored.
async fn pull(state: &AppState, events: Vec<SignedEvent>) {
    let n = events.len();
    let res = state.verify_and_ingest_batch(events, IngestSource::PeerPull).await.unwrap();
    assert_eq!((res.accepted, res.rejected), (n, 0), "{:?}", res.errors);
}

/// (cid, category, votes, hidden)
async fn seg(state: &AppState, id: &str) -> (String, String, i64, i64) {
    let id = id.to_string();
    state
        .db
        .reader
        .with_conn(move |conn| {
            Ok(conn.query_row(
                "SELECT cid, category, votes, hidden FROM segments_view WHERE segment_id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?)
        })
        .await
        .unwrap()
}

/// Empty the view and force the node to recompute everything at its next start.
fn force_from_scratch(db: &Path) {
    let conn = rusqlite::Connection::open(db).unwrap();
    conn.execute_batch(
        "DELETE FROM segments_view WHERE has_genesis_base = 0;
         UPDATE segments_view
         SET cid = '__scratch__',
             category = '__scratch__',
             votes = -999999,
             vote_score = -999999.0,
             locked = -1,
             hidden = -1
         WHERE has_genesis_base = 1;",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('rematerialize_all_on_start', '1')
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [],
    )
    .unwrap();
}

async fn restart(node: AppState, cfg: &Config, from_scratch: bool) -> AppState {
    drop(node);
    if from_scratch {
        force_from_scratch(&cfg.node.db_path);
    }
    AppState::build(cfg.clone()).unwrap()
}

fn write_zip(path: &Path, rows: &str) {
    let f = File::create(path).unwrap();
    let mut zw = zip::ZipWriter::new(f);
    zw.start_file("sponsorTimes.csv", SimpleFileOptions::default()).unwrap();
    zw.write_all(format!("{HEADER}{rows}").as_bytes()).unwrap();
    zw.finish().unwrap();
}

/// R5-1. ANCHORS.md 4.3 (new text): "With several anchor nodes a category therefore changes only
/// when k(n) units back the same new one", and the comment of network_rules 3e: "the crowd tips
/// none of these". The new head start of the original category is (k-1)*U + U/2; the crowd may
/// add up to U/2 to ANY category, also the original one. Original + crowd = (k-1)*U + 2*(U/2),
/// which equals k*U whenever U is even (n = 2..6, 10..24, 28..32), and the original category wins
/// a tie. So one throw-away key that votes for the ORIGINAL category keeps k(n) units from
/// changing it; with two anchor nodes that is all the units there are.
#[tokio::test]
async fn r5_1_one_free_key_vetoes_a_category_change_backed_by_k_units() {
    let root = temp_dir("r5_1");
    let k = NodeKeyPair::generate;
    let (a, b, c, author, free) = (k(), k(), k(), k(), k());

    // Two anchor nodes: both vote `intro`.
    let two = AppState::build(node_cfg(&root, "two", &[], &[&a, &b])).unwrap();
    let s = submit(&author, "BVveto", "sponsor", 30_000);
    let s_ctl = submit(&author, "BVctl", "sponsor", 30_000);
    pull(
        &two,
        vec![
            s.clone(),
            s_ctl.clone(),
            vote(&a, &s.event_id, VoteType::Category, Some("intro")),
            vote(&b, &s.event_id, VoteType::Category, Some("intro")),
            vote(&a, &s_ctl.event_id, VoteType::Category, Some("intro")),
            vote(&b, &s_ctl.event_id, VoteType::Category, Some("intro")),
        ],
    )
    .await;
    let before = seg(&two, &s.event_id).await.1;
    pull(&two, vec![vote(&free, &s.event_id, VoteType::Category, Some("sponsor"))]).await;
    let after = seg(&two, &s.event_id).await.1;
    let control = seg(&two, &s_ctl.event_id).await.1;

    // Three anchor nodes (k = 2): two units vote `intro`, the third says nothing.
    let three = AppState::build(node_cfg(&root, "three", &[], &[&a, &b, &c])).unwrap();
    pull(
        &three,
        vec![
            s.clone(),
            vote(&a, &s.event_id, VoteType::Category, Some("intro")),
            vote(&b, &s.event_id, VoteType::Category, Some("intro")),
        ],
    )
    .await;
    let three_before = seg(&three, &s.event_id).await.1;
    pull(&three, vec![vote(&free, &s.event_id, VoteType::Category, Some("sponsor"))]).await;
    let three_after = seg(&three, &s.event_id).await.1;

    eprintln!(
        "OBSERVED R5-1: two anchor nodes, both voted intro: category={before}; after ONE free key voted for \
         the original category: category={after} (control without the free key: {control}). \
         Three anchor nodes, two units voted intro: {three_before}; after the free key: {three_after}"
    );
    assert_eq!(before, "intro");
    assert_eq!(control, "intro");
    assert_eq!(after, "intro", "one free key undid a category change both anchor nodes voted for");
    assert_eq!(three_after, "intro", "one free key undid a category change k(3) = 2 units voted for");
}

/// R5-2. config.example.toml (new text): "Whatever the value, the crowd never takes a segment out
/// of service"; PROTOCOL.md: "freshly minted keys or bridges can never change a segment's
/// category by themselves". With a single anchor node (or none) the original category starts at
/// 1000 and the crowd's limit is `crowd_cap_milli` itself, which the network definition may set
/// up to 1_000_000. Above 1000 the crowd alone changes a category, and where the new category is
/// locked for the video the segment stops being served.
#[tokio::test]
async fn r5_2_crowd_alone_recategorises_into_a_locked_category_when_its_cap_is_above_one_vote() {
    let root = temp_dir("r5_2");
    let k = NodeKeyPair::generate;
    let (a, author, c1, c2) = (k(), k(), k(), k());
    let mut cfg = node_cfg(&root, "n1", &[], &[&a]);
    cfg.network.crowd_cap_milli = 2000;
    let n1 = AppState::build(cfg).unwrap();
    let s = submit(&author, "BVcap", "sponsor", 30_000);
    pull(
        &n1,
        vec![
            s.clone(),
            attest(&a, TrustSubjectType::VideoCategory, "BVcap", TrustAction::Lock, Some("intro")),
        ],
    )
    .await;
    assert_eq!(seg(&n1, &s.event_id).await.3, 0);
    pull(
        &n1,
        vec![
            vote(&c1, &s.event_id, VoteType::Category, Some("intro")),
            vote(&c2, &s.event_id, VoteType::Category, Some("intro")),
        ],
    )
    .await;
    let after = seg(&n1, &s.event_id).await;
    eprintln!("OBSERVED R5-2: single anchor node, crowd_cap_milli = 2000, two free keys voted intro: (cid, category, votes, hidden) = {after:?}");
    assert_eq!(after.1, "sponsor", "the crowd alone changed a category");
    assert_eq!(after.3, 0, "the crowd alone took a segment out of service");
}

/// R5-3. ANCHORS.md 4.3 (new text): "Which side of that line a segment is on is decided by full
/// votes of enough units, and by nothing else." The rule added by the fixes guards one direction
/// only: a single unit of several brings back a segment the genesis data left at -2.
#[tokio::test]
async fn r5_3_one_unit_of_two_brings_back_a_segment_the_genesis_data_left_at_minus_two() {
    let root = temp_dir("r5_3");
    let zip = root.join("database.zip");
    write_zip(
        &zip,
        &format!(
            "BVneg2,10.0,40.0,-2,0,neg-2,{u},1700000000000,5,sponsor,skip,Bilibili,600.0,0,0,,100,\n",
            u = format!("{:064x}", 1)
        ),
    );
    let k = NodeKeyPair::generate;
    let (a, b) = (k(), k());
    let cfg = node_cfg(&root, "two", &[], &[&a, &b]);
    import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
    let two = AppState::build(cfg).unwrap();
    let before = seg(&two, "neg-2").await.2;
    pull(&two, vec![vote(&a, "neg-2", VoteType::Up, None)]).await;
    let after = seg(&two, "neg-2").await.2;
    eprintln!("OBSERVED R5-3: genesis segment at -2 with two anchor nodes: votes={before}; after ONE anchor node voted up: votes={after} (served while votes > -2)");
    assert_eq!(before, -2);
    assert!(after <= -2, "one of two anchor nodes brought a segment back into service alone");
}

/// R5-4. The first day the statistics pages show, as it is SERVED
/// (`db::stats::collection_started_date`, not the node's own sticky value that review_round4's F8
/// test reads): the same on every node while an anchor node's report counts, and today once that
/// anchor node is replaced and no report counts, whatever the order of arrival and whatever
/// the node's own first day is.
#[tokio::test]
async fn r5_4_served_collection_start_follows_the_counted_reports() {
    let root = temp_dir("r5_4");
    let k = NodeKeyPair::generate;
    let (g, a, b, author) = (k(), k(), k(), k());
    let n1 = AppState::build(node_cfg(&root, "n1", &[&g], &[&a])).unwrap();
    let n2 = AppState::build(node_cfg(&root, "n2", &[&g], &[&a])).unwrap();
    let net = n1.db.network.network_id.clone();
    let s = submit(&author, "BVstat", "sponsor", 30_000);
    let past_day = unix_ms_to_cst_date(now_unix_ms() - 3 * 86_400_000);
    let report = SignedStatsRollup::build_and_sign(
        &a,
        past_day.clone(),
        1,
        now_unix_ms(),
        vec![DailySkipEntry { segment_id: s.event_id.clone(), skips: 5 }],
        0,
    )
    .unwrap();
    let replacement = appoint(&g, &net, 1, &[&b]);
    async fn served(n: &AppState) -> String {
        let policy = n.stats_policy();
        n.db.reader
            .with_conn(move |conn| bsb_mesh::db::stats::collection_started_date(conn, &policy, now_unix_ms()))
            .await
            .unwrap()
    }
    let today = unix_ms_to_cst_date(now_unix_ms());

    pull(&n1, vec![s.clone()]).await;
    assert_eq!(n1.verify_and_merge_rollups(vec![report.clone()]).await.unwrap().accepted, 1);
    let while_counted = served(&n1).await;
    pull(&n1, vec![replacement.clone()]).await;
    let after_replacement = served(&n1).await;
    pull(&n2, vec![s.clone(), replacement.clone()]).await;
    let r = n2.verify_and_merge_rollups(vec![report.clone()]).await.unwrap();
    assert_eq!((r.accepted, r.rejected), (0, 1));
    let other_order = served(&n2).await;
    eprintln!(
        "OBSERVED R5-4: served start while A's report counts = {while_counted}; after A was replaced = \
         {after_replacement}; node that saw the replacement first = {other_order}; node-local values: {} / {}",
        n1.db.collection_started_date(),
        n2.db.collection_started_date()
    );
    assert_eq!(while_counted, past_day);
    assert_eq!(after_replacement, today);
    assert_eq!(other_order, today);

    // A node whose own collecting started long ago (here: configured so) answers the same.
    let mut cfg3 = node_cfg(&root, "n3", &[&g], &[&a]);
    cfg3.stats.collection_started_date = "2020-05-05".to_string();
    let n3 = AppState::build(cfg3).unwrap();
    assert_eq!(n3.db.collection_started_date(), "2020-05-05", "its own first day, for its telemetry");
    pull(&n3, vec![s.clone()]).await;
    assert_eq!(served(&n3).await, today, "no report counts yet");
    assert_eq!(n3.verify_and_merge_rollups(vec![report.clone()]).await.unwrap().accepted, 1);
    assert_eq!(served(&n3).await, past_day);
    pull(&n3, vec![replacement.clone()]).await;
    assert_eq!(served(&n3).await, today);
}
