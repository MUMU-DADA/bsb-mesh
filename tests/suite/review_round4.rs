//! Review 4 (independent reviewer, 2026-12-09), rule set 4: the reviewer's reproductions, kept as
//! regression tests.
//!
//! Each test states what docs/ANCHORS.md promises and failed while the finding it belongs to was
//! present (all are fixed). The `OBSERVED:` lines (run with `--nocapture`) show what the node did.
//! Proof-of-work is lowered for speed; that is part of the test network's definition.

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
    crate::common::temp_dir(&format!("r4_{tag}"))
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

/// F1. ANCHORS.md 3.3: "everything a key ever signed counts with authority while that key is an
/// anchor node, also what it signed before it was appointed", and section 1: two nodes that hold
/// the same records give the same answer.
///
/// K is first a key in anchor A's unit (both signed `trust` for each other: the documented way
/// for an anchor node to answer for another key), then the genesis key appoints K as a third
/// anchor node. A cid migration signed by A and K is one signature of two before and two of
/// three after, so it must apply. K's standing is "carries authority" before and after, and
/// "more than half" is 2 before and after, so nothing marks the video for recomputation.
#[tokio::test]
async fn f1_unit_key_promoted_to_anchor_its_migration_signature_is_not_recounted() {
    let root = temp_dir("f1");
    let k = NodeKeyPair::generate;
    let (g, a, b, kk, stranger) = (k(), k(), k(), k(), k());
    let cfg1 = node_cfg(&root, "n1", &[&g], &[&a, &b]);
    let cfg2 = node_cfg(&root, "n2", &[&g], &[&a, &b]);
    let n1 = AppState::build(cfg1.clone()).unwrap();
    let n2 = AppState::build(cfg2.clone()).unwrap();
    let net = n1.db.network.network_id.clone();
    assert_eq!(net, n2.db.network.network_id);

    let s = submit(&stranger, "BVmig", "sponsor", 30_000);
    let records = vec![
        s.clone(),
        attest(&a, TrustSubjectType::Pubkey, &kk.pubkey_hex(), TrustAction::Trust, None),
        attest(&kk, TrustSubjectType::Pubkey, &a.pubkey_hex(), TrustAction::Trust, None),
        migrate(&a, "BVmig", "100", "200"),
        migrate(&kk, "BVmig", "100", "200"),
    ];
    let appointment = appoint(&g, &net, 1, &[&a, &b, &kk]);

    // Node 1: the records, then the appointment. Node 2: the appointment, then the records.
    pull(&n1, records.clone()).await;
    assert_eq!(n1.db.current_trust().unit(&kk.pubkey_hex()), Some(a.pubkey_hex().as_str()));
    assert_eq!(seg(&n1, &s.event_id).await.0, "100", "one of two anchor nodes signed");
    pull(&n1, vec![appointment.clone()]).await;
    pull(&n2, vec![appointment.clone()]).await;
    pull(&n2, records.clone()).await;
    for n in [&n1, &n2] {
        let t = n.db.current_trust();
        assert_eq!(t.anchors.len(), 3);
        assert!(t.is_anchor(&kk.pubkey_hex()));
    }
    assert!(n1.db.current_trust().diff_affected(&n2.db.current_trust()).is_empty());

    let stored1 = seg(&n1, &s.event_id).await.0;
    let stored2 = seg(&n2, &s.event_id).await.0;
    let n1 = restart(n1, &cfg1, false).await;
    let after_restart = seg(&n1, &s.event_id).await.0;
    let n1 = restart(n1, &cfg1, true).await;
    let scratch = seg(&n1, &s.event_id).await.0;
    eprintln!(
        "OBSERVED F1: node1 stored cid={stored1}, node1 after a plain restart cid={after_restart}, \
         node1 from scratch cid={scratch}, node2 (appointment first) cid={stored2}"
    );
    assert_eq!(scratch, "200", "two of three anchor nodes signed the migration");
    assert_eq!(stored1, scratch, "node 1's stored view differs from its own recomputation");
    assert_eq!(stored1, stored2, "two nodes with the same records serve different results");
}

/// F1b. The other direction (ANCHORS.md 3.3: "nothing a key signed counts with authority once it
/// is no longer an anchor node"). K is one of three anchor nodes and, with A, signed a cid
/// migration (two of three: applies). The genesis key replaces K by C. A and K had signed `trust`
/// for each other, so K is now a key in A's unit: it still "carries authority" as far as the
/// diff is concerned, but its migration signature no longer counts.
#[tokio::test]
async fn f1b_anchor_demoted_into_a_unit_its_migration_signature_keeps_counting() {
    let root = temp_dir("f1b");
    let k = NodeKeyPair::generate;
    let (g, a, b, c, kk, stranger) = (k(), k(), k(), k(), k(), k());
    let cfg = node_cfg(&root, "n1", &[&g], &[&a, &b, &kk]);
    let n1 = AppState::build(cfg.clone()).unwrap();
    let net = n1.db.network.network_id.clone();

    let s = submit(&stranger, "BVmig", "sponsor", 30_000);
    pull(
        &n1,
        vec![
            s.clone(),
            attest(&a, TrustSubjectType::Pubkey, &kk.pubkey_hex(), TrustAction::Trust, None),
            attest(&kk, TrustSubjectType::Pubkey, &a.pubkey_hex(), TrustAction::Trust, None),
            migrate(&a, "BVmig", "100", "200"),
            migrate(&kk, "BVmig", "100", "200"),
        ],
    )
    .await;
    assert_eq!(seg(&n1, &s.event_id).await.0, "200", "two of three anchor nodes signed");
    pull(&n1, vec![appoint(&g, &net, 1, &[&a, &b, &c])]).await;
    let t = n1.db.current_trust();
    assert!(!t.is_anchor(&kk.pubkey_hex()));
    assert_eq!(t.unit(&kk.pubkey_hex()), Some(a.pubkey_hex().as_str()), "K is now a key in A's unit");

    let stored = seg(&n1, &s.event_id).await.0;
    let n1 = restart(n1, &cfg, true).await;
    let scratch = seg(&n1, &s.event_id).await.0;
    eprintln!("OBSERVED F1b: stored cid={stored}, from scratch cid={scratch}");
    assert_eq!(scratch, "100", "only one of the three anchor nodes in force signed");
    assert_eq!(stored, scratch, "the stored view differs from the recomputation");
}

/// F1c. The single-anchor privilege of ANCHORS.md 4.5 ("submissions by its own key pass a locked
/// category") must end when the key is no longer the anchor node. A is the anchor node and K the
/// key in its unit; the genesis key appoints K in A's place. Both keep "authority" (A is now the
/// key in K's unit), there is one anchor node before and after, the lock is in force before and
/// after (both signed it): nothing marks A's submission for recomputation.
#[tokio::test]
async fn f1c_single_anchor_replaced_by_its_unit_key_keeps_the_lock_exemption() {
    let root = temp_dir("f1c");
    let k = NodeKeyPair::generate;
    let (g, a, kk) = (k(), k(), k());
    let cfg = node_cfg(&root, "n1", &[&g], &[&a]);
    let n1 = AppState::build(cfg.clone()).unwrap();
    let net = n1.db.network.network_id.clone();

    let s = submit(&a, "BVlk", "sponsor", 30_000);
    pull(
        &n1,
        vec![
            attest(&a, TrustSubjectType::Pubkey, &kk.pubkey_hex(), TrustAction::Trust, None),
            attest(&kk, TrustSubjectType::Pubkey, &a.pubkey_hex(), TrustAction::Trust, None),
            attest(&a, TrustSubjectType::VideoCategory, "BVlk", TrustAction::Lock, Some("sponsor")),
            attest(&kk, TrustSubjectType::VideoCategory, "BVlk", TrustAction::Lock, Some("sponsor")),
            s.clone(),
        ],
    )
    .await;
    assert_eq!(seg(&n1, &s.event_id).await.3, 0, "the single anchor node's own key passes the lock");
    pull(&n1, vec![appoint(&g, &net, 1, &[&kk])]).await;
    let t = n1.db.current_trust();
    assert!(t.is_anchor(&kk.pubkey_hex()) && !t.is_anchor(&a.pubkey_hex()));
    assert!(t.is_category_locked("Bilibili", "BVlk", "sponsor"));

    let stored = seg(&n1, &s.event_id).await.3;
    let n1 = restart(n1, &cfg, true).await;
    let scratch = seg(&n1, &s.event_id).await.3;
    eprintln!("OBSERVED F1c: stored hidden={stored}, from scratch hidden={scratch}");
    assert_eq!(scratch, 1, "A is not the anchor node any more: its submission is behind the lock");
    assert_eq!(stored, scratch, "the stored view differs from the recomputation");
}

/// F2. ANCHORS.md section 1: "with more than one anchor node, no single one can hide a segment
/// ... or take a segment out of service with votes of its own", and 4.3: fewer than k(n) units
/// cannot do it "not even with the whole crowd on their side".
///
/// Category votes are cut to the unit cap (1000 with 2 to 6 anchor nodes) and the crowd to half
/// of it (500); the original category holds 1000. One anchor node plus ONE throw-away key is
/// 1500 > 1000: the segment changes category. Where that category is locked for the video, the
/// segment is no longer served.
#[tokio::test]
async fn f2_one_anchor_and_a_throwaway_key_recategorise_and_hide_a_segment() {
    let root = temp_dir("f2");
    let k = NodeKeyPair::generate;
    let (a, b, author, throwaway) = (k(), k(), k(), k());
    let cfg = node_cfg(&root, "n1", &[], &[&a, &b]);
    let n1 = AppState::build(cfg).unwrap();

    let s_locked_video = submit(&author, "BVcat", "sponsor", 30_000);
    let s_plain_video = submit(&author, "BVfree", "sponsor", 30_000);
    pull(
        &n1,
        vec![
            s_locked_video.clone(),
            s_plain_video.clone(),
            // Both anchor nodes locked (BVcat, intro): a decision of the majority.
            attest(&a, TrustSubjectType::VideoCategory, "BVcat", TrustAction::Lock, Some("intro")),
            attest(&b, TrustSubjectType::VideoCategory, "BVcat", TrustAction::Lock, Some("intro")),
        ],
    )
    .await;
    assert_eq!(seg(&n1, &s_locked_video.event_id).await.3, 0);

    // Anchor node A alone.
    pull(
        &n1,
        vec![
            vote(&a, &s_locked_video.event_id, VoteType::Category, Some("intro")),
            vote(&a, &s_plain_video.event_id, VoteType::Category, Some("intro")),
        ],
    )
    .await;
    let alone = (seg(&n1, &s_locked_video.event_id).await, seg(&n1, &s_plain_video.event_id).await);
    // ... and one key anybody can make.
    pull(
        &n1,
        vec![
            vote(&throwaway, &s_locked_video.event_id, VoteType::Category, Some("intro")),
            vote(&throwaway, &s_plain_video.event_id, VoteType::Category, Some("intro")),
        ],
    )
    .await;
    let with_one_key = (seg(&n1, &s_locked_video.event_id).await, seg(&n1, &s_plain_video.event_id).await);
    eprintln!(
        "OBSERVED F2: anchor A alone: (cid, category, votes, hidden) = {:?} / {:?}; \
         A plus one throw-away key: {:?} / {:?}",
        alone.0, alone.1, with_one_key.0, with_one_key.1
    );
    assert_eq!(with_one_key.1 .1, "sponsor", "one of two anchor nodes (plus a free key) changed a category");
    assert_eq!(with_one_key.0 .3, 0, "one of two anchor nodes (plus a free key) took a segment out of service");
}

/// F3. ANCHORS.md section 5: the genesis key "is the last word. Whoever holds it can replace
/// every anchor node", and 3.1: an appointment "is stored and passed on by every node whether or
/// not it counts".
///
/// A genesis key is not an anchor node, and a banned key's direct posts are turned away at every
/// node's door, which is the only way `bsb-mesh appoint` offers to publish an appointment. So the
/// anchor nodes (a single one by itself, which is what `init` sets up) must not be able to ban a
/// genesis key: a statement about one is void.
#[tokio::test]
async fn f3_anchor_nodes_can_shut_the_door_on_the_genesis_key() {
    let root = temp_dir("f3");
    let k = NodeKeyPair::generate;
    let (g, a, b) = (k(), k(), k());
    let cfg = node_cfg(&root, "n1", &[&g], &[&a]);
    let n1 = AppState::build(cfg).unwrap();
    let net = n1.db.network.network_id.clone();

    pull(&n1, vec![attest(&a, TrustSubjectType::Pubkey, &g.pubkey_hex(), TrustAction::Ban, None)]).await;
    assert!(!n1.db.current_trust().is_banned(&g.pubkey_hex()), "a ban on a genesis key is void");
    let removal = appoint(&g, &net, 1, &[&b]);
    let res = n1
        .verify_and_ingest_batch(vec![removal.clone()], IngestSource::DirectPost)
        .await
        .unwrap();
    eprintln!(
        "OBSERVED F3: appointment by the banned genesis key at the door: accepted={} declined={} errors={:?}",
        res.accepted, res.declined, res.errors
    );
    assert_eq!(res.accepted, 1, "the anchor node it was meant to remove kept the appointment out");
    assert!(n1.db.current_trust().is_anchor(&b.pubkey_hex()));
    assert!(!n1.db.current_trust().is_anchor(&a.pubkey_hex()));
}

/// F4. ANCHORS.md 4.3: "it takes k(n) units voting it down; fewer than that cannot do it, not
/// even with the whole crowd on their side, and the crowd alone never can"; config.example.toml:
/// "at 1000 a crowd alone can never hide one".
///
/// The claim only holds for a segment that starts at zero or above. A genesis segment that was
/// imported at -1 (one mainline downvote) is one vote away from -2.
#[tokio::test]
async fn f4_a_genesis_segment_at_minus_one_falls_to_one_unit_or_one_anonymous_key() {
    let root = temp_dir("f4");
    let zip = root.join("database.zip");
    {
        let f = File::create(&zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default()).unwrap();
        zw.write_all(
            format!(
                "{HEADER}BVneg,10.0,40.0,-1,0,neg-1,{u},1700000000000,5,sponsor,skip,Bilibili,600.0,0,0,,100,\n",
                u = format!("{:064x}", 1)
            )
            .as_bytes(),
        )
        .unwrap();
        zw.finish().unwrap();
    }
    let k = NodeKeyPair::generate;
    let (a, b, anon) = (k(), k(), k());

    // Two anchor nodes; one of them votes.
    let cfg_two = node_cfg(&root, "two", &[], &[&a, &b]);
    import_database_zip(&cfg_two.node.db_path, &zip, None).unwrap();
    let two = AppState::build(cfg_two).unwrap();
    assert_eq!(seg(&two, "neg-1").await.2, -1);
    pull(&two, vec![vote(&a, "neg-1", VoteType::Down, None)]).await;
    let by_one_of_two = seg(&two, "neg-1").await.2;

    // One anchor node (what `init` sets up); one anonymous key votes.
    let cfg_one = node_cfg(&root, "one", &[], &[&a]);
    import_database_zip(&cfg_one.node.db_path, &zip, None).unwrap();
    let one = AppState::build(cfg_one).unwrap();
    pull(&one, vec![vote(&anon, "neg-1", VoteType::Down, None)]).await;
    let by_one_anonymous_key = seg(&one, "neg-1").await.2;

    eprintln!(
        "OBSERVED F4: genesis segment at -1: after one of two anchor nodes voted: votes={by_one_of_two}; \
         in a single-anchor network after one anonymous key voted: votes={by_one_anonymous_key} \
         (served only while votes > -2)"
    );
    assert!(by_one_of_two > -2, "one of two anchor nodes took a segment out of service alone");
    assert!(by_one_anonymous_key > -2, "the crowd alone took a segment out of service");
}

/// F5. PROTOCOL.md section 4: "A node re-reads a peer's rollups from the start when the anchor
/// nodes are not the ones it last read them under (a rollup it declined may be acceptable now)".
///
/// The re-read is keyed on `members_digest()`, which covers anchor nodes AND the keys in their
/// units, while a report is accepted for anchor nodes only. When a key that already was in a
/// unit becomes an anchor node, the digest does not move: its earlier reports, declined by every
/// node that saw them before the appointment, are not fetched again until the daily re-read.
#[tokio::test]
async fn f5_reports_of_a_promoted_unit_key_are_not_read_again() {
    let root = temp_dir("f5");
    let k = NodeKeyPair::generate;
    let (g, a, b, kk, author) = (k(), k(), k(), k(), k());
    let cfg = node_cfg(&root, "n1", &[&g], &[&a, &b]);
    let n1 = AppState::build(cfg).unwrap();
    let net = n1.db.network.network_id.clone();
    let s = submit(&author, "BVstat", "sponsor", 30_000);
    pull(
        &n1,
        vec![
            s.clone(),
            attest(&a, TrustSubjectType::Pubkey, &kk.pubkey_hex(), TrustAction::Trust, None),
            attest(&kk, TrustSubjectType::Pubkey, &a.pubkey_hex(), TrustAction::Trust, None),
        ],
    )
    .await;

    let peer = "http://127.0.0.1:9";
    assert!(n1.peers.add_discovered(peer));
    let before = n1.db.current_trust().members_digest();
    n1.peers.note_rollup_full_read(peer, 24 * 3600 * 1000, &before);

    // K's report arrives before K's appointment: declined.
    let report = SignedStatsRollup::build_and_sign(
        &kk,
        unix_ms_to_cst_date(now_unix_ms()),
        1,
        now_unix_ms(),
        vec![DailySkipEntry { segment_id: s.event_id.clone(), skips: 7 }],
        0,
    )
    .unwrap();
    let r = n1.verify_and_merge_rollups(vec![report]).await.unwrap();
    assert_eq!((r.accepted, r.rejected), (0, 1), "not an anchor node yet");

    pull(&n1, vec![appoint(&g, &net, 1, &[&a, &b, &kk])]).await;
    assert!(n1.db.current_trust().is_anchor(&kk.pubkey_hex()));
    let after = n1.db.current_trust().members_digest();
    let rewound = n1.peers.rewind_rollup_cursor(peer, 0, &after);
    eprintln!(
        "OBSERVED F5: members_digest changed by the appointment: {}; peer's rollups read again: {rewound}",
        before != after
    );
    assert!(rewound, "the anchor nodes changed, but the peer's rollups are not read again");
}

/// F6 (small). ANCHORS.md 4.2: "Per anchor node the first 16 keys it signed for, in key order,
/// are considered." A 17th key is considered after all when any other anchor node signed for it
/// too, although it then joins the unit of the anchor node whose limit it is over.
#[test]
fn f6_a_seventeenth_key_joins_a_unit_through_another_anchors_signature() {
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    let bridge = |i: u32| format!("{i:064x}");
    let rules = MembershipRules {
        council: CouncilRules {
            network_id: "net".into(),
            genesis_keys: vec![],
            required: 1,
            seeds: vec![a.clone(), b.clone()],
            notice_secs: 0,
        },
        ..MembershipRules::default()
    };
    fn add(log: &mut Vec<(String, Attestation)>, author: &str, subject: &str) {
        let n = log.len();
        log.push((
            author.to_string(),
            Attestation {
                created_at: 1,
                event_id: format!("{n:064x}"),
                rule: TrustAttestPayload {
                    subject_type: TrustSubjectType::Pubkey,
                    subject_id: subject.to_string(),
                    action: TrustAction::Trust,
                    category: None,
                    service: None,
                    reason: String::new(),
                    expires_at: None,
                    subject_ids: Vec::new(),
                },
            },
        ));
    }
    let mut log: Vec<(String, Attestation)> = Vec::new();
    for i in 1..=17 {
        add(&mut log, &a, &bridge(i));
        add(&mut log, &bridge(i), &a);
    }
    let compile = |log: &Vec<(String, Attestation)>| {
        TrustSnapshot::compile_network(&rules, 1_800_000_000_000, bsb_mesh::council::resolve(&rules.council, &[]), |author| {
            Ok(log.iter().filter(|(who, _)| who == author).map(|(_, x)| x.clone()).collect())
        })
        .unwrap()
    };
    let without = compile(&log);
    assert_eq!(without.unit(&bridge(16)), Some(a.as_str()));
    assert_eq!(without.unit(&bridge(17)), None, "the 17th key is over the limit");
    // Anchor node B signs for the 17th key as well (the key itself signed for A only).
    add(&mut log, &b, &bridge(17));
    let with = compile(&log);
    let in_a = with.unit_of.values().filter(|u| **u == a).count() - 1;
    eprintln!("OBSERVED F6: unit of the 17th key = {:?}; keys in A's unit = {in_a}", with.unit(&bridge(17)));
    assert_eq!(with.unit(&bridge(17)), None, "A's unit holds more than 16 keys");
}

/// F7 (cost). ANCHORS.md 4.1: statements by keys that are not anchor nodes "are stored and
/// ignored". A statement by a stranger whose subject is an anchor node's key used to make every
/// node compile the whole trust snapshot again inside its single writer. Now only a key some
/// anchor node signed for can cause that (its statement can form a unit); a stranger's statement
/// is stored, and read when an anchor node signs for its author.
#[tokio::test]
async fn f7_a_strangers_statement_about_an_anchor_key_recompiles_everything() {
    let root = temp_dir("f7");
    let k = NodeKeyPair::generate;
    let (a, stranger, bridge) = (k(), k(), k());
    let cfg = node_cfg(&root, "n1", &[], &[&a]);
    let n1 = AppState::build(cfg).unwrap();
    // Every compilation makes a new snapshot; the same allocation means none happened.
    let compiled_since = |before: &std::sync::Arc<bsb_mesh::council::Council>| {
        !std::sync::Arc::ptr_eq(before, &n1.db.current_trust().council)
    };

    let before = n1.db.current_trust().council.clone();
    pull(&n1, vec![attest(&stranger, TrustSubjectType::Pubkey, &a.pubkey_hex(), TrustAction::Ban, None)]).await;
    pull(&n1, vec![attest(&stranger, TrustSubjectType::Pubkey, &a.pubkey_hex(), TrustAction::Trust, None)]).await;
    assert!(!compiled_since(&before), "a stranger's statement about an anchor node costs storage only");

    // The anchor node signs for a key: now that key's own statement can form a unit.
    pull(&n1, vec![attest(&a, TrustSubjectType::Pubkey, &bridge.pubkey_hex(), TrustAction::Trust, None)]).await;
    let before = n1.db.current_trust().council.clone();
    pull(&n1, vec![attest(&bridge, TrustSubjectType::Pubkey, &a.pubkey_hex(), TrustAction::Trust, None)]).await;
    assert!(compiled_since(&before));
    assert_eq!(n1.db.current_trust().unit(&bridge.pubkey_hex()), Some(a.pubkey_hex().as_str()));

    // And the stranger's earlier statement is read the moment the anchor node signs for it.
    assert_eq!(n1.db.current_trust().unit(&stranger.pubkey_hex()), None);
    pull(&n1, vec![attest(&a, TrustSubjectType::Pubkey, &stranger.pubkey_hex(), TrustAction::Trust, None)]).await;
    assert_eq!(n1.db.current_trust().unit(&stranger.pubkey_hex()), Some(a.pubkey_hex().as_str()));
}

/// F8. PROTOCOL.md section 4: when a node stops being an anchor node "its numbers leave every
/// total on every node, retroactively"; README: nodes holding the same records show the same.
///
/// `stats_collection_started_date` (served as `collection.startedAt` and deciding which history
/// rows read `null`) is lowered when a report of an anchor node arrives, by the snapshot of that
/// moment, and is never worked out again. One anchor node can move it to any past day on every
/// node; it stays there after that node is replaced, and a node that learned of the replacement
/// first never moves.
#[tokio::test]
async fn f8_collection_start_follows_arrival_order_and_outlives_the_anchor() {
    let root = temp_dir("f8");
    let k = NodeKeyPair::generate;
    let (g, a, b, author) = (k(), k(), k(), k());
    let n1 = AppState::build(node_cfg(&root, "n1", &[&g], &[&a])).unwrap();
    let n2 = AppState::build(node_cfg(&root, "n2", &[&g], &[&a])).unwrap();
    let net = n1.db.network.network_id.clone();
    let s = submit(&author, "BVstat", "sponsor", 30_000);
    let past_day = unix_ms_to_cst_date(now_unix_ms() - 3 * 86_400_000);
    let report = SignedStatsRollup::build_and_sign(
        &a,
        past_day,
        1,
        now_unix_ms(),
        vec![DailySkipEntry { segment_id: s.event_id.clone(), skips: 5 }],
        0,
    )
    .unwrap();
    let replacement = appoint(&g, &net, 1, &[&b]);

    // Node 1: A's report while A is the anchor node, then A is replaced.
    pull(&n1, vec![s.clone()]).await;
    let r = n1.verify_and_merge_rollups(vec![report.clone()]).await.unwrap();
    assert_eq!((r.accepted, r.rejected), (1, 0));
    pull(&n1, vec![replacement.clone()]).await;
    // Node 2: the replacement first; the report is declined.
    pull(&n2, vec![s.clone(), replacement.clone()]).await;
    let r = n2.verify_and_merge_rollups(vec![report.clone()]).await.unwrap();
    assert_eq!((r.accepted, r.rejected), (0, 1));

    let (d1, d2) = (n1.db.collection_started_date(), n2.db.collection_started_date());
    eprintln!("OBSERVED F8: collection start on node 1 = {d1}, on node 2 = {d2}");
    assert_eq!(d1, d2, "two nodes with the same counted records show another collection start");
}

/// F9 (control: expected to pass). A unit that FORMS at an expiry (the bridge's statement for a
/// second anchor node runs out) is picked up by the sweep, and the stored view is what a
/// recomputation gives.
#[tokio::test]
async fn f9_a_unit_that_forms_at_an_expiry_is_swept() {
    let root = temp_dir("f9");
    let k = NodeKeyPair::generate;
    let (a, b, bridge, author) = (k(), k(), k(), k());
    let cfg = node_cfg(&root, "n1", &[], &[&a, &b]);
    let n1 = AppState::build(cfg.clone()).unwrap();
    let s = submit(&author, "BVexp", "sponsor", 30_000);
    let now = now_unix_ms();
    let for_b_until = SignedEvent::build_and_sign(
        &bridge,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::Pubkey,
            subject_id: b.pubkey_hex(),
            action: TrustAction::Trust,
            category: None,
            service: None,
            reason: String::new(),
            expires_at: Some(now + 1_500),
            subject_ids: Vec::new(),
        })
        .unwrap(),
        now,
        SUBMIT_BITS,
    )
    .unwrap();
    let legacy_vote = SignedEvent::build_and_sign(
        &bridge,
        EventOrigin::Bridge,
        EventKind::SegmentVote,
        serde_json::to_value(SegmentVotePayload {
            target_uuid: s.event_id.clone(),
            service: "Bilibili".into(),
            rev: 1,
            vote_type: VoteType::Down,
            category: None,
            legacy_user_hash: Some(format!("{:064x}", 0x55)),
        })
        .unwrap(),
        now,
        VOTE_BITS,
    )
    .unwrap();
    pull(
        &n1,
        vec![
            s.clone(),
            attest(&a, TrustSubjectType::Pubkey, &bridge.pubkey_hex(), TrustAction::Trust, None),
            attest(&bridge, TrustSubjectType::Pubkey, &a.pubkey_hex(), TrustAction::Trust, None),
            for_b_until,
            legacy_vote,
        ],
    )
    .await;
    assert_eq!(n1.db.current_trust().unit(&bridge.pubkey_hex()), None, "signed for two anchor nodes");
    let before = seg(&n1, &s.event_id).await;
    n1.db.advance_clock_ms(1_900);
    let swept = n1.db.refresh_trust_expiry().await.unwrap();
    assert_eq!(n1.db.current_trust().unit(&bridge.pubkey_hex()), Some(a.pubkey_hex().as_str()));
    let stored = seg(&n1, &s.event_id).await;
    let n1 = restart(n1, &cfg, true).await;
    let scratch = seg(&n1, &s.event_id).await;
    eprintln!("OBSERVED F9: before {before:?}; after the sweep ({swept} recomputed) {stored:?}; from scratch {scratch:?}");
    assert_eq!(stored.2, -1, "one full vote of a unit");
    assert_eq!(stored, scratch);
}
