//! Differential test, written by the independent reviewer (second review, 2026-12-09) and
//! reworked for rule set 4 (anchor nodes named by the genesis key).
//!
//! Property under test (owner's requirement 1): after ANY sequence of ingests, the stored
//! `segments_view` equals what a from-scratch recomputation over the same records gives.
//!
//! One fixed set of records (appointments that change who the anchor nodes are and how many there
//! are, an anchor node that is dropped again, units that form and fall apart, votes of every
//! kind, hides, locks, bans, cid migrations) is fed to a fresh node in a random order and in
//! random batch sizes. The node's view is dumped, then the node is stopped, `segments_view` is
//! emptied, a full recomputation is forced (`rematerialize_all_on_start`) and the view is dumped
//! again. The two dumps must be equal, and the from-scratch dump must be the same for every order.
//!
//! No rule in the record set expires, so the wall clock plays no part.

use bsb_mesh::config::Config;
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::IngestSource;
use bsb_mesh::protocol::{
    now_unix_ms, CidMigratePayload, CouncilAppointPayload, EventKind, EventOrigin,
    SegmentSubmitPayload, SegmentVotePayload, SignedEvent, TrustAction, TrustAttestPayload,
    TrustSubjectType, VoteType,
};
use bsb_mesh::state::AppState;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Semaphore;
use zip::write::SimpleFileOptions;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;
const HEADER: &str = "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n";

fn hex_id(n: u64) -> String {
    format!("{n:064x}")
}

struct Maker {
    t: u64,
}

impl Maker {
    fn next_t(&mut self) -> u64 {
        self.t += 1_000;
        self.t
    }

    fn submit(&mut self, kp: &NodeKeyPair, origin: EventOrigin, video: &str, start_ms: u64, legacy: Option<String>) -> SignedEvent {
        let t = self.next_t();
        SignedEvent::build_and_sign(
            kp,
            origin,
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
                legacy_user_hash: legacy,
            })
            .unwrap(),
            t,
            SUBMIT_BITS,
        )
        .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn vote(&mut self, kp: &NodeKeyPair, origin: EventOrigin, target: &str, vt: VoteType, cat: Option<&str>, rev: u32, legacy: Option<String>) -> SignedEvent {
        let t = self.next_t();
        SignedEvent::build_and_sign(
            kp,
            origin,
            EventKind::SegmentVote,
            serde_json::to_value(SegmentVotePayload {
                target_uuid: target.into(),
                service: "Bilibili".into(),
                rev,
                vote_type: vt,
                category: cat.map(|c| c.to_string()),
                legacy_user_hash: legacy,
            })
            .unwrap(),
            t,
            VOTE_BITS,
        )
        .unwrap()
    }

    fn attest(&mut self, kp: &NodeKeyPair, st: TrustSubjectType, subject: &str, action: TrustAction, cat: Option<&str>) -> SignedEvent {
        let t = self.next_t();
        SignedEvent::build_and_sign(
            kp,
            EventOrigin::Native,
            EventKind::TrustAttest,
            serde_json::to_value(TrustAttestPayload {
                subject_type: st,
                subject_id: subject.into(),
                action,
                category: cat.map(|c| c.to_string()),
                service: (st == TrustSubjectType::VideoCategory).then(|| "Bilibili".to_string()),
                reason: String::new(),
                expires_at: None,
                subject_ids: Vec::new(),
            })
            .unwrap(),
            t,
            SUBMIT_BITS,
        )
        .unwrap()
    }

    fn appoint(&mut self, genesis: &NodeKeyPair, network: &str, seq: u64, anchors: &[&NodeKeyPair]) -> SignedEvent {
        let t = self.next_t();
        let mut list: Vec<String> = anchors.iter().map(|k| k.pubkey_hex()).collect();
        list.sort();
        SignedEvent::build_and_sign(
            genesis,
            EventOrigin::Native,
            EventKind::CouncilAppoint,
            serde_json::to_value(CouncilAppointPayload { network: network.into(), epoch: seq, sub_epoch: 0, seq: 0, anchors: list, rules_version: None, delegate_keys: vec![], delegates_required: 0 }).unwrap(),
            t,
            SUBMIT_BITS,
        )
        .unwrap()
    }

    fn migrate(&mut self, kp: &NodeKeyPair, video: &str, old: &str, new: &str) -> SignedEvent {
        let t = self.next_t();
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
            t,
            SUBMIT_BITS,
        )
        .unwrap()
    }
}

struct World {
    root: PathBuf,
    zip: PathBuf,
    genesis_key: String,
    seeds: Vec<String>,
    events: Vec<SignedEvent>,
    /// Segment ids by a short name, for the spot checks.
    ids: Vec<(&'static str, String)>,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn build_world(tag: &str, conflicting_cid_migrations: bool) -> World {
    let root = crate::common::unique_temp_dir(&format!("r2_diff_{tag}"));
    let (u1, u2, vip, x1) = (hex_id(1), hex_id(2), hex_id(9), hex_id(0x33));

    let zip = root.join("database.zip");
    {
        let f = File::create(&zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default()).unwrap();
        zw.write_all(
            format!(
                "{HEADER}\
                 BVg1,10.0,40.0,0,0,g1,{u1},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
                 BVg2,10.0,40.0,2,1,g2,{u1},1700000000000,9,intro,skip,Bilibili,600.0,0,0,,100,\n\
                 BVg3,10.0,40.0,1,0,g3,{u2},1700000000000,3,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
                 BVlock,10.0,40.0,0,0,g4,{u2},1700000000000,0,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
                 BVg5,10.0,40.0,0,0,g5,{u1},1700000000000,0,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
                 BVg6,10.0,40.0,0,0,g6,{x1},1700000000000,0,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
                 BVg7,10.0,40.0,0,0,g7,{x1},1700000000000,0,sponsor,skip,Bilibili,600.0,0,0,,100,\n"
            )
            .as_bytes(),
        )
        .unwrap();
        zw.start_file("vipUsers.csv", SimpleFileOptions::default()).unwrap();
        zw.write_all(format!("userID\n{vip}\n").as_bytes()).unwrap();
        zw.start_file("lockCategories.csv", SimpleFileOptions::default()).unwrap();
        zw.write_all(b"videoID,category,actionType,reason,service\nBVlock,sponsor,skip,clean,Bilibili\n").unwrap();
        zw.finish().unwrap();
    }

    let k = NodeKeyPair::generate;
    // g: the genesis key. m1: the anchor node the network starts with. m2, m3: appointed later
    // (m3 is dropped again). b1, b2, b3: bridges. a1..a3: outsiders.
    let (g, m1, m2, m3, b1, b2, b3, a1, a2, a3) = (k(), k(), k(), k(), k(), k(), k(), k(), k(), k());
    let mut world = World {
        root,
        zip,
        genesis_key: g.pubkey_hex(),
        seeds: vec![m1.pubkey_hex()],
        events: Vec::new(),
        ids: Vec::new(),
    };
    // Appointments name the network they are for.
    let net = {
        let cfg = cfg_for(&world, "probe");
        import_database_zip(&cfg.node.db_path, &world.zip, None).unwrap();
        AppState::build(cfg).unwrap().db.network.network_id.clone()
    };

    let mut mk = Maker { t: now_unix_ms() - 86_400_000 };
    use EventOrigin::{Bridge, Native};
    use TrustAction::{Ban, Hide, Lock, Revoke, Trust};
    use TrustSubjectType::{LegacyUser, Pubkey, Segment, VideoCategory};
    let mut ev: Vec<SignedEvent> = Vec::new();

    // Submissions.
    let sub1 = mk.submit(&a1, Native, "BV1", 30_000, None);
    let sub2 = mk.submit(&a2, Native, "BV1", 90_000, None);
    let sub3 = mk.submit(&b1, Bridge, "BV2", 30_000, Some(x1.clone()));
    let sub4 = mk.submit(&b2, Bridge, "BV2", 90_000, Some(u1.clone()));
    let sub5 = mk.submit(&m3, Native, "BVlock", 60_000, None);
    let sub6 = mk.submit(&a1, Native, "BVlock", 120_000, None);
    let sub7 = mk.submit(&m1, Native, "BV3", 30_000, None);
    let sub8 = mk.submit(&a3, Native, "BV3", 90_000, None);
    let sub9 = mk.submit(&b1, Bridge, "BV3", 150_000, Some(u2.clone()));
    // Into a locked category by an anchor node's own key: served only while that node is the
    // single anchor node of the network.
    let sub10 = mk.submit(&m1, Native, "BVlock", 180_000, None);
    let sub11 = mk.submit(&a1, Native, "BV4", 30_000, None);
    for s in [&sub1, &sub2, &sub3, &sub4, &sub5, &sub6, &sub7, &sub8, &sub9, &sub10, &sub11] {
        ev.push(s.clone());
    }

    // Who the anchor nodes are: m1 to begin with (network definition); number 1 names m1, m2 and
    // m3; number 2 drops m3 again. In between, and depending on the order of arrival, a node
    // passes through one, three and two anchor nodes.
    ev.push(mk.appoint(&g, &net, 1, &[&m1, &m2, &m3]));
    ev.push(mk.appoint(&g, &net, 2, &[&m1, &m2]));
    // Appointments that are void: by somebody who is not the genesis key, and for another network.
    ev.push(mk.appoint(&a1, &net, 9, &[&a1]));
    ev.push(mk.appoint(&g, &hex_id(0x77), 7, &[&a1]));

    // Units. b1 and m1 sign for each other; m2 signing for b1 as well changes nothing.
    ev.push(mk.attest(&m1, Pubkey, &b1.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&b1, Pubkey, &m1.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&m2, Pubkey, &b1.pubkey_hex(), Trust, None));
    // b2 belongs to m3: its users count in full only while m3 is an anchor node.
    ev.push(mk.attest(&m3, Pubkey, &b2.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&b2, Pubkey, &m3.pubkey_hex(), Trust, None));
    // b3 signs for two anchor nodes: it belongs to neither.
    for a in [&m1, &m2] {
        ev.push(mk.attest(a, Pubkey, &b3.pubkey_hex(), Trust, None));
        ev.push(mk.attest(&b3, Pubkey, &a.pubkey_hex(), Trust, None));
    }
    // Outsiders: a2 banned by both anchor nodes; a3 by both, one takes it back; a1 by m3 only.
    ev.push(mk.attest(&m1, Pubkey, &a2.pubkey_hex(), Ban, None));
    ev.push(mk.attest(&m2, Pubkey, &a2.pubkey_hex(), Ban, None));
    ev.push(mk.attest(&m1, Pubkey, &a3.pubkey_hex(), Ban, None));
    ev.push(mk.attest(&m2, Pubkey, &a3.pubkey_hex(), Ban, None));
    ev.push(mk.attest(&m2, Pubkey, &a3.pubkey_hex(), Revoke, None));
    ev.push(mk.attest(&m3, Pubkey, &a1.pubkey_hex(), Ban, None));
    // m1 bans m2: applies while m1 is alone, is void once m2 is an anchor node.
    ev.push(mk.attest(&m1, Pubkey, &m2.pubkey_hex(), Ban, None));
    // An outsider's attestations (ignored).
    ev.push(mk.attest(&a1, Pubkey, &a1.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&a1, Segment, &sub7.event_id, Hide, None));

    // Votes.
    ev.push(mk.vote(&m1, Native, &sub1.event_id, VoteType::Up, None, 1, None));
    ev.push(mk.vote(&m3, Native, &sub1.event_id, VoteType::Down, None, 1, None));
    ev.push(mk.vote(&m3, Native, "g5", VoteType::Down, None, 1, None));
    for anon in [&a2, &a3, &k(), &k()] {
        ev.push(mk.vote(anon, Native, &sub1.event_id, VoteType::Down, None, 1, None));
    }
    // g1: a VIP and the genesis submitter at m1's bridge, and m2 itself. (The submitter's vote
    // withdraws the segment only while m1 is the single anchor node.)
    ev.push(mk.vote(&b1, Bridge, "g1", VoteType::Down, None, 1, Some(vip.clone())));
    ev.push(mk.vote(&b1, Bridge, "g1", VoteType::Down, None, 1, Some(u1.clone())));
    ev.push(mk.vote(&m2, Native, "g1", VoteType::Down, None, 1, None));
    // g6: the VIP at m1's bridge alone. Out of service with one anchor node, not with two.
    ev.push(mk.vote(&b1, Bridge, "g6", VoteType::Down, None, 1, Some(vip.clone())));
    ev.push(mk.vote(&b1, Bridge, "g5", VoteType::Up, None, 1, Some(x1.clone())));
    ev.push(mk.vote(&b1, Bridge, "g3", VoteType::Down, None, 1, Some(u2.clone())));
    ev.push(mk.vote(&b1, Bridge, "g5", VoteType::Category, Some("outro"), 1, Some(u1.clone())));
    for i in 0..4u64 {
        ev.push(mk.vote(&b2, Bridge, &sub7.event_id, VoteType::Down, None, 1, Some(hex_id(0x900 + i))));
    }
    ev.push(mk.vote(&b2, Bridge, "g2", VoteType::Down, None, 1, Some(vip.clone())));
    ev.push(mk.vote(&b3, Bridge, &sub11.event_id, VoteType::Down, None, 1, Some(hex_id(0x777))));
    ev.push(mk.vote(&b3, Bridge, &sub11.event_id, VoteType::Down, None, 1, Some(vip.clone())));
    ev.push(mk.vote(&k(), Native, &sub7.event_id, VoteType::Category, Some("intro"), 1, None));
    ev.push(mk.vote(&m2, Native, &sub8.event_id, VoteType::Category, Some("outro"), 1, None));
    ev.push(mk.vote(&a3, Native, &sub8.event_id, VoteType::Category, Some("selfpromo"), 1, None));
    // rev 2 is older than rev 1 but wins.
    let up_rev2 = mk.vote(&m2, Native, &sub3.event_id, VoteType::Up, None, 2, None);
    ev.push(mk.vote(&m2, Native, &sub3.event_id, VoteType::Down, None, 1, None));
    ev.push(up_rev2);
    ev.push(mk.vote(&m2, Native, "g2", VoteType::Category, Some("outro"), 1, None));
    ev.push(mk.vote(&b1, Bridge, &sub9.event_id, VoteType::Up, None, 1, Some(x1.clone())));
    // A vote for a segment nobody has.
    ev.push(mk.vote(&m1, Native, &hex_id(0xdead), VoteType::Up, None, 1, None));

    // Moderation: takes more than half of the anchor nodes.
    ev.push(mk.attest(&m3, Segment, &sub7.event_id, Hide, None));
    ev.push(mk.attest(&m1, Segment, &sub8.event_id, Hide, None));
    ev.push(mk.attest(&m1, Segment, &sub8.event_id, Revoke, None));
    ev.push(mk.attest(&m1, Segment, &sub11.event_id, Hide, None));
    ev.push(mk.attest(&m1, Segment, "g5", Hide, None));
    ev.push(mk.attest(&m2, Segment, "g5", Hide, None));
    ev.push(mk.attest(&m1, VideoCategory, "BV2", Lock, Some("sponsor")));
    ev.push(mk.attest(&m2, VideoCategory, "BV2", Lock, Some("sponsor")));
    ev.push(mk.attest(&m3, VideoCategory, "BV3", Lock, Some("sponsor")));
    ev.push(mk.attest(&m1, LegacyUser, &u2, Ban, None));
    ev.push(mk.attest(&m2, LegacyUser, &u2, Ban, None));
    ev.push(mk.attest(&m3, LegacyUser, &x1, Ban, None));

    // cid migrations: one both anchor nodes sign, one only m1 signs (enough while it is alone),
    // one m1 and m3 sign (enough among three), one by an outsider.
    ev.push(mk.migrate(&m1, "BV1", "100", "200"));
    ev.push(mk.migrate(&m2, "BV1", "100", "200"));
    ev.push(mk.migrate(&m1, "BVg1", "100", "300"));
    // (BVg7 has no votes and nothing else going on: only the migration touches it.)
    ev.push(mk.migrate(&m1, "BVg7", "100", "300"));
    ev.push(mk.migrate(&m1, "BVg3", "100", "500"));
    ev.push(mk.migrate(&m3, "BVg3", "100", "500"));
    ev.push(mk.migrate(&a1, "BVg3", "100", "999"));
    if conflicting_cid_migrations {
        // Both move the same segments somewhere else, later.
        ev.push(mk.migrate(&m1, "BV1", "100", "300"));
        ev.push(mk.migrate(&m2, "BV1", "100", "300"));
    }

    world.events = ev;
    world.ids = vec![
        ("sub1", sub1.event_id.clone()),
        ("sub2", sub2.event_id.clone()),
        ("sub7", sub7.event_id.clone()),
        ("sub10", sub10.event_id.clone()),
        ("sub11", sub11.event_id.clone()),
    ];
    world
}

/// The record set must not be a walk-over: what the two anchor nodes left at the end decide
/// together applies, and what one of them (or the dropped one) did alone does not.
fn spot_checks(world: &World, dump: &[String]) {
    let line = |name: &str| -> &str {
        let id = world.ids.iter().find(|(n, _)| *n == name).map(|(_, id)| id.as_str()).unwrap_or(name);
        let short = &id[..id.len().min(8)];
        dump.iter()
            .find(|l| l.split_whitespace().next() == Some(short))
            .unwrap_or_else(|| panic!("no row for {name}"))
    };
    let has = |name: &str, what: &str| assert!(line(name).contains(what), "{name}: expected `{what}` in: {}", line(name));
    has("g5", "hidden=1"); // both anchor nodes hid it
    has("sub11", "hidden=0"); // one of two did
    has("sub7", "hidden=0"); // the dropped anchor node and an outsider did
    has("sub10", "hidden=1"); // a locked category, and m1 is no longer alone
    has("sub2", "hidden=1"); // its author is banned by both
    has("g3", "hidden=1"); // its author (a legacy user) is banned by both
    has("sub1", "cid=200 "); // both signed the migration
    has("g1", "cid=100 "); // only m1 signed
    has("g7", "cid=100 "); // only m1 signed
    has("g3", "cid=100 "); // m1 and the dropped anchor node signed
    has("g1", "votes= -2"); // two units, each cut to one vote
    has("g6", "votes= -1"); // one unit
}

fn cfg_for(world: &World, name: &str) -> Config {
    let mut cfg = Config::default();
    // (No notice period: the anchor list follows from the records alone, as these tests assume.)
    cfg.network.council_notice_secs = 0;
    let d = world.root.join(name);
    std::fs::create_dir_all(&d).unwrap();
    cfg.node.db_path = d.join("bsb-mesh.db");
    cfg.node.node_key_path = d.join("node.key");
    cfg.node.bridge_key_path = d.join("bridge.key");
    cfg.node.read_pool_size = 2;
    cfg.federation.enabled = false;
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg.network.submit_pow_bits = SUBMIT_BITS;
    cfg.network.vote_pow_bits = VOTE_BITS;
    cfg.network.genesis_keys = vec![world.genesis_key.clone()];
    cfg.network.seed_keys = world.seeds.to_vec();
    cfg
}

async fn dump(state: &AppState) -> Vec<String> {
    state
        .db
        .reader
        .with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT segment_id, video_id, cid, category, votes, vote_score, locked, hidden,
                        contributor_id, origin, author, views, time_submitted_ms, start_ms, end_ms
                 FROM segments_view ORDER BY video_id, start_ms, segment_id",
            )?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let id: String = r.get(0)?;
                let who: String = r.get(8)?;
                let auth: String = r.get(10)?;
                out.push(format!(
                    "{:<8} {:<7} cid={:<4} cat={:<9} votes={:>3} score={:>5} locked={} hidden={} by={:<12} {} {} {} {} {} {}",
                    &id[..id.len().min(8)],
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, f64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                    &who[..who.len().min(12)],
                    r.get::<_, String>(9)?,
                    &auth[..auth.len().min(8)],
                    r.get::<_, i64>(11)?,
                    r.get::<_, i64>(12)?,
                    r.get::<_, i64>(13)?,
                    r.get::<_, i64>(14)?,
                ));
            }
            Ok(out)
        })
        .await
        .unwrap()
}

fn members(state: &AppState) -> Vec<String> {
    let t = state.db.current_trust();
    let mut m: Vec<String> = t.trusted_pubkeys.iter().map(|k| format!("T:{}", &k[..8])).collect();
    m.extend(t.anchors.iter().map(|k| format!("A:{}", &k[..8])));
    m.push(format!("appointment:{}", t.council.epoch));
    m.extend(t.banned_pubkeys.iter().map(|k| format!("B:{}", &k[..8])));
    m.sort();
    m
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

struct Outcome {
    trials: usize,
    stale: Vec<String>,
    scratch_differs: Vec<String>,
}

async fn run(tag: &str, conflicting_cid_migrations: bool, trials: u64) -> Outcome {
    let world = Arc::new(build_world(tag, conflicting_cid_migrations));
    let sem = Arc::new(Semaphore::new(4));
    let mut set = tokio::task::JoinSet::new();

    for seed in 0..trials {
        let world = world.clone();
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.unwrap();
            let cfg = cfg_for(&world, &format!("n{seed}"));
            import_database_zip(&cfg.node.db_path, &world.zip, None).unwrap();
            let node = AppState::build(cfg.clone()).unwrap();
            let mut rng = StdRng::seed_from_u64(seed);
            let mut order = world.events.clone();
            match seed {
                0 => {}                // as written, one batch
                1 => order.reverse(),  // backwards, one batch
                _ => order.shuffle(&mut rng),
            }
            let mut rest = &order[..];
            while !rest.is_empty() {
                let n = if seed < 2 { rest.len() } else { rng.gen_range(1..=9).min(rest.len()) };
                let res = node
                    .verify_and_ingest_batch(rest[..n].to_vec(), IngestSource::PeerPull)
                    .await
                    .unwrap();
                assert_eq!((res.accepted, res.rejected), (n, 0), "{:?}", res.errors);
                rest = &rest[n..];
            }
            let incremental = dump(&node).await;
            let members_inc = members(&node);
            drop(node);

            force_from_scratch(&cfg.node.db_path);
            let node = AppState::build(cfg).unwrap();
            let scratch = dump(&node).await;
            let members_scratch = members(&node);
            drop(node);
            (seed, incremental, members_inc, scratch, members_scratch)
        });
    }

    let mut results = Vec::with_capacity(trials as usize);
    while let Some(res) = set.join_next().await {
        results.push(res.unwrap());
    }
    results.sort_by_key(|(seed, _, _, _, _)| *seed);

    let mut out = Outcome { trials: 0, stale: Vec::new(), scratch_differs: Vec::new() };
    let mut canonical: Option<(Vec<String>, Vec<String>)> = None;

    for (seed, incremental, members_inc, scratch, members_scratch) in results {
        out.trials += 1;
        if incremental != scratch || members_inc != members_scratch {
            let mut msg = format!("order #{seed}:");
            for (a, b) in incremental.iter().zip(scratch.iter()) {
                if a != b {
                    msg.push_str(&format!("\n    stored : {a}\n    scratch: {b}"));
                }
            }
            if incremental.len() != scratch.len() {
                msg.push_str(&format!("\n    row counts {} vs {}", incremental.len(), scratch.len()));
            }
            if members_inc != members_scratch {
                msg.push_str(&format!("\n    members {members_inc:?} vs {members_scratch:?}"));
            }
            out.stale.push(msg);
        }
        match &canonical {
            None => {
                spot_checks(&world, &scratch);
                canonical = Some((scratch, members_scratch))
            }
            Some((c, m)) => {
                if *c != scratch || *m != members_scratch {
                    out.scratch_differs.push(format!("order #{seed}"));
                }
            }
        }
    }
    out
}

/// Without two migrations that start from the same `old_cid`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stored_view_equals_from_scratch_for_random_orders() {
    let o = run("plain", false, 40).await;
    assert!(o.scratch_differs.is_empty(), "from-scratch results differ between orders: {:?}", o.scratch_differs);
    assert!(
        o.stale.is_empty(),
        "{} of {} arrival orders left a stored view that differs from the from-scratch result:\n{}",
        o.stale.len(),
        o.trials,
        o.stale.join("\n")
    );
}

/// The same records plus one more `segment.cid_migrate` from the same `old_cid`, signed by both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stored_view_equals_from_scratch_with_competing_cid_migrations() {
    let o = run("cid", true, 40).await;
    assert!(o.scratch_differs.is_empty(), "from-scratch results differ between orders: {:?}", o.scratch_differs);
    assert!(
        o.stale.is_empty(),
        "{} of {} arrival orders left a stored view that differs from the from-scratch result; first:\n{}",
        o.stale.len(),
        o.trials,
        o.stale.first().cloned().unwrap_or_default()
    );
}
