//! Review 5 (independent reviewer of the fixes made after review 4): differential tests for the
//! narrowed trust diff (a unit forming or dissolving no longer recomputes every voted segment)
//! and for the narrowed recompilation trigger at ingest.
//!
//! In both worlds the NUMBER of anchor nodes never changes, so the vote caps and "more than half"
//! never move and nothing ever sets `weights_changed` / `majority_changed`: whatever is
//! recomputed is recomputed because of `changed_pubkeys`, hides, locks and legacy bans alone.
//! - world C: three anchor nodes throughout; members are swapped by appointment (one of them a
//!   key of a unit that is promoted, one an anchor node that stays behind in a unit), bridges
//!   join, leave and change units, one legacy user votes through several bridges.
//! - world D: one anchor node throughout, replaced by a key of its own unit and back.
//!
//! Harness copied from tests/review_round4_orders.rs: random arrival orders and batch sizes,
//! stored view against a recomputation from scratch.
#![allow(unused_imports, dead_code)]

use bsb_mesh::config::Config;
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::repo::bridge_namespaced_id;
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
use std::collections::BTreeSet;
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

    fn submit(&mut self, kp: &NodeKeyPair, video: &str, start_ms: u64, legacy: Option<&str>) -> SignedEvent {
        let t = self.next_t();
        SignedEvent::build_and_sign(
            kp,
            if legacy.is_some() { EventOrigin::Bridge } else { EventOrigin::Native },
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
                legacy_user_hash: legacy.map(|l| l.to_string()),
            })
            .unwrap(),
            t,
            SUBMIT_BITS,
        )
        .unwrap()
    }

    fn vote(&mut self, kp: &NodeKeyPair, target: &str, vt: VoteType, cat: Option<&str>, legacy: Option<&str>) -> SignedEvent {
        let t = self.next_t();
        SignedEvent::build_and_sign(
            kp,
            if legacy.is_some() { EventOrigin::Bridge } else { EventOrigin::Native },
            EventKind::SegmentVote,
            serde_json::to_value(SegmentVotePayload {
                target_uuid: target.into(),
                service: "Bilibili".into(),
                rev: 1,
                vote_type: vt,
                category: cat.map(|c| c.to_string()),
                legacy_user_hash: legacy.map(|l| l.to_string()),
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
    /// segment id -> short name
    names: Vec<(String, &'static str)>,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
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

fn write_genesis(zip: &Path, rows: &str, vip: &str, lock: &str) {
    let f = File::create(zip).unwrap();
    let mut zw = zip::ZipWriter::new(f);
    zw.start_file("sponsorTimes.csv", SimpleFileOptions::default()).unwrap();
    zw.write_all(format!("{HEADER}{rows}").as_bytes()).unwrap();
    zw.start_file("vipUsers.csv", SimpleFileOptions::default()).unwrap();
    zw.write_all(format!("userID\n{vip}\n").as_bytes()).unwrap();
    zw.start_file("lockCategories.csv", SimpleFileOptions::default()).unwrap();
    zw.write_all(format!("videoID,category,actionType,reason,service\n{lock}").as_bytes()).unwrap();
    zw.finish().unwrap();
}

fn new_world(tag: &str, rows: &str, vip: &str, lock: &str, genesis: &NodeKeyPair, seeds: &[&NodeKeyPair]) -> (World, String) {
    let root = crate::common::unique_temp_dir(&format!("r5_rand_{tag}"));
    let zip = root.join("database.zip");
    write_genesis(&zip, rows, vip, lock);
    let world = World {
        root,
        zip,
        genesis_key: genesis.pubkey_hex(),
        seeds: seeds.iter().map(|k| k.pubkey_hex()).collect(),
        events: Vec::new(),
        names: Vec::new(),
    };
    let net = {
        let cfg = cfg_for(&world, "probe");
        import_database_zip(&cfg.node.db_path, &world.zip, None).unwrap();
        AppState::build(cfg).unwrap().db.network.network_id.clone()
    };
    (world, net)
}

/// Three anchor nodes at every moment.
fn build_world_c() -> World {
    let (u1, u2, vip, x1) = (hex_id(1), hex_id(2), hex_id(9), hex_id(0x33));
    let rows = format!(
        "BVg1,10.0,40.0,0,0,g1,{u1},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
         BVg2,10.0,40.0,2,1,g2,{u1},1700000000000,9,intro,skip,Bilibili,600.0,0,0,,100,\n\
         BVg3,10.0,40.0,-1,0,g3,{u2},1700000000000,3,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
         BVlock,10.0,40.0,0,0,g4,{u2},1700000000000,0,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
         BVg5,10.0,40.0,-2,0,g5,{x1},1700000000000,0,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
         BVg6,10.0,40.0,-1,0,g6,{x1},1700000000000,0,sponsor,skip,Bilibili,600.0,0,0,,100,\n"
    );
    let k = NodeKeyPair::generate;
    let (g, m1, m2, m3, m4, p) = (k(), k(), k(), k(), k(), k());
    let (b1, b2, b3, b4, b5, st) = (k(), k(), k(), k(), k(), k());
    let (a1, a2, a3) = (k(), k(), k());
    let (mut world, net) = new_world("c", &rows, &vip, "BVlock,sponsor,skip,clean,Bilibili\n", &g, &[&m1, &m2, &m3]);

    let mut mk = Maker { t: now_unix_ms() - 86_400_000 };
    use TrustAction::{Ban, Hide, Lock, Revoke, Trust};
    use TrustSubjectType::{LegacyUser, Pubkey, Segment, VideoCategory};
    use VoteType::{Category, Down, Up};
    let mut ev: Vec<SignedEvent> = Vec::new();

    let s1 = mk.submit(&a1, "BV1", 30_000, None);
    let s2 = mk.submit(&b1, "BV2", 30_000, Some(&x1));
    let s3 = mk.submit(&b2, "BV2", 90_000, Some(&u1));
    let s4 = mk.submit(&m3, "BVlock", 60_000, None);
    let s5 = mk.submit(&p, "BV5", 30_000, None);
    let s6 = mk.submit(&b4, "BV6", 30_000, Some(&u2));
    let s7 = mk.submit(&a1, "BV7", 30_000, None);
    let s8 = mk.submit(&m2, "BV8", 30_000, None);
    let s9 = mk.submit(&b3, "BV9", 30_000, Some(&u1));
    let s10 = mk.submit(&st, "BV10", 30_000, None);
    for s in [&s1, &s2, &s3, &s4, &s5, &s6, &s7, &s8, &s9, &s10] {
        ev.push(s.clone());
    }

    // Councils: [m1 m2 m3] (the definition), [m1 m2 m4], [m1 p m4]. Always three.
    ev.push(mk.appoint(&g, &net, 1, &[&m1, &m2, &m4]));
    ev.push(mk.appoint(&g, &net, 2, &[&m1, &p, &m4]));
    ev.push(mk.appoint(&a1, &net, 9, &[&a1, &a2, &a3]));
    ev.push(mk.appoint(&g, &hex_id(0x77), 7, &[&a1, &a2, &a3]));

    // Units.
    for (anchor, key) in [(&m1, &b1), (&m1, &p), (&m1, &m2), (&m3, &b3), (&m4, &b4)] {
        ev.push(mk.attest(anchor, Pubkey, &key.pubkey_hex(), Trust, None));
        ev.push(mk.attest(key, Pubkey, &anchor.pubkey_hex(), Trust, None));
    }
    // b2: first in m2's unit, then takes that back and joins m1's.
    ev.push(mk.attest(&m2, Pubkey, &b2.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&b2, Pubkey, &m2.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&b2, Pubkey, &m2.pubkey_hex(), Revoke, None));
    ev.push(mk.attest(&b2, Pubkey, &m1.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&m1, Pubkey, &b2.pubkey_hex(), Trust, None));
    // b5: claimed by m1 and m4, signs for m3 and m4 (in m4's unit once m3 is gone and m4 is in).
    ev.push(mk.attest(&m1, Pubkey, &b5.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&m4, Pubkey, &b5.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&b5, Pubkey, &m3.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&b5, Pubkey, &m4.pubkey_hex(), Trust, None));
    // A stranger signs for m1 long before m1 signs for it.
    ev.push(mk.attest(&st, Pubkey, &m1.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&st, Pubkey, &m1.pubkey_hex(), Revoke, None));
    ev.push(mk.attest(&st, Pubkey, &m1.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&m1, Pubkey, &st.pubkey_hex(), Trust, None));
    // Somebody nobody signed for makes statements about anchor nodes (must change nothing).
    ev.push(mk.attest(&a1, Pubkey, &m1.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&a1, Pubkey, &m4.pubkey_hex(), Ban, None));

    // Bans, hides, locks by subsets that are a majority under some councils only.
    ev.push(mk.attest(&m1, Pubkey, &a2.pubkey_hex(), Ban, None));
    ev.push(mk.attest(&m2, Pubkey, &a2.pubkey_hex(), Ban, None));
    ev.push(mk.attest(&m1, Pubkey, &a3.pubkey_hex(), Ban, None));
    ev.push(mk.attest(&m4, Pubkey, &a3.pubkey_hex(), Ban, None));
    ev.push(mk.attest(&m4, Pubkey, &b3.pubkey_hex(), Ban, None));
    ev.push(mk.attest(&p, Pubkey, &b3.pubkey_hex(), Ban, None));
    ev.push(mk.attest(&m1, Pubkey, &g.pubkey_hex(), Ban, None));
    ev.push(mk.attest(&m2, Pubkey, &g.pubkey_hex(), Ban, None));
    ev.push(mk.attest(&m1, LegacyUser, &u2, Ban, None));
    ev.push(mk.attest(&m3, LegacyUser, &u2, Ban, None));
    ev.push(mk.attest(&m1, Segment, &s1.event_id, Hide, None));
    ev.push(mk.attest(&m3, Segment, &s1.event_id, Hide, None));
    ev.push(mk.attest(&m4, Segment, &s7.event_id, Hide, None));
    ev.push(mk.attest(&p, Segment, &s7.event_id, Hide, None));
    ev.push(mk.attest(&p, Segment, &s7.event_id, Revoke, None));
    ev.push(mk.attest(&m1, VideoCategory, "BV2", Lock, Some("sponsor")));
    ev.push(mk.attest(&m2, VideoCategory, "BV2", Lock, Some("sponsor")));
    ev.push(mk.attest(&m4, VideoCategory, "BV7", Lock, Some("outro")));
    ev.push(mk.attest(&p, VideoCategory, "BV7", Lock, Some("outro")));

    // Votes.
    ev.push(mk.vote(&m1, &s1.event_id, Up, None, None));
    ev.push(mk.vote(&m3, &s1.event_id, Down, None, None));
    for anon in [&a2, &a3, &k(), &k()] {
        ev.push(mk.vote(anon, &s1.event_id, Down, None, None));
    }
    ev.push(mk.vote(&b1, "g1", Down, None, Some(&vip)));
    ev.push(mk.vote(&b1, "g1", Down, None, Some(&u2)));
    ev.push(mk.vote(&b2, "g1", Up, None, Some(&u2)));
    ev.push(mk.vote(&b3, "g1", Down, None, Some(&x1)));
    ev.push(mk.vote(&b4, "g1", Down, None, Some(&x1)));
    ev.push(mk.vote(&m2, "g1", Down, None, None));
    ev.push(mk.vote(&b1, "g3", Down, None, Some(&x1)));
    ev.push(mk.vote(&b5, "g3", Up, None, Some(&u1)));
    ev.push(mk.vote(&k(), "g3", Down, None, None));
    ev.push(mk.vote(&m2, "g6", Down, None, None));
    ev.push(mk.vote(&b4, "g6", Down, None, Some(&vip)));
    ev.push(mk.vote(&b2, "g6", Down, None, Some(&u1)));
    ev.push(mk.vote(&st, "g6", Down, None, None));
    ev.push(mk.vote(&m1, "g5", Up, None, None));
    ev.push(mk.vote(&b3, "g5", Up, None, Some(&vip)));
    ev.push(mk.vote(&k(), "g5", Up, None, None));
    ev.push(mk.vote(&b2, "g2", Down, None, Some(&vip)));
    ev.push(mk.vote(&m2, "g2", Category, Some("outro"), None));
    ev.push(mk.vote(&p, "g2", Category, Some("outro"), None));
    ev.push(mk.vote(&k(), "g2", Category, Some("outro"), None));
    for i in 0..4u64 {
        ev.push(mk.vote(&b3, &s7.event_id, Down, None, Some(&hex_id(0x900 + i))));
    }
    ev.push(mk.vote(&m2, &s7.event_id, Category, Some("outro"), None));
    ev.push(mk.vote(&p, &s7.event_id, Category, Some("outro"), None));
    ev.push(mk.vote(&b5, &s7.event_id, Category, Some("outro"), Some(&u1)));
    ev.push(mk.vote(&k(), &s7.event_id, Category, Some("outro"), None));
    ev.push(mk.vote(&a3, &s7.event_id, Category, Some("selfpromo"), None));
    ev.push(mk.vote(&b1, &s2.event_id, Up, None, Some(&u1)));
    ev.push(mk.vote(&b2, &s2.event_id, Down, None, Some(&x1)));
    ev.push(mk.vote(&b2, &s2.event_id, Down, None, Some(&u1)));
    ev.push(mk.vote(&b2, &s3.event_id, Category, Some("intro"), Some(&u1)));
    ev.push(mk.vote(&b1, &s3.event_id, Category, Some("outro"), Some(&u1)));
    ev.push(mk.vote(&b4, &s6.event_id, Up, None, Some(&u1)));
    ev.push(mk.vote(&b5, &s6.event_id, Down, None, Some(&u1)));
    ev.push(mk.vote(&p, &s6.event_id, Down, None, None));
    ev.push(mk.vote(&m2, &s6.event_id, Down, None, None));
    ev.push(mk.vote(&st, &s6.event_id, Down, None, None));
    ev.push(mk.vote(&m1, &s5.event_id, Up, None, None));
    ev.push(mk.vote(&m3, &s5.event_id, Down, None, None));
    ev.push(mk.vote(&b3, &s5.event_id, Down, None, Some(&u1)));
    ev.push(mk.vote(&p, &s8.event_id, Down, None, None));
    ev.push(mk.vote(&b1, &s8.event_id, Down, None, Some(&u1)));
    ev.push(mk.vote(&st, &s8.event_id, Down, None, None));
    ev.push(mk.vote(&m4, &s8.event_id, Down, None, None));
    ev.push(mk.vote(&b1, &s9.event_id, Down, None, Some(&u1)));
    ev.push(mk.vote(&m3, &s9.event_id, Up, None, None));
    ev.push(mk.vote(&m2, &s10.event_id, Down, None, None));
    ev.push(mk.vote(&b5, &s10.event_id, Down, None, Some(&vip)));
    ev.push(mk.vote(&m1, &hex_id(0xdead), Up, None, None));

    // cid migrations: pairs that are two of three under some councils only.
    ev.push(mk.migrate(&m1, "BV1", "100", "200"));
    ev.push(mk.migrate(&m2, "BV1", "100", "200"));
    ev.push(mk.migrate(&m1, "BV1", "200", "250"));
    ev.push(mk.migrate(&p, "BV1", "200", "250"));
    ev.push(mk.migrate(&m3, "BV1", "100", "300"));
    ev.push(mk.migrate(&m4, "BV1", "100", "300"));
    ev.push(mk.migrate(&m4, "BV7", "100", "500"));
    ev.push(mk.migrate(&p, "BV7", "100", "500"));
    ev.push(mk.migrate(&m2, "BV7", "100", "600"));
    ev.push(mk.migrate(&m3, "BV7", "100", "600"));
    ev.push(mk.migrate(&m1, "BV5", "100", "400"));
    ev.push(mk.migrate(&m3, "BV5", "100", "400"));
    ev.push(mk.migrate(&b1, "BV8", "100", "700"));
    ev.push(mk.migrate(&m1, "BV8", "100", "700"));

    world.events = ev;
    for (name, s) in [
        ("s1", &s1), ("s2", &s2), ("s3", &s3), ("s4", &s4), ("s5", &s5), ("s6", &s6), ("s7", &s7),
        ("s8", &s8), ("s9", &s9), ("s10", &s10),
    ] {
        world.names.push((s.event_id.clone(), name));
    }
    world
}

/// One anchor node at every moment: m1 (the definition), then q, then m1, then q.
fn build_world_d() -> World {
    let (u1, u2, vip, x1) = (hex_id(1), hex_id(2), hex_id(9), hex_id(0x33));
    let rows = format!(
        "BVg1,10.0,40.0,0,0,g1,{u1},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
         BVg2,10.0,40.0,2,1,g2,{u1},1700000000000,9,intro,skip,Bilibili,600.0,0,0,,100,\n\
         BVg3,10.0,40.0,-1,0,g3,{u2},1700000000000,3,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
         BVlock,10.0,40.0,0,0,g4,{u2},1700000000000,0,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
         BVg5,10.0,40.0,-2,0,g5,{x1},1700000000000,0,sponsor,skip,Bilibili,600.0,0,0,,100,\n"
    );
    let k = NodeKeyPair::generate;
    let (g, m1, q, b1, b2, b3, a1, a2) = (k(), k(), k(), k(), k(), k(), k(), k());
    let (mut world, net) = new_world("d", &rows, &vip, "BVlock,sponsor,skip,clean,Bilibili\n", &g, &[&m1]);

    let mut mk = Maker { t: now_unix_ms() - 86_400_000 };
    use TrustAction::{Ban, Hide, Lock, Trust};
    use TrustSubjectType::{LegacyUser, Pubkey, Segment, VideoCategory};
    use VoteType::{Category, Down, Up};
    let mut ev: Vec<SignedEvent> = Vec::new();

    let s1 = mk.submit(&b1, "BV1", 30_000, Some(&u1));
    let s2 = mk.submit(&b2, "BV2", 30_000, Some(&u2));
    let s3 = mk.submit(&m1, "BVlock", 60_000, None);
    let s4 = mk.submit(&q, "BVlock", 120_000, None);
    let s5 = mk.submit(&a1, "BV5", 30_000, None);
    let s6 = mk.submit(&b3, "BV6", 30_000, Some(&x1));
    let s7 = mk.submit(&a2, "BV7", 30_000, None);
    for s in [&s1, &s2, &s3, &s4, &s5, &s6, &s7] {
        ev.push(s.clone());
    }

    ev.push(mk.appoint(&g, &net, 1, &[&q]));
    ev.push(mk.appoint(&g, &net, 2, &[&m1]));
    ev.push(mk.appoint(&g, &net, 3, &[&q]));

    // m1 and q sign for each other; b1 is a bridge of both, b2 of m1 only, b3 of q only.
    for (anchor, key) in [(&m1, &q), (&q, &m1), (&m1, &b1), (&q, &b1), (&m1, &b2), (&q, &b3)] {
        ev.push(mk.attest(anchor, Pubkey, &key.pubkey_hex(), Trust, None));
        ev.push(mk.attest(key, Pubkey, &anchor.pubkey_hex(), Trust, None));
    }
    ev.push(mk.attest(&m1, Pubkey, &a2.pubkey_hex(), Ban, None));
    ev.push(mk.attest(&q, Pubkey, &b2.pubkey_hex(), Ban, None));
    ev.push(mk.attest(&m1, LegacyUser, &x1, Ban, None));
    ev.push(mk.attest(&m1, Segment, &s5.event_id, Hide, None));
    ev.push(mk.attest(&q, Segment, &s7.event_id, Hide, None));
    ev.push(mk.attest(&m1, VideoCategory, "BV5", Lock, Some("intro")));
    ev.push(mk.attest(&q, VideoCategory, "BV2", Lock, Some("intro")));

    // The submitter votes on their own segment through another bridge of the unit.
    ev.push(mk.vote(&b2, &s1.event_id, Down, None, Some(&u1)));
    ev.push(mk.vote(&b1, &s2.event_id, Category, Some("intro"), Some(&u2)));
    ev.push(mk.vote(&b3, &s2.event_id, Down, None, Some(&u2)));
    ev.push(mk.vote(&b1, &s6.event_id, Down, None, Some(&x1)));
    // Genesis submitters through bridges.
    ev.push(mk.vote(&b3, "g1", Down, None, Some(&u1)));
    ev.push(mk.vote(&b2, "g3", Down, None, Some(&u1)));
    ev.push(mk.vote(&k(), "g3", Down, None, None));
    ev.push(mk.vote(&b1, "g2", Down, None, Some(&u2)));
    ev.push(mk.vote(&k(), "g2", Down, None, None));
    ev.push(mk.vote(&b3, "g5", Up, None, Some(&vip)));
    ev.push(mk.vote(&b2, "g5", Up, None, Some(&u1)));
    ev.push(mk.vote(&k(), "g5", Up, None, None));
    ev.push(mk.vote(&b2, "g4", Down, None, Some(&vip)));
    ev.push(mk.vote(&b3, "g4", Up, None, Some(&vip)));
    // Category votes of the crowd, of bridges' users and of both possible anchor nodes.
    ev.push(mk.vote(&k(), &s5.event_id, Category, Some("intro"), None));
    ev.push(mk.vote(&k(), &s5.event_id, Category, Some("intro"), None));
    ev.push(mk.vote(&b2, &s5.event_id, Category, Some("intro"), Some(&u2)));
    ev.push(mk.vote(&b3, &s5.event_id, Category, Some("outro"), Some(&u2)));
    ev.push(mk.vote(&m1, &s7.event_id, Category, Some("outro"), None));
    ev.push(mk.vote(&q, &s7.event_id, Down, None, None));
    ev.push(mk.vote(&m1, &s4.event_id, Down, None, None));
    ev.push(mk.vote(&q, &s3.event_id, Up, None, None));
    ev.push(mk.vote(&b1, &s3.event_id, Down, None, Some(&u1)));
    ev.push(mk.vote(&b2, &s3.event_id, Down, None, Some(&u1)));

    ev.push(mk.migrate(&m1, "BV1", "100", "200"));
    ev.push(mk.migrate(&q, "BV1", "100", "300"));
    ev.push(mk.migrate(&q, "BV1", "200", "400"));
    ev.push(mk.migrate(&b1, "BV5", "100", "500"));

    world.events = ev;
    for (name, s) in [("s1", &s1), ("s2", &s2), ("s3", &s3), ("s4", &s4), ("s5", &s5), ("s6", &s6), ("s7", &s7)] {
        world.names.push((s.event_id.clone(), name));
    }
    world
}

const COLUMNS: [&str; 8] = ["cid", "category", "votes", "vote_score", "locked", "hidden", "contributor_id", "author"];

async fn dump(world: &World, state: &AppState) -> Vec<(String, Vec<String>)> {
    let names = world.names.clone();
    state
        .db
        .reader
        .with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT segment_id, cid, category, votes, vote_score, locked, hidden, contributor_id, author
                 FROM segments_view ORDER BY segment_id",
            )?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let id: String = r.get(0)?;
                let name = names.iter().find(|(i, _)| *i == id).map(|(_, n)| n.to_string()).unwrap_or(id);
                let mut vals = Vec::new();
                for i in 1..=8 {
                    vals.push(format!("{:?}", r.get_ref(i)?));
                }
                out.push((name, vals));
            }
            out.sort();
            Ok(out)
        })
        .await
        .unwrap()
}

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
    stale_orders: usize,
    stale_cells: BTreeSet<String>,
    scratch_differs: usize,
    snapshot_differs: usize,
    final_view: Vec<(String, Vec<String>)>,
}

async fn run(world: World, trials: u64) -> Outcome {
    let world = Arc::new(world);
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
            let mut rng = StdRng::seed_from_u64(1000 + seed);
            let mut order = world.events.clone();
            match seed {
                0 => {}
                1 => order.reverse(),
                _ => order.shuffle(&mut rng),
            }
            let mut rest = &order[..];
            while !rest.is_empty() {
                let n = match seed {
                    0 | 1 => rest.len(),
                    2..=9 => 1,
                    _ => rng.gen_range(1..=6).min(rest.len()),
                };
                let res = node.verify_and_ingest_batch(rest[..n].to_vec(), IngestSource::PeerPull).await.unwrap();
                assert_eq!((res.accepted, res.rejected), (n, 0), "{:?}", res.errors);
                rest = &rest[n..];
            }
            let stored = dump(&world, &node).await;
            // The snapshot the node works with (never recompiled by a sweep in this test) against
            // the one a fresh start compiles from the same records.
            let live_digest = node.db.current_trust().digest();
            drop(node);
            force_from_scratch(&cfg.node.db_path);
            let node = AppState::build(cfg).unwrap();
            let scratch = dump(&world, &node).await;
            let snap_diff = node.db.current_trust().digest() != live_digest;
            drop(node);
            (seed, stored, scratch, snap_diff)
        });
    }
    let mut results = Vec::with_capacity(trials as usize);
    while let Some(res) = set.join_next().await {
        results.push(res.unwrap());
    }
    results.sort_by_key(|(seed, _, _, _)| *seed);

    let mut out = Outcome { trials: 0, stale_orders: 0, stale_cells: BTreeSet::new(), scratch_differs: 0, snapshot_differs: 0, final_view: Vec::new() };
    let mut canonical: Option<Vec<(String, Vec<String>)>> = None;
    for (_seed, stored, scratch, snap_diff) in results {
        if snap_diff {
            out.snapshot_differs += 1;
        }
        out.trials += 1;
        assert_eq!(stored.len(), scratch.len());
        let mut stale = false;
        for ((name, a), (name2, b)) in stored.iter().zip(scratch.iter()) {
            assert_eq!(name, name2);
            for (i, col) in COLUMNS.iter().enumerate() {
                if a[i] != b[i] {
                    stale = true;
                    out.stale_cells.insert(format!("{name}.{col}: stored {} / recomputed {}", a[i], b[i]));
                }
            }
        }
        if stale {
            out.stale_orders += 1;
        }
        match &canonical {
            None => canonical = Some(scratch),
            Some(c) => {
                if *c != scratch {
                    out.scratch_differs += 1;
                }
            }
        }
    }
    out.final_view = canonical.unwrap_or_default();
    out
}

fn report(tag: &str, o: &Outcome) {
    eprintln!(
        "OBSERVED {tag}: {} of {} arrival orders left a stored view that differs from the recomputation; \
         {} orders gave another from-scratch result than the first; {} orders left a live snapshot that \
         differs from a freshly compiled one",
        o.stale_orders, o.trials, o.scratch_differs, o.snapshot_differs
    );
    for cell in &o.stale_cells {
        eprintln!("    {cell}");
    }
    eprintln!("  final view (cid, category, votes, vote_score, locked, hidden, contributor, author):");
    for (name, vals) in &o.final_view {
        let short: Vec<String> = vals.iter().map(|v| v.chars().take(22).collect()).collect();
        eprintln!("    {name:<4} {}", short.join(" "));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn world_c_three_anchor_nodes_throughout() {
    let o = run(build_world_c(), 40).await;
    report("world C", &o);
    assert_eq!(o.scratch_differs, 0);
    assert_eq!(o.snapshot_differs, 0);
    assert!(o.stale_cells.is_empty(), "{} stale cells", o.stale_cells.len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn world_d_one_anchor_node_throughout() {
    let o = run(build_world_d(), 40).await;
    report("world D", &o);
    assert_eq!(o.scratch_differs, 0);
    assert_eq!(o.snapshot_differs, 0);
    assert!(o.stale_cells.is_empty(), "{} stale cells", o.stale_cells.len());
}
