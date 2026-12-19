//! Differential test of the third review (2026-12-09), reworked for rule set 4: bridges that
//! belong to an anchor node's unit and bridges that do not, a bridge that joins a unit and is let
//! go again, one legacy user at several bridges, namespaced and plain legacy bans.
//!
//! Same method as `view_equals_recompute.rs`: one fixed set of records is fed to a fresh node in
//! random orders and batch sizes; the stored view must equal a from-scratch recomputation, and
//! the from-scratch result must be the same for every order.

use bsb_mesh::config::Config;
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::IngestSource;
use bsb_mesh::protocol::{
    now_unix_ms, CidMigratePayload, EventKind, EventOrigin, SegmentSubmitPayload,
    SegmentVotePayload, SignedEvent, TrustAction, TrustAttestPayload, TrustSubjectType, VoteType,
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
    seeds: Vec<String>,
    events: Vec<SignedEvent>,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn build_world(tag: &str, b2_ends_in_a_unit: bool) -> World {
    let root = crate::common::unique_temp_dir(&format!("r3_votes_{tag}"));
    let (u1, u2, u3, u4, u5, u6, u7, vip) =
        (hex_id(1), hex_id(2), hex_id(3), hex_id(4), hex_id(5), hex_id(6), hex_id(7), hex_id(9));

    let zip = root.join("database.zip");
    {
        let f = File::create(&zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("sponsorTimes.csv", SimpleFileOptions::default()).unwrap();
        zw.write_all(
            format!(
                "{HEADER}\
                 BVg1,10.0,40.0,0,0,g1,{u1},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
                 BVg2,10.0,40.0,1,0,g2,{u2},1700000000000,9,intro,skip,Bilibili,600.0,0,0,,100,\n\
                 BVg3,10.0,40.0,2,1,g3,{u1},1700000000000,3,sponsor,skip,Bilibili,600.0,0,0,,100,\n\
                 BVg4,10.0,40.0,0,0,g4,{u7},1700000000000,3,sponsor,skip,Bilibili,600.0,0,0,,100,\n"
            )
            .as_bytes(),
        )
        .unwrap();
        zw.start_file("vipUsers.csv", SimpleFileOptions::default()).unwrap();
        zw.write_all(format!("userID\n{vip}\n").as_bytes()).unwrap();
        zw.finish().unwrap();
    }

    let k = NodeKeyPair::generate;
    // s1, s2: the two anchor nodes. b1 is s1's bridge, b2 is s2's (for a while), b3 is nobody's.
    let (s1, s2, b1, b2, b3, a1) = (k(), k(), k(), k(), k(), k());
    let ns = |bridge: &NodeKeyPair, user: &str| bsb_mesh::db::repo::bridge_namespaced_id(&bridge.pubkey_hex(), user);
    let mut mk = Maker { t: now_unix_ms() - 86_400_000 };
    use EventOrigin::{Bridge, Native};
    use TrustAction::{Ban, Revoke, Trust};
    use TrustSubjectType::{LegacyUser, Pubkey};
    let mut ev: Vec<SignedEvent> = Vec::new();

    // Submissions through three bridges and one native key.
    let sub_a = mk.submit(&b1, Bridge, "BV10", 30_000, Some(u3.clone()));
    let sub_b = mk.submit(&b2, Bridge, "BV10", 90_000, Some(u3.clone()));
    let sub_c = mk.submit(&b3, Bridge, "BV11", 30_000, Some(u4.clone()));
    let sub_d = mk.submit(&a1, Native, "BV11", 90_000, None);
    let sub_e = mk.submit(&b2, Bridge, "BV12", 30_000, Some(u5.clone()));
    for s in [&sub_a, &sub_b, &sub_c, &sub_d, &sub_e] {
        ev.push(s.clone());
    }

    // The same legacy user at several bridges.
    for b in [&b1, &b2, &b3] {
        ev.push(mk.vote(b, Bridge, "g1", VoteType::Down, None, 1, Some(u5.clone())));
    }
    // The genesis submitter of g1 votes it down through b2 (with two anchor nodes that is an
    // ordinary vote: no single anchor node's bridge speaks for a genesis identity).
    ev.push(mk.vote(&b2, Bridge, "g1", VoteType::Down, None, 1, Some(u1.clone())));
    // A VIP votes both ways at two bridges: one vote per unit, each inside its unit's cap.
    ev.push(mk.vote(&b1, Bridge, "g2", VoteType::Up, None, 1, Some(vip.clone())));
    ev.push(mk.vote(&b2, Bridge, "g2", VoteType::Down, None, 1, Some(vip.clone())));
    ev.push(mk.vote(&b2, Bridge, "g3", VoteType::Down, None, 1, Some(vip.clone())));
    ev.push(mk.vote(&b1, Bridge, "g3", VoteType::Category, Some("intro"), 1, Some(vip.clone())));
    // The submitter of sub_a (at b1) votes on it through b2, and on their other segment through b1.
    ev.push(mk.vote(&b2, Bridge, &sub_a.event_id, VoteType::Down, None, 1, Some(u3.clone())));
    ev.push(mk.vote(&b1, Bridge, &sub_b.event_id, VoteType::Category, Some("outro"), 1, Some(u3.clone())));
    // b3 (in no unit): its users are the crowd; one is the submitter.
    ev.push(mk.vote(&b3, Bridge, &sub_c.event_id, VoteType::Up, None, 1, Some(u6.clone())));
    ev.push(mk.vote(&b3, Bridge, &sub_d.event_id, VoteType::Down, None, 1, Some(u6.clone())));
    ev.push(mk.vote(&b3, Bridge, &sub_d.event_id, VoteType::Down, None, 1, Some(u4.clone())));
    ev.push(mk.vote(&b3, Bridge, "g4", VoteType::Down, None, 1, Some(u4.clone())));
    // Up at one bridge, undone at the other.
    ev.push(mk.vote(&b1, Bridge, &sub_d.event_id, VoteType::Up, None, 1, Some(u5.clone())));
    ev.push(mk.vote(&b2, Bridge, &sub_d.event_id, VoteType::Undo, None, 1, Some(u5.clone())));
    // Revisions inside one bridge, and another bridge in between.
    let up_rev2 = mk.vote(&b1, Bridge, "g4", VoteType::Up, None, 2, Some(u2.clone()));
    ev.push(mk.vote(&b2, Bridge, "g4", VoteType::Down, None, 1, Some(u2.clone())));
    ev.push(mk.vote(&b1, Bridge, "g4", VoteType::Down, None, 1, Some(u2.clone())));
    ev.push(up_rev2);
    ev.push(mk.vote(&b2, Bridge, &sub_e.event_id, VoteType::Down, None, 1, Some(u7.clone())));
    ev.push(mk.vote(&b1, Bridge, &sub_e.event_id, VoteType::Down, None, 1, Some(u5.clone())));
    ev.push(mk.vote(&s1, Native, &sub_c.event_id, VoteType::Down, None, 1, None));

    // Units: b1 and s1 sign for each other, for good. b2 and s2 too; then s2 takes its signature
    // back, and (in one variant) gives it again. s1 signs for b3, which signs for nobody.
    ev.push(mk.attest(&s1, Pubkey, &b1.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&b1, Pubkey, &s1.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&s2, Pubkey, &b2.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&b2, Pubkey, &s2.pubkey_hex(), Trust, None));
    ev.push(mk.attest(&s2, Pubkey, &b2.pubkey_hex(), Revoke, None));
    if b2_ends_in_a_unit {
        ev.push(mk.attest(&s2, Pubkey, &b2.pubkey_hex(), Trust, None));
    }
    ev.push(mk.attest(&s1, Pubkey, &b3.pubkey_hex(), Trust, None));

    // Bans of legacy users: namespaced (one bridge's user) and plain, added and taken back.
    // A ban applies while both anchor nodes stand by it.
    let both = |mk: &mut Maker, ev: &mut Vec<SignedEvent>, who: &str| {
        ev.push(mk.attest(&s1, LegacyUser, who, Ban, None));
        ev.push(mk.attest(&s2, LegacyUser, who, Ban, None));
    };
    both(&mut mk, &mut ev, &ns(&b3, &u6));
    both(&mut mk, &mut ev, &ns(&b3, &u4));
    ev.push(mk.attest(&s1, LegacyUser, &ns(&b3, &u4), Revoke, None));
    both(&mut mk, &mut ev, &ns(&b2, &u5));
    ev.push(mk.attest(&s1, LegacyUser, &ns(&b2, &u3), Ban, None));
    both(&mut mk, &mut ev, &ns(&b1, &u3));
    both(&mut mk, &mut ev, &u7);
    ev.push(mk.attest(&s2, LegacyUser, &u7, Revoke, None));
    both(&mut mk, &mut ev, &u2);
    if !b2_ends_in_a_unit {
        ev.push(mk.attest(&s2, LegacyUser, &u2, Revoke, None));
        ev.push(mk.attest(&s2, LegacyUser, &u7, Ban, None));
    }
    // A cid migration both anchor nodes sign, so migrated genesis rows are in the mix as well.
    ev.push(mk.migrate(&s1, "BVg4", "100", "300"));
    ev.push(mk.migrate(&s2, "BVg4", "100", "300"));

    World {
        root,
        zip,
        seeds: vec![s1.pubkey_hex(), s2.pubkey_hex()],
        events: ev,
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
            None => canonical = Some((scratch, members_scratch)),
            Some((c, m)) => {
                if *c != scratch || *m != members_scratch {
                    out.scratch_differs.push(format!("order #{seed}"));
                }
            }
        }
    }
    out
}

/// b2 joins s2's unit, is let go, and is taken back: it ends inside a unit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridges_and_legacy_bans_incremental_equals_from_scratch_b2_in_a_unit() {
    let o = run("b2in", true, 30).await;
    assert!(o.scratch_differs.is_empty(), "from-scratch results differ between orders: {:?}", o.scratch_differs);
    assert!(
        o.stale.is_empty(),
        "{} of {} arrival orders left a stored view that differs from the from-scratch result; first:\n{}",
        o.stale.len(),
        o.trials,
        o.stale.first().cloned().unwrap_or_default()
    );
}

/// b2 joins s2's unit and is let go: it ends outside every unit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridges_and_legacy_bans_incremental_equals_from_scratch_b2_outside() {
    let o = run("b2out", false, 30).await;
    assert!(o.scratch_differs.is_empty(), "from-scratch results differ between orders: {:?}", o.scratch_differs);
    assert!(
        o.stale.is_empty(),
        "{} of {} arrival orders left a stored view that differs from the from-scratch result; first:\n{}",
        o.stale.len(),
        o.trials,
        o.stale.first().cloned().unwrap_or_default()
    );
}

/// Not a check: prints the result of both variants so a reader can see that the record set
/// exercises what it is meant to (run with `--nocapture`).
#[tokio::test]
async fn show_result_of_both_variants() {
    for (tag, in_unit) in [("show_in", true), ("show_out", false)] {
        let world = build_world(tag, in_unit);
        let cfg = cfg_for(&world, "n");
        import_database_zip(&cfg.node.db_path, &world.zip, None).unwrap();
        let node = AppState::build(cfg).unwrap();
        let res = node.verify_and_ingest_batch(world.events.clone(), IngestSource::PeerPull).await.unwrap();
        assert_eq!(res.rejected, 0, "{:?}", res.errors);
        eprintln!("--- b2 ends in a unit: {in_unit}; with authority/banned: {:?}", members(&node));
        eprintln!("    banned legacy ids: {}", node.db.current_trust().banned_legacy_users.len());
        for line in dump(&node).await {
            eprintln!("{line}");
        }
    }
}
