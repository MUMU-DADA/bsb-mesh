//! The node against the formal model of the rules (`formal/`, Lean 4).
//!
//! `tests/vectors/formal_rules.txt` is printed by the model (`formal/Vectors.lean`): several
//! thousand cases, each with the answer the model expects. Here every case is built out of real
//! signed records on a node with three anchor nodes, and what the node stores is compared with
//! it. A change of the tally that the model does not follow, or the other way round, fails here.

use bsb_mesh::config::Config;
use bsb_mesh::crypto::NodeKeyPair;
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::IngestSource;
use bsb_mesh::protocol::{
    now_unix_ms, CouncilAppointPayload, CouncilProposePayload, CouncilVoteChoice,
    CouncilVotePayload, EventKind, EventOrigin, SegmentSubmitPayload, SegmentVotePayload,
    SignedEvent, TrustAction, TrustAttestPayload, TrustSubjectType, VoteType,
};
use bsb_mesh::state::AppState;
use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use zip::write::SimpleFileOptions;

const SUBMIT_BITS: u32 = 8;
const VOTE_BITS: u32 = 6;
const VECTORS: &str = include_str!("../vectors/formal_rules.txt");
const HEADER: &str = "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n";

fn hex_id(n: u64) -> String {
    format!("{n:064x}")
}

/// The lines of one kind, as numbers (the leading tag left out).
fn cases(tag: &str) -> Vec<Vec<i64>> {
    VECTORS
        .lines()
        .filter(|l| l.split_whitespace().next() == Some(tag))
        .map(|l| l.split_whitespace().skip(1).map(|x| x.parse::<i64>().unwrap()).collect())
        .collect()
}

fn vote_at(
    kp: &NodeKeyPair,
    origin: EventOrigin,
    target: &str,
    vt: VoteType,
    category: Option<&str>,
    legacy: Option<String>,
    created_at: u64,
) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        origin,
        EventKind::SegmentVote,
        serde_json::to_value(SegmentVotePayload {
            target_uuid: target.into(),
            service: "Bilibili".into(),
            rev: 1,
            vote_type: vt,
            category: category.map(str::to_string),
            legacy_user_hash: legacy,
        })
        .unwrap(),
        created_at,
        VOTE_BITS,
    )
    .unwrap()
}

fn vote(kp: &NodeKeyPair, origin: EventOrigin, target: &str, vt: VoteType, legacy: Option<String>) -> SignedEvent {
    vote_at(kp, origin, target, vt, None, legacy, now_unix_ms())
}

fn submit(kp: &NodeKeyPair, video: &str) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: video.into(),
            cid: "100".into(),
            start_ms: 10_000,
            end_ms: 40_000,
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

fn attest(
    kp: &NodeKeyPair,
    subject_type: TrustSubjectType,
    subject_id: &str,
    more: &[String],
    action: TrustAction,
    category: Option<&str>,
) -> SignedEvent {
    SignedEvent::build_and_sign(
        kp,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type,
            subject_id: subject_id.into(),
            action,
            category: category.map(str::to_string),
            service: (subject_type == TrustSubjectType::VideoCategory).then(|| "Bilibili".to_string()),
            reason: String::new(),
            expires_at: None,
            subject_ids: more.to_vec(),
        })
        .unwrap(),
        crate::common::monotonic_now_ms(),
        SUBMIT_BITS,
    )
    .unwrap()
}

/// A node of a network with three anchor nodes A, B, C, each with a bridge in its unit.
struct Net {
    _root: crate::common::TempDir,
    state: AppState,
    anchors: [NodeKeyPair; 3],
    bridges: [NodeKeyPair; 3],
    /// Keys of nobody in particular, and a bridge no anchor node answers for.
    crowd: [NodeKeyPair; 2],
    stray_bridge: NodeKeyPair,
    /// Regular keys (rule set 9).
    regulars: Vec<NodeKeyPair>,
    pending: Vec<SignedEvent>,
    sent: usize,
}

const VIP: u64 = 0x71;
const USER: u64 = 0x72;

impl Net {
    /// `genesis_rows`: lines of `sponsorTimes.csv` after the header.
    async fn start(tag: &str, genesis_rows: &str, rules9: bool) -> Net {
        let root = crate::common::temp_dir(tag);
        let zip = root.join("database.zip");
        {
            let f = File::create(&zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("sponsorTimes.csv", SimpleFileOptions::default()).unwrap();
            zw.write_all(format!("{HEADER}{genesis_rows}").as_bytes()).unwrap();
            zw.start_file("vipUsers.csv", SimpleFileOptions::default()).unwrap();
            zw.write_all(format!("userID\n{}\n", hex_id(VIP)).as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        let k = NodeKeyPair::generate;
        let anchors = [k(), k(), k()];
        let bridges = [k(), k(), k()];
        let genesis = NodeKeyPair::generate();
        let mut cfg = Config::default();
        cfg.network.council_notice_secs = 0;
        let d = root.join("n");
        std::fs::create_dir_all(&d).unwrap();
        cfg.node.db_path = d.join("bsb-mesh.db");
        cfg.node.node_key_path = d.join("node.key");
        cfg.node.bridge_key_path = d.join("bridge.key");
        cfg.node.read_pool_size = 2;
        cfg.federation.enabled = false;
        cfg.pow.adaptive_surge_per_sec = 0;
        cfg.network.submit_pow_bits = SUBMIT_BITS;
        cfg.network.vote_pow_bits = VOTE_BITS;
        cfg.network.seed_keys = anchors.iter().map(|a| a.pubkey_hex()).collect();
        cfg.network.genesis_keys = vec![genesis.pubkey_hex()];
        // The model's cases are written for these values.
        assert_eq!((cfg.network.crowd_cap_milli, cfg.network.bridge_crowd_vote_milli), (1000, 300));
        import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
        let state = AppState::build(cfg).unwrap();

        let mut net = Net {
            _root: root,
            state,
            anchors,
            bridges,
            crowd: [k(), k()],
            stray_bridge: k(),
            regulars: Vec::new(),
            pending: Vec::new(),
            sent: 0,
        };
        for i in 0..3 {
            let (a, b) = (net.anchors[i].pubkey_hex(), net.bridges[i].pubkey_hex());
            net.put(attest(&net.anchors[i], TrustSubjectType::Pubkey, &b, &[], TrustAction::Trust, None));
            net.put(attest(&net.bridges[i], TrustSubjectType::Pubkey, &a, &[], TrustAction::Trust, None));
        }
        if rules9 {
            // The genesis key names the same three anchor nodes and puts rule set 9 in force.
            let mut list: Vec<String> = net.anchors.iter().map(|a| a.pubkey_hex()).collect();
            list.sort();
            let network = net.state.db.network.network_id.clone();
            net.put(
                SignedEvent::build_and_sign(
                    &genesis,
                    EventOrigin::Native,
                    EventKind::CouncilAppoint,
                    serde_json::to_value(CouncilAppointPayload {
                        network,
                        epoch: 1,
                        sub_epoch: 0,
                        seq: 0,
                        anchors: list,
                        rules_version: Some(bsb_mesh::network::RULES_V9),
                        delegate_keys: vec![],
                        delegates_required: 0,
                    })
                    .unwrap(),
                    now_unix_ms(),
                    SUBMIT_BITS,
                )
                .unwrap(),
            );
            // Twelve regular keys: anchor nodes A and B say so, each in ONE record about all twelve.
            net.regulars = (0..12).map(|_| k()).collect();
            let mut ids: Vec<String> = net.regulars.iter().map(|r| r.pubkey_hex()).collect();
            ids.sort();
            for i in 0..2 {
                net.put(attest(
                    &net.anchors[i],
                    TrustSubjectType::Pubkey,
                    &ids[0],
                    &ids[1..],
                    TrustAction::Regular,
                    None,
                ));
            }
        }
        net.flush().await;
        let t = net.state.db.current_trust();
        assert_eq!((t.anchors.len(), t.units_needed(), t.rules9()), (3, 2, rules9));
        for i in 0..3 {
            assert_eq!(t.unit(&net.bridges[i].pubkey_hex()), Some(net.anchors[i].pubkey_hex().as_str()));
        }
        assert_eq!(t.unit(&net.stray_bridge.pubkey_hex()), None);
        assert_eq!(t.regular_pubkeys.len(), net.regulars.len());
        net
    }

    fn put(&mut self, ev: SignedEvent) {
        self.pending.push(ev);
    }

    /// Hand what was collected to the node, as records pulled from a peer (no limits of a door).
    async fn flush(&mut self) {
        for chunk in std::mem::take(&mut self.pending).chunks(200) {
            let n = chunk.len();
            let res = self
                .state
                .verify_and_ingest_batch(chunk.to_vec(), IngestSource::PeerPull)
                .await
                .unwrap();
            assert_eq!((res.accepted, res.rejected), (n, 0), "{:?}", res.errors.first());
            self.sent += n;
        }
    }

    async fn maybe_flush(&mut self) {
        if self.pending.len() >= 400 {
            self.flush().await;
        }
    }

    /// `segment_id -> (votes, category)` as the node serves it.
    async fn view(&self) -> HashMap<String, (i64, String)> {
        self.state
            .db
            .reader
            .with_conn(|conn| {
                let mut stmt = conn.prepare("SELECT segment_id, votes, category FROM segments_view")?;
                let mut rows = stmt.query([])?;
                let mut out = HashMap::new();
                while let Some(r) = rows.next()? {
                    out.insert(r.get::<_, String>(0)?, (r.get::<_, i64>(1)?, r.get::<_, String>(2)?));
                }
                Ok(out)
            })
            .await
            .unwrap()
    }

    /// One legacy user at several anchor nodes: `(unit, dir, time)` per vote.
    fn legacy_votes(&mut self, id: &str, vip: bool, votes: &[i64], base_ts: u64) {
        let user = hex_id(if vip { VIP } else { USER });
        for v in votes.chunks(3) {
            let (unit, dir, time) = (v[0] as usize, v[1], v[2] as u64);
            let ev = vote_at(
                &self.bridges[unit],
                EventOrigin::Bridge,
                id,
                if dir < 0 { VoteType::Down } else { VoteType::Up },
                None,
                Some(user.clone()),
                base_ts + time,
            );
            self.put(ev);
        }
    }
}

fn genesis_row(video: &str, id: &str, votes: i64, locked: i64) -> String {
    format!(
        "{video},10.0,40.0,{votes},{locked},{id},{},1700000000000,7,sponsor,skip,Bilibili,600.0,0,0,,100,\n",
        hex_id(0x01)
    )
}

fn report(what: &str, wrong: &[String], total: usize) {
    for w in wrong.iter().take(20) {
        eprintln!("{what} differs: {w}");
    }
    assert!(wrong.is_empty(), "{what}: {} of {total} cases differ from the model", wrong.len());
}

/// Rule set 8: the tally (`Tally.lean`), and one legacy user at several anchor nodes
/// (`Identity.lean`, where under these rules one person can stand behind two units).
#[tokio::test]
async fn rule_set_8_the_node_computes_what_the_model_computes() {
    use EventOrigin::{Bridge, Native};
    use VoteType::{Down, Up};
    let t8 = cases("T8");
    let legacy: Vec<Vec<i64>> = cases("L").into_iter().filter(|c| c[0] == 8).collect();
    assert!(t8.len() >= 1000 && legacy.len() >= 100);

    let mut rows = String::new();
    for (i, c) in t8.iter().enumerate() {
        rows.push_str(&genesis_row(&format!("BVt{i}"), &format!("t8-{i}"), c[0], c[1]));
    }
    for i in 0..legacy.len() {
        rows.push_str(&genesis_row(&format!("BVl{i}"), &format!("l8-{i}"), 0, 0));
    }
    let mut net = Net::start("formal8", &rows, false).await;

    let crowds: [(i64, i64); 3] = [(0, 0), (-2, 0), (1, -4)];
    for (i, c) in t8.iter().enumerate() {
        let id = format!("t8-{i}");
        match c[2] {
            0 => net.put(vote(&net.anchors[0], Native, &id, Down, None)),
            1 => {}
            2 => net.put(vote(&net.anchors[0], Native, &id, Up, None)),
            n => {
                net.put(vote(&net.anchors[0], Native, &id, Down, None));
                for u in 0..(n - 2) {
                    net.put(vote(&net.bridges[0], Bridge, &id, Up, Some(hex_id(0x100 + u as u64))));
                }
            }
        }
        for (unit, opt) in [(1, c[3]), (2, c[4])] {
            match opt {
                0 => net.put(vote(&net.anchors[unit], Native, &id, Down, None)),
                2 => net.put(vote(&net.anchors[unit], Native, &id, Up, None)),
                _ => {}
            }
        }
        let (nat, br) = crowds[c[5] as usize];
        for k in 0..nat.unsigned_abs() as usize {
            net.put(vote(&net.crowd[k], Native, &id, if nat < 0 { Down } else { Up }, None));
        }
        for u in 0..br.unsigned_abs() {
            net.put(vote(&net.stray_bridge, Bridge, &id, if br < 0 { Down } else { Up }, Some(hex_id(0x200 + u))));
        }
        net.maybe_flush().await;
    }
    let base_ts = now_unix_ms() - 60_000;
    for (i, c) in legacy.iter().enumerate() {
        let n = c[2] as usize;
        net.legacy_votes(&format!("l8-{i}"), c[1] == 1, &c[3..3 + 3 * n], base_ts);
        net.maybe_flush().await;
    }
    net.flush().await;

    let got = net.view().await;
    let mut wrong = Vec::new();
    for (i, c) in t8.iter().enumerate() {
        let node = got.get(&format!("t8-{i}")).map(|x| x.0);
        if node != Some(c[6]) {
            wrong.push(format!("T8 {:?}: model {} node {node:?}", &c[..6], c[6]));
        }
    }
    let mut alone = 0;
    for (i, c) in legacy.iter().enumerate() {
        let want = *c.last().unwrap();
        let node = got.get(&format!("l8-{i}")).map(|x| x.0);
        if node != Some(want) {
            wrong.push(format!("L8 {c:?}: model {want} node {node:?}"));
        }
        alone += usize::from(want <= -2);
    }
    assert!(alone > 0, "under rule set 8 one person can take a segment out of service alone");
    eprintln!("formal vectors, rule set 8: {} cases, {} records", t8.len() + legacy.len(), net.sent);
    report("rule set 8", &wrong, t8.len() + legacy.len());
}

/// Rule set 9: community votes and what protects a segment from them, the community's category
/// (`Rules9.lean`), and one legacy user at several anchor nodes (`Identity.lean`: never alone).
#[tokio::test]
async fn rule_set_9_the_node_computes_what_the_model_computes() {
    use EventOrigin::Native;
    use VoteType::{Category, Down, Up};
    let t9 = cases("T9");
    let c9 = cases("C9");
    let legacy: Vec<Vec<i64>> = cases("L").into_iter().filter(|c| c[0] == 9).collect();
    assert!(t9.len() >= 1000 && c9.len() >= 400 && legacy.len() >= 100);

    let mut rows = String::new();
    for (i, c) in t9.iter().enumerate() {
        match c[0] {
            0 => rows.push_str(&genesis_row(&format!("BVt{i}"), &format!("t9-{i}"), 0, 0)),
            1 => rows.push_str(&genesis_row(&format!("BVt{i}"), &format!("t9-{i}"), 0, 1)),
            2 => rows.push_str(&genesis_row(&format!("BVt{i}"), &format!("t9-{i}"), -1, 0)),
            _ => {}
        }
    }
    for i in 0..c9.len() {
        rows.push_str(&genesis_row(&format!("BVc{i}"), &format!("c9-{i}"), 0, 0));
    }
    for i in 0..legacy.len() {
        rows.push_str(&genesis_row(&format!("BVl{i}"), &format!("l9-{i}"), 0, 0));
    }
    let mut net = Net::start("formal9", &rows, true).await;

    // Segments that were submitted with a key: by nobody in particular, or by anchor node C.
    let stranger = NodeKeyPair::generate();
    let mut t9_ids: Vec<String> = Vec::with_capacity(t9.len());
    for (i, c) in t9.iter().enumerate() {
        match c[0] {
            3 | 4 => {
                let ev = submit(if c[0] == 3 { &stranger } else { &net.anchors[2] }, &format!("BVn{i}"));
                t9_ids.push(ev.event_id.clone());
                net.put(ev);
                net.maybe_flush().await;
            }
            _ => t9_ids.push(format!("t9-{i}")),
        }
    }
    net.flush().await;

    // T9: kind a b c down up crowd votes
    for (i, c) in t9.iter().enumerate() {
        let id = t9_ids[i].clone();
        if c[1] == 1 {
            net.put(vote(&net.anchors[0], Native, &id, Down, None));
        }
        match c[2] {
            1 => net.put(vote(&net.anchors[1], Native, &id, Down, None)),
            2 => net.put(vote(&net.anchors[1], Native, &id, Up, None)),
            _ => {}
        }
        if c[3] == 1 {
            net.put(vote(&net.anchors[2], Native, &id, Up, None));
        }
        let (down, up) = (c[4] as usize, c[5] as usize);
        for k in 0..down {
            net.put(vote(&net.regulars[k], Native, &id, Down, None));
        }
        for k in down..down + up {
            net.put(vote(&net.regulars[k], Native, &id, Up, None));
        }
        for k in 0..c[6].unsigned_abs() as usize {
            net.put(vote(&net.crowd[k], Native, &id, Down, None));
        }
        net.maybe_flush().await;
    }

    // C9: rS rA rB prot lock category
    let names = ["sponsor", "intro", "outro"];
    for (i, c) in c9.iter().enumerate() {
        let id = format!("c9-{i}");
        let mut k = 0usize;
        for (which, n) in [(0usize, c[0]), (1, c[1]), (2, c[2])] {
            for _ in 0..n {
                net.put(vote_at(&net.regulars[k], Native, &id, Category, Some(names[which]), None, now_unix_ms()));
                k += 1;
            }
        }
        if c[3] == 1 {
            net.put(vote_at(&net.anchors[2], Native, &id, Category, Some("sponsor"), None, now_unix_ms()));
        }
        if c[4] > 0 {
            for a in 0..2 {
                net.put(attest(
                    &net.anchors[a],
                    TrustSubjectType::VideoCategory,
                    &format!("BVc{i}"),
                    &[],
                    TrustAction::Lock,
                    Some(names[c[4] as usize - 1]),
                ));
            }
        }
        net.maybe_flush().await;
    }

    let base_ts = now_unix_ms() - 60_000;
    for (i, c) in legacy.iter().enumerate() {
        let n = c[2] as usize;
        net.legacy_votes(&format!("l9-{i}"), c[1] == 1, &c[3..3 + 3 * n], base_ts);
        net.maybe_flush().await;
    }
    net.flush().await;

    let got = net.view().await;
    let mut wrong = Vec::new();
    let mut taken_out = 0;
    for (i, c) in t9.iter().enumerate() {
        let node = got.get(&t9_ids[i]).map(|x| x.0);
        if node != Some(c[7]) {
            wrong.push(format!("T9 {:?}: model {} node {node:?}", &c[..7], c[7]));
        }
        taken_out += usize::from(c[7] <= -2);
    }
    let mut moved = 0;
    for (i, c) in c9.iter().enumerate() {
        let want = names[c[5] as usize];
        let node = got.get(&format!("c9-{i}")).map(|x| x.1.as_str());
        if node != Some(want) {
            wrong.push(format!("C9 {:?}: model {want} node {node:?}", &c[..5]));
        }
        moved += usize::from(c[5] != 0);
    }
    for (i, c) in legacy.iter().enumerate() {
        let want = *c.last().unwrap();
        assert!(want > -2, "under rule set 9 one person never takes a segment out of service alone");
        let node = got.get(&format!("l9-{i}")).map(|x| x.0);
        if node != Some(want) {
            wrong.push(format!("L9 {c:?}: model {want} node {node:?}"));
        }
    }
    assert!(taken_out > 100 && moved > 20, "the cases exercise the community: {taken_out}, {moved}");
    let total = t9.len() + c9.len() + legacy.len();
    eprintln!("formal vectors, rule set 9: {total} cases, {} records", net.sent);
    report("rule set 9", &wrong, total);
}

/// Rule set 9 comes into force by a resolution of the anchor nodes, and everything that was
/// decided under rule set 8 is counted again by itself: the segment one person took out alone
/// comes back, the votes of regular keys start to count as the community's, and they stop
/// counting when an anchor node takes its word back.
#[tokio::test]
async fn enacting_rule_set_9_recounts_what_rule_set_8_decided() {
    use EventOrigin::Native;
    use VoteType::{Down, Up};
    let rows = [("BVe1", "e-solo"), ("BVe2", "e-community"), ("BVe3", "e-safe")]
        .iter()
        .map(|(v, id)| genesis_row(v, id, 0, 0))
        .collect::<String>();
    let mut net = Net::start("enact9", &rows, false).await;
    let votes_of = |got: &HashMap<String, (i64, String)>| {
        ["e-solo", "e-community", "e-safe"].map(|id| got[id].0)
    };

    // One legacy user votes down at anchor node A, then at anchor node B.
    net.legacy_votes("e-solo", false, &[0, -1, 1, 1, -1, 2], now_unix_ms() - 60_000);
    // Three keys that anchor nodes A and B already call regular vote two segments down;
    // anchor node C itself votes for one of the two.
    let regs: Vec<NodeKeyPair> = (0..3).map(|_| NodeKeyPair::generate()).collect();
    let mut ids: Vec<String> = regs.iter().map(|r| r.pubkey_hex()).collect();
    ids.sort();
    for a in 0..2 {
        net.put(attest(&net.anchors[a], TrustSubjectType::Pubkey, &ids[0], &ids[1..], TrustAction::Regular, None));
    }
    for r in &regs {
        net.put(vote(r, Native, "e-community", Down, None));
        net.put(vote(r, Native, "e-safe", Down, None));
    }
    net.put(vote(&net.anchors[2], Native, "e-safe", Up, None));
    net.flush().await;

    // Rule set 8: one person stood behind two units; the three keys are part of the crowd.
    let t = net.state.db.current_trust();
    assert!(!t.rules9() && t.regular_pubkeys.is_empty());
    assert_eq!(votes_of(&net.view().await), [-2, 0, 1]);

    // Anchor node A proposes rule set 9, anchor node B approves (this network has no notice period).
    let network = net.state.db.network.network_id.clone();
    let propose = SignedEvent::build_and_sign(
        &net.anchors[0],
        Native,
        EventKind::CouncilPropose,
        serde_json::to_value(CouncilProposePayload {
            network: network.clone(),
            epoch: 0,
            sub_epoch: 0,
            add: vec![],
            remove: vec![],
            rules_version: Some(bsb_mesh::network::RULES_V9),
            reason: "rule set 9".into(),
            voting_secs: 7 * 86_400,
        })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    )
    .unwrap();
    let approve = SignedEvent::build_and_sign(
        &net.anchors[1],
        Native,
        EventKind::CouncilVote,
        serde_json::to_value(CouncilVotePayload {
            network,
            resolution_id: propose.event_id.clone(),
            choice: CouncilVoteChoice::Approve,
            rev: 1,
            reason: String::new(),
        })
        .unwrap(),
        now_unix_ms(),
        VOTE_BITS,
    )
    .unwrap();
    net.put(propose);
    net.put(approve);
    net.flush().await;

    let t = net.state.db.current_trust();
    assert!(t.rules9() && net.state.db.is_rules_version_supported());
    assert_eq!(t.regular_pubkeys.len(), 3);
    // One person, one vote; three regular keys take a segment out; not the one an anchor node
    // itself voted for.
    assert_eq!(votes_of(&net.view().await), [-1, -2, 1]);

    // Anchor node B takes back its word about one of the three keys.
    net.put(attest(&net.anchors[1], TrustSubjectType::Pubkey, &ids[0], &[], TrustAction::Revoke, None));
    net.flush().await;
    assert_eq!(net.state.db.current_trust().regular_pubkeys.len(), 2);
    assert_eq!(votes_of(&net.view().await), [-1, 0, 1]);
}

/// A statement about the most keys one record may name still fits the size limit of a record.
#[tokio::test]
async fn a_statement_about_the_most_keys_fits_one_record() {
    let mut net = Net::start("manykeys", "", false).await;
    let max = bsb_mesh::protocol::MAX_ATTEST_SUBJECT_IDS;
    let ids: Vec<String> = (1..=max as u64 + 2).map(|n| format!("{:064x}", n * 0x0101_0101_0101)).collect();
    let full = attest(&net.anchors[0], TrustSubjectType::Pubkey, &ids[0], &ids[1..=max], TrustAction::Regular, None);
    assert!(full.verify_event_id().is_ok());
    let size = serde_json::to_string(&full.payload).unwrap().len();
    assert!(size < 4096 - 300, "payload of {size} bytes leaves room for the envelope");
    net.put(full);
    net.flush().await;
    let over = SignedEvent::build_and_sign(
        &net.anchors[0],
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::Pubkey,
            subject_id: ids[0].clone(),
            action: TrustAction::Regular,
            category: None,
            service: None,
            reason: String::new(),
            expires_at: None,
            subject_ids: ids[1..=max + 1].to_vec(),
        })
        .unwrap(),
        now_unix_ms(),
        SUBMIT_BITS,
    );
    assert!(over.is_err() || over.unwrap().parse_and_validate_payload().is_err());
}
