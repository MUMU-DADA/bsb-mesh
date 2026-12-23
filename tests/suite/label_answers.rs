//! Whole-video labels (`/api/videoLabels`): the answer is what the database holds at that moment,
//! whichever way it is read and whatever is being recomputed while people ask.

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::{video_id_sha256_hex, NodeKeyPair};
use bsb_mesh::db::backend::DbConnExt;
use bsb_mesh::db::genesis::import_database_zip;
use bsb_mesh::db::IngestSource;
use bsb_mesh::protocol::{
    now_unix_ms, EventKind, EventOrigin, SegmentSubmitPayload, SignedEvent, TrustAction, TrustAttestPayload,
    TrustSubjectType,
};
use bsb_mesh::sql_params;
use bsb_mesh::state::AppState;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;

const BITS: u32 = 4;
const LABEL_INDEX: &str = "idx_seg_full_labels";

/// A node with `rows` (lines of `sponsorTimes.csv`) as its genesis, not started yet.
pub fn node(root: &Path, founder: &NodeKeyPair, rows: &str) -> Config {
    let mut cfg = Config::default();
    cfg.network.council_notice_secs = 0;
    cfg.network.seed_keys = vec![founder.pubkey_hex()];
    cfg.network.submit_pow_bits = BITS;
    cfg.network.vote_pow_bits = BITS;
    cfg.node.db_path = root.join("bsb-mesh.db");
    cfg.node.node_key_path = root.join("node.key");
    cfg.node.bridge_key_path = root.join("bridge.key");
    cfg.node.read_pool_size = 4;
    cfg.federation.reject_private_peers = false;
    cfg.node.enabled_services = vec!["Bilibili".into(), "YouTube".into()];
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg.bsb_api.segment_cache_mb = 16;
    let zip = root.join("database.zip");
    let mut zw = zip::ZipWriter::new(std::fs::File::create(&zip).unwrap());
    zw.start_file("sponsorTimes.csv", SimpleFileOptions::default()).unwrap();
    zw.write_all(b"videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,hashedVideoID,cid,description\n").unwrap();
    zw.write_all(rows.as_bytes()).unwrap();
    zw.finish().unwrap();
    import_database_zip(&cfg.node.db_path, &zip, None).unwrap();
    cfg
}

pub async fn start(mut cfg: Config) -> (AppState, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    cfg.node.listen = addr.to_string();
    cfg.node.public_url = url.clone();
    let state = AppState::build(cfg).unwrap();
    let router = build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    (state, url)
}

fn bv(i: usize) -> String {
    format!("BV1Lab{i:06}")
}

/// The contributor of all segments a test bans (a legacy user id is a hash).
fn contributor() -> String {
    format!("{:064x}", 7)
}

/// A ban of that contributor hides everything they submitted, and that follows from the record only
/// after it is stored.
fn ban_contributor(founder: &NodeKeyPair, expires_at: Option<u64>) -> Vec<(SignedEvent, u8, Vec<u8>)> {
    let ban = SignedEvent::build_and_sign(
        founder,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::LegacyUser,
            subject_id: contributor(),
            action: TrustAction::Ban,
            category: None,
            service: None,
            reason: "test".into(),
            expires_at,
            subject_ids: Vec::new(),
        })
        .unwrap(),
        now_unix_ms(),
        BITS,
    )
    .unwrap();
    vec![(ban, founder.suite(), founder.public_key_bytes().to_vec())]
}

/// Every answer that is asked for here: all three-digit prefixes that hold a label, some that hold
/// none, the four- and five-digit ones, the other site, and a batch.
async fn all_answers(http: &reqwest::Client, url: &str, ids: &[String]) -> BTreeMap<String, Value> {
    let mut paths = BTreeSet::new();
    for id in ids {
        let hash = video_id_sha256_hex(id);
        for n in [3, 4, 5] {
            paths.insert(hash[..n].to_string());
            paths.insert(format!("{}?service=YouTube", &hash[..n]));
        }
        paths.insert(format!("{}?service=all", &hash[..3]));
    }
    paths.extend(["000", "fff", "0000", "ffff"].map(String::from));
    let mut out = BTreeMap::new();
    for path in paths {
        let r = http.get(format!("{url}/api/videoLabels/{path}")).send().await.unwrap();
        assert_eq!(r.status(), 200, "{path}");
        out.insert(path, r.json().await.unwrap());
    }
    for (i, part) in ids.chunks(100).enumerate() {
        let r = http.post(format!("{url}/api/videoLabels/batch")).json(&json!({ "videoIDs": part })).send().await.unwrap();
        assert_eq!(r.status(), 200);
        out.insert(format!("batch {i}"), r.json().await.unwrap());
    }
    out
}

/// 1. A hard-disk node of an older version has no `idx_seg_full_labels`: it reads bucket by bucket
///    from the wide index until the small one is built next to everything else, then in one piece.
///    The answers never differ, nor do they from those of a node with the other index layout, and a
///    three-digit prefix is always its sixteen four-digit ones put together.
#[tokio::test]
async fn labels_are_the_same_whichever_way_they_are_read() {
    let ids: Vec<String> = (0..700).map(bv).collect();
    let mut rows = String::new();
    for (i, id) in ids.iter().enumerate() {
        let (category, votes, locked) = [("sponsor", 3, 0), ("selfpromo", 0, 1), ("exclusive_access", 1, 0), ("sponsor", -2, 0), ("intro", 5, 0)][i % 5];
        rows += &format!("{id},0,0,{votes},{locked},lab-{i}-a,u{},{},1,{category},full,Bilibili,300,0,0,,{},\n", i % 9, 1_700_000_000_000u64 + i as u64, 10 + i % 3);
        if i % 4 == 0 {
            rows += &format!("{id},0,0,7,0,lab-{i}-b,u1,{},1,sponsor,full,Bilibili,300,0,0,,{},\n", 1_700_000_100_000u64 + i as u64, 10 + i % 3);
        }
        rows += &format!("{id},5,9,7,0,lab-{i}-c,u1,{},1,sponsor,skip,Bilibili,300,0,0,,10,\n", 1_700_000_200_000u64 + i as u64);
    }
    let founder = NodeKeyPair::generate();
    let http = reqwest::Client::new();
    let mut per_layout = Vec::new();
    for hdd in [false, true] {
        let tmp = crate::common::temp_dir(if hdd { "label_ways_hdd" } else { "label_ways_ssd" });
        let mut cfg = node(tmp.as_path(), &founder, &rows);
        cfg.storage.hdd_covering_index = hdd;
        if hdd {
            // As versions before 0.2.4 left it.
            drop(AppState::build(cfg.clone()).unwrap());
            let conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
            conn.execute(&format!("DROP INDEX {LABEL_INDEX}"), []).unwrap();
        }
        let (state, url) = start(cfg.clone()).await;
        let missing = state.db.missing_late_indexes().await.unwrap();
        assert_eq!(missing.contains(&LABEL_INDEX), hdd, "{missing:?}");
        assert_eq!(state.db.keep_labels_in_memory().await.unwrap().is_none(), hdd);
        let answers = all_answers(&http, &url, &ids).await;
        assert!(answers.values().filter(|a| a.as_array().is_some_and(|a| !a.is_empty())).count() > 1_000);
        for (path, answer) in answers.iter().filter(|(p, _)| p.len() == 3) {
            let mut parts: Vec<Value> = Vec::new();
            for digit in "0123456789abcdef".chars() {
                let r = http.get(format!("{url}/api/videoLabels/{path}{digit}")).send().await.unwrap();
                parts.extend(r.json::<Vec<Value>>().await.unwrap());
            }
            parts.sort_by_key(|v| v["videoID"].as_str().unwrap().to_string());
            assert_eq!(answer, &Value::from(parts), "hdd={hdd} {path}");
        }
        if hdd {
            state.db.build_late_index(&cfg, LABEL_INDEX).await.unwrap();
            assert!(!state.db.missing_late_indexes().await.unwrap().contains(&LABEL_INDEX));
            assert!(state.db.keep_labels_in_memory().await.unwrap().is_some());
            // (Kept answers would hide a difference.)
            state.db.segment_epochs.bump_all();
            assert_eq!(all_answers(&http, &url, &ids).await, answers, "before and after the index was built");
            // Should the index ever disappear under a running node, nobody notices that either.
            rusqlite::Connection::open(&cfg.node.db_path)
                .unwrap()
                .execute(&format!("DROP INDEX {LABEL_INDEX}"), [])
                .unwrap();
            state.db.segment_epochs.bump_all();
            assert_eq!(all_answers(&http, &url, &ids).await, answers, "and after it was gone again");
            assert!(state.db.keep_labels_in_memory().await.unwrap().is_none());
        }
        per_layout.push(answers);
    }
    assert_eq!(per_layout[0], per_layout[1], "both index layouts");
}

/// A label signed with somebody's own key. The door for extensions takes only 0 to 0 without a
/// text, but a record from another node may carry both, and it is shown as it is.
fn unusual_label(video: &str, cid: &str, category: &str, times: (u64, u64), text: &str) -> (SignedEvent, u8, Vec<u8>) {
    let kp = NodeKeyPair::generate();
    let event = SignedEvent::build_and_sign(
        &kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: video.into(),
            cid: cid.into(),
            start_ms: times.0,
            end_ms: times.1,
            video_duration_ms: 300_000,
            category: category.into(),
            action_type: "full".into(),
            description: text.into(),
            service: "Bilibili".into(),
            legacy_user_hash: None,
        })
        .unwrap(),
        now_unix_ms(),
        BITS,
    )
    .unwrap();
    (event, kp.suite(), kp.public_key_bytes().to_vec())
}

/// 4. What our extension asks for the covers in a list (`?actionType=full`) is found through the
///    small index of the labels. The answer is still exactly the labels out of the general answer:
///    also for a label with times or a text, also where several labels compete, with every length
///    of prefix, in both index layouts, and while a hard-disk node still builds that index.
#[tokio::test]
async fn labels_for_covers_are_those_of_the_general_answer() {
    let ids: Vec<String> = (0..400).map(bv).collect();
    let mut rows = String::new();
    for (i, id) in ids.iter().enumerate() {
        let (category, votes, locked) = [("sponsor", 3, 0), ("selfpromo", 0, 1), ("exclusive_access", 1, 0), ("sponsor", -2, 0)][i % 4];
        let at = 1_700_000_000_000u64 + i as u64;
        rows += &format!("{id},0,0,{votes},{locked},cov-{i}-a,u{},{at},1,{category},full,Bilibili,300,0,0,,{},\n", i % 9, 10 + i % 3);
        if i % 3 == 0 {
            rows += &format!("{id},0,0,{votes},{locked},cov-{i}-b,u1,{},1,sponsor,full,Bilibili,300,0,0,,{},\n", at + 5_000, 10 + i % 3);
        }
        rows += &format!("{id},5,9,7,0,cov-{i}-c,u1,{at},1,sponsor,skip,Bilibili,300,0,0,,10,\n");
        rows += &format!("{id},20,29,2,0,cov-{i}-d,u2,{at},1,intro,skip,Bilibili,300,0,0,,10,\n");
    }
    let founder = NodeKeyPair::generate();
    let http = reqwest::Client::new();
    for hdd in [false, true] {
        let tmp = crate::common::temp_dir(if hdd { "label_covers_hdd" } else { "label_covers_ssd" });
        let mut cfg = node(tmp.as_path(), &founder, &rows);
        cfg.storage.hdd_covering_index = hdd;
        if hdd {
            drop(AppState::build(cfg.clone()).unwrap());
            rusqlite::Connection::open(&cfg.node.db_path).unwrap().execute(&format!("DROP INDEX {LABEL_INDEX}"), []).unwrap();
        }
        let (state, url) = start(cfg.clone()).await;
        let unusual = vec![
            unusual_label(&ids[0], "77", "sponsor", (0, 0), "a text"),
            unusual_label(&ids[1], "77", "sponsor", (5_000, 90_000), ""),
            unusual_label(&ids[2], "12", "selfpromo", (1, 299_999), "both"),
            unusual_label("BV1Unusual01", "1", "exclusive_access", (2_500, 2_500), "alone"),
        ];
        state.db.ingest_events(unusual, IngestSource::PeerPull).await.unwrap();
        let mut asked: Vec<String> = ids.clone();
        asked.push("BV1Unusual01".into());
        let rounds = if hdd { vec!["without the index", "with the index"] } else { vec!["with the index"] };
        for round in rounds {
            if hdd && round == "with the index" {
                state.db.build_late_index(&cfg, LABEL_INDEX).await.unwrap();
                state.db.segment_epochs.bump_all();
            }
            let (mut labels, mut unusual_seen) = (0, 0);
            for id in &asked {
                let hash = video_id_sha256_hex(id);
                for n in [4, 5, 8, 12] {
                    let at = format!("{url}/mesh/v1/segments/Bilibili/{}", &hash[..n]);
                    let general: Value = http.get(&at).send().await.unwrap().json().await.unwrap();
                    let mut expected = Vec::new();
                    for video in general.as_array().unwrap() {
                        let mut video = video.clone();
                        let kept: Vec<Value> = video["segments"].as_array().unwrap().iter().filter(|s| s["actionType"] == "full").cloned().collect();
                        if !kept.is_empty() {
                            labels += kept.len();
                            unusual_seen += kept.iter().filter(|s| s["segment"] != json!([0.0, 0.0]) || s["description"] != "").count();
                            video["segments"] = Value::from(kept);
                            expected.push(video);
                        }
                    }
                    let answer: Value = http.get(format!("{at}?actionType=full")).send().await.unwrap().json().await.unwrap();
                    assert_eq!(answer, Value::from(expected.clone()), "hdd={hdd}, {round}, {}", &hash[..n]);
                    let old = http.get(format!("{url}/api/skipSegments/{}?service=Bilibili&actionType=full", &hash[..n])).send().await.unwrap();
                    assert_eq!(old.json::<Value>().await.unwrap(), Value::from(expected), "the older address");
                }
            }
            assert!(labels > 1_000 && unusual_seen >= 4 * 3, "hdd={hdd}, {round}: {labels} labels, {unusual_seen} unusual ones");
        }
    }
}

/// What the database holds: video → (cid, category), one label per video in these tests.
async fn labels_in_the_database(state: &AppState) -> BTreeMap<String, Value> {
    let rows: Vec<(String, String, String)> = state
        .db
        .reader
        .with_db(|conn| {
            conn.query_collect(
                "SELECT video_id, cid, category FROM segments_view WHERE action_type = 'full' AND hidden = 0 AND votes > -2",
                sql_params![],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
        })
        .await
        .unwrap();
    rows.into_iter()
        .map(|(v, cid, category)| (v.clone(), json!({ "videoID": v, "segments": [{ "cid": cid, "category": category }] })))
        .collect()
}

async fn wrong_answers(state: &AppState, http: &reqwest::Client, url: &str, ids: &[String]) -> Vec<String> {
    let truth = labels_in_the_database(state).await;
    let mut wanted: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for id in ids {
        for n in [3, 4] {
            let list = wanted.entry(video_id_sha256_hex(id)[..n].to_string()).or_default();
            list.extend(truth.get(id).cloned());
        }
    }
    let mut wrong = Vec::new();
    for (prefix, mut expected) in wanted {
        expected.sort_by_key(|v| v["videoID"].as_str().unwrap().to_string());
        let answer: Value = http.get(format!("{url}/api/videoLabels/{prefix}")).send().await.unwrap().json().await.unwrap();
        if answer != Value::from(expected) {
            wrong.push(prefix);
        }
    }
    wrong
}

/// 2. A rule about many segments ends by itself (as does a council decision that comes into force,
///    or a new version of the rules): the results are recomputed bit by bit while people keep
///    asking. Afterwards no answer may be left over from the middle of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_answer_from_the_middle_of_a_recomputation_is_kept() {
    let tmp = crate::common::temp_dir("label_middle");
    let founder = NodeKeyPair::generate();
    let ids: Vec<String> = (0..2_000).map(bv).collect();
    let rows: String = ids.iter().enumerate().map(|(i, id)| format!("{id},0,0,3,0,mid-{i},{},{},1,sponsor,full,Bilibili,300,0,0,,10,\n", contributor(), 1_700_000_000_000u64 + i as u64)).collect();
    let (state, url) = start(node(tmp.as_path(), &founder, &rows)).await;
    let http = reqwest::Client::new();
    assert_eq!(wrong_answers(&state, &http, &url, &ids).await, Vec::<String>::new(), "at the start");

    let ban = ban_contributor(&founder, Some(now_unix_ms() + 60_000));
    state.db.ingest_events(ban, IngestSource::PeerPull).await.unwrap();
    assert!(labels_in_the_database(&state).await.is_empty(), "all of them are hidden for a minute");
    assert_eq!(wrong_answers(&state, &http, &url, &ids).await, Vec::<String>::new(), "after the ban");

    let (done, asked) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
    let prefixes: Vec<String> = ids.iter().map(|id| video_id_sha256_hex(id)).collect();
    let readers: Vec<_> = (0..12)
        .map(|n| {
            let (done, asked, prefixes, url, http) = (done.clone(), asked.clone(), prefixes.clone(), url.clone(), http.clone());
            tokio::spawn(async move {
                let mut i = n * 157;
                while !done.load(Ordering::Acquire) {
                    let hash = &prefixes[i % prefixes.len()];
                    let _ = http.get(format!("{url}/api/videoLabels/{}", &hash[..3 + n % 2])).send().await.unwrap().bytes().await;
                    asked.fetch_add(1, Ordering::Relaxed);
                    i += 1;
                }
            })
        })
        .collect();
    state.db.advance_clock_ms(70_000);
    assert_eq!(state.db.refresh_trust_expiry().await.unwrap(), 2_000);
    done.store(true, Ordering::Release);
    for r in readers {
        r.await.unwrap();
    }
    assert!(asked.load(Ordering::Relaxed) > 50, "people did ask meanwhile");
    assert_eq!(labels_in_the_database(&state).await.len(), 2_000);
    let wrong = wrong_answers(&state, &http, &url, &ids).await;
    assert!(wrong.is_empty(), "{} kept answers are out of date, e.g. {:?}", wrong.len(), &wrong[..wrong.len().min(3)]);
}

/// 3. The records of a batch are stored, but recomputing what depends on them breaks off: nobody
///    knows how far it got, so no kept answer may outlive it.
#[tokio::test]
async fn no_kept_answer_outlives_a_recomputation_that_failed() {
    let tmp = crate::common::temp_dir("label_failed");
    let founder = NodeKeyPair::generate();
    let ids: Vec<String> = (0..3).map(bv).collect();
    let rows: String = ids.iter().enumerate().map(|(i, id)| format!("{id},0,0,3,0,fail-{i},{},{},1,sponsor,full,Bilibili,300,0,0,,10,\n", contributor(), 1_700_000_000_000u64 + i as u64)).collect();
    let cfg = node(tmp.as_path(), &founder, &rows);
    let (state, url) = start(cfg.clone()).await;
    let http = reqwest::Client::new();
    assert_eq!(wrong_answers(&state, &http, &url, &ids).await, Vec::<String>::new());
    let before = state.db.segment_epochs.version_for(0);
    {
        let conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
        conn.execute_batch("CREATE TRIGGER broken BEFORE UPDATE ON segments_view WHEN NEW.hidden = 1 BEGIN SELECT RAISE(ABORT, 'the disk is full'); END;").unwrap();
    }
    let ban = ban_contributor(&founder, None);
    let id = ban[0].0.event_id.clone();
    let result = state.db.ingest_events(ban, IngestSource::PeerPull).await;
    assert!(result.is_err(), "the recomputation was made to fail: {:?}", result.map(|r| r.inserted));
    let stored: i64 = state
        .db
        .reader
        .with_db(move |conn| conn.query_row("SELECT COUNT(*) FROM events WHERE event_id = ?1", sql_params![&id], |r| r.get(0)))
        .await
        .unwrap();
    assert_eq!(stored, 1, "but the record is stored");
    assert_ne!(state.db.segment_epochs.version_for(0), before, "so every kept answer is out of date");
}
