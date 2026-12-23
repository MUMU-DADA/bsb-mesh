//! What a node keeps so that a restart on a slow disk is short, and answers that are computed once
//! for everybody. With `BSB_TEST_POSTGRES_URL` the storage part also runs on PostgreSQL
//! (`--test-threads=1`).

use crate::common::{monotonic_now_ms, temp_dir};
use bsb_mesh::api;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::{video_id_sha256_hex, NodeKeyPair};
use bsb_mesh::db::backend::{DbConn, DbConnExt};
use bsb_mesh::db::genesis::import_genesis_for_config_service;
use bsb_mesh::db::{node_census, stats, IngestSource};
use bsb_mesh::protocol::{EventKind, EventOrigin, SegmentSubmitPayload, SignedEvent};
use bsb_mesh::sql_params;
use bsb_mesh::state::AppState;
use bsb_mesh::statements::{BioBody, HideBody, SignedStatement, StatementBody};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const OLD_USER: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Genesis data with `per_video` segments for each of `videos`, all by `OLD_USER`.
fn write_genesis(dir: &Path, videos: &[&str], per_video: usize) {
    std::fs::create_dir_all(dir).unwrap();
    let mut csv = String::from(
        "videoID,startTime,endTime,votes,locked,incorrectVotes,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,reputation,shadowHidden,hashedVideoID,userAgent,description,cid\n",
    );
    for (v, vid) in videos.iter().enumerate() {
        for i in 0..per_video {
            let (from, at, votes) = (10 + i * 20, 1_700_000_000_000u64 + (v * 1000 + i) as u64, i % 3);
            csv += &format!(
                "{vid},{from}.0,{}.0,{votes},0,1,gen_{v}_{i},{OLD_USER},{at},{},sponsor,skip,Bilibili,3000.0,0,0,0,,test,,1\n",
                from + 10,
                7 + i
            );
        }
    }
    std::fs::write(dir.join("sponsorTimes.csv"), csv).unwrap();
    std::fs::write(
        dir.join("lockCategories.csv"),
        "userID,videoID,category,reason,actionType,service,cid\n",
    )
    .unwrap();
    std::fs::write(dir.join("vipUsers.csv"), "userID\n").unwrap();
    let mut names = String::from("u1,小林,0\nu2,小林的猫,0\nu3,Mint,0\nu4,peppermint,0\nu5,小林,0\n");
    // A search for "luv": 110 names that merely contain it and come first in name order, and the
    // name itself and two that start with it further down (they sort after capitals).
    for i in 0..110 {
        names += &format!("a{i:03},Aaluv{i:03},0\n");
    }
    names += "u17,LUVfan,0\nu18,luv,0\nu19,Luvbird,0\n";
    std::fs::write(dir.join("userNames.csv"), format!("userID,userName,locked\n{names}")).unwrap();
}

/// A single anchor node `name` with its own genesis data.
fn node_with_genesis(root: &Path, name: &str, pg: Option<String>, per_video: usize) -> Config {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let key = NodeKeyPair::generate();
    key.save_to_file(&dir.join("node.key")).unwrap();
    NodeKeyPair::generate().save_to_file(&dir.join("bridge.key")).unwrap();
    let mut cfg = Config::default();
    cfg.node.db_path = dir.join("node.db");
    cfg.node.node_key_path = dir.join("node.key");
    cfg.node.bridge_key_path = dir.join("bridge.key");
    cfg.node.read_pool_size = 2;
    cfg.node.enabled_services = vec!["Bilibili".into()];
    cfg.network.seed_keys = vec![key.pubkey_hex()];
    cfg.network.submit_pow_bits = 2;
    cfg.network.vote_pow_bits = 2;
    cfg.network.council_notice_secs = 0;
    cfg.pow.adaptive_surge_per_sec = 0;
    cfg.federation.enabled = false;
    if let Some(url) = pg {
        cfg.storage.backend = "postgres".into();
        cfg.storage.url = url;
        cfg.storage.max_connections = 4;
    }
    let csv = dir.join("genesis");
    write_genesis(&csv, &["BV1Old00001", "BV1Old00002"], per_video);
    let rep = import_genesis_for_config_service(&cfg, &csv, None, "Bilibili").expect("genesis");
    cfg.network.genesis_hash = rep.genesis_hash;
    cfg
}

fn segment(by: &NodeKeyPair, vid: &str, action: &str, start_ms: u64) -> SignedEvent {
    let full = action == "full";
    SignedEvent::build_and_sign(
        by,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: vid.into(),
            cid: "1".into(),
            start_ms: if full { 0 } else { start_ms },
            end_ms: if full { 0 } else { start_ms + 9_000 },
            video_duration_ms: 3_000_000,
            category: if full { "exclusive_access" } else { "sponsor" }.into(),
            action_type: action.into(),
            description: String::new(),
            service: "Bilibili".into(),
            legacy_user_hash: None,
        })
        .unwrap(),
        monotonic_now_ms(),
        2,
    )
    .unwrap()
}

async fn add(st: &AppState, events: Vec<SignedEvent>) {
    let n = events.len();
    let out = st.verify_and_ingest_batch(events, IngestSource::Local).await.unwrap();
    assert_eq!(out.accepted, n, "{out:?}");
}

async fn stop(st: AppState) {
    st.db.close_writer().await;
    drop(st);
}

async fn meta(st: &AppState, key: &'static str) -> Option<String> {
    st.db
        .reader
        .with_db(move |c| {
            c.query_opt("SELECT value FROM meta WHERE key = ?1", sql_params![key], |r| r.get(0))
        })
        .await
        .unwrap()
}

async fn count(st: &AppState, sql: &'static str) -> i64 {
    st.db.reader.with_db(move |c| c.query_row(sql, sql_params![], |r| r.get(0))).await.unwrap()
}

fn prefix(vid: &str) -> u16 {
    u16::from_str_radix(&video_id_sha256_hex(vid)[..4], 16).unwrap()
}

fn labelled(st: &AppState, vid: &str) -> bool {
    st.db.prefix_bitmaps.full_label_may_contain("Bilibili", prefix(vid))
}

async fn totals(st: &AppState) -> Value {
    let (policy, base) = (st.stats_policy(), st.db.current_genesis_baseline());
    st.db
        .reader
        .with_db(move |c| {
            let with = stats::query_total_stats_with_baseline(c, &policy, base.as_deref())?;
            let plain = stats::query_total_stats_with_baseline(c, &policy, None)?;
            let (with, plain) = (serde_json::to_value(with)?, serde_json::to_value(plain)?);
            assert_eq!(with, plain, "kept counts must not change any sum");
            Ok(with)
        })
        .await
        .unwrap()
}

/// A start asks two questions about the records whose answer is nearly always "none": is one of
/// them in an old format, and does one lack the hash of its user. It still finds such records, but
/// no longer reads all the others from the disk for it (on the main network's hard-disk node that
/// took two and a half minutes, during which nobody was answered).
#[tokio::test]
async fn a_start_does_not_read_every_record() {
    let root = temp_dir("start_reads");
    let cfg = node_with_genesis(&root, "a", None, 2);
    let by = NodeKeyPair::generate();
    let st = AppState::build(cfg.clone()).unwrap();
    add(&st, (0..30).map(|i| segment(&by, "BV1Start0001", "skip", 40_000 * i)).collect()).await;
    let before = count(&st, "SELECT COUNT(*) FROM events").await;
    assert!(before >= 30, "{before}");
    stop(st).await;
    let hash = "ab".repeat(32);
    let (old, unfilled): (String, String) = {
        // What a much older version could have left behind, without the two indexes.
        let conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
        let id = |n: i64| -> String {
            conn.query_row("SELECT event_id FROM events WHERE kind = 'segment.submit' ORDER BY event_id LIMIT 1 OFFSET ?1", [n], |r| r.get(0)).unwrap()
        };
        let (old, unfilled) = (id(3), id(17));
        conn.execute_batch("DROP INDEX idx_ev_unfilled; DROP INDEX idx_ev_not_v2;").unwrap();
        conn.execute("UPDATE events SET v = 1 WHERE event_id = ?1", [&old]).unwrap();
        conn.execute(
            "UPDATE events SET origin = 'bridge', legacy_user_hash = NULL,
                    payload_json = json_set(payload_json, '$.legacy_user_hash', ?2) WHERE event_id = ?1",
            [&unfilled, &hash],
        )
        .unwrap();
        (old, unfilled)
    };
    let st = AppState::build(cfg.clone()).unwrap();
    assert_eq!(count(&st, "SELECT COUNT(*) FROM events").await, before - 1, "only the old one is gone");
    stop(st).await;
    let conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
    let there = |id: &str| -> i64 { conn.query_row("SELECT COUNT(*) FROM events WHERE event_id = ?1", [id], |r| r.get(0)).unwrap() };
    assert_eq!((there(&old), there(&unfilled)), (0, 1));
    let filled: Option<String> = conn.query_row("SELECT legacy_user_hash FROM events WHERE event_id = ?1", [&unfilled], |r| r.get(0)).unwrap();
    assert_eq!(filled, Some(hash));
    for (sql, index) in [
        (bsb_mesh::db::sql_fill_records(), "idx_ev_unfilled"),
        (bsb_mesh::db::sql_drop_records_of_other_formats(), "idx_ev_not_v2"),
    ] {
        let plan: String = conn.query_row(&format!("EXPLAIN QUERY PLAN {sql}"), [], |r| r.get(3)).unwrap();
        assert!(plan.contains(&format!("USING INDEX {index}")) || plan.contains(&format!("USING COVERING INDEX {index}")), "{plan}");
        assert_eq!(conn.execute(&sql, []).unwrap(), 0, "{index} holds nothing on a database in use");
    }
}

#[tokio::test]
async fn a_restart_continues_where_the_last_one_stopped() {
    restart(None).await;
    #[cfg(feature = "postgres")]
    if let Some(url) = crate::causal_and_disorder_matrix::emptied_postgres_url() {
        restart(Some(url)).await;
    }
}

async fn restart(pg: Option<String>) {
    let root = temp_dir("restart_kept");
    let cfg = node_with_genesis(&root, "a", pg, 2);
    let user = NodeKeyPair::generate();
    let upto = |raw: Option<String>| -> i64 {
        let v: Value = serde_json::from_str(&raw.expect("kept overlay")).unwrap();
        v["upto_seq"].as_i64().unwrap()
    };

    let st = AppState::build(cfg.clone()).unwrap();
    assert!(!labelled(&st, "BV1FullA001"));
    add(&st, vec![
        segment(&user, "BV1FullA001", "full", 0),
        segment(&user, "BV1Old00001", "skip", 500_000),
        segment(&user, "BV1New00001", "skip", 500_000),
    ])
    .await;
    assert!(labelled(&st, "BV1FullA001"));
    let before = totals(&st).await;
    assert!(st.db.keep_video_counts().await.unwrap() > 0);
    assert_eq!(st.db.keep_video_counts().await.unwrap(), 0, "nothing new");
    stop(st).await;

    // The first start after the label came in finds it by itself, and remembers how far it looked.
    let st = AppState::build(cfg.clone()).unwrap();
    assert!(labelled(&st, "BV1FullA001") && !labelled(&st, "BV1FullB002"));
    let first = upto(meta(&st, "full_label_overlay_v1").await);
    assert_eq!(first, count(&st, "SELECT MAX(ingest_seq) FROM events").await);
    assert_eq!(totals(&st).await, before);
    assert_eq!(st.db.keep_video_counts().await.unwrap(), 0, "all counts were there after the start");
    add(&st, vec![segment(&user, "BV1FullB002", "full", 0)]).await;
    stop(st).await;

    // From now on: the old label from what was kept, the new one from the events since.
    let st = AppState::build(cfg.clone()).unwrap();
    assert!(labelled(&st, "BV1FullA001") && labelled(&st, "BV1FullB002"));
    assert!(upto(meta(&st, "full_label_overlay_v1").await) > first);
    for vid in ["BV1FullA001", "BV1FullB002"] {
        let seen = st
            .db
            .reader
            .with_db(move |c| {
                c.query_row(
                    "SELECT COUNT(*) FROM segments_view WHERE video_id = ?1 AND action_type = 'full'",
                    sql_params![vid],
                    |r| r.get::<i64>(0),
                )
            })
            .await
            .unwrap();
        assert_eq!(seen, 1);
    }

    // A writer that was closed takes nothing any more, and what it took is all there.
    st.db.close_writer().await;
    let late = segment(&user, "BV1Late0001", "skip", 1_000);
    assert!(st.verify_and_ingest_batch(vec![late], IngestSource::Local).await.is_err());
    drop(st);
    let st = AppState::build(cfg).unwrap();
    assert_eq!(count(&st, "SELECT COUNT(*) FROM events").await, 4);
    stop(st).await;
}

/// Counts and labels belong to one state of the genesis data. (As after an import by a version
/// that knows nothing of them: the marks no longer fit.)
#[tokio::test]
async fn what_was_kept_for_other_genesis_data_is_not_used() {
    let root = temp_dir("kept_other_genesis");
    let cfg = node_with_genesis(&root, "a", None, 2);
    let user = NodeKeyPair::generate();
    let st = AppState::build(cfg.clone()).unwrap();
    add(&st, vec![
        segment(&user, "BV1FullA001", "full", 0),
        segment(&user, "BV1Old00001", "skip", 500_000),
    ])
    .await;
    let sums = totals(&st).await;
    st.db.keep_video_counts().await.unwrap();
    stop(st).await;
    stop(AppState::build(cfg.clone()).unwrap()).await;

    // Wrong counts under a foreign mark, and a label state that claims to know all events but
    // has no label in it.
    let st = AppState::build(cfg.clone()).unwrap();
    let raw = meta(&st, "full_label_overlay_v1").await.unwrap();
    stop(st).await;
    let mut kept: Value = serde_json::from_str(&raw).unwrap();
    kept["genesis_hash"] = json!("another");
    kept["full_hex"]["Bilibili"] = json!("0".repeat(16_384));
    let db = cfg.node.db_path.clone();
    {
        let c: Box<dyn DbConn> = Box::new(rusqlite::Connection::open(&db).unwrap());
        c.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'full_label_overlay_v1'",
            sql_params![&kept.to_string()],
        )
        .unwrap();
        c.execute("UPDATE meta SET value = 'x' WHERE key = 'genesis_video_counts_v'", sql_params![])
            .unwrap();
        c.execute("UPDATE genesis_video_counts SET all_cnt = 0, visible_cnt = 0", sql_params![])
            .unwrap();
    }

    let st = AppState::build(cfg.clone()).unwrap();
    assert!(labelled(&st, "BV1FullA001"), "looked at all events again");
    assert_eq!(totals(&st).await, sums);
    assert!(st.db.keep_video_counts().await.unwrap() > 0, "counted again");
    assert_eq!(count(&st, "SELECT COUNT(*) FROM genesis_video_counts WHERE video_id = 'BV1Old00001' AND all_cnt = 0").await, 0);
    stop(st).await;
    let st = AppState::build(cfg).unwrap();
    assert_eq!(totals(&st).await, sums);
    assert_eq!(st.db.keep_video_counts().await.unwrap(), 0);
}

#[tokio::test]
async fn an_answer_nobody_waits_for_is_still_kept() {
    let root = temp_dir("kept_answers");
    let st = AppState::build(node_with_genesis(&root, "a", None, 1)).unwrap();
    let runs = Arc::new(AtomicUsize::new(0));
    let ask = |st: &AppState| {
        let (st, runs) = (st.clone(), runs.clone());
        async move {
            st.clone()
                .get_or_compute_cached_json("user:test", 60, true, move || async move {
                    let n = runs.fetch_add(1, Ordering::SeqCst) + 1;
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    Ok(n.to_string().into_bytes())
                })
                .await
                .unwrap()
        }
    };

    // The caller leaves after 50 ms (a proxy gives up, a page is closed); the next one gets the answer.
    assert!(tokio::time::timeout(Duration::from_millis(50), ask(&st)).await.is_err());
    assert_eq!(ask(&st).await, b"1");
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    // New data arrives while three callers wait: one computation serves them all.
    st.db.stats_epoch.fetch_add(1, Ordering::SeqCst);
    let waiting: Vec<_> = (0..3).map(|_| tokio::spawn(ask(&st))).collect();
    tokio::time::sleep(Duration::from_millis(150)).await;
    st.db.stats_epoch.fetch_add(1, Ordering::SeqCst);
    for w in waiting {
        assert_eq!(w.await.unwrap(), b"2");
    }
    // Who comes later sees the new data, and then the kept answer.
    assert_eq!(ask(&st).await, b"3");
    assert_eq!(ask(&st).await, b"3");
    assert_eq!(runs.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn details_come_with_the_introduction_and_the_shared_sums() {
    let root = temp_dir("details_once");
    let st = AppState::build(node_with_genesis(&root, "a", None, 30)).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let router = api::build_router(st.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    let get = |path: String| {
        let url = format!("{url}{path}");
        async move { reqwest::get(url).await.unwrap().json::<Value>().await.unwrap() }
    };
    let me = st.node_kp.pubkey_hex();
    let user = NodeKeyPair::generate();
    add(&st, vec![segment(&user, "BV1New00001", "skip", 1_000), segment(&st.node_kp, "BV1New00002", "skip", 1_000)])
        .await;

    // Nothing said yet: a key has an (empty) introduction, a user of an old extension has none.
    let node = format!("/api/nodeContribution?nodePubkey={me}");
    let person = |id: &str| format!("/api/contributionStats?publicUserID={id}");
    assert_eq!(get(node.clone()).await["introduction"]["bio"], "");
    assert_eq!(get(person(&user.pubkey_hex())).await["introduction"]["bio"], "");
    let old = get(person(OLD_USER)).await;
    assert_eq!((&old["introduction"], &old["lifetime"]["submissions"]), (&Value::Null, &json!(60)));

    // A new introduction shows at once, also in lists and on the node's own page.
    st.publish_own_statement(StatementBody::Bio(BioBody { text: "hello".into() }), None, false)
        .await
        .unwrap();
    assert_eq!(get(node.clone()).await["introduction"]["bio"], "hello");
    assert_eq!(get("/api/nodeStats".into()).await["rows"][0]["bio"], "hello");
    assert_eq!(get("/fed/v1/network".into()).await["self_node"]["bio"], "hello");
    st.publish_own_statement(StatementBody::Bio(BioBody { text: String::new() }), None, false)
        .await
        .unwrap();
    assert_eq!(get("/api/nodeStats".into()).await["rows"][0].get("bio"), None);
    assert_eq!(get("/fed/v1/network".into()).await["self_node"]["bio"], "");

    // The same for one that comes from elsewhere, and for an anchor node hiding it.
    let spam = SignedStatement::build_and_sign(
        &user,
        &st.db.network.network_id,
        &StatementBody::Bio(BioBody { text: "buy my things".into() }),
        1,
        st.now_ms(),
        None,
        st.statement_pow_bits(),
    )
    .unwrap();
    st.verify_and_merge_statements(vec![serde_json::to_value(&spam).unwrap()]).await.unwrap();
    assert_eq!(get(person(&user.pubkey_hex())).await["introduction"]["bio"], "buy my things");
    let hide = HideBody { keys: vec![user.pubkey_hex()] };
    st.publish_own_statement(StatementBody::Hide(hide), None, false).await.unwrap();
    let hidden = get(person(&user.pubkey_hex())).await;
    assert_eq!(hidden["introduction"]["bio"], "");
    assert_eq!(hidden["introduction"]["hidden_by"], json!([me]));

    // Shared sums equal the ones computed for one request, before and after new data.
    for round in 0..2 {
        if round == 1 {
            add(&st, vec![segment(&st.node_kp, "BV1New00003", "skip", 1_000)]).await;
        }
        let (policy, cache, epoch, now) =
            (st.stats_policy(), st.node_aggregates.clone(), st.db.stats_epoch.load(Ordering::SeqCst), st.now_ms());
        let pk = me.clone();
        st.db
            .reader
            .with_db(move |c| {
                let alone = node_census::query_node_contribution(c, &policy, &pk, now, 30)?.unwrap();
                for _ in 0..2 {
                    let shared = node_census::query_node_contribution_paginated(
                        c, &policy, &pk, now, 30, None, 20, Some((&cache, epoch)),
                    )?
                    .unwrap();
                    assert_eq!(serde_json::to_value(&alone)?, serde_json::to_value(&shared)?);
                }
                assert_eq!(alone.node.valid_submissions, 1 + round);
                Ok(())
            })
            .await
            .unwrap();
    }

    // On a slow disk the sums of an old account come from the summary tables: the same numbers,
    // with a part of the old segments listed and a note that it is a part.
    let (policy, base, now) = (st.stats_policy(), st.db.current_genesis_baseline(), st.now_ms());
    st.db
        .reader
        .with_db(move |c| {
            let ask = |cap: i64| {
                stats::query_bsb_contribution_stats_paginated(
                    c, &policy, OLD_USER, "none", now, base.as_deref(), None, 20, cap,
                )
            };
            let (all, part) = (serde_json::to_value(ask(1_000)?)?, serde_json::to_value(ask(10)?)?);
            for k in ["submissions", "skips", "savedMs"] {
                assert_eq!(all["lifetime"][k], part["lifetime"][k], "{k}");
            }
            assert!(all.get("genesisCapped").is_none() && part["genesisCapped"] == true);
            assert_eq!(part["recentSubmissions"].as_array().unwrap().len(), 20);
            Ok(())
        })
        .await
        .unwrap();
}

/// Eleven characters each (a YouTube id), all under one four-digit prefix, not all under one of five.
fn videos_of_one_bucket(n: usize) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    let mut fifth = std::collections::BTreeSet::new();
    for i in 0.. {
        let vid = format!("vid{i:08}");
        let hash = video_id_sha256_hex(&vid);
        if hash.starts_with("0abc") {
            fifth.insert(hash.as_bytes()[4]);
            found.push((vid, hash));
            if found.len() >= n && fifth.len() >= 3 {
                return found;
            }
        }
    }
    unreachable!()
}

#[tokio::test]
async fn a_longer_prefix_reads_its_own_part_of_the_bucket_only() {
    long_prefix(None).await;
    #[cfg(feature = "postgres")]
    if let Some(url) = crate::causal_and_disorder_matrix::emptied_postgres_url() {
        long_prefix(Some(url)).await;
    }
}

async fn long_prefix(pg: Option<String>) {
    let root = temp_dir("long_prefix");
    let mut cfg = node_with_genesis(&root, "a", pg, 2);
    cfg.node.enabled_services = vec!["Bilibili".into(), "YouTube".into()];
    let st = AppState::build(cfg.clone()).unwrap();
    let user = NodeKeyPair::generate();
    let videos = videos_of_one_bucket(6);
    for (i, (vid, _)) in videos.iter().enumerate() {
        let mut ev = segment(&user, vid, "skip", 10_000 + i as u64 * 1_000);
        let mut payload = ev.payload.clone();
        payload["service"] = json!("YouTube");
        payload["cid"] = json!("");
        ev = SignedEvent::build_and_sign(
            &user, EventOrigin::Native, EventKind::SegmentSubmit, payload, monotonic_now_ms(), 2,
        )
        .unwrap();
        add(&st, vec![ev]).await;
    }
    let ask = |st: &AppState, prefix: String| {
        let db = st.db.clone();
        async move {
            db.reader
                .with_db(move |c| {
                    let found = bsb_mesh::db::repo::query_by_hash_prefix(c, &prefix, &[], &[], "YouTube")?;
                    Ok(found.into_iter().map(|(vid, _, _)| vid).collect::<Vec<_>>())
                })
                .await
                .unwrap()
        }
    };
    let check = |st: AppState| {
        let videos = videos.clone();
        async move {
            let all = ask(&st, "0abc".into()).await;
            assert_eq!(all.len(), videos.len());
            for (_, hash) in &videos {
                for len in [5, 6, 8, 9, 12, 32] {
                    let want: Vec<String> = all
                        .iter()
                        .filter(|v| video_id_sha256_hex(v).starts_with(&hash[..len]))
                        .cloned()
                        .collect();
                    assert_eq!(ask(&st, hash[..len].into()).await, want, "{len} digits");
                }
            }
            let free = ('0'..='9').find(|d| !videos.iter().any(|(_, h)| h.as_bytes()[4] == *d as u8));
            if let Some(d) = free {
                assert!(ask(&st, format!("0abc{d}")).await.is_empty());
            }
        }
    };

    // The same answers without the index, with it, and after a restart.
    assert_eq!(
        st.db.missing_late_indexes().await.unwrap(),
        ["idx_seg_hash8", "idx_unames_name", "idx_seg_bili_contrib"]
    );
    check(st.clone()).await;
    st.db.run_maintenance().await.unwrap();
    st.db.build_late_index(&cfg, "idx_seg_hash8").await.unwrap();
    if cfg.storage.backend != "postgres" {
        assert_eq!(to_be_examined(&cfg), "", "a new index must not make it read the whole table");
    }
    st.db.build_late_index(&cfg, "idx_seg_bili_contrib").await.unwrap();
    if cfg.storage.backend != "postgres" {
        assert_eq!(to_be_examined(&cfg), "", "nor the one for contributors");
    }
    assert_eq!(st.db.missing_late_indexes().await.unwrap(), ["idx_unames_name"]);
    assert!(!st.db.writes_paused() && st.db.build_late_index(&cfg, "other").await.is_err());
    check(st.clone()).await;
    add(&st, vec![segment(&user, "BV1After0001", "skip", 1_000)]).await;
    if cfg.storage.backend != "postgres" {
        let plan = st
            .db
            .reader
            .with_db(|c| {
                let mut out = Vec::new();
                let sql = format!("EXPLAIN QUERY PLAN {}", bsb_mesh::db::repo::SQL_SKIP_SEGMENTS_LONG_PREFIX);
                c.query_each(&sql, sql_params!["0abc", "YouTube", "1", "1g"], |r| {
                    out.push(r.get::<String>(3)?);
                    Ok(())
                })?;
                Ok(out.join("; "))
            })
            .await
            .unwrap();
        assert!(plan.contains("idx_seg_hash8 (hash_prefix4=? AND service=? AND <expr>>? AND <expr><?)"), "{plan}");
    }
    stop(st).await;
    let st = AppState::build(cfg).unwrap();
    assert_eq!(st.db.missing_late_indexes().await.unwrap(), ["idx_unames_name"]);
    check(st).await;
}

/// What the next `PRAGMA optimize` would examine in the two tables that got an index.
fn to_be_examined(cfg: &Config) -> String {
    let conn = rusqlite::Connection::open(&cfg.node.db_path).unwrap();
    // (What the node runs is 0xfffe; the last bit only lists what would be done.)
    let mut stmt = conn.prepare("PRAGMA optimize(0xffff)").unwrap();
    let all = stmt.query_map([], |r| r.get::<_, String>(0)).unwrap();
    let mut out: Vec<String> = all.map(Result::unwrap).collect();
    out.retain(|s| s.contains("segments_view") || s.contains("user_names"));
    out.join("; ")
}

/// Names are found the same way with and without their index, and on SQLite through it.
#[tokio::test]
async fn contributors_are_found_by_name_through_an_index() {
    by_name(None).await;
    #[cfg(feature = "postgres")]
    if let Some(url) = crate::causal_and_disorder_matrix::emptied_postgres_url() {
        by_name(Some(url)).await;
    }
}

async fn by_name(pg: Option<String>) {
    let root = temp_dir("by_name");
    let cfg = node_with_genesis(&root, "a", pg, 2);
    let st = AppState::build(cfg.clone()).unwrap();
    let find = |st: AppState, name: &'static str, exact: bool| async move {
        st.db
            .reader
            .with_db(move |c| {
                let trust = bsb_mesh::trust::TrustSnapshot::default();
                let found = bsb_mesh::db::stats::query_user_ids_by_username(c, &trust, name, exact)?;
                Ok(found.into_iter().map(|u| u.user_id).collect::<Vec<_>>().join(" "))
            })
            .await
            .unwrap()
    };
    for round in 0..2 {
        assert_eq!(find(st.clone(), "小林", true).await, "u1 u5", "{round}");
        assert_eq!(find(st.clone(), "MINT", false).await, "u3 u4", "{round}");
        assert_eq!(find(st.clone(), "小林的", false).await, "u2", "{round}");
        if round == 0 {
            st.db.run_maintenance().await.unwrap();
            st.db.build_late_index(&cfg, "idx_unames_name").await.unwrap();
            if cfg.storage.backend != "postgres" {
                assert_eq!(to_be_examined(&cfg), "");
            }
        }
    }
    // With the index, the name itself and names that start with it come first, however many names
    // merely contain it (before, the 110 that sort first filled the list and "luv" was left out).
    assert_eq!(
        find(st.clone(), "luv", false).await,
        "u18 u17 u19 a000 a001 a002 a003 a004 a005 a006"
    );
    // Typed in capitals: the same name in other letter case first, then those that start with it.
    assert_eq!(find(st.clone(), "LUV", false).await, "u18 u17 u19 a000 a001 a002 a003 a004 a005 a006");
    assert_eq!(find(st.clone(), "luv", true).await, "u18");
    if cfg.storage.backend != "postgres" {
        for (filter, way) in [
            ("user_name = ?1", "SEARCH"),
            ("user_name >= ?1 AND user_name < ?1", "SEARCH"),
            ("LOWER(user_name) LIKE ?1", "SCAN"),
        ] {
            let plan = st
                .db
                .reader
                .with_db(move |c| {
                    let sql = format!(
                        "EXPLAIN QUERY PLAN SELECT public_user_id, user_name FROM user_names WHERE {filter}
                         ORDER BY user_name ASC, public_user_id ASC LIMIT 100"
                    );
                    c.query_opt(&sql, sql_params!["x"], |r| r.get::<String>(3))
                })
                .await
                .unwrap()
                .unwrap();
            assert!(plan.starts_with(way) && plan.contains("COVERING INDEX idx_unames_name"), "{plan}");
        }
    }
    stop(st).await;
}
