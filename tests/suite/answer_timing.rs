//! How long an answer took, told by the node itself: `Server-Timing: node;dur=…, queue;dur=…` on
//! every answer, the average of the last minutes in `GET /mesh/v1/network`, and the sum in
//! `GET /metrics`. By these a client can tell a node that is busy from one that is far away.
//!
//! With `BSB_TEST_POSTGRES_URL` the waiting is also measured on PostgreSQL.

use crate::label_answers::{node, start};
use bsb_mesh::api::SERVER_TIMING_HEADER;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::{video_id_sha256_hex, NodeKeyPair};
use bsb_mesh::db::backend::DbConnExt;
use bsb_mesh::db::ReadPool;
use bsb_mesh::logging::with_request_clock;
use bsb_mesh::sql_params;
use bsb_mesh::state::AppState;
use reqwest::header::HeaderMap;
use reqwest::StatusCode;
use serde_json::Value;
use std::time::{Duration, Instant};

/// The two numbers of `Server-Timing`, in milliseconds.
fn told(headers: &HeaderMap) -> (u64, u64) {
    let text = headers
        .get(SERVER_TIMING_HEADER.as_str())
        .unwrap_or_else(|| panic!("no Server-Timing in {headers:?}"))
        .to_str()
        .unwrap();
    let number = |part: &str, name: &str| -> u64 {
        part.strip_prefix(name)
            .and_then(|rest| rest.strip_prefix(";dur="))
            .and_then(|ms| ms.parse().ok())
            .unwrap_or_else(|| panic!("{name} in {text:?}"))
    };
    let (node, queue) = text.split_once(", ").unwrap_or_else(|| panic!("two numbers in {text:?}"));
    (number(node, "node"), number(queue, "queue"))
}

/// One segment each for some videos of a site.
fn rows(service: &str, name: &str, count: usize) -> String {
    (0..count)
        .map(|i| {
            let video = format!("{name}{i:05}");
            let (uuid, hash) = (video_id_sha256_hex(&format!("{service}{i}")), video_id_sha256_hex(&video));
            format!("{video},1.0,2.0,3,0,{uuid},{:064x},1700000000000,1,sponsor,skip,{service},100,0,0,{hash},,\n", 7)
        })
        .collect()
}

fn prefix_of(video: &str) -> String {
    video_id_sha256_hex(video)[..4].to_string()
}

async fn recent(base: &str) -> Value {
    let body: Value = reqwest::get(format!("{base}/mesh/v1/network")).await.unwrap().json().await.unwrap();
    body["recent_lookups"].clone()
}

#[tokio::test]
async fn every_answer_says_how_long_it_took_and_is_kept_as_before() {
    let dir = crate::common::temp_dir("answer_timing");
    let (_state, base) = start(node(dir.as_path(), &NodeKeyPair::generate(), &rows("Bilibili", "BV1Tim", 3))).await;
    let http = reqwest::Client::new();
    let group = format!("/mesh/v1/segments/Bilibili/{}", prefix_of("BV1Tim00001"));

    for (path, status) in [
        (group.as_str(), 200),
        ("/mesh/v1/network", 200),
        ("/mesh/v1/segments/Bilibili/zz", 400),
        ("/api/skipSegments/0000", 200),
        ("/api/ready", 200),
        ("/fed/v1/info", 200),
        ("/metrics", 200),
        ("/", 200),
        ("/no/such/address", 404),
        ("/api/node/risk", 401),
    ] {
        let resp = http.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), status, "{path}");
        let (node, queue) = told(resp.headers());
        assert!(queue <= node, "{path}: {queue} of {node} ms");
    }
    let refused = http.post(format!("{base}/mesh/v1/events")).body("not json").send().await.unwrap();
    assert!(refused.status().is_client_error());
    told(refused.headers());

    // The number is not part of what is kept: the same content has the same mark, so a cache that
    // asks whether it still holds is told so, and that answer has a time of its own.
    let first = http.get(format!("{base}{group}")).send().await.unwrap();
    let mark = first.headers()["etag"].clone();
    let body = first.text().await.unwrap();
    assert!(body.contains("BV1Tim00001") && !body.contains("dur"), "{body}");
    let same = http.get(format!("{base}{group}")).header("if-none-match", &mark).send().await.unwrap();
    assert_eq!(same.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(same.headers()["etag"], mark);
    told(same.headers());

    // A script of another site may read it, and what a cache in between writes on an answer that
    // it had kept (then the time is that of the moment the answer was made).
    let page = http.get(format!("{base}{group}")).header("origin", "https://www.bilibili.com");
    let exposed = page.send().await.unwrap().headers()["access-control-expose-headers"]
        .to_str()
        .unwrap()
        .to_ascii_lowercase();
    for name in ["server-timing", "age", "cf-cache-status", "retry-after", "x-bsb-mesh-version"] {
        assert!(exposed.split(',').any(|n| n.trim() == name), "{name} in {exposed}");
    }
}

/// Takes connections away from the lookups for a while, as queries that come in at once do.
fn keep_busy(state: &AppState, how_many: usize, sites: &'static [&'static str], long: Duration) {
    for _ in 0..how_many {
        let db = state.db.clone();
        tokio::spawn(async move {
            db.read_by_prefix(sites, 4, move |_| {
                std::thread::sleep(long);
                Ok(())
            })
            .await
        });
    }
}

#[tokio::test]
async fn a_lookup_that_waits_for_its_turn_says_so() {
    let dir = crate::common::temp_dir("answer_timing_queue");
    let videos = rows("Bilibili", "BV1Que", 4) + &rows("YouTube", "ytQueue", 4);
    let mut cfg = node(dir.as_path(), &NodeKeyPair::generate(), &videos);
    // (On a slow disk wide lookups are made one after the other.)
    cfg.storage.hdd_covering_index = true;
    cfg.logging.slow_request_ms = 100;
    let (state, base) = start(cfg).await;
    state.audit.enable_test_capture();
    let long = Duration::from_millis(400);
    let get = |path: String| {
        let url = format!("{base}{path}");
        async move {
            let started = Instant::now();
            let resp = reqwest::get(url).await.unwrap();
            assert_eq!(resp.status(), 200);
            (told(resp.headers()), started.elapsed().as_millis() as u64)
        }
    };
    let none = recent(&base).await;
    assert_eq!((none["count"].as_u64(), none["minutes"].as_u64()), (Some(0), Some(5)));
    assert_eq!((none["avg_ms"].as_f64(), none["avg_queue_ms"].as_f64()), (Some(0.0), Some(0.0)));

    // Bilibili: all four connections for small lookups are taken. YouTube: the one turn for wide ones.
    for (how_many, sites, video) in
        [(4, &["Bilibili"], "BV1Que00002"), (1, &["YouTube"], "ytQueue00002")]
    {
        let path = format!("/mesh/v1/segments/{}/{}", sites[0], prefix_of(video));
        keep_busy(&state, how_many, sites, long);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let ((node, queue), all) = get(path.clone()).await;
        assert!(queue >= 150, "{video}: it waited, {queue} of {node} ms");
        assert!(queue * 2 > node, "{video}: and hardly did anything else, {queue} of {node} ms");
        // (Rounded to milliseconds.)
        assert!(node <= all + 1, "{video}: no more than the client sees, {node} of {all} ms");
        // Asked again it comes out of the node's memory and waits for nobody.
        keep_busy(&state, how_many, sites, long);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let ((_, queue), _) = get(path).await;
        assert_eq!(queue, 0, "{video}");
        tokio::time::sleep(long).await;
    }

    // Labels of several videos at once are a lookup too, although it is posted.
    let http = reqwest::Client::new();
    let batch = http.post(format!("{base}/api/videoLabels/batch"));
    let batch = batch.json(&serde_json::json!({ "videoIDs": ["BV1Que000001"] })).send().await.unwrap();
    assert_eq!(batch.status(), StatusCode::OK);
    // The averages: of the five lookups, and of nothing else that was asked.
    for path in ["/api/ready", "/metrics", "/mesh/v1/nodes", "/mesh/v1/segments/Bilibili/zz"] {
        reqwest::get(format!("{base}{path}")).await.unwrap();
    }
    // (What a browser asks before a page of another site submits: the address of a lookup.)
    let before_submitting = http
        .request(reqwest::Method::OPTIONS, format!("{base}/api/skipSegments"))
        .header("Origin", "https://www.bilibili.com")
        .header("Access-Control-Request-Method", "POST")
        .send()
        .await
        .unwrap();
    assert_eq!(before_submitting.status(), StatusCode::OK);
    let lately = recent(&base).await;
    assert_eq!(lately["count"], 5, "{lately}");
    let (avg, waiting) = (lately["avg_ms"].as_f64().unwrap(), lately["avg_queue_ms"].as_f64().unwrap());
    assert!(waiting >= 60.0 && waiting <= avg, "{lately}");

    // For whoever runs the node: the sum of all waiting, and in the log what kind of slow it was.
    let metrics = reqwest::get(format!("{base}/metrics")).await.unwrap().text().await.unwrap();
    let sum: u64 = metrics
        .lines()
        .find_map(|l| l.strip_prefix("bsb_mesh_http_queue_ms_sum "))
        .and_then(|n| n.parse().ok())
        .expect("bsb_mesh_http_queue_ms_sum in /metrics");
    assert!(sum >= 300, "{sum}");
    let noted = state.audit.snapshot_recent();
    let slow: Vec<&str> = noted.iter().filter(|e| e.kind == "slow_request").map(|e| e.reason.as_ref()).collect();
    // (One entry or two: entries of the same route are folded into one per minute of the clock.)
    assert!(!slow.is_empty() && slow.iter().all(|reason| *reason == "slow_queue"), "{slow:?}");
}

/// The time until a query has its connection is counted, whatever the database: two connections, both
/// taken for a while, and a third query.
async fn waits_for_a_connection(pool: std::sync::Arc<ReadPool>) {
    let long = Duration::from_millis(300);
    for _ in 0..2 {
        let pool = pool.clone();
        tokio::spawn(async move {
            pool.with_db(move |_| {
                std::thread::sleep(long);
                Ok(())
            })
            .await
        });
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let ask = || pool.with_db(|c| c.query_row("SELECT 41 + 1", sql_params![], |r| r.get::<i64>(0)));
    let (answer, counted) = with_request_clock(ask()).await;
    assert_eq!(answer.unwrap(), 42);
    assert!(counted.queue >= Duration::from_millis(100), "{counted:?}");
    assert_eq!(counted.server_pow, Duration::ZERO);
    let (_, counted) = with_request_clock(ask()).await;
    assert!(counted.queue < Duration::from_millis(100), "{counted:?}");
}

#[tokio::test]
async fn waiting_is_counted_in_both_kinds_of_database() {
    let dir = crate::common::temp_dir("answer_timing_pools");
    let path = dir.as_path().join("empty.db");
    rusqlite::Connection::open(&path).unwrap().execute_batch("CREATE TABLE t (x INTEGER)").unwrap();
    waits_for_a_connection(std::sync::Arc::new(ReadPool::open(&path, 2).unwrap())).await;

    #[cfg(feature = "postgres")]
    if let Ok(url) = std::env::var("BSB_TEST_POSTGRES_URL") {
        if !url.trim().is_empty() {
            let mut cfg = Config::default();
            cfg.storage.backend = "postgres".into();
            cfg.storage.url = url.trim().to_string();
            cfg.storage.max_connections = 2;
            waits_for_a_connection(std::sync::Arc::new(ReadPool::open_for_config(&cfg).unwrap())).await;
        }
    }
    #[cfg(not(feature = "postgres"))]
    let _ = Config::default();
}
