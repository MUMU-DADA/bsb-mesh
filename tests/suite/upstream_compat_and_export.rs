//! Integration tests for upstream SponsorBlock read compatibility endpoints
//! (`/api/getUserInfo`, `/api/getDaysSavedFormatted`, `/api/segmentID`, `/api/chapterNames`,
//! `/api/getTopUsers`, `/api/getTopCategoryUsers`) and low-impact streaming `export-snapshot`.

use crate::common::TempDir;
use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::{bsb_public_user_id, NodeKeyPair};
use bsb_mesh::db;
use bsb_mesh::db::stats::{
    query_sb_top_category_users_for_service, GenesisStatsBaseline, LeaderboardSort,
    ScopeStatsBaseline, StatsPolicyFilter, TopUsersQueryOutcome,
    MAX_ON_DEMAND_CATEGORY_SCAN_ROWS,
};
use bsb_mesh::network::NetworkConfig;
use bsb_mesh::protocol::{
    now_unix_ms, EventKind, EventOrigin, SegmentSubmitPayload, SignedEvent, TrustAction,
    TrustAttestPayload, TrustSubjectType,
};
use bsb_mesh::state::AppState;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;

fn temp_dir(tag: &str) -> TempDir {
    crate::common::temp_dir(&format!("upstream_compat_{tag}"))
}

fn write_zip(path: &Path, entries: &[(&str, &str)]) {
    let f = File::create(path).unwrap();
    let mut zw = zip::ZipWriter::new(f);
    for (name, body) in entries {
        zw.start_file(*name, SimpleFileOptions::default()).unwrap();
        zw.write_all(body.as_bytes()).unwrap();
    }
    zw.finish().unwrap();
}

async fn spawn_node(cfg: Config) -> (AppState, String) {
    let state = AppState::build(cfg).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let router = build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (state, url)
}

#[tokio::test]
async fn upstream_six_read_endpoints_and_load_shed_guard() {
    let root = temp_dir("six_apis");
    let anchor_kp = NodeKeyPair::generate();
    let genesis_kp = NodeKeyPair::generate_genesis();

    let bili_zip = root.join("bili.zip");
    let yt_zip = root.join("yt.zip");

    let u1 = "1111111111111111111111111111111111111111111111111111111111111111";
    let u2 = "2222222222222222222222222222222222222222222222222222222222222222";
    let yt_u = "3333333333333333333333333333333333333333333333333333333333333333";

    write_zip(
        &bili_zip,
        &[
            (
                "sponsorTimes.csv",
                &format!(
                    "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,cid,description\n\
                     BV1TEST00001,10,70,5,0,aaaa1111bbbb2222cccc3333dddd4444,{u1},1700000000000,100,sponsor,skip,Bilibili,600,0,0,1001,\n\
                     BV1TEST00001,100,130,3,0,aaaa2222bbbb2222cccc3333dddd4444,{u1},1700000001000,20,intro,skip,Bilibili,600,0,0,1001,\n\
                     BV1TEST00001,200,260,8,0,bbbb1111cccc2222dddd3333eeee4444,{u2},1700000002000,50,chapter,chapter,Bilibili,600,0,0,1001,Boss Fight Phase 1\n\
                     BV1TEST00001,260,320,2,0,bbbb2222cccc2222dddd3333eeee4444,{u2},1700000003000,10,chapter,chapter,Bilibili,600,0,0,1001,Mini Boss Intro\n"
                ),
            ),
            (
                "userNames.csv",
                &format!("userID,userName\n{u1},AliceBili\n{u2},BobChapter\n"),
            ),
            ("vipUsers.csv", &format!("userID\n{u1}\n")),
        ],
    );
    write_zip(
        &yt_zip,
        &[
            (
                "sponsorTimes.csv",
                &format!(
                    "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,description\n\
                     dQw4w9WgXcQ,0,120,10,0,ffff1111eeee2222dddd3333cccc4444,{yt_u},1700000005000,500,sponsor,skip,YouTube,300,0,0,\n"
                ),
            ),
            ("userNames.csv", &format!("userID,userName\n{yt_u},YtHero\n")),
        ],
    );

    let db_path = root.join("bsb-mesh.db");
    let key_path = root.join("node.key");
    let mut cfg = Config::default();
    cfg.node.db_path = db_path.clone();
    cfg.node.node_key_path = key_path.clone();
    cfg.node.enabled_services = vec!["Bilibili".into(), "YouTube".into()];
    cfg.federation.enabled = false;
    cfg.network = NetworkConfig {
        genesis_keys: vec![genesis_kp.pubkey_hex()],
        seed_keys: vec![anchor_kp.pubkey_hex()],
        submit_pow_bits: 0,
        vote_pow_bits: 0,
        council_notice_secs: 0,
        ..NetworkConfig::default()
    };
    anchor_kp.save_to_file(&key_path).unwrap();

    db::genesis::import_genesis_for_config_service(&cfg, &bili_zip, None, "Bilibili").unwrap();
    db::genesis::import_genesis_for_config_service(&cfg, &yt_zip, None, "YouTube").unwrap();

    let (state, url) = spawn_node(cfg).await;
    let client = reqwest::Client::new();

    // 1. GET /api/getUserInfo matches GET /api/userInfo
    let r_old: Value = client
        .get(format!("{url}/api/getUserInfo?publicUserID={u1}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r_new: Value = client
        .get(format!("{url}/api/userInfo?publicUserID={u1}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_old, r_new);
    assert_eq!(r_old["userName"], "AliceBili");

    // 2. GET /api/getDaysSavedFormatted (global + per-site)
    let days_bili: Value = client
        .get(format!("{url}/api/getDaysSavedFormatted?service=Bilibili"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // Alice saved: 100*60s + 20*30s = 6600s = 0.07638... days -> "0.08"
    assert_eq!(days_bili["daysSaved"], "0.08");

    let days_yt: Value = client
        .get(format!("{url}/api/getDaysSavedFormatted?service=YouTube"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // YtHero saved: 500*120s = 60000s = 0.6944... days -> "0.69"
    assert_eq!(days_yt["daysSaved"], "0.69");

    // 3. GET /api/segmentID (exact prefix, wildcard immunity, 400/404)
    let resp_sid = client
        .get(format!("{url}/api/segmentID?UUID=aaaa1111&videoID=BV1TEST00001"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_sid.status(), 200);
    assert_eq!(
        resp_sid.text().await.unwrap(),
        "aaaa1111bbbb2222cccc3333dddd4444"
    );

    // SQL LIKE wildcard `%` must NOT match arbitrary segments.
    let resp_wild = client
        .get(format!("{url}/api/segmentID?UUID=%25&videoID=BV1TEST00001"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_wild.status(), 404);

    let resp_bad_sid = client
        .get(format!("{url}/api/segmentID?videoID=BV1TEST00001"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_bad_sid.status(), 400);

    // 4. GET /api/chapterNames (videoID indexed search, channelID safe 404 [], missing -> 400)
    let resp_chap = client
        .get(format!(
            "{url}/api/chapterNames?description=boss&videoID=BV1TEST00001"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_chap.status(), 200);
    let chap_json: Value = resp_chap.json().await.unwrap();
    let chap_arr = chap_json.as_array().unwrap();
    assert_eq!(chap_arr.len(), 2);
    assert_eq!(chap_arr[0]["description"], "Boss Fight Phase 1"); // 8 votes > 2 votes
    assert_eq!(chap_arr[1]["description"], "Mini Boss Intro");

    let resp_chan = client
        .get(format!(
            "{url}/api/chapterNames?description=boss&channelID=UC_SOME_CHANNEL"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_chan.status(), 404);
    assert_eq!(resp_chan.json::<Value>().await.unwrap(), serde_json::json!([]));

    assert_eq!(
        client
            .get(format!("{url}/api/chapterNames?description=boss"))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    // 5. GET /api/getTopUsers (sortType=0|1|2, service scoping, categoryStats=true, bad sortType -> 400)
    let top_bili: Value = client
        .get(format!(
            "{url}/api/getTopUsers?sortType=0&categoryStats=true&service=Bilibili"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(top_bili["userNames"][0], "AliceBili");
    assert_eq!(top_bili["viewCounts"][0], 120);
    assert_eq!(top_bili["totalSubmissions"][0], 2);
    assert!((top_bili["minutesSaved"][0].as_f64().unwrap() - 110.0).abs() < 1e-6);
    // categoryStats slot 0 = sponsor (1), slot 1 = intro (1)
    let alice_cats = top_bili["categoryStats"][0].as_array().unwrap();
    assert_eq!(alice_cats.len(), 11);
    assert_eq!(alice_cats[0], 1);
    assert_eq!(alice_cats[1], 1);
    assert_eq!(alice_cats[10], 0);
    // BobChapter slot 10 = chapter (2)
    let bob_cats = top_bili["categoryStats"][1].as_array().unwrap();
    assert_eq!(bob_cats[10], 2);

    assert_eq!(
        client
            .get(format!("{url}/api/getTopUsers?sortType=9"))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    // 6. GET /api/getTopCategoryUsers (sponsor + chapter zero minutesSaved + invalid category -> 400)
    let top_chap: Value = client
        .get(format!(
            "{url}/api/getTopCategoryUsers?sortType=2&category=chapter&service=Bilibili"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(top_chap["userNames"], serde_json::json!(["BobChapter"]));
    assert_eq!(top_chap["totalSubmissions"], serde_json::json!([2]));
    assert_eq!(top_chap["minutesSaved"], serde_json::json!([0.0]));

    assert_eq!(
        client
            .get(format!(
                "{url}/api/getTopCategoryUsers?sortType=0&category=not_a_real_cat"
            ))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    // 7. Load-shed guard: large YouTube category returns LoadShed (503) immediately without scanning,
    //    while Bilibili on the same dual-site DB still succeeds via `idx_seg_service_vis`.
    let mut scopes = BTreeMap::new();
    let mut global_cats = HashMap::new();
    global_cats.insert("sponsor".to_string(), MAX_ON_DEMAND_CATEGORY_SCAN_ROWS + 100_000);
    scopes.insert(
        String::new(),
        ScopeStatsBaseline {
            visible_segments: MAX_ON_DEMAND_CATEGORY_SCAN_ROWS + 200_000,
            category_counts: global_cats.clone(),
            ..Default::default()
        },
    );
    scopes.insert(
        "YouTube".to_string(),
        ScopeStatsBaseline {
            visible_segments: MAX_ON_DEMAND_CATEGORY_SCAN_ROWS + 150_000,
            category_counts: global_cats,
            ..Default::default()
        },
    );
    scopes.insert(
        "Bilibili".to_string(),
        ScopeStatsBaseline {
            visible_segments: 100_000,
            ..Default::default()
        },
    );
    let fake_baseline = GenesisStatsBaseline::from_scopes(scopes);
    let policy = StatsPolicyFilter::new(anchor_kp.pubkey_hex(), state.db.current_trust());
    let (yt_out, bili_out) = state
        .db
        .reader
        .with_db(move |conn| {
            let yt = query_sb_top_category_users_for_service(
                conn,
                &policy,
                LeaderboardSort::Saved,
                "sponsor",
                Some(&fake_baseline),
                Some("YouTube"),
            )?;
            let bili = query_sb_top_category_users_for_service(
                conn,
                &policy,
                LeaderboardSort::Saved,
                "sponsor",
                Some(&fake_baseline),
                Some("Bilibili"),
            )?;
            Ok((yt, bili))
        })
        .await
        .unwrap();
    assert!(matches!(yt_out, TopUsersQueryOutcome::LoadShed));
    match bili_out {
        TopUsersQueryOutcome::Ok(resp) => {
            assert_eq!(resp.user_names, vec!["AliceBili".to_string()]);
        }
        TopUsersQueryOutcome::LoadShed => panic!("Bilibili under 500k cap should not load-shed"),
    }
}

#[tokio::test]
async fn export_snapshot_cli_round_trip_and_concurrent_live_serve() {
    let bin = env!("CARGO_BIN_EXE_bsb-mesh");
    let root = temp_dir("export_roundtrip");
    let anchor_kp = NodeKeyPair::generate();
    let genesis_kp = NodeKeyPair::generate_genesis();
    let author_kp = NodeKeyPair::generate();

    let bili_zip = root.join("src_bili.zip");
    let yt_zip = root.join("src_yt.zip");
    let u1 = bsb_public_user_id("legacy-secret-user-1");

    write_zip(
        &bili_zip,
        &[
            (
                "sponsorTimes.csv",
                &format!(
                    "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,cid,description\n\
                     BV1EXP00001,12.5,45.25,4,0,bili-vis-001,{u1},1700000000000,15,sponsor,skip,Bilibili,300,0,0,9001,\n\
                     BV1EXP00001,50,60,-5,0,bili-down-002,{u1},1700000001000,1,sponsor,skip,Bilibili,300,0,0,9001,\n\
                     BV1EXP00001,70,80,2,0,bili-hid-003,{u1},1700000002000,1,intro,skip,Bilibili,300,1,0,9001,\n"
                ),
            ),
            (
                "lockCategories.csv",
                "videoID,category,actionType,reason,service\nBV1EXP00001,intro,skip,genesis lock,Bilibili\n",
            ),
            ("vipUsers.csv", &format!("userID\n{u1}\n")),
            ("userNames.csv", &format!("userID,userName\n{u1},OldGenesisName\n")),
        ],
    );
    write_zip(
        &yt_zip,
        &[(
            "sponsorTimes.csv",
            "videoID,startTime,endTime,votes,locked,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,shadowHidden,description\n\
             dQw4w9WgXcQ,5,25,3,0,yt-vis-001,yt_user_1,1700000003000,7,sponsor,skip,YouTube,210,0,0,\n",
        )],
    );

    let db_path = root.join("bsb-mesh.db");
    let key_path = root.join("node.key");
    let cfg_path = root.join("config.toml");
    let mut cfg = Config::default();
    cfg.node.db_path = db_path.clone();
    cfg.node.node_key_path = key_path.clone();
    cfg.node.enabled_services = vec!["Bilibili".into(), "YouTube".into()];
    cfg.federation.enabled = false;
    cfg.network = NetworkConfig {
        genesis_keys: vec![genesis_kp.pubkey_hex()],
        seed_keys: vec![anchor_kp.pubkey_hex()],
        submit_pow_bits: 0,
        vote_pow_bits: 0,
        council_notice_secs: 0,
        ..NetworkConfig::default()
    };
    anchor_kp.save_to_file(&key_path).unwrap();
    cfg.save(&cfg_path).unwrap();

    db::genesis::import_genesis_for_config_service(&cfg, &bili_zip, None, "Bilibili").unwrap();
    db::genesis::import_genesis_for_config_service(&cfg, &yt_zip, None, "YouTube").unwrap();

    // Start live server and ingest federated segment + anchor lock while server remains open.
    let (state, url) = spawn_node(cfg.clone()).await;
    let now = now_unix_ms();

    let fed_sub = SignedEvent::build_and_sign(
        &author_kp,
        EventOrigin::Native,
        EventKind::SegmentSubmit,
        serde_json::to_value(SegmentSubmitPayload {
            video_id: "BV1EXP00002".into(),
            cid: "9002".into(),
            start_ms: 3_000,
            end_ms: 18_500,
            video_duration_ms: 120_000,
            category: "selfpromo".into(),
            action_type: "skip".into(),
            description: "fed promo".into(),
            service: "Bilibili".into(),
            legacy_user_hash: None,
        })
        .unwrap(),
        now,
        0,
    )
    .unwrap();
    let fed_lock = SignedEvent::build_and_sign(
        &anchor_kp,
        EventOrigin::Native,
        EventKind::TrustAttest,
        serde_json::to_value(TrustAttestPayload {
            subject_type: TrustSubjectType::VideoCategory,
            subject_id: "BV1EXP00002".into(),
            action: TrustAction::Lock,
            category: Some("sponsor".into()),
            service: Some("Bilibili".into()),
            reason: "council locked".into(),
            expires_at: None,
            subject_ids: Vec::new(),
        })
        .unwrap(),
        now + 1,
        0,
    )
    .unwrap();
    let ingest_resp: Value = reqwest::Client::new()
        .post(format!("{url}/fed/v1/events"))
        .json(&serde_json::json!({ "events": [fed_sub, fed_lock] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ingest_resp["accepted"], 2);
    let _keep_alive = &state;

    // Verify live serve responds cleanly while export-snapshot runs concurrently on the same SQLite DB.
    let out_zip = root.join("exported-bili.zip");
    let cfg_str = cfg_path.to_str().unwrap().to_string();
    let out_str = out_zip.to_str().unwrap().to_string();
    let bin_owned = bin.to_string();
    let export_handle = tokio::task::spawn_blocking(move || {
        Command::new(&bin_owned)
            .args([
                "export-snapshot",
                "--config",
                &cfg_str,
                "--out",
                &out_str,
                "--service",
                "Bilibili",
                "--visible-only",
                "--chunk-size",
                "100",
                "--throttle-ms",
                "1",
                "--compression-level",
                "1",
                "--write-sha256",
            ])
            .output()
            .unwrap()
    });
    let live_resp = reqwest::get(format!("{url}/api/skipSegments?videoID=BV1EXP00001"))
        .await
        .unwrap();
    assert_eq!(live_resp.status(), 200);

    let out = export_handle.await.unwrap();
    assert!(
        out.status.success(),
        "export-snapshot failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out_zip.exists());

    // Verify .sha256 file matches actual archive bytes.
    let sha_path = root.join("exported-bili.zip.sha256");
    let sha_txt = std::fs::read_to_string(&sha_path).unwrap();
    let actual_sha = hex::encode(Sha256::digest(std::fs::read(&out_zip).unwrap()));
    assert!(
        sha_txt.starts_with(&actual_sha),
        "sha256 mismatch: file='{sha_txt}' actual='{actual_sha}'"
    );

    // Inspect manifest.json inside exported archive.
    {
        let mut za = zip::ZipArchive::new(File::open(&out_zip).unwrap()).unwrap();
        let mut mf = za.by_name("manifest.json").unwrap();
        let mut s = String::new();
        std::io::Read::read_to_string(&mut mf, &mut s).unwrap();
        let m: Value = serde_json::from_str(&s).unwrap();
        assert_eq!(m["service"], "Bilibili");
        assert_eq!(m["visibleOnly"], true);
        // Only the 2 visible Bilibili segments (genesis bili-vis-001 + federated fed_sub);
        // downvoted bili-down-002, hidden bili-hid-003, and YouTube yt-vis-001 are excluded!
        assert_eq!(m["counts"]["segments"], 2);
        // 1 genesis lock + 1 council trust lock = 2 locks
        assert_eq!(m["counts"]["locks"], 2);
        // 1 genesis VIP + 1 active anchor = 2 VIPs
        assert_eq!(m["counts"]["vips"], 2);
    }

    // Round-trip: import the exported snapshot.zip into a brand-new SQLite database!
    let mut fresh_cfg = Config::default();
    fresh_cfg.node.db_path = root.join("roundtrip.db");
    fresh_cfg.node.node_key_path = key_path.clone();
    fresh_cfg.network = cfg.network.clone();
    let import_rep =
        db::genesis::import_genesis_for_config_service(&fresh_cfg, &out_zip, None, "Bilibili")
            .unwrap();
    assert_eq!(import_rep.segments_imported, 2);
    assert_eq!(import_rep.locks_imported, 2);
    assert_eq!(import_rep.vips_imported, 2);
}
