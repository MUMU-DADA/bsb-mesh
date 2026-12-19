//! Integration tests for Batch 5:
//! - Mutable presentation-only display names for legacy BSB users (`POST /api/setUsername` with
//!   zero-trust Lamport hash-chain proofs), native keys, and nodes (`[node] name` + `POST /api/node/profile`)
//! - Federated profile sync (`/fed/v1/profiles` + `profiles_root_hash`) and tamper/replay defenses
//! - Node-as-submitter automated ingestion (`POST /api/node/submitSegments` & `POST /api/node/vote`),
//!   loopback + reverse-proxy header defense + Bearer token auth, idempotent dedup, and
//!   `/api/leaderboard?filter=all|users|nodes` with node identity badges
//! - PostgreSQL 18 cross-backend parity when `BSB_TEST_POSTGRES_URL` is provided

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::crypto::{bsb_iterated_hash, bsb_public_user_id, NodeKeyPair};
use bsb_mesh::db::traits::{GenesisStore, ProfileStore};
use bsb_mesh::db::DbHandle;
use bsb_mesh::federation::{
    run_node_presence_round, sync_one_peer_fast, sync_one_peer_node_census, sync_one_peer_profiles,
    vouch_for_own_bridge,
};
use bsb_mesh::protocol::{now_unix_ms, SignedDisplayProfile};
use bsb_mesh::state::AppState;
use serde_json::{json, Value};
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn make_cfg(root: &Path, name: &str) -> Config {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = Config::default();
    cfg.node.db_path = dir.join("bsb-mesh.db");
    cfg.node.node_key_path = dir.join("node.key");
    cfg.node.bridge_key_path = dir.join("bridge.key");
    cfg.network.submit_pow_bits = 0;
    cfg.network.vote_pow_bits = 0;
    cfg.network.council_notice_secs = 0;
    cfg.federation.reject_private_peers = false;
    cfg.legacy_bridge.max_submits_per_ip_per_min = 600;
    cfg.legacy_bridge.max_votes_per_ip_per_min = 600;
    cfg
}

async fn spawn_http(state: AppState) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(state).into_make_service_with_connect_info::<SocketAddr>();
    let h = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://127.0.0.1:{}", addr.port()), h)
}

fn write_test_genesis_zip(path: &Path, legacy_pub_uid: &str, legacy_name: &str) {
    let file = std::fs::File::create(path).unwrap();
    let mut zw = ZipWriter::new(file);
    let opts = SimpleFileOptions::default();

    zw.start_file("sponsorTimes.csv", opts).unwrap();
    zw.write_all(
        format!(
            "videoID,startTime,endTime,votes,locked,incorrectVotes,UUID,userID,timeSubmitted,views,category,actionType,service,videoDuration,hidden,reputation,shadowHidden,hashedVideoID,userAgent,description,cid\n\
             BV1Genesis001,10.0,30.0,3,0,0,gen-seg-001,{legacy_pub_uid},1700000000000,12,sponsor,skip,Bilibili,300,0,0,0,,test,,1001\n"
        )
        .as_bytes(),
    )
    .unwrap();

    zw.start_file("userNames.csv", opts).unwrap();
    zw.write_all(format!("userID,userName\n{legacy_pub_uid},{legacy_name}\n").as_bytes())
        .unwrap();

    zw.finish().unwrap();
}

#[tokio::test]
async fn legacy_username_lamport_proof_sync_and_tamper_defense() {
    let tmp = crate::common::temp_dir("legacy_username_lamport");
    let root = tmp.as_path();

    let priv_uid = "bsb-legacy-private-user-secret-001";
    let pub_uid = bsb_public_user_id(priv_uid);

    let zip_path = root.join("genesis.zip");
    write_test_genesis_zip(&zip_path, &pub_uid, "GenesisOldName");

    let mut c1 = make_cfg(root, "n1");
    let mut c2 = make_cfg(root, "n2");
    let kp1 = NodeKeyPair::load_or_create(&c1.node.node_key_path).unwrap();
    let kp2 = NodeKeyPair::load_or_create(&c2.node.node_key_path).unwrap();
    let seeds = vec![kp1.pubkey_hex(), kp2.pubkey_hex()];
    c1.network.seed_keys = seeds.clone();
    c2.network.seed_keys = seeds;

    let rep1 = DbHandle::import_genesis(&c1, &zip_path, None).unwrap();
    let rep2 = DbHandle::import_genesis(&c2, &zip_path, Some(&rep1.genesis_hash)).unwrap();
    assert_eq!(rep1.genesis_hash, rep2.genesis_hash);

    let st1 = AppState::build(c1.clone()).unwrap();
    let st2 = AppState::build(c2.clone()).unwrap();
    let (url1, h1) = spawn_http(st1.clone()).await;
    let (url2, h2) = spawn_http(st2.clone()).await;

    vouch_for_own_bridge(&st1).await.unwrap();
    vouch_for_own_bridge(&st2).await.unwrap();
    sync_one_peer_fast(&st1, &url2).await.unwrap();
    sync_one_peer_fast(&st2, &url1).await.unwrap();

    let http = reqwest::Client::new();

    // Baseline reads genesis `user_names`.
    let before: Value = http
        .get(format!("{url1}/api/getUsername?userID={priv_uid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(before["userName"], "GenesisOldName");

    // 1. Mainline query-string POST /api/setUsername?userID=...&username=...
    let resp = http
        .post(format!("{url1}/api/setUsername"))
        .query(&[("userID", priv_uid), ("username", "  空降侠-Alpha  ")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // Immediately reflected on Node 1 across getUsername, userInfo, leaderboard, contributionStats.
    let u1: Value = http
        .get(format!("{url1}/api/getUsername?publicUserID={pub_uid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(u1["userName"], "空降侠-Alpha");

    let info1: Value = http
        .get(format!("{url1}/api/userInfo?publicUserID={pub_uid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info1["userName"], "空降侠-Alpha");

    let lb1: Value = http
        .get(format!("{url1}/api/leaderboard"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(lb1["rows"][0]["userName"], "空降侠-Alpha");
    assert_eq!(lb1["rows"][0]["hasCustomName"], true);
    assert_eq!(lb1["rows"][0]["isNode"], false);

    let cs1: Value = http
        .get(format!("{url1}/api/contributionStats?publicUserID={pub_uid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cs1["userName"], "空降侠-Alpha");
    assert_eq!(cs1["hasCustomName"], true);
    assert_eq!(cs1["isNode"], false);

    // 2. Sync profiles to Node 2 and verify identical `profiles_root_hash` and display name!
    let pulled = sync_one_peer_profiles(&st2, &url1).await.unwrap();
    assert_eq!(pulled, 1);

    let (_, r1) = st1
        .db
        .store_query_profiles_summary(st1.db.current_trust())
        .await
        .unwrap();
    let (_, r2) = st2
        .db
        .store_query_profiles_summary(st2.db.current_trust())
        .await
        .unwrap();
    assert_eq!(r1, r2);

    let u2: Value = http
        .get(format!("{url2}/api/getUsername?publicUserID={pub_uid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(u2["userName"], "空降侠-Alpha");

    // 3. Security defense:
    //    (a) Attacker without `privateUserID` forging `lamport_proof` is rejected by `/fed/v1/profiles`.
    let attacker_kp = NodeKeyPair::generate();
    let mut forged = SignedDisplayProfile::build_and_sign_legacy_user(
        &attacker_kp,
        "wrong-secret-user-id-123456",
        "FakeAdmin",
        1,
        now_unix_ms(),
        0,
    )
    .unwrap();
    forged.subject_id = pub_uid.clone();
    let bad_resp = http
        .post(format!("{url2}/fed/v1/profiles"))
        .json(&forged)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), reqwest::StatusCode::BAD_REQUEST);

    //    (b) Untrusted third-party key replaying rev=1's revealed `lamport_proof` cannot overwrite
    //        an anchor/vouched rev=1 record!
    let page: Value = http
        .get(format!("{url1}/fed/v1/profiles?since_seq=0"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rev1_proof = page["profiles"][0]["lamport_proof"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(bsb_iterated_hash(&rev1_proof, 1), pub_uid);

    // Construct a syntactically valid rev=1 replay signed by an untrusted attacker key with higher timestamp.
    let replay_ts = now_unix_ms() + 10_000;
    let replay_unsigned = json!({
        "v": 1,
        "subject_kind": "legacy_user",
        "subject_id": pub_uid,
        "display_name": "HijackedAtRev1",
        "rev": 1,
        "updated_at": replay_ts,
        "signer_pubkey": attacker_kp.pubkey_hex(),
        "lamport_proof": rev1_proof,
        "pow_nonce": 0,
    });
    let replay_canon = bsb_mesh::crypto::canonical_json(&replay_unsigned).unwrap();
    let replay_hash = bsb_mesh::crypto::sha256_bytes(replay_canon.as_bytes());
    let replay_sig = attacker_kp
        .sign_domain(bsb_mesh::crypto::DOMAIN_DISPLAY_PROFILE_V1, &replay_hash)
        .unwrap();
    let replay_prof = SignedDisplayProfile {
        v: 1,
        subject_kind: bsb_mesh::protocol::ProfileSubjectKind::LegacyUser,
        subject_id: pub_uid.clone(),
        display_name: "HijackedAtRev1".into(),
        rev: 1,
        updated_at: replay_ts,
        signer_pubkey: attacker_kp.pubkey_hex(),
        lamport_proof: rev1_proof,
        pow_nonce: 0,
        profile_hash: hex::encode(replay_hash),
        sig: replay_sig,
        pubkey: Some(attacker_kp.public_key_b64().to_string()),
    };
    let _ = http
        .post(format!("{url2}/fed/v1/profiles"))
        .json(&replay_prof)
        .send()
        .await
        .unwrap();
    let still_alpha: Value = http
        .get(format!("{url2}/api/getUsername?publicUserID={pub_uid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        still_alpha["userName"], "空降侠-Alpha",
        "untrusted rev=1 replay must not beat vouched rev=1"
    );

    // 4. Legitimate user updates via JSON body (rev=2) and then clears to "" (rev=3).
    let r2_resp = http
        .post(format!("{url1}/api/setUsername"))
        .json(&json!({ "userID": priv_uid, "username": "空降侠-Beta" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2_resp.status(), reqwest::StatusCode::OK);
    sync_one_peer_profiles(&st2, &url1).await.unwrap();
    let after_r2: Value = http
        .get(format!("{url2}/api/getUsername?publicUserID={pub_uid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after_r2["userName"], "空降侠-Beta");

    // Clear name ("") overrides even genesis `user_names` back to raw `pub_uid`.
    let r3_resp = http
        .post(format!("{url1}/api/setUsername"))
        .json(&json!({ "userID": priv_uid, "username": "" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3_resp.status(), reqwest::StatusCode::OK);
    sync_one_peer_profiles(&st2, &url1).await.unwrap();
    let after_clear: Value = http
        .get(format!("{url2}/api/getUsername?publicUserID={pub_uid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after_clear["userName"], pub_uid);

    // 5. Genesis immutability check: `verify_genesis` still matches exact original `genesis_hash`!
    h1.abort();
    h2.abort();
    drop(st1);
    drop(st2);
    let vr = DbHandle::verify_genesis(&c1).unwrap();
    assert_eq!(vr.actual, rep1.genesis_hash);
    assert_eq!(vr.stored, rep1.genesis_hash);
}

#[tokio::test]
async fn node_display_name_auto_publish_runtime_rename_and_council_names() {
    let tmp = crate::common::temp_dir("node_display_name");
    let root = tmp.as_path();

    let mut c1 = make_cfg(root, "n1");
    let mut c2 = make_cfg(root, "n2");
    c1.node.name = "华东锚点-Alpha".into();
    c2.node.name = "华南锚点-Beta".into();

    let kp1 = NodeKeyPair::load_or_create(&c1.node.node_key_path).unwrap();
    let kp2 = NodeKeyPair::load_or_create(&c2.node.node_key_path).unwrap();
    let seeds = vec![kp1.pubkey_hex(), kp2.pubkey_hex()];
    c1.network.seed_keys = seeds.clone();
    c2.network.seed_keys = seeds;

    let st1 = AppState::build(c1).unwrap();
    let st2 = AppState::build(c2).unwrap();
    let (url1, h1) = spawn_http(st1.clone()).await;
    let (url2, h2) = spawn_http(st2.clone()).await;
    st1.peers.add_discovered(&url2);
    st2.peers.add_discovered(&url1);

    sync_one_peer_profiles(&st1, &url2).await.unwrap();
    sync_one_peer_profiles(&st2, &url1).await.unwrap();
    run_node_presence_round(&st1).await;
    run_node_presence_round(&st2).await;
    sync_one_peer_node_census(&st1, &url2).await.unwrap();
    sync_one_peer_node_census(&st2, &url1).await.unwrap();

    let http = reqwest::Client::new();

    // Check /api/nodeStats shows both human-readable node names.
    let ns: Value = http
        .get(format!("{url2}/api/nodeStats"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rows = ns["rows"].as_array().unwrap();
    let n1_row = rows
        .iter()
        .find(|r| r["nodePubkey"] == kp1.pubkey_hex())
        .unwrap();
    let n2_row = rows
        .iter()
        .find(|r| r["nodePubkey"] == kp2.pubkey_hex())
        .unwrap();
    assert_eq!(n1_row["nodeName"], "华东锚点-Alpha");
    assert_eq!(n2_row["nodeName"], "华南锚点-Beta");

    // Check /fed/v1/council carries `member_names` for both anchors.
    let council: Value = http
        .get(format!("{url2}/fed/v1/council?detail=1"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(council["member_names"][kp1.pubkey_hex()], "华东锚点-Alpha");
    assert_eq!(council["member_names"][kp2.pubkey_hex()], "华南锚点-Beta");

    // Check /fed/v1/network & /api/localMonitor expose self node_name.
    let net1: Value = http
        .get(format!("{url1}/fed/v1/network"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(net1["self_node"]["node_name"], "华东锚点-Alpha");
    let mon1: Value = http
        .get(format!("{url1}/api/localMonitor"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mon1["node_name"], "华东锚点-Alpha");

    // Runtime rename via POST /api/node/profile bumps rev and syncs to Peer 2.
    let ren: Value = http
        .post(format!("{url1}/api/node/profile"))
        .bearer_auth(st1.effective_local_api_token())
        .json(&json!({ "name": "上海主力节点-v2" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ren["nodeName"], "上海主力节点-v2");
    assert_eq!(ren["rev"], 2);
    assert_eq!(ren["unchanged"], false);

    sync_one_peer_profiles(&st2, &url1).await.unwrap();
    let nc: Value = http
        .get(format!(
            "{url2}/api/nodeContribution?nodePubkey={}",
            kp1.pubkey_hex()
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(nc["node"]["nodeName"], "上海主力节点-v2");

    h1.abort();
    h2.abort();
}

#[tokio::test]
async fn node_automated_submit_vote_auth_dedup_and_leaderboard_filters() {
    let tmp = crate::common::temp_dir("node_auto_submit");
    let root = tmp.as_path();

    let mut c1 = make_cfg(root, "n1");
    let mut c2 = make_cfg(root, "n2");
    c1.node.name = "AI自动打标节点-1".into();
    c2.node.name = "带Token验证节点-2".into();
    c2.node.local_api_token = "super-secret-auto-token-42".into();

    let kp1 = NodeKeyPair::load_or_create(&c1.node.node_key_path).unwrap();
    let kp2 = NodeKeyPair::load_or_create(&c2.node.node_key_path).unwrap();
    let seeds = vec![kp1.pubkey_hex(), kp2.pubkey_hex()];
    c1.network.seed_keys = seeds.clone();
    c2.network.seed_keys = seeds;

    let st1 = AppState::build(c1).unwrap();
    let st2 = AppState::build(c2).unwrap();
    let (url1, h1) = spawn_http(st1.clone()).await;
    let (url2, h2) = spawn_http(st2.clone()).await;

    vouch_for_own_bridge(&st1).await.unwrap();
    vouch_for_own_bridge(&st2).await.unwrap();
    sync_one_peer_fast(&st1, &url2).await.unwrap();
    sync_one_peer_fast(&st2, &url1).await.unwrap();

    let http = reqwest::Client::new();

    // 1. Auth defense on Node 1 (mandatory auto-generated Bearer token + Origin/CSRF block!)
    let unauth_resp = http
        .post(format!("{url1}/api/node/submitSegments"))
        .json(&json!({
            "videoID": "BV1AutoBlocked1",
            "segments": [{"segment": [10.0, 25.0], "category": "sponsor"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    let origin_resp = http
        .post(format!("{url1}/api/node/submitSegments"))
        .bearer_auth(st1.effective_local_api_token())
        .header("origin", "https://evil.example")
        .json(&json!({
            "videoID": "BV1AutoBlocked2",
            "segments": [{"segment": [10.0, 25.0], "category": "sponsor"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(origin_resp.status(), reqwest::StatusCode::FORBIDDEN);

    // 2. Auth defense on Node 2 (`local_api_token` configured -> missing/wrong token returns 401,
    //    valid Bearer token succeeds even when behind a proxy!).
    let no_tok = http
        .post(format!("{url2}/api/node/profile"))
        .json(&json!({ "name": "ShouldFail" }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_tok.status(), reqwest::StatusCode::UNAUTHORIZED);

    let wrong_tok = http
        .post(format!("{url2}/api/node/profile"))
        .bearer_auth("wrong-token")
        .json(&json!({ "name": "ShouldFail" }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_tok.status(), reqwest::StatusCode::UNAUTHORIZED);

    let ok_tok = http
        .post(format!("{url2}/api/node/profile"))
        .header("cf-connecting-ip", "198.51.100.7")
        .bearer_auth("super-secret-auto-token-42")
        .json(&json!({ "name": "带Token验证节点-2-更新" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_tok.status(), reqwest::StatusCode::OK);

    // 3. Direct loopback batch submit as Node 1 + idempotent retry dedup!
    let batch1: Value = http
        .post(format!("{url1}/api/node/submitSegments"))
        .bearer_auth(st1.effective_local_api_token())
        .json(&json!({
            "videoID": "BV1AutoGemini01",
            "cid": "88001",
            "videoDuration": 300.0,
            "segments": [
                { "segment": [12.0, 42.0], "category": "sponsor", "actionType": "skip", "description": "口播广告" },
                { "segment": [12.0, 42.0], "category": "sponsor", "actionType": "skip", "description": "批内重复" },
                { "segment": [280.0, 298.0], "category": "outro", "actionType": "skip" }
            ]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr1 = batch1.as_array().unwrap();
    assert_eq!(arr1.len(), 3);
    assert_eq!(arr1[0]["duplicate"], false);
    assert_eq!(arr1[1]["duplicate"], true);
    assert_eq!(arr1[0]["UUID"], arr1[1]["UUID"]);
    assert_eq!(arr1[2]["duplicate"], false);
    assert_eq!(arr1[0]["origin"], "native");
    assert_eq!(arr1[0]["author"], kp1.pubkey_hex());
    let seg_uuid_1 = arr1[0]["UUID"].as_str().unwrap().to_string();
    let seg_uuid_2 = arr1[2]["UUID"].as_str().unwrap().to_string();

    // Retry same first 2 segments + 1 brand new segment: existing return duplicate=true, new returns duplicate=false!
    let batch2: Value = http
        .post(format!("{url1}/api/node/submitSegments"))
        .bearer_auth(st1.effective_local_api_token())
        .json(&json!({
            "videoID": "BV1AutoGemini01",
            "cid": "88001",
            "videoDuration": 300.0,
            "segments": [
                { "segment": [12.0, 42.0], "category": "sponsor", "actionType": "skip" },
                { "segment": [280.0, 298.0], "category": "outro", "actionType": "skip" },
                { "segment": [0.0, 8.0], "category": "intro", "actionType": "skip" }
            ]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr2 = batch2.as_array().unwrap();
    assert_eq!(arr2[0]["duplicate"], true);
    assert_eq!(arr2[0]["UUID"], seg_uuid_1);
    assert_eq!(arr2[1]["duplicate"], true);
    assert_eq!(arr2[1]["UUID"], seg_uuid_2);
    assert_eq!(arr2[2]["duplicate"], false);

    // 4. Node 1 votes on its own segment (idempotent retry + recategorize).
    let v1: Value = http
        .post(format!("{url1}/api/node/vote"))
        .bearer_auth(st1.effective_local_api_token())
        .json(&json!({ "UUID": seg_uuid_2, "type": "category", "category": "selfpromo" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v1["duplicate"], false);
    let v1_dup: Value = http
        .post(format!("{url1}/api/node/vote"))
        .bearer_auth(st1.effective_local_api_token())
        .json(&json!({ "UUID": seg_uuid_2, "type": "category", "category": "selfpromo" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v1_dup["duplicate"], true);

    // 5. Also add one normal human browser user submission + display name to test `filter=all|users|nodes`!
    let human_priv = "human-plugin-user-secret-xyz";
    let human_pub = bsb_public_user_id(human_priv);
    http.post(format!("{url1}/api/setUsername"))
        .query(&[("userID", human_priv), ("username", "普通人类贡献者")])
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    http.post(format!("{url1}/api/skipSegments"))
        .json(&json!({
            "videoID": "BV1HumanSeg0001",
            "cid": "99001",
            "userID": human_priv,
            "segments": [{ "segment": [20.0, 50.0], "category": "sponsor", "actionType": "skip" }]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Sync events + profiles to Node 2 and verify on Node 2!
    sync_one_peer_fast(&st2, &url1).await.unwrap();
    sync_one_peer_profiles(&st2, &url1).await.unwrap();

    // Verify BSB skipSegments serves Node 1's 3 auto-submitted segments (with seg_uuid_2 recategorized to selfpromo!).
    let served: Value = http
        .get(format!("{url2}/api/skipSegments?videoID=BV1AutoGemini01&categories=[\"sponsor\",\"selfpromo\",\"intro\"]"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(served.as_array().unwrap().len(), 3);

    // Verify /api/leaderboard filter=all, filter=users, filter=nodes!
    let lb_all: Value = http
        .get(format!("{url2}/api/leaderboard?filter=all"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(lb_all["filter"], "all");
    assert_eq!(lb_all["pagination"]["total"], 2);
    // Node 1 submitted 3 segments -> rank 1; Human submitted 1 segment -> rank 2.
    assert_eq!(lb_all["rows"][0]["publicUserID"], kp1.pubkey_hex());
    assert_eq!(lb_all["rows"][0]["userName"], "AI自动打标节点-1");
    assert_eq!(lb_all["rows"][0]["hasCustomName"], true);
    assert_eq!(lb_all["rows"][0]["isNode"], true);
    assert_eq!(lb_all["rows"][0]["nodeRole"], "anchor");
    assert_eq!(lb_all["rows"][1]["publicUserID"], human_pub);
    assert_eq!(lb_all["rows"][1]["userName"], "普通人类贡献者");
    assert_eq!(lb_all["rows"][1]["isNode"], false);

    let lb_users: Value = http
        .get(format!("{url2}/api/leaderboard?filter=users"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(lb_users["filter"], "users");
    assert_eq!(lb_users["pagination"]["total"], 1);
    assert_eq!(lb_users["rows"][0]["publicUserID"], human_pub);

    let lb_nodes: Value = http
        .get(format!("{url2}/api/leaderboard?filter=nodes"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(lb_nodes["filter"], "nodes");
    assert_eq!(lb_nodes["pagination"]["total"], 1);
    assert_eq!(lb_nodes["rows"][0]["publicUserID"], kp1.pubkey_hex());
    assert_eq!(lb_nodes["rows"][0]["submissions"], 3);

    // Verify /api/nodeStats attributes Node 1's 3 auto-submissions to `nativeSubmissions`!
    let ns: Value = http
        .get(format!("{url2}/api/nodeStats"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let n1 = ns["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["nodePubkey"] == kp1.pubkey_hex())
        .unwrap();
    assert_eq!(n1["nativeSubmissions"], 3);
    assert_eq!(n1["bridgedSubmissions"], 1);

    h1.abort();
    h2.abort();
}

#[tokio::test]
async fn postgres_display_profiles_parity() {
    #[cfg(feature = "postgres")]
    if let Ok(pg_url) = std::env::var("BSB_TEST_POSTGRES_URL") {
        let pg_url = pg_url.trim().to_string();
        if !pg_url.is_empty() {
            use bsb_mesh::db::backend::{pg::PgConn, run_outside_tokio, DbConn};

            let clean_url = pg_url.clone();
            run_outside_tokio(move || {
                let conn = PgConn::connect(&clean_url).expect("connect BSB_TEST_POSTGRES_URL");
                conn.execute_batch(
                    "DROP TABLE IF EXISTS \
                     display_profiles, statements, daily_node_census, node_census_rollups, local_node_witnesses, \
                     daily_skip_counters, stats_rollups, local_skip_counters, \
                     user_names, segments_view, events_set_aside, events, keys, \
                     genesis_vip_users, lock_category_hashes, genesis_lock_categories, \
                     genesis_segments, peer_cursors, event_sources, meta CASCADE;",
                )
                .expect("clean postgres db");
            });

            let tmp = crate::common::temp_dir("pg_profiles_parity");
            let root = tmp.as_path();

            let mut sq_cfg = make_cfg(root, "sq");
            let mut pg_cfg = make_cfg(root, "pg");
            let kp = NodeKeyPair::load_or_create(&sq_cfg.node.node_key_path).unwrap();
            std::fs::copy(&sq_cfg.node.node_key_path, &pg_cfg.node.node_key_path).unwrap();
            let bkp = NodeKeyPair::load_or_create(&sq_cfg.node.bridge_key_path).unwrap();
            std::fs::copy(&sq_cfg.node.bridge_key_path, &pg_cfg.node.bridge_key_path).unwrap();
            let _ = bkp;

            sq_cfg.network.seed_keys = vec![kp.pubkey_hex()];
            pg_cfg.network.seed_keys = vec![kp.pubkey_hex()];
            sq_cfg.node.name = "跨引擎对等节点".into();
            pg_cfg.node.name = "跨引擎对等节点".into();
            pg_cfg.storage.backend = "postgres".into();
            pg_cfg.storage.url = pg_url;
            pg_cfg.storage.max_connections = 4;

            let sq_st = AppState::build(sq_cfg).unwrap();
            let pg_st = AppState::build(pg_cfg).unwrap();
            let (sq_url, h_sq) = spawn_http(sq_st.clone()).await;
            let (pg_url_http, h_pg) = spawn_http(pg_st.clone()).await;

            let http = reqwest::Client::new();
            let priv_uid = "pg-parity-legacy-user-secret";
            let now = now_unix_ms();

            // Build deterministic signed profiles and ingest identically into SQLite & PG!
            // Sign `p_leg` with `sq_st.node_kp` (a trusted seed anchor) so canonical
            // `store_query_profiles_summary` includes both records.
            let p_leg = SignedDisplayProfile::build_and_sign_legacy_user(
                &sq_st.node_kp,
                priv_uid,
                "PG中文昵称",
                1,
                now,
                0,
            )
            .unwrap();
            let p_node = SignedDisplayProfile::build_and_sign_pubkey(
                &sq_st.node_kp,
                "跨引擎节点-Rev2",
                2,
                now + 100,
                0,
            )
            .unwrap();

            sq_st
                .verify_and_merge_display_profiles(vec![p_leg.clone(), p_node.clone()])
                .await
                .unwrap();
            pg_st
                .verify_and_merge_display_profiles(vec![p_leg, p_node])
                .await
                .unwrap();

            let (sq_cnt, sq_root) = sq_st
                .db
                .store_query_profiles_summary(sq_st.db.current_trust())
                .await
                .unwrap();
            let (pg_cnt, pg_root) = pg_st
                .db
                .store_query_profiles_summary(pg_st.db.current_trust())
                .await
                .unwrap();
            assert_eq!(sq_cnt, 2);
            assert_eq!(sq_cnt, pg_cnt);
            assert_eq!(sq_root, pg_root, "profiles_root_hash must match between SQLite & PG");

            // Submit a node segment on both and check /api/leaderboard?filter=nodes parity!
            for (u, tok) in [
                (&sq_url, sq_st.effective_local_api_token()),
                (&pg_url_http, pg_st.effective_local_api_token()),
            ] {
                http.post(format!("{u}/api/node/submitSegments"))
                    .bearer_auth(tok)
                    .json(&json!({
                        "videoID": "BV1PgNodeSub01",
                        "segments": [{ "segment": [5.0, 20.0], "category": "sponsor" }]
                    }))
                    .send()
                    .await
                    .unwrap()
                    .error_for_status()
                    .unwrap();
            }
            let lb_sq: Value = http
                .get(format!("{sq_url}/api/leaderboard?filter=nodes"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let lb_pg: Value = http
                .get(format!("{pg_url_http}/api/leaderboard?filter=nodes"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(lb_sq["rows"], lb_pg["rows"]);
            assert_eq!(lb_pg["rows"][0]["userName"], "跨引擎节点-Rev2");
            assert_eq!(lb_pg["rows"][0]["isNode"], true);

            let uname_pg: Value = http
                .get(format!("{pg_url_http}/api/getUsername?userID={priv_uid}"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(uname_pg["userName"], "PG中文昵称");

            println!("PG_PROFILES_PARITY_OK count={pg_cnt} root={}", &pg_root[..16]);
            h_sq.abort();
            h_pg.abort();
        }
    }
}
