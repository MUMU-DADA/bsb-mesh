//! The console's page about the clients of the network (`/install`) and where its addresses come
//! from (`GET /api/clients`, `src/clients.rs`).
//!
//! The addresses are fixed in the program: the extension is listed in three stores, and there is a
//! userscript for Safari. What an
//! operator can still say is whether the page is there (`[clients] show`), and a configuration
//! file written for v0.2.1, which could set the addresses, must still start the node.

use bsb_mesh::api::build_router;
use bsb_mesh::clients::{CHROME_STORE, EDGE_STORE, FIREFOX_STORE, GUIDE, RELEASES, USERSCRIPT};
use bsb_mesh::config::{ClientsConfig, Config};
use bsb_mesh::state::AppState;
use reqwest::StatusCode;
use serde_json::Value;
use std::net::SocketAddr;
use std::path::Path;

fn node_config(dir: &Path) -> Config {
    let mut cfg = Config::default();
    cfg.node.listen = "127.0.0.1:0".to_string();
    cfg.node.db_path = dir.join("bsb-mesh.db");
    cfg.node.node_key_path = dir.join("node.key");
    cfg.node.bridge_key_path = dir.join("bridge.key");
    cfg.federation.enabled = false;
    cfg
}

async fn serve(state: AppState) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    (addr, handle)
}

#[tokio::test]
async fn a_node_sends_visitors_to_the_three_stores() {
    let dir = crate::common::temp_dir("clients_default");
    let state = AppState::build(node_config(&dir)).unwrap();
    let (addr, server) = serve(state).await;
    let http = reqwest::Client::new();

    let resp = http.get(format!("http://{addr}/api/clients")).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // It changes only with a restart: browsers and proxies may keep it for a few minutes.
    assert_eq!(resp.headers().get("cache-control").unwrap(), "public, max-age=300");
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["show"], true);
    assert_eq!(body["extension"]["chromeStore"], CHROME_STORE);
    assert_eq!(body["extension"]["edgeStore"], EDGE_STORE);
    assert_eq!(body["extension"]["firefoxStore"], FIREFOX_STORE);
    assert_eq!(body["extension"]["releases"], RELEASES);
    assert_eq!(body["extension"]["guide"], GUIDE);
    assert_eq!(body["extension"]["userscript"], USERSCRIPT);
    for store in ["chromeStore", "edgeStore", "firefoxStore"] {
        let address = body["extension"][store].as_str().unwrap();
        assert!(address.starts_with("https://") && address.len() > 20, "{store}: {address}");
    }

    // The page: the console itself, under an address of its own, in both languages.
    for path in ["/install", "/install/"] {
        let resp = http.get(format!("http://{addr}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        assert!(resp.headers().contains_key("content-security-policy"), "{path} keeps the console's policy");
        let html = resp.text().await.unwrap();
        assert!(html.contains("id=\"view-install\"") && html.contains("data-nav=\"install\""), "{path}");
        assert!(html.contains("'/api/clients'"), "{path} asks the node for the addresses");
        assert!(html.contains("Get the Browser Extension") && html.contains("获取浏览器扩展"), "{path} in both languages");
        assert!(!html.contains("in review") && !html.contains("审核中"), "{path}: every store lists the extension now");
        // Where the programs themselves are: fixed, at the foot of every page of the console.
        assert!(
            html.contains("href=\"https://github.com/MUMU-DADA/bsb-mesh\"")
                && html.contains("href=\"https://github.com/MUMU-DADA/bsb-mesh-extension\""),
            "{path} links to the source of the node and of the extension"
        );
        // The addresses of the stores are in one place only, not in the page as well.
        for built_in in [CHROME_STORE, EDGE_STORE, FIREFOX_STORE, RELEASES, GUIDE, USERSCRIPT] {
            assert!(!html.contains(built_in), "{path} must not carry {built_in}: it comes from /api/clients");
        }
    }
    server.abort();
}

#[tokio::test]
async fn the_page_can_be_switched_off_and_a_file_of_the_version_before_still_starts_the_node() {
    let dir = crate::common::temp_dir("clients_switch");
    let cfg = node_config(&dir);
    // The file as `init` writes it now: of `[clients]` only the switch.
    let file = dir.join("config.toml");
    cfg.save(&file).unwrap();
    let written = std::fs::read_to_string(&file).unwrap();
    assert!(written.contains("[clients]") && written.contains("show = true"), "{written}");
    for gone in ["chrome_store", "edge_store", "firefox_store", "releases =", "guide ="] {
        assert!(!written.contains(gone), "{gone} is no setting any more:\n{written}");
    }

    // A file from v0.2.1, where the operator had set addresses (one switched off, one of their
    // own): it is read as before, and what it says about addresses is passed over.
    let older = written.replace(
        "show = true",
        "show = false\nchrome_store = \"none\"\nedge_store = \"https://example.org/my-own-listing\"\nfirefox_store = \"\"\nreleases = \"\"\nguide = \"\"",
    );
    std::fs::write(&file, older).unwrap();
    let cfg = Config::load(&file).expect("a configuration file of the version before is still understood");
    assert!(!cfg.clients.show);

    let state = AppState::build(cfg).unwrap();
    let (addr, server) = serve(state).await;
    let http = reqwest::Client::new();
    let body: Value = http.get(format!("http://{addr}/api/clients")).send().await.unwrap().json().await.unwrap();
    assert_eq!(body["show"], false, "the switch is honoured");
    assert_eq!(body["extension"]["chromeStore"], CHROME_STORE, "\"none\" in an older file takes nothing away");
    assert_eq!(body["extension"]["edgeStore"], EDGE_STORE, "an address set in an older file is not used");
    assert_eq!(body["extension"]["firefoxStore"], FIREFOX_STORE);
    // The console's page is still served (it says that the page is switched off), like every tab.
    assert_eq!(http.get(format!("http://{addr}/install")).send().await.unwrap().status(), StatusCode::OK);
    server.abort();
}

#[test]
fn both_example_configurations_show_the_switch_and_nothing_else() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for name in ["config.example.toml", "config.example.zh-CN.toml"] {
        let raw = std::fs::read_to_string(root.join(name)).unwrap();
        assert!(raw.contains("\n[clients]\n"), "{name} explains [clients]");
        for gone in ["chrome_store", "edge_store", "firefox_store", "\nreleases =", "\nguide ="] {
            assert!(!raw.contains(gone), "{name} still shows {gone}");
        }
        let cfg: Config = toml::from_str(&raw).unwrap();
        assert_eq!(cfg.clients, ClientsConfig::default(), "{name}");
        assert!(cfg.clients.show);
    }
}
