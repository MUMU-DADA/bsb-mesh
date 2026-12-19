//! The console's page about the clients of the network (`/install`) and where its addresses come
//! from (`GET /api/clients`, `[clients]` in the configuration file, `src/clients.rs`).
//!
//! What matters to the operator: an address written into the file on the day a store listing
//! goes live shows on the page without a restart, and nothing written there by mistake can put
//! a harmful link on the page.

use bsb_mesh::api::build_router;
use bsb_mesh::clients::{LiveClients, CHROME_STORE, EDGE_STORE, FIREFOX_STORE, GUIDE, RELEASES};
use bsb_mesh::config::{ClientsConfig, Config};
use bsb_mesh::state::AppState;
use reqwest::StatusCode;
use serde_json::Value;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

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
async fn a_node_that_was_told_nothing_sends_visitors_to_the_built_in_addresses() {
    let dir = crate::common::temp_dir("clients_default");
    let state = AppState::build(node_config(&dir)).unwrap();
    let (addr, server) = serve(state).await;
    let http = reqwest::Client::new();

    let resp = http.get(format!("http://{addr}/api/clients")).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // Kept nowhere on the way: what the operator changes is to show at once.
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["show"], true);
    assert_eq!(body["extension"]["chromeStore"], CHROME_STORE);
    assert_eq!(body["extension"]["edgeStore"], EDGE_STORE);
    assert_eq!(body["extension"]["firefoxStore"], FIREFOX_STORE);
    assert_eq!(body["extension"]["releases"], RELEASES);
    assert_eq!(body["extension"]["guide"], GUIDE);

    // The page: the console itself, under an address of its own, in both languages.
    for path in ["/install", "/install/"] {
        let resp = http.get(format!("http://{addr}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        assert!(resp.headers().contains_key("content-security-policy"), "{path} keeps the console's policy");
        let html = resp.text().await.unwrap();
        assert!(html.contains("id=\"view-install\"") && html.contains("data-nav=\"install\""), "{path}");
        assert!(html.contains("'/api/clients'"), "{path} asks the node for the addresses");
        assert!(html.contains("Get the Browser Extension") && html.contains("获取浏览器扩展"), "{path} in both languages");
        // Where the programs themselves are: fixed, at the foot of every page of the console.
        assert!(
            html.contains("href=\"https://github.com/MUMU-DADA/bsb-mesh\"")
                && html.contains("href=\"https://github.com/MUMU-DADA/bsb-mesh-extension\""),
            "{path} links to the source of the node and of the extension"
        );
        // The addresses of the stores are nowhere in the page itself: what the operator sets is all there is.
        for built_in in [CHROME_STORE, RELEASES, GUIDE] {
            assert!(!html.contains(built_in), "{path} must not carry {built_in}: it comes from /api/clients");
        }
    }
    server.abort();
}

#[tokio::test]
async fn an_address_written_into_the_file_shows_without_a_restart() {
    let dir = crate::common::temp_dir("clients_live");
    let mut cfg = node_config(&dir);
    // The file as `init` writes it: every section, `[clients]` with nothing set.
    let file = dir.join("config.toml");
    cfg.save(&file).unwrap();
    let written = std::fs::read_to_string(&file).unwrap();
    assert!(written.contains("[clients]") && written.contains("edge_store = \"\""), "{written}");
    cfg.config_path = Some(file.clone());

    let mut state = AppState::build(cfg.clone()).unwrap();
    // (As the node does it, only without waiting five seconds between two looks at the file.)
    state.clients = Arc::new(LiveClients::with_interval(&cfg.clients, Some(file.clone()), Duration::ZERO));
    let (addr, server) = serve(state).await;
    let http = reqwest::Client::new();
    let ask = || async {
        let resp = http.get(format!("http://{addr}/api/clients")).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json::<Value>().await.unwrap()
    };
    let rewrite = |from: &str, to: &str| {
        let now = std::fs::read_to_string(&file).unwrap();
        assert!(now.contains(from), "the file has no {from:?}");
        std::fs::write(&file, now.replace(from, to)).unwrap();
    };

    assert_eq!(ask().await["extension"]["edgeStore"], "");

    // The listing at Edge Add-ons went live.
    rewrite("edge_store = \"\"", "edge_store = \"https://microsoftedge.microsoft.com/addons/detail/abcdef\"");
    let after = ask().await;
    assert_eq!(after["extension"]["edgeStore"], "https://microsoftedge.microsoft.com/addons/detail/abcdef");
    assert_eq!(after["extension"]["chromeStore"], CHROME_STORE, "the rest stays");

    // Something that is no address of a page: left out, never passed on.
    for harmful in ["javascript:alert(1)", "http://addons.mozilla.org/x", "https://a.example/\\\"><script>"] {
        let now = std::fs::read_to_string(&file).unwrap();
        let line = now.lines().find(|l| l.starts_with("firefox_store = ")).unwrap().to_string();
        rewrite(&line, &format!("firefox_store = \"{harmful}\""));
        let got = ask().await;
        assert_eq!(got["extension"]["firefoxStore"], "", "{harmful}");
        assert_eq!(
            got["extension"]["edgeStore"],
            "https://microsoftedge.microsoft.com/addons/detail/abcdef",
            "one unusable address does not take the others with it"
        );
    }

    // "none": nothing offered in that place, not even the built-in address.
    rewrite("chrome_store = \"\"", "chrome_store = \"none\"");
    assert_eq!(ask().await["extension"]["chromeStore"], "");

    // The page switched off altogether.
    rewrite("show = true", "show = false");
    assert_eq!(ask().await["show"], false);

    // A file that cannot be understood (saved half-way): the node keeps what it had.
    std::fs::write(&file, "[clients\nshow = ").unwrap();
    let kept = ask().await;
    assert_eq!(kept["show"], false);
    assert_eq!(kept["extension"]["edgeStore"], "https://microsoftedge.microsoft.com/addons/detail/abcdef");
    server.abort();
}

#[test]
fn both_example_configurations_show_the_section_with_nothing_set() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for name in ["config.example.toml", "config.example.zh-CN.toml"] {
        let raw = std::fs::read_to_string(root.join(name)).unwrap();
        assert!(raw.contains("\n[clients]\n"), "{name} explains [clients]");
        let cfg: Config = toml::from_str(&raw).unwrap();
        assert_eq!(cfg.clients, ClientsConfig::default(), "{name}: left empty, the built-in addresses apply");
    }
}
