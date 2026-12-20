//! The description of the node's interface (`src/api/openapi.json`, served at `GET /openapi.json`)
//! and the routes of `build_router` (`src/api/mod.rs`) stay in step: every address a client may
//! use is described, with exactly the methods it answers, and nothing is described that the node
//! does not answer. What is left out on purpose is named here: the console's pages, the data of
//! its monitor, node-to-node synchronization and a node's local administration.
//!
//! The description is also read as a whole: every reference points at something, every `{name}`
//! in an address is a described path parameter, and no two operations share an id.

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::state::AppState;
use reqwest::StatusCode;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;

const METHODS: [&str; 7] = ["get", "post", "put", "delete", "patch", "head", "options"];

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn description() -> Value {
    serde_json::from_str(&repo_file("src/api/openapi.json")).expect("src/api/openapi.json is JSON")
}

/// The source without `// …` comments; string literals are kept whole.
fn without_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        let b = line.as_bytes();
        let (mut in_str, mut i, mut cut) = (false, 0, line.len());
        while i < b.len() {
            match b[i] {
                b'\\' if in_str => i += 1,
                b'"' => in_str = !in_str,
                b'/' if !in_str && b.get(i + 1) == Some(&b'/') => {
                    cut = i;
                    break;
                }
                _ => {}
            }
            i += 1;
        }
        out.push_str(&line[..cut]);
        out.push('\n');
    }
    out
}

/// Where the bracket that opens at `open` closes (strings skipped).
fn closing(src: &str, open: usize, (l, r): (u8, u8)) -> usize {
    let b = src.as_bytes();
    let (mut depth, mut in_str, mut i) = (0usize, false, open);
    while i < b.len() {
        match b[i] {
            b'\\' if in_str => i += 1,
            b'"' => in_str = !in_str,
            c if c == l && !in_str => depth += 1,
            c if c == r && !in_str => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
        i += 1;
    }
    panic!("a bracket of src/api/mod.rs does not close");
}

/// The functions called in a route's method router: `get(…)`, `.post(…)`, `.layer(…)`; not
/// paths such as `axum::extract::DefaultBodyLimit::max(…)`.
fn calls(text: &str) -> Vec<&str> {
    let b = text.as_bytes();
    let mut found = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let before = if start == 0 { b' ' } else { b[start - 1] };
            if b.get(i) == Some(&b'(') && before != b':' {
                found.push(&text[start..i]);
            }
        } else {
            i += 1;
        }
    }
    found
}

/// The routes `build_router` declares: address -> (methods, the text of its method router).
fn declared_routes() -> BTreeMap<String, (BTreeSet<String>, String)> {
    let src = without_comments(&repo_file("src/api/mod.rs"));
    let head = src.find("pub fn build_router(").expect("build_router in src/api/mod.rs");
    let open = head + src[head..].find('{').unwrap();
    let body = &src[open..=closing(&src, open, (b'{', b'}'))];

    let mut routes = BTreeMap::new();
    let mut from = 0;
    while let Some(at) = body[from..].find(".route(") {
        let open = from + at + ".route".len();
        let close = closing(body, open, (b'(', b')'));
        let args = &body[open + 1..close];
        let q1 = args.find('"').expect("a route's address is a string literal");
        let q2 = q1 + 1 + args[q1 + 1..].find('"').unwrap();
        let path = args[q1 + 1..q2].to_string();
        let router = args[q2 + 1..].trim().to_string();

        let mut methods = BTreeSet::new();
        for call in calls(&router) {
            if METHODS.contains(&call) {
                methods.insert(call.to_string());
            } else {
                assert!(
                    matches!(call, "layer" | "route_layer"),
                    "{path}: this test cannot tell the methods from `{router}` (`{call}(…)`)"
                );
            }
        }
        assert!(!methods.is_empty(), "{path}: no method in `{router}`");
        assert!(routes.insert(path.clone(), (methods, router)).is_none(), "{path} is declared twice");
        from = close;
    }
    routes
}

/// A page of the console: every handler of the route is one of the console's pages.
fn is_console_page(router: &str) -> bool {
    let handlers: Vec<&str> = router
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .filter(|w| w.contains("::"))
        .collect();
    !handlers.is_empty()
        && handlers
            .iter()
            .all(|h| matches!(*h, "telemetry::get_dashboard" | "telemetry::get_avatar_maker"))
}

#[test]
fn every_address_for_clients_is_described_with_the_methods_it_answers() {
    let doc = description();
    let routes = declared_routes();
    assert!(routes.len() >= 80, "read only {} routes from build_router", routes.len());

    let described: BTreeMap<String, BTreeSet<String>> = doc["paths"]
        .as_object()
        .expect("paths")
        .iter()
        .map(|(path, item)| {
            let methods = item.as_object().expect("a path item").keys();
            (path.clone(), methods.filter(|m| METHODS.contains(&m.as_str())).cloned().collect())
        })
        .collect();

    // What the description names, the node answers, with the same methods.
    for (path, methods) in &described {
        let (answered, _) = routes
            .get(path)
            .unwrap_or_else(|| panic!("{path} is described, but no route answers it"));
        assert_eq!(methods, answered, "{path}: the methods described and the methods answered differ");
    }

    // What the node answers is described, unless it is not for clients.
    let mut left_out = Vec::new();
    for (path, (_, router)) in &routes {
        if described.contains_key(path) {
            continue;
        }
        let not_for_clients = path.starts_with("/fed/v1/") // node to node (docs/PROTOCOL.md)
            || path.starts_with("/api/node/") // the operator's own, behind the node's token
            || path == "/api/localMonitor" // the data of the console's monitor
            || is_console_page(router);
        assert!(
            not_for_clients,
            "{path} is answered but not described: describe it in src/api/openapi.json, \
             or name it in this test as not for clients"
        );
        left_out.push(path.as_str());
    }
    // (The rule above is not empty by accident.)
    for path in ["/", "/avatar", "/install", "/api/localMonitor", "/api/node/risk", "/fed/v1/events"] {
        assert!(left_out.contains(&path), "{path} should be among the addresses left out");
    }
}

fn pointed_at<'a>(doc: &'a Value, reference: &str) -> Option<&'a Value> {
    doc.pointer(reference.strip_prefix('#')?)
}

fn resolved<'a>(doc: &'a Value, v: &'a Value) -> &'a Value {
    match v.get("$ref").and_then(Value::as_str) {
        Some(r) => pointed_at(doc, r).unwrap_or_else(|| panic!("{r} points at nothing")),
        None => v,
    }
}

fn references(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            for (k, x) in map {
                match (k.as_str(), x.as_str()) {
                    ("$ref", Some(r)) => out.push(r.to_string()),
                    _ => references(x, out),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|x| references(x, out)),
        _ => {}
    }
}

#[test]
fn the_description_holds_together() {
    let doc = description();
    assert_eq!(doc["openapi"], "3.1.0");
    // The node fills in its own version when it serves the file; the file names none.
    assert_eq!(doc["info"]["version"], "0.0.0");

    let mut refs = Vec::new();
    references(&doc, &mut refs);
    assert!(refs.len() > 100);
    for r in &refs {
        assert!(r.starts_with("#/components/"), "{r}: only references into the description itself");
        assert!(pointed_at(&doc, r).is_some(), "{r} points at nothing");
    }

    let tags: BTreeSet<&str> = doc["tags"]
        .as_array()
        .expect("tags")
        .iter()
        .map(|t| t["name"].as_str().expect("a tag's name"))
        .collect();
    let mut ids = BTreeSet::new();
    for (path, item) in doc["paths"].as_object().expect("paths") {
        let in_address: BTreeSet<&str> = path
            .split('/')
            .filter_map(|part| part.strip_prefix('{').and_then(|p| p.strip_suffix('}')))
            .collect();
        for (method, op) in item.as_object().expect("a path item") {
            let at = format!("{} {path}", method.to_uppercase());
            let id = op["operationId"].as_str().unwrap_or_else(|| panic!("{at}: no operationId"));
            assert!(ids.insert(id.to_string()), "{at}: operationId {id} is used twice");
            for tag in op["tags"].as_array().unwrap_or_else(|| panic!("{at}: no tags")) {
                assert!(tags.contains(tag.as_str().unwrap_or("")), "{at}: tag {tag} is not declared");
            }

            let mut seen = BTreeSet::new();
            let mut in_path = BTreeSet::new();
            for p in op["parameters"].as_array().into_iter().flatten().map(|p| resolved(&doc, p)) {
                let (name, place) = (p["name"].as_str().expect("a name"), p["in"].as_str().expect("an in"));
                assert!(seen.insert((name, place)), "{at}: parameter {name} ({place}) twice");
                assert!(p.get("schema").is_some(), "{at}: parameter {name} has no schema");
                if place == "path" {
                    assert_eq!(p["required"], true, "{at}: path parameter {name} must be required");
                    in_path.insert(name);
                }
            }
            assert_eq!(in_path, in_address, "{at}: its path parameters and the {{names}} in the address differ");

            let responses = op["responses"].as_object().unwrap_or_else(|| panic!("{at}: no responses"));
            assert!(!responses.is_empty(), "{at}: no responses");
            for (code, r) in responses {
                let r = resolved(&doc, r);
                assert!(r["description"].is_string(), "{at} {code}: no description");
            }
        }
    }
    assert!(ids.len() >= 69);
}

#[tokio::test]
async fn a_node_serves_the_description_with_its_own_version() {
    crate::common::init_test_env();
    let dir = crate::common::temp_dir("openapi_spec");
    let mut cfg = Config::default();
    cfg.node.listen = "127.0.0.1:0".to_string();
    cfg.node.db_path = dir.join("bsb-mesh.db");
    cfg.node.node_key_path = dir.join("node.key");
    cfg.node.bridge_key_path = dir.join("bridge.key");
    cfg.federation.enabled = false;
    let state = AppState::build(cfg).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    let http = reqwest::Client::new();

    let resp = http.get(format!("http://{addr}/openapi.json")).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-type"], "application/json");
    assert_eq!(resp.headers()["cache-control"], "public, max-age=3600");
    let served: Value = resp.json().await.unwrap();
    assert_eq!(served["info"]["version"], env!("CARGO_PKG_VERSION"));
    let mut file = description();
    file["info"]["version"] = Value::from(env!("CARGO_PKG_VERSION"));
    assert_eq!(served, file, "apart from the version, what is served is the file");

    // Any site may read it, and the console points at it.
    let resp = http
        .get(format!("http://{addr}/openapi.json"))
        .header("Origin", "https://example.org")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.headers()["access-control-allow-origin"], "*");
    let page = http.get(format!("http://{addr}/")).send().await.unwrap().text().await.unwrap();
    assert!(page.contains("href=\"/openapi.json\""), "the console's footer links the description");
    server.abort();
}
