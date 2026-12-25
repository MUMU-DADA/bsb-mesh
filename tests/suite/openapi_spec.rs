//! The description of the node's interface (`src/api/openapi.json`, served at `GET /openapi.json`)
//! and the routes of `build_router` (`src/api/mod.rs`) stay in step: every address a client may
//! use is described, with exactly the methods it answers, and nothing is described that the node
//! does not answer. What is left out on purpose is named here: the console's pages, the data of
//! its monitor, node-to-node synchronization and a node's local administration.
//!
//! The description is also read as a whole: every reference points at something, every `{name}`
//! in an address is a described path parameter, and no two operations share an id.
//!
//! The page `/docs` (`src/api/docs.html`) is drawn from it: it needs the names in both languages,
//! an example for whatever a request cannot do without, and to know which requests write. The
//! examples are sent to a node here, as the page sends them. Everybody's node serves this page: it
//! speaks of the node it was opened on, whichever sites that one hosts.

use bsb_mesh::api::build_router;
use bsb_mesh::config::Config;
use bsb_mesh::sites::supported_service_names;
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
            .all(|h| matches!(*h, "telemetry::get_dashboard" | "telemetry::get_avatar_maker" | "telemetry::get_docs"))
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
    for path in ["/", "/avatar", "/docs", "/install", "/api/localMonitor", "/api/node/risk", "/fed/v1/events"] {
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

/// Whether an operation changes anything: what is not a GET does, unless `x-writes` says otherwise.
/// (`src/api/docs.html` decides in the same way whether it may send a request.)
fn writes(method: &str, op: &Value) -> bool {
    op.get("x-writes").map_or(method != "get", |w| w.as_bool().expect("x-writes is true or false"))
}

/// Every operation: (method, address, operation).
fn operations(doc: &Value) -> impl Iterator<Item = (&str, &str, &Value)> {
    doc["paths"].as_object().expect("paths").iter().flat_map(|(path, item)| {
        let ops = item.as_object().expect("a path item").iter();
        ops.map(move |(method, op)| (method.as_str(), path.as_str(), op))
    })
}

/// The texts of the description that people read: (where, field, the object they stand in).
fn texts<'a>(v: &'a Value, at: &str, out: &mut Vec<(String, &'a str, &'a serde_json::Map<String, Value>)>) {
    match v {
        Value::Object(map) => {
            for (k, x) in map {
                // (An example holds the words of a request, not of the description.)
                if matches!(k.as_str(), "example" | "examples") {
                    continue;
                }
                if x.as_str().is_some_and(|s| !s.is_empty()) && matches!(k.as_str(), "summary" | "description") {
                    out.push((at.to_string(), k.as_str(), map));
                }
                texts(x, &format!("{at}/{k}"), out);
            }
        }
        Value::Array(items) => items.iter().enumerate().for_each(|(i, x)| texts(x, &format!("{at}/{i}"), out)),
        _ => {}
    }
}

#[test]
fn the_page_has_names_examples_and_knows_what_writes() {
    let doc = description();
    for tag in doc["tags"].as_array().unwrap() {
        assert!(tag["x-name-zh"].is_string(), "{tag}: no x-name-zh");
    }
    let mut differ = BTreeSet::new();
    for (method, path, op) in operations(&doc) {
        let at = format!("{} {path}", method.to_uppercase());
        for name in ["summary", "x-summary-zh"] {
            assert!(op[name].as_str().is_some_and(|s| !s.is_empty()), "{at}: no {name}");
        }
        if op.get("x-writes").is_some() {
            assert_ne!(writes(method, op), method != "get", "{at}: x-writes says what the method says already");
            differ.insert(at.clone());
        }
        // What only reads is sent by the page as soon as it is opened.
        if !writes(method, op) {
            for p in op["parameters"].as_array().into_iter().flatten().map(|p| resolved(&doc, p)) {
                for site in supported_service_names() {
                    let must = p["required"] == true;
                    assert!(!must || example(p, &site).is_some(), "{at}: {} is required and has no example for {site}", p["name"]);
                }
                for name in p["examples"].as_object().into_iter().flat_map(|e| e.keys()) {
                    assert!(supported_service_names().contains(name), "{at}: {name} is no site");
                    assert!(p.get("example").is_none(), "{at}: {} has both example and examples", p["name"]);
                }
            }
            let body = &op["requestBody"]["content"]["application/json"];
            assert!(body.is_null() || body.get("example").is_some(), "{at}: its body has no example");
        }
    }
    // The old interface votes and counts skips by GET as well; one lookup is a POST. An address that
    // joins them changes this list on purpose: marked wrongly, the page would send a vote by itself.
    let expected = ["GET /api/viewedVideoSponsorTime", "GET /api/voteOnSponsorTime", "POST /api/videoLabels/batch"];
    assert_eq!(differ, expected.map(String::from).into_iter().collect());

    // `x-<field>-zh` is the Chinese of the field beside it.
    fn beside(v: &Value) {
        match v {
            Value::Object(map) => {
                for (k, x) in map {
                    if let Some(field) = k.strip_prefix("x-").and_then(|k| k.strip_suffix("-zh")) {
                        assert!(map.get(field).is_some_and(Value::is_string), "{k} without {field}: {x}");
                        assert!(x.as_str().is_some_and(|s| !s.trim().is_empty()), "{k} is empty beside {}", map[field]);
                    }
                    beside(x);
                }
            }
            Value::Array(items) => items.iter().for_each(beside),
            _ => {}
        }
    }
    beside(&doc);
}

/// The page shows the English text where there is no Chinese; this names what was forgotten.
#[test]
fn every_text_has_its_chinese() {
    let doc = description();
    let mut found = Vec::new();
    texts(&doc["paths"], "paths", &mut found);
    texts(&doc["components"], "components", &mut found);
    let missing: Vec<String> = found
        .iter()
        .filter(|(_, field, map)| !map.contains_key(&format!("x-{field}-zh")))
        .map(|(at, field, map)| format!("{at}: {}", map[*field]))
        .collect();
    assert!(missing.is_empty(), "{} of {} texts have no Chinese:\n{}", missing.len(), found.len(), missing.join("\n"));
}

/// Where an answer is not what the description says: fields nobody described, and other types.
fn differences(doc: &Value, schema: &Value, answer: &Value, at: &str, out: &mut Vec<String>) {
    let schema = resolved(doc, schema);
    if let Some(shapes) = schema["oneOf"].as_array() {
        let each = shapes.iter().map(|shape| {
            let mut found = Vec::new();
            differences(doc, shape, answer, at, &mut found);
            found
        });
        out.extend(each.min_by_key(Vec::len).unwrap_or_default());
        return;
    }
    // (`allOf`: the fields of all parts together.)
    let parts: Vec<&Value> = match schema["allOf"].as_array() {
        Some(parts) => parts.iter().map(|part| resolved(doc, part)).collect(),
        None => vec![schema],
    };
    let kind = match answer {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_f64() => "number",
        Value::Number(_) => "integer",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    let fits = |t: &Value| t == kind || (t == "number" && kind == "integer");
    let named = |part: &&Value| match &part["type"] {
        Value::Null => true,
        Value::Array(types) => types.iter().any(fits),
        one => fits(one),
    };
    if !parts.iter().all(named) {
        out.push(format!("{at} is {kind}, described as {}", parts[0]["type"]));
        return;
    }
    match answer {
        Value::Array(items) => {
            for x in items {
                differences(doc, &schema["items"], x, &format!("{at}[]"), out);
            }
        }
        Value::Object(map) => {
            for (name, x) in map {
                let here = format!("{at}.{name}");
                let any = || parts.iter().map(|p| &p["additionalProperties"]).find(|a| a.is_object());
                match parts.iter().find_map(|p| p["properties"].get(name)).or_else(any) {
                    Some(field) => differences(doc, field, x, &here, out),
                    None => out.push(format!("{here} is not described")),
                }
            }
        }
        _ => {}
    }
}

/// The example the page fills in for a parameter when it asks about this site. One that belongs to a
/// site stands in `examples` under the site's name; the page takes those of a site the node hosts.
fn example<'a>(p: &'a Value, site: &str) -> Option<&'a Value> {
    p.get("example").or_else(|| p["examples"][site].get("value"))
}

/// A node that hosts these sites, with a network of its own and no data.
async fn a_node(tag: &str, sites: &[&str]) -> (crate::common::TempDir, String, tokio::task::JoinHandle<()>) {
    crate::common::init_test_env();
    let dir = crate::common::temp_dir(tag);
    let mut cfg = Config::default();
    cfg.node.listen = "127.0.0.1:0".to_string();
    cfg.node.db_path = dir.join("bsb-mesh.db");
    cfg.node.node_key_path = dir.join("node.key");
    cfg.node.bridge_key_path = dir.join("bridge.key");
    cfg.node.enabled_services = sites.iter().map(|s| s.to_string()).collect();
    cfg.federation.enabled = false;
    let state = AppState::build(cfg).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let router = build_router(state);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    (dir, url, server)
}

/// Every request of the description as the page fills it in: a node takes those that read, with an
/// answer the description names, and every field of that answer is described; those that write carry
/// placeholders, so that a command copied and run as it stands leaves nothing in the network. All of
/// it also on a node that hosts only one of the sites, as a community node may.
#[tokio::test]
async fn the_examples_of_the_description_are_requests_a_node_takes() {
    for sites in [&["Bilibili", "YouTube"][..], &["Bilibili"], &["YouTube"]] {
        let (_dir, url, server) = a_node("openapi_examples", sites).await;
        // This is where the page learns which examples to take.
        let told: Value = reqwest::get(format!("{url}/api/capabilities")).await.unwrap().json().await.unwrap();
        assert_eq!(told["enabledServices"], Value::from(sites.to_vec()));
        for site in sites {
            send_the_examples(&url, site, sites).await;
        }
        server.abort();
    }
}

async fn send_the_examples(url: &str, site: &str, sites: &[&str]) {
    let doc = description();
    let http = reqwest::Client::new();
    let events = || async {
        let status: Value = http.get(format!("{url}/api/status")).send().await.unwrap().json().await.unwrap();
        status["totalEvents"].as_u64().unwrap()
    };
    let before = events().await;
    let (mut read, mut wrote, mut compared) = (0, 0, 0);
    for (method, path, op) in operations(&doc) {
        let at = format!("{} {path} (for {site}, on a node with {sites:?})", method.to_uppercase());
        let mut address = path.to_string();
        let mut query = Vec::new();
        for p in op["parameters"].as_array().into_iter().flatten().map(|p| resolved(&doc, p)) {
            let Some(example) = example(p, site) else { continue };
            let value = example.as_str().map_or_else(|| example.to_string(), str::to_string);
            let name = p["name"].as_str().unwrap();
            match p["in"].as_str().unwrap() {
                "path" => address = address.replace(&format!("{{{name}}}"), &value),
                _ => query.push((name.to_string(), value)),
            }
        }
        assert!(!address.contains('{'), "{at}: a part of the address has no example");
        let mut req = http.request(method.to_uppercase().parse().unwrap(), format!("{url}{address}")).query(&query);
        if let Some(body) = op["requestBody"]["content"]["application/json"].get("example") {
            req = req.json(body);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        let named = op["responses"].get(status.to_string()).is_some();
        let offered = op["tags"][0] != "not offered";
        if writes(method, op) {
            // (The skip counters answer 200 to a segment they do not know, and count nothing: below.)
            let counter = matches!(path, "/api/viewedVideoSponsorTime" | "/mesh/v1/views");
            assert!(status >= 400 || counter, "{at}: the node took the example ({status})");
            wrote += 1;
        } else {
            assert!(named, "{at}: answered {status}, which the description does not name");
            // (The list of labels by id is there for Bilibili alone.)
            let elsewhere = path == "/api/videoLabels/batch" && !sites.contains(&"Bilibili");
            assert_eq!(matches!(status, 400 | 413 | 415 | 422 | 429 | 500), elsewhere, "{at}: the example is refused ({status})");
            assert!(status < 500 || !offered || path == "/api/ota", "{at}: {status}");
            let schema = &resolved(&doc, &op["responses"][status.to_string()])["content"]["application/json"]["schema"];
            if let (Ok(answer), true) = (resp.json::<Value>().await, !schema.is_null() && path != "/openapi.json") {
                let mut found = Vec::new();
                differences(&doc, schema, &answer, "", &mut found);
                assert!(found.is_empty(), "{at} answers otherwise than described: {found:#?}");
                compared += 1;
            }
            read += 1;
        }
    }
    assert!(read >= 50 && wrote >= 8 && compared >= 35, "{read} read ({compared} compared), {wrote} wrote");
    assert_eq!(events().await, before, "an example that writes left a record");
    let total: Value = http.get(format!("{url}/api/getTotalStats")).send().await.unwrap().json().await.unwrap();
    assert_eq!(total["viewCount"], 0, "an example that writes counted a skip");
}

#[tokio::test]
async fn a_node_serves_the_page_of_the_description() {
    let (_dir, url, server) = a_node("openapi_page", &["Bilibili", "YouTube"]).await;
    let http = reqwest::Client::new();
    let resp = http.get(format!("{url}/docs")).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers()["content-type"].to_str().unwrap().starts_with("text/html"));
    let policy = resp.headers()["content-security-policy"].to_str().unwrap().to_string();
    for part in ["default-src 'none'", "connect-src 'self'", "frame-ancestors 'none'", "require-trusted-types-for 'script'"] {
        assert!(policy.contains(part), "{part} is not in the policy: {policy}");
    }
    let page = resp.text().await.unwrap();
    assert_eq!(page, repo_file("src/api/docs.html"));
    let slash = http.get(format!("{url}/docs/")).send().await.unwrap();
    assert_eq!(slash.text().await.unwrap(), page);

    // Whoever runs a node serves this page: its requests go to the address it was opened at, and the
    // commands and the guide name that one. Neither it nor the description (which has no `servers`
    // for that reason) names a node of the main network.
    assert!(page.contains("const NODE = location.origin;"));
    assert!(description().get("servers").is_none());
    let network = repo_file("networks/mainnet.toml");
    let nodes: Vec<&str> = network.split("\"https://").skip(1).map(|x| x.split(['"', '/']).next().unwrap()).collect();
    assert!(!nodes.is_empty());
    for text in [&page, &repo_file("src/api/openapi.json")] {
        for host in &nodes {
            assert!(!text.contains(host), "{host} is named: it is one node of many");
        }
    }

    // It is drawn from the description of the node, fetches nothing from elsewhere, and makes no
    // HTML out of text (names and notes in an answer are anybody's).
    assert!(page.contains("'/openapi.json'"));
    for outside in ["src=\"http", "url(http", "@import", "<link rel=\"stylesheet\""] {
        assert!(!page.contains(outside), "{outside}: the page needs nothing from elsewhere");
    }
    for sink in ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "DOMParser"] {
        assert!(!page.contains(sink), "{sink}: the page builds elements, never HTML from text");
    }

    // The guide: every section in both languages, each with a title.
    let mut guide: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for block in page.split("<script type=\"text/markdown\" data-guide=\"").skip(1) {
        let (id, rest) = block.split_once("\" lang=\"").expect("a guide block names its language");
        let (lang, rest) = rest.split_once("\">").unwrap();
        let text = rest.split_once("</script>").unwrap().0.trim();
        assert!(text.starts_with("# "), "the guide's {id} ({lang}) begins with its title");
        assert!(guide.entry(id.to_string()).or_default().insert(lang.to_string()), "{id} ({lang}) twice");
    }
    assert!(!guide.is_empty());
    for (id, langs) in &guide {
        assert_eq!(langs, &["en", "zh-CN"].map(String::from).into_iter().collect(), "the languages of the guide's {id}");
        assert!(!page.contains(&format!(" id=\"{id}\"")), "{id}: a part of the page has this id already");
    }
    // Where the guide points at a request, there is one.
    let ids: BTreeSet<String> = operations(&description()).map(|(_, _, op)| op["operationId"].as_str().unwrap().to_string()).collect();
    for link in page.split("](#").skip(1).map(|x| x.split_once(')').unwrap().0) {
        assert!(ids.contains(link) || guide.contains_key(link), "#{link} leads nowhere");
    }

    let console = http.get(format!("{url}/")).send().await.unwrap().text().await.unwrap();
    assert!(console.contains("href=\"/docs\""), "the console leads to the page");
    server.abort();
}

#[tokio::test]
async fn a_node_serves_the_description_with_its_own_version() {
    let (_dir, url, server) = a_node("openapi_spec", &["Bilibili", "YouTube"]).await;
    let http = reqwest::Client::new();

    let resp = http.get(format!("{url}/openapi.json")).send().await.unwrap();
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
        .get(format!("{url}/openapi.json"))
        .header("Origin", "https://example.org")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.headers()["access-control-allow-origin"], "*");
    let page = http.get(format!("{url}/")).send().await.unwrap().text().await.unwrap();
    assert!(page.contains("href=\"/openapi.json\""), "the console's footer links the description");
    server.abort();
}
