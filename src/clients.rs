//! What this node's web console tells visitors about the clients of the network: where to get
//! the browser extension. Page `/install`, data `GET /api/clients`, settings `[clients]`.
//!
//! This is the one part of the configuration that is read AGAIN while the node runs. A store
//! listing goes live on a day nobody chose: the operator writes its address into the file, and
//! the page shows it a few seconds later, with no restart. Only `[clients]` is looked at then;
//! a file that cannot be read, or cannot be understood, changes nothing: the last values stay.
//!
//! Nothing here belongs to the rules of the network or to its records. A node shows what its
//! own operator set; what another node shows is that node's business.

use crate::config::ClientsConfig;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

/// Where the extension is to be had when the operator says nothing (a setting left empty).
pub const CHROME_STORE: &str =
    "https://chromewebstore.google.com/detail/jaampimpapgpnjllkpgkhiijljjecimd";
/// Not listed yet (in review). A later release of the program carries the address; until then
/// an operator can set it in `[clients]`.
pub const EDGE_STORE: &str = "";
pub const FIREFOX_STORE: &str = "";
/// The newest packages, for installing by hand.
pub const RELEASES: &str = "https://github.com/MUMU-DADA/bsb-mesh-extension/releases/latest";
/// Step by step, with pictures, how such a package is installed.
pub const GUIDE: &str = "https://mumu-dada.github.io/bsb-mesh-extension/";

/// A setting with this value offers nothing in its place (an empty one means "the built-in").
const NONE: &str = "none";
const MAX_LINK_LEN: usize = 300;
/// A configuration file is a few kilobytes. One that is larger than this is not read again.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// How often, at most, the file is looked at (its date and size; it is read only when they
/// changed).
const CHECK_EVERY: Duration = Duration::from_secs(5);

/// What `GET /api/clients` answers, and what the page is drawn from. An empty address means
/// "not offered".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientsPage {
    pub show: bool,
    pub extension: ExtensionLinks,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionLinks {
    pub chrome_store: String,
    pub edge_store: String,
    pub firefox_store: String,
    pub releases: String,
    pub guide: String,
}

/// An address is put into a page as a link, so only a plain `https://` address is taken:
/// nothing that a browser would run, nothing with a blank, a quote or a bracket in it.
pub fn is_plain_https_link(s: &str) -> bool {
    s.len() <= MAX_LINK_LEN
        && s.len() > "https://".len()
        && s.starts_with("https://")
        && s.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\'' | '<' | '>' | '\\' | '`'))
}

/// One setting, turned into what the page gets. The second value names a setting that was not
/// usable (for the log).
fn link(set: &str, builtin: &str) -> (String, bool) {
    let set = set.trim();
    if set.is_empty() {
        return (builtin.to_string(), false);
    }
    if set.eq_ignore_ascii_case(NONE) {
        return (String::new(), false);
    }
    if is_plain_https_link(set) {
        (set.to_string(), false)
    } else {
        // (Not the built-in instead: the operator meant something else, and a wrong guess of
        // what would send visitors to the wrong place.)
        (String::new(), true)
    }
}

/// The page's data for these settings, and the names of the settings that could not be used.
pub fn page_for(cfg: &ClientsConfig) -> (ClientsPage, Vec<&'static str>) {
    let mut unusable = Vec::new();
    let mut take = |name: &'static str, set: &str, builtin: &str| {
        let (v, bad) = link(set, builtin);
        if bad {
            unusable.push(name);
        }
        v
    };
    let extension = ExtensionLinks {
        chrome_store: take("chrome_store", &cfg.chrome_store, CHROME_STORE),
        edge_store: take("edge_store", &cfg.edge_store, EDGE_STORE),
        firefox_store: take("firefox_store", &cfg.firefox_store, FIREFOX_STORE),
        releases: take("releases", &cfg.releases, RELEASES),
        guide: take("guide", &cfg.guide, GUIDE),
    };
    (ClientsPage { show: cfg.show, extension }, unusable)
}

/// Of a whole configuration file, only this part is read here: whatever else the file says (or
/// gets wrong) is none of this module's business.
#[derive(Deserialize)]
struct OnlyClients {
    #[serde(default)]
    clients: ClientsConfig,
}

/// What identifies one state of the file: when it was written and how long it is.
type Stamp = (SystemTime, u64);

struct Cur {
    page: ClientsPage,
    /// The state of the file that `page` (or the last complaint) is about.
    seen: Option<Stamp>,
    checked: Instant,
}

/// The page's data, kept up with the file.
pub struct LiveClients {
    path: Option<PathBuf>,
    check_every: Duration,
    cur: Mutex<Cur>,
}

impl LiveClients {
    /// `start` is what the node read when it started; `path` is the file to keep an eye on
    /// (`None`: the data never changes).
    pub fn new(start: &ClientsConfig, path: Option<PathBuf>) -> Self {
        Self::with_interval(start, path, CHECK_EVERY)
    }

    pub fn with_interval(start: &ClientsConfig, path: Option<PathBuf>, check_every: Duration) -> Self {
        let (page, unusable) = page_for(start);
        complain(&unusable, path.as_deref());
        let seen = path.as_deref().and_then(stamp_of);
        Self { path, check_every, cur: Mutex::new(Cur { page, seen, checked: Instant::now() }) }
    }

    /// The data as of now. Looks at the file when it has not done so for a while; cheap otherwise.
    pub fn page(&self) -> ClientsPage {
        let mut cur = self.cur.lock().unwrap_or_else(|e| e.into_inner());
        let Some(path) = self.path.as_deref() else {
            return cur.page.clone();
        };
        if cur.checked.elapsed() < self.check_every {
            return cur.page.clone();
        }
        cur.checked = Instant::now();
        let now = stamp_of(path);
        if now == cur.seen {
            return cur.page.clone();
        }
        // Whatever comes of it, this state of the file has been dealt with: a file that cannot
        // be used is complained about once, not every few seconds.
        cur.seen = now;
        match read_clients(path) {
            Ok(cfg) => {
                let (page, unusable) = page_for(&cfg);
                complain(&unusable, Some(path));
                if page != cur.page {
                    tracing::info!(
                        "[clients] of {} was changed: the page at /install now shows it (no restart needed)",
                        path.display()
                    );
                    cur.page = page;
                }
            }
            Err(e) => tracing::warn!(
                "[clients] of {} could not be read again ({e:#}); the page at /install keeps what it showed",
                path.display()
            ),
        }
        cur.page.clone()
    }
}

fn stamp_of(path: &Path) -> Option<Stamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

fn read_clients(path: &Path) -> anyhow::Result<ClientsConfig> {
    let len = std::fs::metadata(path)?.len();
    anyhow::ensure!(len <= MAX_FILE_BYTES, "the file is {len} bytes long");
    let raw = std::fs::read_to_string(path)?;
    Ok(toml::from_str::<OnlyClients>(&raw)?.clients)
}

fn complain(unusable: &[&'static str], path: Option<&Path>) {
    if unusable.is_empty() {
        return;
    }
    tracing::warn!(
        "[clients]{}: {} must be an https:// address without blanks or quotes (or \"none\", or empty for the built-in one); nothing is offered in its place",
        path.map(|p| format!(" of {}", p.display())).unwrap_or_default(),
        unusable.join(", ")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(f: impl FnOnce(&mut ClientsConfig)) -> ClientsConfig {
        let mut c = ClientsConfig::default();
        f(&mut c);
        c
    }

    #[test]
    fn nothing_set_gives_the_built_in_addresses() {
        let (page, unusable) = page_for(&ClientsConfig::default());
        assert!(unusable.is_empty());
        assert!(page.show);
        assert_eq!(page.extension.chrome_store, CHROME_STORE);
        assert_eq!(page.extension.edge_store, EDGE_STORE);
        assert_eq!(page.extension.firefox_store, FIREFOX_STORE);
        assert_eq!(page.extension.releases, RELEASES);
        assert_eq!(page.extension.guide, GUIDE);
        // What is built in must itself pass for a link (or be empty: not listed yet).
        for built_in in [CHROME_STORE, EDGE_STORE, FIREFOX_STORE, RELEASES, GUIDE] {
            assert!(built_in.is_empty() || is_plain_https_link(built_in), "{built_in}");
        }
    }

    #[test]
    fn an_address_that_was_set_is_used_and_none_offers_nothing() {
        let (page, unusable) = page_for(&set(|c| {
            c.edge_store = "  https://microsoftedge.microsoft.com/addons/detail/abc  ".into();
            c.chrome_store = "None".into();
        }));
        assert!(unusable.is_empty());
        assert_eq!(page.extension.edge_store, "https://microsoftedge.microsoft.com/addons/detail/abc");
        assert_eq!(page.extension.chrome_store, "");
        assert_eq!(page.extension.releases, RELEASES);
    }

    #[test]
    fn only_a_plain_https_address_becomes_a_link() {
        for bad in [
            "http://addons.mozilla.org/firefox/addon/x",
            "javascript:alert(1)",
            "https://",
            "https://a.example/\"><script>",
            "https://a.example/a b",
            "https://a.example/<b>",
            "https://a.example/\u{202e}evil",
            "//a.example/x",
            "data:text/html,hi",
        ] {
            let (page, unusable) = page_for(&set(|c| c.firefox_store = bad.into()));
            assert_eq!(page.extension.firefox_store, "", "{bad}");
            assert_eq!(unusable, vec!["firefox_store"], "{bad}");
        }
        let long = format!("https://a.example/{}", "x".repeat(MAX_LINK_LEN));
        assert!(!is_plain_https_link(&long));
        assert!(is_plain_https_link("https://addons.mozilla.org/zh-CN/firefox/addon/bsb-mesh/?utm=1&x=%E4%B8%AD"));
    }

    #[test]
    fn the_file_is_read_again_while_the_node_runs_and_a_broken_one_changes_nothing() {
        let dir = std::env::temp_dir().join(format!("bsb-mesh-clients-{}-{}", std::process::id(), line!()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        // A whole configuration file, of which only one section matters here. The other one is
        // not even a section this program knows.
        std::fs::write(&path, "[node]\nlisten = \"127.0.0.1:1\"\n\n[something_else]\nx = 1\n").unwrap();
        let live = LiveClients::with_interval(&ClientsConfig::default(), Some(path.clone()), Duration::ZERO);
        assert_eq!(live.page().extension.edge_store, "");

        // The listing went live: the operator writes the address in. No restart.
        std::fs::write(
            &path,
            "[node]\nlisten = \"127.0.0.1:1\"\n\n[clients]\nedge_store = \"https://microsoftedge.microsoft.com/addons/detail/abc\"\n",
        )
        .unwrap();
        let page = live.page();
        assert_eq!(page.extension.edge_store, "https://microsoftedge.microsoft.com/addons/detail/abc");
        assert_eq!(page.extension.chrome_store, CHROME_STORE, "what was not set stays the built-in");

        // Saved half-written: the page keeps what it showed.
        std::fs::write(&path, "[clients\nedge_store = ").unwrap();
        assert_eq!(live.page().extension.edge_store, "https://microsoftedge.microsoft.com/addons/detail/abc");

        // The file is gone for a moment (an editor replacing it): the same.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(live.page().extension.edge_store, "https://microsoftedge.microsoft.com/addons/detail/abc");

        // Back, with the page switched off.
        std::fs::write(&path, "[clients]\nshow = false\nfirefox_store = \"https://addons.mozilla.org/firefox/addon/x\"\n").unwrap();
        let page = live.page();
        assert!(!page.show);
        assert_eq!(page.extension.edge_store, "", "the section says nothing of it any more");
        assert_eq!(page.extension.firefox_store, "https://addons.mozilla.org/firefox/addon/x");

        // The section taken out altogether: everything as built in.
        std::fs::write(&path, "[node]\nlisten = \"127.0.0.1:1\"\n").unwrap();
        assert_eq!(live.page(), page_for(&ClientsConfig::default()).0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_a_file_the_data_never_changes() {
        let live = LiveClients::with_interval(
            &set(|c| c.guide = "https://example.org/how".into()),
            None,
            Duration::ZERO,
        );
        assert_eq!(live.page().extension.guide, "https://example.org/how");
        assert_eq!(live.page().extension.guide, "https://example.org/how");
    }
}
