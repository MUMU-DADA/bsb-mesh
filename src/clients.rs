//! What this node's web console tells visitors about the clients of the network: where to get
//! the browser extension, and the same as a userscript. Page `/install`, data `GET /api/clients`.
//!
//! The addresses are fixed in the program: the extension is listed in three stores, and a
//! listing keeps its address. (Up to v0.2.1 they could be set under `[clients]`, and the node
//! read that section again while it ran, because two of the listings were still in review.)
//! What is left to a node's operator is whether the page is there at all: `[clients] show`.
//!
//! Nothing here belongs to the rules of the network or to its records.

use serde::Serialize;

/// The extension's listing in the Chrome Web Store,
pub const CHROME_STORE: &str =
    "https://chromewebstore.google.com/detail/jaampimpapgpnjllkpgkhiijljjecimd";
/// among Microsoft Edge Add-ons,
pub const EDGE_STORE: &str =
    "https://microsoftedge.microsoft.com/addons/detail/gfeiafbediognkedginhpicgibbkaegf";
/// and among the add-ons for Firefox.
pub const FIREFOX_STORE: &str = "https://addons.mozilla.org/firefox/addon/bsb-mesh/";
/// The newest packages, for installing by hand.
pub const RELEASES: &str = "https://github.com/MUMU-DADA/bsb-mesh-extension/releases/latest";
/// Step by step, with pictures, how such a package is installed.
pub const GUIDE: &str = "https://mumu-dada.github.io/bsb-mesh-extension/";
/// For Safari, which has no listing: the extension as one script for a script manager, and how it
/// is installed.
pub const USERSCRIPT: &str = "https://mumu-dada.github.io/bsb-mesh-extension/#script";

/// What `GET /api/clients` answers, and what the page is drawn from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientsPage {
    /// `false`: this node has no such page, and no way to it in the console.
    pub show: bool,
    pub extension: ExtensionLinks,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionLinks {
    pub chrome_store: &'static str,
    pub edge_store: &'static str,
    pub firefox_store: &'static str,
    pub releases: &'static str,
    pub guide: &'static str,
    pub userscript: &'static str,
}

/// The page's data: the same on every node, but for `show`.
pub fn page(show: bool) -> ClientsPage {
    ClientsPage {
        show,
        extension: ExtensionLinks {
            chrome_store: CHROME_STORE,
            edge_store: EDGE_STORE,
            firefox_store: FIREFOX_STORE,
            releases: RELEASES,
            guide: GUIDE,
            userscript: USERSCRIPT,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The page puts these into links, and takes only a plain `https://` address for one
    /// (`httpsLink` in `src/api/dashboard.html`): no blank, quote or bracket.
    fn is_plain_https_link(s: &str) -> bool {
        s.len() > "https://".len()
            && s.len() <= 300
            && s.starts_with("https://")
            && s.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\'' | '<' | '>' | '\\' | '`'))
    }

    #[test]
    fn every_address_is_there_and_is_a_plain_https_link() {
        let p = page(true);
        let x = &p.extension;
        for address in [x.chrome_store, x.edge_store, x.firefox_store, x.releases, x.guide, x.userscript] {
            assert!(is_plain_https_link(address), "{address}");
        }
        assert!(x.chrome_store.contains("chromewebstore.google.com/"));
        assert!(x.edge_store.contains("microsoftedge.microsoft.com/addons/"));
        assert!(x.firefox_store.contains("addons.mozilla.org/"));
        assert!(x.userscript.starts_with(x.guide));
        assert!(!is_plain_https_link("http://addons.mozilla.org/firefox/addon/x"));
        assert!(!is_plain_https_link("https://a.example/\"><script>"));
    }

    #[test]
    fn the_switch_is_all_that_differs_between_nodes() {
        assert!(page(true).show);
        assert!(!page(false).show);
        assert_eq!(page(true).extension, page(false).extension);
        let json = serde_json::to_value(page(true)).unwrap();
        assert_eq!(json["extension"]["edgeStore"], EDGE_STORE);
        assert_eq!(json["extension"]["firefoxStore"], FIREFOX_STORE);
        assert_eq!(json["extension"]["userscript"], USERSCRIPT);
    }
}
