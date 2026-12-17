//! Binary built-in site registry for single-database logical multi-site scoping (`RULES_VERSION = 8`).
//!
//! Supported video sites are compiled directly into the binary so all nodes running the same
//! version agree deterministically on canonical site names, `video_id` shapes, allowed
//! `(category, action_type)` pairs, CID usage, browser `Origin` allowlists, and historical
//! Bilibili genesis `service="YouTube"` alias isolation.

pub const GLOBAL_SCOPE: &str = "global";
pub const DEFAULT_SITE: &str = "Bilibili";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoIdRule {
    /// Bilibili video IDs (`BV*`, `av*`, `ep*`, `ss*`, plus test IDs): 1..=64 ASCII `[A-Za-z0-9_-]`.
    PlainAscii64,
    /// YouTube video IDs: exact 11-character base64url `[A-Za-z0-9_-]`.
    YouTube11,
}

#[derive(Debug, Clone, Copy)]
pub struct SiteSpec {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub uses_cid: bool,
    pub origin_domains: &'static [&'static str],
    pub categories: &'static [&'static str],
    pub action_types: &'static [&'static str],
    pub video_id_rule: VideoIdRule,
}

pub const BILIBILI_CATEGORIES: &[&str] = &[
    "sponsor",
    "selfpromo",
    "exclusive_access",
    "interaction",
    "poi_highlight",
    "intro",
    "outro",
    "preview",
    "filler",
    "padding",
    "jumpscare",
    "music_offtopic",
    "chapter",
    // Mainline BilibiliSponsorBlock full-video AIGC labels
    "aigc_voiceover",
    "aigc_script",
    "aigc_video",
    "aigc_overall",
];

pub const YOUTUBE_CATEGORIES: &[&str] = &[
    "sponsor",
    "selfpromo",
    "exclusive_access",
    "interaction",
    "poi_highlight",
    "intro",
    "outro",
    "preview",
    "hook",
    "filler",
    "music_offtopic",
    "chapter",
];

pub const STANDARD_ACTION_TYPES: &[&str] = &["skip", "mute", "full", "poi", "chapter"];

pub const BUILTIN_SITES: &[SiteSpec] = &[
    SiteSpec {
        name: "Bilibili",
        aliases: &["bilibili"],
        uses_cid: true,
        origin_domains: &["bilibili.com"],
        categories: BILIBILI_CATEGORIES,
        action_types: STANDARD_ACTION_TYPES,
        video_id_rule: VideoIdRule::PlainAscii64,
    },
    SiteSpec {
        name: "YouTube",
        aliases: &["youtube", "yt"],
        uses_cid: false,
        origin_domains: &["youtube.com", "youtu.be", "youtube-nocookie.com"],
        categories: YOUTUBE_CATEGORIES,
        action_types: STANDARD_ACTION_TYPES,
        video_id_rule: VideoIdRule::YouTube11,
    },
];

impl SiteSpec {
    #[inline]
    pub fn is_valid_video_id(&self, video_id: &str) -> bool {
        let valid_chars = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        };
        match self.video_id_rule {
            VideoIdRule::PlainAscii64 => {
                !video_id.is_empty() && video_id.len() <= 64 && valid_chars(video_id)
            }
            VideoIdRule::YouTube11 => video_id.len() == 11 && valid_chars(video_id),
        }
    }

    #[inline]
    pub fn allows_category(&self, category: &str) -> bool {
        self.categories.contains(&category)
    }

    #[inline]
    pub fn allows_action_type(&self, action: &str) -> bool {
        self.action_types.contains(&action)
    }

    pub fn allows_category_action(&self, category: &str, action: &str) -> bool {
        if !self.allows_category(category) || !self.allows_action_type(action) {
            return false;
        }
        match self.name {
            "Bilibili" => match category {
                "sponsor" | "selfpromo" => matches!(action, "skip" | "mute" | "full"),
                "exclusive_access"
                | "aigc_voiceover"
                | "aigc_script"
                | "aigc_video"
                | "aigc_overall" => action == "full",
                "interaction" | "intro" | "outro" | "preview" | "filler" => {
                    matches!(action, "skip" | "mute")
                }
                "music_offtopic" | "padding" => action == "skip",
                "poi_highlight" => action == "poi",
                "jumpscare" => action == "mute",
                "chapter" => action == "chapter",
                _ => false,
            },
            "YouTube" => match category {
                "sponsor" | "selfpromo" => matches!(action, "skip" | "mute" | "full"),
                "exclusive_access" => action == "full",
                "interaction" | "intro" | "outro" | "preview" | "hook" | "filler" => {
                    matches!(action, "skip" | "mute")
                }
                "music_offtopic" => action == "skip",
                "poi_highlight" => action == "poi",
                "chapter" => action == "chapter",
                _ => false,
            },
            _ => false,
        }
    }
}

/// Canonical list of all sites compiled into this binary.
pub fn supported_service_names() -> Vec<String> {
    BUILTIN_SITES.iter().map(|s| s.name.to_string()).collect()
}

/// Whether a 4-digit hash prefix of this site stands for hundreds of segments. (The genesis data
/// has about 290 for each prefix of YouTube and 7 for each of Bilibili.)
pub fn has_wide_prefixes(service: &str) -> bool {
    lookup_site(service).is_some_and(|s| s.name == "YouTube")
}

/// Case-insensitive lookup by canonical name or alias (for HTTP query params, CLI flags, config).
pub fn lookup_site(raw: &str) -> Option<&'static SiteSpec> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    for site in BUILTIN_SITES {
        if site.name.eq_ignore_ascii_case(trimmed)
            || site.aliases.iter().any(|a| a.eq_ignore_ascii_case(trimmed))
        {
            return Some(site);
        }
    }
    None
}

/// Exact canonical name lookup (for signed wire payloads `SignedEvent` and `SignedStatsRollup`
/// so distinct casings can never split consensus scopes).
pub fn lookup_site_exact(raw: &str) -> Option<&'static SiteSpec> {
    BUILTIN_SITES.iter().find(|site| site.name == raw)
}

/// Resolve a federation scope string (`"global"` or a canonical built-in site name).
pub fn is_valid_scope(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case(GLOBAL_SCOPE) {
        return Some(GLOBAL_SCOPE);
    }
    lookup_site(trimmed).map(|s| s.name)
}

/// Determine whether a row from immutable `genesis_lock_categories` belongs to `target_site`.
///
/// Official BilibiliSponsorBlock `lockCategories.csv` historically labels Bilibili locks as
/// `"YouTube"` (inherited from upstream SponsorBlock). Keeping the raw value untouched on disk
/// preserves `genesis_hash` v2 byte-for-byte while isolating those historical locks strictly
/// inside `"Bilibili"` so they never leak into native `"YouTube"`.
pub fn genesis_lock_matches_site(
    raw_lock_service: &str,
    target_site: &str,
    genesis_primary_site: &str,
) -> bool {
    let target = lookup_site(target_site)
        .map(|s| s.name)
        .unwrap_or(target_site);
    let primary = lookup_site(genesis_primary_site)
        .map(|s| s.name)
        .unwrap_or(DEFAULT_SITE);
    let raw = raw_lock_service.trim();
    if primary == DEFAULT_SITE {
        if raw.is_empty()
            || raw.eq_ignore_ascii_case("bilibili")
            || raw.eq_ignore_ascii_case("youtube")
        {
            return target == DEFAULT_SITE;
        }
    }
    let resolved = lookup_site(raw).map(|s| s.name).unwrap_or(primary);
    resolved == target
}

/// Exact domain or subdomain match for browser HTTPS `Origin` CSRF checks.
pub fn host_matches_site_origin(host: &str, site: &SiteSpec) -> bool {
    let h = host.trim().to_ascii_lowercase();
    site.origin_domains.iter().any(|&dom| {
        h == dom
            || (h.len() > dom.len()
                && h.ends_with(dom)
                && h.as_bytes()[h.len() - dom.len() - 1] == b'.')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_and_alias_lookup_works() {
        assert_eq!(supported_service_names(), vec!["Bilibili", "YouTube"]);
        assert_eq!(lookup_site("bilibili").map(|s| s.name), Some("Bilibili"));
        assert_eq!(lookup_site("  YouTube ").map(|s| s.name), Some("YouTube"));
        assert_eq!(lookup_site("yt").map(|s| s.name), Some("YouTube"));
        assert!(lookup_site("Twitch").is_none());

        assert!(lookup_site_exact("Bilibili").is_some());
        assert!(lookup_site_exact("YouTube").is_some());
        assert!(lookup_site_exact("youtube").is_none());
        assert!(lookup_site_exact("bilibili").is_none());

        assert_eq!(is_valid_scope("GLOBAL"), Some("global"));
        assert_eq!(is_valid_scope("youtube"), Some("YouTube"));
        assert_eq!(is_valid_scope("niconico"), None);
    }

    #[test]
    fn video_id_and_category_action_rules_are_site_specific() {
        let bili = lookup_site_exact("Bilibili").unwrap();
        let yt = lookup_site_exact("YouTube").unwrap();

        assert!(bili.uses_cid);
        assert!(!yt.uses_cid);

        // Video IDs
        assert!(bili.is_valid_video_id("BV14741127BN"));
        assert!(bili.is_valid_video_id("BV1"));
        assert!(bili.is_valid_video_id("av170001"));
        assert!(!bili.is_valid_video_id(""));
        assert!(!bili.is_valid_video_id("bad/id"));

        assert!(yt.is_valid_video_id("dQw4w9WgXcQ"));
        assert!(yt.is_valid_video_id("a_b-C123456"));
        assert!(!yt.is_valid_video_id("BV14741127BN")); // 12 chars
        assert!(!yt.is_valid_video_id("short"));

        // Category/action matrices
        assert!(yt.allows_category_action("hook", "skip"));
        assert!(yt.allows_category_action("hook", "mute"));
        assert!(!yt.allows_category_action("hook", "full"));
        assert!(!bili.allows_category_action("hook", "skip"));

        assert!(bili.allows_category_action("aigc_video", "full"));
        assert!(!bili.allows_category_action("aigc_video", "skip"));
        assert!(!yt.allows_category_action("aigc_video", "full"));
        assert!(bili.allows_category_action("padding", "skip"));
        assert!(!yt.allows_category_action("padding", "skip"));
        assert!(bili.allows_category_action("jumpscare", "mute"));
        assert!(!yt.allows_category_action("jumpscare", "mute"));
    }

    #[test]
    fn origin_domain_matching_prevents_suffix_spoofing() {
        let bili = lookup_site_exact("Bilibili").unwrap();
        let yt = lookup_site_exact("YouTube").unwrap();

        assert!(host_matches_site_origin("bilibili.com", bili));
        assert!(host_matches_site_origin("www.bilibili.com", bili));
        assert!(!host_matches_site_origin("evilbilibili.com", bili));

        assert!(host_matches_site_origin("www.youtube.com", yt));
        assert!(host_matches_site_origin("m.youtube.com", yt));
        assert!(host_matches_site_origin("youtu.be", yt));
        assert!(host_matches_site_origin("www.youtube-nocookie.com", yt));
        assert!(!host_matches_site_origin("notyoutube.com", yt));
    }

    #[test]
    fn bilibili_genesis_youtube_lock_alias_never_leaks_to_youtube() {
        assert!(genesis_lock_matches_site("YouTube", "Bilibili", "Bilibili"));
        assert!(genesis_lock_matches_site("Bilibili", "Bilibili", "Bilibili"));
        assert!(genesis_lock_matches_site("", "Bilibili", "Bilibili"));
        assert!(!genesis_lock_matches_site("YouTube", "YouTube", "Bilibili"));
        assert!(!genesis_lock_matches_site("Bilibili", "YouTube", "Bilibili"));
        // If a database explicitly imported YouTube as primary genesis site:
        assert!(genesis_lock_matches_site("YouTube", "YouTube", "YouTube"));
        assert!(!genesis_lock_matches_site("YouTube", "Bilibili", "YouTube"));
    }
}
