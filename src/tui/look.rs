//! What is only asked for when somebody looks at it: the boards, one contributor or node, a search.
//!
//! These are the same questions the web console asks, so both show the same numbers.

use super::theme::{num, text};
use crate::i18n::Locale;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Sort {
    Submissions,
    Skips,
    Saved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Who {
    All,
    Users,
    Nodes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Site {
    All,
    Bilibili,
    YouTube,
}

/// A setting with a few values: its name in the address, its word on the screen, and the next one.
pub trait Choice: Sized + Copy + PartialEq + 'static {
    const ALL: &'static [Self];
    fn code(self) -> &'static str;
    fn word(self, lang: Locale) -> &'static str;

    fn next(self) -> Self {
        let i = Self::ALL.iter().position(|c| *c == self).unwrap_or(0);
        Self::ALL[(i + 1) % Self::ALL.len()]
    }
}

impl Choice for Sort {
    const ALL: &'static [Self] = &[Sort::Submissions, Sort::Skips, Sort::Saved];

    fn code(self) -> &'static str {
        match self {
            Sort::Submissions => "submissions",
            Sort::Skips => "skips",
            Sort::Saved => "saved",
        }
    }

    fn word(self, lang: Locale) -> &'static str {
        match self {
            Sort::Submissions => lang.pick("submitted", "提交"),
            Sort::Skips => lang.pick("skips", "跳过"),
            Sort::Saved => lang.pick("saved", "节省"),
        }
    }
}

impl Choice for Who {
    const ALL: &'static [Self] = &[Who::All, Who::Users, Who::Nodes];

    fn code(self) -> &'static str {
        match self {
            Who::All => "all",
            Who::Users => "users",
            Who::Nodes => "nodes",
        }
    }

    fn word(self, lang: Locale) -> &'static str {
        match self {
            Who::All => lang.pick("all", "全部"),
            Who::Users => lang.pick("users", "用户"),
            Who::Nodes => lang.pick("nodes", "节点"),
        }
    }
}

impl Choice for Site {
    const ALL: &'static [Self] = &[Site::All, Site::Bilibili, Site::YouTube];

    fn code(self) -> &'static str {
        match self {
            Site::All => "all",
            Site::Bilibili => "Bilibili",
            Site::YouTube => "YouTube",
        }
    }

    fn word(self, lang: Locale) -> &'static str {
        match self {
            Site::All => lang.pick("both sites", "全站"),
            Site::Bilibili => lang.pick("Bilibili", "B站"),
            Site::YouTube => "YouTube",
        }
    }
}

pub const PER_PAGE: usize = 20;
/// Days of the node list the web console asks for.
pub const NODE_LIST_DAYS: usize = 14;

#[derive(Debug, Clone, PartialEq)]
pub enum Look {
    Today { site: Site },
    Board { sort: Sort, who: Who, site: Site, page: usize },
    User { id: String, cursor: Option<String> },
    Node { id: String, days: u32, cursor: Option<String> },
    Find(Wanted),
}

impl Look {
    /// The address and its parameters (`None`: a search, which is several questions).
    pub fn question(&self) -> Option<(&'static str, Vec<(&'static str, String)>)> {
        let on = |mut q: Vec<(&'static str, String)>, site: &Site| {
            if *site != Site::All {
                q.push(("service", site.code().into()));
            }
            q
        };
        let after = |mut q: Vec<(&'static str, String)>, cursor: &Option<String>| {
            q.extend(cursor.iter().map(|c| ("cursor", c.clone())));
            q
        };
        let limit = ("limit", PER_PAGE.to_string());
        Some(match self {
            Look::Today { site } => (
                "/api/communityStats",
                on(vec![("limit", crate::db::stats::TODAY_BOARD_MAX.to_string())], site),
            ),
            Look::Board { sort, who, site, page } => (
                "/api/leaderboard",
                on(
                    vec![
                        ("sort", sort.code().into()),
                        ("filter", who.code().into()),
                        ("page", page.to_string()),
                        limit,
                    ],
                    site,
                ),
            ),
            Look::User { id, cursor } => {
                ("/api/contributionStats", after(vec![("publicUserID", id.clone()), limit], cursor))
            }
            Look::Node { id, days, cursor } => (
                "/api/nodeContribution",
                after(vec![("nodePubkey", id.clone()), ("days", days.to_string()), limit], cursor),
            ),
            Look::Find(_) => return None,
        })
    }
}

/// What a search text can mean. Some texts can mean more than one thing.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Wanted {
    /// Part of a name (or of a node's address).
    pub name: Option<String>,
    /// A video, and the site it is on.
    pub video: Option<(String, Site)>,
    /// A key id, the id of a contributor, or the id of a segment.
    pub id: Option<String>,
}

fn is_youtube_id(s: &str) -> bool {
    s.len() == 11 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `BV` and ten letters or digits, anywhere in the text (the two letters in any case).
fn bilibili_id(s: &str) -> Option<String> {
    let b = s.as_bytes();
    (0..b.len().saturating_sub(11)).find_map(|i| {
        let end = i + 12;
        let before = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        let after = b.get(end).is_none_or(|c| !c.is_ascii_alphanumeric());
        let found = b[i..i + 2].eq_ignore_ascii_case(b"BV") && b[i + 2..end].iter().all(u8::is_ascii_alphanumeric);
        (found && before && after).then(|| format!("BV{}", String::from_utf8_lossy(&b[i + 2..end])))
    })
}

fn youtube_id_of_link(s: &str) -> Option<String> {
    let url = url::Url::parse(s).or_else(|_| url::Url::parse(&format!("https://{s}"))).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    let of_path = |skip: usize| url.path_segments()?.nth(skip).map(String::from);
    let id = if host == "youtu.be" {
        of_path(0)
    } else if host == "youtube.com" || host.ends_with(".youtube.com") {
        match of_path(0).as_deref() {
            Some("shorts" | "embed" | "live" | "v") => of_path(1),
            _ => url.query_pairs().find(|(k, _)| k == "v").map(|(_, v)| v.into_owned()),
        }
    } else {
        None
    };
    id.filter(|i| is_youtube_id(i))
}

impl Wanted {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some(bv) = bilibili_id(s) {
            return Some(Wanted { video: Some((bv, Site::Bilibili)), ..Wanted::default() });
        }
        if let Some(id) = youtube_id_of_link(s) {
            return Some(Wanted { video: Some((id, Site::YouTube)), ..Wanted::default() });
        }
        // (Ids of segments from the old database are a little longer than a hash.)
        if (64..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Some(Wanted { id: Some(s.to_string()), ..Wanted::default() });
        }
        Some(Wanted {
            name: Some(s.chars().take(64).collect()),
            // Eleven characters can be a name as well.
            video: is_youtube_id(s).then(|| (s.to_string(), Site::YouTube)),
            id: None,
        })
    }
}

/// Does a line of the node list fit a search text?
pub fn node_fits(row: &Value, wanted: &str) -> bool {
    let wanted = wanted.to_lowercase();
    ["nodeName", "publicUrl", "bio"].iter().any(|f| text(&row[*f]).to_lowercase().contains(&wanted))
        || (wanted.len() >= 4 && text(&row["nodePubkey"]).starts_with(&wanted))
}

/// An answer that says nothing was ever heard of this contributor.
pub fn is_unknown_user(v: &Value) -> bool {
    num(&v["lifetime"]["submissions"]) == 0
        && num(&v["totalListedSubmissions"]) == 0
        && v["isNode"] != true
        && v["hasCustomName"] != true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_are_understood() {
        let video = |s: &str| Wanted::parse(s).and_then(|w| w.video).map(|v| v.0);
        for s in [
            "BV1xx411c7mD",
            " bv1xx411c7mD ",
            "https://www.bilibili.com/video/BV1xx411c7mD/?spm=1&p=2",
            "看看 BV1xx411c7mD。",
        ] {
            assert_eq!(video(s).as_deref(), Some("BV1xx411c7mD"), "{s}");
        }
        for s in [
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=3s",
            "youtu.be/dQw4w9WgXcQ",
            "https://m.youtube.com/shorts/dQw4w9WgXcQ",
            "dQw4w9WgXcQ",
        ] {
            assert_eq!(video(s).as_deref(), Some("dQw4w9WgXcQ"), "{s}");
        }
        // Eleven characters may also be a name; links and longer words are only one thing.
        assert_eq!(Wanted::parse("dQw4w9WgXcQ").unwrap().name.as_deref(), Some("dQw4w9WgXcQ"));
        assert_eq!(Wanted::parse("https://youtu.be/dQw4w9WgXcQ").unwrap().name, None);
        assert_eq!(video("BV1xx411c7mDxx"), None);
        assert_eq!(video("https://example.com/watch?v=dQw4w9WgXcQ"), None);
        let id = "ab".repeat(32);
        assert_eq!(Wanted::parse(&id), Some(Wanted { id: Some(id.clone()), ..Wanted::default() }));
        assert_eq!(Wanted::parse("小林").unwrap().name.as_deref(), Some("小林"));
        assert_eq!(Wanted::parse("  "), None);
    }

    #[test]
    fn the_questions_are_those_of_the_web_console() {
        let q = |l: Look| {
            let (path, q) = l.question().unwrap();
            let q: Vec<String> = q.iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!("{path}?{}", q.join("&"))
        };
        assert_eq!(
            q(Look::Board { sort: Sort::Saved, who: Who::Users, site: Site::YouTube, page: 3 }),
            "/api/leaderboard?sort=saved&filter=users&page=3&limit=20&service=YouTube"
        );
        assert_eq!(q(Look::Today { site: Site::All }), "/api/communityStats?limit=20");
        assert_eq!(
            q(Look::Node { id: "x".into(), days: 90, cursor: Some("c".into()) }),
            "/api/nodeContribution?nodePubkey=x&days=90&limit=20&cursor=c"
        );
        assert_eq!(q(Look::User { id: "u".into(), cursor: None }), "/api/contributionStats?publicUserID=u&limit=20");
    }
}
