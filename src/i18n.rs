//! Internationalization (`i18n`) locale detection, persistence, and lookup helpers.
//!
//! Built-in locales: English (`en`, default/fallback) and Simplified Chinese (`zh-CN`).
//! Designed on an extensible `Locale` enum so additional languages (e.g. `zh-TW`, `ja`)
//! can be added without changing CLI flags, environment variables, or callers.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};

/// Supported UI / CLI languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Locale {
    #[default]
    En,
    #[serde(rename = "zh-CN")]
    ZhCn,
}

impl Locale {
    /// Ordered list of all compiled-in locales (used for live cycling in the TUI).
    pub const ALL: &'static [Locale] = &[Locale::En, Locale::ZhCn];

    /// Canonical BCP-47 language tag.
    pub fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::ZhCn => "zh-CN",
        }
    }

    /// Native human-readable language name.
    pub fn display_name(self) -> &'static str {
        match self {
            Locale::En => "English",
            Locale::ZhCn => "简体中文",
        }
    }

    /// Compact TUI header badge showing the hotkey to toggle to the next language.
    pub fn toggle_badge(self) -> &'static str {
        match self {
            Locale::En => "[L] 中文",
            Locale::ZhCn => "[L] EN",
        }
    }

    /// Cycle to the next supported locale.
    pub fn next(self) -> Self {
        let idx = Self::ALL
            .iter()
            .position(|&loc| loc == self)
            .unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    /// Compile-time checked localized string selector.
    #[inline]
    pub fn pick<'a>(self, en: &'a str, zh_cn: &'a str) -> &'a str {
        match self {
            Locale::En => en,
            Locale::ZhCn => zh_cn,
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            Locale::En => 0,
            Locale::ZhCn => 1,
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => Locale::ZhCn,
            _ => Locale::En,
        }
    }

    /// Parse a BCP-47 / POSIX locale tag (e.g. `en`, `en_US.UTF-8`, `C.UTF-8`, `zh`, `zh-CN`, `zh_CN.UTF-8`).
    pub fn parse_tag(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        // Strip POSIX encoding (`.UTF-8`) and modifier (`@euro`) suffixes.
        let base = trimmed
            .split(['.', '@'])
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
            .replace('_', "-");
        if base.is_empty() {
            return None;
        }
        match base.as_str() {
            "en" | "c" | "posix" | "english" => Some(Locale::En),
            "zh" | "cn" | "chs" | "chinese" => Some(Locale::ZhCn),
            s if s.starts_with("en-") => Some(Locale::En),
            s if s.starts_with("zh-") => Some(Locale::ZhCn),
            _ => None,
        }
    }
}

static ACTIVE_LOCALE: AtomicU8 = AtomicU8::new(0);

/// Set the process-wide active locale used by CLI / preflight / default TUI helpers.
pub fn set_active_locale(loc: Locale) {
    ACTIVE_LOCALE.store(loc.to_u8(), Ordering::Relaxed);
}

/// Read the process-wide active locale (defaults to `Locale::En`).
#[inline]
pub fn active_locale() -> Locale {
    Locale::from_u8(ACTIVE_LOCALE.load(Ordering::Relaxed))
}

/// Convenience selector using the process-wide active locale.
#[inline]
pub fn t<'a>(en: &'a str, zh_cn: &'a str) -> &'a str {
    active_locale().pick(en, zh_cn)
}

/// Pure POSIX-compatible locale resolution from environment values:
/// `BSB_LANG` > `LC_ALL` > `LC_MESSAGES` > `LANG` > fallback `Locale::En`.
///
/// Follows POSIX semantics: the first non-empty variable wins (so `LC_ALL=C.UTF-8`
/// overrides `LANG=zh_CN.UTF-8`, and unrecognized languages safely fall back to `Locale::En`).
pub fn detect_locale_from_vars(
    bsb_lang: Option<&str>,
    lc_all: Option<&str>,
    lc_messages: Option<&str>,
    lang: Option<&str>,
) -> Locale {
    for candidate in [bsb_lang, lc_all, lc_messages, lang] {
        if let Some(raw) = candidate {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Locale::parse_tag(trimmed).unwrap_or(Locale::En);
            }
        }
    }
    Locale::En
}

/// Detect locale from process environment variables (`BSB_LANG`, `LC_ALL`, `LC_MESSAGES`, `LANG`).
pub fn detect_env_locale() -> Locale {
    let bsb = std::env::var("BSB_LANG").ok();
    let lc_all = std::env::var("LC_ALL").ok();
    let lc_msg = std::env::var("LC_MESSAGES").ok();
    let lang = std::env::var("LANG").ok();
    detect_locale_from_vars(
        bsb.as_deref(),
        lc_all.as_deref(),
        lc_msg.as_deref(),
        lang.as_deref(),
    )
}

/// Pre-scan argv for `--lang <TAG>` or `--lang=<TAG>` before `clap` builds `--help`,
/// so `bsb-mesh --lang zh-CN --help` and `bsb-mesh --lang zh-CN council --help` localize help output.
pub fn prescan_cli_lang_arg<I, S>(args: I) -> Result<Option<Locale>>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut iter = args.into_iter().skip(1);
    let mut found: Option<Locale> = None;

    while let Some(arg_os) = iter.next() {
        let arg = arg_os.into();
        let Some(s) = arg.to_str() else {
            continue;
        };
        if s == "--" {
            break;
        }
        if let Some(val) = s.strip_prefix("--lang=") {
            let Some(loc) = Locale::parse_tag(val) else {
                bail!("unsupported --lang value '{val}' (supported: en, zh-CN)");
            };
            found = Some(loc);
        } else if s == "--lang" {
            let Some(next_os) = iter.next() else {
                bail!("missing value for --lang (supported: en, zh-CN)");
            };
            let next_str = next_os.into();
            let val = next_str.to_string_lossy();
            let Some(loc) = Locale::parse_tag(&val) else {
                bail!("unsupported --lang value '{val}' (supported: en, zh-CN)");
            };
            found = Some(loc);
        }
    }
    Ok(found)
}

/// User-level preference file path for remembering interactive TUI language toggles
/// (`$XDG_CONFIG_HOME/bsb-mesh/lang` or `$HOME/.config/bsb-mesh/lang`).
pub fn user_lang_pref_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("bsb-mesh").join("lang"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Some(
                PathBuf::from(trimmed)
                    .join(".config")
                    .join("bsb-mesh")
                    .join("lang"),
            );
        }
    }
    None
}

/// Read saved interactive TUI locale preference if present and valid.
pub fn load_tui_locale_pref() -> Option<Locale> {
    let path = user_lang_pref_path()?;
    let raw = std::fs::read_to_string(path).ok()?;
    Locale::parse_tag(&raw)
}

/// Best-effort persist interactive TUI locale preference (errors ignored on read-only environments).
pub fn save_tui_locale_pref(loc: Locale) {
    let Some(path) = user_lang_pref_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, format!("{}\n", loc.code()));
}

/// Resolve initial TUI locale:
/// 1) explicit `--lang` CLI flag
/// 2) explicit `BSB_LANG` environment variable
/// 3) saved user TUI preference (`~/.config/bsb-mesh/lang`)
/// 4) standard POSIX environment (`LC_ALL` > `LC_MESSAGES` > `LANG`)
/// 5) fallback `Locale::En`
pub fn detect_tui_locale(cli_lang: Option<Locale>) -> Locale {
    if let Some(loc) = cli_lang {
        return loc;
    }
    if let Ok(bsb) = std::env::var("BSB_LANG") {
        let trimmed = bsb.trim();
        if !trimmed.is_empty() {
            return Locale::parse_tag(trimmed).unwrap_or(Locale::En);
        }
    }
    if let Some(saved) = load_tui_locale_pref() {
        return saved;
    }
    detect_env_locale()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tag_accepts_bcp47_posix_and_aliases() {
        assert_eq!(Locale::parse_tag("en"), Some(Locale::En));
        assert_eq!(Locale::parse_tag("en-US"), Some(Locale::En));
        assert_eq!(Locale::parse_tag("en_GB.UTF-8"), Some(Locale::En));
        assert_eq!(Locale::parse_tag("C.UTF-8"), Some(Locale::En));
        assert_eq!(Locale::parse_tag("POSIX"), Some(Locale::En));
        assert_eq!(Locale::parse_tag("zh"), Some(Locale::ZhCn));
        assert_eq!(Locale::parse_tag("zh-CN"), Some(Locale::ZhCn));
        assert_eq!(Locale::parse_tag("zh_CN.UTF-8"), Some(Locale::ZhCn));
        assert_eq!(Locale::parse_tag("zh-Hans"), Some(Locale::ZhCn));
        assert_eq!(Locale::parse_tag("zh_SG.utf8@euro"), Some(Locale::ZhCn));
        assert_eq!(Locale::parse_tag("cn"), Some(Locale::ZhCn));
        assert_eq!(Locale::parse_tag(""), None);
        assert_eq!(Locale::parse_tag("klingon"), None);
    }

    #[test]
    fn detect_locale_follows_posix_precedence_and_en_fallback() {
        assert_eq!(detect_locale_from_vars(None, None, None, None), Locale::En);
        assert_eq!(
            detect_locale_from_vars(None, None, None, Some("zh_CN.UTF-8")),
            Locale::ZhCn
        );
        // LC_ALL=C.UTF-8 overrides LANG=zh_CN.UTF-8 per POSIX semantics.
        assert_eq!(
            detect_locale_from_vars(None, Some("C.UTF-8"), None, Some("zh_CN.UTF-8")),
            Locale::En
        );
        // BSB_LANG overrides LC_ALL.
        assert_eq!(
            detect_locale_from_vars(Some("zh-CN"), Some("C.UTF-8"), None, Some("en_US.UTF-8")),
            Locale::ZhCn
        );
        // Unknown locale cleanly falls back to En.
        assert_eq!(
            detect_locale_from_vars(None, None, None, Some("fr_FR.UTF-8")),
            Locale::En
        );
    }

    #[test]
    fn prescan_cli_lang_handles_split_equals_terminator_and_invalid() {
        assert_eq!(
            prescan_cli_lang_arg(["bsb-mesh", "--lang", "zh-CN", "--help"]).unwrap(),
            Some(Locale::ZhCn)
        );
        assert_eq!(
            prescan_cli_lang_arg(["bsb-mesh", "preflight", "--lang=en"]).unwrap(),
            Some(Locale::En)
        );
        // Stop scanning after `--`.
        assert_eq!(
            prescan_cli_lang_arg(["bsb-mesh", "--", "--lang", "zh-CN"]).unwrap(),
            None
        );
        // Invalid tag errors clearly.
        let err = prescan_cli_lang_arg(["bsb-mesh", "--lang", "klingon"]).unwrap_err();
        assert!(err.to_string().contains("unsupported --lang"));
    }

    #[test]
    fn locale_next_cycles_through_all_locales() {
        assert_eq!(Locale::En.next(), Locale::ZhCn);
        assert_eq!(Locale::ZhCn.next(), Locale::En);
        assert_eq!(Locale::En.pick("hello", "你好"), "hello");
        assert_eq!(Locale::ZhCn.pick("hello", "你好"), "你好");
    }
}
