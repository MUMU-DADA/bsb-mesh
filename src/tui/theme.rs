//! Colours, frames and text helpers shared by all pages.
//!
//! Only colours of the fixed 256-colour table are used: over SSH a terminal rarely says that it can
//! do more, and these look the same everywhere. Plain text keeps the terminal's own colour, so the
//! pages are readable on a light background too.

use crate::i18n::Locale;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType};
use serde_json::Value;

pub const ACCENT: Color = Color::Indexed(38);
pub const SOFT: Color = Color::Indexed(245);
pub const FRAME: Color = Color::Indexed(240);
/// The three colours that say how something is. They never stand alone: words say it as well.
pub const GOOD: Color = Color::Indexed(78);
pub const WARN: Color = Color::Indexed(214);
pub const BAD: Color = Color::Indexed(203);
/// One hue from the foot of the curve to its crest.
pub const RAMP: [Color; 5] = [
    Color::Indexed(25),
    Color::Indexed(32),
    Color::Indexed(38),
    Color::Indexed(45),
    Color::Indexed(51),
];

pub fn bold() -> Style {
    Style::default().add_modifier(Modifier::BOLD)
}

pub fn soft() -> Style {
    Style::default().fg(SOFT)
}

/// The style of the line the cursor is on.
pub fn chosen() -> Style {
    Style::default().fg(Color::Indexed(16)).bg(Color::Indexed(45)).add_modifier(Modifier::BOLD)
}

/// For titles in a frame (they would take the colour of the frame otherwise).
pub fn title_style() -> Style {
    bold().fg(Color::Reset)
}

/// A frame with round corners and its title.
pub fn panel(title: impl Into<String>) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(FRAME))
        .title_top(Line::from(Span::styled(format!(" {} ", title.into()), title_style())))
}

/// Columns a text takes (Chinese characters take two).
pub fn width(s: &str) -> usize {
    Span::raw(s).width()
}

/// At most `max` columns of a text; a cut is shown with `…`.
pub fn fit(s: &str, max: usize) -> String {
    if width(s) <= max {
        return s.to_string();
    }
    let mut out = String::new();
    let mut used = 1;
    for c in s.chars() {
        used += width(c.encode_utf8(&mut [0; 4]));
        if used > max {
            break;
        }
        out.push(c);
    }
    if max > 0 {
        out.push('…');
    }
    out
}

/// Exactly `n` columns: cut or filled up on the right.
pub fn pad(s: &str, n: usize) -> String {
    let t = fit(s, n);
    let gap = n.saturating_sub(width(&t));
    format!("{t}{}", " ".repeat(gap))
}

/// May a line be broken before and after this character?
fn stands_alone(c: char) -> bool {
    matches!(c, '\u{2e80}'..='\u{9fff}' | '\u{ac00}'..='\u{d7af}' | '\u{f900}'..='\u{faff}' | '\u{20000}'..='\u{3ffff}')
}

fn never_first(c: char) -> bool {
    "。，、；：？！）」』》】…%,.;:?!)".contains(c)
}

/// Break a line into lines of at most `columns`; all but the first are indented by `hang`.
///
/// Chinese has no spaces to break at: it may be broken between any two characters, except before
/// a punctuation mark. (The wrapping that comes with the widgets only knows spaces.)
pub fn flow(line: Line<'static>, columns: usize, hang: usize) -> Vec<Line<'static>> {
    if line.width() <= columns || columns < hang + 4 {
        return vec![line];
    }
    // Pieces that stay together: a word, or one Chinese character with the marks after it.
    let mut pieces: Vec<Vec<(char, Style)>> = Vec::new();
    for span in &line.spans {
        let style = line.style.patch(span.style);
        for c in span.content.chars() {
            let joins = pieces.last().and_then(|p| p.last()).is_some_and(|(last, _)| {
                let words = !stands_alone(c) && !stands_alone(*last);
                if *last == ' ' || c == ' ' { c == *last } else { words || never_first(c) }
            });
            match pieces.last_mut() {
                Some(p) if joins => p.push((c, style)),
                _ => pieces.push(vec![(c, style)]),
            }
        }
    }
    let size_of = |p: &[(char, Style)]| -> usize {
        p.iter().map(|(c, _)| width(c.encode_utf8(&mut [0; 4]))).sum()
    };
    let mut rows: Vec<Vec<(char, Style)>> = vec![Vec::new()];
    let mut used = 0;
    for piece in pieces {
        let blank = piece.iter().all(|(c, _)| *c == ' ');
        let size = size_of(&piece);
        // (A word longer than a whole line is broken anyway, so it may as well begin here.)
        if used + size > columns && used > 0 && size + hang <= columns {
            rows.push(vec![(' ', Style::default()); hang]);
            used = hang;
            if blank {
                continue;
            }
        }
        for (c, style) in piece {
            let w = width(c.encode_utf8(&mut [0; 4]));
            // A single word can be longer than a line.
            if used + w > columns {
                rows.push(vec![(' ', Style::default()); hang]);
                used = hang;
            }
            if let Some(row) = rows.last_mut() {
                row.push((c, style));
            }
            used += w;
        }
    }
    rows.into_iter()
        .map(|row| {
            let mut spans: Vec<Span> = Vec::new();
            for (c, style) in row {
                match spans.last_mut() {
                    Some(s) if s.style == style => s.content.to_mut().push(c),
                    _ => spans.push(Span::styled(c.to_string(), style)),
                }
            }
            Line::from(spans)
        })
        .collect()
}

/// `flow` for several lines.
pub fn flow_all(lines: Vec<Line<'static>>, columns: u16, hang: usize) -> Vec<Line<'static>> {
    lines.into_iter().flat_map(|l| flow(l, columns as usize, hang)).collect()
}

/// Text that came from the network or from visitors, made safe to print: no control characters
/// (a terminal would obey them) and none that turn the writing direction around.
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
        })
        .collect::<String>()
        .trim()
        .to_string()
}

/// A text field of a JSON answer, cleaned; empty if it is missing.
pub fn text(v: &Value) -> String {
    clean(v.as_str().unwrap_or(""))
}

pub fn num(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

/// `name: value`, with the name in the quiet colour and at a fixed width.
pub fn field(name: &str, name_width: usize, value: impl Into<Span<'static>>) -> Line<'static> {
    Line::from(vec![Span::styled(format!(" {} ", pad(name, name_width)), soft()), value.into()])
}

pub fn colored(s: impl Into<String>, c: Color) -> Span<'static> {
    Span::styled(s.into(), Style::default().fg(c))
}

pub fn short_key(s: &str) -> String {
    match (s.get(..8), s.len() > 18) {
        (Some(head), true) => format!("{head}…{}", s.get(s.len() - 6..).unwrap_or("")),
        _ if s.is_empty() => "—".into(),
        _ => s.to_string(),
    }
}

/// A length of time in words, with the two largest units.
pub fn span_words(secs: u64, lang: Locale) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    match lang {
        Locale::En => match (d, h, m) {
            (0, 0, 0) => format!("{secs}s"),
            (0, 0, m) => format!("{m}m"),
            (0, h, 0) => format!("{h}h"),
            (0, h, m) => format!("{h}h {m}m"),
            (d, 0, _) => format!("{d}d"),
            (d, h, _) => format!("{d}d {h}h"),
        },
        Locale::ZhCn => match (d, h, m) {
            (0, 0, 0) => format!("{secs} 秒"),
            (0, 0, m) => format!("{m} 分钟"),
            (0, h, 0) => format!("{h} 小时"),
            (0, h, m) => format!("{h} 小时 {m} 分"),
            (d, 0, _) => format!("{d} 天"),
            (d, h, _) => format!("{d} 天 {h} 小时"),
        },
    }
}

/// How long ago, in words.
pub fn ago(ms: u64, now_ms: u64, lang: Locale) -> String {
    if ms == 0 {
        return lang.pick("never", "从未").into();
    }
    let t = span_words(now_ms.saturating_sub(ms) / 1000, lang);
    match lang {
        Locale::En => format!("{t} ago"),
        Locale::ZhCn => format!("{t}前"),
    }
}

fn one_digit(v: f64) -> String {
    let r = (v * 10.0).round() / 10.0;
    if r.fract() == 0.0 { thousands(r as u64) } else { format!("{}.{}", thousands(r as u64), (r.fract() * 10.0).round() as u64) }
}

/// An amount of time in one unit, written as on the web console.
pub fn time_saved(ms: u64, lang: Locale) -> String {
    let s = ms as f64 / 1000.0;
    let (m, h, d) = (s / 60.0, s / 3600.0, s / 86_400.0);
    let years = d / 365.25;
    let few = |v: f64| if v < 100.0 { one_digit(v) } else { thousands(v.round() as u64) };
    let (n, one, many, zh) = if s < 60.0 {
        (format!("{s:.0}"), "sec", "sec", "秒")
    } else if m < 60.0 {
        (one_digit(m), "min", "min", "分钟")
    } else if h < 48.0 {
        (one_digit(h), "hr", "hrs", "小时")
    } else if d < 730.0 {
        (few(d), "day", "days", "天")
    } else {
        (few(years), "yr", "yrs", "年")
    };
    format!("{n} {}", lang.pick(if n == "1" { one } else { many }, zh))
}

/// How long ago, in one unit, written as on the web console.
pub fn since(ms: u64, now_ms: u64, lang: Locale) -> String {
    if ms == 0 {
        return "—".into();
    }
    let s = now_ms.saturating_sub(ms) / 1000;
    let (n, en, zh) = match s {
        0..=59 => return lang.pick("just now", "刚刚").into(),
        60..=3599 => (s / 60, "m", "分钟"),
        3600..=172_799 => (s / 3600, "h", "小时"),
        _ => (s / 86_400, "d", "天"),
    };
    match lang {
        Locale::En => format!("{n}{en} ago"),
        Locale::ZhCn => format!("{n} {zh}前"),
    }
}

pub fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A time in a video.
pub fn video_time(secs: f64) -> String {
    let s = secs.max(0.0) as u64;
    match s / 3600 {
        0 => format!("{}:{:02}", s / 60, s % 60),
        h => format!("{h}:{:02}:{:02}", s / 60 % 60, s % 60),
    }
}

/// From when to when a segment lasts; markers have one moment, labels are for the whole video.
pub fn video_range(category: &str, start: f64, end: f64, lang: Locale) -> String {
    match category {
        "poi_highlight" => video_time(start),
        _ if end <= start => lang.pick("whole video", "整个视频").into(),
        _ => format!("{} → {}", video_time(start), video_time(end)),
    }
}

/// Exactly `n` columns, filled up on the left.
pub fn pad_left(s: &str, n: usize) -> String {
    let t = fit(s, n);
    format!("{}{t}", " ".repeat(n.saturating_sub(width(&t))))
}

/// A size with at most three digits.
pub fn size(b: u64) -> String {
    let mut v = b as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        if v < 1000.0 {
            return if v < 10.0 && unit != "B" { format!("{v:.1} {unit}") } else { format!("{v:.0} {unit}") };
        }
        v /= 1024.0;
    }
    format!("{v:.1} TB")
}

pub fn now_ms() -> u64 {
    crate::protocol::now_unix_ms()
}

/// Seconds east of UTC on this machine at `ms` (the `TZ` variable is respected).
fn zone_offset(ms: u64) -> i64 {
    #[cfg(unix)]
    {
        // (The type of the seconds is left to the compiler: it has a deprecated name on musl.)
        let t = (ms / 1000) as _;
        // SAFETY: both pointers are to live locals of the right type; `localtime_r` keeps neither,
        // and the struct is only read when it reports success.
        #[allow(unsafe_code)]
        unsafe {
            let mut tm: libc::tm = std::mem::zeroed();
            if !libc::localtime_r(&t, &mut tm).is_null() {
                return tm.tm_gmtoff as i64;
            }
        }
    }
    let _ = ms;
    0
}

/// The time of day on this machine, `HH:MM:SS`.
pub fn clock(ms: u64) -> String {
    let s = (ms as i64 / 1000 + zone_offset(ms)).rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// A window in the middle, at most as large as asked.
pub fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let (w, h) = (w.min(area.width), h.min(area.height));
    Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_are_cut_and_filled_by_columns_not_by_characters() {
        assert_eq!(fit("节点名称", 8), "节点名称");
        assert_eq!(fit("节点名称", 7), "节点名…");
        assert_eq!(fit("节点名称", 6), "节点…");
        assert_eq!(fit("abc", 0), "");
        for n in 0..12 {
            assert_eq!(width(&pad("节点 ab 名称", n)), n, "{n}");
        }
    }

    #[test]
    fn lines_break_between_chinese_characters_and_at_spaces() {
        let rows = |s: &str, columns, hang| -> Vec<String> {
            flow(Line::from(s.to_string()), columns, hang).iter().map(|l| l.to_string()).collect()
        };
        assert_eq!(rows("最近 4 次都没联系上。会重试", 10, 0), ["最近 4 次", "都没联系", "上。会重试"]);
        assert_eq!(rows("one two three", 8, 2), ["one two ", "  three"]);
        assert_eq!(rows("abcdefghijkl", 6, 1), ["abcdef", " ghijk", " l"]);
        assert_eq!(rows("> …abcdefgh", 6, 0), ["> …abc", "defgh"]);
        // Nothing but blanks is ever lost.
        let text = "› …ab，c 你好。 x  (一二) 三,four五 ";
        for columns in 4..30 {
            assert_eq!(rows(text, columns, 0).concat().replace(' ', ""), text.replace(' ', ""), "{columns}");
        }
        for columns in 6..40 {
            for l in flow(field("身份", 8, "锚点节点，一直在 Debian 13 上运行。"), columns, 2) {
                assert!(l.width() <= columns, "{columns}: {l}");
            }
        }
    }

    #[test]
    fn foreign_text_cannot_command_the_terminal() {
        assert_eq!(clean("a\u{1b}[2Jb\u{202e}c\nd\u{9b}31m"), "a[2Jbc d31m");
    }

    #[test]
    fn amounts_are_written_as_on_the_web_console() {
        let zh = |ms| time_saved(ms, Locale::ZhCn);
        assert_eq!([0, 59_000, 90_000, 5_400_000].map(zh), ["0 秒", "59 秒", "1.5 分钟", "1.5 小时"]);
        assert_eq!([172_800_000, 8_640_000_000, 94_672_800_000].map(zh), ["2 天", "100 天", "3 年"]);
        assert_eq!([3_600_000, 86_400_000 * 3].map(|ms| time_saved(ms, Locale::En)), ["1 hr", "3 days"]);
        assert_eq!([0, 999, 1000, 23_189_382].map(thousands), ["0", "999", "1,000", "23,189,382"]);
        assert_eq!([0.0, 12.4, 45.9, 600.0, 3725.0].map(video_time), ["0:00", "0:12", "0:45", "10:00", "1:02:05"]);
        assert_eq!(pad_left("节点", 6), "  节点");
        assert_eq!(since(1000, 7_201_000, Locale::ZhCn), "2 小时前");
    }

    #[test]
    fn sizes_and_times_read_well() {
        assert_eq!(size(0), "0 B");
        assert_eq!(size(75 * 1024 * 1024), "75 MB");
        assert_eq!(size(1536 * 1024 * 1024), "1.5 GB");
        assert_eq!(span_words(4 * 3600 + 3 * 86_400, Locale::ZhCn), "3 天 4 小时");
        assert_eq!(span_words(7 * 86_400, Locale::ZhCn), "7 天");
        assert_eq!(clock(0).len(), 8);
    }
}
