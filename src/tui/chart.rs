//! The curve made of braille dots, and bars.

use super::theme::{BAD, FRAME, RAMP, WARN};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::Span;

/// One column of dots: the requests of a stretch of time.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Dot {
    /// Requests per second.
    pub value: f32,
    /// Requests refused because the visitor asked too often.
    pub limited: u32,
    /// Answers with a 5xx status that may still turn out to be harmless (see `History`).
    pub suspicious: u32,
    /// Requests that went wrong in the node.
    pub failed: u32,
}

/// Dots of one character, from the bottom up, for its left and its right column.
const COLUMNS: [[u32; 4]; 2] = [[0x40, 0x04, 0x02, 0x01], [0x80, 0x20, 0x10, 0x08]];

fn color_at(row: u16, height: u16, failed: bool, limited: bool) -> Color {
    if failed {
        BAD
    } else if limited {
        WARN
    } else {
        let last = RAMP.len() - 1;
        RAMP[if height < 2 { last } else { row as usize * last / (height as usize - 1) }]
    }
}

/// Draw the filled curve with its newest dot at the right edge. `None` is a time without any
/// measurement and stays empty; a measured zero shows as the lowest dot.
pub fn curve(buf: &mut Buffer, area: Rect, dots: &[Option<Dot>], top: f32) {
    let columns = area.width as usize * 2;
    let levels = area.height as usize * 4;
    let dots = &dots[dots.len().saturating_sub(columns)..];
    let empty = columns - dots.len();
    let at = |i: usize| i.checked_sub(empty).and_then(|i| dots[i]);
    let height_of = |d: Dot| ((d.value / top.max(0.001) * levels as f32).round() as usize).clamp(1, levels);
    for x in 0..area.width {
        let pair = [at(x as usize * 2), at(x as usize * 2 + 1)];
        let failed = pair.iter().flatten().any(|d| d.failed > 0);
        let limited = pair.iter().flatten().any(|d| d.limited > 0);
        for row in 0..area.height {
            let mut bits = 0;
            for (side, dot) in pair.iter().enumerate() {
                let filled = dot.map_or(0, height_of).saturating_sub(row as usize * 4).min(4);
                bits |= COLUMNS[side][..filled].iter().sum::<u32>();
            }
            if bits == 0 {
                break;
            }
            if let (Some(c), Some(cell)) = (
                char::from_u32(0x2800 + bits),
                buf.cell_mut((area.x + x, area.y + area.height - 1 - row)),
            ) {
                cell.set_char(c).set_style(Style::default().fg(color_at(row, area.height, failed, limited)));
            }
        }
    }
}

/// The end of the scale for a largest value: a round number a little above it.
pub fn scale_top(max: f32) -> f32 {
    let wanted = (max * 1.05).max(1.0);
    let power = 10f32.powf(wanted.log10().floor());
    [1.0, 1.5, 2.0, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0]
        .into_iter()
        .map(|step| step * power)
        .find(|top| *top >= wanted)
        .unwrap_or(10.0 * power)
}

/// The mean of every dot and its two neighbours: single seconds of a quiet node jump up and down
/// so much that the course would be lost. What is counted (trouble) stays where it was.
pub fn smooth(dots: &[Option<Dot>]) -> Vec<Option<Dot>> {
    (0..dots.len())
        .map(|i| {
            let near = &dots[i.saturating_sub(1)..(i + 2).min(dots.len())];
            let sum: f32 = near.iter().flatten().map(|d| d.value).sum();
            let n = near.iter().flatten().count().max(1);
            dots[i].map(|d| Dot { value: sum / n as f32, ..d })
        })
        .collect()
}

/// A thin bar of `width` columns, filled to `share` (0 to 1) in halves of a column.
pub fn bar(width: usize, share: f64, color: Color) -> Vec<Span<'static>> {
    let share = if share.is_finite() { share.clamp(0.0, 1.0) } else { 0.0 };
    let mut halves = (share * width as f64 * 2.0).round() as usize;
    if share > 0.0 {
        // (Something is never drawn as nothing.)
        halves = halves.max(1).min(width * 2);
    }
    let end = if halves % 2 == 1 { "╸" } else { "" };
    vec![
        Span::styled(format!("{}{end}", "━".repeat(halves / 2)), Style::default().fg(color)),
        Span::styled("─".repeat(width - halves.div_ceil(2)), Style::default().fg(FRAME)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dot(value: f32) -> Option<Dot> {
        Some(Dot { value, ..Dot::default() })
    }

    fn drawn(w: u16, h: u16, dots: &[Option<Dot>], top: f32) -> Vec<String> {
        let area = Rect::new(0, 0, w, h);
        let mut buf = Buffer::empty(area);
        curve(&mut buf, area, dots, top);
        (0..h).map(|y| (0..w).map(|x| buf[(x, y)].symbol().to_string()).collect()).collect()
    }

    #[test]
    fn the_curve_grows_from_the_right_and_keeps_gaps() {
        // Eight levels: full, half, nothing measured, zero.
        assert_eq!(drawn(3, 2, &[dot(8.0), dot(4.0), None, dot(0.0)], 8.0), [" ⡇ ", " ⣿⢀"]);
        // More dots than fit: the newest ones stay.
        assert_eq!(drawn(1, 1, &[dot(4.0), dot(4.0), dot(1.0), dot(2.0)], 4.0), ["⣠"]);
    }

    #[test]
    fn smoothing_keeps_gaps_and_counts() {
        let trouble = Some(Dot { value: 9.0, failed: 2, ..Dot::default() });
        let s = smooth(&[dot(3.0), trouble, dot(0.0), None, dot(5.0)]);
        assert_eq!(s.iter().map(|d| d.map(|d| d.value)).collect::<Vec<_>>(), [Some(6.0), Some(4.0), Some(4.5), None, Some(5.0)]);
        assert_eq!((s[0].unwrap().failed, s[1].unwrap().failed), (0, 2));
        assert!(smooth(&[]).is_empty());
    }

    #[test]
    fn trouble_changes_the_color_of_the_column() {
        let area = Rect::new(0, 0, 3, 1);
        let mut buf = Buffer::empty(area);
        let bad = Some(Dot { value: 1.0, failed: 1, limited: 1, ..Dot::default() });
        let limited = Some(Dot { value: 1.0, limited: 1, ..Dot::default() });
        curve(&mut buf, area, &[dot(1.0), dot(1.0), limited, dot(1.0), bad, dot(1.0)], 1.0);
        assert_eq!([0, 1, 2].map(|x| buf[(x, 0)].fg), [RAMP[4], WARN, BAD]);
    }

    #[test]
    fn scales_end_at_round_numbers() {
        assert_eq!([0.0, 0.9, 7.4, 11.2, 142.0, 960.0].map(scale_top), [1.0, 1.0, 8.0, 15.0, 150.0, 1500.0]);
    }

    #[test]
    fn bars_always_have_their_width() {
        for share in [0.0, 0.001, 0.31, 0.5, 0.999, 1.0, 7.0, f64::NAN] {
            let spans = bar(10, share, WARN);
            assert_eq!(spans.iter().map(|s| s.width()).sum::<usize>(), 10, "{share}");
        }
        assert_eq!(bar(4, 0.5, WARN)[0].content, "━━");
        assert_eq!(bar(4, 0.0001, WARN)[0].content, "╸");
        assert_eq!(bar(0, 0.5, WARN)[0].content, "");
    }
}
