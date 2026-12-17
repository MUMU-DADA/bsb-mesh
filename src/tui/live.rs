//! What the monitor page remembers: one dot per second, and how fast answers were.

use super::chart::Dot;
use super::theme::num;
use serde_json::Value;
use std::collections::VecDeque;

/// Dots kept: enough for a very wide terminal.
const KEPT_DOTS: usize = 1200;
/// Answer times are judged over this long.
pub const SPEED_WINDOW_MS: u64 = 5 * 60 * 1000;
/// Upper bounds (ms) of the first seven groups of answer times; the eighth has none.
pub use crate::state::HTTP_LATENCY_BUCKET_BOUNDS_MS as BOUNDS_MS;

/// Requests this program itself sent to the node. They are taken out of what is shown: on a
/// quiet node the watching would otherwise be most of the traffic.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Own {
    pub requests: u64,
    pub by_speed: [u64; 8],
}

impl Own {
    pub fn add(&mut self, took_ms: u64) {
        self.requests += 1;
        self.by_speed[BOUNDS_MS.iter().position(|b| took_ms <= *b).unwrap_or(7)] += 1;
    }
}

#[derive(Debug, Clone, Copy)]
struct Counters {
    now_ms: u64,
    requests: u64,
    own: u64,
    limited: u64,
    s5xx: u64,
}

#[derive(Debug, Clone, Copy)]
struct Speeds {
    at_ms: u64,
    groups: [u64; 8],
    faults: u64,
}

/// The node's own record of the last hour, one dot per minute (`None`: before it was started).
pub fn minutes(m: &Value) -> Vec<Option<Dot>> {
    let now_ms = num(&m["now_ms"]);
    let started = (now_ms / 60_000).saturating_sub(num(&m["uptime_secs"]) / 60);
    let this_minute = (now_ms % 60_000) as f32 / 1000.0;
    let list = m["traffic"]["minute_series"].as_array().map_or(&[][..], Vec::as_slice);
    list.iter()
        .map(|one| {
            let minute = num(&one["minute_epoch"]);
            let secs = if minute == now_ms / 60_000 { this_minute.max(1.0) } else { 60.0 };
            (minute >= started).then(|| Dot {
                value: num(&one["total_reqs"]) as f32 / secs,
                limited: num(&one["rate_limited_429"]) as u32,
                ..Dot::default()
            })
        })
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct History {
    dots: VecDeque<Option<Dot>>,
    last: Option<Counters>,
    speeds: VecDeque<Speeds>,
    /// Our requests up to the last start of the node, which its counters no longer hold.
    own_before: Own,
}

impl History {
    fn push(&mut self, dot: Option<Dot>) {
        if self.dots.len() >= KEPT_DOTS {
            self.dots.pop_front();
        }
        self.dots.push_back(dot);
    }

    /// Begin with what the node remembers, so that the curve is there at once. It only knows
    /// minutes; between their middles the line is drawn straight.
    fn begin(&mut self, m: &Value) {
        let minutes = minutes(m);
        let into_this = (num(&m["now_ms"]) % 60_000 / 1000) as usize;
        let Some(before_this) = minutes.len().checked_sub(1) else { return };
        let all = before_this * 60 + into_this;
        for s in all.saturating_sub(KEPT_DOTS)..all {
            let Some(here) = minutes[s / 60] else {
                self.push(None);
                continue;
            };
            let from_middle = (s % 60) as f32 - 30.0;
            let next = if from_middle < 0.0 { (s / 60).checked_sub(1) } else { Some(s / 60 + 1) };
            let next = next.and_then(|i| minutes.get(i).copied().flatten()).unwrap_or(here);
            let value = here.value + (next.value - here.value) * from_middle.abs() / 60.0;
            self.push(Some(Dot { value, limited: if s % 60 == 0 { here.limited } else { 0 }, ..here }));
        }
    }

    /// Take in an answer of `/api/localMonitor`.
    pub fn add_monitor(&mut self, m: &Value, own: &Own) {
        if self.dots.is_empty() {
            self.begin(m);
        }
        let t = &m["traffic"];
        let now = Counters {
            now_ms: num(&m["now_ms"]),
            requests: num(&t["total_requests"]),
            own: own.requests,
            limited: num(&t["statuses"]["s429"]),
            s5xx: num(&t["statuses"]["s5xx"]),
        };
        if let Some(p) = self.last.replace(now) {
            if now.requests < p.requests {
                // The node was started again and counts from zero.
                self.speeds.clear();
                self.own_before = *own;
                self.push(None);
            } else if now.now_ms > p.now_ms {
                let secs = (now.now_ms - p.now_ms) as f32 / 1000.0;
                let others = (now.requests - p.requests).saturating_sub(now.own.saturating_sub(p.own));
                let mut dot = Dot {
                    value: others as f32 / secs,
                    limited: now.limited.saturating_sub(p.limited) as u32,
                    suspicious: now.s5xx.saturating_sub(p.s5xx) as u32,
                    failed: 0,
                };
                // A late answer covers several seconds; what happened in them is counted once.
                for _ in 0..(secs.round() as usize).clamp(1, 60) {
                    self.push(Some(dot));
                    (dot.limited, dot.suspicious) = (0, 0);
                }
            }
        }
    }

    /// The node did not answer for this long.
    pub fn add_gap(&mut self, secs: usize) {
        self.last = None;
        for _ in 0..secs.clamp(1, 60) {
            self.push(None);
        }
    }

    /// Take in an answer of `/metrics`.
    pub fn add_metrics(&mut self, at_ms: u64, metrics: &str, own: &Own) {
        let value = |name: &str| -> Option<u64> {
            metrics.lines().find_map(|l| l.strip_prefix(name)?.trim().parse().ok())
        };
        let mut groups = [0; 8];
        let mut below = 0;
        for (i, group) in groups.iter_mut().enumerate() {
            let bound = BOUNDS_MS.get(i).map_or("+Inf".into(), u64::to_string);
            let name = format!("bsb_mesh_http_request_duration_ms_bucket{{le=\"{bound}\"}}");
            let Some(up_to_here) = value(&name) else { return };
            *group = up_to_here.saturating_sub(below).saturating_sub(own.by_speed[i] - self.own_before.by_speed[i]);
            below = up_to_here;
        }
        let faults = value("bsb_mesh_http_5xx_faults_total").unwrap_or(0);
        // A 5xx status is not always a fault (an update check that is switched off answers 503), and
        // only these numbers know. So the dots since the last ones are judged now.
        let real = self.speeds.back().is_some_and(|p| faults > p.faults);
        for dot in self.dots.iter_mut().rev().take(60).flatten() {
            let suspicious = std::mem::take(&mut dot.suspicious);
            if real {
                dot.failed += suspicious;
            }
        }
        self.speeds.push_back(Speeds { at_ms, groups, faults });
        while self.speeds.len() > 2 && at_ms.saturating_sub(self.speeds[1].at_ms) >= SPEED_WINDOW_MS {
            self.speeds.pop_front();
        }
    }

    /// The newest `n` dots, oldest first.
    pub fn newest(&self, n: usize) -> Vec<Option<Dot>> {
        self.dots.iter().skip(self.dots.len().saturating_sub(n)).copied().collect()
    }

    /// Requests per second over the last few seconds.
    pub fn rate_now(&self) -> Option<f32> {
        let last: Vec<f32> = self.dots.iter().rev().take(5).map_while(|d| d.map(|d| d.value)).collect();
        (!last.is_empty()).then(|| last.iter().sum::<f32>() / last.len() as f32)
    }

    /// How many answers fell into each group of answer times within the window.
    pub fn speeds(&self) -> Option<[u64; 8]> {
        let (old, new) = (self.speeds.front()?, self.speeds.back()?);
        let mut out = [0; 8];
        for (i, o) in out.iter_mut().enumerate() {
            *o = new.groups[i].saturating_sub(old.groups[i]);
        }
        (out.iter().sum::<u64>() > 0).then_some(out)
    }
}

/// The smallest bound that holds at least 99 of 100 answers (`None`: slower than the last one).
pub fn bound_of_99(groups: &[u64; 8]) -> Option<u64> {
    let all: u64 = groups.iter().sum();
    let mut sum = 0;
    BOUNDS_MS.iter().enumerate().find_map(|(i, bound)| {
        sum += groups[i];
        (sum * 100 >= all * 99).then_some(*bound)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn monitor(at_s: u64, requests: u64, s429: u64, s5xx: u64) -> Value {
        json!({"now_ms": at_s * 1000, "traffic": {"total_requests": requests, "statuses": {"s429": s429, "s5xx": s5xx}}})
    }

    fn metrics(cumulative: [u64; 8], faults: u64) -> String {
        let mut s = format!("# TYPE x counter\nbsb_mesh_http_5xx_faults_total {faults}\n");
        for (i, n) in cumulative.iter().enumerate() {
            let bound = BOUNDS_MS.get(i).map_or("+Inf".into(), u64::to_string);
            s += &format!("bsb_mesh_http_request_duration_ms_bucket{{le=\"{bound}\"}} {n}\n");
        }
        s
    }

    fn values(h: &History) -> Vec<Option<f32>> {
        h.newest(99).iter().map(|d| d.map(|d| d.value)).collect()
    }

    #[test]
    fn the_watching_itself_is_not_shown() {
        let (mut h, mut own) = (History::default(), Own::default());
        h.add_monitor(&monitor(10, 100, 0, 0), &own);
        assert_eq!(values(&h), []);
        own.add(1);
        h.add_monitor(&monitor(11, 108, 0, 0), &own);
        own.add(1);
        own.add(1);
        h.add_monitor(&monitor(12, 110, 0, 0), &own);
        assert_eq!(values(&h), [Some(7.0), Some(0.0)]);
        assert_eq!(h.rate_now(), Some(3.5));
    }

    #[test]
    fn the_curve_begins_with_the_minutes_of_the_node() {
        // Started in minute 97; now is second 30 of minute 100.
        let per_minute = [0, 0, 60, 120, 60, 30];
        let list: Vec<Value> = (95..=100)
            .zip(per_minute)
            .map(|(m, n)| json!({"minute_epoch": m, "total_reqs": n, "rate_limited_429": (m == 98) as u32 * 7}))
            .collect();
        let m = json!({"now_ms": 100 * 60_000 + 30_000, "uptime_secs": 190, "traffic": {"minute_series": list}});
        let mut h = History::default();
        h.add_monitor(&m, &Own::default());
        let dots = h.newest(9999);
        assert_eq!(dots.len(), 5 * 60 + 30);
        assert!(dots[..120].iter().all(Option::is_none));
        let at = |s: usize| dots[s].unwrap();
        assert_eq!([150, 180, 210, 240, 270].map(|s| at(s).value), [1.0, 1.5, 2.0, 1.5, 1.0]);
        assert_eq!(dots.iter().flatten().map(|d| d.limited).sum::<u32>(), 7);
    }

    #[test]
    fn late_answers_gaps_and_restarts() {
        let (mut h, own) = (History::default(), Own::default());
        h.add_monitor(&monitor(10, 100, 0, 0), &own);
        h.add_monitor(&monitor(13, 130, 4, 0), &own);
        assert_eq!(values(&h), [Some(10.0); 3]);
        assert_eq!(h.newest(3).iter().flatten().map(|d| d.limited).sum::<u32>(), 4);
        h.add_gap(2);
        h.add_monitor(&monitor(20, 900, 0, 0), &own);
        h.add_monitor(&monitor(21, 5, 0, 0), &own);
        h.add_monitor(&monitor(22, 7, 0, 0), &own);
        assert_eq!(values(&h)[3..], [None, None, None, Some(2.0)]);
    }

    #[test]
    fn speeds_are_of_the_window_without_our_own_requests() {
        let (mut h, mut own) = (History::default(), Own::default());
        h.add_metrics(0, &metrics([50, 60, 70, 80, 90, 100, 100, 100], 0), &own);
        assert_eq!(h.speeds(), None);
        own.add(0);
        own.add(4);
        // New: 101, 1, 0, 97, 0, 2, 0, 0, of which two are ours.
        h.add_metrics(5000, &metrics([151, 162, 172, 279, 289, 301, 301, 301], 0), &own);
        assert_eq!(h.speeds(), Some([100, 0, 0, 97, 0, 2, 0, 0]));
        assert_eq!(bound_of_99(&h.speeds().unwrap()), Some(1000));
        assert_eq!(bound_of_99(&[1, 0, 0, 0, 0, 0, 0, 1]), None);
        // An answer that is no such list changes nothing.
        h.add_metrics(6000, "nonsense", &own);
        assert_eq!(h.speeds.len(), 2);
    }

    #[test]
    fn only_real_faults_turn_red() {
        let (mut h, own) = (History::default(), Own::default());
        let none = metrics([0; 8], 0);
        h.add_metrics(10_000, &none, &own);
        h.add_monitor(&monitor(10, 0, 0, 0), &own);
        h.add_monitor(&monitor(11, 5, 0, 1), &own);
        h.add_metrics(11_000, &none, &own);
        assert!(h.newest(9).iter().flatten().all(|d| d.failed == 0));
        h.add_monitor(&monitor(12, 9, 0, 3), &own);
        h.add_metrics(12_000, &metrics([0; 8], 2), &own);
        assert_eq!(h.newest(2).iter().map(|d| d.unwrap().failed).collect::<Vec<_>>(), [0, 2]);
    }
}
