//! A short in-memory history for the dashboard: every [`STEP`] the counters are read and the
//! difference to the last reading is kept: the last hour at 5 s, the last 24 h at 1 min.
//! About 100 bytes per site per point (≈ 0.2 MB per site in all). No long-term storage:
//! that's what `/metrics` and Prometheus are for.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use serde_json::{Value, json};

use super::{BUCKETS, Metrics, Refusal, SiteMetrics};

/// Seconds between readings.
pub const STEP: i64 = 5;
const FINE: usize = 3600 / STEP as usize;
const COARSE_STEP: i64 = 60;
const COARSE: usize = 24 * 60;
const HIST: usize = BUCKETS.len() + 1;

/// One site's counters at a reading (totals since start).
#[derive(Debug, Clone, Default)]
struct SiteTotals {
    /// Not errors (1xx–3xx, maintenance pages), 4xx, 5xx.
    classes: [u64; 3],
    odoo: [u64; HIST],
    cache: [u64; 2],
    websockets: i64,
}

impl SiteTotals {
    fn read(m: &SiteMetrics) -> Self {
        let mut t = Self::default();
        for (i, c) in m.codes.iter().enumerate() {
            let class = match i + 100 {
                400..=499 => 1,
                500..=599 => 2,
                _ => 0,
            };
            t.classes[class] += c.load(Relaxed);
        }
        // Maintenance pages are planned 503s, not server errors.
        let planned = m.maintenance.load(Relaxed).min(t.classes[2]);
        t.classes[2] -= planned;
        t.classes[0] += planned;
        for (i, c) in m.upstream.counts.iter().enumerate() {
            t.odoo[i] = c.load(Relaxed);
        }
        // Coalesced misses didn't reach Odoo: hits, as far as the hit share goes.
        t.cache = [
            m.cache_hits.load(Relaxed) + m.cache_coalesced.load(Relaxed),
            m.cache_misses.load(Relaxed),
        ];
        t.websockets = m.websockets.load(Relaxed);
        t
    }
}

/// A site's share of one point: what happened during the step.
#[derive(Debug, Clone, Default)]
struct SitePoint {
    classes: [u32; 3],
    odoo: [u32; HIST],
    cache: [u32; 2],
    /// A gauge: open at the end of the step.
    websockets: u32,
}

impl SitePoint {
    fn delta(now: &SiteTotals, before: Option<&SiteTotals>) -> Self {
        let d = |a: u64, b: u64| u32::try_from(a.saturating_sub(b)).unwrap_or(u32::MAX);
        let zero = SiteTotals::default();
        let b = before.unwrap_or(&zero);
        Self {
            classes: std::array::from_fn(|i| d(now.classes[i], b.classes[i])),
            odoo: std::array::from_fn(|i| d(now.odoo[i], b.odoo[i])),
            cache: std::array::from_fn(|i| d(now.cache[i], b.cache[i])),
            websockets: now.websockets.max(0) as u32,
        }
    }

    fn add(&mut self, o: &SitePoint) {
        for i in 0..3 {
            self.classes[i] += o.classes[i];
        }
        for i in 0..HIST {
            self.odoo[i] += o.odoo[i];
        }
        self.cache[0] += o.cache[0];
        self.cache[1] += o.cache[1];
        self.websockets = self.websockets.max(o.websockets);
    }
}

#[derive(Debug, Clone, Default)]
struct Totals {
    sites: Vec<(Arc<str>, SiteTotals)>,
    unmatched: SiteTotals,
    refusals: [u64; Refusal::ALL.len()],
    handshakes: [u64; 3],
}

/// One point: the end of its step (unix seconds) and what happened during it.
#[derive(Debug, Clone, Default)]
struct Point {
    t: i64,
    sites: Vec<(Arc<str>, SitePoint)>,
    /// Requests that matched no site (scanners, unknown hosts).
    unmatched: SitePoint,
    refusals: [u32; Refusal::ALL.len()],
    handshakes: [u32; 3],
    /// Open at the end of the step.
    connections: u32,
}

impl Point {
    /// Merges `o` (a later point) into this one, for the coarse history.
    fn add(&mut self, o: &Point) {
        self.t = o.t;
        for (name, p) in &o.sites {
            match self.sites.iter_mut().find(|(n, _)| n == name) {
                Some((_, q)) => q.add(p),
                None => self.sites.push((name.clone(), p.clone())),
            }
        }
        self.unmatched.add(&o.unmatched);
        for i in 0..self.refusals.len() {
            self.refusals[i] += o.refusals[i];
        }
        for i in 0..3 {
            self.handshakes[i] += o.handshakes[i];
        }
        self.connections = self.connections.max(o.connections);
    }

    /// The figures for `site` (`None`: all sites, and requests that matched none).
    fn site(&self, site: Option<&str>) -> SitePoint {
        match site {
            Some(name) => self
                .sites
                .iter()
                .find(|(n, _)| &**n == name)
                .map(|(_, p)| p.clone())
                .unwrap_or_default(),
            None => {
                let mut all = self.unmatched.clone();
                all.websockets = 0;
                for (_, p) in &self.sites {
                    let ws = all.websockets + p.websockets;
                    all.add(p);
                    all.websockets = ws;
                }
                all
            }
        }
    }
}

#[derive(Default)]
struct Rings {
    last: Option<Totals>,
    fine: VecDeque<Point>,
    coarse: VecDeque<Point>,
    /// The coarse point being filled.
    minute: Option<Point>,
}

/// The dashboard's history. Fed by [`History::sample`] every [`STEP`].
#[derive(Default)]
pub struct History {
    rings: Mutex<Rings>,
}

/// Which history: the last hour (5 s points) or the last day (1 min points).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    Hour,
    Day,
}

impl Range {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "1h" => Some(Self::Hour),
            "24h" => Some(Self::Day),
            _ => None,
        }
    }

    fn step(self) -> i64 {
        match self {
            Self::Hour => STEP,
            Self::Day => COARSE_STEP,
        }
    }
}

impl History {
    /// Reads the counters (at unix time `t`) and adds a point. Returns whether a 1-minute
    /// point was completed. The first reading only sets the baseline.
    pub fn sample(&self, m: &Metrics, live: &[Arc<str>], t: i64) -> bool {
        let totals = {
            let sites = m.sites.read().expect("not poisoned");
            Totals {
                sites: live
                    .iter()
                    .filter_map(|n| sites.get(n).map(|s| (n.clone(), SiteTotals::read(s))))
                    .collect(),
                unmatched: SiteTotals::read(&m.unmatched),
                refusals: std::array::from_fn(|i| m.refusals[i].load(Relaxed)),
                handshakes: std::array::from_fn(|i| m.handshakes[i].load(Relaxed)),
            }
        };
        let connections = m.connections_open.load(Relaxed).max(0) as u32;
        let mut r = self.rings.lock().expect("not poisoned");
        let Some(last) = r.last.replace(totals.clone()) else {
            return false;
        };
        let d = |a: u64, b: u64| u32::try_from(a.saturating_sub(b)).unwrap_or(u32::MAX);
        let point = Point {
            t,
            sites: totals
                .sites
                .iter()
                .map(|(n, s)| {
                    let before = last.sites.iter().find(|(m, _)| m == n).map(|(_, s)| s);
                    (n.clone(), SitePoint::delta(s, before))
                })
                .collect(),
            unmatched: SitePoint::delta(&totals.unmatched, Some(&last.unmatched)),
            refusals: std::array::from_fn(|i| d(totals.refusals[i], last.refusals[i])),
            handshakes: std::array::from_fn(|i| d(totals.handshakes[i], last.handshakes[i])),
            connections,
        };
        if r.fine.len() == FINE {
            r.fine.pop_front();
        }
        r.fine.push_back(point.clone());
        match &mut r.minute {
            Some(min) => min.add(&point),
            None => r.minute = Some(point),
        }
        if t % COARSE_STEP == 0 {
            let mut done = r.minute.take().expect("just set");
            done.t = t;
            if r.coarse.len() == COARSE {
                r.coarse.pop_front();
            }
            r.coarse.push_back(done);
            return true;
        }
        false
    }

    /// The series the dashboard charts, for `site` (`None`: all).
    pub fn series(&self, range: Range, site: Option<&str>) -> Value {
        let r = self.rings.lock().expect("not poisoned");
        let points = match range {
            Range::Hour => &r.fine,
            Range::Day => &r.coarse,
        };
        let step = range.step();
        let rows: Vec<Value> = points.iter().map(|p| row(p, site, step)).collect();
        json!({ "step": step, "points": rows })
    }

    /// The newest 5 s point for `site`, as in [`Self::series`].
    pub fn latest(&self, site: Option<&str>) -> Option<Value> {
        let r = self.rings.lock().expect("not poisoned");
        r.fine.back().map(|p| row(p, site, STEP))
    }

    /// Figures over the last `window` for `site`: the dashboard's tiles and site table.
    pub fn recent(&self, site: Option<&str>, window: Duration) -> Value {
        let r = self.rings.lock().expect("not poisoned");
        let n = (window.as_secs() as i64 / STEP).max(1) as usize;
        let mut sum = Point::default();
        let mut covered = 0;
        for p in r.fine.iter().rev().take(n) {
            sum.add(p);
            covered += 1;
        }
        let secs = (covered as i64 * STEP).max(STEP);
        let s = sum.site(site);
        let requests: u32 = s.classes.iter().sum();
        let hs: u32 = sum.handshakes.iter().sum();
        let refused: u32 = sum.refusals.iter().sum();
        json!({
            "seconds": covered as i64 * STEP,
            "requests": requests,
            "rps": f64::from(requests) / secs as f64,
            "errors_5xx": s.classes[2],
            "errors_4xx": s.classes[1],
            "odoo_p50": percentile(&s.odoo, 0.50),
            "odoo_p95": percentile(&s.odoo, 0.95),
            "cache_hit": share(s.cache[0], s.cache[0] + s.cache[1]),
            "handshakes": hs,
            "pqc_share": share(sum.handshakes[0], hs),
            "refused": refused,
        })
    }
}

fn share(part: u32, whole: u32) -> Value {
    if whole == 0 {
        Value::Null
    } else {
        json!(f64::from(part) / f64::from(whole))
    }
}

/// Refusal reasons, grouped for the chart.
const GROUPS: [(&str, &[Refusal]); 5] = [
    (
        "logins",
        &[
            Refusal::LoginIpBlocked,
            Refusal::LoginAccountLocked,
            Refusal::LoginRate,
        ],
    ),
    (
        "limits",
        &[
            Refusal::Rate,
            Refusal::LineFull,
            Refusal::LineTimeout,
            Refusal::TooManyConnections,
        ],
    ),
    (
        "scanners",
        &[Refusal::ScannerBlocked, Refusal::ScannerProbe],
    ),
    ("maintenance", &[Refusal::Maintenance]),
    ("other", &[Refusal::DatabaseManager, Refusal::NotCloudflare]),
];

fn row(p: &Point, site: Option<&str>, step: i64) -> Value {
    let s = p.site(site);
    let per_sec = |n: u32| f64::from(n) / step as f64;
    let refused: serde_json::Map<String, Value> = GROUPS
        .iter()
        .map(|(name, reasons)| {
            let n: u32 = reasons
                .iter()
                .map(|r| p.refusals[Refusal::ALL.iter().position(|x| x == r).expect("listed")])
                .sum();
            ((*name).to_owned(), json!(n))
        })
        .collect();
    json!({
        "t": p.t,
        "rps": per_sec(s.classes.iter().sum()),
        "e4": per_sec(s.classes[1]),
        "e5": per_sec(s.classes[2]),
        "p50": percentile(&s.odoo, 0.50),
        "p95": percentile(&s.odoo, 0.95),
        "p99": percentile(&s.odoo, 0.99),
        "cache_hit": share(s.cache[0], s.cache[0] + s.cache[1]),
        "refused": refused,
        "connections": p.connections,
        "websockets": s.websockets,
    })
}

/// The `q` quantile (seconds) from histogram counts, interpolated inside its bucket; `null`
/// without data. Past the last bucket: its bound (the dashboard shows "≥").
fn percentile(counts: &[u32; HIST], q: f64) -> Value {
    let total: u64 = counts.iter().map(|&c| u64::from(c)).sum();
    if total == 0 {
        return Value::Null;
    }
    let rank = q * total as f64;
    let mut seen = 0.0;
    for (i, &c) in counts.iter().enumerate() {
        let c = f64::from(c);
        if c > 0.0 && seen + c >= rank {
            let Some(&hi) = BUCKETS.get(i) else {
                return json!(BUCKETS[BUCKETS.len() - 1]);
            };
            let lo = if i == 0 { 0.0 } else { BUCKETS[i - 1] };
            let v = lo + (hi - lo) * ((rank - seen) / c).clamp(0.0, 1.0);
            return json!((v * 10_000.0).round() / 10_000.0);
        }
        seen += c;
    }
    json!(BUCKETS[BUCKETS.len() - 1])
}

/// Takes a reading every [`STEP`] (on the clock: :00, :05, …) until shutdown, and tells
/// the dashboard's live connections.
pub async fn run(
    metrics: Arc<Metrics>,
    shared: crate::runtime::Shared,
    shutdown: tokio_util::sync::CancellationToken,
) {
    loop {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let next = (now.as_secs() as i64 / STEP + 1) * STEP;
        let wait = Duration::from_secs(next as u64).saturating_sub(now);
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = shutdown.cancelled() => return,
        }
        let live = super::names(&shared.load().sites.sites);
        let minute = metrics.history.sample(&metrics, &live, next);
        let _ = metrics.ticks.send(super::Tick { t: next, minute });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::Done;

    #[test]
    fn percentiles_from_buckets() {
        let mut c = [0u32; HIST];
        assert_eq!(percentile(&c, 0.5), Value::Null);
        c[4] = 100; // 0.05–0.1 s
        assert_eq!(percentile(&c, 0.5), json!(0.075));
        c[13] = 1; // 60–300 s
        assert_eq!(percentile(&c, 0.99), json!(0.1));
        c[14] = 5; // over 300 s
        assert_eq!(percentile(&c, 0.99), json!(300.0));
    }

    #[test]
    fn points_minutes_and_sites() {
        let m = Metrics::default();
        let (a, b): (Arc<str>, Arc<str>) = ("a.test".into(), "b.test".into());
        let live = [a.clone(), b.clone()];
        let ok = Done {
            status: 200,
            bytes: 1,
            duration: Duration::from_millis(80),
            upstream: Some(Duration::from_millis(70)),
            cache: None,
            filestore: false,
        };
        m.history.sample(&m, &live, 55); // baseline
        for _ in 0..10 {
            m.site(&a).record(&ok);
        }
        m.site(&b).record(&Done { status: 502, ..ok });
        m.unmatched().record(&Done {
            status: 404,
            upstream: None,
            ..ok
        });
        m.refused(Refusal::ScannerProbe);
        assert!(m.history.sample(&m, &live, 60), "a minute is complete");
        m.history.sample(&m, &live, 65);

        let h = m.history.series(Range::Hour, Some("a.test"));
        let pts = h["points"].as_array().unwrap();
        assert_eq!(pts.len(), 2);
        assert_eq!(pts[0]["t"], 60);
        assert_eq!(pts[0]["rps"], 2.0);
        assert_eq!(pts[0]["p50"], 0.075);
        assert_eq!(pts[0]["refused"]["scanners"], 1);
        assert_eq!(pts[1]["rps"], 0.0);
        let all = m.history.series(Range::Hour, None);
        assert_eq!(
            all["points"][0]["rps"], 2.4,
            "12 requests in 5 s, unmatched included"
        );
        assert_eq!(all["points"][0]["e5"], 0.2);

        let day = m.history.series(Range::Day, Some("b.test"));
        assert_eq!(day["step"], 60);
        assert_eq!(day["points"][0]["e5"], 1.0 / 60.0);
        let recent = m.history.recent(Some("a.test"), Duration::from_secs(300));
        assert_eq!(recent["requests"], 10);
        assert_eq!(recent["seconds"], 10);
        assert_eq!(recent["rps"], 1.0);
        assert!(m.history.series(Range::Hour, Some("gone.test"))["points"][0]["rps"] == 0.0);

        // Maintenance pages: requests, but not server errors.
        for _ in 0..5 {
            m.site(&a).maintenance_page();
            m.site(&a).record(&Done {
                status: 503,
                upstream: None,
                ..ok
            });
        }
        m.site(&a).record(&Done {
            status: 503,
            upstream: None,
            ..ok
        });
        m.history.sample(&m, &live, 70);
        let r = m.history.recent(Some("a.test"), Duration::from_secs(5));
        assert_eq!(
            (r["requests"].as_u64(), r["errors_5xx"].as_u64()),
            (Some(6), Some(1))
        );
    }
}
