//! Counters and histograms shared by the proxy and admin listeners, and their Prometheus
//! text rendering. Plain atomics: recording never takes a lock (a site's counters are looked
//! up once per site per runtime and cached in the `Site`).
//!
//! Per-site counters are keyed by site name and outlive reloads; requests that matched no
//! site count under `site="-"`.

pub mod history;

use std::collections::HashMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Histogram upper bounds, in seconds: from a cached asset to a long report.
const BUCKETS: [f64; 14] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 300.0,
];

#[derive(Debug, Default)]
pub struct Histogram {
    /// Per bucket (not cumulative); the last one is `+Inf`.
    counts: [AtomicU64; BUCKETS.len() + 1],
    sum_micros: AtomicU64,
}

impl Histogram {
    pub fn observe(&self, d: Duration) {
        let secs = d.as_secs_f64();
        let i = BUCKETS
            .iter()
            .position(|&b| secs <= b)
            .unwrap_or(BUCKETS.len());
        self.counts[i].fetch_add(1, Relaxed);
        self.sum_micros
            .fetch_add(u64::try_from(d.as_micros()).unwrap_or(u64::MAX), Relaxed);
    }

    fn render(&self, out: &mut String, name: &str, labels: &str) {
        let mut cumulative = 0;
        for (i, c) in self.counts.iter().enumerate() {
            cumulative += c.load(Relaxed);
            let le = BUCKETS
                .get(i)
                .map_or_else(|| "+Inf".to_owned(), |b| b.to_string());
            let _ = writeln!(out, "{name}_bucket{{{labels},le=\"{le}\"}} {cumulative}");
        }
        let sum = self.sum_micros.load(Relaxed) as f64 / 1e6;
        let _ = writeln!(out, "{name}_sum{{{labels}}} {sum}");
        let _ = writeln!(out, "{name}_count{{{labels}}} {cumulative}");
    }
}

/// Why Janus answered a request or connection itself instead of passing it to Odoo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    LoginIpBlocked,
    LoginAccountLocked,
    LoginRate,
    Rate,
    LineFull,
    LineTimeout,
    ScannerBlocked,
    ScannerProbe,
    DatabaseManager,
    TooManyConnections,
    NotCloudflare,
    Maintenance,
}

impl Refusal {
    pub const ALL: [Refusal; 12] = [
        Refusal::LoginIpBlocked,
        Refusal::LoginAccountLocked,
        Refusal::LoginRate,
        Refusal::Rate,
        Refusal::LineFull,
        Refusal::LineTimeout,
        Refusal::ScannerBlocked,
        Refusal::ScannerProbe,
        Refusal::DatabaseManager,
        Refusal::TooManyConnections,
        Refusal::NotCloudflare,
        Refusal::Maintenance,
    ];

    fn label(self) -> &'static str {
        match self {
            Refusal::LoginIpBlocked => "login_ip_blocked",
            Refusal::LoginAccountLocked => "login_account_locked",
            Refusal::LoginRate => "login_rate",
            Refusal::Rate => "requests_per_minute",
            Refusal::LineFull => "max_concurrent_line_full",
            Refusal::LineTimeout => "max_concurrent_wait_timeout",
            Refusal::ScannerBlocked => "scanner_blocked",
            Refusal::ScannerProbe => "scanner_probe",
            Refusal::DatabaseManager => "database_manager",
            Refusal::TooManyConnections => "max_connections",
            Refusal::NotCloudflare => "not_cloudflare",
            Refusal::Maintenance => "maintenance",
        }
    }
}

/// How the proxy couldn't get an answer from Odoo.
#[derive(Debug, Clone, Copy)]
pub enum UpstreamFailure {
    /// Connection refused / reset / unreachable: `502`.
    Unreachable,
    /// No response headers in time: `504`.
    Timeout,
}

/// One site's counters.
#[derive(Debug)]
pub struct SiteMetrics {
    /// Responses by status code 100–599.
    codes: Box<[AtomicU64]>,
    bytes: AtomicU64,
    duration: Histogram,
    upstream: Histogram,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    /// Misses answered from what a concurrent request for the same file fetched.
    cache_coalesced: AtomicU64,
    filestore: AtomicU64,
    pub websockets: AtomicI64,
    unreachable: AtomicU64,
    timeouts: AtomicU64,
    /// Maintenance pages served (also in `codes` as 503s; planned, so not errors).
    maintenance: AtomicU64,
}

impl Default for SiteMetrics {
    fn default() -> Self {
        Self {
            codes: (100..600).map(|_| AtomicU64::new(0)).collect(),
            bytes: AtomicU64::default(),
            duration: Histogram::default(),
            upstream: Histogram::default(),
            cache_hits: AtomicU64::default(),
            cache_misses: AtomicU64::default(),
            cache_coalesced: AtomicU64::default(),
            filestore: AtomicU64::default(),
            websockets: AtomicI64::default(),
            unreachable: AtomicU64::default(),
            timeouts: AtomicU64::default(),
            maintenance: AtomicU64::default(),
        }
    }
}

/// What a finished request contributes (taken from its access log entry).
pub struct Done<'a> {
    pub status: u16,
    pub bytes: u64,
    pub duration: Duration,
    pub upstream: Option<Duration>,
    pub cache: Option<&'a str>,
    pub filestore: bool,
}

impl SiteMetrics {
    pub fn record(&self, d: &Done<'_>) {
        if let Some(c) = d
            .status
            .checked_sub(100)
            .and_then(|i| self.codes.get(usize::from(i)))
        {
            c.fetch_add(1, Relaxed);
        }
        self.bytes.fetch_add(d.bytes, Relaxed);
        self.duration.observe(d.duration);
        if let Some(u) = d.upstream {
            self.upstream.observe(u);
        }
        match d.cache {
            Some("hit") => self.cache_hits.fetch_add(1, Relaxed),
            Some("coalesced") => self.cache_coalesced.fetch_add(1, Relaxed),
            Some(_) => self.cache_misses.fetch_add(1, Relaxed),
            None => 0,
        };
        if d.filestore {
            self.filestore.fetch_add(1, Relaxed);
        }
    }

    pub fn maintenance_page(&self) {
        self.maintenance.fetch_add(1, Relaxed);
    }

    pub fn upstream_failed(&self, f: UpstreamFailure) {
        match f {
            UpstreamFailure::Unreachable => self.unreachable.fetch_add(1, Relaxed),
            UpstreamFailure::Timeout => self.timeouts.fetch_add(1, Relaxed),
        };
    }

    /// Counts an open websocket until the guard is dropped.
    pub fn websocket(self: &Arc<Self>) -> WebsocketGuard {
        self.websockets.fetch_add(1, Relaxed);
        WebsocketGuard(self.clone())
    }
}

pub struct WebsocketGuard(Arc<SiteMetrics>);

impl Drop for WebsocketGuard {
    fn drop(&mut self) {
        self.0.websockets.fetch_sub(1, Relaxed);
    }
}

/// An open client connection, counted until dropped.
pub struct ConnectionGuard(Arc<Metrics>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.connections_open.fetch_sub(1, Relaxed);
    }
}

/// Process-wide metrics (outlive reloads).
pub struct Metrics {
    sites: RwLock<HashMap<Arc<str>, Arc<SiteMetrics>>>,
    unmatched: Arc<SiteMetrics>,
    /// TLS 1.3 + post-quantum, TLS 1.3 classic, TLS 1.2.
    handshakes: [AtomicU64; 3],
    handshake_failures: AtomicU64,
    connections_open: AtomicI64,
    connections: AtomicU64,
    plain_http: AtomicU64,
    refusals: [AtomicU64; Refusal::ALL.len()],
    reloads_ok: AtomicU64,
    reloads_failed: AtomicU64,
    cert_reloads_ok: AtomicU64,
    cert_reloads_failed: AtomicU64,
    started: SystemTime,
    /// The dashboard's charts.
    pub history: history::History,
    /// A reading was added to the history (the dashboard's live updates).
    pub ticks: tokio::sync::broadcast::Sender<Tick>,
}

/// A new history point, at `t` (unix seconds); `minute`: a 1-minute point was completed.
#[derive(Debug, Clone, Copy)]
pub struct Tick {
    pub t: i64,
    pub minute: bool,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            sites: RwLock::default(),
            unmatched: Arc::default(),
            handshakes: Default::default(),
            handshake_failures: AtomicU64::default(),
            connections_open: AtomicI64::default(),
            connections: AtomicU64::default(),
            plain_http: AtomicU64::default(),
            refusals: Default::default(),
            reloads_ok: AtomicU64::default(),
            reloads_failed: AtomicU64::default(),
            cert_reloads_ok: AtomicU64::default(),
            cert_reloads_failed: AtomicU64::default(),
            started: SystemTime::now(),
            history: history::History::default(),
            ticks: tokio::sync::broadcast::channel(4).0,
        }
    }
}

impl Metrics {
    /// The counters for site `name` (created on first use).
    pub fn site(&self, name: &Arc<str>) -> Arc<SiteMetrics> {
        if let Some(m) = self.sites.read().expect("not poisoned").get(name) {
            return m.clone();
        }
        self.sites
            .write()
            .expect("not poisoned")
            .entry(name.clone())
            .or_default()
            .clone()
    }

    /// When Janus started (unix seconds).
    pub fn started(&self) -> u64 {
        self.started
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// For requests that matched no site.
    pub fn unmatched(&self) -> Arc<SiteMetrics> {
        self.unmatched.clone()
    }

    pub fn handshake(&self, tls13: bool, pqc: bool) {
        let i = match (tls13, pqc) {
            (true, true) => 0,
            (true, false) => 1,
            (false, _) => 2,
        };
        self.handshakes[i].fetch_add(1, Relaxed);
    }

    pub fn handshake_failed(&self) {
        self.handshake_failures.fetch_add(1, Relaxed);
    }

    pub fn connection(self: &Arc<Self>) -> ConnectionGuard {
        self.connections.fetch_add(1, Relaxed);
        self.connections_open.fetch_add(1, Relaxed);
        ConnectionGuard(self.clone())
    }

    pub fn plain_http_request(&self) {
        self.plain_http.fetch_add(1, Relaxed);
    }

    pub fn refused(&self, r: Refusal) {
        let i = Refusal::ALL.iter().position(|&x| x == r).expect("listed");
        self.refusals[i].fetch_add(1, Relaxed);
    }

    pub fn reloaded(&self, ok: bool) {
        if ok {
            &self.reloads_ok
        } else {
            &self.reloads_failed
        }
        .fetch_add(1, Relaxed);
    }

    /// A certificate re-read because its files changed.
    pub fn cert_reloaded(&self, ok: bool) {
        if ok {
            &self.cert_reloads_ok
        } else {
            &self.cert_reloads_failed
        }
        .fetch_add(1, Relaxed);
    }

    /// The metrics kept here, in Prometheus text format. `live` are the sites of the
    /// running config: only theirs are shown (a site removed by a reload disappears).
    pub fn render(&self, out: &mut String, live: &[Arc<str>]) {
        let sites = self.sites.read().expect("not poisoned");
        let mut list: Vec<(&str, &SiteMetrics)> = live
            .iter()
            .filter_map(|n| sites.get(n).map(|m| (&**n, &**m)))
            .collect();
        list.push(("-", &self.unmatched));

        header(
            out,
            "janus_requests_total",
            "counter",
            "Responses sent, by site and status code (requests that matched no site: site=\"-\").",
        );
        for (site, m) in &list {
            for (i, c) in m.codes.iter().enumerate() {
                let n = c.load(Relaxed);
                if n > 0 {
                    let _ = writeln!(
                        out,
                        "janus_requests_total{{site=\"{}\",code=\"{}\"}} {n}",
                        esc(site),
                        i + 100
                    );
                }
            }
        }
        per_site(
            out,
            &list,
            "janus_response_bytes_total",
            "counter",
            "Response body bytes sent.",
            |m| m.bytes.load(Relaxed) as i64,
        );
        header(
            out,
            "janus_request_duration_seconds",
            "histogram",
            "From the request's arrival to the end of the response body (includes the client's download time).",
        );
        for (site, m) in &list {
            m.duration.render(
                out,
                "janus_request_duration_seconds",
                &format!("site=\"{}\"", esc(site)),
            );
        }
        header(
            out,
            "janus_odoo_response_seconds",
            "histogram",
            "Time until Odoo's response headers, for requests that went to Odoo.",
        );
        for (site, m) in &list {
            m.upstream.render(
                out,
                "janus_odoo_response_seconds",
                &format!("site=\"{}\"", esc(site)),
            );
        }
        header(
            out,
            "janus_cache_requests_total",
            "counter",
            "Requests the static/asset cache handled, by result (coalesced: answered from a concurrent miss's fetch).",
        );
        for (site, m) in &list {
            for (result, c) in [
                ("hit", &m.cache_hits),
                ("coalesced", &m.cache_coalesced),
                ("miss", &m.cache_misses),
            ] {
                let _ = writeln!(
                    out,
                    "janus_cache_requests_total{{site=\"{}\",result=\"{result}\"}} {}",
                    esc(site),
                    c.load(Relaxed)
                );
            }
        }
        per_site(
            out,
            &list,
            "janus_filestore_downloads_total",
            "counter",
            "Files sent from the Odoo filestore (X-Accel-Redirect).",
            |m| m.filestore.load(Relaxed) as i64,
        );
        per_site(
            out,
            &list,
            "janus_websockets_open",
            "gauge",
            "Websocket tunnels open.",
            |m| m.websockets.load(Relaxed),
        );
        header(
            out,
            "janus_odoo_failures_total",
            "counter",
            "Requests Odoo didn't answer: unreachable (502) or timed out (504).",
        );
        for (site, m) in &list {
            for (kind, c) in [("unreachable", &m.unreachable), ("timeout", &m.timeouts)] {
                let _ = writeln!(
                    out,
                    "janus_odoo_failures_total{{site=\"{}\",kind=\"{kind}\"}} {}",
                    esc(site),
                    c.load(Relaxed)
                );
            }
        }
        per_site(
            out,
            &list,
            "janus_maintenance_responses_total",
            "counter",
            "Maintenance pages served (planned 503s: subtract them in 5xx alerts).",
            |m| m.maintenance.load(Relaxed) as i64,
        );

        header(
            out,
            "janus_tls_handshakes_total",
            "counter",
            "Completed TLS handshakes, by version and key exchange.",
        );
        for (i, (version, kx)) in [
            ("TLSv1.3", "post-quantum"),
            ("TLSv1.3", "classic"),
            ("TLSv1.2", "classic"),
        ]
        .iter()
        .enumerate()
        {
            let _ = writeln!(
                out,
                "janus_tls_handshakes_total{{version=\"{version}\",key_exchange=\"{kx}\"}} {}",
                self.handshakes[i].load(Relaxed)
            );
        }
        single(
            out,
            "janus_tls_handshake_failures_total",
            "counter",
            "TLS handshakes that failed or timed out.",
            self.handshake_failures.load(Relaxed),
        );
        single(
            out,
            "janus_connections_total",
            "counter",
            "Client connections accepted (HTTPS and HTTP).",
            self.connections.load(Relaxed),
        );
        single(
            out,
            "janus_connections_open",
            "gauge",
            "Client connections open (HTTPS and HTTP; websockets count while open).",
            self.connections_open.load(Relaxed).max(0) as u64,
        );
        single(
            out,
            "janus_plain_http_requests_total",
            "counter",
            "Requests on the plain-HTTP listener (redirects, ACME challenges).",
            self.plain_http.load(Relaxed),
        );
        header(
            out,
            "janus_refused_total",
            "counter",
            "Requests or connections Janus refused itself, by reason.",
        );
        for (i, r) in Refusal::ALL.iter().enumerate() {
            let _ = writeln!(
                out,
                "janus_refused_total{{reason=\"{}\"}} {}",
                r.label(),
                self.refusals[i].load(Relaxed)
            );
        }
        header(
            out,
            "janus_reloads_total",
            "counter",
            "Config reloads (SIGHUP or the config file changed), by result.",
        );
        let _ = writeln!(
            out,
            "janus_reloads_total{{result=\"ok\"}} {}",
            self.reloads_ok.load(Relaxed)
        );
        let _ = writeln!(
            out,
            "janus_reloads_total{{result=\"failed\"}} {}",
            self.reloads_failed.load(Relaxed)
        );
        header(
            out,
            "janus_certificate_reloads_total",
            "counter",
            "Certificates read again because their files changed, by result.",
        );
        let _ = writeln!(
            out,
            "janus_certificate_reloads_total{{result=\"ok\"}} {}",
            self.cert_reloads_ok.load(Relaxed)
        );
        let _ = writeln!(
            out,
            "janus_certificate_reloads_total{{result=\"failed\"}} {}",
            self.cert_reloads_failed.load(Relaxed)
        );
        header(out, "janus_build_info", "gauge", "Janus version.");
        let _ = writeln!(
            out,
            "janus_build_info{{version=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION")
        );
        let start = self
            .started
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        single(
            out,
            "janus_start_time_seconds",
            "gauge",
            "When Janus started (unix time).",
            start,
        );
    }
}

pub fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

pub fn single(out: &mut String, name: &str, kind: &str, help: &str, v: u64) {
    header(out, name, kind, help);
    let _ = writeln!(out, "{name} {v}");
}

fn per_site(
    out: &mut String,
    list: &[(&str, &SiteMetrics)],
    name: &str,
    kind: &str,
    help: &str,
    v: impl Fn(&SiteMetrics) -> i64,
) {
    header(out, name, kind, help);
    for (site, m) in list {
        let _ = writeln!(out, "{name}{{site=\"{}\"}} {}", esc(site), v(m));
    }
}

/// A Prometheus label value.
pub fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// The site list for [`Metrics::render`]: names of the running config's sites.
pub fn names(sites: &[Arc<crate::site::Site>]) -> Vec<Arc<str>> {
    sites.iter().map(|s| s.name.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_is_cumulative() {
        let h = Histogram::default();
        for ms in [1, 3, 40, 40, 2000, 400_000] {
            h.observe(Duration::from_millis(ms));
        }
        let mut out = String::new();
        h.render(&mut out, "x", "site=\"a\"");
        assert!(
            out.contains("x_bucket{site=\"a\",le=\"0.005\"} 2\n"),
            "{out}"
        );
        assert!(out.contains("x_bucket{site=\"a\",le=\"0.05\"} 4\n"));
        assert!(out.contains("x_bucket{site=\"a\",le=\"2.5\"} 5\n"));
        assert!(out.contains("x_bucket{site=\"a\",le=\"300\"} 5\n"));
        assert!(out.contains("x_bucket{site=\"a\",le=\"+Inf\"} 6\n"));
        assert!(out.contains("x_count{site=\"a\"} 6\n"));
        assert!(out.contains("x_sum{site=\"a\"} 402.084\n"), "{out}");
    }

    #[test]
    fn sites_outlive_reloads_and_removed_ones_disappear() {
        let m = Metrics::default();
        let (a, b): (Arc<str>, Arc<str>) = ("a.test".into(), "b.test".into());
        let done = Done {
            status: 200,
            bytes: 10,
            duration: Duration::from_millis(5),
            upstream: None,
            cache: Some("hit"),
            filestore: false,
        };
        m.site(&a).record(&done);
        m.site(&b).record(&done);
        // A reload builds new sites: same counters.
        m.site(&a).record(&Done {
            status: 404,
            ..done
        });
        let mut out = String::new();
        m.render(&mut out, std::slice::from_ref(&a));
        assert!(
            out.contains("janus_requests_total{site=\"a.test\",code=\"200\"} 1\n"),
            "{out}"
        );
        assert!(out.contains("janus_requests_total{site=\"a.test\",code=\"404\"} 1\n"));
        assert!(out.contains("janus_cache_requests_total{site=\"a.test\",result=\"hit\"} 2\n"));
        assert!(!out.contains("b.test"), "not in the running config");
        assert_eq!(esc("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
