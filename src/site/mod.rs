//! Site table: hostname → site (exact + wildcard suffix index). The HTTP `Host` selects the
//! site; SNI only selects the certificate. Host not covered by the connection cert → `421`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::config::{Cidr, SiteConfig, Upstream};

/// Default wait for Odoo's response headers. Odoo's own `limit_time_real` (120 s by default,
/// workers mode) usually ends slow requests first.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);
/// For endpoints known to be slow.
pub const LONG_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Reports (wkhtmltopdf), exports, imports, attachment uploads.
const LONG_PREFIXES: &[&str] = &[
    "/report/",
    "/web/export/",
    "/base_import/",
    "/web/binary/upload",
    "/mail/attachment/upload",
    "/html_editor/attachment/",
    "/web_editor/attachment/",
    "/web/dataset/call_button",
];
/// Request bodies above this get the long timeout (their upload counts toward it).
const LARGE_BODY: u64 = 8 << 20;

/// Hostname → value, with exact entries and one-label wildcards (`*.erp.example.com`
/// matches `a.erp.example.com`, not `erp.example.com` or `a.b.erp.example.com`).
/// An exact entry beats a wildcard. Keys and lookups are lowercase ASCII.
#[derive(Debug)]
pub struct HostMap<T> {
    exact: HashMap<String, T>,
    /// Keyed by the suffix after `*.`.
    wildcard: HashMap<String, T>,
}

impl<T> Default for HostMap<T> {
    fn default() -> Self {
        Self {
            exact: HashMap::new(),
            wildcard: HashMap::new(),
        }
    }
}

impl<T> HostMap<T> {
    /// `pattern` is `host` or `*.suffix`, already validated and lowercased.
    pub fn insert(&mut self, pattern: &str, value: T) {
        match pattern.strip_prefix("*.") {
            Some(suffix) => self.wildcard.insert(suffix.to_owned(), value),
            None => self.exact.insert(pattern.to_owned(), value),
        };
    }

    /// `host` must be normalized (see [`normalize_host`]).
    pub fn get(&self, host: &str) -> Option<&T> {
        self.exact.get(host).or_else(|| {
            let (_, suffix) = host.split_once('.')?;
            self.wildcard.get(suffix)
        })
    }
}

/// Normalizes a `Host` header / `:authority` / SNI value: drops the port and a trailing dot,
/// lowercases. Returns `None` for anything that isn't a plausible DNS name (IP literals
/// included: Janus only serves named sites).
pub fn normalize_host(raw: &str) -> Option<String> {
    if raw.starts_with('[') {
        return None; // IPv6 literal
    }
    let host = match raw.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return None,
        None => raw,
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    let valid = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
        && !host.split('.').any(str::is_empty);
    valid.then(|| host.to_ascii_lowercase())
}

/// One site, ready to serve: one Odoo instance and the hostnames it answers for.
#[derive(Debug)]
pub struct Site {
    /// First configured domain, for logs.
    pub name: Arc<str>,
    /// Odoo HTTP port.
    pub upstream: Upstream,
    /// Odoo gevent port (websocket / longpolling).
    pub gevent: Upstream,
    /// Whether the gevent port answered the last probe. If not, websocket and longpolling
    /// traffic goes to the main port (Odoo in threaded mode serves both there).
    gevent_up: AtomicBool,
    pub admin_allow: Vec<Cidr>,
    pub max_body: u64,
    /// `[site.timeouts]`, longest prefix first.
    pub timeouts: Vec<(String, Duration)>,
    /// `timeout`, else [`DEFAULT_TIMEOUT`].
    pub default_timeout: Duration,
    pub compress: bool,
    /// Authenticated Origin Pulls: the CA (see `OriginPulls::key`) whose client certificate
    /// a connection must have presented to be served this site.
    pub origin_pull: Option<Arc<str>>,
    /// Where `X-Accel-Redirect: /web/filestore/…` files are; `None`: from Odoo's `X-Sendfile`.
    pub filestore: Option<std::path::PathBuf>,
    /// The site's own error pages (`error_pages`).
    pub pages: crate::pages::Custom,
    /// Whether Odoo's main port answered the last probe.
    http_up: AtomicBool,
    /// Odoo's version, once known (`crate::odoo`).
    odoo_version: std::sync::Mutex<Option<Arc<str>>>,
    /// This site's counters, looked up once (they outlive the `Site`: kept by name).
    metrics: std::sync::OnceLock<Arc<crate::metrics::SiteMetrics>>,
}

impl Site {
    pub fn from_config(cfg: &SiteConfig) -> Self {
        Self {
            name: cfg.domain[0].to_ascii_lowercase().into(),
            upstream: cfg.odoo.clone(),
            gevent: cfg.odoo.with_port(cfg.gevent_port),
            gevent_up: AtomicBool::new(true),
            admin_allow: cfg.admin_paths.allow_from.clone(),
            max_body: cfg.limits.max_body.0,
            timeouts: {
                let mut t: Vec<_> = cfg.timeouts.iter().map(|(p, d)| (p.clone(), d.0)).collect();
                t.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
                t
            },
            default_timeout: cfg.timeout.map_or(DEFAULT_TIMEOUT, |t| t.0),
            compress: cfg.compress,
            origin_pull: cfg.cloudflare_origin_pulls.key(),
            filestore: cfg.filestore.clone(),
            pages: crate::pages::Custom::default(),
            http_up: AtomicBool::new(true),
            odoo_version: std::sync::Mutex::default(),
            metrics: std::sync::OnceLock::new(),
        }
    }

    /// How long Odoo may take to send response headers for `path`: the site's longest
    /// matching `[site.timeouts]` prefix, else the site's `timeout` (5 min by default), at
    /// least 15 min for reports, exports, imports and uploads (also for any large request
    /// body, whose upload is part of the wait).
    pub fn response_timeout(&self, path: &str, body_len: Option<u64>) -> Duration {
        if let Some((_, d)) = self
            .timeouts
            .iter()
            .find(|(p, _)| path.starts_with(p.as_str()))
        {
            return *d;
        }
        if LONG_PREFIXES.iter().any(|p| path.starts_with(p))
            || body_len.is_some_and(|n| n > LARGE_BODY)
        {
            // A site default above 15 min raises these too: they're never shorter.
            LONG_TIMEOUT.max(self.default_timeout)
        } else {
            self.default_timeout
        }
    }

    pub fn metrics(&self, all: &crate::metrics::Metrics) -> Arc<crate::metrics::SiteMetrics> {
        self.metrics.get_or_init(|| all.site(&self.name)).clone()
    }

    pub fn http_up(&self) -> bool {
        self.http_up.load(Ordering::Relaxed)
    }

    pub fn gevent_up(&self) -> bool {
        self.gevent_up.load(Ordering::Relaxed)
    }

    /// Records a probe of the main port; returns the previous state.
    pub fn set_http_up(&self, up: bool) -> bool {
        self.http_up.swap(up, Ordering::Relaxed)
    }

    pub fn odoo_version(&self) -> Option<Arc<str>> {
        self.odoo_version.lock().expect("not poisoned").clone()
    }

    pub fn set_odoo_version(&self, v: Option<Arc<str>>) {
        *self.odoo_version.lock().expect("not poisoned") = v;
    }

    /// Where websocket / longpolling requests go right now.
    pub fn realtime_upstream(&self) -> &Upstream {
        if self.gevent_up.load(Ordering::Relaxed) {
            &self.gevent
        } else {
            &self.upstream
        }
    }

    /// Records a gevent probe result; returns the previous state.
    pub fn set_gevent_up(&self, up: bool) -> bool {
        self.gevent_up.swap(up, Ordering::Relaxed)
    }

    pub fn admin_allowed(&self, ip: std::net::IpAddr) -> bool {
        self.admin_allow.iter().any(|c| c.contains(ip))
    }
}

/// All sites, by hostname.
#[derive(Debug, Default)]
pub struct SiteTable {
    pub sites: Vec<Arc<Site>>,
    by_host: HostMap<usize>,
}

impl SiteTable {
    pub fn build(configs: &[SiteConfig]) -> anyhow::Result<Self> {
        let mut table = Self::default();
        for cfg in configs {
            let idx = table.sites.len();
            let mut site = Site::from_config(cfg);
            if let Some(dir) = &cfg.error_pages {
                site.pages = crate::pages::Custom::load(dir)
                    .map_err(|e| e.context(format!("site `{}`", site.name)))?;
            }
            table.sites.push(Arc::new(site));
            for d in &cfg.domain {
                table.by_host.insert(&d.to_ascii_lowercase(), idx);
            }
        }
        Ok(table)
    }

    pub fn by_name(&self, name: &str) -> Option<&Arc<Site>> {
        self.sites.iter().find(|s| &*s.name == name)
    }

    /// `host` must be normalized.
    pub fn lookup(&self, host: &str) -> Option<&Arc<Site>> {
        self.by_host.get(host).map(|&i| &self.sites[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(extra: &str) -> Site {
        let toml = format!(
            "[[site]]\ndomain = \"a.test\"\nodoo = \"127.0.0.1:8069\"\ncert = \"/a.pem\"\nkey = \"/a.key\"\n{extra}"
        );
        let c = crate::config::Config::from_toml(&toml, &crate::config::CliOverrides::default())
            .unwrap();
        Site::from_config(&c.sites[0])
    }

    #[test]
    fn timeouts() {
        let m = |n: u64| Duration::from_secs(60 * n);
        let plain = site("");
        assert_eq!(plain.response_timeout("/web/dataset/call_kw", None), m(5));
        assert_eq!(
            plain.response_timeout("/report/pdf/sale.report/7", None),
            m(15)
        );
        assert_eq!(
            plain.response_timeout("/web/dataset/call_kw", Some(20 << 20)),
            m(15),
            "large upload"
        );

        // A site default: raises the rest, never lowers the slow endpoints.
        let slow = site("timeout = \"10m\"");
        assert_eq!(slow.response_timeout("/web/dataset/call_kw", None), m(10));
        assert_eq!(slow.response_timeout("/report/pdf/x/1", None), m(15));
        let slower = site("timeout = \"30m\"");
        assert_eq!(slower.response_timeout("/report/pdf/x/1", None), m(30));

        // Prefixes win over both, longest first.
        let both = site(
            "timeout = \"10m\"\n[site.timeouts]\n\"/report/\" = \"1h\"\n\"/report/html/\" = \"2m\"",
        );
        assert_eq!(both.response_timeout("/report/pdf/x/1", None), m(60));
        assert_eq!(both.response_timeout("/report/html/x/1", None), m(2));
        assert_eq!(both.response_timeout("/odoo", None), m(10));
    }

    #[test]
    fn host_normalization() {
        assert_eq!(
            normalize_host("ERP.Example.com").as_deref(),
            Some("erp.example.com")
        );
        assert_eq!(
            normalize_host("erp.example.com:443").as_deref(),
            Some("erp.example.com")
        );
        assert_eq!(
            normalize_host("erp.example.com.").as_deref(),
            Some("erp.example.com")
        );
        assert_eq!(normalize_host("[::1]:443"), None);
        assert_eq!(normalize_host("a..b"), None);
        assert_eq!(normalize_host("a b.com"), None);
        assert_eq!(normalize_host("a.com:"), None);
        assert_eq!(normalize_host(""), None);
    }

    #[test]
    fn exact_beats_wildcard_and_wildcard_is_one_label() {
        let mut m = HostMap::default();
        m.insert("*.erp.example.com", "shared");
        m.insert("big.erp.example.com", "dedicated");
        assert_eq!(m.get("acme.erp.example.com"), Some(&"shared"));
        assert_eq!(m.get("big.erp.example.com"), Some(&"dedicated"));
        assert_eq!(m.get("erp.example.com"), None);
        assert_eq!(m.get("a.b.erp.example.com"), None);
        assert_eq!(m.get("other.com"), None);
    }
}
