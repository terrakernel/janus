//! Configuration: TOML file + CLI flags → validated [`Config`].
//!
//! Every setting has a production-safe default; the config file only overrides.
//! The top-level `domain` / `odoo` keys are shorthand for a single `[[site]]`.

mod acme;
mod log;
mod runtime;
mod types;

pub use acme::{AcmeConfig, state_dir};
pub use log::{AccessDest, AccessFormat, EventDest, Facility, LogConfig};
pub use runtime::{RuntimeConfig, Workers};
pub use types::{ByteSize, Cidr, Timeout, Upstream};

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Deserializer};

/// Odoo HTTP address used when a site doesn't name one.
pub const DEFAULT_ODOO: &str = "127.0.0.1:8069";
/// Odoo's gevent (websocket / longpolling) port, on the same host as the HTTP port.
pub const DEFAULT_GEVENT_PORT: u16 = 8072;
/// Admin listener (dashboard, `/metrics`).
pub const DEFAULT_ADMIN_LISTEN: &str = "127.0.0.1:8099";
/// Unprivileged user Janus switches to when started as root.
pub const DEFAULT_USER: &str = "janus";
/// Default cache memory cap.
pub const DEFAULT_CACHE_MEMORY: u64 = 256 << 20;
/// Largest request body accepted by default.
pub const DEFAULT_MAX_BODY: ByteSize = ByteSize(128 << 20);

#[cfg(target_os = "freebsd")]
pub const DEFAULT_CONFIG_PATH: &str = "/usr/local/etc/janus/janus.toml";
#[cfg(not(target_os = "freebsd"))]
pub const DEFAULT_CONFIG_PATH: &str = "/etc/janus/janus.toml";

/// Flags that override the config file. Global, so they work with every subcommand.
#[derive(Debug, Default, Clone, clap::Args)]
pub struct CliOverrides {
    /// Config file [default: /etc/janus/janus.toml; /usr/local/etc/janus/janus.toml on FreeBSD]
    #[arg(long, global = true, env = "JANUS_CONFIG")]
    pub config: Option<PathBuf>,

    /// Domain to serve (repeatable). Shorthand for a single site.
    #[arg(long = "domain", global = true)]
    pub domains: Vec<String>,

    /// Odoo HTTP address for the shorthand site [default: 127.0.0.1:8069]
    #[arg(long, global = true)]
    pub odoo: Option<Upstream>,

    /// Certificate chain (PEM) for the shorthand site, instead of ACME
    #[arg(long, global = true, requires = "key")]
    pub cert: Option<PathBuf>,

    /// Private key (PEM) for the shorthand site
    #[arg(long, global = true, requires = "cert")]
    pub key: Option<PathBuf>,

    /// HTTPS listen addresses, comma-separated [default: 0.0.0.0:443,[::]:443]
    #[arg(long, global = true, value_delimiter = ',')]
    pub listen_https: Option<Vec<SocketAddr>>,

    /// HTTP listen addresses (redirect to HTTPS), comma-separated [default: 0.0.0.0:80,[::]:80]
    #[arg(long, global = true, value_delimiter = ',')]
    pub listen_http: Option<Vec<SocketAddr>>,

    /// User to switch to after binding ports, when started as root [default: janus]
    #[arg(long, global = true)]
    pub user: Option<String>,

    /// Group to switch to [default: the user's primary group]
    #[arg(long, global = true)]
    pub group: Option<String>,

    /// Keep running as root when started as root (containers that remap root)
    #[arg(long, global = true)]
    pub allow_root: bool,

    /// Directory for ACME account keys and issued certificates
    /// [default: /var/lib/janus; /var/db/janus on FreeBSD]
    #[arg(long, global = true)]
    pub state_dir: Option<PathBuf>,

    /// Contact email for the Let's Encrypt account (optional)
    #[arg(long, global = true)]
    pub acme_email: Option<String>,

    /// Use Let's Encrypt's staging environment (untrusted test certificates)
    #[arg(long, global = true)]
    pub acme_staging: bool,

    /// Access log: "stdout", "off", or an absolute file path [default: stdout]
    #[arg(long, global = true)]
    pub access_log: Option<AccessDest>,

    /// Access log format [default: auto = text on a terminal, JSON otherwise]
    #[arg(long, global = true)]
    pub access_log_format: Option<AccessFormat>,

    /// Tokio worker threads: "auto" or a number
    #[arg(long, global = true)]
    pub workers: Option<Workers>,

    /// Upper bound on the blocking thread pool
    #[arg(long, global = true)]
    pub blocking_threads: Option<usize>,

    /// Pin threads to these CPU IDs, comma-separated (e.g. 2,3,4,5)
    #[arg(long, global = true, value_delimiter = ',')]
    pub cpu_affinity: Option<Vec<usize>>,
}

/// The effective, validated configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// File the config was read from, if any.
    pub source: Option<PathBuf>,
    /// Configured state dir; `None` = the default (see [`state_dir`]).
    pub state_dir: Option<PathBuf>,
    /// User (and group) to switch to when started as root.
    pub user: String,
    pub group: Option<String>,
    pub allow_root: bool,
    pub runtime: RuntimeConfig,
    pub listen: ListenConfig,
    pub tls: TlsConfig,
    pub acme: AcmeConfig,
    pub log: LogConfig,
    pub dashboard: DashboardConfig,
    pub cache: CacheConfig,
    pub throttle: ThrottleConfig,
    pub cloudflare: CloudflareConfig,
    pub sites: Vec<SiteConfig>,
}

// ---------------------------------------------------------------------------
// File format
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    // Single-site shorthand.
    #[serde(default, deserialize_with = "one_or_many")]
    domain: Vec<String>,
    odoo: Option<Upstream>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,

    state_dir: Option<PathBuf>,
    user: Option<String>,
    group: Option<String>,
    #[serde(default)]
    runtime: RuntimeConfig,
    #[serde(default)]
    listen: ListenConfig,
    #[serde(default)]
    tls: TlsConfig,
    #[serde(default)]
    acme: AcmeConfig,
    #[serde(default)]
    log: LogConfig,
    #[serde(default)]
    dashboard: DashboardConfig,
    #[serde(default)]
    cache: CacheConfig,
    #[serde(default)]
    throttle: ThrottleConfig,
    #[serde(default)]
    cloudflare: CloudflareConfig,
    #[serde(default, rename = "site")]
    sites: Vec<SiteConfig>,
}

/// `[listen]`: public listener addresses. Changing them needs a restart.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ListenConfig {
    /// Plain HTTP: redirects to HTTPS (and will serve ACME HTTP-01 challenges).
    /// An empty list turns it off.
    #[serde(deserialize_with = "one_or_many")]
    pub http: Vec<SocketAddr>,
    #[serde(deserialize_with = "one_or_many")]
    pub https: Vec<SocketAddr>,
}

impl Default for ListenConfig {
    fn default() -> Self {
        let addrs = |port: u16| {
            vec![
                SocketAddr::from(([0, 0, 0, 0], port)),
                SocketAddr::from(([0u16; 8], port)),
            ]
        };
        Self {
            http: addrs(80),
            https: addrs(443),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TlsConfig {
    pub mode: TlsMode,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    /// TLS 1.3 + PQC preferred, TLS 1.2 allowed.
    #[default]
    Compat,
    /// Reject TLS 1.2.
    Tls13,
    /// Reject handshakes that don't negotiate a PQC hybrid group.
    PqcOnly,
}

impl std::fmt::Display for TlsMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            TlsMode::Compat => "compat",
            TlsMode::Tls13 => "tls13",
            TlsMode::PqcOnly => "pqc-only",
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DashboardConfig {
    /// `host:port`, `unix:/path/to/socket`, or `off`.
    pub listen: String,
    pub user: Option<String>,
    /// argon2 PHC string, from `janus hash-password`.
    pub password_hash: Option<String>,
    /// Ask for the password on `/metrics` too [default: false, so a local Prometheus can
    /// scrape it]. The dashboard asks whenever a password is set; without one it's served
    /// only on a local listener (loopback or Unix socket).
    pub metrics_auth: bool,
}

impl Default for DashboardConfig {
    fn default() -> Self {
        Self {
            listen: DEFAULT_ADMIN_LISTEN.to_owned(),
            user: None,
            password_hash: None,
            metrics_auth: false,
        }
    }
}

/// Where the admin listener listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminListen {
    Off,
    Tcp(SocketAddr),
    Unix(PathBuf),
}

impl DashboardConfig {
    pub fn listen(&self) -> Result<AdminListen> {
        let s = self.listen.trim();
        if s == "off" {
            return Ok(AdminListen::Off);
        }
        if let Some(path) = s.strip_prefix("unix:") {
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                bail!("[dashboard] listen = \"{s}\": the socket path must be absolute");
            }
            return Ok(AdminListen::Unix(path));
        }
        s.parse().map(AdminListen::Tcp).with_context(|| {
            format!("[dashboard] listen = \"{s}\": expected `ip:port`, `unix:/path` or `off`")
        })
    }

    fn validate(&self) -> Result<()> {
        self.listen()?;
        match (&self.user, &self.password_hash) {
            (Some(_), Some(hash)) => {
                argon2::password_hash::phc::PasswordHash::new(hash).map_err(|e| {
                    anyhow::anyhow!(
                        "[dashboard] password_hash is not a valid argon2 hash ({e}); make one with `janus hash-password`"
                    )
                })?;
            }
            (None, None) => {}
            _ => bail!("[dashboard] needs both `user` and `password_hash` (or neither)"),
        }
        if self.metrics_auth && self.password_hash.is_none() {
            bail!("[dashboard] metrics_auth = true needs `user` and `password_hash`");
        }
        Ok(())
    }

    /// Whether the admin listener can be reached from other machines.
    pub fn remote(&self) -> bool {
        matches!(self.listen(), Ok(AdminListen::Tcp(a)) if !a.ip().is_loopback())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteConfig {
    #[serde(deserialize_with = "one_or_many")]
    pub domain: Vec<String>,
    #[serde(default = "default_odoo")]
    pub odoo: Upstream,
    /// Odoo's gevent port (websocket / longpolling) on the same host [default: 8072].
    #[serde(default = "default_gevent_port")]
    pub gevent_port: u16,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub filestore: Option<PathBuf>,
    pub error_pages: Option<PathBuf>,
    #[serde(default)]
    pub admin_paths: AdminPaths,
    #[serde(default)]
    pub limits: SiteLimits,
    /// How long Odoo may take to answer, for this site [default: 5m]. Known-slow endpoints
    /// (reports, exports, imports, uploads) get at least 15m, or this if it's longer.
    pub timeout: Option<Timeout>,
    /// Path prefix → how long Odoo may take to answer (e.g. `"/report/" = "30m"`). Overrides
    /// `timeout` and the built-in defaults; the longest matching prefix wins.
    #[serde(default)]
    pub timeouts: BTreeMap<String, Timeout>,
    /// Compress responses (brotli/gzip) that Odoo sent uncompressed [default: true].
    #[serde(default = "default_true")]
    pub compress: bool,
    /// Cloudflare's Authenticated Origin Pulls: only connections presenting a client
    /// certificate from Cloudflare. `true`: Cloudflare's shared certificate (proves the
    /// connection comes from Cloudflare, any account); a CA file: your own certificate
    /// uploaded to Cloudflare (proves it's your zone) [default: false].
    #[serde(default)]
    pub cloudflare_origin_pulls: OriginPulls,
}

/// `cloudflare_origin_pulls`: which client certificates a site requires.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum OriginPulls {
    #[default]
    Off,
    /// Cloudflare's shared origin-pull certificate (bundled).
    Cloudflare,
    /// Certificates issued by this CA (PEM), e.g. a per-zone certificate.
    Ca(PathBuf),
}

impl OriginPulls {
    /// Identifies the CA, so a connection verified against it can be matched to a site
    /// (`None`: no client certificate needed).
    pub fn key(&self) -> Option<std::sync::Arc<str>> {
        match self {
            Self::Off => None,
            Self::Cloudflare => Some("cloudflare".into()),
            Self::Ca(p) => Some(format!("ca:{}", p.display()).into()),
        }
    }
}

impl<'de> Deserialize<'de> for OriginPulls {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            On(bool),
            Ca(PathBuf),
        }
        Ok(match Raw::deserialize(d)? {
            Raw::On(false) => Self::Off,
            Raw::On(true) => Self::Cloudflare,
            Raw::Ca(p) => Self::Ca(p),
        })
    }
}

fn default_true() -> bool {
    true
}

/// `[throttle]`: login throttling (see `throttle` module docs).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ThrottleConfig {
    pub enabled: bool,
    /// Never throttled (offices, monitoring, integrations).
    pub allow_from: Vec<Cidr>,
    /// Failed logins from one IP (IPv6: /64) within 15 min before it's blocked [default: 5].
    pub ip_failures: u32,
    /// Failed logins for one account within 15 min before it's locked [default: 10].
    pub login_failures: u32,
    /// Requests per IP per minute that reach Odoo; bursts of a tenth of it [default: 6000;
    /// 0 = off].
    pub requests_per_minute: u32,
    /// Requests per IP inside Odoo at once; more wait in line [default: 32; 0 = off].
    pub max_concurrent: u32,
    /// Open connections per IP [default: 1000; 0 = off].
    pub max_connections: u32,
    /// Block addresses that probe for paths Odoo doesn't have (`/.env`, `/wp-login.php`)
    /// [default: true].
    pub block_scanners: bool,
    /// With `block_scanners`: different paths Odoo answers `404` for within a minute that
    /// block an address as a scanner trying URLs [default: 100; at most 1000; 0 = off].
    pub not_found_per_minute: u32,
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_from: Vec::new(),
            ip_failures: 5,
            login_failures: 10,
            requests_per_minute: 6000,
            max_concurrent: 32,
            max_connections: 1000,
            block_scanners: true,
            not_found_per_minute: 100,
        }
    }
}

/// `[cloudflare]`: see the `cloudflare` module docs.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CloudflareConfig {
    pub mode: CloudflareMode,
    /// Refresh Cloudflare's IP ranges daily once Cloudflare is in use [default: true].
    pub refresh: bool,
}

impl Default for CloudflareConfig {
    fn default() -> Self {
        Self {
            mode: CloudflareMode::Auto,
            refresh: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CloudflareMode {
    /// Requests from Cloudflare's addresses carry the visitor's IP in `CF-Connecting-IP`.
    #[default]
    Auto,
    /// Like `auto`, and connections from anywhere else (except loopback) are refused.
    Only,
    /// Never trust Cloudflare's headers.
    Off,
}

/// `[cache]`: in-memory cache for static files and asset bundles.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CacheConfig {
    /// Memory cap; `"0"` turns the cache off [default: 256MiB].
    pub memory: ByteSize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            memory: ByteSize(DEFAULT_CACHE_MEMORY),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AdminPaths {
    /// IPs / CIDRs allowed to reach `/web/database/*` and the `db` RPC service.
    pub allow_from: Vec<Cidr>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SiteLimits {
    /// Size string (e.g. `"512MiB"`).
    pub max_body: ByteSize,
}

impl Default for SiteLimits {
    fn default() -> Self {
        Self {
            max_body: DEFAULT_MAX_BODY,
        }
    }
}

impl SiteConfig {
    /// Whether this site's certificate comes from ACME (no `cert`/`key` files).
    pub fn uses_acme(&self) -> bool {
        self.cert.is_none()
    }
}

impl Config {
    pub fn uses_acme(&self) -> bool {
        self.sites.iter().any(SiteConfig::uses_acme)
    }
}

fn default_odoo() -> Upstream {
    DEFAULT_ODOO.parse().expect("valid default")
}

fn default_gevent_port() -> u16 {
    DEFAULT_GEVENT_PORT
}

/// Accepts `"a.example.com"` or `["a.example.com", "b.example.com"]`.
fn one_or_many<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw<T> {
        One(T),
        Many(Vec<T>),
    }
    Ok(match Raw::deserialize(d)? {
        Raw::One(s) => vec![s],
        Raw::Many(v) => v,
    })
}

// ---------------------------------------------------------------------------
// Loading and validation
// ---------------------------------------------------------------------------

impl Config {
    /// Loads the config file (explicit, or the default path if present), applies
    /// CLI overrides, and validates the result.
    pub fn load(cli: &CliOverrides) -> Result<Self> {
        let (file, source) = match &cli.config {
            Some(path) => (read_file(path)?, Some(path.clone())),
            None => {
                let path = Path::new(DEFAULT_CONFIG_PATH);
                if path.exists() {
                    (read_file(path)?, Some(path.to_owned()))
                } else {
                    (FileConfig::default(), None)
                }
            }
        };
        Self::from_file(file, source, cli)
    }

    /// Parses TOML text.
    #[cfg(test)]
    pub fn from_toml(text: &str, cli: &CliOverrides) -> Result<Self> {
        let file: FileConfig = toml::from_str(text)?;
        Self::from_file(file, None, cli)
    }

    fn from_file(
        mut file: FileConfig,
        source: Option<PathBuf>,
        cli: &CliOverrides,
    ) -> Result<Self> {
        // CLI shorthand replaces the file's shorthand.
        if !cli.domains.is_empty() {
            file.domain = cli.domains.clone();
        }
        if cli.odoo.is_some() {
            file.odoo = cli.odoo.clone();
        }
        if cli.cert.is_some() {
            file.cert = cli.cert.clone();
            file.key = cli.key.clone();
        }
        if let Some(addrs) = &cli.listen_https {
            file.listen.https = addrs.clone();
        }
        if let Some(addrs) = &cli.listen_http {
            file.listen.http = addrs.clone();
        }
        if cli.state_dir.is_some() {
            file.state_dir = cli.state_dir.clone();
        }
        if cli.user.is_some() {
            file.user = cli.user.clone();
        }
        if cli.group.is_some() {
            file.group = cli.group.clone();
        }
        if cli.acme_email.is_some() {
            file.acme.email = cli.acme_email.clone();
        }
        if cli.acme_staging {
            file.acme.staging = true;
        }
        if let Some(dest) = &cli.access_log {
            file.log.access = dest.clone();
        }
        if let Some(f) = cli.access_log_format {
            file.log.access_format = f;
        }
        if let Some(w) = cli.workers {
            file.runtime.workers = w;
        }
        if let Some(n) = cli.blocking_threads {
            file.runtime.blocking_threads = n;
        }
        if cli.cpu_affinity.is_some() {
            file.runtime.cpu_affinity = cli.cpu_affinity.clone();
        }

        let has_shorthand = !file.domain.is_empty()
            || file.odoo.is_some()
            || file.cert.is_some()
            || file.key.is_some();
        let sites = match (has_shorthand, file.sites.is_empty()) {
            (true, false) => bail!(
                "top-level `domain`/`odoo`/`cert`/`key` (or --domain/--odoo) can't be combined with [[site]] blocks; \
                 move them into a [[site]]"
            ),
            (true, true) => {
                if file.domain.is_empty() {
                    bail!(
                        "`odoo` is set but no `domain`: pass --domain or set `domain` in the config"
                    );
                }
                vec![SiteConfig {
                    domain: file.domain,
                    odoo: file.odoo.unwrap_or_else(default_odoo),
                    gevent_port: DEFAULT_GEVENT_PORT,
                    cert: file.cert,
                    key: file.key,
                    filestore: None,
                    error_pages: None,
                    admin_paths: AdminPaths::default(),
                    limits: SiteLimits::default(),
                    timeout: None,
                    timeouts: BTreeMap::new(),
                    compress: true,
                    cloudflare_origin_pulls: OriginPulls::Off,
                }]
            }
            (false, false) => file.sites,
            (false, true) => bail!(
                "no site configured: run `janus --domain erp.example.com --odoo 127.0.0.1:8069`, \
                 or add [[site]] blocks to the config file"
            ),
        };

        let config = Config {
            source,
            state_dir: file.state_dir,
            user: file.user.unwrap_or_else(|| DEFAULT_USER.to_owned()),
            group: file.group,
            allow_root: cli.allow_root,
            runtime: file.runtime,
            listen: file.listen,
            tls: file.tls,
            acme: file.acme,
            log: file.log,
            dashboard: file.dashboard,
            cache: file.cache,
            throttle: file.throttle,
            cloudflare: file.cloudflare,
            sites,
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        self.runtime.validate()?;
        if self.listen.https.is_empty() {
            bail!("[listen] https is empty: Janus needs at least one HTTPS listener");
        }
        self.acme.validate()?;
        self.dashboard.validate()?;
        if let Some(site) = self.sites.iter().find(|s| s.uses_acme())
            && self.listen.http.is_empty()
        {
            bail!(
                "site `{}` gets its certificate from ACME (HTTP-01), which needs the plain-HTTP \
                 listener: [listen] http is empty. Enable it, or set `cert`/`key` for the site",
                site.domain[0]
            );
        }

        let mut seen = HashSet::new();
        for (i, site) in self.sites.iter().enumerate() {
            let label = site
                .domain
                .first()
                .map(String::as_str)
                .unwrap_or("<no domain>");
            if site.domain.is_empty() {
                bail!("[[site]] #{} has no `domain`", i + 1);
            }
            for d in &site.domain {
                let d = d.to_ascii_lowercase();
                validate_domain(&d).with_context(|| format!("site `{label}`"))?;
                if !seen.insert(d.clone()) {
                    bail!("domain `{d}` is listed in more than one site");
                }
            }
            match (&site.cert, &site.key) {
                (Some(_), None) | (None, Some(_)) => {
                    bail!("site `{label}`: `cert` and `key` must be set together")
                }
                _ => {}
            }
            let has_wildcard = site.domain.iter().any(|d| d.starts_with("*."));
            if has_wildcard && site.cert.is_none() {
                bail!(
                    "site `{label}`: wildcard domains need `cert`/`key` files in v1 \
                     (e.g. a Cloudflare Origin CA wildcard cert); built-in ACME is HTTP-01 only"
                );
            }
        }
        // Wildcards match exactly one label (`*.a.com` matches `x.a.com`, not `x.y.a.com`),
        // as in certificates, so distinct wildcard domains can never overlap. An exact domain
        // inside a wildcard's range (`x.a.com` next to `*.a.com`) is allowed: exact wins.
        Ok(())
    }
}

fn read_file(path: &Path) -> Result<FileConfig> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

fn validate_domain(d: &str) -> Result<()> {
    let host = d.strip_prefix("*.").unwrap_or(d);
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if host.len() > 253 || !host.contains('.') || !host.split('.').all(label_ok) {
        bail!("invalid domain `{d}` (expected e.g. `erp.example.com` or `*.erp.example.com`)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli() -> CliOverrides {
        CliOverrides::default()
    }

    #[test]
    fn shorthand_from_cli_only() {
        let c = CliOverrides {
            domains: vec!["erp.example.com".into()],
            ..cli()
        };
        let cfg = Config::from_toml("", &c).unwrap();
        assert_eq!(cfg.sites.len(), 1);
        assert_eq!(cfg.sites[0].odoo.authority().as_str(), DEFAULT_ODOO);
        assert_eq!(cfg.sites[0].gevent_port, DEFAULT_GEVENT_PORT);
        assert_eq!(cfg.sites[0].limits.max_body, DEFAULT_MAX_BODY);
        assert_eq!(cfg.listen.https.len(), 2);
        assert_eq!(cfg.tls.mode, TlsMode::Compat);
        assert_eq!(cfg.dashboard.listen, DEFAULT_ADMIN_LISTEN);
    }

    #[test]
    fn dashboard_settings() {
        let parse =
            |d: &str| Config::from_toml(&format!("domain = \"a.test\"\n[dashboard]\n{d}"), &cli());
        let listen = |d: &str| parse(d).unwrap().dashboard.listen().unwrap();
        assert_eq!(
            listen(""),
            AdminListen::Tcp("127.0.0.1:8099".parse().unwrap())
        );
        assert_eq!(listen("listen = \"off\""), AdminListen::Off);
        assert_eq!(
            listen("listen = \"unix:/run/janus/admin.sock\""),
            AdminListen::Unix("/run/janus/admin.sock".into())
        );
        assert!(parse("listen = \"unix:admin.sock\"").is_err());
        assert!(parse("listen = \"localhost\"").is_err());
        assert!(
            parse("user = \"admin\"").is_err(),
            "user without a password"
        );
        assert!(
            parse("user = \"admin\"\npassword_hash = \"secret\"").is_err(),
            "not a hash"
        );
        assert!(
            parse("metrics_auth = true").is_err(),
            "no password to ask for"
        );
        let hash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$ldS1Tnu0d4HGIdusN3ixuu3gxwhBkkO1IwXbkILxL0k";
        assert!(
            parse(&format!(
                "user = \"admin\"\npassword_hash = \"{hash}\"\nmetrics_auth = true"
            ))
            .is_ok()
        );
        assert!(!parse("").unwrap().dashboard.remote());
        assert!(
            parse("listen = \"0.0.0.0:8099\"")
                .unwrap()
                .dashboard
                .remote()
        );
    }

    #[test]
    fn no_site_is_an_error() {
        assert!(Config::from_toml("", &cli()).is_err());
    }

    #[test]
    fn shorthand_and_sites_dont_mix() {
        let text = r#"
            domain = "a.example.com"
            [[site]]
            domain = "b.example.com"
        "#;
        assert!(Config::from_toml(text, &cli()).is_err());
    }

    #[test]
    fn duplicate_domain_rejected() {
        let text = r#"
            [[site]]
            domain = "a.example.com"
            [[site]]
            domain = ["b.example.com", "A.example.com"]
        "#;
        assert!(Config::from_toml(text, &cli()).is_err());
    }

    #[test]
    fn wildcard_needs_cert() {
        let text = r#"
            [[site]]
            domain = "*.erp.example.com"
        "#;
        assert!(Config::from_toml(text, &cli()).is_err());
    }

    #[test]
    fn bad_domains_rejected() {
        for d in [
            "..",
            "a..b.com",
            "a/b.com",
            "*.*.a.com",
            "a.com:443",
            "a b.com",
            "nodot",
        ] {
            let text = format!("domain = \"{d}\"\n");
            assert!(Config::from_toml(&text, &cli()).is_err(), "{d}");
        }
    }

    #[test]
    fn unknown_keys_rejected() {
        let text = r#"
            domain = "a.example.com"
            [runtime]
            worker = 4
        "#;
        assert!(Config::from_toml(text, &cli()).is_err());
    }

    #[test]
    fn example_config_parses() {
        let cfg = Config::from_toml(include_str!("../../examples/janus.toml"), &cli()).unwrap();
        assert_eq!(cfg.sites.len(), 2);
        assert_eq!(cfg.tls.mode, TlsMode::Tls13);
        assert_eq!(cfg.runtime.workers, Workers::Fixed(4.try_into().unwrap()));
    }

    #[test]
    fn site_values_are_parsed() {
        let text = r#"
            [listen]
            https = "127.0.0.1:8443"
            http = []
            [[site]]
            domain = "a.example.com"
            odoo = "http://10.0.0.6"
            cert = "a.pem"
            key = "a.key"
            gevent_port = 9072
            admin_paths.allow_from = ["203.0.113.0/24", "10.0.0.7"]
            limits.max_body = "512MiB"
        "#;
        let cfg = Config::from_toml(text, &cli()).unwrap();
        let site = &cfg.sites[0];
        assert_eq!(site.odoo.authority().as_str(), "10.0.0.6:8069");
        assert_eq!(site.gevent_port, 9072);
        assert_eq!(site.admin_paths.allow_from.len(), 2);
        assert_eq!(site.limits.max_body, ByteSize(512 << 20));
        assert_eq!(cfg.listen.https, vec!["127.0.0.1:8443".parse().unwrap()]);
        assert!(cfg.listen.http.is_empty());

        for bad in [
            r#"odoo = "https://x:443""#,
            r#"limits.max_body = "lots""#,
            r#"admin_paths.allow_from = ["10.0.0.0/40"]"#,
        ] {
            let text = format!("[[site]]\ndomain = \"a.example.com\"\n{bad}\n");
            assert!(Config::from_toml(&text, &cli()).is_err(), "{bad}");
        }
    }

    #[test]
    fn log_settings() {
        let text = "domain = \"a.example.com\"\n[log]\naccess = \"/var/log/janus/access.log\"\naccess_format = \"combined\"\n";
        let cfg = Config::from_toml(text, &cli()).unwrap();
        assert_eq!(
            cfg.log.access,
            AccessDest::File("/var/log/janus/access.log".into())
        );
        assert_eq!(cfg.log.access_format, AccessFormat::Combined);
        let c = CliOverrides {
            access_log: Some(AccessDest::Off),
            ..cli()
        };
        assert_eq!(
            Config::from_toml(text, &c).unwrap().log.access,
            AccessDest::Off
        );
        for bad in ["access = \"relative.log\"", "access_format = \"apache\""] {
            let text = format!("domain = \"a.example.com\"\n[log]\n{bad}\n");
            assert!(Config::from_toml(&text, &cli()).is_err(), "{bad}");
        }
    }

    #[test]
    fn acme_needs_http_listener() {
        let text = "domain = \"a.example.com\"\n[listen]\nhttp = []\n";
        assert!(Config::from_toml(text, &cli()).is_err());
        let text =
            "domain = \"a.example.com\"\ncert = \"a.pem\"\nkey = \"a.key\"\n[listen]\nhttp = []\n";
        assert!(Config::from_toml(text, &cli()).is_ok());
    }

    #[test]
    fn acme_cli_overrides() {
        let c = CliOverrides {
            domains: vec!["erp.example.com".into()],
            acme_staging: true,
            acme_email: Some("ops@example.com".into()),
            state_dir: Some("/tmp/janus-state".into()),
            ..cli()
        };
        let cfg = Config::from_toml("", &c).unwrap();
        assert!(cfg.uses_acme());
        assert_eq!(cfg.acme.directory_id(), "letsencrypt-staging");
        assert_eq!(cfg.acme.email.as_deref(), Some("ops@example.com"));
        assert_eq!(
            cfg.state_dir.as_deref(),
            Some(Path::new("/tmp/janus-state"))
        );
    }

    #[test]
    fn cli_overrides_runtime() {
        let c = CliOverrides {
            domains: vec!["erp.example.com".into()],
            workers: Some("2".parse().unwrap()),
            cpu_affinity: Some(vec![0, 1]),
            ..cli()
        };
        let cfg = Config::from_toml("[runtime]\nworkers = 8\n", &c).unwrap();
        assert_eq!(cfg.runtime.workers, Workers::Fixed(2.try_into().unwrap()));
        assert_eq!(cfg.runtime.cpu_affinity, Some(vec![0, 1]));
    }
}
