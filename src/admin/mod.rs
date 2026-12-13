//! Admin listener (default `127.0.0.1:8099`): the dashboard, Prometheus `/metrics`,
//! `/health`. Plain HTTP/1.1 on hyper, no framework: a `match` on the path.
//!
//! Basic auth with the argon2 hash from `[dashboard]`, read per request (so a reload
//! changes the password). `/metrics` asks for it only with `metrics_auth = true`.
//!
//! The dashboard (`/`, `/assets/*`, `/api/*`): one page built into the binary (no external
//! files: works offline), its data as JSON, live updates over SSE (`/api/live`, every 5 s).
//! Without a password it's served only on a local listener (loopback or Unix socket), and
//! then only to a `Host` that is `localhost` or an IP address, so a web page can't reach it
//! through DNS rebinding.

use std::convert::Infallible;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use argon2::password_hash::PasswordVerifier;
use argon2::password_hash::phc::PasswordHash;
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

use crate::body::Body;
use crate::config::{AdminListen, DashboardConfig};
use crate::metrics::{self, esc, header as help};
use crate::proxy::Proxy;
use crate::runtime::Shared;

/// A verified password is remembered this long, so a scraper or the dashboard doesn't
/// cost an argon2 hash (tens of milliseconds) per request.
const REMEMBER: Duration = Duration::from_secs(10 * 60);
/// Answering a wrong password is slowed down by this much.
const WRONG_PASSWORD_DELAY: Duration = Duration::from_secs(1);

pub enum Listener {
    Tcp(TcpListener),
    Unix(UnixListener),
}

impl Listener {
    /// Binds `[dashboard] listen` (`None` for `off`). A Unix socket is made group-accessible
    /// (`0660`) and, when Janus drops root, handed to that user.
    pub fn bind(cfg: &DashboardConfig, owner: Option<(u32, u32)>) -> Result<Option<Self>> {
        Ok(match cfg.listen()? {
            AdminListen::Off => None,
            AdminListen::Tcp(addr) => {
                let std = std::net::TcpListener::bind(addr)
                    .with_context(|| format!("binding the admin listener {addr}"))?;
                std.set_nonblocking(true)?;
                Some(Self::Tcp(TcpListener::from_std(std)?))
            }
            AdminListen::Unix(path) => Some(Self::Unix(bind_unix(&path, owner)?)),
        })
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Tcp(l) => l
                .local_addr()
                .map_or_else(|_| "?".into(), |a| a.to_string()),
            Self::Unix(l) => l
                .local_addr()
                .ok()
                .and_then(|a| a.as_pathname().map(|p| format!("unix:{}", p.display())))
                .unwrap_or_else(|| "unix:?".into()),
        }
    }
}

fn bind_unix(path: &Path, owner: Option<(u32, u32)>) -> Result<UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    // A socket left by an earlier run is removed; anything else at that path is not ours.
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path)
            .with_context(|| format!("removing the old socket {}", path.display()))?,
        Ok(_) => bail!(
            "[dashboard] listen: {} exists and is not a socket",
            path.display()
        ),
        Err(_) => {}
    }
    let l = UnixListener::bind(path)
        .with_context(|| format!("binding the admin socket {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    if let Some((uid, gid)) = owner {
        nix::unistd::chown(path, Some(uid.into()), Some(gid.into()))
            .with_context(|| format!("handing {} to the service user", path.display()))?;
    }
    Ok(l)
}

/// Serves the admin listener until shutdown.
pub async fn serve(listener: Listener, shared: Shared, proxy: Arc<Proxy>) {
    let local = match &listener {
        Listener::Tcp(l) => l.local_addr().is_ok_and(|a| a.ip().is_loopback()),
        Listener::Unix(_) => true,
    };
    let admin = Arc::new(Admin {
        shared,
        proxy: proxy.clone(),
        auth: Auth::default(),
        local,
    });
    info!(listen = %listener.describe(), "admin listener (/metrics) started");
    loop {
        let shutdown = proxy.shutdown.cancelled();
        match &listener {
            Listener::Tcp(l) => tokio::select! {
                r = l.accept() => match r {
                    Ok((io, _)) => spawn_conn(&admin, io),
                    Err(e) => backoff(e).await,
                },
                () = shutdown => return,
            },
            Listener::Unix(l) => tokio::select! {
                r = l.accept() => match r {
                    Ok((io, _)) => spawn_conn(&admin, io),
                    Err(e) => backoff(e).await,
                },
                () = shutdown => return,
            },
        }
    }
}

async fn backoff(e: std::io::Error) {
    warn!(error = %e, "admin listener: accept failed");
    tokio::time::sleep(Duration::from_millis(100)).await;
}

fn spawn_conn<I>(admin: &Arc<Admin>, io: I)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let a = admin.clone();
    let svc = service_fn(move |req| {
        let a = a.clone();
        async move { Ok::<_, Infallible>(a.handle(req).await) }
    });
    let shutdown = admin.proxy.shutdown.clone();
    admin.proxy.tasks.spawn(async move {
        let conn = hyper::server::conn::http1::Builder::new()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(Duration::from_secs(10))
            .serve_connection(TokioIo::new(io), svc);
        tokio::pin!(conn);
        let r = tokio::select! {
            r = conn.as_mut() => r,
            () = shutdown.cancelled() => {
                conn.as_mut().graceful_shutdown();
                conn.await
            }
        };
        if let Err(e) = r {
            debug!(error = %e, "admin connection ended with error");
        }
    });
}

struct Admin {
    shared: Shared,
    proxy: Arc<Proxy>,
    auth: Auth,
    /// Listening on loopback or a Unix socket.
    local: bool,
}

const INDEX: &str = include_str!("ui/index.html");
const APP_JS: &str = include_str!("ui/app.js");
const APP_CSS: &str = include_str!("ui/app.css");

impl Admin {
    async fn handle(self: &Arc<Self>, req: Request<Incoming>) -> Response<Body> {
        let cfg = self.shared.load().config.dashboard.clone();
        if req.method() == Method::POST && req.uri().path() == "/api/maintenance" {
            if let Some(refused) = self.dashboard_gate(&cfg, &req).await {
                return refused;
            }
            return self.set_maintenance(req).await;
        }
        if !matches!(*req.method(), Method::GET | Method::HEAD) {
            return text(StatusCode::METHOD_NOT_ALLOWED, "only GET and HEAD\n");
        }
        let resp = match req.uri().path() {
            // For load balancers and service managers: Janus itself is up.
            "/health" => text(StatusCode::OK, "ok\n"),
            "/metrics" => {
                if cfg.metrics_auth
                    && let Some(refused) = self.auth.check(&cfg, req.headers()).await
                {
                    return refused;
                }
                let mut r = text(StatusCode::OK, self.render());
                r.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
                );
                r
            }
            path @ ("/" | "/assets/app.js" | "/assets/app.css" | "/api/state" | "/api/history"
            | "/api/live") => {
                if let Some(refused) = self.dashboard_gate(&cfg, &req).await {
                    return refused;
                }
                let site = self.site_param(&req);
                match path {
                    "/" => asset(INDEX, "text/html; charset=utf-8"),
                    "/assets/app.js" => asset(APP_JS, "text/javascript; charset=utf-8"),
                    "/assets/app.css" => asset(APP_CSS, "text/css; charset=utf-8"),
                    "/api/state" => json_response(&self.state(site.as_deref())),
                    "/api/history" => {
                        let range = query(&req, "range")
                            .and_then(|r| metrics::history::Range::parse(&r))
                            .unwrap_or(metrics::history::Range::Hour);
                        json_response(&self.proxy.metrics.history.series(range, site.as_deref()))
                    }
                    _ => self.live(site),
                }
            }
            _ => text(StatusCode::NOT_FOUND, "not found\n"),
        };
        if req.method() == Method::HEAD {
            let (parts, _) = resp.into_parts();
            return Response::from_parts(parts, crate::body::empty());
        }
        resp
    }

    /// Who may see the dashboard: with a password, whoever has it; without one, only a
    /// local listener, and only for a `Host` a DNS-rebinding page can't produce.
    async fn dashboard_gate(
        &self,
        cfg: &DashboardConfig,
        req: &Request<Incoming>,
    ) -> Option<Response<Body>> {
        if cfg.password_hash.is_some() {
            return self.auth.check(cfg, req.headers()).await;
        }
        if !self.local {
            return Some(text(
                StatusCode::FORBIDDEN,
                "The dashboard needs a password when the admin listener can be reached from other \
                 machines. Run `janus hash-password` and set `user` and `password_hash` under \
                 [dashboard], or listen on 127.0.0.1 and use an SSH tunnel.\n",
            ));
        }
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("localhost");
        if !local_host_name(host) {
            return Some(text(
                StatusCode::FORBIDDEN,
                "Open the dashboard as http://localhost:<port>/ or by IP address (or set a password).\n",
            ));
        }
        None
    }

    /// `?site=`, if it names a site of the running config.
    fn site_param(&self, req: &Request<Incoming>) -> Option<String> {
        let name = query(req, "site")?;
        self.shared
            .load()
            .sites
            .sites
            .iter()
            .any(|s| *s.name == *name)
            .then_some(name)
    }

    /// What the dashboard shows besides the charts.
    fn state(&self, site: Option<&str>) -> serde_json::Value {
        use serde_json::json;
        let rt = self.shared.load();
        let p = &self.proxy;
        let history = &p.metrics.history;
        let five_min = Duration::from_secs(300);
        let sites: Vec<_> = rt
            .sites
            .sites
            .iter()
            .map(|s| {
                let domains = rt
                    .config
                    .sites
                    .iter()
                    .find(|c| c.domain.first().is_some_and(|d| **d == *s.name))
                    .map(|c| c.domain.clone())
                    .unwrap_or_default();
                json!({
                    "name": &*s.name,
                    "domains": domains,
                    "odoo": s.upstream.to_string(),
                    "gevent": s.gevent.to_string(),
                    "odoo_up": s.http_up(),
                    "odoo_version": s.odoo_version().as_deref(),
                    "gevent_up": s.gevent_up(),
                    "cert_expiry": rt.certs.not_after(&s.name),
                    "websockets": s.metrics(&p.metrics).websockets.load(std::sync::atomic::Ordering::Relaxed).max(0),
                    "recent": history.recent(Some(&s.name), five_min),
                    "maintenance": p.maintenance.active().get(&s.name),
                    "admin_allow": rt.config.sites.iter()
                        .find(|c| c.domain.first().is_some_and(|d| **d == *s.name))
                        .map(|c| c.admin_paths.allow_from.iter().map(ToString::to_string).collect::<Vec<_>>())
                        .unwrap_or_default(),
                })
            })
            .collect();
        let cache = p.cache.stats();
        let (tracked, blocked) = p.limits.stats(Instant::now());
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "started": p.metrics.started(),
            "now": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
            "site": site,
            "sites": sites,
            "recent": history.recent(site, five_min),
            "tls_hour": history.recent(None, Duration::from_secs(3600)),
            "cache": { "entries": cache.entries, "bytes": cache.bytes, "capacity": rt.config.cache.memory.0 },
            "addresses": {
                "tracked": tracked,
                "blocked": blocked,
                "shared": p.throttle.shared_addresses(Instant::now()),
            },
            "events": crate::logging::recent::recent().json(50),
        })
    }

    /// `POST /api/maintenance` `{"site": "…", "on": true, "message": "…"}` from the dashboard.
    /// Cross-site requests can't make it: it needs a JSON body and the `X-Janus` header (a
    /// browser asks first, with a preflight Janus never approves) and a same-origin `Origin`.
    async fn set_maintenance(&self, req: Request<Incoming>) -> Response<Body> {
        let h = req.headers();
        let host = h
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let same_origin = h
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .is_none_or(|o| o.strip_prefix("http://").is_some_and(|rest| rest == host));
        let json = h
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes().starts_with(b"application/json"));
        if h.get("x-janus").is_none() || !json || !same_origin {
            return text(StatusCode::FORBIDDEN, "not from the dashboard\n");
        }
        let body = match http_body_util::Limited::new(req.into_body(), 4096)
            .collect()
            .await
        {
            Ok(b) => b.to_bytes(),
            Err(_) => return text(StatusCode::PAYLOAD_TOO_LARGE, "too large\n"),
        };
        #[derive(serde::Deserialize)]
        struct Ask {
            site: String,
            on: bool,
            message: Option<String>,
        }
        let Ok(ask) = serde_json::from_slice::<Ask>(&body) else {
            return text(
                StatusCode::BAD_REQUEST,
                "expected {\"site\", \"on\", \"message\"}\n",
            );
        };
        if self.shared.load().sites.by_name(&ask.site).is_none() {
            return text(StatusCode::NOT_FOUND, "no such site\n");
        }
        let entry = if ask.on {
            // Keep the addresses `janus maintenance --allow` gave, if it's already on.
            let allow = self
                .proxy
                .maintenance
                .active()
                .get(&ask.site)
                .map(|e| e.allow.clone())
                .unwrap_or_default();
            match crate::maintenance::entry(ask.message, &allow) {
                Ok(e) => Some(e),
                Err(e) => return text(StatusCode::BAD_REQUEST, format!("{e:#}\n")),
            }
        } else {
            None
        };
        let m = self.proxy.maintenance.clone();
        let site = ask.site.clone();
        match tokio::task::spawn_blocking(move || m.set(&site, entry)).await {
            Ok(Ok(())) => json_response(&serde_json::json!({ "site": ask.site, "on": ask.on })),
            Ok(Err(e)) => text(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}\n")),
            Err(_) => text(StatusCode::INTERNAL_SERVER_ERROR, "failed\n"),
        }
    }

    /// `/api/live`: an SSE stream with the newest point and the state, every 5 s, until the
    /// client leaves or Janus shuts down.
    fn live(self: &Arc<Self>, site: Option<String>) -> Response<Body> {
        use futures_util::StreamExt;
        let rx = self.proxy.metrics.ticks.subscribe();
        let first = Bytes::from_static(b": live\nretry: 5000\n\n");
        let admin = self.clone();
        let ticks = futures_util::stream::unfold(rx, move |mut rx| {
            let admin = admin.clone();
            let site = site.clone();
            async move {
                loop {
                    let tick = tokio::select! {
                        r = rx.recv() => r,
                        () = admin.proxy.shutdown.cancelled() => return None,
                    };
                    match tick {
                        Ok(tick) => {
                            let data = serde_json::json!({
                                "t": tick.t,
                                "minute": tick.minute,
                                "point": admin.proxy.metrics.history.latest(site.as_deref()),
                                "state": admin.state(site.as_deref()),
                            });
                            let frame = format!("event: tick\ndata: {data}\n\n");
                            return Some((Bytes::from(frame), rx));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                    }
                }
            }
        });
        let stream = futures_util::stream::once(async move { first })
            .chain(ticks)
            .map(|b| Ok::<_, crate::body::BoxError>(hyper::body::Frame::data(b)));
        let mut r = Response::new(BodyExt::boxed(http_body_util::StreamBody::new(stream)));
        let h = r.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        r
    }

    /// Everything for `/metrics`: the counters, plus what's read from the running state.
    fn render(&self) -> String {
        let rt = self.shared.load();
        let mut out = String::with_capacity(32 << 10);
        let p = &self.proxy;
        p.metrics.render(&mut out, &metrics::names(&rt.sites.sites));

        help(
            &mut out,
            "janus_maintenance",
            "gauge",
            "Whether the site is in maintenance mode (visitors get 503).",
        );
        let maint = p.maintenance.active();
        for s in &rt.sites.sites {
            let _ = writeln!(
                out,
                "janus_maintenance{{site=\"{}\"}} {}",
                esc(&s.name),
                u8::from(maint.get(&s.name).is_some())
            );
        }
        help(
            &mut out,
            "janus_odoo_up",
            "gauge",
            "Whether Odoo accepted a connection at the last probe (every 30s), by site and port (http: the main port; gevent: websockets).",
        );
        for s in &rt.sites.sites {
            let site = esc(&s.name);
            let _ = writeln!(
                out,
                "janus_odoo_up{{site=\"{site}\",port=\"http\"}} {}",
                u8::from(s.http_up())
            );
            let _ = writeln!(
                out,
                "janus_odoo_up{{site=\"{site}\",port=\"gevent\"}} {}",
                u8::from(s.gevent_up())
            );
        }
        help(
            &mut out,
            "janus_odoo_version_info",
            "gauge",
            "Odoo's version, by site (always 1; absent until Odoo has said it).",
        );
        for s in &rt.sites.sites {
            if let Some(v) = s.odoo_version() {
                let _ = writeln!(
                    out,
                    "janus_odoo_version_info{{site=\"{}\",version=\"{}\"}} 1",
                    esc(&s.name),
                    esc(&v)
                );
            }
        }
        help(
            &mut out,
            "janus_certificate_expiry_timestamp_seconds",
            "gauge",
            "When each site's certificate expires (unix time); absent while an ACME certificate is pending.",
        );
        for s in &rt.sites.sites {
            if let Some(t) = rt.certs.not_after(&s.name) {
                let _ = writeln!(
                    out,
                    "janus_certificate_expiry_timestamp_seconds{{site=\"{}\"}} {t}",
                    esc(&s.name)
                );
            }
        }

        let cache = p.cache.stats();
        metrics::single(
            &mut out,
            "janus_cache_entries",
            "gauge",
            "Responses held in the static/asset cache.",
            cache.entries as u64,
        );
        metrics::single(
            &mut out,
            "janus_cache_bytes",
            "gauge",
            "Memory used by the static/asset cache.",
            cache.bytes as u64,
        );
        metrics::single(
            &mut out,
            "janus_cache_capacity_bytes",
            "gauge",
            "The cache's memory limit ([cache] memory).",
            rt.config.cache.memory.0,
        );

        let (tracked, blocked) = p.limits.stats(Instant::now());
        metrics::single(
            &mut out,
            "janus_addresses_tracked",
            "gauge",
            "Client addresses the per-address limits currently track.",
            tracked as u64,
        );
        metrics::single(
            &mut out,
            "janus_addresses_blocked",
            "gauge",
            "Client addresses blocked for probing like a scanner.",
            blocked as u64,
        );
        metrics::single(
            &mut out,
            "janus_login_shared_addresses",
            "gauge",
            "Addresses with raised login limits because several accounts log in from them (offices behind NAT), counted per site.",
            p.throttle.shared_addresses(Instant::now()) as u64,
        );
        metrics::single(
            &mut out,
            "janus_access_log_dropped_total",
            "counter",
            "Access log lines dropped because the writer fell behind.",
            p.access.dropped_total(),
        );
        metrics::single(
            &mut out,
            "janus_syslog_dropped_total",
            "counter",
            "Lines (events and access log) not sent to syslog: the daemon was gone or too busy.",
            crate::logging::syslog::dropped(),
        );
        use std::sync::atomic::Ordering::Relaxed;
        metrics::single(
            &mut out,
            "janus_spool_disk_bytes",
            "gauge",
            "Bytes of Odoo answers waiting on disk for slow clients.",
            p.spool.on_disk(),
        );
        metrics::single(
            &mut out,
            "janus_spooled_responses_total",
            "counter",
            "Odoo answers that went to disk because the client was slower than Odoo.",
            p.spool.spilled.load(Relaxed),
        );
        metrics::single(
            &mut out,
            "janus_spooled_bytes_total",
            "counter",
            "Bytes written to the spool on disk.",
            p.spool.spilled_bytes.load(Relaxed),
        );
        out
    }
}

/// Checks Basic auth; remembers recent successes.
struct Auth {
    /// (password hash, `Authorization` value) → when it was verified.
    verified: Mutex<Vec<(String, String, Instant)>>,
    /// argon2 is slow on purpose: at most two run at once, so guessing can't eat the CPU.
    hashing: Semaphore,
}

impl Default for Auth {
    fn default() -> Self {
        Self {
            verified: Mutex::default(),
            hashing: Semaphore::new(2),
        }
    }
}

impl Auth {
    /// `None` when allowed; otherwise the `401` to send.
    async fn check(
        &self,
        cfg: &DashboardConfig,
        headers: &http::HeaderMap,
    ) -> Option<Response<Body>> {
        let (Some(user), Some(hash)) = (&cfg.user, &cfg.password_hash) else {
            return None; // no password configured
        };
        let given = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !given.is_empty() && self.remembered(hash, given) {
            return None;
        }
        if let Some((u, pw)) = basic(given) {
            let ok = u == *user && self.verify(hash, pw).await;
            if ok {
                self.remember(hash, given);
                return None;
            }
            warn!(user = %u, "admin listener: wrong user or password");
            tokio::time::sleep(WRONG_PASSWORD_DELAY).await;
        }
        let mut r = text(StatusCode::UNAUTHORIZED, "password needed\n");
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"Janus\", charset=\"UTF-8\""),
        );
        Some(r)
    }

    async fn verify(&self, hash: &str, password: String) -> bool {
        let _permit = self.hashing.acquire().await.expect("never closed");
        let hash = hash.to_owned();
        tokio::task::spawn_blocking(move || {
            PasswordHash::new(&hash).is_ok_and(|h| {
                argon2::Argon2::default()
                    .verify_password(password.as_bytes(), &h)
                    .is_ok()
            })
        })
        .await
        .unwrap_or(false)
    }

    fn remembered(&self, hash: &str, given: &str) -> bool {
        let mut v = self.verified.lock().expect("not poisoned");
        v.retain(|(_, _, at)| at.elapsed() < REMEMBER);
        v.iter().any(|(h, g, _)| h == hash && g == given)
    }

    fn remember(&self, hash: &str, given: &str) {
        let mut v = self.verified.lock().expect("not poisoned");
        if v.len() >= 16 {
            v.remove(0);
        }
        v.push((hash.to_owned(), given.to_owned(), Instant::now()));
    }
}

/// `Basic base64(user:password)` → (user, password).
fn basic(value: &str) -> Option<(String, String)> {
    let (scheme, b64) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(base64_decode(b64.trim())?).ok()?;
    let (u, p) = decoded.split_once(':')?;
    Some((u.to_owned(), p.to_owned()))
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let s = s.trim_end_matches('=').as_bytes();
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * i);
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    Some(out)
}

/// Whether a `Host` header names this machine in a way a DNS-rebinding page can't: an IP
/// address or `localhost` (with or without a port).
fn local_host_name(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        return rest
            .split(']')
            .next()
            .is_some_and(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok());
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    name.eq_ignore_ascii_case("localhost") || name.parse::<std::net::Ipv4Addr>().is_ok()
}

/// A query parameter, percent-decoded.
fn query(req: &Request<Incoming>, key: &str) -> Option<String> {
    req.uri().query()?.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| percent_decode(v))
    })
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(v) => {
                        out.push(v);
                        i += 3;
                        continue;
                    }
                    None => out.push(b'%'),
                }
            }
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The dashboard's own files: strict CSP, no framing.
fn asset(body: &'static str, content_type: &'static str) -> Response<Body> {
    let mut r = text(StatusCode::OK, body);
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    r
}

fn json_response(v: &serde_json::Value) -> Response<Body> {
    let mut r = text(StatusCode::OK, v.to_string());
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

fn text(status: StatusCode, body: impl Into<Bytes>) -> Response<Body> {
    let mut r = Response::new(Full::new(body.into()).map_err(|e| match e {}).boxed());
    *r.status_mut() = status;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebinding_safe_hosts() {
        for ok in [
            "localhost",
            "localhost:8099",
            "LOCALHOST:1",
            "127.0.0.1:8099",
            "10.0.0.5",
            "[::1]:8099",
            "[::1]",
        ] {
            assert!(local_host_name(ok), "{ok}");
        }
        for bad in [
            "attacker.example",
            "attacker.example:8099",
            "localhost.attacker.example",
            "127.0.0.1.nip.io",
            "[evil]:80",
            "",
        ] {
            assert!(!local_host_name(bad), "{bad}");
        }
        assert_eq!(percent_decode("%2A.erp.example.com"), "*.erp.example.com");
        assert_eq!(percent_decode("a+b%zz%4"), "a b%zz%4");
    }

    #[test]
    fn basic_auth_header() {
        assert_eq!(base64_decode("YWRtaW46czNjcjN0").unwrap(), b"admin:s3cr3t");
        assert_eq!(base64_decode("YQ==").unwrap(), b"a");
        assert_eq!(base64_decode("YWI").unwrap(), b"ab");
        assert!(base64_decode("Y").is_none());
        assert!(base64_decode("YW*j").is_none());
        assert_eq!(
            basic("Basic YWRtaW46czM6Y3IzdA=="),
            Some(("admin".into(), "s3:cr3t".into())),
            "the password may contain ':'"
        );
        assert_eq!(
            basic("basic   YWRtaW46"),
            Some(("admin".into(), String::new()))
        );
        assert_eq!(basic("Bearer YWRtaW46czNjcjN0"), None);
    }
}
