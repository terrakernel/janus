//! `JanusService`: route classification, admin path guard, header rewriting,
//! pooled upstream client to Odoo.
//!
//! Also: the static/asset cache, response compression, per-path timeouts, login throttling
//! (`auth`), filestore downloads (`accel`).

mod accel;
mod auth;
mod headers;
mod jsonrpc;
mod route;
mod websocket;

pub use route::{Route, scanner_probe};

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response, StatusCode, Uri, header};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use hyper_util::server::conn::auto;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, info, warn};

use crate::body::{self, Body, BoxError};
use crate::cache::{self, Cache, Join, Key, Landed, Leader};
use crate::cloudflare::{self, Cloudflare};
use crate::compress;
use crate::config::Upstream;
use crate::listener::ConnInfo;
use crate::logging::access::{AccessLog, Entry};
use crate::metrics::{Metrics, Refusal, UpstreamFailure};
use crate::pages::{self, Format};
use crate::runtime::Runtime;
use crate::site::normalize_host;
use crate::throttle::limits::Refused;
use crate::throttle::{self, Limits, Throttle};

/// Connecting to Odoo.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// For the websocket handshake only; the tunnel itself has no timeout.
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(30);
/// Idle keepalive connections to Odoo are closed after this long.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Slowloris protection: a client must send complete request headers within this time.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Process-wide proxy state that outlives config reloads: the upstream connection pool,
/// the HTTP server settings, and shutdown coordination.
pub struct Proxy {
    client: Client<HttpConnector, Body>,
    pub server: auto::Builder<TokioExecutor>,
    /// Every connection and websocket tunnel, so shutdown can wait for them to drain.
    pub tasks: TaskTracker,
    /// Cancelled when shutdown starts.
    pub shutdown: CancellationToken,
    pub access: Arc<AccessLog>,
    /// Static files and asset bundles; outlives reloads (`[cache]` is restart-only).
    pub cache: Arc<Cache>,
    /// Login throttle state; outlives reloads (its settings come from the live config).
    pub throttle: Arc<Throttle>,
    /// Cloudflare's ranges (refreshed in the background) for the real client IP.
    pub cloudflare: Arc<Cloudflare>,
    /// General per-address limits (rate, concurrency, connections, scanners).
    pub limits: Arc<Limits>,
    /// Counters for `/metrics`; outlive reloads.
    pub metrics: Arc<Metrics>,
    /// Sites in maintenance (outlives reloads; the file is the truth).
    pub maintenance: Arc<crate::maintenance::Maintenance>,
    /// Reads Odoo's answers ahead of slow clients.
    pub spool: Arc<crate::spool::Spooler>,
}

impl Proxy {
    pub fn new(
        shutdown: CancellationToken,
        tasks: TaskTracker,
        access: Arc<AccessLog>,
        cache: Arc<Cache>,
    ) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(CONNECT_TIMEOUT));
        connector.set_keepalive(Some(Duration::from_secs(60)));

        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .timer(TokioTimer::new())
            .pool_idle_timeout(POOL_IDLE_TIMEOUT)
            .set_host(false) // Janus always sets Host itself
            .build(connector);

        let mut server = auto::Builder::new(TokioExecutor::new());
        server
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_READ_TIMEOUT);
        server
            .http2()
            .timer(TokioTimer::new())
            .keep_alive_interval(Duration::from_secs(30));

        Self {
            client,
            server,
            tasks,
            shutdown,
            access,
            cache,
            throttle: Arc::default(),
            cloudflare: Arc::default(),
            limits: Arc::default(),
            metrics: Arc::default(),
            maintenance: Arc::default(),
            spool: Arc::default(),
        }
    }

    /// Handles one request from a client on the HTTPS listener, and logs it.
    pub async fn handle(
        &self,
        rt: Arc<Runtime>,
        conn: Arc<ConnInfo>,
        req: Request<Incoming>,
    ) -> Response<Body> {
        let started = Instant::now();
        let client = self
            .cloudflare
            .client(rt.config.cloudflare.mode, conn.peer_ip, req.headers());
        let mut entry = Entry::for_request(&req, client.ip, Some(conn.tls));
        entry.metrics = Some(self.metrics.unmatched());
        if client.via_cloudflare {
            let h = |name| {
                req.headers()
                    .get(name)
                    .and_then(|v: &http::HeaderValue| v.to_str().ok())
                    .map(|v| v.chars().take(64).collect())
            };
            entry.cf_ray = h(cloudflare::CF_RAY);
            entry.country = h(cloudflare::CF_IPCOUNTRY);
        }
        let sites = rt.clone();
        let mut resp = self.forward(rt, &conn, client, req, &mut entry).await;
        // The site's own error pages, for pages Janus made itself.
        if resp.extensions().get::<pages::JanusPage>().is_some()
            && let Some(site) = entry.site.as_deref().and_then(|n| sites.sites.by_name(n))
        {
            resp = site.pages.apply(resp);
        }
        self.access.wrap(resp, entry, started)
    }

    async fn forward(
        &self,
        rt: Arc<Runtime>,
        conn: &Arc<ConnInfo>,
        client: cloudflare::Client,
        mut req: Request<Incoming>,
        entry: &mut Entry,
    ) -> Response<Body> {
        let started = Instant::now();
        let format = Format::for_request(req.uri().path(), req.headers());
        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        // As Odoo's router sees it, for every check below.
        let odoo_path = route::OdooPath::new(&path);

        // Before anything else: scanners often don't even send a known host.
        let now = Instant::now();
        if let Some(r) = self.limits.blocked(&rt.throttle, client.ip, now) {
            self.metrics.refused(Refusal::ScannerBlocked);
            return pages::blocked(format, r.retry_after());
        }
        if route::scanner_probe_path(&odoo_path) {
            let host = request_host(&req)
                .map(|h| normalize_host(&h).unwrap_or(h))
                .unwrap_or_else(|| "-".into());
            self.limits
                .probe(&rt.throttle, &host, client.ip, &path, now);
            self.metrics.refused(Refusal::ScannerProbe);
            return pages::error(StatusCode::NOT_FOUND, format);
        }

        // Host / :authority selects the site; SNI only chose the certificate.
        let Some(raw_host) = request_host(&req) else {
            return pages::error(StatusCode::BAD_REQUEST, format);
        };
        let Some(host) = normalize_host(&raw_host) else {
            return pages::error(StatusCode::BAD_REQUEST, format);
        };
        let Some(site) = rt.sites.lookup(&host) else {
            debug!(%host, sni = %conn.sni, "no site for host");
            return pages::error(StatusCode::MISDIRECTED_REQUEST, format);
        };
        // Authenticated Origin Pulls: only on a connection that presented that site's client
        // certificate. One that didn't (its SNI named another site sharing the certificate)
        // gets 421 too, so the client opens one for this site.
        if site.origin_pull.is_some() && conn.origin_pull != site.origin_pull {
            debug!(%host, sni = %conn.sni, "site requires a Cloudflare client certificate this connection didn't present");
            return pages::error(StatusCode::MISDIRECTED_REQUEST, format);
        }
        if !rt.certs.covers(&conn.sni, &host) {
            debug!(%host, sni = %conn.sni, "host not covered by this connection's certificate");
            return pages::error(StatusCode::MISDIRECTED_REQUEST, format);
        }
        entry.site = Some(site.name.clone());
        let site_metrics = site.metrics(&self.metrics);
        entry.metrics = Some(site_metrics.clone());

        let route = Route::of(&odoo_path);
        let admin_ok = site.admin_allowed(client.ip);
        // Maintenance: everyone but the site's admin addresses and those let through.
        if !admin_ok && let Some(m) = self.maintenance.active().blocks(&site.name, client.ip) {
            self.metrics.refused(Refusal::Maintenance);
            site_metrics.maintenance_page();
            return pages::maintenance(format, m.message.as_deref());
        }
        if route == Route::DbManager && !admin_ok {
            info!(site = %site.name, client = %client.ip, %path, "blocked database manager request");
            self.metrics.refused(Refusal::DatabaseManager);
            return pages::error(StatusCode::FORBIDDEN, format);
        }

        let enc = if site.compress {
            compress::negotiate(req.headers())
        } else {
            None
        };
        let cache_key = (matches!(route, Route::Assets | Route::Static)
            && self.cache.enabled()
            && cache::request_cacheable(&method, req.uri().path(), req.headers()))
        .then(|| Key {
            site: site.name.clone(),
            path_and_query: req
                .uri()
                .path_and_query()
                .map_or_else(|| path.clone(), |pq| pq.as_str().to_owned()),
        });
        if let Some(key) = &cache_key
            && let Some(hit) = self.cache.get(key)
        {
            entry.cache = Some("hit");
            return hit.respond(&method, req.headers(), enc);
        }

        let declared_len = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
        if declared_len.is_some_and(|n| n > site.max_body) {
            return pages::error(StatusCode::PAYLOAD_TOO_LARGE, format);
        }
        // The request's timeout covers any waiting below and Odoo's answer.
        let budget = site.response_timeout(&path, declared_len);
        let queued = Instant::now();

        // Coalescing: when another request is already fetching this file from Odoo, wait for
        // it and answer from what it stores, instead of asking Odoo again.
        let mut leader = None;
        if let Some(key) = cache_key.as_ref().filter(|_| method == http::Method::GET) {
            loop {
                match self.cache.join(key) {
                    Join::Hit(hit) => {
                        entry.cache = Some("hit");
                        return hit.respond(&method, req.headers(), enc);
                    }
                    Join::Lead(l) => {
                        leader = Some(l);
                        break;
                    }
                    Join::Pass => break,
                    Join::Follow(rx) => {
                        let left = budget.saturating_sub(queued.elapsed());
                        match tokio::time::timeout(left, cache::follow(rx)).await {
                            Ok(Landed::Stored(hit)) => {
                                entry.cache = Some("coalesced");
                                return hit.respond(&method, req.headers(), enc);
                            }
                            Ok(Landed::NotStored) => break, // ask Odoo itself
                            Ok(Landed::Abandoned | Landed::Pending) => {} // lead or follow anew
                            Err(_) => {
                                warn!(site = %site.name, client = %client.ip, %path, waited = ?budget,
                                      "request waited its whole timeout for Odoo to answer an earlier request for the same file");
                                return pages::error(StatusCode::GATEWAY_TIMEOUT, format);
                            }
                        }
                    }
                }
            }
        }

        // From here on the request goes to Odoo: rate and concurrency per address. Over the
        // concurrency limit it waits in line, within its own timeout. The ticket counts it as
        // inside Odoo until `forward` returns.
        let concurrent = !matches!(route, Route::Websocket | Route::Longpolling);
        let _ticket = match self
            .limits
            .request(&rt.throttle, client.ip, concurrent, queued, budget)
            .await
        {
            Ok(t) => t,
            Err(r) => {
                debug!(site = %site.name, client = %client.ip, %path, refused = ?r, "limited");
                self.metrics.refused(match r {
                    Refused::Scanner(_) => Refusal::ScannerBlocked,
                    Refused::Rate(_) => Refusal::Rate,
                    Refused::Busy => Refusal::LineFull,
                    Refused::TimedOut => Refusal::LineTimeout,
                });
                return match r {
                    Refused::TimedOut => {
                        warn!(site = %site.name, client = %client.ip, %path, waited = ?budget,
                              "request waited its whole timeout for this address's earlier requests to Odoo to finish");
                        pages::error(StatusCode::GATEWAY_TIMEOUT, format)
                    }
                    r => pages::rate_limited(format, r.retry_after()),
                };
            }
        };
        let waited = queued.elapsed();
        if waited > Duration::from_millis(1) {
            debug!(site = %site.name, client = %client.ip, %path, waited_ms = waited.as_millis() as u64, "waited in line for Odoo");
        }

        let upgrade = route == Route::Websocket && websocket::is_upgrade_request(&req);
        let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
        let upstream: &Upstream = match route {
            Route::Websocket | Route::Longpolling => site.realtime_upstream(),
            _ => &site.upstream,
        };

        let (mut parts, incoming) = req.into_parts();
        // Kept for answering from the cache entry this request may fill (If-None-Match).
        let req_headers = if cache_key.is_some() {
            parts.headers.clone()
        } else {
            // A filestore download (X-Accel-Redirect) answers these itself.
            let mut h = http::HeaderMap::new();
            for name in [http::header::RANGE, http::header::IF_RANGE] {
                if let Some(v) = parts.headers.get(&name) {
                    h.insert(name, v.clone());
                }
            }
            h
        };
        let max_body = usize::try_from(site.max_body).unwrap_or(usize::MAX);
        // Login throttling: is this a login attempt (or an RPC call carrying credentials)?
        let throttled =
            rt.throttle.enabled && !rt.throttle.allow.iter().any(|c| c.contains(client.ip));
        let endpoint = auth::Endpoint::of_path(&method, &odoo_path).filter(|_| throttled);

        // Read the body when the `db` guard or the throttle needs to look at it.
        let mut incoming = Some(incoming);
        let mut buffered = None;
        if route == Route::JsonRpc && (!admin_ok || endpoint.is_some()) {
            // The `db` service can't be blocked by path: read the body and look.
            let body = incoming.take().expect("not taken yet");
            match jsonrpc::inspect(body, max_body).await {
                jsonrpc::Verdict::Checked { db: true, .. } if !admin_ok => {
                    info!(site = %site.name, client = %client.ip, "blocked /jsonrpc call to the db service");
                    self.metrics.refused(Refusal::DatabaseManager);
                    return pages::error(StatusCode::FORBIDDEN, Format::Json);
                }
                jsonrpc::Verdict::Checked { bytes, .. } => buffered = Some(bytes),
                jsonrpc::Verdict::TooLarge => {
                    return pages::error(StatusCode::PAYLOAD_TOO_LARGE, Format::Json);
                }
                jsonrpc::Verdict::Invalid => {
                    return pages::error(StatusCode::BAD_REQUEST, Format::Json);
                }
            }
        } else if let Some(ep) = endpoint.filter(|e| e.reads_body()) {
            let body = incoming.take().expect("not taken yet");
            match Limited::new(body, ep.body_limit(max_body)).collect().await {
                Ok(b) => buffered = Some(b.to_bytes()),
                Err(e) if e.is::<LengthLimitError>() => {
                    return pages::error(StatusCode::PAYLOAD_TOO_LARGE, format);
                }
                Err(_) => return pages::error(StatusCode::BAD_REQUEST, format),
            }
        }
        let classified = endpoint.and_then(|ep| {
            auth::classify(ep, &parts.headers, buffered.as_deref().unwrap_or_default())
        });
        let attempt = match classified {
            None => None,
            Some(c) => {
                match self.throttle.check(
                    &rt.throttle,
                    &site.name,
                    client.ip,
                    c.kind,
                    c.login.as_deref(),
                    Instant::now(),
                ) {
                    Ok(a) => a.map(|a| (a, c.judge)),
                    Err(deny) => {
                        debug!(
                            site = %site.name, client = %client.ip, kind = ?c.kind, login = c.login.as_deref().unwrap_or("-"),
                            reason = deny.reason(), retry_after = deny.retry_after().as_secs(), "throttled"
                        );
                        self.metrics.refused(match deny {
                            throttle::Deny::IpBlocked(_) => Refusal::LoginIpBlocked,
                            throttle::Deny::AccountLocked(_) => Refusal::LoginAccountLocked,
                            throttle::Deny::Rate(_) => Refusal::LoginRate,
                        });
                        return pages::too_many(format, deny.retry_after());
                    }
                }
            }
        };
        let body = match (buffered, incoming) {
            (Some(bytes), _) => body::full(bytes),
            (None, Some(incoming)) => Limited::new(incoming, max_body).boxed(),
            (None, None) => unreachable!("the body is either buffered or still there"),
        };

        if !client.via_cloudflare {
            cloudflare::strip_spoofed(&mut parts.headers);
        }
        headers::to_upstream(&mut parts.headers, &raw_host, client.ip, upgrade);
        parts.version = http::Version::HTTP_11;
        let client_uri = parts.uri.clone(); // cheap: shared bytes
        parts.uri = upstream_uri(upstream, &parts.uri);
        let up_req = Request::from_parts(parts, body);

        let limit = if upgrade {
            UPGRADE_TIMEOUT
        } else {
            budget.saturating_sub(waited).max(Duration::from_secs(1))
        };
        let sent = Instant::now();
        let result = tokio::time::timeout(limit, self.client.request(up_req)).await;
        entry.upstream_ms = Some(sent.elapsed().as_millis() as u64);
        let resp = match result {
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) => {
                if caused_by::<LengthLimitError>(&e) {
                    return pages::error(StatusCode::PAYLOAD_TOO_LARGE, format);
                }
                warn!(site = %site.name, %upstream, %path, error = %error_chain(&e), "upstream request failed");
                site_metrics.upstream_failed(UpstreamFailure::Unreachable);
                return pages::error(StatusCode::BAD_GATEWAY, format);
            }
            Err(_) => {
                warn!(site = %site.name, %upstream, %path, timeout = ?limit, "upstream timed out");
                site_metrics.upstream_failed(UpstreamFailure::Timeout);
                return pages::error(StatusCode::GATEWAY_TIMEOUT, format);
            }
        };

        debug!(
            site = %site.name, client = %client.ip, %method, %path, ?route,
            status = resp.status().as_u16(), elapsed_ms = started.elapsed().as_millis() as u64,
            "proxied"
        );
        // Many different paths Odoo doesn't have: a scanner trying URLs from a word list.
        if resp.status() == StatusCode::NOT_FOUND {
            let pq = client_uri.path_and_query().map_or("/", |pq| pq.as_str());
            self.limits
                .not_found(&rt.throttle, &site.name, client.ip, pq, Instant::now());
        }

        match client_upgrade {
            Some(client_upgrade) if resp.status() == StatusCode::SWITCHING_PROTOCOLS => {
                websocket::tunnel(
                    self,
                    resp,
                    client_upgrade,
                    site.name.clone(),
                    client.ip,
                    conn.clone(),
                    site_metrics.websocket(),
                )
            }
            _ => {
                let (mut parts, body) = resp.into_parts();
                headers::to_client(&mut parts.headers);
                if accel::requested(&parts.headers) {
                    drop(body); // Odoo sent headers only
                    let resp = self
                        .send_file(site, &method, &path, &req_headers, parts, entry)
                        .await;
                    if !(entry.filestore && resp.status() == StatusCode::OK) {
                        if let Some(l) = leader {
                            l.land(Landed::NotStored);
                        }
                        return resp;
                    }
                    // Asset bundles are filestore attachments too: cache and precompress
                    // them like any cacheable answer.
                    if let Some(key) = cache_key.filter(|_| method == http::Method::GET) {
                        entry.cache = Some("miss");
                        return self.fill_cache(key, leader, resp, &req_headers, enc).await;
                    }
                    return compress::apply(resp, &method, enc);
                }
                if let Some((attempt, judge)) = attempt {
                    let body = self
                        .judge_attempt(&rt.throttle, &attempt, judge, &parts, body)
                        .await;
                    return compress::apply(Response::from_parts(parts, body), &method, enc);
                }
                if let Some(key) = cache_key.filter(|_| method == http::Method::GET) {
                    entry.cache = Some("miss");
                    let resp = Response::from_parts(parts, body::incoming(body));
                    return self.fill_cache(key, leader, resp, &req_headers, enc).await;
                }
                // Read ahead of slow clients, so Odoo's worker is free once it has answered.
                let big = hyper::body::Body::size_hint(&body)
                    .exact()
                    .is_none_or(|n| n >= crate::spool::MIN_SIZE);
                let body = if big && method != http::Method::HEAD {
                    self.spool.wrap(body::incoming(body))
                } else {
                    body::incoming(body)
                };
                compress::apply(Response::from_parts(parts, body), &method, enc)
            }
        }
    }

    /// Odoo handed a filestore download over (`X-Accel-Redirect`): send the file from disk.
    async fn send_file(
        &self,
        site: &crate::site::Site,
        method: &http::Method,
        path: &str,
        req_headers: &http::HeaderMap,
        mut parts: http::response::Parts,
        entry: &mut Entry,
    ) -> Response<Body> {
        let format = pages::Format::Html;
        // Only success (and 416: Odoo measured an empty body) means "send the file";
        // anything else is Odoo's own answer.
        if !(parts.status.is_success()
            || parts.status == StatusCode::RANGE_NOT_SATISFIABLE
            || parts.status == StatusCode::NOT_MODIFIED)
        {
            accel::strip(&mut parts.headers);
            return Response::from_parts(parts, body::empty());
        }
        let file = match accel::resolve(site.filestore.as_deref(), &parts.headers) {
            Ok(f) => f,
            Err(e) => {
                let target = parts.headers.get(accel::X_ACCEL_REDIRECT).cloned();
                warn!(site = %site.name, %path, ?target, reason = ?e,
                      "refusing X-Accel-Redirect: not an Odoo filestore path, or no filestore known (set `filestore` for the site)");
                return pages::error(StatusCode::BAD_GATEWAY, format);
            }
        };
        let status = parts.status;
        match accel::serve(&file, method, req_headers, status, parts.headers).await {
            Ok(resp) => {
                entry.filestore = true;
                resp
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // <root>/<db>/<ab>/<sha1>: is the whole filestore missing, or just this file?
                let root = file
                    .ancestors()
                    .nth(3)
                    .filter(|r| !r.as_os_str().is_empty());
                if root.is_some_and(|r| !r.exists()) {
                    warn!(site = %site.name, %path, file = %file.display(),
                          "filestore not found on this machine (Odoo's path from X-Sendfile?): set `filestore` for the site");
                    return pages::error(StatusCode::BAD_GATEWAY, format);
                }
                warn!(site = %site.name, %path, file = %file.display(), "filestore file missing");
                pages::error(StatusCode::NOT_FOUND, format)
            }
            Err(e) => {
                warn!(site = %site.name, %path, file = %file.display(), error = %e,
                      "can't read filestore file (does the janus user have read access, e.g. via Odoo's group?)");
                pages::error(StatusCode::BAD_GATEWAY, format)
            }
        }
    }

    /// Reports Odoo's verdict on a login attempt to the throttle. Reads the answer in full when
    /// the verdict is in the body (small JSON/XML-RPC answers), and passes it on unchanged.
    async fn judge_attempt(
        &self,
        settings: &throttle::Settings,
        attempt: &throttle::Attempt,
        judge: auth::Judge,
        parts: &http::response::Parts,
        body: Incoming,
    ) -> Body {
        let small = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
            .is_some_and(|n| n <= auth::MAX_ANSWER);
        let (verdict, body) =
            if judge.needs_body() && small && !parts.headers.contains_key(header::CONTENT_ENCODING)
            {
                match Limited::new(body, auth::MAX_ANSWER).collect().await {
                    Ok(b) => {
                        let bytes = b.to_bytes();
                        (
                            auth::judge(judge, parts.status, Some(&bytes)),
                            body::full(bytes),
                        )
                    }
                    Err(e) => {
                        warn!(error = %e, "reading Odoo's answer to a login attempt failed");
                        return body::empty();
                    }
                }
            } else {
                (auth::judge(judge, parts.status, None), body::incoming(body))
            };
        if let Some(success) = verdict {
            self.throttle
                .outcome(settings, attempt, success, Instant::now());
        }
        body
    }

    /// A cacheable request missed: reads Odoo's response in full if it may be cached, stores
    /// it, and has the brotli/gzip variants computed in the background. Anything that may not
    /// be cached streams through as usual. `leader`: requests waiting for this one hear how
    /// it went (if it's dropped on the way, they take over).
    async fn fill_cache(
        &self,
        key: Key,
        leader: Option<Leader>,
        resp: Response<Body>,
        req_headers: &http::HeaderMap,
        enc: Option<compress::Encoding>,
    ) -> Response<Body> {
        let get = http::Method::GET;
        let not_stored = |leader: Option<Leader>| {
            if let Some(l) = leader {
                l.land(Landed::NotStored);
            }
        };
        let ttl = cache::ttl(resp.status(), resp.headers());
        let len = resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<usize>().ok());
        let (Some(ttl), Some(len)) = (ttl, len) else {
            not_stored(leader);
            return compress::apply(resp, &get, enc);
        };
        if len > self.cache.max_body() {
            not_stored(leader);
            return compress::apply(resp, &get, enc);
        }
        let (parts, body) = resp.into_parts();
        let bytes = match read_exactly(body, len).await {
            Ok(b) => b,
            Err(e) => {
                warn!(path = %key.path_and_query, error = %e, "reading a response to cache failed");
                return pages::error(StatusCode::BAD_GATEWAY, Format::Html);
            }
        };
        let Some(stored) = self.cache.insert(
            key.clone(),
            parts.status,
            parts.headers.clone(),
            bytes.clone(),
            ttl,
        ) else {
            not_stored(leader);
            return compress::apply(Response::from_parts(parts, body::full(bytes)), &get, enc);
        };
        if let Some(l) = leader {
            l.land(Landed::Stored(stored.clone()));
        }
        if compress::compressible_type(&stored.headers)
            && stored.body.len() as u64 >= compress::MIN_SIZE
        {
            let (cache, entry) = (self.cache.clone(), stored.clone());
            self.tasks.spawn_blocking(move || {
                let started = Instant::now();
                let br = compress::compress_bytes(&entry.body, compress::Encoding::Br);
                let gzip = compress::compress_bytes(&entry.body, compress::Encoding::Gzip);
                debug!(
                    path = %key.path_and_query, identity = entry.body.len(), br = br.len(), gzip = gzip.len(),
                    ms = started.elapsed().as_millis() as u64, "precompressed cached response"
                );
                cache.add_variants(&key, &entry, br, gzip);
            });
        }
        stored.respond(&get, req_headers, enc)
    }
}

/// Reads a body of a known length (`Content-Length`) into memory; more is an error.
async fn read_exactly(mut body: Body, len: usize) -> Result<Bytes, BoxError> {
    let mut buf = bytes::BytesMut::with_capacity(len);
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            if buf.len() + data.len() > len {
                return Err("body longer than its Content-Length".into());
            }
            buf.extend_from_slice(&data);
        }
    }
    Ok(buf.freeze())
}

/// The request's host: the URI authority (HTTP/2 `:authority`, HTTP/1.1 absolute-form),
/// else the `Host` header.
fn request_host<B>(req: &Request<B>) -> Option<String> {
    if let Some(auth) = req.uri().authority() {
        return Some(auth.as_str().to_owned());
    }
    req.headers()
        .get(header::HOST)?
        .to_str()
        .ok()
        .map(str::to_owned)
}

fn upstream_uri(upstream: &Upstream, original: &Uri) -> Uri {
    // Reuses the parsed path (a reference count, not a copy and a second parse).
    let mut parts = http::uri::Parts::default();
    parts.scheme = Some(http::uri::Scheme::HTTP);
    parts.authority = Some(upstream.authority().clone());
    parts.path_and_query = Some(
        original
            .path_and_query()
            .cloned()
            .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/")),
    );
    Uri::from_parts(parts).expect("scheme, authority and path are all valid")
}

/// Whether `err`, or anything in its source chain, is an `E`.
fn caused_by<E: std::error::Error + 'static>(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur = Some(err);
    while let Some(e) = cur {
        if e.is::<E>() {
            return true;
        }
        cur = e.source();
    }
    false
}

/// `outer: inner: innermost`, for logs (hyper's top-level messages are vague on their own).
fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut out = err.to_string();
    let mut cur = err.source();
    while let Some(e) = cur {
        out.push_str(": ");
        out.push_str(&e.to_string());
        cur = e.source();
    }
    out
}
