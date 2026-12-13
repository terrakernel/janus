//! Accept loops (:80, :443), per-connection `ConnInfo`, graceful shutdown and draining.
//!
//! TODO: `SO_REUSEPORT`.

use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use http::{HeaderValue, Request, Response, StatusCode, header};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};
use tracing::{debug, warn};

use crate::body::{self, Body};
use crate::cloudflare;
use crate::logging::access::Entry;
use crate::metrics::Refusal;
use crate::pages::{self, Format};
use crate::proxy::Proxy;
use crate::runtime::Shared;
use crate::site::normalize_host;
use crate::tls::Negotiated;
use crate::tls::acme::{CHALLENGE_PREFIX, Challenges};
use rustls::server::Acceptor;
use tokio_rustls::LazyConfigAcceptor;

/// A client must finish the TLS handshake within this time.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const BACKLOG: i32 = 1024;

/// What Janus knows about a client connection, for every request on it.
#[derive(Debug)]
pub struct ConnInfo {
    /// The TCP peer. Not necessarily the client: behind Cloudflare each request names its
    /// own (see `cloudflare::Cloudflare::client`).
    pub peer_ip: IpAddr,
    /// Normalized SNI. Always present: handshakes without SNI are refused.
    pub sni: String,
    pub tls: Negotiated,
    /// Authenticated Origin Pulls: the CA (`OriginPulls::key`) whose client certificate this
    /// connection presented and had verified; `None`: no client certificate was asked for.
    pub origin_pull: Option<Arc<str>>,
    /// This connection's place in the per-address connection count (`None`: not counted).
    #[expect(
        dead_code,
        reason = "held for its Drop: the count ends with the connection"
    )]
    pub slot: Option<crate::throttle::limits::ConnTicket>,
}

/// Resolves on SIGINT (Ctrl-C) or SIGTERM.
pub async fn shutdown_signal() -> io::Result<()> {
    let mut term = signal(SignalKind::terminate())?;
    tokio::select! {
        r = tokio::signal::ctrl_c() => r?,
        _ = term.recv() => {}
    }
    Ok(())
}

/// Binds every address. IPv6 sockets are v6-only, so `0.0.0.0` and `[::]` can be bound
/// side by side on every OS. A wildcard IPv6 address that can't be bound (no IPv6 on the
/// host) is skipped with a warning.
pub fn bind(addrs: &[SocketAddr]) -> Result<Vec<TcpListener>> {
    let mut out = Vec::new();
    for &addr in addrs {
        match bind_one(addr) {
            Ok(l) => out.push(TcpListener::from_std(l)?),
            Err(e)
                if addr.is_ipv6()
                    && addr.ip().is_unspecified()
                    && !matches!(
                        e.kind(),
                        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                    ) =>
            {
                warn!(%addr, error = %e, "IPv6 not available; listening on IPv4 only");
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => bail!(
                "binding {addr}: {e}. Ports below 1024 need root or CAP_NET_BIND_SERVICE; \
                 for development use e.g. --listen-https 127.0.0.1:8443 --listen-http 127.0.0.1:8080"
            ),
            Err(e) => return Err(e).with_context(|| format!("binding {addr}")),
        }
    }
    if out.is_empty() && !addrs.is_empty() {
        bail!("could not bind any of {addrs:?}");
    }
    Ok(out)
}

fn bind_one(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(BACKLOG)?;
    Ok(socket.into())
}

/// Accepts connections until shutdown. Each connection is a tracked task.
async fn accept_loop<F, Fut>(listener: TcpListener, proxy: Arc<Proxy>, on_conn: F)
where
    F: Fn(TcpStream, SocketAddr) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            () = proxy.shutdown.cancelled() => return,
        };
        match accepted {
            Ok((tcp, peer)) => {
                let _ = tcp.set_nodelay(true);
                proxy.tasks.spawn(on_conn(tcp, peer));
            }
            Err(e) => {
                // Usually EMFILE / ENFILE: back off instead of spinning.
                warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Serves HTTP/1.1 + HTTP/2 on `io` until it closes, or shutdown asks it to finish
/// (HTTP/2 GOAWAY, HTTP/1.1 close after the current response).
async fn serve_connection<I, S>(proxy: &Proxy, io: I, svc: S, peer: SocketAddr)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: hyper::service::Service<Request<Incoming>, Response = Response<Body>, Error = Infallible>
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    let conn = proxy
        .server
        .serve_connection_with_upgrades(TokioIo::new(io), svc);
    tokio::pin!(conn);
    let result = tokio::select! {
        r = conn.as_mut() => r,
        () = proxy.shutdown.cancelled() => {
            conn.as_mut().graceful_shutdown();
            conn.await
        }
    };
    if let Err(e) = result {
        debug!(%peer, error = %e, "connection ended with error");
    }
}

/// The HTTPS listener: TLS, then the proxy.
pub async fn serve_https(listener: TcpListener, shared: Shared, proxy: Arc<Proxy>) {
    let p = proxy.clone();
    accept_loop(listener, proxy, move |tcp, peer| {
        let proxy = p.clone();
        let shared = shared.clone();
        async move {
            let rt = shared.load();
            let Some(slot) = admit(&proxy, &rt, peer.ip()) else {
                return;
            };
            let _open = proxy.metrics.connection();
            // Read the ClientHello first: its SNI decides whether a client certificate is
            // required (Authenticated Origin Pulls).
            let mut origin_pull = None;
            let handshake = async {
                let start = LazyConfigAcceptor::new(Acceptor::default(), tcp).await?;
                let sni = start.client_hello().server_name().and_then(normalize_host);
                let (config, pull) = rt.tls.choose(sni.as_deref());
                origin_pull = pull;
                start.into_stream(config).await
            };
            let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(e)) => {
                    proxy.metrics.handshake_failed();
                    if origin_pull.is_some() && no_client_certificate(&e) {
                        no_origin_pull_certificate(&proxy, peer.ip());
                    }
                    return debug!(%peer, error = %e, "TLS handshake failed");
                }
                Err(_) => {
                    proxy.metrics.handshake_failed();
                    return debug!(%peer, "TLS handshake timed out");
                }
            };
            drop(rt);
            let (_, server_conn) = tls.get_ref();
            let Some(sni) = server_conn.server_name().and_then(normalize_host) else {
                return; // unreachable: the cert resolver refuses handshakes without SNI
            };
            let conn = Arc::new(ConnInfo {
                peer_ip: peer.ip().to_canonical(),
                sni,
                tls: Negotiated::of(server_conn),
                origin_pull,
                slot,
            });
            proxy
                .metrics
                .handshake(conn.tls.version == "TLSv1.3", conn.tls.pqc());
            debug!(
                %peer, sni = %conn.sni, tls = conn.tls.version,
                group = ?conn.tls.group, pqc = conn.tls.pqc(), "TLS established"
            );

            let svc_proxy = proxy.clone();
            let svc = service_fn(move |req| {
                let proxy = svc_proxy.clone();
                let conn = conn.clone();
                // Each request sees the config that's live when it starts.
                let rt = shared.load();
                async move { Ok::<_, Infallible>(proxy.handle(rt, conn, req).await) }
            });
            serve_connection(&proxy, tls, svc, peer).await;
        }
    })
    .await;
}

/// Whether a handshake failed because the client sent no certificate.
fn no_client_certificate(e: &io::Error) -> bool {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|e| matches!(e, rustls::Error::NoCertificatesPresented))
}

/// A site with Authenticated Origin Pulls got a handshake without a client certificate.
/// From anywhere else that's expected (someone reaching the origin directly) and only logged
/// at debug; from Cloudflare itself it means the feature is off on Cloudflare's side, which
/// takes the site down, so it's a warning (at most every 10 minutes).
fn no_origin_pull_certificate(proxy: &Proxy, peer: IpAddr) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST_WARNING: AtomicU64 = AtomicU64::new(0);
    if !proxy.cloudflare.contains(peer.to_canonical()) {
        return;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let last = LAST_WARNING.load(Ordering::Relaxed);
    if now.saturating_sub(last) >= 600
        && LAST_WARNING
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        warn!(
            %peer,
            "Cloudflare connected without a client certificate to a site with \
             cloudflare_origin_pulls: turn on Authenticated Origin Pulls in Cloudflare \
             (SSL/TLS > Origin Server) for this hostname, or the site stays unreachable"
        );
    }
}

/// The plain-HTTP listener: answers ACME HTTP-01 challenges, redirects known hosts to HTTPS.
pub async fn serve_http(
    listener: TcpListener,
    shared: Shared,
    proxy: Arc<Proxy>,
    challenges: Arc<Challenges>,
) {
    let p = proxy.clone();
    accept_loop(listener, proxy, move |tcp, peer| {
        let proxy = p.clone();
        let shared = shared.clone();
        let challenges = challenges.clone();
        async move {
            let rt = shared.load();
            let Some(_slot) = admit(&proxy, &rt, peer.ip()) else {
                return;
            };
            let _open = proxy.metrics.connection();
            drop(rt);
            let svc_proxy = proxy.clone();
            let svc = service_fn(move |req| {
                let started = std::time::Instant::now();
                let mode = shared.load().config.cloudflare.mode;
                let client = svc_proxy.cloudflare.client(mode, peer.ip(), req.headers());
                let entry = Entry::for_request(&req, client.ip, None);
                svc_proxy.metrics.plain_http_request();
                let rt = shared.load();
                let now = std::time::Instant::now();
                let path = req.uri().path();
                let resp = match path.strip_prefix(CHALLENGE_PREFIX) {
                    Some(token) => acme_challenge(&challenges, token),
                    // Scanners probe port 80 too.
                    None if let Some(r) =
                        svc_proxy.limits.blocked(&rt.throttle, client.ip, now) =>
                    {
                        svc_proxy.metrics.refused(Refusal::ScannerBlocked);
                        pages::blocked(Format::Html, r.retry_after())
                    }
                    None if crate::proxy::scanner_probe(path) => {
                        let host = req
                            .headers()
                            .get(header::HOST)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("-");
                        let host = normalize_host(host).unwrap_or_else(|| host.to_owned());
                        svc_proxy
                            .limits
                            .probe(&rt.throttle, &host, client.ip, path, now);
                        svc_proxy.metrics.refused(Refusal::ScannerProbe);
                        pages::error(StatusCode::NOT_FOUND, Format::Html)
                    }
                    None if client.via_cloudflare && cloudflare::flexible_ssl(req.headers()) => {
                        flexible_ssl_page()
                    }
                    None => redirect_to_https(&shared, &req),
                };
                let resp = svc_proxy.access.wrap(resp, entry, started);
                async move { Ok::<_, Infallible>(resp) }
            });
            serve_connection(&proxy, tcp, svc, peer).await;
        }
    })
    .await;
}

/// Whether to take a connection from `peer`: `cloudflare.mode = "only"`, then
/// `max_connections`. `Some(slot)` holds its place in the count.
fn admit(
    proxy: &Proxy,
    rt: &crate::runtime::Runtime,
    peer: IpAddr,
) -> Option<Option<crate::throttle::limits::ConnTicket>> {
    if !proxy.cloudflare.admits(rt.config.cloudflare.mode, peer) {
        proxy.metrics.refused(Refusal::NotCloudflare);
        debug!(%peer, "refused: not a Cloudflare address (cloudflare.mode = \"only\")");
        return None;
    }
    let slot = connection_slot(proxy, rt, peer);
    if slot.is_none() {
        proxy.metrics.refused(Refusal::TooManyConnections);
        debug!(%peer, "refused: too many connections from this address");
    }
    slot
}

/// Counts a new connection from `peer` against `max_connections`. `None`: refuse it.
/// Cloudflare's addresses carry all its visitors, so they aren't counted.
fn connection_slot(
    proxy: &Proxy,
    rt: &crate::runtime::Runtime,
    peer: IpAddr,
) -> Option<Option<crate::throttle::limits::ConnTicket>> {
    let peer = peer.to_canonical();
    if rt.config.cloudflare.mode != crate::config::CloudflareMode::Off
        && proxy.cloudflare.contains(peer)
    {
        return Some(None);
    }
    proxy
        .limits
        .connect(&rt.throttle, peer, std::time::Instant::now())
}

/// Cloudflare forwards an HTTPS visit as plain HTTP ("Flexible" SSL): a redirect to HTTPS
/// would come straight back the same way, forever. Say how to fix it instead.
fn flexible_ssl_page() -> Response<Body> {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        warn!(
            "Cloudflare is forwarding HTTPS visits over plain HTTP (SSL/TLS mode \"Flexible\"); \
             set it to \"Full (strict)\" in Cloudflare's dashboard. Those visits get an error \
             page until then"
        );
    }
    pages::error_with(
        StatusCode::BAD_REQUEST,
        "This site's Cloudflare SSL/TLS mode is \"Flexible\", which sends visits to the server \
         unencrypted and would loop between HTTP and HTTPS. The site owner needs to set it to \
         \"Full (strict)\" in Cloudflare.",
        Format::Html,
    )
}

/// The key authorization for a pending HTTP-01 challenge, whatever the Host (the token is
/// the secret), or 404.
fn acme_challenge(challenges: &Challenges, token: &str) -> Response<Body> {
    let valid = !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    match challenges.get(token).filter(|_| valid) {
        Some(key_auth) => {
            debug!(token, "answered ACME challenge");
            let mut resp = Response::new(body::full(key_auth));
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            resp
        }
        None => {
            let mut resp = Response::new(body::empty());
            *resp.status_mut() = StatusCode::NOT_FOUND;
            resp
        }
    }
}

fn redirect_to_https<B>(shared: &Shared, req: &Request<B>) -> Response<Body> {
    let rt = shared.load();
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()))
        .and_then(normalize_host);
    let Some(host) = host.filter(|h| rt.sites.lookup(h).is_some()) else {
        return pages::error(StatusCode::MISDIRECTED_REQUEST, Format::Html);
    };
    // Keep a non-standard HTTPS port (development setups) in the redirect.
    let port = match rt.config.listen.https.first().map(SocketAddr::port) {
        Some(443) | None => String::new(),
        Some(p) => format!(":{p}"),
    };
    let pq = req.uri().path_and_query().map_or("/", |pq| pq.as_str());
    let location = format!("https://{host}{port}{pq}");
    let status = if matches!(*req.method(), http::Method::GET | http::Method::HEAD) {
        StatusCode::MOVED_PERMANENTLY
    } else {
        StatusCode::PERMANENT_REDIRECT
    };
    let mut resp = Response::new(body::empty());
    *resp.status_mut() = status;
    match HeaderValue::from_str(&location) {
        Ok(v) => {
            resp.headers_mut().insert(header::LOCATION, v);
            resp
        }
        Err(_) => pages::error(StatusCode::BAD_REQUEST, Format::Html),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_client_certificate_is_recognized() {
        // How tokio-rustls reports rustls errors.
        let e = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::NoCertificatesPresented,
        );
        assert!(no_client_certificate(&e));
        let other = io::Error::new(io::ErrorKind::InvalidData, rustls::Error::DecryptError);
        assert!(!no_client_certificate(&other));
        assert!(!no_client_certificate(&io::ErrorKind::UnexpectedEof.into()));
    }
}
