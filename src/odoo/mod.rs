//! Odoo integration: gevent port discovery and health.
//!
//! Websocket (`/websocket`, Odoo 16+) and longpolling (`/longpolling/*`, Odoo ≤ 15) traffic
//! goes to the gevent port when it's reachable. Both paths are routed the same way, so no
//! version probe is needed for routing. When the gevent port doesn't answer (Odoo running
//! threaded, `workers = 0`), that traffic falls back to the main port.
//!
//! The main port is probed the same way (every 30 s, a TCP connect): for `/metrics`
//! (`janus_odoo_up`) and a warning in the log when Odoo stops accepting connections.
//!
//! Odoo's version (for the dashboard and `janus_odoo_version_info`) comes from its
//! `/web/webclient/version_info` (JSON-RPC, no login, the same since at least Odoo 16):
//! asked when the site starts, every 10 minutes, and as soon as Odoo is back after being
//! down (a restart is when it may have been upgraded).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};

use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::config::Upstream;
use crate::site::Site;

const PROBE_INTERVAL: Duration = Duration::from_secs(30);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// Ask for the version every this many probes (10 minutes)…
const VERSION_EVERY: u32 = 20;
/// …or every this many (2 minutes) while it isn't known.
const VERSION_RETRY: u32 = 4;
/// How long Odoo may take to answer the version request (its workers may be busy).
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
pub const VERSION_PATH: &str = "/web/webclient/version_info";

/// The last version seen per site name, across reloads (a reload makes new `Site`s): so a
/// reload doesn't log the version again, and a change is noticed.
fn known() -> &'static Mutex<HashMap<Arc<str>, Arc<str>>> {
    static KNOWN: std::sync::OnceLock<Mutex<HashMap<Arc<str>, Arc<str>>>> =
        std::sync::OnceLock::new();
    KNOWN.get_or_init(Default::default)
}

/// Probes every site's ports once (concurrently, at most [`PROBE_TIMEOUT`]), then keeps
/// re-probing in the background until shutdown or until the site is dropped by a reload.
pub async fn start_probes(sites: &[Arc<Site>], shutdown: CancellationToken) {
    let mut first = JoinSet::new();
    for site in sites {
        let site = site.clone();
        first.spawn(async move {
            let (http, up) = tokio::join!(reachable(&site.upstream), reachable(&site.gevent));
            site.set_http_up(http);
            if !http {
                log_http(&site, false);
            }
            site.set_gevent_up(up);
            log_state(&site, up, true);
        });
    }
    first.join_all().await;

    for site in sites {
        if let Some(v) = known().lock().expect("not poisoned").get(&site.name) {
            site.set_odoo_version(Some(v.clone()));
        }
        tokio::spawn(probe_loop(Arc::downgrade(site), shutdown.clone()));
    }
}

async fn probe_loop(site: Weak<Site>, shutdown: CancellationToken) {
    if let Some(s) = site.upgrade() {
        update_version(&s).await;
    }
    for round in 1u32.. {
        tokio::select! {
            () = tokio::time::sleep(PROBE_INTERVAL) => {}
            () = shutdown.cancelled() => return,
        }
        let Some(site) = site.upgrade() else { return };
        let (http, up) = tokio::join!(reachable(&site.upstream), reachable(&site.gevent));
        let was_up = site.set_http_up(http);
        if was_up != http {
            log_http(&site, http);
        }
        let unknown = site.odoo_version().is_none();
        if http
            && (!was_up || round % VERSION_EVERY == 0 || (unknown && round % VERSION_RETRY == 0))
        {
            update_version(&site).await;
        }
        if site.set_gevent_up(up) != up {
            log_state(&site, up, false);
        }
    }
}

fn log_http(site: &Site, up: bool) {
    if up {
        info!(site = %site.name, odoo = %site.upstream, "Odoo accepts connections again");
    } else {
        warn!(site = %site.name, odoo = %site.upstream, "Odoo does not accept connections; visitors get 502 until it does");
    }
}

fn log_state(site: &Site, up: bool, first: bool) {
    match (up, first) {
        (true, true) => {
            info!(site = %site.name, gevent = %site.gevent, "websocket traffic goes to the gevent port")
        }
        (true, false) => {
            info!(site = %site.name, gevent = %site.gevent, "gevent port is back; websocket traffic goes there again")
        }
        (false, _) => warn!(
            site = %site.name, gevent = %site.gevent, fallback = %site.upstream,
            "gevent port not reachable; websocket/longpolling go to the main port \
             (fine for Odoo with workers = 0; with workers > 0, check gevent_port)"
        ),
    }
}

/// Asks Odoo for its version and records it; logs the first one seen and any change.
/// A failed request keeps what was known.
async fn update_version(site: &Site) {
    let found = match tokio::time::timeout(VERSION_TIMEOUT, odoo_version(site)).await {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            debug!(site = %site.name, error = %e, "couldn't get Odoo's version");
            return;
        }
        Err(_) => {
            debug!(site = %site.name, "Odoo took too long to say its version");
            return;
        }
    };
    let found: Arc<str> = found.into();
    site.set_odoo_version(Some(found.clone()));
    let before = known()
        .lock()
        .expect("not poisoned")
        .insert(site.name.clone(), found.clone());
    match before {
        None => info!(site = %site.name, version = %found, "Odoo version"),
        Some(old) if old != found => {
            info!(site = %site.name, from = %old, to = %found, "Odoo version changed")
        }
        Some(_) => {}
    }
}

/// `POST /web/webclient/version_info` → `result.server_version` (e.g. `19.0`, `17.0+e`,
/// `saas~18.2`).
async fn odoo_version(site: &Site) -> anyhow::Result<String> {
    use anyhow::{Context, bail};
    let tcp = TcpStream::connect((site.upstream.host(), site.upstream.port())).await?;
    let _ = tcp.set_nodelay(true);
    let (mut send, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp)).await?;
    tokio::spawn(conn);
    let req = hyper::Request::post(VERSION_PATH)
        .header(hyper::header::HOST, &*site.name)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .header(
            hyper::header::USER_AGENT,
            concat!("janus/", env!("CARGO_PKG_VERSION")),
        )
        .body(Full::new(Bytes::from_static(
            br#"{"jsonrpc":"2.0","method":"call","params":{},"id":1}"#,
        )))?;
    let resp = send.send_request(req).await?;
    if resp.status() != hyper::StatusCode::OK {
        bail!("Odoo answered {}", resp.status());
    }
    let body = Limited::new(resp.into_body(), 64 * 1024)
        .collect()
        .await
        .map_err(|e| anyhow::anyhow!("reading the answer: {e}"))?
        .to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&body).context("not JSON")?;
    let version = v["result"]["server_version"]
        .as_str()
        .context("no result.server_version in the answer")?;
    clean_version(version).context("unexpected version string")
}

/// Keeps a version string safe to show and to use as a metrics label.
fn clean_version(v: &str) -> Option<String> {
    let ok = !v.is_empty()
        && v.len() <= 40
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '~' | '-' | '_'));
    ok.then(|| v.to_owned())
}

async fn reachable(addr: &Upstream) -> bool {
    let target = (addr.host(), addr.port());
    matches!(
        tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(target)).await,
        Ok(Ok(_))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_kept_only_when_plain() {
        for v in ["19.0", "17.0+e", "saas~18.2", "16.0-20240101", "18.1a1"] {
            assert_eq!(clean_version(v).as_deref(), Some(v));
        }
        for v in ["", "19.0\"} 1\nfake", "<script>", &"9".repeat(41)] {
            assert_eq!(clean_version(v), None, "{v}");
        }
    }
}
