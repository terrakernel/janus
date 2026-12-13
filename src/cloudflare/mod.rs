//! Cloudflare in front of Janus: the real client IP, and Cloudflare-only mode.
//!
//! - A request whose TCP peer is in Cloudflare's published ranges came through Cloudflare:
//!   its client is `CF-Connecting-IP`. Cloudflare reuses one connection for many visitors,
//!   so this is decided per request, not per connection.
//! - From any other peer, `CF-*` headers are someone pretending: they're ignored, and
//!   removed before the request reaches Odoo.
//! - The ranges are bundled. Once Cloudflare is actually in use (a request came from a
//!   Cloudflare address, or `mode = "only"`), they're refreshed daily from Cloudflare's API,
//!   so installs that don't use Cloudflare never contact it.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use http::{HeaderMap, HeaderName};
use http_body_util::{BodyExt, Empty, Limited};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::config::{Cidr, CloudflareMode};
use crate::runtime::Shared;

/// Cloudflare's ranges as published at <https://www.cloudflare.com/ips/> (checked 2026-12-13).
pub const BUNDLED: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

const REFRESH_URL: &str = "https://api.cloudflare.com/client/v4/ips";
const REFRESH_EVERY: Duration = Duration::from_secs(24 * 3600);
const RETRY_AFTER: Duration = Duration::from_secs(3600);
const MAX_ANSWER: usize = 64 << 10;

pub const CF_CONNECTING_IP: HeaderName = HeaderName::from_static("cf-connecting-ip");
pub const CF_RAY: HeaderName = HeaderName::from_static("cf-ray");
pub const CF_IPCOUNTRY: HeaderName = HeaderName::from_static("cf-ipcountry");
pub const CF_VISITOR: HeaderName = HeaderName::from_static("cf-visitor");
/// Headers only Cloudflare may set. Passed on to Odoo from Cloudflare (modules use e.g.
/// `CF-IPCountry`), removed from everyone else.
const CF_HEADERS: &[&str] = &[
    "cf-connecting-ip",
    "cf-connecting-ipv6",
    "cf-pseudo-ipv4",
    "cf-ipcountry",
    "cf-ray",
    "cf-visitor",
    "cf-worker",
    "cdn-loop",
    "true-client-ip",
];

/// Who sent a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Client {
    /// The visitor: `CF-Connecting-IP` through Cloudflare, else the TCP peer.
    pub ip: IpAddr,
    /// The TCP peer is a Cloudflare address.
    pub via_cloudflare: bool,
}

/// Cloudflare's ranges (swapped on refresh) and whether Cloudflare is in use.
pub struct Cloudflare {
    ranges: ArcSwap<Vec<Cidr>>,
    seen: AtomicBool,
    seen_notify: Notify,
}

impl Default for Cloudflare {
    fn default() -> Self {
        Self::with_ranges(
            BUNDLED
                .iter()
                .map(|r| r.parse().expect("bundled range"))
                .collect(),
        )
    }
}

impl Cloudflare {
    pub fn with_ranges(ranges: Vec<Cidr>) -> Self {
        Self {
            ranges: ArcSwap::from_pointee(ranges),
            seen: AtomicBool::new(false),
            seen_notify: Notify::new(),
        }
    }

    /// Tests: pretend other addresses (127.0.0.1) are Cloudflare's.
    #[cfg(test)]
    pub fn set_ranges(&self, ranges: &[&str]) {
        self.ranges.store(Arc::new(
            ranges.iter().map(|r| r.parse().unwrap()).collect(),
        ));
    }

    /// Whether `ip` is a Cloudflare address. The first hit starts the range refresh.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let hit = self.ranges.load().iter().any(|c| c.contains(ip));
        if hit && !self.seen.swap(true, Ordering::Relaxed) {
            self.seen_notify.notify_one();
        }
        hit
    }

    /// The client of a request from TCP peer `peer`.
    pub fn client(&self, mode: CloudflareMode, peer: IpAddr, headers: &HeaderMap) -> Client {
        let peer = peer.to_canonical();
        if mode == CloudflareMode::Off || !self.contains(peer) {
            return Client {
                ip: peer,
                via_cloudflare: false,
            };
        }
        // Without the header (Cloudflare's own health checks), the peer is the client.
        let ip = headers
            .get(CF_CONNECTING_IP)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .map_or(peer, |ip| ip.to_canonical());
        Client {
            ip,
            via_cloudflare: true,
        }
    }

    /// With `mode = "only"`: whether a connection from `peer` may proceed. Loopback stays
    /// allowed (local health checks, `curl` on the server).
    pub fn admits(&self, mode: CloudflareMode, peer: IpAddr) -> bool {
        let peer = peer.to_canonical();
        mode != CloudflareMode::Only || peer.is_loopback() || self.contains(peer)
    }

    /// Refreshes the ranges daily once Cloudflare is in use, until shutdown.
    pub async fn refresh_loop(self: Arc<Self>, shared: Shared, shutdown: CancellationToken) {
        let mut failures = 0u32;
        loop {
            let cfg = shared.load().config.cloudflare.clone();
            let wanted = cfg.refresh
                && cfg.mode != CloudflareMode::Off
                && (cfg.mode == CloudflareMode::Only || self.seen.load(Ordering::Relaxed));
            let wait = if wanted {
                match fetch().await.and_then(|r| self.apply(r)) {
                    Ok(()) => {
                        failures = 0;
                        REFRESH_EVERY
                    }
                    Err(e) => {
                        failures += 1;
                        // Once per outage at warn: the bundled/previous ranges still work.
                        if failures == 1 {
                            warn!(error = %format!("{e:#}"), "refreshing Cloudflare's IP ranges failed; keeping the current ones");
                        } else {
                            debug!(error = %format!("{e:#}"), failures, "refreshing Cloudflare's IP ranges failed");
                        }
                        RETRY_AFTER
                    }
                }
            } else {
                // Woken by the first Cloudflare request; the timeout catches a reload to
                // `mode = "only"`.
                RETRY_AFTER
            };
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = self.seen_notify.notified(), if !wanted => {}
                () = tokio::time::sleep(wait) => {}
            }
        }
    }

    fn apply(&self, ranges: Vec<Cidr>) -> Result<()> {
        let mut new: Vec<String> = ranges.iter().map(ToString::to_string).collect();
        let mut old: Vec<String> = self.ranges.load().iter().map(ToString::to_string).collect();
        new.sort();
        old.sort();
        if new == old {
            debug!(ranges = new.len(), "Cloudflare's IP ranges unchanged");
        } else {
            let added: Vec<&String> = new.iter().filter(|r| !old.contains(r)).collect();
            let removed: Vec<&String> = old.iter().filter(|r| !new.contains(r)).collect();
            info!(?added, ?removed, "Cloudflare's IP ranges updated");
            self.ranges.store(Arc::new(ranges));
        }
        Ok(())
    }
}

/// Removes Cloudflare's headers from a request that didn't come through Cloudflare.
pub fn strip_spoofed(headers: &mut HeaderMap) {
    // Usually there are none: don't look each one up.
    if !headers.keys().any(|n| CF_HEADERS.contains(&n.as_str())) {
        return;
    }
    for h in CF_HEADERS {
        headers.remove(*h);
    }
}

/// `CF-Visitor: {"scheme":"https"}` on a plain-HTTP request: Cloudflare's "Flexible" SSL
/// mode, where redirecting to HTTPS loops forever.
pub fn flexible_ssl(headers: &HeaderMap) -> bool {
    headers
        .get(CF_VISITOR)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.replace(' ', "").contains("\"scheme\":\"https\""))
}

async fn fetch() -> Result<Vec<Cidr>> {
    use hyper_util::client::legacy::Client;
    use hyper_util::rt::TokioExecutor;

    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_native_roots(rustls::crypto::aws_lc_rs::default_provider())
        .context("loading the system's CA certificates")?
        .https_only()
        .enable_http1()
        .build();
    let client: Client<_, Empty<bytes::Bytes>> = Client::builder(TokioExecutor::new()).build(https);
    let req = http::Request::get(REFRESH_URL)
        .header(
            http::header::USER_AGENT,
            concat!("janus/", env!("CARGO_PKG_VERSION")),
        )
        .body(Empty::new())?;
    let resp = tokio::time::timeout(Duration::from_secs(30), client.request(req))
        .await
        .context("timed out")??;
    if !resp.status().is_success() {
        bail!("{REFRESH_URL} answered {}", resp.status());
    }
    let body = Limited::new(resp.into_body(), MAX_ANSWER)
        .collect()
        .await
        .map_err(|e| anyhow::anyhow!("reading the answer: {e}"))?
        .to_bytes();
    parse(&body)
}

/// Cloudflare's API answer → ranges, refusing anything implausible (a broken or tampered
/// answer must not make Janus trust the whole internet).
fn parse(body: &[u8]) -> Result<Vec<Cidr>> {
    #[derive(serde::Deserialize)]
    struct Answer {
        success: bool,
        result: Ips,
    }
    #[derive(serde::Deserialize)]
    struct Ips {
        ipv4_cidrs: Vec<String>,
        ipv6_cidrs: Vec<String>,
    }
    let a: Answer = serde_json::from_slice(body).context("not Cloudflare's IP list")?;
    if !a.success {
        bail!("Cloudflare's API reported failure");
    }
    let (v4, v6) = (a.result.ipv4_cidrs, a.result.ipv6_cidrs);
    if v4.len() < 5 || v6.len() < 2 || v4.len() + v6.len() > 200 {
        bail!(
            "implausible list: {} IPv4 and {} IPv6 ranges",
            v4.len(),
            v6.len()
        );
    }
    let mut out = Vec::new();
    for (list, v6_expected, min_prefix) in [(&v4, false, 8), (&v6, true, 16)] {
        for s in list {
            let c: Cidr = s.parse().map_err(|e| anyhow::anyhow!("{e}"))?;
            if c.is_ipv6() != v6_expected || c.prefix() < min_prefix {
                bail!("implausible range {s}");
            }
            out.push(c);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn real_ip_only_from_cloudflare() {
        let cf = Cloudflare::default();
        let h = hm(&[("cf-connecting-ip", "203.0.113.7")]);
        let auto = CloudflareMode::Auto;
        // From Cloudflare (v4, v6, v4-mapped v6): the visitor.
        for peer in ["172.70.1.2", "2a06:98c0:3600::103", "::ffff:104.16.0.1"] {
            assert_eq!(
                cf.client(auto, ip(peer), &h),
                Client {
                    ip: ip("203.0.113.7"),
                    via_cloudflare: true
                },
                "{peer}"
            );
        }
        // Anyone else: the header is a lie.
        assert_eq!(
            cf.client(auto, ip("198.51.100.1"), &h),
            Client {
                ip: ip("198.51.100.1"),
                via_cloudflare: false
            }
        );
        assert_eq!(
            cf.client(CloudflareMode::Off, ip("172.70.1.2"), &h).ip,
            ip("172.70.1.2")
        );
        // From Cloudflare without (or with a broken) header: the peer.
        for h in [hm(&[]), hm(&[("cf-connecting-ip", "nonsense")])] {
            assert_eq!(
                cf.client(auto, ip("172.70.1.2"), &h),
                Client {
                    ip: ip("172.70.1.2"),
                    via_cloudflare: true
                }
            );
        }
        assert_eq!(
            cf.client(
                auto,
                ip("172.70.1.2"),
                &hm(&[("cf-connecting-ip", "::ffff:203.0.113.9")])
            )
            .ip,
            ip("203.0.113.9")
        );
    }

    #[test]
    fn only_mode() {
        let cf = Cloudflare::default();
        let only = CloudflareMode::Only;
        assert!(cf.admits(only, ip("162.158.1.1")));
        assert!(cf.admits(only, ip("127.0.0.1")) && cf.admits(only, ip("::1")));
        assert!(!cf.admits(only, ip("198.51.100.1")));
        assert!(cf.admits(CloudflareMode::Auto, ip("198.51.100.1")));
    }

    #[tokio::test]
    async fn first_cloudflare_request_starts_the_refresh() {
        let cf = Cloudflare::default();
        cf.contains(ip("198.51.100.1"));
        assert!(!cf.seen.load(Ordering::Relaxed));
        cf.contains(ip("104.16.5.5"));
        assert!(cf.seen.load(Ordering::Relaxed));
        // The wake-up is stored for the refresh loop even if it isn't waiting yet.
        tokio::time::timeout(Duration::from_millis(100), cf.seen_notify.notified())
            .await
            .unwrap();
    }

    #[test]
    fn flexible_ssl_detection() {
        assert!(flexible_ssl(&hm(&[(
            "cf-visitor",
            "{\"scheme\":\"https\"}"
        )])));
        assert!(flexible_ssl(&hm(&[(
            "cf-visitor",
            "{\"scheme\": \"https\"}"
        )])));
        assert!(!flexible_ssl(&hm(&[(
            "cf-visitor",
            "{\"scheme\":\"http\"}"
        )])));
        assert!(!flexible_ssl(&hm(&[])));
    }

    #[test]
    fn refresh_answers() {
        let answer = |v4: &[&str], v6: &[&str], ok: bool| {
            serde_json::json!({"result": {"ipv4_cidrs": v4, "ipv6_cidrs": v6, "etag": "x"}, "success": ok, "errors": [], "messages": []})
                .to_string()
        };
        let (v4, v6) = BUNDLED.split_at(15);
        assert_eq!(
            parse(answer(v4, v6, true).as_bytes()).unwrap().len(),
            BUNDLED.len()
        );
        assert!(parse(answer(v4, v6, false).as_bytes()).is_err());
        assert!(
            parse(answer(&v4[..3], v6, true).as_bytes()).is_err(),
            "too few"
        );
        let mut wide = v4.to_vec();
        wide.push("0.0.0.0/0");
        assert!(
            parse(answer(&wide, v6, true).as_bytes()).is_err(),
            "the whole internet"
        );
        let mut swapped = v4.to_vec();
        swapped.push("2400:cb00::/32");
        assert!(
            parse(answer(&swapped, v6, true).as_bytes()).is_err(),
            "v6 in the v4 list"
        );
        assert!(parse(b"<html>captive portal</html>").is_err());
    }

    /// Cloudflare's live list still matches the bundled one. Needs the network:
    /// `cargo test -- --ignored cloudflare`.
    #[tokio::test]
    #[ignore = "network"]
    async fn bundled_ranges_are_current() {
        let mut live: Vec<String> = fetch()
            .await
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect();
        let mut bundled: Vec<String> = BUNDLED
            .iter()
            .map(|s| s.parse::<Cidr>().unwrap().to_string())
            .collect();
        live.sort();
        bundled.sort();
        assert_eq!(live, bundled);
    }
}
