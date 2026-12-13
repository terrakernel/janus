//! Header rewriting between client and Odoo.
//!
//! To Odoo: hop-by-hop headers removed, client-supplied forwarding headers replaced by the
//! ones Odoo's `proxy_mode` reads (`X-Forwarded-For/-Host/-Proto`, `X-Real-IP`), `Host`
//! passed through unchanged (Odoo's `dbfilter` uses it), HTTP/2 cookies joined.
//! To the client: hop-by-hop headers removed, default security headers added if absent.

use std::net::IpAddr;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};

static X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
static X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
static X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
static X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");

/// Hop-by-hop headers (RFC 9110 §7.6.1): removed in both directions.
fn hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// Forwarding headers a client may have sent: Odoo would believe them.
fn forwarding(name: &str) -> bool {
    matches!(
        name,
        "x-forwarded-for"
            | "x-forwarded-host"
            | "x-forwarded-proto"
            | "x-forwarded-port"
            | "x-forwarded-prefix"
            | "x-real-ip"
            | "forwarded"
    )
}

/// Removes the headers `drop` picks, and any the `Connection` header names. One pass over
/// the headers present; nothing is allocated when there's nothing to remove (the usual case).
fn strip(h: &mut HeaderMap, drop: fn(&str) -> bool) {
    let mut doomed: Vec<HeaderName> = Vec::new();
    for v in h.get_all(header::CONNECTION) {
        let Ok(v) = v.to_str() else { continue };
        for t in v.split(',') {
            if let Ok(n) = HeaderName::from_bytes(t.trim().as_bytes())
                // A client can't make Janus drop framing or routing headers this way.
                && n != header::HOST
                && n != header::CONTENT_LENGTH
            {
                doomed.push(n);
            }
        }
    }
    for name in h.keys() {
        if drop(name.as_str()) {
            doomed.push(name.clone());
        }
    }
    for name in doomed {
        h.remove(name);
    }
}

/// Rewrites request headers for Odoo. `raw_host` is the client's host, as sent.
pub fn to_upstream(h: &mut HeaderMap, raw_host: &str, client_ip: IpAddr, websocket_upgrade: bool) {
    // Hop-by-hop headers, and forwarding headers from the client: never trusted (Odoo would
    // believe them). `client_ip` is the resolved client (behind Cloudflare: CF-Connecting-IP
    // from a verified peer).
    strip(h, |n| hop_by_hop(n) || forwarding(n));

    // HTTP/2 may split cookies into several fields; HTTP/1.1 needs one (RFC 9113 §8.2.3).
    if h.get_all(header::COOKIE).iter().nth(1).is_some() {
        let joined = h
            .get_all(header::COOKIE)
            .iter()
            .map(HeaderValue::as_bytes)
            .collect::<Vec<_>>()
            .join(&b"; "[..]);
        if let Ok(v) = HeaderValue::from_bytes(&joined) {
            h.insert(header::COOKIE, v);
        }
    }

    let host = HeaderValue::from_str(raw_host).expect("host was validated");
    let ip = HeaderValue::from_str(&client_ip.to_string()).expect("an IP is a valid header value");
    h.insert(header::HOST, host.clone());
    h.insert(X_FORWARDED_HOST.clone(), host);
    h.insert(X_FORWARDED_PROTO.clone(), HeaderValue::from_static("https"));
    h.insert(X_FORWARDED_FOR.clone(), ip.clone());
    h.insert(X_REAL_IP.clone(), ip);

    if websocket_upgrade {
        h.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
}

/// Rewrites Odoo's response headers for the client (not used for `101 Switching Protocols`).
pub fn to_client(h: &mut HeaderMap) {
    strip(h, hop_by_hop);
    // Defaults, unless Odoo set its own. TODO: per-site overrides.
    for (name, value) in [
        (header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "strict-origin-when-cross-origin"),
        (header::X_FRAME_OPTIONS, "SAMEORIGIN"),
    ] {
        h.entry(name).or_insert(HeaderValue::from_static(value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    #[test]
    fn upstream_headers() {
        let mut h = map(&[
            ("connection", "keep-alive, x-secret"),
            ("x-secret", "1"),
            ("keep-alive", "timeout=5"),
            ("x-forwarded-for", "6.6.6.6"),
            ("x-real-ip", "6.6.6.6"),
            ("forwarded", "for=6.6.6.6"),
            ("cookie", "session_id=abc"),
            ("cookie", "frontend_lang=en_US"),
            ("content-type", "application/json"),
        ]);
        to_upstream(
            &mut h,
            "erp.example.com",
            "203.0.113.9".parse().unwrap(),
            false,
        );
        assert_eq!(h["host"], "erp.example.com");
        assert_eq!(h["x-forwarded-host"], "erp.example.com");
        assert_eq!(h["x-forwarded-proto"], "https");
        assert_eq!(h["x-forwarded-for"], "203.0.113.9");
        assert_eq!(h["x-real-ip"], "203.0.113.9");
        assert_eq!(h.get_all("x-forwarded-for").iter().count(), 1);
        assert_eq!(h["cookie"], "session_id=abc; frontend_lang=en_US");
        assert_eq!(h["content-type"], "application/json");
        for gone in ["connection", "keep-alive", "x-secret", "forwarded"] {
            assert!(!h.contains_key(gone), "{gone}");
        }
    }

    #[test]
    fn connection_cannot_strip_content_length() {
        let mut h = map(&[
            ("connection", "content-length, host"),
            ("content-length", "10"),
        ]);
        to_upstream(&mut h, "a.example.com", "10.0.0.1".parse().unwrap(), false);
        assert_eq!(h["content-length"], "10");
    }

    #[test]
    fn websocket_upgrade_headers_kept() {
        let mut h = map(&[("connection", "Upgrade"), ("upgrade", "websocket")]);
        to_upstream(&mut h, "a.example.com", "10.0.0.1".parse().unwrap(), true);
        assert_eq!(h["connection"], "upgrade");
        assert_eq!(h["upgrade"], "websocket");
    }

    #[test]
    fn client_headers() {
        let mut h = map(&[
            ("x-frame-options", "DENY"),
            ("transfer-encoding", "chunked"),
        ]);
        to_client(&mut h);
        assert_eq!(h["x-frame-options"], "DENY");
        assert_eq!(h["x-content-type-options"], "nosniff");
        assert!(h.contains_key("strict-transport-security"));
        assert!(!h.contains_key("transfer-encoding"));
    }
}
