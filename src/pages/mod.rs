//! Built-in error pages (400, 403, 413, 421, 502, 504, …) as HTML, or as JSON-RPC errors for
//! Odoo's own background requests so the web client shows an error instead of failing to
//! parse HTML. The maintenance page (`503`).
//!
//! Per-site overrides: `error_pages = "/dir"` with `<code>.html` files (and
//! `maintenance.html`), read at startup and reload, served as they are (no templating) in
//! place of the built-in HTML page. Only pages Janus makes itself are replaced (they carry
//! [`JanusPage`]); Odoo's own error pages pass through untouched.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http::{HeaderValue, Response, StatusCode, header};

use crate::body::{Body, full};

/// Marks a response Janus made itself (so a site's own page may replace it).
#[derive(Debug, Clone, Copy)]
pub struct JanusPage {
    pub maintenance: bool,
}

/// Status codes a site may replace with its own page.
pub const CUSTOM_CODES: [u16; 9] = [400, 403, 404, 413, 429, 500, 502, 503, 504];
const MAX_PAGE: u64 = 1 << 20;

/// A site's own pages (`error_pages`).
#[derive(Debug, Default)]
pub struct Custom {
    pages: HashMap<u16, Bytes>,
    maintenance: Option<Bytes>,
}

impl Custom {
    /// Reads `<code>.html` and `maintenance.html` from `dir` (each optional, at most 1 MiB).
    pub fn load(dir: &Path) -> Result<Self> {
        if !dir.is_dir() {
            bail!("error_pages: {} is not a directory", dir.display());
        }
        let read = |name: String| -> Result<Option<Bytes>> {
            let path = dir.join(&name);
            match std::fs::metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e).with_context(|| format!("error_pages: {}", path.display())),
                Ok(m) if m.len() > MAX_PAGE => {
                    bail!("error_pages: {} is over 1 MiB", path.display())
                }
                Ok(_) => std::fs::read(&path)
                    .map(|b| Some(Bytes::from(b)))
                    .with_context(|| format!("error_pages: reading {}", path.display())),
            }
        };
        let mut pages = HashMap::new();
        for code in CUSTOM_CODES {
            if let Some(b) = read(format!("{code}.html"))? {
                pages.insert(code, b);
            }
        }
        Ok(Self {
            pages,
            maintenance: read("maintenance.html".into())?,
        })
    }

    /// Which pages there are, for `janus check`.
    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.pages.keys().map(|c| c.to_string()).collect();
        v.sort();
        if self.maintenance.is_some() {
            v.push("maintenance".into());
        }
        v
    }

    /// Replaces the body of an HTML page Janus made with the site's own, if it has one.
    /// The maintenance page falls back to `503.html`.
    pub fn apply(&self, resp: Response<Body>) -> Response<Body> {
        let Some(mark) = resp.extensions().get::<JanusPage>().copied() else {
            return resp;
        };
        let html = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes().starts_with(b"text/html"));
        let own = mark
            .maintenance
            .then_some(self.maintenance.as_ref())
            .flatten()
            .or_else(|| self.pages.get(&resp.status().as_u16()));
        match own {
            Some(page) if html => {
                let (parts, _) = resp.into_parts();
                Response::from_parts(parts, full(page.clone()))
            }
            _ => resp,
        }
    }
}

/// How the client wants errors served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Html,
    Json,
}

impl Format {
    /// JSON for Odoo's RPC endpoints and any request that posts JSON.
    pub fn for_request(path: &str, headers: &http::HeaderMap) -> Self {
        let json_body = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| {
                ct.trim_start()
                    .to_ascii_lowercase()
                    .starts_with("application/json")
            });
        if json_body || path == "/jsonrpc" || path.starts_with("/web/dataset/") {
            Self::Json
        } else {
            Self::Html
        }
    }
}

fn message(status: StatusCode) -> &'static str {
    match status {
        StatusCode::BAD_REQUEST => "The request could not be understood.",
        StatusCode::FORBIDDEN => "Access to this page is restricted.",
        StatusCode::NOT_FOUND => "This page does not exist.",
        StatusCode::PAYLOAD_TOO_LARGE => "The request is larger than this server accepts.",
        StatusCode::MISDIRECTED_REQUEST => "This server does not serve the requested hostname.",
        StatusCode::BAD_GATEWAY => "Odoo is not reachable right now. Please try again shortly.",
        StatusCode::SERVICE_UNAVAILABLE => "The service is temporarily unavailable.",
        StatusCode::GATEWAY_TIMEOUT => "Odoo took too long to respond.",
        StatusCode::TOO_MANY_REQUESTS => "Too many attempts. Please wait a moment and try again.",
        _ => "The request failed.",
    }
}

/// An error response with the built-in page for `status`.
pub fn error(status: StatusCode, format: Format) -> Response<Body> {
    error_with(status, message(status), format)
}

/// An error response with its own message (plain text; HTML-escaped here).
pub fn error_with(status: StatusCode, msg: &str, format: Format) -> Response<Body> {
    let reason = status.canonical_reason().unwrap_or("Error");
    let escaped = msg
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let (ctype, body) = match format {
        Format::Html => (
            "text/html; charset=utf-8",
            format!(
                "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>{code} {reason}</title>\
                 <meta name=\"viewport\" content=\"width=device-width\">\
                 <style>body{{font:16px/1.5 system-ui,sans-serif;max-width:36em;margin:15vh auto;padding:0 1em;color:#333}}\
                 h1{{font-size:1.4em}}</style></head>\
                 <body><h1>{code} {reason}</h1><p>{escaped}</p></body></html>\n",
                code = status.as_u16()
            ),
        ),
        Format::Json => (
            "application/json",
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {
                    "code": status.as_u16(),
                    "message": reason,
                    "data": {
                        "name": format!("janus.{}", status.as_u16()),
                        "message": msg,
                        "debug": "",
                        "arguments": [msg],
                        "context": {},
                    },
                },
            })
            .to_string(),
        ),
    };
    let mut resp = Response::new(full(body));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.extensions_mut()
        .insert(JanusPage { maintenance: false });
    resp
}

/// `503` for a site in maintenance: a page that checks again every 30 s, with the message
/// given when it was switched on.
pub fn maintenance(format: Format, message: Option<&str>) -> Response<Body> {
    let text = message.unwrap_or("This site is being updated and will be back shortly.");
    let mut resp = match format {
        Format::Json => error_with(StatusCode::SERVICE_UNAVAILABLE, text, format),
        Format::Html => {
            let escaped = text
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            let body = format!(
                "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Down for maintenance</title>\
                 <meta name=\"viewport\" content=\"width=device-width\">\
                 <meta http-equiv=\"refresh\" content=\"30\">\
                 <style>body{{font:16px/1.5 system-ui,sans-serif;max-width:36em;margin:15vh auto;padding:0 1em;color:#333}}\
                 h1{{font-size:1.4em}}.small{{color:#777;font-size:.9em}}</style></head>\
                 <body><h1>Down for maintenance</h1><p>{escaped}</p>\
                 <p class=\"small\">This page checks again every 30 seconds.</p></body></html>\n"
            );
            let mut r = error(StatusCode::SERVICE_UNAVAILABLE, format);
            *r.body_mut() = full(body);
            r
        }
    };
    resp.extensions_mut()
        .insert(JanusPage { maintenance: true });
    with_retry_after(resp, crate::maintenance::RETRY_AFTER)
}

/// `429` with `Retry-After` (whole seconds, rounded up).
pub fn too_many(format: Format, retry_after: std::time::Duration) -> Response<Body> {
    with_retry_after(error(StatusCode::TOO_MANY_REQUESTS, format), retry_after)
}

/// `429` from the per-address limits (not a login matter: its own message).
pub fn rate_limited(format: Format, retry_after: std::time::Duration) -> Response<Body> {
    let resp = error_with(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many requests from your address. Please wait a moment and try again.",
        format,
    );
    with_retry_after(resp, retry_after)
}

/// `403` for an address blocked as a scanner, with `Retry-After`.
pub fn blocked(format: Format, retry_after: std::time::Duration) -> Response<Body> {
    let resp = error_with(
        StatusCode::FORBIDDEN,
        "Access from your address is temporarily blocked.",
        format,
    );
    with_retry_after(resp, retry_after)
}

fn with_retry_after(mut resp: Response<Body>, retry_after: std::time::Duration) -> Response<Body> {
    let secs = retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0);
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(secs.max(1)));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_pages_replace_only_janus_html() {
        let dir = std::env::temp_dir().join(format!("janus-pages-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("502.html"), "<h1>Our ERP is restarting</h1>").unwrap();
        std::fs::write(dir.join("maintenance.html"), "<h1>Upgrade in progress</h1>").unwrap();
        let custom = Custom::load(&dir).unwrap();
        assert_eq!(custom.names(), ["502", "maintenance"]);
        let body = |r: Response<Body>| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            use http_body_util::BodyExt;
            String::from_utf8(
                rt.block_on(r.into_body().collect())
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            )
            .unwrap()
        };
        assert_eq!(
            body(custom.apply(error(StatusCode::BAD_GATEWAY, Format::Html))),
            "<h1>Our ERP is restarting</h1>"
        );
        assert!(
            body(custom.apply(error(StatusCode::BAD_GATEWAY, Format::Json))).contains("jsonrpc"),
            "JSON stays"
        );
        assert!(
            body(custom.apply(error(StatusCode::GATEWAY_TIMEOUT, Format::Html))).contains("504"),
            "no 504.html"
        );
        let m = custom.apply(maintenance(Format::Html, Some("x")));
        assert_eq!(m.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(m.headers()["retry-after"], "60");
        assert_eq!(body(m), "<h1>Upgrade in progress</h1>");
        // Odoo's own 502 (no mark) passes through.
        let mut odoo = Response::new(full("odoo's page"));
        *odoo.status_mut() = StatusCode::BAD_GATEWAY;
        odoo.headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        assert_eq!(body(custom.apply(odoo)), "odoo's page");
        // Built-in maintenance page: the message, escaped.
        assert!(
            body(maintenance(Format::Html, Some("back at <b>14:00</b>")))
                .contains("back at &lt;b&gt;14:00&lt;/b&gt;")
        );
        std::fs::write(dir.join("503.html"), vec![b'x'; (MAX_PAGE + 1) as usize]).unwrap();
        assert!(Custom::load(&dir).is_err(), "over 1 MiB");
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(Custom::load(&dir).is_err(), "not a directory");
    }

    #[test]
    fn format_detection() {
        let none = http::HeaderMap::new();
        assert_eq!(Format::for_request("/web/login", &none), Format::Html);
        assert_eq!(Format::for_request("/jsonrpc", &none), Format::Json);
        assert_eq!(
            Format::for_request("/web/dataset/call_kw/res.partner/read", &none),
            Format::Json
        );
        let mut json = http::HeaderMap::new();
        json.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        assert_eq!(Format::for_request("/mail/data", &json), Format::Json);
    }
}
