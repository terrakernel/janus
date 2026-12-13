//! Response compression: brotli and gzip for compressible responses Odoo sent uncompressed
//! (Odoo compresses nothing itself; nginx's `gzip on` is what Odoo's deployment docs rely on).
//!
//! Two paths:
//! - **Streaming** ([`apply`]), for responses from Odoo and for cached entries whose
//!   precompressed variant isn't ready yet: fast settings (brotli 4, gzip 5), output as the
//!   body arrives.
//! - **Once per cached asset** ([`compress_bytes`]): highest settings, in the background.

use std::io::{self, Write};

use async_compression::Level;
use async_compression::tokio::bufread::{BrotliEncoder, GzipEncoder};
use bytes::Bytes;
use futures_util::TryStreamExt;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use tokio_util::io::{ReaderStream, StreamReader};

use crate::body::Body;

/// Bodies smaller than this aren't worth it (headers and framing outweigh the saving).
pub const MIN_SIZE: u64 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encoding {
    Br,
    Gzip,
}

impl Encoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Br => "br",
            Self::Gzip => "gzip",
        }
    }
}

/// The best encoding the client accepts (`Accept-Encoding`, q-values honoured; brotli preferred
/// on a tie). `None`: send identity.
pub fn negotiate(headers: &HeaderMap) -> Option<Encoding> {
    let mut br = None;
    let mut gzip = None;
    let mut star = None;
    for value in headers.get_all(header::ACCEPT_ENCODING) {
        let Ok(value) = value.to_str() else { continue };
        for item in value.split(',') {
            let mut parts = item.split(';');
            let name = parts.next().unwrap_or("").trim();
            let q = parts
                .find_map(|p| {
                    let (k, v) = p.split_once('=')?;
                    (k.trim().eq_ignore_ascii_case("q")).then(|| v.trim().parse::<f32>().ok())?
                })
                .unwrap_or(1.0);
            if name.eq_ignore_ascii_case("br") {
                br = Some(q);
            } else if name.eq_ignore_ascii_case("gzip") || name.eq_ignore_ascii_case("x-gzip") {
                gzip = Some(q);
            } else if name == "*" {
                star = Some(q);
            }
        }
    }
    let br = br.or(star).unwrap_or(0.0);
    let gzip = gzip.or(star).unwrap_or(0.0);
    if br <= 0.0 && gzip <= 0.0 {
        None
    } else if br >= gzip {
        Some(Encoding::Br)
    } else {
        Some(Encoding::Gzip)
    }
}

/// Whether a content type compresses well (text, JSON, JS, SVG, …).
pub fn compressible_type(headers: &HeaderMap) -> bool {
    let Some(ct) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let ct = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if ct == "text/event-stream" {
        return false; // must reach the client event by event
    }
    ct.starts_with("text/")
        || ct.ends_with("+json")
        || ct.ends_with("+xml")
        || matches!(
            ct.as_str(),
            "application/json"
                | "application/javascript"
                | "application/x-javascript"
                | "application/ecmascript"
                | "application/xml"
                | "application/wasm"
                | "application/vnd.ms-fontobject"
                | "font/ttf"
                | "font/otf"
                | "application/x-font-ttf"
                | "image/x-icon"
                | "image/vnd.microsoft.icon"
                | "image/bmp"
        )
}

/// Whether this response may be compressed on its way to the client.
pub fn eligible(method: &Method, status: StatusCode, headers: &HeaderMap) -> bool {
    if *method == Method::HEAD
        || matches!(
            status,
            StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED | StatusCode::PARTIAL_CONTENT
        )
        || status.is_informational()
        || headers.contains_key(header::CONTENT_ENCODING)
        || headers.contains_key(header::CONTENT_RANGE)
    {
        return false;
    }
    let no_transform = headers
        .get_all(header::CACHE_CONTROL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.to_ascii_lowercase().contains("no-transform"));
    let small = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
        .is_some_and(|n| n < MIN_SIZE);
    !no_transform && !small && compressible_type(headers)
}

/// Headers of a response whose body is now `enc`-encoded: no length (or the new one), the
/// encoding, `Vary: Accept-Encoding`, and a weak ETag (the bytes differ from Odoo's).
pub fn mark_encoded(headers: &mut HeaderMap, enc: Encoding, len: Option<usize>) {
    match len {
        Some(n) => {
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(n));
        }
        None => {
            headers.remove(header::CONTENT_LENGTH);
        }
    }
    headers.insert(
        header::CONTENT_ENCODING,
        HeaderValue::from_static(enc.as_str()),
    );
    add_vary(headers);
    weaken_etag(headers);
}

/// Adds `Accept-Encoding` to `Vary` (once).
pub fn add_vary(headers: &mut HeaderMap) {
    let present = headers
        .get_all(header::VARY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|v| {
            let v = v.trim();
            v == "*" || v.eq_ignore_ascii_case("accept-encoding")
        });
    if !present {
        headers.append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
}

fn weaken_etag(headers: &mut HeaderMap) {
    if let Some(etag) = headers.get(header::ETAG).and_then(|v| v.to_str().ok())
        && !etag.starts_with("W/")
        && let Ok(weak) = HeaderValue::from_str(&format!("W/{etag}"))
    {
        headers.insert(header::ETAG, weak);
    }
}

/// Compresses the response if the client accepts an encoding and the response is eligible.
pub fn apply(resp: Response<Body>, method: &Method, enc: Option<Encoding>) -> Response<Body> {
    let Some(enc) = enc else {
        return resp;
    };
    if !eligible(method, resp.status(), resp.headers()) {
        if compressible_type(resp.headers())
            && !resp.headers().contains_key(header::CONTENT_ENCODING)
        {
            // Another client might get it compressed: caches must keep the variants apart.
            let (mut parts, body) = resp.into_parts();
            add_vary(&mut parts.headers);
            return Response::from_parts(parts, body);
        }
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    mark_encoded(&mut parts.headers, enc, None);
    Response::from_parts(parts, encode_stream(body, enc))
}

/// Streams `body` through the encoder.
fn encode_stream(body: Body, enc: Encoding) -> Body {
    let reader = StreamReader::new(body.into_data_stream().map_err(io::Error::other));
    let reader = tokio::io::BufReader::new(reader);
    match enc {
        Encoding::Br => framed(BrotliEncoder::with_quality(reader, Level::Precise(4))),
        Encoding::Gzip => framed(GzipEncoder::with_quality(reader, Level::Precise(5))),
    }
}

fn framed<R: tokio::io::AsyncRead + Send + Sync + 'static>(reader: R) -> Body {
    let stream = ReaderStream::new(reader)
        .map_ok(Frame::data)
        .map_err(|e| Box::new(e) as crate::body::BoxError);
    StreamBody::new(stream).boxed()
}

/// Compresses a whole body at the highest setting (cached assets: done once, off the
/// request path). Blocking: call from `spawn_blocking`.
pub fn compress_bytes(data: &[u8], enc: Encoding) -> Bytes {
    match enc {
        Encoding::Br => {
            let mut out = Vec::with_capacity(data.len() / 4);
            let params = brotli::enc::BrotliEncoderParams {
                quality: 11,
                lgwin: 22,
                size_hint: data.len(),
                ..Default::default()
            };
            brotli::BrotliCompress(&mut &data[..], &mut out, &params)
                .expect("compressing to a Vec can't fail");
            out.into()
        }
        Encoding::Gzip => {
            let mut e = flate2::write::GzEncoder::new(
                Vec::with_capacity(data.len() / 3),
                flate2::Compression::best(),
            );
            e.write_all(data).expect("compressing to a Vec can't fail");
            e.finish().expect("compressing to a Vec can't fail").into()
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Read;

    fn accept(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_str(v).unwrap());
        h
    }

    #[test]
    fn negotiation() {
        assert_eq!(negotiate(&HeaderMap::new()), None);
        assert_eq!(
            negotiate(&accept("gzip, deflate, br, zstd")),
            Some(Encoding::Br)
        );
        assert_eq!(negotiate(&accept("gzip")), Some(Encoding::Gzip));
        assert_eq!(
            negotiate(&accept("br;q=0.5, gzip;q=0.8")),
            Some(Encoding::Gzip)
        );
        assert_eq!(negotiate(&accept("br;q=0, gzip;q=0")), None);
        assert_eq!(negotiate(&accept("identity")), None);
        assert_eq!(negotiate(&accept("*")), Some(Encoding::Br));
        assert_eq!(negotiate(&accept("*;q=0.1, br;q=0")), Some(Encoding::Gzip));
    }

    fn resp_headers(ct: &str, extra: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_str(ct).unwrap());
        for (k, v) in extra {
            h.insert(
                header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn eligibility() {
        let get = Method::GET;
        let ok = StatusCode::OK;
        assert!(eligible(
            &get,
            ok,
            &resp_headers("text/html; charset=utf-8", &[])
        ));
        assert!(eligible(
            &get,
            ok,
            &resp_headers("application/javascript", &[])
        ));
        assert!(eligible(&get, ok, &resp_headers("image/svg+xml", &[])));
        assert!(!eligible(&get, ok, &resp_headers("image/png", &[])));
        assert!(!eligible(&get, ok, &resp_headers("font/woff2", &[])));
        assert!(!eligible(&get, ok, &resp_headers("text/event-stream", &[])));
        assert!(!eligible(
            &get,
            ok,
            &resp_headers("text/css", &[("content-encoding", "gzip")])
        ));
        assert!(!eligible(
            &get,
            ok,
            &resp_headers("text/css", &[("content-length", "300")])
        ));
        assert!(eligible(
            &get,
            ok,
            &resp_headers("text/css", &[("content-length", "3000")])
        ));
        assert!(!eligible(
            &get,
            ok,
            &resp_headers("text/css", &[("cache-control", "public, no-transform")])
        ));
        assert!(!eligible(&Method::HEAD, ok, &resp_headers("text/css", &[])));
        assert!(!eligible(
            &get,
            StatusCode::NOT_MODIFIED,
            &resp_headers("text/css", &[])
        ));
    }

    #[tokio::test]
    async fn streaming_round_trip() {
        let text = "Odoo ".repeat(2000);
        for enc in [Encoding::Br, Encoding::Gzip] {
            let resp = Response::builder()
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CONTENT_LENGTH, text.len())
                .header(header::ETAG, "\"abc\"")
                .body(crate::body::full(Bytes::from(text.clone())))
                .unwrap();
            let resp = apply(resp, &Method::GET, Some(enc));
            assert_eq!(resp.headers()[header::CONTENT_ENCODING], enc.as_str());
            assert_eq!(resp.headers()[header::VARY], "Accept-Encoding");
            assert_eq!(resp.headers()[header::ETAG], "W/\"abc\"");
            assert!(!resp.headers().contains_key(header::CONTENT_LENGTH));
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            assert!(bytes.len() < text.len() / 10, "{enc:?}: {}", bytes.len());
            assert_eq!(decode(&bytes, enc), text);
            assert_eq!(decode(&compress_bytes(text.as_bytes(), enc), enc), text);
        }
    }

    pub(crate) fn decode(data: &[u8], enc: Encoding) -> String {
        let mut out = String::new();
        match enc {
            Encoding::Br => brotli::Decompressor::new(data, 4096).read_to_string(&mut out),
            Encoding::Gzip => flate2::read::GzDecoder::new(data).read_to_string(&mut out),
        }
        .unwrap();
        out
    }

    #[test]
    fn uncompressed_text_still_varies() {
        let resp = Response::builder()
            .header(header::CONTENT_TYPE, "text/html")
            .header(header::CONTENT_LENGTH, "10")
            .body(crate::body::empty())
            .unwrap();
        let resp = apply(resp, &Method::GET, Some(Encoding::Br));
        assert!(!resp.headers().contains_key(header::CONTENT_ENCODING));
        assert_eq!(resp.headers()[header::VARY], "Accept-Encoding");
    }
}
