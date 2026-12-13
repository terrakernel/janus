//! `X-Accel-Redirect`: with `x_sendfile = True`, Odoo answers filestore downloads with
//! headers only (`Content-Length: 0`), an `X-Sendfile` header holding the file's absolute
//! path on Odoo's machine, and `X-Accel-Redirect: /web/filestore/<db>/<ab>/<sha1>`. Janus sends
//! the file itself, so Odoo's worker is free at once instead of streaming the whole download.
//!
//! - **Where:** the site's `filestore` (the directory holding one folder per database); if
//!   unset, the root is taken from `X-Sendfile` (minus the `<db>/<ab>/<sha1>` part), which
//!   works when Janus sees Odoo's paths (same host, no container in between).
//! - **Only Odoo's layout** is accepted: `/web/filestore/<db>/<2 hex>/<40 hex>`. Anything else
//!   is refused before any file is touched, so no path can leave the filestore.
//! - The file must be a regular file and isn't opened through a symlink.
//! - `Range` / `If-Range` are handled here (Odoo's own `206` refers to a body it didn't send);
//!   `HEAD` gets the headers only; `304` passes through.
//! - Over TLS the kernel can't `sendfile` (the bytes must be encrypted first), so the file is
//!   read in large chunks.

use std::io::{self, SeekFrom};
use std::path::{Path, PathBuf};

use futures_util::TryStreamExt;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;

use crate::body::{self, Body, BoxError};

pub const X_ACCEL_REDIRECT: HeaderName = HeaderName::from_static("x-accel-redirect");
pub const X_SENDFILE: HeaderName = HeaderName::from_static("x-sendfile");
const PREFIX: &str = "/web/filestore/";
/// Read size for streaming a file.
const CHUNK: usize = 256 << 10;

/// Whether Odoo handed the download to the proxy.
pub fn requested(headers: &HeaderMap) -> bool {
    headers.contains_key(X_ACCEL_REDIRECT)
}

/// Removes the internal headers (never shown to clients: they reveal server paths).
pub fn strip(headers: &mut HeaderMap) {
    headers.remove(X_ACCEL_REDIRECT);
    headers.remove(X_SENDFILE);
    for h in [
        "x-accel-buffering",
        "x-accel-charset",
        "x-accel-expires",
        "x-accel-limit-rate",
    ] {
        headers.remove(h);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Not Odoo's filestore layout (or not valid UTF-8).
    BadTarget,
    /// No `filestore` configured and no usable `X-Sendfile`.
    NoRoot,
}

/// The file to send: `<root>/<db>/<ab>/<sha1>`.
pub fn resolve(root: Option<&Path>, headers: &HeaderMap) -> Result<PathBuf, Refused> {
    let target = headers
        .get(X_ACCEL_REDIRECT)
        .and_then(|v| v.to_str().ok())
        .ok_or(Refused::BadTarget)?;
    let rel = target.strip_prefix(PREFIX).ok_or(Refused::BadTarget)?;
    if !valid_rel(rel) {
        return Err(Refused::BadTarget);
    }
    let root = match root {
        Some(r) => r.to_path_buf(),
        None => {
            let sendfile = headers
                .get(X_SENDFILE)
                .and_then(|v| v.to_str().ok())
                .ok_or(Refused::NoRoot)?;
            let root = sendfile
                .strip_suffix(rel)
                .and_then(|r| r.strip_suffix('/'))
                .ok_or(Refused::NoRoot)?;
            if !root.starts_with('/') || root.split('/').any(|s| s == "..") {
                return Err(Refused::NoRoot);
            }
            PathBuf::from(root)
        }
    };
    Ok(root.join(rel))
}

/// `<db>/<ab>/<sha1>`, as Odoo's `ir.attachment._full_path` lays it out.
fn valid_rel(rel: &str) -> bool {
    let mut parts = rel.split('/');
    let (Some(db), Some(dir), Some(name), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    // Odoo's own rule for database names (`odoo.service.db.DBNAME_PATTERN`).
    db.len() >= 2
        && db.as_bytes()[0].is_ascii_alphanumeric()
        && db
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        && hex(dir, 2)
        && hex(name, 40)
        && name.starts_with(dir)
}

/// What a `Range` header asks of a file of `len` bytes.
#[derive(Debug, PartialEq, Eq)]
enum RangeReq {
    Full,
    Part(u64, u64),
    Unsatisfiable,
}

/// Single byte ranges only; anything else (several ranges, other units, junk) gets the
/// whole file, which is always a valid answer.
fn parse_range(value: &str, len: u64) -> RangeReq {
    let Some(spec) = value.trim().strip_prefix("bytes=") else {
        return RangeReq::Full;
    };
    if spec.contains(',') {
        return RangeReq::Full;
    }
    let Some((a, b)) = spec.trim().split_once('-') else {
        return RangeReq::Full;
    };
    let (a, b) = (a.trim(), b.trim());
    let parse = |s: &str| s.parse::<u64>().ok();
    match (a.is_empty(), b.is_empty()) {
        // Suffix range: the last n bytes.
        (true, false) => match parse(b) {
            Some(0) => RangeReq::Unsatisfiable,
            Some(_) if len == 0 => RangeReq::Unsatisfiable,
            Some(n) => RangeReq::Part(len.saturating_sub(n), len - 1),
            None => RangeReq::Full,
        },
        (false, _) => {
            let Some(start) = parse(a) else {
                return RangeReq::Full;
            };
            let end = if b.is_empty() {
                Some(u64::MAX)
            } else {
                parse(b)
            };
            match end {
                None => RangeReq::Full,
                Some(end) if end < start => RangeReq::Full,
                Some(_) if start >= len => RangeReq::Unsatisfiable,
                Some(end) => RangeReq::Part(start, end.min(len - 1)),
            }
        }
        (true, true) => RangeReq::Full,
    }
}

/// Sends the file Odoo pointed to, with Odoo's headers. `odoo` are the response headers
/// already rewritten for the client (internal ones are removed here).
pub async fn serve(
    path: &Path,
    method: &Method,
    req_headers: &HeaderMap,
    status: StatusCode,
    mut headers: HeaderMap,
) -> io::Result<Response<Body>> {
    strip(&mut headers);
    for h in [
        header::CONTENT_LENGTH,
        header::CONTENT_RANGE,
        header::CONTENT_ENCODING,
        header::TRANSFER_ENCODING,
    ] {
        headers.remove(h);
    }
    if status == StatusCode::NOT_MODIFIED {
        let mut resp = Response::new(body::empty());
        *resp.status_mut() = status;
        *resp.headers_mut() = headers;
        return Ok(resp);
    }

    let mut file = tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(path)
        .await?;
    let meta = file.metadata().await?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let len = meta.len();

    // Honour Range only if If-Range (when sent) still matches what Odoo described.
    let range = req_headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .filter(|_| match req_headers.get(header::IF_RANGE) {
            None => true,
            Some(ir) => [header::ETAG, header::LAST_MODIFIED].iter().any(|h| {
                headers
                    .get(h)
                    .is_some_and(|v| v == ir && !v.as_bytes().starts_with(b"W/"))
            }),
        })
        .map_or(RangeReq::Full, |r| parse_range(r, len));

    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    let (status, start, count) = match range {
        RangeReq::Full => (StatusCode::OK, 0, len),
        RangeReq::Part(a, b) => {
            headers.insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes {a}-{b}/{len}")).expect("ascii"),
            );
            (StatusCode::PARTIAL_CONTENT, a, b - a + 1)
        }
        RangeReq::Unsatisfiable => {
            headers.insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes */{len}")).expect("ascii"),
            );
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(0));
            let mut resp = Response::new(body::empty());
            *resp.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
            *resp.headers_mut() = headers;
            return Ok(resp);
        }
    };
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(count));

    let body = if *method == Method::HEAD || count == 0 {
        body::empty()
    } else {
        if start > 0 {
            file.seek(SeekFrom::Start(start)).await?;
        }
        let stream = ReaderStream::with_capacity(file.take(count), CHUNK)
            .map_ok(Frame::data)
            .map_err(|e| Box::new(e) as BoxError);
        StreamBody::new(stream).boxed()
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "ab3f6a1c2e9d8b7a6f5e4d3c2b1a09f8e7d6c5b4";

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn only_odoo_filestore_paths() {
        let root = Path::new("/srv/odoo/filestore");
        let ok = format!("/web/filestore/prod_db/ab/{SHA}");
        assert_eq!(
            resolve(Some(root), &hm(&[("x-accel-redirect", &ok)])).unwrap(),
            PathBuf::from(format!("/srv/odoo/filestore/prod_db/ab/{SHA}"))
        );
        for bad in [
            format!("/web/filestore/../ab/{SHA}"),
            "/web/filestore/prod/../../etc/passwd".to_owned(),
            format!("/web/filestore/prod/ab/{SHA}/x"),
            format!("/web/filestore/prod/cd/{SHA}"), // dir must be the hash prefix
            format!("/web/filestore/prod/ab/{}", &SHA[..39]), // short hash
            format!("/web/filestore/prod/ab/{}", SHA.replace('a', "g")),
            format!("/web/filestore/pr%2fod/ab/{SHA}"),
            format!("/web/filestore//ab/{SHA}"),
            "/etc/passwd".to_owned(),
            format!("/web/filestore/.../ab/{SHA}"),
        ] {
            assert_eq!(
                resolve(Some(root), &hm(&[("x-accel-redirect", &bad)])),
                Err(Refused::BadTarget),
                "{bad}"
            );
        }
    }

    #[test]
    fn root_from_x_sendfile() {
        let accel = format!("/web/filestore/prod/ab/{SHA}");
        let h = hm(&[
            ("x-accel-redirect", &accel),
            (
                "x-sendfile",
                &format!("/var/lib/odoo/filestore/prod/ab/{SHA}"),
            ),
        ]);
        assert_eq!(
            resolve(None, &h).unwrap(),
            PathBuf::from(format!("/var/lib/odoo/filestore/prod/ab/{SHA}"))
        );
        // A configured root wins over X-Sendfile.
        assert_eq!(
            resolve(Some(Path::new("/mnt/fs")), &h).unwrap(),
            PathBuf::from(format!("/mnt/fs/prod/ab/{SHA}"))
        );
        for sendfile in [
            String::new(),
            format!("relative/prod/ab/{SHA}"),
            format!("/x/../y/prod/ab/{SHA}"),
            format!("/other/{SHA}"),
        ] {
            let h = hm(&[("x-accel-redirect", &accel), ("x-sendfile", &sendfile)]);
            assert_eq!(resolve(None, &h), Err(Refused::NoRoot), "{sendfile}");
        }
        assert_eq!(
            resolve(None, &hm(&[("x-accel-redirect", &accel)])),
            Err(Refused::NoRoot)
        );
    }

    #[test]
    fn ranges() {
        use RangeReq::*;
        assert_eq!(parse_range("bytes=0-99", 1000), Part(0, 99));
        assert_eq!(parse_range("bytes=900-", 1000), Part(900, 999));
        assert_eq!(parse_range("bytes=900-5000", 1000), Part(900, 999));
        assert_eq!(parse_range("bytes=-100", 1000), Part(900, 999));
        assert_eq!(parse_range("bytes=-5000", 1000), Part(0, 999));
        assert_eq!(parse_range("bytes=1000-", 1000), Unsatisfiable);
        assert_eq!(parse_range("bytes=-0", 1000), Unsatisfiable);
        assert_eq!(parse_range("bytes=5-1", 1000), Full);
        assert_eq!(parse_range("bytes=0-1,5-6", 1000), Full);
        assert_eq!(parse_range("items=0-1", 1000), Full);
        assert_eq!(parse_range("bytes=x-1", 1000), Full);
        assert_eq!(parse_range("bytes=-1", 0), Unsatisfiable);
    }

    #[tokio::test]
    async fn serves_files_ranges_and_head() {
        let dir = std::env::temp_dir().join(format!("janus-accel-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f");
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &data).unwrap();
        let odoo = hm(&[
            ("content-type", "application/pdf"),
            ("content-disposition", "attachment; filename=x.pdf"),
            ("etag", "\"e1\""),
            ("content-length", "0"),
            ("x-accel-redirect", "/web/filestore/x"),
            ("x-sendfile", "/secret/path"),
        ]);
        let get = Method::GET;
        let r = serve(&path, &get, &HeaderMap::new(), StatusCode::OK, odoo.clone())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()["content-length"], "300000");
        assert_eq!(
            r.headers()["content-disposition"],
            "attachment; filename=x.pdf"
        );
        assert!(
            !r.headers().contains_key("x-sendfile")
                && !r.headers().contains_key("x-accel-redirect")
        );
        assert_eq!(r.into_body().collect().await.unwrap().to_bytes(), data);

        let r = serve(
            &path,
            &get,
            &hm(&[("range", "bytes=100-199")]),
            StatusCode::PARTIAL_CONTENT,
            odoo.clone(),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(r.headers()["content-range"], "bytes 100-199/300000");
        assert_eq!(
            r.into_body().collect().await.unwrap().to_bytes(),
            &data[100..200]
        );

        // If-Range that no longer matches: whole file.
        let stale = hm(&[("range", "bytes=100-199"), ("if-range", "\"old\"")]);
        let r = serve(&path, &get, &stale, StatusCode::OK, odoo.clone())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        let r = serve(
            &path,
            &get,
            &hm(&[("range", "bytes=400000-")]),
            StatusCode::OK,
            odoo.clone(),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(r.headers()["content-range"], "bytes */300000");

        let r = serve(
            &path,
            &Method::HEAD,
            &HeaderMap::new(),
            StatusCode::OK,
            odoo.clone(),
        )
        .await
        .unwrap();
        assert_eq!(r.headers()["content-length"], "300000");
        assert!(r.into_body().collect().await.unwrap().to_bytes().is_empty());

        let r = serve(
            &path,
            &get,
            &HeaderMap::new(),
            StatusCode::NOT_MODIFIED,
            odoo.clone(),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_MODIFIED);

        // Symlinks and directories are refused.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(
            serve(&link, &get, &HeaderMap::new(), StatusCode::OK, odoo.clone())
                .await
                .is_err()
        );
        assert!(
            serve(&dir, &get, &HeaderMap::new(), StatusCode::OK, odoo)
                .await
                .is_err()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
