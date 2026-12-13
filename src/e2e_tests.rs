//! End-to-end tests: a real Janus HTTPS listener in front of a fake Odoo, with TLS clients
//! speaking HTTP/1.1 and HTTP/2.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::body;
use crate::config::{AccessFormat, AcmeConfig, CliOverrides, Config};
use crate::listener;
use crate::logging::access::AccessLog;
use crate::proxy::Proxy;
use crate::reload::Reloader;
use crate::runtime::{Runtime, Shared};
use crate::tls::acme::{Acme, Challenges};
use crate::tls::{AcmeManager, AcmeTarget};

/// A fake Odoo: echoes what it received as JSON; `/websocket` upgrades and echoes bytes.
/// Static and asset paths return ~4 KiB of CSS saying how often that path was served
/// (`/web/static/cookie.css` also sets a cookie; paths with `/slow-` take 300 ms, with
/// `nocache` say `no-cache`); `/big.json` is 10 KiB of JSON; `/slow`
/// answers after 2 s; `/nf/*` is `404`. `/web/content/*` and `/web/image/*` answer as Odoo with
/// `x_sendfile = True` (headers only, file in [`filestore`]).
async fn fake_odoo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let served: Arc<std::sync::Mutex<std::collections::HashMap<String, usize>>> = Arc::default();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let served = served.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |mut req: Request<Incoming>| {
                    let served = served.clone();
                    async move {
                        let path = req.uri().path().to_owned();
                        if path.starts_with("/web/content/")
                            || path.starts_with("/web/image/")
                            || path.starts_with("/web/assets/fs/")
                        {
                            let n = {
                                let mut m = served.lock().unwrap();
                                let n = m.entry(req.uri().to_string()).or_insert(0);
                                *n += 1;
                                *n
                            };
                            let host = req.headers()["host"].to_str().unwrap().to_owned();
                            let sha = match path.rsplit('/').next().unwrap() {
                                "missing" => "ab00000000000000000000000000000000000000",
                                _ => FILE_SHA,
                            };
                            let rel = format!("db1/ab/{sha}");
                            let accel = if path.ends_with("/evil") {
                                "/web/filestore/db1/../../../etc/passwd".to_owned()
                            } else {
                                format!("/web/filestore/{rel}")
                            };
                            // erp.test has `filestore` configured: X-Sendfile must not be used.
                            let root = if host == "erp.test" {
                                "/nonexistent/filestore".to_owned()
                            } else {
                                filestore().display().to_string()
                            };
                            let resp = Response::builder()
                                .header("content-type", "text/plain; charset=utf-8")
                                .header("content-disposition", "attachment; filename=notes.txt")
                                .header("etag", "\"f1\"")
                                .header("cache-control", "public, max-age=604800")
                                .header("content-length", "0")
                                .header("x-served", n)
                                .header("x-sendfile", format!("{root}/{rel}"))
                                .header("x-accel-redirect", accel)
                                .body(body::empty())
                                .unwrap();
                            return Ok::<_, Infallible>(resp);
                        }
                        if path.starts_with("/web/static/") || path.starts_with("/web/assets/") {
                            let n = {
                                let mut m = served.lock().unwrap();
                                let n = m.entry(req.uri().to_string()).or_insert(0);
                                *n += 1;
                                *n
                            };
                            if path.contains("/slow-") {
                                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                            }
                            let css = format!(
                                "/* served #{n} */\n{}",
                                ".o_form_view { color: red }\n".repeat(150)
                            );
                            let mut b = Response::builder()
                                .header("content-type", "text/css; charset=utf-8")
                                .header("content-length", css.len())
                                .header(
                                    "cache-control",
                                    if path.contains("nocache") {
                                        "no-cache"
                                    } else {
                                        "public, max-age=604800"
                                    },
                                )
                                .header("etag", "\"v1\"");
                            if path == "/web/static/cookie.css" {
                                b = b.header("set-cookie", "session_id=abc; HttpOnly");
                            }
                            return Ok::<_, Infallible>(b.body(body::full(css)).unwrap());
                        }
                        if path == "/big.json" {
                            let rows: Vec<_> = (0..200)
                                .map(|i| json!({"id": i, "name": format!("Partner {i}")}))
                                .collect();
                            let resp = Response::builder()
                                .header("content-type", "application/json")
                                .body(body::full(json!({"result": rows}).to_string()))
                                .unwrap();
                            return Ok(resp);
                        }
                        // Odoo 19's answer (a JSON-RPC route: POST with a JSON body only).
                        if path == crate::odoo::VERSION_PATH {
                            let json_post = req.method() == http::Method::POST
                                && req
                                    .headers()
                                    .get("content-type")
                                    .is_some_and(|v| v.as_bytes().starts_with(b"application/json"));
                            let mut resp = Response::new(body::full(
                                json!({"jsonrpc": "2.0", "id": 1, "result": {
                                    "server_version": "19.0",
                                    "server_version_info": [19, 0, 0, "final", 0, ""],
                                    "server_serie": "19.0", "protocol_version": 1}})
                                .to_string(),
                            ));
                            if !json_post {
                                *resp.status_mut() = StatusCode::BAD_REQUEST;
                            }
                            return Ok(resp);
                        }
                        if path.starts_with("/nf/") {
                            let mut resp = Response::new(body::full("<h1>404</h1>"));
                            *resp.status_mut() = StatusCode::NOT_FOUND;
                            return Ok(resp);
                        }
                        if path == "/slow" {
                            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        }
                        if path == "/pause" {
                            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        }
                        // Logins: the password "right" works, anything else doesn't (as Odoo answers).
                        let is_xmlrpc = path == "/xmlrpc/2/common" || path == "/xmlrpc/2/object";
                        if (path.ends_with("/web/login") && req.method() == http::Method::POST)
                            || is_xmlrpc
                            || path == "/jsonrpc"
                        {
                            let (parts, body) = req.into_parts();
                            let bytes = body.collect().await.unwrap().to_bytes();
                            let text = String::from_utf8_lossy(&bytes).into_owned();
                            let right = text.contains("password=right")
                                || text.contains("\"right\"")
                                || text.contains("<string>right</string>");
                            if path.ends_with("/web/login") {
                                return Ok(if right {
                                    Response::builder()
                                        .status(303)
                                        .header("location", "/odoo")
                                        .body(body::empty())
                                        .unwrap()
                                } else {
                                    Response::builder()
                                        .header("content-type", "text/html")
                                        .body(body::full(
                                            "<p class=\"alert\">Wrong login/password</p>",
                                        ))
                                        .unwrap()
                                });
                            }
                            let xml = |v: &str| {
                                Response::builder().header("content-type", "text/xml")
        .body(body::full(format!("<?xml version='1.0'?>\n<methodResponse>\n<params>\n<param>\n<value>{v}</value>\n</param>\n</params>\n</methodResponse>\n"))).unwrap()
                            };
                            let fault = "<?xml version='1.0'?>\n<methodResponse>\n<fault>\n<value><struct>\n<member>\n<name>faultCode</name>\n<value><int>3</int></value>\n</member>\n<member>\n<name>faultString</name>\n<value><string>Access Denied</string></value>\n</member>\n</struct></value>\n</fault>\n</methodResponse>\n";
                            if path == "/xmlrpc/2/common" {
                                return Ok(xml(if right {
                                    "<int>2</int>"
                                } else {
                                    "<boolean>0</boolean>"
                                }));
                            }
                            if path == "/xmlrpc/2/object" {
                                return Ok(if right {
                                    xml("<array><data></data></array>")
                                } else {
                                    Response::builder()
                                        .header("content-type", "text/xml")
                                        .body(body::full(fault))
                                        .unwrap()
                                });
                            }
                            let call: Value = serde_json::from_slice(&bytes).unwrap_or_default();
                            let json = |v: Value| {
                                Response::builder()
                                    .header("content-type", "application/json")
                                    .body(body::full(v.to_string()))
                                    .unwrap()
                            };
                            let denied = json!({"jsonrpc": "2.0", "id": null, "error": {"code": 200, "message": "Odoo Server Error", "data": {"name": "odoo.exceptions.AccessDenied", "message": "Access Denied"}}});
                            let service = call.pointer("/params/service").and_then(Value::as_str);
                            let method = call.pointer("/params/method").and_then(Value::as_str);
                            return Ok(match (service, method) {
                                (Some("common"), Some("login" | "authenticate")) => json(
                                    json!({"jsonrpc": "2.0", "id": null, "result": if right { json!(2) } else { json!(false) }}),
                                ),
                                (Some("object"), _) => json(if right {
                                    json!({"jsonrpc": "2.0", "id": null, "result": []})
                                } else {
                                    denied
                                }),
                                _ => json(
                                    json!({"uri": parts.uri.to_string(), "body_len": bytes.len()}),
                                ),
                            });
                        }
                        if req.uri().path() == "/websocket" {
                            let upgrade = hyper::upgrade::on(&mut req);
                            tokio::spawn(async move {
                                let mut io = TokioIo::new(upgrade.await.unwrap());
                                let mut buf = [0u8; 64];
                                while let Ok(n @ 1..) = io.read(&mut buf).await {
                                    io.write_all(&buf[..n]).await.unwrap();
                                }
                            });
                            let resp = Response::builder()
                                .status(StatusCode::SWITCHING_PROTOCOLS)
                                .header("connection", "upgrade")
                                .header("upgrade", "websocket")
                                .header("sec-websocket-accept", "test")
                                .body(body::empty())
                                .unwrap();
                            return Ok::<_, Infallible>(resp);
                        }
                        let h =
                            |n: &str| req.headers().get(n).map(|v| v.to_str().unwrap().to_owned());
                        let mut info = json!({
                            "uri": req.uri().to_string(),
                            "version": format!("{:?}", req.version()),
                            "host": h("host"),
                            "xff": h("x-forwarded-for"),
                            "xff_count": req.headers().get_all("x-forwarded-for").iter().count(),
                            "xfh": h("x-forwarded-host"),
                            "xfp": h("x-forwarded-proto"),
                            "real_ip": h("x-real-ip"),
                            "cookie": h("cookie"),
                            "cf_ip": h("cf-connecting-ip"),
                            "cf_country": h("cf-ipcountry"),
                            "true_client_ip": h("true-client-ip"),
                        });
                        let n = req.into_body().collect().await.unwrap().to_bytes().len();
                        info["body_len"] = n.into();
                        Ok(Response::new(body::full(info.to_string())))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

struct Env {
    janus: SocketAddr,
    /// The plain-HTTP listener (challenges, redirects).
    http: SocketAddr,
    roots: rustls::RootCertStore,
    challenges: Arc<Challenges>,
    /// `acme.test`: certificate from ACME, so its slot starts empty.
    acme_target: AcmeTarget,
    /// Access log lines (JSON).
    access_lines: Arc<std::sync::Mutex<Vec<String>>>,
    /// The config text, for reload tests to edit.
    toml: String,
    /// Its ACME manager talks to a CA on a closed port.
    reloader: Reloader,
    /// The proxy's Cloudflare ranges, for tests that pretend 127.0.0.1 is Cloudflare.
    cloudflare: Arc<crate::cloudflare::Cloudflare>,
    /// The admin listener (`/metrics`).
    admin: SocketAddr,
    /// Maintenance mode, kept in `<dir>/state`.
    maintenance: Arc<crate::maintenance::Maintenance>,
    dir: TempDir,
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Sites: `erp.test` and `down.test` share one certificate; `other.test` has its own.
/// `down.test` points at a closed port.
const FILE_SHA: &str = "ab3f6a1c2e9d8b7a6f5e4d3c2b1a09f8e7d6c5b4";

/// The fake Odoo's filestore: `db1/ab/<FILE_SHA>` holds [`file_bytes`].
fn filestore() -> &'static std::path::Path {
    static FS: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    FS.get_or_init(|| {
        let root = std::env::temp_dir().join(format!("janus-e2e-fs-{}", std::process::id()));
        std::fs::create_dir_all(root.join("db1/ab")).unwrap();
        std::fs::write(root.join("db1/ab").join(FILE_SHA), file_bytes()).unwrap();
        root
    })
}

fn file_bytes() -> String {
    (0..20_000).map(|i| format!("line {i}\n")).collect()
}

async fn start() -> Env {
    let odoo = fake_odoo().await;
    let fs = filestore().display();
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };

    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "janus-e2e-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    let mut write_cert = |name: &str, sans: &[&str]| {
        let ck = rcgen::generate_simple_self_signed(
            sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        )
        .unwrap();
        std::fs::write(dir.join(format!("{name}.pem")), ck.cert.pem()).unwrap();
        std::fs::write(
            dir.join(format!("{name}.key")),
            ck.signing_key.serialize_pem(),
        )
        .unwrap();
        roots
            .add(CertificateDer::from(ck.cert.der().to_vec()))
            .unwrap();
    };
    write_cert("shared", &["erp.test", "down.test"]);
    write_cert("other", &["other.test"]);

    let d = dir.display();
    let toml = format!(
        r#"
        [listen]
        https = "127.0.0.1:0"
        http = "127.0.0.1:0"

        [[site]]
        domain = "erp.test"
        odoo = "{odoo}"
        gevent_port = {gevent}
        cert = "{d}/shared.pem"
        key = "{d}/shared.key"
        limits.max_body = "1KiB"
        timeouts = {{ "/slow" = "1s" }}
        filestore = "{fs}"

        [[site]]
        domain = "down.test"
        odoo = "{closed}"
        cert = "{d}/shared.pem"
        key = "{d}/shared.key"

        [[site]]
        domain = "other.test"
        odoo = "{odoo}"
        cert = "{d}/other.pem"
        key = "{d}/other.key"
        admin_paths.allow_from = ["127.0.0.1"]

        [[site]]
        domain = ["acme.test", "www.acme.test"]
        odoo = "{odoo}"
        "#,
        gevent = odoo.port(),
    );
    let config = Config::from_toml(&toml, &CliOverrides::default()).unwrap();
    let rt = Runtime::build(config, None).unwrap();
    let acme_target = rt.acme_targets[0].clone();
    let https = listener::bind(&rt.config.listen.https).unwrap().remove(0);
    let http = listener::bind(&rt.config.listen.http).unwrap().remove(0);
    let (janus, http_addr) = (https.local_addr().unwrap(), http.local_addr().unwrap());
    let (access, access_lines) = AccessLog::memory(AccessFormat::Json);
    let proxy = Arc::new(Proxy::new(
        CancellationToken::new(),
        TaskTracker::new(),
        Arc::new(access),
        Arc::new(crate::cache::Cache::new(16 << 20)),
    ));
    let cloudflare = proxy.cloudflare.clone();
    let metrics = proxy.metrics.clone();
    let maintenance = proxy.maintenance.clone();
    std::fs::create_dir_all(dir.join("state")).unwrap();
    maintenance.set_dir(&dir.join("state"));
    let challenges = Arc::new(Challenges::default());
    let shared = Shared::new(rt);
    let admin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin.local_addr().unwrap();
    tokio::spawn(crate::admin::serve(
        crate::admin::Listener::Tcp(admin),
        shared.clone(),
        proxy.clone(),
    ));
    tokio::spawn(listener::serve_https(https, shared.clone(), proxy.clone()));
    tokio::spawn(listener::serve_http(
        http,
        shared.clone(),
        proxy,
        challenges.clone(),
    ));
    let dead_ca = AcmeConfig {
        directory: Some("https://127.0.0.1:9/directory".into()),
        ..AcmeConfig::default()
    };
    let acme = Acme::new(&dead_ca, &dir.join("state"), challenges.clone()).unwrap();
    let reloader = Reloader {
        shared,
        cli: CliOverrides::default(),
        acme: Some(Arc::new(AcmeManager::new(
            Arc::new(acme),
            CancellationToken::new(),
        ))),
        shutdown: CancellationToken::new(),
        metrics,
        lock: Arc::default(),
    };
    Env {
        cloudflare,
        admin: admin_addr,
        maintenance,
        janus,
        http: http_addr,
        roots,
        challenges,
        acme_target,
        access_lines,
        toml,
        reloader,
        dir: TempDir(dir),
    }
}

impl Env {
    async fn tls(&self, sni: &str, alpn: &[u8]) -> std::io::Result<TlsStream<TcpStream>> {
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(self.roots.clone())
        .with_no_client_auth();
        cfg.alpn_protocols = vec![alpn.to_vec()];
        let tcp = TcpStream::connect(self.janus).await?;
        TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from(sni.to_owned()).unwrap(), tcp)
            .await
    }

    async fn h1(&self, sni: &str) -> hyper::client::conn::http1::SendRequest<Full<Bytes>> {
        let tls = self.tls(sni, b"http/1.1").await.unwrap();
        let (send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(conn.with_upgrades());
        send
    }

    async fn h2(&self, sni: &str) -> hyper::client::conn::http2::SendRequest<Full<Bytes>> {
        let tls = self.tls(sni, b"h2").await.unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let (send, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        tokio::spawn(conn);
        send
    }
}

fn get(host: &str, path: &str) -> Request<Full<Bytes>> {
    Request::get(path)
        .header("host", host)
        .body(Full::default())
        .unwrap()
}

fn post(host: &str, path: &str, body: &str) -> Request<Full<Bytes>> {
    Request::post(path)
        .header("host", host)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap()
}

async fn read(resp: Response<Incoming>) -> (StatusCode, http::HeaderMap, String) {
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    (
        parts.status,
        parts.headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

#[tokio::test]
async fn http1_proxying_sets_forwarding_headers() {
    let env = start().await;
    let mut c = env.h1("erp.test").await;
    let mut req = get("erp.test", "/web/login?redirect=%2Fodoo");
    req.headers_mut()
        .insert("x-forwarded-for", "6.6.6.6".parse().unwrap());
    let (status, headers, body) = read(c.send_request(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let up: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(up["uri"], "/web/login?redirect=%2Fodoo");
    assert_eq!(up["host"], "erp.test");
    assert_eq!(up["xfh"], "erp.test");
    assert_eq!(up["xfp"], "https");
    assert_eq!(up["xff"], "127.0.0.1");
    assert_eq!(up["xff_count"], 1);
    assert_eq!(up["real_ip"], "127.0.0.1");
    assert!(headers.contains_key("strict-transport-security"));
    assert_eq!(headers["x-content-type-options"], "nosniff");
}

#[tokio::test]
async fn tls_is_post_quantum_by_default() {
    let env = start().await;
    let tls = env.tls("erp.test", b"http/1.1").await.unwrap();
    let conn = tls.get_ref().1;
    assert_eq!(
        conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        conn.negotiated_key_exchange_group().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
}

#[tokio::test]
async fn http2_proxying_joins_cookies() {
    let env = start().await;
    let mut c = env.h2("erp.test").await;
    let req = Request::get("https://erp.test/odoo/action-1")
        .header("cookie", "session_id=abc")
        .header("cookie", "frontend_lang=en_US")
        .body(Full::default())
        .unwrap();
    let (status, _, body) = read(c.send_request(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let up: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(up["version"], "HTTP/1.1");
    assert_eq!(up["host"], "erp.test");
    assert_eq!(up["cookie"], "session_id=abc; frontend_lang=en_US");
}

#[tokio::test]
async fn hosts_are_checked_against_the_connection_certificate() {
    let env = start().await;
    let mut c = env.h1("erp.test").await;
    // Different certificate: misdirected.
    let (status, ..) = read(c.send_request(get("other.test", "/")).await.unwrap()).await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    // Unknown host.
    let (status, ..) = read(c.send_request(get("nope.test", "/")).await.unwrap()).await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    // Same certificate file: allowed (here Odoo is down, so 502 from the right site).
    let (status, _, body) = read(c.send_request(get("down.test", "/web")).await.unwrap()).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("<html>"));
}

#[tokio::test]
async fn unknown_sni_fails_the_handshake() {
    let env = start().await;
    assert!(env.tls("nope.test", b"http/1.1").await.is_err());
}

#[tokio::test]
async fn database_manager_is_blocked_unless_allowlisted() {
    let env = start().await;
    let mut c = env.h1("erp.test").await;
    for path in [
        "/web/database/manager",
        "/web/%64atabase/selector",
        "/xmlrpc/2/db",
    ] {
        let (status, ..) = read(c.send_request(get("erp.test", path)).await.unwrap()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }

    let db_call =
        r#"{"jsonrpc":"2.0","method":"call","params":{"service":"db","method":"list","args":[]}}"#;
    let (status, _, body) = read(
        c.send_request(post("erp.test", "/jsonrpc", db_call))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let err: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err["error"]["code"], 403);

    let object_call = r#"{"jsonrpc":"2.0","method":"call","params":{"service":"common","method":"version","args":[]}}"#;
    let (status, _, body) = read(
        c.send_request(post("erp.test", "/jsonrpc", object_call))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let up: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(up["body_len"], object_call.len());

    // other.test allowlists 127.0.0.1.
    let mut c = env.h1("other.test").await;
    let (status, ..) = read(
        c.send_request(get("other.test", "/web/database/manager"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, ..) = read(
        c.send_request(post("other.test", "/jsonrpc", db_call))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn bodies_over_max_body_are_refused() {
    let env = start().await;
    let mut c = env.h1("erp.test").await;
    let big = "x".repeat(2048);
    let (status, ..) = read(
        c.send_request(post("erp.test", "/web/import", &big))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn websocket_is_tunneled() {
    let env = start().await;
    let mut c = env.h1("erp.test").await;
    let req = Request::get("/websocket?version=18.0")
        .header("host", "erp.test")
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Full::default())
        .unwrap();
    let resp = c.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(resp.headers()["upgrade"], "websocket");
    assert_eq!(resp.headers()["sec-websocket-accept"], "test");
    let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
    io.write_all(b"hello odoo bus").await.unwrap();
    let mut buf = [0u8; 14];
    io.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello odoo bus");
}

async fn plain_get(
    addr: SocketAddr,
    host: &str,
    path: &str,
) -> (StatusCode, http::HeaderMap, String) {
    plain_send(addr, get(host, path)).await
}

async fn plain_send(
    addr: SocketAddr,
    req: Request<Full<Bytes>>,
) -> (StatusCode, http::HeaderMap, String) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    read(send.send_request(req).await.unwrap()).await
}

#[tokio::test]
async fn http_listener_answers_challenges_and_redirects() {
    let env = start().await;
    env.challenges
        .insert("tok-123_abc".into(), "tok-123_abc.thumbprint".into());

    let (status, headers, body) = plain_get(
        env.http,
        "acme.test",
        "/.well-known/acme-challenge/tok-123_abc",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "tok-123_abc.thumbprint");
    assert_eq!(headers["content-type"], "application/octet-stream");

    let (status, ..) = plain_get(env.http, "acme.test", "/.well-known/acme-challenge/other").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, ..) = plain_get(env.http, "acme.test", "/.well-known/acme-challenge/../x").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, headers, _) = plain_get(env.http, "erp.test", "/web?db=x").await;
    assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
    assert!(
        headers["location"]
            .to_str()
            .unwrap()
            .starts_with("https://erp.test")
    );
    assert!(headers["location"].to_str().unwrap().ends_with("/web?db=x"));

    let (status, ..) = plain_get(env.http, "unknown.test", "/").await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
}

#[tokio::test]
async fn acme_site_serves_once_its_certificate_is_installed() {
    let env = start().await;
    // No certificate yet: the handshake fails.
    assert!(env.tls("acme.test", b"http/1.1").await.is_err());

    // A stored certificate (as ACME would have written it) is loaded into the live server.
    let state = env.dir.0.join("state");
    let acme = Acme::new(&AcmeConfig::default(), &state, env.challenges.clone()).unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["acme.test".into(), "www.acme.test".into()])
        .unwrap();
    let bundle = format!("{}{}", ck.signing_key.serialize_pem(), ck.cert.pem());
    let path = state.join("acme/letsencrypt/certs/acme.test.pem");
    std::fs::write(&path, bundle).unwrap();
    let info = acme.load_stored(&env.acme_target).expect("loaded");
    assert_eq!(info.names, ["acme.test", "www.acme.test"]);

    let mut roots = env.roots.clone();
    roots
        .add(CertificateDer::from(ck.cert.der().to_vec()))
        .unwrap();
    let env = Env { roots, ..env };
    let mut c = env.h1("www.acme.test").await;
    let (status, _, body) =
        read(c.send_request(get("www.acme.test", "/odoo")).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("www.acme.test"));
    // Both names share the site's certificate, so they may share a connection.
    let (status, ..) = read(c.send_request(get("acme.test", "/odoo")).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn stored_certificate_not_covering_the_site_is_ignored() {
    let env = start().await;
    let state = env.dir.0.join("state");
    let acme = Acme::new(&AcmeConfig::default(), &state, env.challenges.clone()).unwrap();
    // Missing www.acme.test (the site's domains changed since issuance).
    let ck = rcgen::generate_simple_self_signed(vec!["acme.test".into()]).unwrap();
    let bundle = format!("{}{}", ck.signing_key.serialize_pem(), ck.cert.pem());
    std::fs::write(state.join("acme/letsencrypt/certs/acme.test.pem"), bundle).unwrap();
    assert!(acme.load_stored(&env.acme_target).is_none());
    assert!(env.tls("acme.test", b"http/1.1").await.is_err());
}

impl Env {
    /// Waits for the writer thread to log `n` lines, then returns them as JSON.
    async fn access_log(&self, n: usize) -> Vec<Value> {
        for _ in 0..200 {
            let lines = self.access_lines.lock().unwrap().clone();
            if lines.len() >= n {
                return lines
                    .iter()
                    .map(|l| serde_json::from_str(l).unwrap())
                    .collect();
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!(
            "expected {n} access log lines, got {:?}",
            self.access_lines.lock().unwrap()
        );
    }
}

#[tokio::test]
async fn requests_are_access_logged_without_secrets() {
    let env = start().await;
    let mut c = env.h2("erp.test").await;
    let req = Request::get("https://erp.test/my/orders/7?access_token=s3cret&report_type=pdf")
        .header("cookie", "session_id=abcdef")
        .header("user-agent", "test-agent")
        .body(Full::default())
        .unwrap();
    let (status, _, body) = read(c.send_request(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let (status, ..) = read(c.send_request(get("other.test", "/")).await.unwrap()).await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);

    let lines = env.access_log(2).await;
    let ok = lines.iter().find(|l| l["status"] == 200).unwrap();
    assert_eq!(ok["site"], "erp.test");
    assert_eq!(ok["client"], "127.0.0.1");
    assert_eq!(ok["method"], "GET");
    assert_eq!(
        ok["uri"],
        "/my/orders/7?access_token=[redacted]&report_type=pdf"
    );
    assert_eq!(ok["proto"], "HTTP/2");
    assert_eq!(ok["bytes"], body.len());
    assert_eq!(ok["tls"], "TLSv1.3");
    assert_eq!(ok["pqc"], true);
    assert_eq!(ok["user_agent"], "test-agent");
    assert_eq!(ok["complete"], true);
    assert!(ok["upstream_ms"].is_u64());
    let raw = env.access_lines.lock().unwrap().join("\n");
    assert!(!raw.contains("s3cret") && !raw.contains("abcdef"), "{raw}");

    let misdirected = lines.iter().find(|l| l["status"] == 421).unwrap();
    assert_eq!(misdirected["site"], Value::Null);
    assert_eq!(misdirected["upstream_ms"], Value::Null);
}

#[tokio::test]
async fn http_listener_requests_are_logged() {
    let env = start().await;
    plain_get(env.http, "erp.test", "/web").await;
    let lines = env.access_log(1).await;
    assert_eq!(lines[0]["status"], 301);
    assert_eq!(lines[0]["proto"], "HTTP/1.1");
    assert_eq!(lines[0]["host"], "erp.test");
    assert!(lines[0].get("tls").is_none());
}

/// Writes a certificate (and key) for `sans` to `<dir>/<name>.pem|key` and trusts it.
/// Returns the certificate (DER).
fn replace_cert(env: &mut Env, name: &str, sans: &[&str]) -> Vec<u8> {
    let ck = rcgen::generate_simple_self_signed(
        sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
    )
    .unwrap();
    std::fs::write(env.dir.0.join(format!("{name}.pem")), ck.cert.pem()).unwrap();
    std::fs::write(
        env.dir.0.join(format!("{name}.key")),
        ck.signing_key.serialize_pem(),
    )
    .unwrap();
    env.roots
        .add(CertificateDer::from(ck.cert.der().to_vec()))
        .unwrap();
    ck.cert.der().to_vec()
}

#[tokio::test]
async fn reload_applies_site_changes_and_keeps_acme_certificates() {
    let mut env = start().await;
    // acme.test got its certificate before the reload.
    let ck = rcgen::generate_simple_self_signed(vec!["acme.test".into(), "www.acme.test".into()])
        .unwrap();
    env.roots
        .add(CertificateDer::from(ck.cert.der().to_vec()))
        .unwrap();
    let pem = format!("{}{}", ck.signing_key.serialize_pem(), ck.cert.pem());
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    env.acme_target
        .slot
        .set(crate::tls::certified_key_from_pem(pem.as_bytes(), &provider).unwrap());

    let mut before = env.h2("erp.test").await;
    let (status, ..) = read(
        env.h2("down.test")
            .await
            .send_request(get("down.test", "/"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(env.tls("new.test", b"h2").await.is_err());

    // down.test → new.test; the shared certificate file is renewed to cover new.test.
    let _ = replace_cert(&mut env, "shared", &["erp.test", "new.test"]);
    let toml = env
        .toml
        .replacen("domain = \"down.test\"", "domain = \"new.test\"", 1);
    let odoo = toml
        .split("odoo = \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    let closed = toml
        .split("domain = \"new.test\"\n        odoo = \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    let toml = toml.replacen(
        &format!("odoo = \"{closed}\""),
        &format!("odoo = \"{odoo}\""),
        1,
    );
    env.reloader
        .apply(Config::from_toml(&toml, &CliOverrides::default()).unwrap())
        .await
        .unwrap();

    let (status, ..) = read(
        env.h2("new.test")
            .await
            .send_request(get("new.test", "/web"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        env.tls("down.test", b"h2").await.is_err(),
        "removed site still has a certificate"
    );
    // A connection from before the reload keeps working, on the new config.
    let (status, ..) = read(before.send_request(get("erp.test", "/web")).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    // The ACME site kept its certificate.
    let (status, ..) = read(
        env.h2("www.acme.test")
            .await
            .send_request(get("www.acme.test", "/"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn failed_reload_keeps_the_running_config() {
    let env = start().await;
    let toml = env.toml.replace("other.pem", "missing.pem");
    let err = env
        .reloader
        .apply(Config::from_toml(&toml, &CliOverrides::default()).unwrap())
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("missing.pem"), "{err:#}");
    let (status, ..) = read(
        env.h2("other.test")
            .await
            .send_request(get("other.test", "/web"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

async fn read_raw(resp: Response<Incoming>) -> (StatusCode, http::HeaderMap, Bytes) {
    let (parts, body) = resp.into_parts();
    (
        parts.status,
        parts.headers,
        body.collect().await.unwrap().to_bytes(),
    )
}

fn with(mut req: Request<Full<Bytes>>, name: &'static str, value: &str) -> Request<Full<Bytes>> {
    req.headers_mut().insert(name, value.parse().unwrap());
    req
}

#[tokio::test]
async fn static_assets_are_cached_and_compressed() {
    use crate::compress::{Encoding, tests::decode};
    let env = start().await;
    let mut c = env.h2("erp.test").await;
    let path = "/web/assets/1a2b3c/web.assets_web.min.css";
    let br = || {
        with(
            get("erp.test", path),
            "accept-encoding",
            "gzip, deflate, br",
        )
    };

    // Miss: filled from Odoo, sent compressed.
    let (status, h, body) = read_raw(c.send_request(br()).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h["content-encoding"], "br");
    assert_eq!(h["vary"], "Accept-Encoding");
    assert_eq!(h["etag"], "W/\"v1\"");
    assert!(decode(&body, Encoding::Br).starts_with("/* served #1 */"));

    // Hits: Odoo isn't asked again; once the background brotli is done, it has a length.
    let mut precompressed = false;
    for _ in 0..100 {
        let (_, h, body) = read_raw(c.send_request(br()).await.unwrap()).await;
        assert!(
            decode(&body, Encoding::Br).starts_with("/* served #1 */"),
            "not from cache"
        );
        if h.contains_key("content-length") {
            precompressed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(precompressed, "precompressed variant never appeared");

    // gzip, identity, conditional, HEAD.
    let (_, h, body) = read_raw(
        c.send_request(with(get("erp.test", path), "accept-encoding", "gzip"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(h["content-encoding"], "gzip");
    assert!(decode(&body, Encoding::Gzip).starts_with("/* served #1 */"));
    let (_, h, body) = read(c.send_request(get("erp.test", path)).await.unwrap()).await;
    assert!(!h.contains_key("content-encoding"));
    assert_eq!(h["content-length"], body.len().to_string().as_str());
    assert!(body.starts_with("/* served #1 */"));
    let (status, ..) = read(
        c.send_request(with(br(), "if-none-match", "W/\"v1\""))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    let head = Request::head(path)
        .header("host", "erp.test")
        .body(Full::default())
        .unwrap();
    let (status, h, body) = read(c.send_request(head).await.unwrap()).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, ""));
    assert!(h.contains_key("content-length"));

    // Security headers are on cached responses too; the access log says hit/miss.
    assert!(h.contains_key("strict-transport-security"));
    let lines = env.access_log(5).await;
    assert_eq!(lines.iter().filter(|l| l["cache"] == "miss").count(), 1);
    assert!(lines.iter().filter(|l| l["cache"] == "hit").count() >= 4);
}

#[tokio::test]
async fn uncacheable_responses_are_not_cached() {
    let env = start().await;
    let mut c = env.h2("erp.test").await;
    for path in [
        "/web/static/cookie.css", // Set-Cookie
        "/web/static/./x.css",    // not canonical
        "/web/static/%78.css",    // not canonical
    ] {
        for n in 1..=2 {
            let (status, _, body) =
                read(c.send_request(get("erp.test", path)).await.unwrap()).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert!(
                body.starts_with(&format!("/* served #{n} */")),
                "{path} was cached: {body:.30}"
            );
        }
    }
    // Same path on another site: separate entry.
    let path = "/web/static/a.css";
    read(c.send_request(get("erp.test", path)).await.unwrap()).await;
    let mut o = env.h2("other.test").await;
    let (_, _, body) = read(o.send_request(get("other.test", path)).await.unwrap()).await;
    assert!(
        body.starts_with("/* served #2 */"),
        "shared across sites: {body:.30}"
    );
}

#[tokio::test]
async fn dynamic_responses_are_compressed() {
    use crate::compress::{Encoding, tests::decode};
    let env = start().await;
    let mut c = env.h2("erp.test").await;
    let req = with(get("erp.test", "/big.json"), "accept-encoding", "gzip");
    let (status, h, body) = read_raw(c.send_request(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h["content-encoding"], "gzip");
    let json: Value = serde_json::from_str(&decode(&body, Encoding::Gzip)).unwrap();
    assert_eq!(json["result"][199]["name"], "Partner 199");
    assert!(body.len() < 4000, "{}", body.len());
    // Small responses stay as they are.
    let req = with(get("erp.test", "/web"), "accept-encoding", "gzip");
    let (_, h, _) = read(c.send_request(req).await.unwrap()).await;
    assert!(!h.contains_key("content-encoding"));
}

#[tokio::test]
async fn per_path_timeout_override() {
    let env = start().await;
    let mut c = env.h2("erp.test").await;
    let started = std::time::Instant::now();
    let (status, ..) = read(c.send_request(get("erp.test", "/slow")).await.unwrap()).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert!(started.elapsed() < std::time::Duration::from_millis(1900));
    // Other sites keep the default.
    let mut o = env.h2("other.test").await;
    let (status, ..) = read(o.send_request(get("other.test", "/slow")).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
}

fn login_form(host: &str, path: &str, login: &str, password: &str) -> Request<Full<Bytes>> {
    Request::post(path)
        .header("host", host)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Full::new(Bytes::from(format!(
            "csrf_token=x&login={login}&password={password}"
        ))))
        .unwrap()
}

#[tokio::test]
async fn failed_logins_block_the_address() {
    let env = start().await;
    let mut c = env.h2("erp.test").await;
    // Five wrong passwords, through spellings Odoo routes to the same login page.
    for (i, path) in [
        "/web/login",
        "/fr_FR/web/login",
        "/web//login",
        "/web/login/",
        "/WEB/login",
    ]
    .iter()
    .enumerate()
    {
        let (status, ..) = read(
            c.send_request(login_form("erp.test", path, &format!("user{i}"), "wrong"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
    // Now even the right password is refused for a minute, and Odoo isn't asked.
    let (status, h, body) = read(
        c.send_request(login_form("erp.test", "/web/login", "admin", "right"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(h["retry-after"], "60");
    assert!(body.contains("Too many attempts"));
    // Browsing (and a logged-in session's requests) still work; another site isn't affected.
    let (status, ..) = read(c.send_request(get("erp.test", "/web")).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let mut o = env.h2("other.test").await;
    let (status, ..) = read(
        o.send_request(login_form("other.test", "/web/login", "admin", "right"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn successful_login_clears_failures() {
    let env = start().await;
    let mut c = env.h2("erp.test").await;
    for round in 0..3 {
        for _ in 0..4 {
            let (status, ..) = read(
                c.send_request(login_form("erp.test", "/web/login", "a", "typo"))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "round {round}");
        }
        let (status, ..) = read(
            c.send_request(login_form("erp.test", "/web/login", "a", "right"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER, "round {round}");
    }
}

#[tokio::test]
async fn rpc_login_failures_count() {
    let env = start().await;
    let mut c = env.h2("erp.test").await;
    let auth = |pw: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","method":"call","params":{{"service":"common","method":"authenticate","args":["prod","bot","{pw}",{{}}]}}}}"#
        )
    };
    let xml = |pw: &str| {
        format!(
            "<?xml version='1.0'?>\n<methodCall>\n<methodName>authenticate</methodName>\n<params>\n<param><value><string>prod</string></value></param>\n<param><value><string>bot</string></value></param>\n<param><value><string>{pw}</string></value></param>\n<param><value><struct></struct></value></param>\n</params>\n</methodCall>\n"
        )
    };
    let object = |pw: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","method":"call","params":{{"service":"object","method":"execute_kw","args":["prod",2,"{pw}","res.partner","search",[[]]]}}}}"#
        )
    };
    // Successful API calls aren't limited.
    for _ in 0..30 {
        let (status, ..) = read(
            c.send_request(post("erp.test", "/jsonrpc", &object("right")))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    // Failures over JSON-RPC, XML-RPC and data calls with a wrong password all count.
    for req in [
        post("erp.test", "/jsonrpc", &auth("nope")),
        post("erp.test", "/jsonrpc", &auth("nope")),
        post("erp.test", "/xmlrpc/2/common", &xml("nope")),
        post("erp.test", "/xmlrpc/2/common", &xml("nope")),
        post("erp.test", "/jsonrpc", &object("nope")),
    ] {
        let (status, ..) = read(c.send_request(req).await.unwrap()).await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, h, body) = read(
        c.send_request(post("erp.test", "/jsonrpc", &auth("right")))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(h.contains_key("retry-after"));
    let err: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        err["error"]["code"], 429,
        "JSON-RPC clients get a JSON error"
    );
    // Data calls from the blocked address are refused too; other RPC services aren't.
    let (status, ..) = read(
        c.send_request(post("erp.test", "/jsonrpc", &object("right")))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let version = r#"{"jsonrpc":"2.0","method":"call","params":{"service":"common","method":"version","args":[]}}"#;
    let (status, ..) = read(
        c.send_request(post("erp.test", "/jsonrpc", version))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn allowlisted_addresses_are_not_throttled_after_reload() {
    let env = start().await;
    let toml = format!("[throttle]\nallow_from = [\"127.0.0.1\"]\n{}", env.toml);
    env.reloader
        .apply(Config::from_toml(&toml, &CliOverrides::default()).unwrap())
        .await
        .unwrap();
    let mut c = env.h2("erp.test").await;
    for _ in 0..20 {
        let (status, ..) = read(
            c.send_request(login_form("erp.test", "/web/login", "a", "x"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
}

#[tokio::test]
async fn large_rpc_data_calls_still_pass() {
    let env = start().await;
    let mut c = env.h2("other.test").await;
    let attachment = "A".repeat(200_000);
    let xml = format!(
        "<?xml version='1.0'?>\n<methodCall>\n<methodName>execute_kw</methodName>\n<params>\n<param><value><string>prod</string></value></param>\n<param><value><int>2</int></value></param>\n<param><value><string>right</string></value></param>\n<param><value><string>ir.attachment</string></value></param>\n<param><value><string>create</string></value></param>\n<param><value><array><data><value><struct><member><name>datas</name><value><string>{attachment}</string></value></member></struct></value></data></array></value></param>\n</params>\n</methodCall>\n"
    );
    let (status, ..) = read(
        c.send_request(post("other.test", "/xmlrpc/2/object", &xml))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn filestore_downloads_are_sent_by_janus() {
    let env = start().await;
    let want = file_bytes();
    for host in ["erp.test", "other.test"] {
        // erp.test: configured `filestore`; other.test: root taken from X-Sendfile.
        let mut c = env.h2(host).await;
        let (status, h, body) =
            read(c.send_request(get(host, "/web/content/42")).await.unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{host}");
        assert_eq!(body, want, "{host}");
        assert_eq!(h["content-length"], want.len().to_string());
        assert_eq!(h["content-disposition"], "attachment; filename=notes.txt");
        assert_eq!(h["accept-ranges"], "bytes");
        assert!(!h.contains_key("x-sendfile") && !h.contains_key("x-accel-redirect"));
    }

    let mut c = env.h2("erp.test").await;
    let ranged = with(get("erp.test", "/web/content/42"), "range", "bytes=10-29");
    let (status, h, body) = read(c.send_request(ranged).await.unwrap()).await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(h["content-range"], format!("bytes 10-29/{}", want.len()));
    assert_eq!(body, want[10..30]);

    let head = Request::head("/web/content/42")
        .header("host", "erp.test")
        .body(Full::default())
        .unwrap();
    let (status, h, body) = read(c.send_request(head).await.unwrap()).await;
    assert_eq!(
        (status, h["content-length"].to_str().unwrap(), body.len()),
        (StatusCode::OK, want.len().to_string().as_str(), 0)
    );

    // Compressible files are compressed like any response.
    let gz = with(
        get("erp.test", "/web/content/42"),
        "accept-encoding",
        "gzip",
    );
    let resp = c.send_request(gz).await.unwrap();
    assert_eq!(resp.headers()["content-encoding"], "gzip");
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(bytes.len() < want.len() / 3);

    // Asset bundles are filestore attachments too: cached with the file's bytes (never the
    // empty body Odoo sent), then served from memory, precompressed.
    for i in 0..2 {
        let req = with(
            get("erp.test", "/web/assets/fs/web.assets.css"),
            "accept-encoding",
            "identity",
        );
        let (status, h, body) = read(c.send_request(req).await.unwrap()).await;
        assert_eq!(
            (status, body.len()),
            (StatusCode::OK, want.len()),
            "request {i}"
        );
        assert_eq!(
            h["x-served"], "1",
            "request {i}: should come from the cache"
        );
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await; // precompression
    let br = with(
        get("erp.test", "/web/assets/fs/web.assets.css"),
        "accept-encoding",
        "br",
    );
    let resp = c.send_request(br).await.unwrap();
    assert_eq!(resp.headers()["content-encoding"], "br");
    assert_eq!(resp.headers()["x-served"], "1");
    let compressed = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        crate::compress::tests::decode(&compressed, crate::compress::Encoding::Br),
        want
    );
    // Not cacheable (no cache key): straight from disk every time.
    for i in 1..=2 {
        let (_, h, body) = read(
            c.send_request(get("erp.test", "/web/image/7"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            (h["x-served"].to_str().unwrap(), body.len()),
            (i.to_string().as_str(), want.len())
        );
    }

    let (status, ..) = read(
        c.send_request(get("erp.test", "/web/content/evil"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let (status, ..) = read(
        c.send_request(get("erp.test", "/web/content/missing"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

fn via_cf(req: Request<Full<Bytes>>, visitor: &str) -> Request<Full<Bytes>> {
    let req = with(req, "cf-connecting-ip", visitor);
    let req = with(req, "cf-ipcountry", "NL");
    let req = with(req, "cf-ray", "8f1e2d3c4b5a6978-AMS");
    with(req, "true-client-ip", visitor)
}

#[tokio::test]
async fn cloudflare_headers_only_count_from_cloudflare() {
    let env = start().await;
    let mut c = env.h2("erp.test").await;
    let echo = |body: String| serde_json::from_str::<Value>(&body).unwrap();

    // 127.0.0.1 isn't Cloudflare: the headers are a forgery, ignored and not passed on.
    let (_, _, body) = read(
        c.send_request(via_cf(get("erp.test", "/web"), "203.0.113.7"))
            .await
            .unwrap(),
    )
    .await;
    let up = echo(body);
    assert_eq!(up["xff"], "127.0.0.1");
    assert_eq!(
        (&up["cf_ip"], &up["cf_country"], &up["true_client_ip"]),
        (&Value::Null, &Value::Null, &Value::Null)
    );

    // Now it is: each request names its own visitor, even on one connection.
    env.cloudflare.set_ranges(&["127.0.0.0/8", "::1/128"]);
    for visitor in ["203.0.113.7", "2001:db8::5"] {
        let (_, _, body) = read(
            c.send_request(via_cf(get("erp.test", "/web"), visitor))
                .await
                .unwrap(),
        )
        .await;
        let up = echo(body);
        assert_eq!(
            (up["xff"].as_str(), up["real_ip"].as_str()),
            (Some(visitor), Some(visitor))
        );
        assert_eq!(up["cf_country"], "NL", "Cloudflare's headers reach Odoo");
    }
    // The line is written when the server finishes the body, possibly after we've read it.
    let mut line = None;
    for _ in 0..100 {
        line = env
            .access_lines
            .lock()
            .unwrap()
            .iter()
            .find(|l| l.contains("2001:db8::5"))
            .cloned();
        if line.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let entry: Value = serde_json::from_str(&line.expect("logged")).unwrap();
    assert_eq!(
        (entry["client"].as_str(), entry["country"].as_str()),
        (Some("2001:db8::5"), Some("NL"))
    );
    assert_eq!(entry["cf_ray"], "8f1e2d3c4b5a6978-AMS");

    // Throttling is per visitor: one visitor's failures don't block another on the same
    // Cloudflare connection.
    for i in 0..5 {
        let req = via_cf(
            login_form("erp.test", "/web/login", &format!("u{i}"), "wrong"),
            "198.51.100.66",
        );
        assert_eq!(
            read(c.send_request(req).await.unwrap()).await.0,
            StatusCode::OK
        );
    }
    let blocked = via_cf(
        login_form("erp.test", "/web/login", "admin", "right"),
        "198.51.100.66",
    );
    assert_eq!(
        read(c.send_request(blocked).await.unwrap()).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    let other = via_cf(
        login_form("erp.test", "/web/login", "admin", "right"),
        "198.51.100.77",
    );
    assert_eq!(
        read(c.send_request(other).await.unwrap()).await.0,
        StatusCode::SEE_OTHER
    );

    // Plain HTTP from Cloudflare with an HTTPS visitor: "Flexible" SSL. A redirect would loop.
    let flexible = with(
        get("erp.test", "/odoo"),
        "cf-visitor",
        "{\"scheme\":\"https\"}",
    );
    let (status, _, body) = plain_send(env.http, flexible).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("Full (strict)"), "{body}");
    let normal = with(
        get("erp.test", "/odoo"),
        "cf-visitor",
        "{\"scheme\":\"http\"}",
    );
    assert_eq!(
        plain_send(env.http, normal).await.0,
        StatusCode::MOVED_PERMANENTLY
    );
}

#[tokio::test]
async fn scanners_are_blocked_and_floods_limited() {
    let env = start().await;
    env.cloudflare.set_ranges(&["127.0.0.0/8"]); // to be several visitors from one test
    let mut c = env.h2("erp.test").await;
    let as_visitor = |req: Request<Full<Bytes>>, ip: &str| with(req, "cf-connecting-ip", ip);

    // Probes are answered by Janus (the fake Odoo would answer 200), the third blocks.
    for path in ["/.env", "/wp-login.php", "/%2egit/config"] {
        let (status, _, body) = read(
            c.send_request(as_visitor(get("erp.test", path), "198.51.100.10"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(!body.contains("\"uri\""), "{path} reached Odoo");
    }
    let (status, h, _) = read(
        c.send_request(as_visitor(get("erp.test", "/odoo"), "198.51.100.10"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        (status, h["retry-after"].to_str().unwrap()),
        (StatusCode::FORBIDDEN, "600")
    );
    // Another visitor is fine; so is a real Odoo path that merely looks odd.
    for path in [
        "/odoo",
        "/.well-known/security.txt",
        "/web/content/1/.htaccess",
        "/contact.php",
    ] {
        let (status, ..) = read(
            c.send_request(as_visitor(get("erp.test", path), "198.51.100.11"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
    // Scanners on port 80 count too (one more probe from a fresh visitor: not blocked yet).
    let probe = as_visitor(get("erp.test", "/phpmyadmin/"), "198.51.100.12");
    assert_eq!(plain_send(env.http, probe).await.0, StatusCode::NOT_FOUND);

    // Tight limits: 60/min (burst 10), 2 waiting on Odoo at once.
    let toml = format!(
        "[throttle]\nrequests_per_minute = 60\nmax_concurrent = 2\n{}",
        env.toml
    );
    env.reloader
        .apply(Config::from_toml(&toml, &CliOverrides::default()).unwrap())
        .await
        .unwrap();
    let mut statuses = Vec::new();
    for _ in 0..12 {
        let resp = c
            .send_request(as_visitor(get("erp.test", "/odoo"), "198.51.100.20"))
            .await
            .unwrap();
        statuses.push(resp.status().as_u16());
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(resp.headers()["retry-after"], "1");
        }
    }
    assert_eq!(statuses, [[200; 10].as_slice(), &[429, 429]].concat());
    // Cache hits don't count: assets still load for the limited visitor.
    let (status, ..) = read(
        c.send_request(as_visitor(
            get("erp.test", "/web/static/a.css"),
            "198.51.100.30",
        ))
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK); // fills the cache (counts once)
    for _ in 0..20 {
        let (status, ..) = read(
            c.send_request(as_visitor(
                get("erp.test", "/web/static/a.css"),
                "198.51.100.20",
            ))
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    // Concurrency with a slow Odoo (1 s per request): two at once from one visitor go in, the
    // third waits in line for one of them (no error), and another visitor isn't held up.
    let start = std::time::Instant::now();
    let slow = |ip: &str| {
        let mut c = c.clone();
        let req = as_visitor(get("erp.test", "/pause"), ip);
        async move {
            let status = c.send_request(req).await.unwrap().status();
            (status.as_u16(), start.elapsed().as_millis())
        }
    };
    let later = |ip: &'static str| async move {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        slow(ip).await
    };
    let (a, b, third, other) = tokio::join!(
        slow("198.51.100.40"),
        slow("198.51.100.40"),
        later("198.51.100.40"),
        later("198.51.100.41")
    );
    assert_eq!([a.0, b.0, third.0, other.0], [200; 4]);
    assert!(third.1 >= 1900, "the third waited for a place: {third:?}");
    assert!(
        other.1 < 1700,
        "another visitor went straight in: {other:?}"
    );
}

/// GET on the admin listener, with `user:password` for Basic auth.
async fn admin_get(
    env: &Env,
    path: &str,
    auth: Option<&str>,
) -> (StatusCode, http::HeaderMap, String) {
    let mut req = Request::get(path).header("host", "localhost");
    if let Some(a) = auth {
        let b64 = base64(a.as_bytes());
        req = req.header("authorization", format!("Basic {b64}"));
    }
    plain_send(env.admin, req.body(Full::default()).unwrap()).await
}

fn base64(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = u32::from(c[0]) << 16
            | u32::from(*c.get(1).unwrap_or(&0)) << 8
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The value of one sample line in Prometheus text output.
fn sample(text: &str, series: &str) -> Option<f64> {
    text.lines()
        .find_map(|l| l.strip_prefix(series)?.strip_prefix(' ')?.parse().ok())
}

#[tokio::test]
async fn metrics_count_what_happened() {
    let env = start().await;
    let mut c = env.h2("erp.test").await;
    for _ in 0..3 {
        let (status, ..) = read(c.send_request(get("erp.test", "/odoo")).await.unwrap()).await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, ..) = read(c.send_request(get("erp.test", "/.env")).await.unwrap()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, ..) = read(c.send_request(get("erp.test", "/slow")).await.unwrap()).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    let (status, ..) = read(
        env.h2("down.test")
            .await
            .send_request(get("down.test", "/"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    drop(c);

    // Counted when the response body is done: give the last ones a moment.
    let mut text = String::new();
    for _ in 0..50 {
        let (status, h, body) = admin_get(&env, "/metrics", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            h["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/plain; version=0.0.4")
        );
        text = body;
        if sample(
            &text,
            r#"janus_requests_total{site="down.test",code="502"}"#,
        )
        .is_some()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let v = |s: &str| sample(&text, s).unwrap_or_else(|| panic!("no {s} in\n{text}"));
    assert_eq!(
        v(r#"janus_requests_total{site="erp.test",code="200"}"#),
        3.0
    );
    assert_eq!(
        v(r#"janus_requests_total{site="erp.test",code="504"}"#),
        1.0
    );
    // The probe was answered before the site was known.
    assert_eq!(v(r#"janus_requests_total{site="-",code="404"}"#), 1.0);
    assert_eq!(v(r#"janus_refused_total{reason="scanner_probe"}"#), 1.0);
    assert_eq!(
        v(r#"janus_odoo_failures_total{site="erp.test",kind="timeout"}"#),
        1.0
    );
    assert_eq!(
        v(r#"janus_odoo_failures_total{site="down.test",kind="unreachable"}"#),
        1.0
    );
    assert_eq!(
        v(r#"janus_request_duration_seconds_count{site="erp.test"}"#),
        4.0
    );
    assert_eq!(
        v(r#"janus_odoo_response_seconds_count{site="erp.test"}"#),
        4.0,
        "the 504 counts its wait for Odoo too"
    );
    assert!(v(r#"janus_odoo_response_seconds_bucket{site="erp.test",le="+Inf"}"#) >= 3.0);
    assert_eq!(
        v(r#"janus_tls_handshakes_total{version="TLSv1.3",key_exchange="post-quantum"}"#),
        2.0
    );
    assert_eq!(v(r#"janus_odoo_up{site="erp.test",port="http"}"#), 1.0);
    assert!(v(r#"janus_certificate_expiry_timestamp_seconds{site="erp.test"}"#) > 1.7e9);
    assert!(
        sample(
            &text,
            r#"janus_certificate_expiry_timestamp_seconds{site="acme.test"}"#
        )
        .is_none(),
        "pending"
    );
    assert!(text.contains("# TYPE janus_requests_total counter"));

    let (status, _, body) = admin_get(&env, "/health", None).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "ok\n"));
    assert_eq!(
        admin_get(&env, "/nope", None).await.0,
        StatusCode::NOT_FOUND
    );

    // With a password and metrics_auth (reloadable): /metrics asks for it; /health never.
    use argon2::password_hash::PasswordHasher;
    let fast = argon2::Params::new(8, 1, 1, None).unwrap();
    let hash = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        fast.clone(),
    )
    .hash_password(b"correct horse")
    .unwrap()
    .to_string();
    let toml = format!(
        "{}\n[dashboard]\nuser = \"admin\"\npassword_hash = \"{hash}\"\nmetrics_auth = true\n",
        env.toml
    );
    env.reloader
        .apply(Config::from_toml(&toml, &CliOverrides::default()).unwrap())
        .await
        .unwrap();
    let (status, h, _) = admin_get(&env, "/metrics", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(h["www-authenticate"].to_str().unwrap().starts_with("Basic"));
    let started = std::time::Instant::now();
    assert_eq!(
        admin_get(&env, "/metrics", Some("admin:wrong")).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        started.elapsed() >= std::time::Duration::from_secs(1),
        "wrong passwords are slowed down"
    );
    assert_eq!(
        admin_get(&env, "/metrics", Some("root:correct horse"))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, _, body) = admin_get(&env, "/metrics", Some("admin:correct horse")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("janus_reloads_total{result=\"ok\"} 0"),
        "apply() isn't a SIGHUP"
    );
    assert_eq!(admin_get(&env, "/health", None).await.0, StatusCode::OK);

    // A new password (reload): the remembered old one stops working at once.
    let new_hash = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, fast)
        .hash_password(b"battery staple")
        .unwrap()
        .to_string();
    env.reloader
        .apply(
            Config::from_toml(&toml.replace(&hash, &new_hash), &CliOverrides::default()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        admin_get(&env, "/metrics", Some("admin:correct horse"))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        admin_get(&env, "/metrics", Some("admin:battery staple"))
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn an_office_learns_more_login_room() {
    let env = start().await;
    let mut c = env.h2("erp.test").await;
    let login = |c: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>, user: String, pw| {
        let req = login_form("erp.test", "/web/login", &user, pw);
        let f = c.send_request(req);
        async move { read(f.await.unwrap()).await.0 }
    };
    // Five colleagues log in through Janus: this address becomes an office (×2).
    for i in 0..5 {
        assert_eq!(
            login(&mut c, format!("staff{i}"), "right").await,
            StatusCode::SEE_OTHER
        );
    }
    // Nine typos pass (a lone address would be blocked after five)...
    for i in 0..9 {
        assert_eq!(
            login(&mut c, format!("typo{i}"), "wrong").await,
            StatusCode::OK,
            "typo {i}"
        );
    }
    // ...the tenth blocks.
    assert_eq!(login(&mut c, "typo9".into(), "wrong").await, StatusCode::OK);
    assert_eq!(
        login(&mut c, "staff0".into(), "right").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    let (_, _, text) = admin_get(&env, "/metrics", None).await;
    assert_eq!(sample(&text, "janus_login_shared_addresses"), Some(1.0));
}

#[tokio::test]
async fn dashboard_pages_data_and_live_updates() {
    let env = start().await;
    // The page and its files: no external resources, strict CSP.
    let (status, h, body) = admin_get(&env, "/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(h["content-type"].to_str().unwrap().starts_with("text/html"));
    assert!(
        h["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("default-src 'self'")
    );
    assert!(
        body.contains("/assets/app.js") && !body.contains("http"),
        "nothing external"
    );
    for path in ["/assets/app.js", "/assets/app.css"] {
        assert_eq!(
            admin_get(&env, path, None).await.0,
            StatusCode::OK,
            "{path}"
        );
    }

    // DNS rebinding: without a password, only localhost or an IP address as Host.
    let rebind = Request::get("/api/state")
        .header("host", "attacker.example:8099")
        .body(Full::default())
        .unwrap();
    assert_eq!(plain_send(env.admin, rebind).await.0, StatusCode::FORBIDDEN);
    let by_ip = Request::get("/api/state")
        .header("host", "127.0.0.1:8099")
        .body(Full::default())
        .unwrap();
    assert_eq!(plain_send(env.admin, by_ip).await.0, StatusCode::OK);
    let metrics = Request::get("/metrics")
        .header("host", "prometheus-target.internal:8099")
        .body(Full::default())
        .unwrap();
    assert_eq!(
        plain_send(env.admin, metrics).await.0,
        StatusCode::OK,
        "scrapers use any name"
    );

    // Traffic, then two readings (the sampler runs every 5 s; here by hand).
    let m = env.reloader.metrics.clone();
    let live: Vec<Arc<str>> = vec!["erp.test".into(), "down.test".into()];
    m.history.sample(&m, &live, 1_000);
    let mut c = env.h2("erp.test").await;
    for _ in 0..5 {
        read(c.send_request(get("erp.test", "/odoo")).await.unwrap()).await;
    }
    drop(c);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    m.history.sample(&m, &live, 1_005);

    let (_, _, body) = admin_get(&env, "/api/history?range=1h&site=erp.test", None).await;
    let h: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(h["step"], 5);
    assert_eq!(h["points"][0]["rps"], 1.0, "{h}");
    assert!(h["points"][0]["p50"].as_f64().unwrap() > 0.0);
    let (_, _, body) = admin_get(&env, "/api/state?site=erp.test", None).await;
    let s: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(s["site"], "erp.test");
    assert_eq!(s["recent"]["requests"], 5);
    let erp = s["sites"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "erp.test")
        .unwrap();
    assert_eq!(erp["odoo_up"], true);
    assert!(erp["cert_expiry"].as_i64().unwrap() > 1_700_000_000);
    let (_, _, body) = admin_get(&env, "/api/state?site=nope.test", None).await;
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["site"],
        Value::Null,
        "unknown: all sites"
    );

    // Live: a tick reaches an open SSE stream.
    let tcp = TcpStream::connect(env.admin).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let resp = send
        .send_request(
            Request::get("/api/live?site=erp.test")
                .header("host", "localhost")
                .body(Full::<Bytes>::default())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    let mut body = resp.into_body();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert!(first.starts_with(b": live"));
    m.ticks
        .send(crate::metrics::Tick {
            t: 1_005,
            minute: false,
        })
        .unwrap();
    let frame = tokio::time::timeout(std::time::Duration::from_secs(2), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    let text = std::str::from_utf8(&frame).unwrap();
    let data: Value =
        serde_json::from_str(text.strip_prefix("event: tick\ndata: ").unwrap().trim()).unwrap();
    assert_eq!(data["point"]["rps"], 1.0);
    assert_eq!(data["state"]["site"], "erp.test");
}

#[tokio::test]
async fn maintenance_mode_and_site_pages() {
    let env = &start().await;
    let on = |site: &str, msg: Option<&str>, allow: &[&str]| {
        let allow: Vec<String> = allow.iter().map(|s| s.to_string()).collect();
        let e = crate::maintenance::entry(msg.map(Into::into), &allow).unwrap();
        env.maintenance.set(site, Some(e)).unwrap();
    };
    let fetch = |host: &'static str, req: Request<Full<Bytes>>| async move {
        read(env.h2(host).await.send_request(req).await.unwrap()).await
    };

    on(
        "erp.test",
        Some("Upgrading to Odoo 19, back at <14:00>"),
        &[],
    );
    let (status, h, body) = fetch("erp.test", get("erp.test", "/odoo")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(h["retry-after"], "60");
    assert!(
        body.contains("Down for maintenance") && body.contains("back at &lt;14:00&gt;"),
        "{body}"
    );
    assert!(!body.contains("\"uri\""), "Odoo wasn't asked");
    // Odoo's web client gets JSON; websockets are refused too.
    let (status, h, body) = fetch("erp.test", post("erp.test", "/web/dataset/call_kw", "{}")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(h["content-type"], "application/json");
    assert!(body.contains("Upgrading to Odoo 19"));
    // Other sites carry on.
    assert_eq!(
        fetch("down.test", get("down.test", "/")).await.0,
        StatusCode::BAD_GATEWAY
    );

    // Let through: an address given with --allow; the site's admin addresses.
    on("erp.test", None, &["127.0.0.0/8"]);
    assert_eq!(
        fetch("erp.test", get("erp.test", "/odoo")).await.0,
        StatusCode::OK
    );
    on("other.test", None, &[]); // admin_paths.allow_from = 127.0.0.1
    assert_eq!(
        fetch("other.test", get("other.test", "/odoo")).await.0,
        StatusCode::OK
    );
    env.maintenance.set("other.test", None).unwrap();

    // The site's own pages (error_pages, applied by a reload): maintenance.html, 502.html;
    // Odoo's own answers aren't touched.
    let pages = env.dir.0.join("pages");
    std::fs::create_dir_all(&pages).unwrap();
    std::fs::write(
        pages.join("maintenance.html"),
        "<h1>ACME ERP: upgrade in progress</h1>",
    )
    .unwrap();
    std::fs::write(pages.join("502.html"), "<h1>ACME ERP is restarting</h1>").unwrap();
    let toml = env.toml.replacen(
        "domain = \"down.test\"",
        &format!(
            "domain = \"down.test\"\n        error_pages = \"{}\"",
            pages.display()
        ),
        1,
    );
    let toml = toml.replacen(
        "filestore = ",
        &format!(
            "error_pages = \"{}\"\n        filestore = ",
            pages.display()
        ),
        1,
    );
    env.reloader
        .apply(Config::from_toml(&toml, &CliOverrides::default()).unwrap())
        .await
        .unwrap();
    on("erp.test", Some("ignored by a custom page"), &[]);
    let (status, _, body) = fetch("erp.test", get("erp.test", "/odoo")).await;
    assert_eq!(
        (status, body.as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "<h1>ACME ERP: upgrade in progress</h1>"
        )
    );
    let (status, _, body) = fetch("down.test", get("down.test", "/")).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::BAD_GATEWAY, "<h1>ACME ERP is restarting</h1>")
    );
    let (_, _, body) = fetch("down.test", post("down.test", "/web/dataset/call_kw", "{}")).await;
    assert!(body.contains("jsonrpc"), "JSON errors stay JSON");

    // The dashboard's switch: only a same-origin JSON request with X-Janus.
    let ask = |on: bool, xjanus: bool, origin: &str| {
        let mut r = Request::post("/api/maintenance")
            .header("host", "localhost:8099")
            .header("content-type", "application/json")
            .header("origin", origin);
        if xjanus {
            r = r.header("x-janus", "1");
        }
        r.body(Full::new(Bytes::from(format!(
            "{{\"site\":\"erp.test\",\"on\":{on},\"message\":\"back soon\"}}"
        ))))
        .unwrap()
    };
    assert_eq!(
        plain_send(env.admin, ask(false, false, "http://localhost:8099"))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        plain_send(env.admin, ask(false, true, "http://evil.example"))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert!(
        env.maintenance.active().get("erp.test").is_some(),
        "still on"
    );
    let (_, _, text) = admin_get(env, "/metrics", None).await;
    assert_eq!(
        sample(&text, r#"janus_maintenance{site="erp.test"}"#),
        Some(1.0)
    );
    assert!(sample(&text, r#"janus_refused_total{reason="maintenance"}"#).unwrap() >= 3.0);
    let pages = sample(
        &text,
        r#"janus_maintenance_responses_total{site="erp.test"}"#,
    )
    .unwrap();
    assert!(pages >= 3.0);
    assert_eq!(
        sample(&text, r#"janus_requests_total{site="erp.test",code="503"}"#),
        Some(pages)
    );
    assert_eq!(
        plain_send(env.admin, ask(false, true, "http://localhost:8099"))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        fetch("erp.test", get("erp.test", "/odoo")).await.0,
        StatusCode::OK
    );
    let (_, _, state) = admin_get(env, "/api/state", None).await;
    assert!(state.contains("\"maintenance\":null"));
    assert_eq!(
        plain_send(env.admin, ask(true, true, "http://localhost:8099"))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        env.maintenance
            .active()
            .get("erp.test")
            .unwrap()
            .message
            .as_deref(),
        Some("back soon")
    );
    // Survives a restart: the file says so.
    let fresh = crate::maintenance::Maintenance::default();
    fresh.set_dir(&env.dir.0.join("state"));
    assert!(fresh.active().get("erp.test").is_some());
}

impl Env {
    /// The certificate (DER) Janus presents for `sni`.
    async fn served_cert(&self, sni: &str) -> Vec<u8> {
        let tls = self.tls(sni, b"http/1.1").await.unwrap();
        tls.get_ref().1.peer_certificates().unwrap()[0].to_vec()
    }

    async fn metric(&self, series: &str) -> f64 {
        let (_, _, text) = admin_get(self, "/metrics", None).await;
        sample(&text, series).unwrap_or_else(|| panic!("{series} missing"))
    }
}

#[tokio::test]
async fn renewed_certificate_files_are_picked_up() {
    let mut env = start().await;
    let mut watcher = crate::watch::Watcher::new(env.reloader.clone());
    let first = env.served_cert("other.test").await;
    watcher.check().await;
    assert_eq!(
        env.served_cert("other.test").await,
        first,
        "nothing changed"
    );

    // Renewed by another tool. Acted on once two checks agree the files stopped changing.
    let renewed = replace_cert(&mut env, "other", &["other.test"]);
    let open = env.h1("other.test").await; // a connection from before
    watcher.check().await;
    assert_eq!(
        env.served_cert("other.test").await,
        first,
        "not settled yet"
    );
    watcher.check().await;
    assert_eq!(env.served_cert("other.test").await, renewed);
    // The shared certificate is untouched.
    assert!(env.served_cert("erp.test").await != renewed);
    drop(open);
    assert_eq!(
        env.metric("janus_certificate_reloads_total{result=\"ok\"}")
            .await,
        1.0
    );

    // Half-replaced (new certificate, old key): refused, the running one stays.
    let key = std::fs::read(env.dir.0.join("other.key")).unwrap();
    let mismatched = replace_cert(&mut env, "other", &["other.test"]);
    std::fs::write(env.dir.0.join("other.key"), &key).unwrap();
    watcher.check().await;
    watcher.check().await;
    assert_eq!(env.served_cert("other.test").await, renewed);
    assert_eq!(
        env.metric("janus_certificate_reloads_total{result=\"failed\"}")
            .await,
        1.0
    );
    watcher.check().await;
    assert_eq!(
        env.metric("janus_certificate_reloads_total{result=\"failed\"}")
            .await,
        1.0,
        "a failure isn't retried until the files change again"
    );
    assert_ne!(mismatched, renewed);

    // A certificate that leaves out a name the current one covers: kept out.
    let _ = replace_cert(&mut env, "other", &["wrong.test"]);
    watcher.check().await;
    watcher.check().await;
    assert_eq!(env.served_cert("other.test").await, renewed);
    assert_eq!(
        env.metric("janus_certificate_reloads_total{result=\"failed\"}")
            .await,
        2.0
    );

    // Fixed: picked up.
    let fixed = replace_cert(&mut env, "other", &["other.test"]);
    watcher.check().await;
    watcher.check().await;
    assert_eq!(env.served_cert("other.test").await, fixed);

    // A SIGHUP-style reload swaps the runtime; renewals after it still land.
    env.reloader
        .apply(Config::from_toml(&env.toml, &CliOverrides::default()).unwrap())
        .await
        .unwrap();
    watcher.check().await;
    let again = replace_cert(&mut env, "shared", &["erp.test", "down.test"]);
    watcher.check().await;
    watcher.check().await;
    assert_eq!(env.served_cert("erp.test").await, again);
    assert_eq!(env.served_cert("down.test").await, again);
}

#[tokio::test]
async fn a_changed_config_file_is_reloaded() {
    let mut env = start().await;
    let file = env.dir.0.join("janus.toml");
    std::fs::write(&file, &env.toml).unwrap();
    env.reloader.cli.config = Some(file.clone());
    env.reloader.reload().await.unwrap();
    let mut watcher = crate::watch::Watcher::new(env.reloader.clone());
    assert!(env.tls("new.test", b"h2").await.is_err());

    // down.test → new.test, with its certificate.
    let _ = replace_cert(&mut env, "shared", &["erp.test", "new.test"]);
    std::fs::write(&file, env.toml.replace("\"down.test\"", "\"new.test\"")).unwrap();
    watcher.check().await;
    watcher.check().await;
    let (status, ..) = read(
        env.h1("new.test")
            .await
            .send_request(get("new.test", "/"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_GATEWAY,
        "served (by a closed Odoo port)"
    );
    assert!(env.tls("down.test", b"h2").await.is_err());
    assert_eq!(
        env.metric("janus_reloads_total{result=\"ok\"}").await,
        1.0,
        "the watcher's reload is counted"
    );

    // A broken edit: logged, the running config stays, and it isn't retried every check.
    std::fs::write(&file, "[[site]\n").unwrap();
    watcher.check().await;
    watcher.check().await;
    watcher.check().await;
    assert_eq!(
        env.metric("janus_reloads_total{result=\"failed\"}").await,
        1.0
    );
    assert!(env.tls("new.test", b"h2").await.is_ok());
}

/// The `served #n` counter of a fake-Odoo static answer.
fn served_n(body: &str) -> usize {
    body.strip_prefix("/* served #")
        .and_then(|r| r.split(' ').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("not a static answer: {}", &body[..body.len().min(80)]))
}

#[tokio::test]
async fn concurrent_misses_reach_odoo_once() {
    let env = start().await;
    let send = |path: &'static str| {
        let env = &env;
        async move {
            let mut c = env.h2("erp.test").await;
            let resp = c.send_request(get("erp.test", path)).await.unwrap();
            let (status, _, body) = read(resp).await;
            assert_eq!(status, StatusCode::OK);
            served_n(&body)
        }
    };

    // Eight at once: one goes to Odoo, seven wait for its answer.
    let path = "/web/assets/slow-1/web.assets_web.min.css";
    let all = futures_util::future::join_all((0..8).map(|_| send(path))).await;
    assert_eq!(all, vec![1; 8], "Odoo was asked more than once");
    let log = env.access_log(8).await;
    let kinds: Vec<_> = log.iter().map(|l| l["cache"].as_str().unwrap()).collect();
    assert_eq!(
        kinds.iter().filter(|k| **k == "miss").count(),
        1,
        "{kinds:?}"
    );
    assert_eq!(
        kinds.iter().filter(|k| **k == "coalesced").count(),
        7,
        "{kinds:?}"
    );
    let (_, _, text) = admin_get(&env, "/metrics", None).await;
    assert_eq!(
        sample(
            &text,
            "janus_cache_requests_total{site=\"erp.test\",result=\"coalesced\"}"
        ),
        Some(7.0)
    );

    // Not cacheable: the waiting ones go to Odoo themselves once they know (side by side,
    // not one after another: 4 × 300 ms would take 1.2 s).
    let started = std::time::Instant::now();
    let mut all =
        futures_util::future::join_all((0..4).map(|_| send("/web/static/slow-nocache.css"))).await;
    all.sort_unstable();
    assert_eq!(all, vec![1, 2, 3, 4]);
    assert!(
        started.elapsed() < std::time::Duration::from_millis(1000),
        "{:?}",
        started.elapsed()
    );
    // Now known not to be storable: no waiting for each other at all (one Odoo round).
    let started = std::time::Instant::now();
    let mut all =
        futures_util::future::join_all((0..4).map(|_| send("/web/static/slow-nocache.css"))).await;
    all.sort_unstable();
    assert_eq!(all, vec![5, 6, 7, 8]);
    assert!(
        started.elapsed() < std::time::Duration::from_millis(550),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_cancelled_leader_hands_over_to_a_waiting_request() {
    let env = start().await;
    let path = "/web/assets/slow-2/web.assets_web.min.css";
    // The first request leads, then its client gives up (RST_STREAM) while Odoo is busy.
    let mut first = env.h2("erp.test").await;
    let leader = tokio::spawn(async move { first.send_request(get("erp.test", path)).await });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let followers = futures_util::future::join_all((0..3).map(|_| async {
        let mut c = env.h2("erp.test").await;
        read(c.send_request(get("erp.test", path)).await.unwrap()).await
    }));
    let cancel = async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        leader.abort();
    };
    let (results, ()) = tokio::join!(followers, cancel);
    let served: Vec<_> = results
        .iter()
        .map(|(status, _, body)| {
            assert_eq!(*status, StatusCode::OK);
            served_n(body)
        })
        .collect();
    // The leader's own fetch was #1; one follower took over (#2) and the others waited for it.
    assert_eq!(served, vec![2, 2, 2]);
}

#[tokio::test]
async fn many_different_404s_block_the_address() {
    let env = start().await;
    let mut c = env.h2("erp.test").await;
    // Broken links reloaded: Odoo's 404s pass through, nothing is blocked.
    for _ in 0..20 {
        for link in 0..10 {
            let (status, ..) = read(
                c.send_request(get("erp.test", &format!("/nf/img{link}.png")))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }
    }
    // A word list: blocked after about 100 different misses, everywhere on the site.
    let mut first_403 = None;
    for i in 0..200 {
        let (status, h, _) = read(
            c.send_request(get("erp.test", &format!("/nf/backup{i}.zip")))
                .await
                .unwrap(),
        )
        .await;
        if status == StatusCode::FORBIDDEN {
            assert!(h.contains_key("retry-after"));
            first_403 = Some(i);
            break;
        }
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let i = first_403.expect("blocked");
    assert!((70..=120).contains(&i), "blocked after {i}");
    let (status, ..) = read(c.send_request(get("erp.test", "/web")).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, _, text) = admin_get(&env, "/metrics", None).await;
    assert!(sample(&text, "janus_refused_total{reason=\"scanner_blocked\"}").unwrap() >= 2.0);
}

/// A CA (written to `<dir>/<name>-ca.pem`) and a client certificate it issued.
fn client_ca(
    env: &Env,
    name: &str,
) -> (
    Vec<CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
        KeyPair,
    };
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    std::fs::write(env.dir.0.join(format!("{name}-ca.pem")), ca.pem()).unwrap();
    let mut leaf = CertificateParams::new(Vec::<String>::new()).unwrap();
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let key = KeyPair::generate().unwrap();
    let cert = leaf.signed_by(&key, &ca).unwrap();
    (
        vec![CertificateDer::from(cert.der().to_vec())],
        rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
    )
}

impl Env {
    /// A TLS connection presenting a client certificate (or none).
    async fn tls_as(
        &self,
        sni: &str,
        alpn: &[u8],
        client: Option<(
            Vec<CertificateDer<'static>>,
            rustls::pki_types::PrivateKeyDer<'static>,
        )>,
    ) -> std::io::Result<TlsStream<TcpStream>> {
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(self.roots.clone());
        let mut cfg = match client {
            Some((chain, key)) => builder.with_client_auth_cert(chain, key).unwrap(),
            None => builder.with_no_client_auth(),
        };
        cfg.alpn_protocols = vec![alpn.to_vec()];
        let tcp = TcpStream::connect(self.janus).await?;
        let mut tls = TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from(sni.to_owned()).unwrap(), tcp)
            .await?;
        // TLS 1.3: the server judges the client certificate after the client's Finished, so
        // a refusal shows on the first read.
        tls.write_all(b"").await?;
        Ok(tls)
    }

    async fn h2_as(
        &self,
        sni: &str,
        client: Option<(
            Vec<CertificateDer<'static>>,
            rustls::pki_types::PrivateKeyDer<'static>,
        )>,
    ) -> Option<hyper::client::conn::http2::SendRequest<Full<Bytes>>> {
        let tls = self.tls_as(sni, b"h2", client).await.ok()?;
        let (send, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .ok()?;
        tokio::spawn(conn);
        Some(send)
    }
}

/// Status of a GET for `host` over `send`; `None` when the connection was refused (its TLS
/// handshake failed, which with TLS 1.3 shows on first use).
async fn status_via(
    send: Option<hyper::client::conn::http2::SendRequest<Full<Bytes>>>,
    host: &str,
) -> Option<StatusCode> {
    let mut send = send?;
    let resp = send.send_request(get(host, "/web")).await.ok()?;
    Some(read(resp).await.0)
}

#[tokio::test]
async fn origin_pulls_require_the_sites_client_certificate() {
    let mut env = start().await;
    let ours = client_ca(&env, "ours");
    let theirs = client_ca(&env, "theirs");
    // pull.test needs our client certificate; open.test shares its server certificate and
    // doesn't.
    let _ = replace_cert(&mut env, "pull", &["pull.test", "open.test"]);
    let d = env.dir.0.display().to_string();
    let odoo = env
        .toml
        .split("odoo = \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    let toml = format!(
        "{}\n[[site]]\ndomain = \"pull.test\"\nodoo = \"{odoo}\"\ncert = \"{d}/pull.pem\"\n\
         key = \"{d}/pull.key\"\ncloudflare_origin_pulls = \"{d}/ours-ca.pem\"\n\n\
         [[site]]\ndomain = \"open.test\"\nodoo = \"{odoo}\"\ncert = \"{d}/pull.pem\"\n\
         key = \"{d}/pull.key\"\n",
        env.toml
    );
    env.reloader
        .apply(Config::from_toml(&toml, &CliOverrides::default()).unwrap())
        .await
        .unwrap();

    let ok = Some(StatusCode::OK);
    // Our certificate: served. None, or another CA's: refused at the handshake.
    assert_eq!(
        status_via(
            env.h2_as("pull.test", Some((ours.0.clone(), ours.1.clone_key())))
                .await,
            "pull.test"
        )
        .await,
        ok
    );
    assert_eq!(
        status_via(env.h2_as("pull.test", None).await, "pull.test").await,
        None
    );
    assert_eq!(
        status_via(env.h2_as("pull.test", Some(theirs)).await, "pull.test").await,
        None
    );
    // Other sites aren't affected (no client certificate needed or asked for).
    assert_eq!(
        status_via(env.h2_as("open.test", None).await, "open.test").await,
        ok
    );
    assert_eq!(
        status_via(env.h2_as("erp.test", None).await, "erp.test").await,
        ok
    );
    // A connection opened for open.test (same server certificate, no client certificate)
    // can't be reused for pull.test: 421, so the client connects again for it.
    assert_eq!(
        status_via(env.h2_as("open.test", None).await, "pull.test").await,
        Some(StatusCode::MISDIRECTED_REQUEST)
    );
    // The other way round is fine: open.test needs nothing.
    assert_eq!(
        status_via(env.h2_as("pull.test", Some(ours)).await, "open.test").await,
        ok
    );

    // A missing CA file fails the reload; the running config stays.
    let broken = toml.replace("ours-ca.pem", "missing-ca.pem");
    let err = env
        .reloader
        .apply(Config::from_toml(&broken, &CliOverrides::default()).unwrap())
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("missing-ca.pem"), "{err:#}");
}

#[test]
fn origin_pulls_setting_and_bundled_cloudflare_ca() {
    use crate::config::OriginPulls;
    let cli = CliOverrides::default();
    let site = |v: &str| {
        let c = Config::from_toml(
            &format!("[[site]]\ndomain = \"a.test\"\ncloudflare_origin_pulls = {v}\n"),
            &cli,
        )
        .unwrap();
        c.sites[0].cloudflare_origin_pulls.clone()
    };
    assert_eq!(site("false"), OriginPulls::Off);
    assert_eq!(site("true"), OriginPulls::Cloudflare);
    assert_eq!(
        site("\"/etc/janus/ca.pem\""),
        OriginPulls::Ca("/etc/janus/ca.pem".into())
    );
    // The bundled CA loads, and a site using it gets its own TLS settings.
    let c = Config::from_toml(
        "[[site]]\ndomain = \"a.test\"\ncloudflare_origin_pulls = true\n",
        &cli,
    )
    .unwrap();
    let rt = Runtime::build(c, None).unwrap();
    assert_eq!(
        rt.tls.choose(Some("a.test")).1.as_deref(),
        Some("cloudflare")
    );
    assert_eq!(rt.tls.choose(Some("b.test")).1, None);
    assert_eq!(rt.tls.choose(None).1, None);
}

#[tokio::test]
async fn odoos_version_is_asked_and_shown() {
    let env = start().await;
    let rt = env.reloader.shared.load();
    crate::odoo::start_probes(&rt.sites.sites, env.reloader.shutdown.clone()).await;
    let site = |name: &str| {
        rt.sites
            .sites
            .iter()
            .find(|s| &*s.name == name)
            .unwrap()
            .clone()
    };
    let erp = site("erp.test");
    for _ in 0..100 {
        if erp.odoo_version().is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(erp.odoo_version().as_deref(), Some("19.0"));
    // Odoo down: unknown, and no metric for it.
    assert_eq!(site("down.test").odoo_version(), None);
    let (_, _, metrics) = admin_get(&env, "/metrics", None).await;
    assert!(
        metrics.contains("janus_odoo_version_info{site=\"erp.test\",version=\"19.0\"} 1"),
        "{metrics}"
    );
    assert!(!metrics.contains("janus_odoo_version_info{site=\"down.test\""));
    let (_, _, state) = admin_get(&env, "/api/state", None).await;
    let state: serde_json::Value = serde_json::from_str(&state).unwrap();
    let shown = |name: &str| {
        state["sites"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == name)
            .unwrap()["odoo_version"]
            .clone()
    };
    assert_eq!(shown("erp.test"), "19.0");
    assert!(shown("down.test").is_null());
    // A reload makes new sites: they show the known version straight away.
    env.reloader
        .apply(Config::from_toml(&env.toml, &CliOverrides::default()).unwrap())
        .await
        .unwrap();
    let rt2 = env.reloader.shared.load();
    let erp2 = rt2
        .sites
        .sites
        .iter()
        .find(|s| &*s.name == "erp.test")
        .unwrap();
    assert!(!Arc::ptr_eq(erp2, &erp));
    assert_eq!(erp2.odoo_version().as_deref(), Some("19.0"));
    env.reloader.shutdown.cancel();
}
