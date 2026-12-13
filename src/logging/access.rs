//! Access log: one line per request, written when the response body has been sent (or the
//! client went away), so bytes and duration are real.
//!
//! Lines are formatted and written by a dedicated thread, so a slow destination (a full pipe
//! to journald, a slow disk) never blocks requests: when the queue is full, lines are dropped
//! and counted, and the writer reports the count.
//!
//! Never logged: request or response bodies, cookies, `Authorization`, session ids. Values of
//! secret-bearing query parameters (portal `access_token`, reset/signup `token`, …) are
//! replaced with `[redacted]`.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, IsTerminal, Write};
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use bytes::Bytes;
use http::{Request, Response, header};
use http_body_util::BodyExt;
use hyper::body::{Body as _, Frame, SizeHint};
use tracing::warn;

use crate::body::{Body, BoxError};
use crate::config::{AccessDest, AccessFormat, LogConfig};
use crate::tls::Negotiated;

/// Queue between request tasks and the writer thread.
const QUEUE: usize = 16_384;

/// Query parameters whose values are secrets in Odoo URLs.
const SECRET_PARAMS: &[&str] = &[
    "access_token", // portal documents, attachments, /web/content
    "token",        // password reset, signup, mail links
    "password",
    "passwd",
    "session_id",
    "api_key",
];

// ---------------------------------------------------------------------------
// Entries
// ---------------------------------------------------------------------------

/// One request. Filled in as the request goes through Janus; written once the body is done.
#[derive(Debug, Clone, Default)]
pub struct Entry {
    /// When the request arrived (unix ms).
    pub time_ms: i64,
    pub client: Option<IpAddr>,
    /// Site name (first domain), once the host matched one.
    pub site: Option<Arc<str>>,
    pub host: Option<String>,
    pub method: String,
    /// Path and query, secrets redacted.
    pub uri: String,
    pub proto: &'static str,
    pub status: u16,
    pub bytes: u64,
    pub duration_ms: u64,
    /// Time until Odoo's response headers, when the request reached Odoo.
    pub upstream_ms: Option<u64>,
    pub tls: Option<Negotiated>,
    pub referer: Option<String>,
    pub user_agent: Option<String>,
    /// False when the client went away before the whole body was sent.
    pub complete: bool,
    /// `"hit"`, `"coalesced"` (answered from a concurrent request's fetch) or `"miss"` for
    /// requests the static/asset cache handled.
    pub cache: Option<&'static str>,
    /// The body came from the Odoo filestore (`X-Accel-Redirect`), not from Odoo.
    pub filestore: bool,
    /// Through Cloudflare: its request id (`CF-Ray`) and the visitor's country.
    pub cf_ray: Option<String>,
    pub country: Option<String>,
    /// The site's counters, recorded when the response is done (even with the log off).
    pub metrics: Option<std::sync::Arc<crate::metrics::SiteMetrics>>,
}

impl Entry {
    pub fn for_request<B>(req: &Request<B>, client: IpAddr, tls: Option<Negotiated>) -> Self {
        let header = |name| {
            req.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(|s| truncate(s, 512).to_owned())
        };
        let host = req
            .uri()
            .authority()
            .map(|a| a.as_str().to_owned())
            .or_else(|| header(header::HOST));
        let pq = req.uri().path_and_query().map_or("/", |pq| pq.as_str());
        Self {
            time_ms: now_ms(),
            client: Some(client.to_canonical()),
            host,
            method: req.method().as_str().to_owned(),
            uri: truncate(&redact_query(pq), 4096).to_owned(),
            proto: match req.version() {
                http::Version::HTTP_2 => "HTTP/2",
                http::Version::HTTP_10 => "HTTP/1.0",
                http::Version::HTTP_3 => "HTTP/3",
                _ => "HTTP/1.1",
            },
            tls,
            referer: header(header::REFERER).map(|r| redact_query(&r).into_owned()),
            user_agent: header(header::USER_AGENT),
            ..Self::default()
        }
    }
}

fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Replaces the values of secret query parameters (anywhere in the URL's query).
fn redact_query(uri: &str) -> Cow<'_, str> {
    let Some((path, query)) = uri.split_once('?') else {
        return Cow::Borrowed(uri);
    };
    let is_secret = |name: &str| {
        let name = name.to_ascii_lowercase();
        SECRET_PARAMS
            .iter()
            .any(|s| name == *s || name.ends_with(&format!("_{s}")))
    };
    if !query
        .split('&')
        .any(|kv| kv.split_once('=').is_some_and(|(k, _)| is_secret(k)))
    {
        return Cow::Borrowed(uri);
    }
    let redacted: Vec<String> = query
        .split('&')
        .map(|kv| match kv.split_once('=') {
            Some((k, _)) if is_secret(k) => format!("{k}=[redacted]"),
            _ => kv.to_owned(),
        })
        .collect();
    Cow::Owned(format!("{path}?{}", redacted.join("&")))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

// ---------------------------------------------------------------------------
// Formats
// ---------------------------------------------------------------------------

/// UTC civil time from unix seconds (Howard Hinnant's algorithm).
fn civil(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (
        y,
        m,
        d,
        (sod / 3600) as u32,
        (sod % 3600 / 60) as u32,
        (sod % 60) as u32,
    )
}

/// `2026-12-13T08:15:02.123Z`
fn rfc3339(ms: i64) -> String {
    let (y, mo, d, h, mi, s) = civil(ms.div_euclid(1000));
    format!(
        "{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{:03}Z",
        ms.rem_euclid(1000)
    )
}

/// `13/Dec/2026:08:15:02 +0000` (nginx `$time_local`, in UTC)
fn clf_time(ms: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, mo, d, h, mi, s) = civil(ms.div_euclid(1000));
    format!(
        "{d:02}/{}/{y:04}:{h:02}:{mi:02}:{s:02} +0000",
        MONTHS[mo as usize - 1]
    )
}

/// Escapes `"` and `\` and control characters for the quoted fields of the combined format.
fn clf_quote(s: &str) -> Cow<'_, str> {
    if !s
        .bytes()
        .any(|b| b == b'"' || b == b'\\' || b < 0x20 || b == 0x7f)
    {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(out, "\\x{:02X}", c as u32);
            }
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

fn format_line(e: &Entry, format: ResolvedFormat) -> String {
    let client = e.client.map_or_else(|| "-".to_owned(), |ip| ip.to_string());
    match format {
        ResolvedFormat::Json => {
            let mut v = serde_json::json!({
                "time": rfc3339(e.time_ms),
                "client": client,
                "site": e.site.as_deref(),
                "host": e.host,
                "method": e.method,
                "uri": e.uri,
                "proto": e.proto,
                "status": e.status,
                "bytes": e.bytes,
                "duration_ms": e.duration_ms,
                "upstream_ms": e.upstream_ms,
                "referer": e.referer,
                "user_agent": e.user_agent,
                "complete": e.complete,
                "cache": e.cache,
            });
            if e.filestore {
                v["filestore"] = true.into();
            }
            if let Some(r) = &e.cf_ray {
                v["cf_ray"] = r.as_str().into();
            }
            if let Some(c) = &e.country {
                v["country"] = c.as_str().into();
            }
            if let Some(tls) = e.tls {
                v["tls"] = tls.version.into();
                v["pqc"] = tls.pqc().into();
            }
            v.to_string()
        }
        ResolvedFormat::Combined => format!(
            "{client} - - [{}] \"{} {} {}\" {} {} \"{}\" \"{}\"",
            clf_time(e.time_ms),
            clf_quote(&e.method),
            clf_quote(&e.uri),
            e.proto,
            e.status,
            e.bytes,
            clf_quote(e.referer.as_deref().unwrap_or("-")),
            clf_quote(e.user_agent.as_deref().unwrap_or("-")),
        ),
        ResolvedFormat::Text => {
            let mut s = format!(
                "{} {client} {} \"{} {} {}\" {} {}B {}ms",
                &rfc3339(e.time_ms)[11..23],
                e.site.as_deref().or(e.host.as_deref()).unwrap_or("-"),
                e.method,
                clf_quote(&e.uri),
                e.proto,
                e.status,
                e.bytes,
                e.duration_ms,
            );
            if let Some(up) = e.upstream_ms {
                let _ = write!(s, " (odoo {up}ms)");
            }
            if let Some(tls) = e.tls {
                let _ = write!(s, " {}{}", tls.version, if tls.pqc() { "+PQC" } else { "" });
            }
            if let Some(c) = e.cache {
                let _ = write!(s, " cache={c}");
            }
            if e.filestore {
                s.push_str(" filestore");
            }
            if let Some(r) = &e.cf_ray {
                let _ = write!(s, " cf-ray={r}");
            }
            if let Some(c) = &e.country {
                let _ = write!(s, " country={c}");
            }
            if !e.complete {
                s.push_str(" [aborted]");
            }
            s
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedFormat {
    Json,
    Text,
    Combined,
}

// ---------------------------------------------------------------------------
// The log and its writer thread
// ---------------------------------------------------------------------------

enum Msg {
    Entry(Box<Entry>),
    Shutdown,
}

enum Output {
    Stdout(BufWriter<io::Stdout>),
    Syslog(super::syslog::Syslog),
    File {
        path: PathBuf,
        w: BufWriter<File>,
    },
    #[cfg(test)]
    Memory(Arc<Mutex<Vec<String>>>),
}

impl Output {
    fn write_line(&mut self, line: &str) -> io::Result<()> {
        match self {
            Output::Stdout(w) => writeln!(w, "{line}"),
            Output::Syslog(s) => s.send(super::syslog::Severity::Info, line),
            Output::File { w, .. } => writeln!(w, "{line}"),
            #[cfg(test)]
            Output::Memory(v) => {
                v.lock().expect("not poisoned").push(line.to_owned());
                Ok(())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Output::Stdout(w) => w.flush(),
            Output::Syslog(_) => Ok(()),
            Output::File { w, .. } => w.flush(),
            #[cfg(test)]
            Output::Memory(_) => Ok(()),
        }
    }

    /// Reopens a log file (after logrotate / newsyslog moved it away).
    fn reopen(&mut self) -> io::Result<()> {
        if let Output::File { path, w } = self {
            w.flush()?;
            *w = BufWriter::new(open_log_file(path)?);
        }
        Ok(())
    }
}

fn open_log_file(path: &PathBuf) -> io::Result<File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .open(path)
}

/// The access log. Cheap to share; `Off` costs nothing per request.
pub struct AccessLog {
    inner: Option<Inner>,
}

struct Inner {
    tx: SyncSender<Msg>,
    dropped: Arc<AtomicU64>,
    /// Never reset (`dropped` is, each time the writer warns).
    dropped_total: AtomicU64,
    reopen: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl AccessLog {
    pub fn start(cfg: &LogConfig) -> Result<Self> {
        let (output, format) = match &cfg.access {
            AccessDest::Off => return Ok(Self { inner: None }),
            AccessDest::Stdout => {
                let fmt = resolve(cfg.access_format, io::stdout().is_terminal());
                (Output::Stdout(BufWriter::new(io::stdout())), fmt)
            }
            AccessDest::Syslog => (
                Output::Syslog(
                    super::syslog::Syslog::connect(cfg, super::syslog::ACCESS_WAIT)
                        .context("[log] access = \"syslog\"")?,
                ),
                resolve(cfg.access_format, false),
            ),
            AccessDest::File(path) => {
                let f = open_log_file(path)
                    .with_context(|| format!("opening access log {}", path.display()))?;
                let w = BufWriter::new(f);
                (
                    Output::File {
                        path: path.clone(),
                        w,
                    },
                    resolve(cfg.access_format, false),
                )
            }
        };
        Ok(Self::spawn(output, format))
    }

    #[cfg(test)]
    pub fn memory(format: AccessFormat) -> (Self, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        (
            Self::spawn(Output::Memory(lines.clone()), resolve(format, false)),
            lines,
        )
    }

    fn spawn(output: Output, format: ResolvedFormat) -> Self {
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let dropped = Arc::new(AtomicU64::new(0));
        let reopen = Arc::new(AtomicBool::new(false));
        let (d, r) = (dropped.clone(), reopen.clone());
        let thread = std::thread::Builder::new()
            .name("janus-access-log".into())
            .spawn(move || writer(rx, output, format, &d, &r))
            .expect("spawning the access log thread");
        Self {
            inner: Some(Inner {
                tx,
                dropped,
                dropped_total: AtomicU64::new(0),
                reopen,
                thread: Mutex::new(Some(thread)),
            }),
        }
    }

    pub fn enabled(&self) -> bool {
        self.inner.is_some()
    }

    fn submit(&self, entry: Entry) {
        let Some(inner) = &self.inner else { return };
        match inner.tx.try_send(Msg::Entry(Box::new(entry))) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                inner.dropped.fetch_add(1, Ordering::Relaxed);
                inner.dropped_total.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    /// Lines dropped since startup (queue full).
    pub fn dropped_total(&self) -> u64 {
        self.inner
            .as_ref()
            .map_or(0, |i| i.dropped_total.load(Ordering::Relaxed))
    }

    /// Asks the writer to reopen its file (SIGUSR1).
    pub fn reopen(&self) {
        if let Some(inner) = &self.inner {
            inner.reopen.store(true, Ordering::Relaxed);
        }
    }

    /// Writes out what's queued and stops the writer. Call once, at exit.
    pub fn close(&self) {
        let Some(inner) = &self.inner else { return };
        let _ = inner.tx.send(Msg::Shutdown);
        if let Some(t) = inner.thread.lock().expect("not poisoned").take() {
            let _ = t.join();
        }
    }

    /// Wraps a response so its line is written when the body is done.
    pub fn wrap(
        self: &Arc<Self>,
        resp: Response<Body>,
        mut entry: Entry,
        started: Instant,
    ) -> Response<Body> {
        if !self.enabled() && entry.metrics.is_none() {
            return resp;
        }
        entry.status = resp.status().as_u16();
        let (parts, body) = resp.into_parts();
        let logged = LoggedBody {
            inner: body,
            entry: Some(entry),
            bytes: 0,
            complete: false,
            started,
            log: self.clone(),
        };
        Response::from_parts(parts, logged.boxed())
    }
}

fn resolve(format: AccessFormat, tty: bool) -> ResolvedFormat {
    match format {
        AccessFormat::Auto if tty => ResolvedFormat::Text,
        AccessFormat::Auto | AccessFormat::Json => ResolvedFormat::Json,
        AccessFormat::Text => ResolvedFormat::Text,
        AccessFormat::Combined => ResolvedFormat::Combined,
    }
}

/// Whether writing works, so a failure is reported once (when it starts) and again when it
/// ends, not for every line.
#[derive(Default)]
struct Health {
    failing: bool,
    /// Lines lost since writing started failing.
    lost: u64,
}

enum Notice {
    Failing(io::Error),
    Recovered { lost: u64 },
}

impl Health {
    /// After a burst: `written` lines reached their destination; `error` is the first error.
    fn burst(&mut self, written: u64, error: Option<io::Error>) -> Option<Notice> {
        match error {
            Some(e) if !self.failing => {
                self.failing = true;
                Some(Notice::Failing(e))
            }
            Some(_) => None,
            None if self.failing && written > 0 => {
                self.failing = false;
                Some(Notice::Recovered {
                    lost: std::mem::take(&mut self.lost),
                })
            }
            None => {
                if !self.failing {
                    self.lost = 0;
                }
                None
            }
        }
    }
}

fn writer(
    rx: Receiver<Msg>,
    mut out: Output,
    format: ResolvedFormat,
    dropped: &AtomicU64,
    reopen: &AtomicBool,
) {
    let mut health = Health::default();
    loop {
        let first = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(m) => Some(m),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => Some(Msg::Shutdown),
        };
        // Handle the burst, then flush once.
        let mut next = first;
        let mut stop = false;
        let (mut written, mut error) = (0u64, None);
        while let Some(msg) = next {
            match msg {
                Msg::Entry(e) => {
                    let line = format_line(&e, format);
                    match out.write_line(&line) {
                        Ok(()) => written += 1,
                        Err(e) => {
                            health.lost += 1;
                            error.get_or_insert(e);
                        }
                    }
                }
                Msg::Shutdown => {
                    stop = true;
                    break;
                }
            }
            next = rx.try_recv().ok();
        }
        let lost = dropped.swap(0, Ordering::Relaxed);
        if lost > 0 {
            warn!(lost, "access log queue was full; lines were dropped");
        }
        if reopen.swap(false, Ordering::Relaxed) {
            match out.reopen() {
                Ok(()) => tracing::info!("access log reopened"),
                Err(e) => warn!(error = %e, "reopening the access log failed"),
            }
        }
        if let Err(e) = out.flush() {
            // Buffered lines are lost with the buffer (roughly: those of this burst).
            health.lost += written;
            written = 0;
            error.get_or_insert(e);
        }
        match health.burst(written, error) {
            Some(Notice::Failing(e)) => {
                warn!(error = %e, "access log write failed; lines are lost until it works again")
            }
            Some(Notice::Recovered { lost }) => {
                tracing::info!(lost, "access log is being written again")
            }
            None => {}
        }
        if stop {
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Body wrapper
// ---------------------------------------------------------------------------

/// Counts body bytes; submits the entry when the body ends or is dropped (client gone).
struct LoggedBody {
    inner: Body,
    entry: Option<Entry>,
    bytes: u64,
    complete: bool,
    started: Instant,
    log: Arc<AccessLog>,
}

impl hyper::body::Body for LoggedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let r = Pin::new(&mut self.inner).poll_frame(cx);
        match &r {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(d) = frame.data_ref() {
                    self.bytes += d.len() as u64;
                }
            }
            Poll::Ready(None) => self.complete = true,
            _ => {}
        }
        r
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for LoggedBody {
    fn drop(&mut self) {
        if let Some(mut e) = self.entry.take() {
            e.bytes = self.bytes;
            // hyper may drop an empty body without polling it to the end.
            e.complete = self.complete || self.inner.is_end_stream();
            let elapsed = self.started.elapsed();
            e.duration_ms = elapsed.as_millis() as u64;
            if let Some(m) = e.metrics.take() {
                m.record(&crate::metrics::Done {
                    status: e.status,
                    bytes: e.bytes,
                    duration: elapsed,
                    upstream: e.upstream_ms.map(std::time::Duration::from_millis),
                    cache: e.cache,
                    filestore: e.filestore,
                });
            }
            self.log.submit(e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_time() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(rfc3339(1_797_120_000_123), "2026-12-13T00:00:00.123Z");
        assert_eq!(clf_time(1_797_150_902_000), "13/Dec/2026:08:35:02 +0000");
        assert_eq!(rfc3339(-1000), "1969-12-31T23:59:59.000Z");
    }

    #[test]
    fn secrets_are_redacted() {
        assert_eq!(redact_query("/web/login"), "/web/login");
        assert_eq!(
            redact_query("/web/login?redirect=%2Fodoo"),
            "/web/login?redirect=%2Fodoo"
        );
        assert_eq!(
            redact_query("/my/orders/12?access_token=abc-123&report_type=pdf"),
            "/my/orders/12?access_token=[redacted]&report_type=pdf"
        );
        assert_eq!(
            redact_query("/web/reset_password?db=prod&Token=xyz"),
            "/web/reset_password?db=prod&Token=[redacted]"
        );
        assert_eq!(
            redact_query("/x?signup_token=s"),
            "/x?signup_token=[redacted]"
        );
        assert_eq!(redact_query("/x?tokens=keep"), "/x?tokens=keep");
    }

    fn entry() -> Entry {
        Entry {
            time_ms: 1_797_150_902_123,
            client: Some("203.0.113.9".parse().unwrap()),
            site: Some("erp.example.com".into()),
            host: Some("erp.example.com".into()),
            method: "GET".into(),
            uri: "/web/login?redirect=\"x\"".into(),
            proto: "HTTP/2",
            status: 200,
            bytes: 1234,
            duration_ms: 12,
            upstream_ms: Some(10),
            tls: Some(Negotiated {
                version: "TLSv1.3",
                group: Some(rustls::NamedGroup::X25519MLKEM768),
            }),
            referer: None,
            user_agent: Some("curl/8".into()),
            complete: true,
            cache: None,
            filestore: false,
            cf_ray: None,
            country: None,
            metrics: None,
        }
    }

    #[test]
    fn formats() {
        let e = entry();
        let json: serde_json::Value =
            serde_json::from_str(&format_line(&e, ResolvedFormat::Json)).unwrap();
        assert_eq!(json["time"], "2026-12-13T08:35:02.123Z");
        assert_eq!(json["status"], 200);
        assert_eq!(json["pqc"], true);
        assert_eq!(json["uri"], "/web/login?redirect=\"x\"");
        assert_eq!(json["referer"], serde_json::Value::Null);

        assert_eq!(
            format_line(&e, ResolvedFormat::Combined),
            "203.0.113.9 - - [13/Dec/2026:08:35:02 +0000] \"GET /web/login?redirect=\\\"x\\\" HTTP/2\" 200 1234 \"-\" \"curl/8\""
        );
        let text = format_line(&e, ResolvedFormat::Text);
        assert!(
            text.starts_with("08:35:02.123 203.0.113.9 erp.example.com \"GET"),
            "{text}"
        );
        assert!(
            text.ends_with("200 1234B 12ms (odoo 10ms) TLSv1.3+PQC"),
            "{text}"
        );
    }

    #[test]
    fn writer_thread_writes_and_closes() {
        let (log, lines) = AccessLog::memory(AccessFormat::Combined);
        for _ in 0..3 {
            log.submit(entry());
        }
        log.close();
        assert_eq!(lines.lock().unwrap().len(), 3);
    }

    #[test]
    fn write_failures_are_reported_once_and_recovery_once() {
        let err = || Some(io::Error::other("no buffer space"));
        let mut h = Health::default();
        assert!(h.burst(3, None).is_none());
        assert!(matches!(h.burst(0, err()), Some(Notice::Failing(_))));
        h.lost += 1;
        // Still failing (each line failing, flush fine): nothing more to say.
        for _ in 0..100 {
            h.lost += 1;
            assert!(h.burst(0, err()).is_none());
        }
        // Idle: nothing written, nothing failed: still failing as far as anyone knows.
        assert!(h.burst(0, None).is_none());
        match h.burst(1, None) {
            Some(Notice::Recovered { lost }) => assert_eq!(lost, 101),
            _ => panic!("expected recovery"),
        }
        assert!(h.burst(1, None).is_none());
        assert!(matches!(h.burst(0, err()), Some(Notice::Failing(_))));
    }

    #[test]
    fn access_lines_go_to_syslog() {
        use crate::logging::syslog::{ACCESS_WAIT, Syslog};
        let dir = std::env::temp_dir().join(format!("janus-access-syslog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log");
        let daemon = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        daemon
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let out = Output::Syslog(
            Syslog::connect_to(&path, crate::config::Facility::Local1, ACCESS_WAIT).unwrap(),
        );
        let log = AccessLog::spawn(out, ResolvedFormat::Combined);
        log.submit(entry());
        log.close();
        let mut buf = vec![0; 8192];
        let n = daemon.recv(&mut buf).unwrap();
        let line = String::from_utf8_lossy(&buf[..n]);
        // local1 (17) * 8 + info (6) = 142, then the nginx combined line.
        let prefix = format!("<142>janus[{}]: ", std::process::id());
        assert!(line.starts_with(&prefix), "{line}");
        assert_eq!(
            &line[prefix.len()..],
            format_line(&entry(), ResolvedFormat::Combined)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod body_tests {
    use super::*;

    /// One data frame, then never finishes (a download the client abandons).
    struct Stalls(bool);
    impl hyper::body::Body for Stalls {
        type Data = Bytes;
        type Error = BoxError;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            if self.0 {
                Poll::Pending
            } else {
                self.0 = true;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"12345")))))
            }
        }
    }

    #[tokio::test]
    async fn aborted_download_is_logged_as_incomplete() {
        let (log, lines) = AccessLog::memory(AccessFormat::Json);
        let log = Arc::new(log);
        let resp = log.wrap(
            Response::new(Stalls(false).boxed()),
            Entry::default(),
            Instant::now(),
        );
        let mut body = resp.into_body();
        let first = body.frame().await.unwrap().unwrap();
        assert_eq!(first.into_data().unwrap().len(), 5);
        drop(body); // client went away
        log.close();
        let line: serde_json::Value = serde_json::from_str(&lines.lock().unwrap()[0]).unwrap();
        assert_eq!(line["bytes"], 5);
        assert_eq!(line["complete"], false);
    }
}
