//! Logging to the local syslog daemon (`[log] events = "syslog"`, `access = "syslog"`).
//!
//! Lines go to the local socket (`/dev/log` on Linux, `/var/run/log` on FreeBSD,
//! `/var/run/syslog` on macOS) as `<PRI>janus[PID]: message`: the daemon adds the time and
//! host name (rsyslog, syslog-ng, journald and FreeBSD's syslogd all accept it). Forwarding
//! to another machine is the daemon's job.
//!
//! Sending never holds up a request: events are sent without waiting (a full socket buffer
//! drops the line), and the access log's writer thread waits at most [`ACCESS_WAIT`]. Dropped
//! lines are counted (`janus_syslog_dropped_total`). If the daemon restarts, the next line
//! reconnects.

use std::fmt::Write as _;
use std::io;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

use crate::config::{Facility, LogConfig};

/// Where syslog daemons listen, in the order tried.
const SOCKETS: &[&str] = &["/dev/log", "/var/run/log", "/var/run/syslog"];
/// Longest datagram sent. FreeBSD and macOS refuse local datagrams over 2048 bytes by
/// default (`net.local.dgram.maxdgram`); Linux takes more, and rsyslog's default limit is
/// 8 KiB. Longer lines are cut.
#[cfg(target_os = "linux")]
const MAX_LINE: usize = 8192;
#[cfg(not(target_os = "linux"))]
const MAX_LINE: usize = 2048;
/// How long the access log's writer may wait for a busy daemon before dropping a line.
pub const ACCESS_WAIT: Duration = Duration::from_millis(100);

/// Lines that couldn't be sent (daemon gone or too busy), events and access log together.
static DROPPED: AtomicU64 = AtomicU64::new(0);

pub fn dropped() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

/// Severities (RFC 5424).
#[derive(Debug, Clone, Copy)]
pub enum Severity {
    Error = 3,
    Warning = 4,
    Info = 6,
    Debug = 7,
}

impl From<&Level> for Severity {
    fn from(l: &Level) -> Self {
        match *l {
            Level::ERROR => Self::Error,
            Level::WARN => Self::Warning,
            Level::INFO => Self::Info,
            _ => Self::Debug,
        }
    }
}

/// A connection to the local syslog daemon.
pub struct Syslog {
    path: PathBuf,
    facility: Facility,
    /// How long a send may wait for a busy daemon (`ZERO`: not at all).
    wait: Duration,
    sock: Mutex<Option<UnixDatagram>>,
    pid: u32,
}

impl Syslog {
    /// Connects to the configured socket, else the first of [`SOCKETS`] found. `wait`: how
    /// long a send may wait for a busy daemon (`Duration::ZERO`: not at all).
    pub fn connect(cfg: &LogConfig, wait: Duration) -> io::Result<Self> {
        let facility = cfg.syslog_facility;
        if let Some(path) = &cfg.syslog_socket {
            return Self::connect_to(path, facility, wait);
        }
        let found = SOCKETS.iter().map(Path::new).find(|p| p.exists());
        let Some(path) = found else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "no syslog socket ({}); is a syslog daemon (rsyslog, syslog-ng, journald, \
                     syslogd) running?",
                    SOCKETS.join(", ")
                ),
            ));
        };
        Self::connect_to(path, facility, wait)
    }

    pub fn connect_to(path: &Path, facility: Facility, wait: Duration) -> io::Result<Self> {
        let s = Self {
            path: path.to_owned(),
            facility,
            wait,
            sock: Mutex::new(None),
            pid: std::process::id(),
        };
        let sock = s.open().map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "can't reach the syslog daemon at {}: {e} (is it running? if it listens \
                     elsewhere, set log.syslog_socket)",
                    path.display()
                ),
            )
        })?;
        *s.sock.lock().expect("not poisoned") = Some(sock);
        Ok(s)
    }

    fn open(&self) -> io::Result<UnixDatagram> {
        let sock = UnixDatagram::unbound()?;
        sock.connect(&self.path)?;
        if self.wait.is_zero() {
            sock.set_nonblocking(true)?;
        } else {
            sock.set_write_timeout(Some(self.wait))?;
        }
        Ok(sock)
    }

    /// The datagram for one line: `<PRI>janus[PID]: line`, on one line, at most
    /// [`MAX_LINE`] bytes.
    fn datagram(&self, severity: Severity, line: &str) -> String {
        let mut out = format!(
            "<{}>janus[{}]: ",
            self.facility.code() * 8 + severity as u8,
            self.pid
        );
        for c in line.chars() {
            let c = if c.is_control() { ' ' } else { c };
            if out.len() + c.len_utf8() > MAX_LINE {
                break;
            }
            out.push(c);
        }
        out
    }

    /// Sends a line; on failure it's dropped (and counted). An error is returned only for
    /// the caller to report, once.
    pub fn send(&self, severity: Severity, line: &str) -> io::Result<()> {
        let msg = self.datagram(severity, line);
        let mut guard = self.sock.lock().expect("not poisoned");
        let deadline = std::time::Instant::now() + self.wait;
        let first = loop {
            let r = match guard.as_ref() {
                Some(s) => s.send(msg.as_bytes()).map(drop),
                None => Err(io::ErrorKind::NotConnected.into()),
            };
            // A full socket on FreeBSD and macOS: ENOBUFS at once rather than blocking (Linux
            // blocks up to the write timeout). Retry until the wait is up.
            match r {
                Err(e) if is_full(&e) && std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                r => break r,
            }
        };
        let result = match first {
            Ok(()) => Ok(()),
            Err(e) if is_full(&e) => Err(e),
            // The daemon restarted (its socket is new): connect again, once.
            Err(_) => self.open().and_then(|s| {
                let r = s.send(msg.as_bytes()).map(drop);
                *guard = Some(s);
                r
            }),
        };
        if result.is_err() {
            DROPPED.fetch_add(1, Ordering::Relaxed);
        }
        result
    }
}

/// For `janus check`: what's wrong if no syslog socket is where Janus will look.
pub fn missing_socket(cfg: &LogConfig) -> Option<String> {
    Syslog::connect(cfg, Duration::ZERO)
        .err()
        .map(|e| e.to_string())
}

/// The daemon is busy (its socket buffer is full), as opposed to gone.
fn is_full(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    ) || e.raw_os_error() == Some(nix::libc::ENOBUFS)
}

/// Where events go once `[log] events = "syslog"` is applied (startup, after the config).
static EVENTS: OnceLock<Syslog> = OnceLock::new();

/// Sends the event log to syslog from now on (instead of stderr).
pub fn send_events(s: Syslog) {
    let _ = EVENTS.set(s);
}

/// Whether events go to syslog (the stderr layer stands aside then).
pub fn events_enabled() -> bool {
    EVENTS.get().is_some()
}

/// The event log's syslog layer: `message key=value …`, severity from the level.
pub struct EventLayer;

impl<S: Subscriber> Layer<S> for EventLayer {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let Some(syslog) = EVENTS.get() else { return };
        let mut v = Fields::default();
        event.record(&mut v);
        let mut line = v.message;
        if line.is_empty() {
            line.push_str(event.metadata().target());
        }
        line.push_str(&v.rest);
        let _ = syslog.send(Severity::from(event.metadata().level()), &line);
    }
}

#[derive(Default)]
struct Fields {
    message: String,
    rest: String,
}

impl Fields {
    fn field(&mut self, name: &str, value: &str) {
        let quote = value.is_empty() || value.contains([' ', '=', '"']);
        if quote {
            let _ = write!(self.rest, " {name}={value:?}");
        } else {
            let _ = write!(self.rest, " {name}={value}");
        }
    }
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            self.field(field.name(), value);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            self.field(field.name(), &format!("{value:?}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake syslog daemon: a datagram socket in a temp dir.
    fn daemon(name: &str) -> (PathBuf, UnixDatagram) {
        let dir = std::env::temp_dir().join(format!("janus-syslog-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log");
        let sock = UnixDatagram::bind(&path).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        (path, sock)
    }

    fn recv(sock: &UnixDatagram) -> String {
        let mut buf = vec![0; 65536];
        let n = sock.recv(&mut buf).unwrap();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    }

    #[test]
    fn lines_are_sent_with_priority_and_tag() {
        let (path, d) = daemon("lines");
        let s = Syslog::connect_to(&path, Facility::Daemon, Duration::ZERO).unwrap();
        s.send(Severity::Warning, "blocking this address\nclient=1.2.3.4")
            .unwrap();
        let pid = std::process::id();
        // daemon (3) * 8 + warning (4) = 28; control characters become spaces.
        assert_eq!(
            recv(&d),
            format!("<28>janus[{pid}]: blocking this address client=1.2.3.4")
        );
        let s = Syslog::connect_to(&path, Facility::Local3, Duration::ZERO).unwrap();
        s.send(Severity::Info, &"é".repeat(5000)).unwrap();
        let long = recv(&d);
        assert!(
            long.starts_with(&format!("<158>janus[{pid}]: é")),
            "{}",
            &long[..30]
        ); // 19*8+6
        assert!(long.len() <= MAX_LINE);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_restarted_daemon_is_reconnected() {
        let (path, d) = daemon("restart");
        let s = Syslog::connect_to(&path, Facility::Daemon, ACCESS_WAIT).unwrap();
        s.send(Severity::Info, "one").unwrap();
        assert!(recv(&d).ends_with("one"));
        // The daemon restarts: a new socket at the same path.
        drop(d);
        std::fs::remove_file(&path).unwrap();
        let before = dropped();
        let d = UnixDatagram::bind(&path).unwrap();
        d.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.send(Severity::Info, "two").unwrap();
        assert!(recv(&d).ends_with("two"));
        // Gone for good: dropped and counted, no panic, no wait.
        drop(d);
        std::fs::remove_file(&path).unwrap();
        assert!(s.send(Severity::Info, "three").is_err());
        assert!(dropped() > before);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_stalled_daemon_costs_at_most_the_wait() {
        let (path, d) = daemon("stalled");
        // Fill the daemon's buffer (it isn't reading).
        let s = Syslog::connect_to(&path, Facility::Daemon, Duration::ZERO).unwrap();
        let line = "x".repeat(1000);
        let mut sent = 0;
        while s.send(Severity::Info, &line).is_ok() {
            sent += 1;
            assert!(sent < 1_000_000, "the socket never filled up");
        }
        // Not waiting: refused at once, and it doesn't take it for a restart.
        let t = std::time::Instant::now();
        let e = s.send(Severity::Info, &line).unwrap_err();
        assert!(is_full(&e), "{e}");
        assert!(t.elapsed() < Duration::from_millis(20));
        // Waiting (the access log's writer): gives up after about the wait. (On Linux each
        // sender has its own buffer, so this socket fills up on its own first; on FreeBSD and
        // macOS the daemon's is full already.)
        let w = Syslog::connect_to(&path, Facility::Daemon, Duration::from_millis(60)).unwrap();
        let took = loop {
            let t = std::time::Instant::now();
            if w.send(Severity::Info, &line).is_err() {
                break t.elapsed();
            }
        };
        assert!(
            took >= Duration::from_millis(50) && took < Duration::from_millis(500),
            "{took:?}"
        );
        // The daemon catches up: lines go through again on the same socket.
        recv(&d);
        recv(&d);
        s.send(Severity::Info, "again").unwrap();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_missing_socket_says_what_to_do() {
        let err = Syslog::connect_to(
            Path::new("/nonexistent/janus/log"),
            Facility::Daemon,
            Duration::ZERO,
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("/nonexistent/janus/log"), "{err}");
    }

    #[test]
    fn event_fields_are_key_value() {
        let mut f = Fields::default();
        f.record_str(&field("message"), "reload failed");
        f.field("site", "erp.test");
        f.field("error", "bad toml = here");
        assert_eq!(
            format!("{}{}", f.message, f.rest),
            "reload failed site=erp.test error=\"bad toml = here\""
        );
    }

    fn field(name: &'static str) -> Field {
        struct Cs;
        impl tracing::Callsite for Cs {
            fn set_interest(&self, _: tracing::subscriber::Interest) {}
            fn metadata(&self) -> &tracing::Metadata<'_> {
                &META
            }
        }
        static CS: Cs = Cs;
        static META: tracing::Metadata<'static> = tracing::Metadata::new(
            "test",
            "janus",
            Level::INFO,
            None,
            None,
            None,
            tracing::field::FieldSet::new(&["message"], tracing::callsite::Identifier(&CS)),
            tracing::metadata::Kind::EVENT,
        );
        assert_eq!(name, "message");
        META.fields().field(name).unwrap()
    }
}
