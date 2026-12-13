//! Logging setup (`tracing`).
//!
//! Event log → stderr: human-readable on a TTY, JSON otherwise (journald, Docker); or, with
//! `[log] events = "syslog"`, to the local syslog daemon (see [`syslog`]). Filter with
//! `JANUS_LOG` (e.g. `JANUS_LOG=debug`, `JANUS_LOG=janus::proxy=trace`).
//!
//! The access log (one line per request) is separate: see [`access`].
//!
//! TODO: event log to a file.

pub mod access;
pub mod recent;
pub mod syslog;

use std::io::IsTerminal;
use std::sync::Arc;

use tokio::signal::unix::{SignalKind, signal};
use tracing_subscriber::filter::FilterExt;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer, fmt};

use access::AccessLog;

pub fn init() {
    let filter = || EnvFilter::try_from_env("JANUS_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    let out = fmt::layer().with_writer(std::io::stderr);
    let out = if std::io::stderr().is_terminal() {
        out.boxed()
    } else {
        out.json().boxed()
    };
    // Stderr until `[log] events = "syslog"` is applied, then syslog instead.
    let on_stderr = tracing_subscriber::filter::filter_fn(|_| !syslog::events_enabled());
    tracing_subscriber::registry()
        .with(out.with_filter(filter().and(on_stderr)))
        .with(syslog::EventLayer.with_filter(filter()))
        // The dashboard's recent events, whatever JANUS_LOG says.
        .with(recent::RecentLayer(recent::recent()).with_filter(
            tracing_subscriber::filter::Targets::new().with_target("janus", tracing::Level::INFO),
        ))
        .init();
}

/// Applies `[log] events`: with `"syslog"`, connects to the syslog daemon and sends the
/// event log there from now on. Called once the config is known, before dropping root.
pub fn apply_events(cfg: &crate::config::LogConfig) -> anyhow::Result<()> {
    use anyhow::Context as _;
    if cfg.events == crate::config::EventDest::Syslog {
        let s = syslog::Syslog::connect(cfg, std::time::Duration::ZERO)
            .context("[log] events = \"syslog\"")?;
        syslog::send_events(s);
    }
    Ok(())
}

/// Reopens the access log file on SIGUSR1 (logrotate's `postrotate`, newsyslog).
pub fn reopen_on_sigusr1(log: Arc<AccessLog>) -> std::io::Result<()> {
    let mut usr1 = signal(SignalKind::user_defined1())?;
    tokio::spawn(async move {
        while usr1.recv().await.is_some() {
            log.reopen();
        }
    });
    Ok(())
}
