//! Shared, hot-swappable state: one immutable [`Runtime`] behind `ArcSwap`.
//!
//! Reload = parse → validate → build a new `Runtime` → swap atomically. In-flight
//! requests keep the old `Arc` until they finish. (Not the tokio runtime: that one is
//! built once in `main.rs` from `[runtime]` and needs a restart to change.)
//!
//! Reload is driven by SIGHUP (see `reload` in `main.rs`).

use std::sync::Arc;

use anyhow::Result;
use arc_swap::ArcSwap;

use crate::config::Config;
use crate::site::SiteTable;
use crate::throttle;
use crate::tls::{self, AcmeTarget, CertStore};

/// Everything a connection or request needs, swapped as one unit on reload.
/// (Cloudflare's ranges live in `Proxy`: they're refreshed independently of reloads.)
pub struct Runtime {
    pub config: Config,
    pub sites: SiteTable,
    pub certs: Arc<CertStore>,
    /// Sites whose certificates come from ACME; their slots in `certs` start empty.
    pub acme_targets: Vec<AcmeTarget>,
    /// TLS settings, chosen per handshake by SNI.
    pub tls: tls::Handshakes,
    /// `[throttle]`, resolved.
    pub throttle: throttle::Settings,
}

impl Runtime {
    /// Builds everything derived from a validated config: loads certificate files (blocking
    /// file I/O; startup and reload only) and the site table. On reload, `previous` is the
    /// running state, whose ACME certificates carry over to unchanged sites.
    pub fn build(config: Config, previous: Option<&Runtime>) -> Result<Self> {
        let provider = tls::provider(config.tls.mode);
        let previous_acme = previous.map_or(&[][..], |p| &p.acme_targets[..]);
        let (certs, acme_targets) = CertStore::build(&config.sites, &provider, previous_acme)?;
        let certs = Arc::new(certs);
        let handshakes = tls::Handshakes::build(config.tls.mode, &config.sites, &certs)?;
        Ok(Self {
            sites: SiteTable::build(&config.sites)?,
            certs,
            acme_targets,
            tls: handshakes,
            throttle: throttle::Settings::from(&config.throttle),
            config,
        })
    }
}

#[derive(Clone)]
pub struct Shared(Arc<ArcSwap<Runtime>>);

impl Shared {
    pub fn new(rt: Runtime) -> Self {
        Self(Arc::new(ArcSwap::from_pointee(rt)))
    }

    /// Snapshot of the current state; hold it for the whole request.
    pub fn load(&self) -> Arc<Runtime> {
        self.0.load_full()
    }

    /// Replaces the state (reload). Connections already open keep their snapshot.
    pub fn store(&self, rt: Runtime) {
        self.0.store(Arc::new(rt));
    }
}
