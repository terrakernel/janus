//! Config reload (SIGHUP, or the config file changed: see `crate::watch`): re-read the config, build the new state beside the running one,
//! and swap it in at once. Any error leaves the running state untouched.
//!
//! Reloadable: sites (domains, upstreams, allowlists, limits), certificate files (re-read, so
//! certificates renewed by another tool take effect), `[tls]`. ACME sites whose domains
//! didn't change keep their certificate and renewal task.
//!
//! Restart-only (kept at their running values, with a warning): `[listen]`, `[runtime]`,
//! `state_dir`, `user`/`group`, `[acme]`, `[log]`, `[cache]`, `[dashboard] listen`.

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::config::{CliOverrides, Config};
use crate::odoo;
use crate::runtime::{Runtime, Shared};
use crate::tls::AcmeManager;

/// What a reload needs besides the new config.
#[derive(Clone)]
pub struct Reloader {
    pub shared: Shared,
    pub cli: CliOverrides,
    /// `None` when no site used ACME at startup.
    pub acme: Option<Arc<AcmeManager>>,
    pub shutdown: CancellationToken,
    pub metrics: Arc<crate::metrics::Metrics>,
    /// Held while a reload (or a certificate reload by the file watcher) runs: one at a time.
    pub lock: Arc<tokio::sync::Mutex<()>>,
}

impl Reloader {
    /// Reloads on every SIGHUP until shutdown. Reloads run one at a time.
    pub fn on_sighup(self) -> std::io::Result<()> {
        use tokio::signal::unix::{SignalKind, signal};
        let mut hup = signal(SignalKind::hangup())?;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    s = hup.recv() => if s.is_none() { return },
                    () = self.shutdown.cancelled() => return,
                }
                info!("SIGHUP: reloading configuration");
                self.reload_logged().await;
            }
        });
        Ok(())
    }

    /// [`Self::reload`], counted in the metrics, with a failure logged as an error.
    pub async fn reload_logged(&self) -> bool {
        let result = self.reload().await;
        self.metrics.reloaded(result.is_ok());
        if let Err(e) = &result {
            error!(error = %format!("{e:#}"), "reload failed; still running the previous configuration");
        }
        result.is_ok()
    }

    /// Re-reads the config file (with the command-line flags given at startup) and applies it.
    pub async fn reload(&self) -> Result<()> {
        let cli = self.cli.clone();
        let config = tokio::task::spawn_blocking(move || Config::load(&cli))
            .await?
            .context("loading the configuration")?;
        self.apply(config).await
    }

    /// Builds the state for `config` and swaps it in.
    pub async fn apply(&self, mut config: Config) -> Result<()> {
        let _one_at_a_time = self.lock.lock().await;
        let old = self.shared.load();
        for note in keep_restart_only(&old.config, &mut config) {
            warn!("{note}");
        }
        for note in crate::config_notes(&config) {
            warn!("{note}");
        }
        let acme = self.acme.clone();
        let rt = tokio::task::spawn_blocking(move || -> Result<Runtime> {
            let rt = Runtime::build(config, Some(&old))?;
            match &acme {
                Some(acme) => acme.sync(&rt.acme_targets),
                None if !rt.acme_targets.is_empty() => bail!(
                    "site `{}` would use Let's Encrypt, but none did at startup: restart Janus \
                     (it sets up the ACME state directory before dropping privileges)",
                    rt.acme_targets[0].name
                ),
                None => {}
            }
            Ok(rt)
        })
        .await??;
        odoo::start_probes(&rt.sites.sites, self.shutdown.clone()).await;
        let sites = rt.sites.sites.len();
        self.shared.store(rt);
        info!(sites, "configuration reloaded");
        Ok(())
    }
}

/// Copies the restart-only settings from the running config into `new`, returning a note
/// for each one that differed.
fn keep_restart_only(old: &Config, new: &mut Config) -> Vec<String> {
    let mut notes = Vec::new();
    // Compared through Debug: every config type has it, and these are small.
    macro_rules! keep {
        ($($field:ident => $name:literal),* $(,)?) => {$(
            if format!("{:?}", old.$field) != format!("{:?}", new.$field) {
                notes.push(format!("{} changed; restart Janus to apply it (the running value stays)", $name));
                new.$field = old.$field.clone();
            }
        )*};
    }
    keep!(
        listen => "[listen]",
        runtime => "[runtime]",
        state_dir => "state_dir",
        user => "user",
        group => "group",
        acme => "[acme]",
        log => "[log]",
        cache => "[cache]",
    );
    // The rest of [dashboard] (password, metrics_auth) is read per request.
    if old.dashboard.listen != new.dashboard.listen {
        notes.push(
            "[dashboard] listen changed; restart Janus to apply it (the running value stays)"
                .into(),
        );
        new.dashboard.listen = old.dashboard.listen.clone();
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AccessDest, CliOverrides};

    #[test]
    fn restart_only_settings_keep_their_running_values() {
        let cli = CliOverrides::default();
        let old = Config::from_toml("domain = \"a.example.com\"\n", &cli).unwrap();
        let text = "domain = \"b.example.com\"\nuser = \"www\"\n[listen]\nhttps = \"127.0.0.1:8443\"\n[log]\naccess = \"off\"\n";
        let mut new = Config::from_toml(text, &cli).unwrap();
        let notes = keep_restart_only(&old, &mut new);
        assert_eq!(notes.len(), 3, "{notes:?}");
        assert!(notes[0].starts_with("[listen] changed"), "{notes:?}");
        assert_eq!(new.listen.https, old.listen.https);
        assert_eq!(new.user, "janus");
        assert_eq!(new.log.access, AccessDest::Stdout);
        // Sites are reloadable.
        assert_eq!(new.sites[0].domain, ["b.example.com"]);
    }
}
