//! Maintenance mode: per site, visitors get `503` and a "down for maintenance" page while
//! Odoo is upgraded; the site's admin addresses (`admin_paths.allow_from`) and addresses
//! given when it was switched on still get through.
//!
//! The state is a small JSON file in the state dir (`maintenance.json`), so it survives a
//! restart in the middle of an upgrade. `janus maintenance <site> on|off` and the dashboard
//! both write it; the running Janus checks it every second.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::config::Cidr;

pub const FILE: &str = "maintenance.json";
/// How often the running Janus looks at the file.
const CHECK_EVERY: Duration = Duration::from_secs(1);
/// What the page asks browsers to wait before trying again.
pub const RETRY_AFTER: Duration = Duration::from_secs(60);
const MAX_MESSAGE: usize = 500;

/// One site in maintenance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// When it was switched on (unix seconds).
    pub since: u64,
    /// Shown on the built-in page (e.g. "Upgrading to Odoo 19, back at 14:00").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Addresses let through besides the site's admin addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
}

/// Sites in maintenance, by site name (first domain).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    #[serde(flatten)]
    pub sites: BTreeMap<String, Entry>,
}

/// What the proxy checks per request: parsed once per change.
#[derive(Debug, Default)]
pub struct Active {
    sites: BTreeMap<String, (Entry, Vec<Cidr>)>,
}

impl Active {
    fn from_state(s: &State) -> Self {
        Self {
            sites: s
                .sites
                .iter()
                .map(|(name, e)| {
                    let allow = e.allow.iter().filter_map(|a| a.parse().ok()).collect();
                    (name.clone(), (e.clone(), allow))
                })
                .collect(),
        }
    }

    /// The site's maintenance entry, unless `ip` is let through.
    pub fn blocks(&self, site: &str, ip: std::net::IpAddr) -> Option<&Entry> {
        let (entry, allow) = self.sites.get(site)?;
        (!allow.iter().any(|c| c.contains(ip))).then_some(entry)
    }

    pub fn get(&self, site: &str) -> Option<&Entry> {
        self.sites.get(site).map(|(e, _)| e)
    }
}

/// The running Janus's view of the file.
#[derive(Default)]
pub struct Maintenance {
    active: ArcSwap<Active>,
    /// The file, once known (startup); `None` in tests that don't use one.
    file: Mutex<Option<PathBuf>>,
    /// (modified, length, inode) at the last read.
    seen: Mutex<Option<(SystemTime, u64, u64)>>,
}

impl Maintenance {
    pub fn active(&self) -> arc_swap::Guard<Arc<Active>> {
        self.active.load()
    }

    pub fn file(&self) -> Option<PathBuf> {
        self.file.lock().expect("not poisoned").clone()
    }

    /// Uses `dir/maintenance.json` from now on, and reads it.
    pub fn set_dir(&self, dir: &Path) {
        *self.file.lock().expect("not poisoned") = Some(dir.join(FILE));
        self.refresh();
    }

    /// Re-reads the file if it changed. A file that can't be read or parsed keeps the
    /// previous state (with a warning).
    pub fn refresh(&self) {
        let Some(path) = self.file() else { return };
        let stamp = fs::metadata(&path)
            .ok()
            .map(|m| (m.modified().unwrap_or(UNIX_EPOCH), m.len(), m.ino()));
        {
            let mut seen = self.seen.lock().expect("not poisoned");
            if *seen == stamp && stamp.is_some() {
                return;
            }
            *seen = stamp;
        }
        let state = match stamp {
            None => State::default(),
            Some(_) => match load(&path) {
                Ok(s) => s,
                Err(e) => {
                    warn!(file = %path.display(), error = %format!("{e:#}"), "can't read the maintenance file; keeping the previous state");
                    return;
                }
            },
        };
        self.apply(&state);
    }

    fn apply(&self, state: &State) {
        let old = self.active.load();
        for (name, e) in &state.sites {
            let text = e.message.as_deref();
            let allow = e.allow.join(", ");
            let allow = (!allow.is_empty()).then_some(allow.as_str());
            match old.get(name) {
                None => warn!(
                    site = %name, text, allow,
                    "maintenance mode on: visitors get the maintenance page"
                ),
                Some(before) if before != e => {
                    info!(site = %name, text, allow, "maintenance mode changed");
                }
                Some(_) => {}
            }
        }
        for name in old.sites.keys() {
            if !state.sites.contains_key(name) {
                info!(site = %name, "maintenance mode off");
            }
        }
        self.active.store(Arc::new(Active::from_state(state)));
    }

    /// Switches `site` on or off: writes the file and applies it at once.
    pub fn set(&self, site: &str, on: Option<Entry>) -> Result<()> {
        let Some(path) = self.file() else {
            bail!("no state dir: maintenance mode can't be saved");
        };
        let mut state = load_or_default(&path)?;
        match on {
            Some(e) => state.sites.insert(site.to_owned(), e),
            None => state.sites.remove(site),
        };
        save(&path, &state)?;
        // Applied now rather than at the next check; the check then sees no change.
        *self.seen.lock().expect("not poisoned") = None;
        self.refresh();
        Ok(())
    }

    /// Checks the file every second until shutdown.
    pub async fn watch(self: Arc<Self>, shutdown: tokio_util::sync::CancellationToken) {
        loop {
            tokio::select! {
                () = tokio::time::sleep(CHECK_EVERY) => {}
                () = shutdown.cancelled() => return,
            }
            let me = self.clone();
            let _ = tokio::task::spawn_blocking(move || me.refresh()).await;
        }
    }
}

/// A new entry, checking what the user gave.
pub fn entry(message: Option<String>, allow: &[String]) -> Result<Entry> {
    for a in allow {
        a.parse::<Cidr>()
            .map_err(|e| anyhow::anyhow!("--allow {a}: {e}"))?;
    }
    let message = message
        .map(|m| m.trim().to_owned())
        .filter(|m| !m.is_empty());
    if message
        .as_ref()
        .is_some_and(|m| m.chars().count() > MAX_MESSAGE)
    {
        bail!("the message is longer than {MAX_MESSAGE} characters");
    }
    Ok(Entry {
        since: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        message,
        allow: allow.to_vec(),
    })
}

pub fn load(path: &Path) -> Result<State> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

pub fn load_or_default(path: &Path) -> Result<State> {
    match fs::metadata(path) {
        Ok(_) => load(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Writes the file atomically (a temporary file renamed over it), mode 0600. Run as root
/// (`sudo janus maintenance …`), the file is handed to the state dir's owner so the running
/// Janus (which dropped root) can still read it.
pub fn save(path: &Path, state: &State) -> Result<()> {
    let dir = path.parent().context("maintenance file has no directory")?;
    let tmp = dir.join(format!(".{FILE}.{}", std::process::id()));
    let write = || -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(
            serde_json::to_string_pretty(state)
                .expect("serializable")
                .as_bytes(),
        )?;
        f.write_all(b"\n")?;
        f.sync_all()
    };
    if let Err(e) = write() {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("writing {}", tmp.display()));
    }
    if nix::unistd::geteuid().is_root()
        && let Ok(meta) = fs::metadata(dir)
    {
        let _ = nix::unistd::chown(&tmp, Some(meta.uid().into()), Some(meta.gid().into()));
    }
    fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_round_trip_and_who_gets_through() {
        let dir = std::env::temp_dir().join(format!("janus-maint-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let m = Maintenance::default();
        m.set_dir(&dir);
        assert!(
            m.active().get("erp.test").is_none(),
            "no file: nothing in maintenance"
        );

        let e = entry(
            Some("  Upgrading to Odoo 19  ".into()),
            &["203.0.113.7".into()],
        )
        .unwrap();
        assert_eq!(e.message.as_deref(), Some("Upgrading to Odoo 19"));
        m.set("erp.test", Some(e)).unwrap();
        let mode = fs::metadata(dir.join(FILE)).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let a = m.active();
        assert!(
            a.blocks("erp.test", "198.51.100.1".parse().unwrap())
                .is_some()
        );
        assert!(
            a.blocks("erp.test", "203.0.113.7".parse().unwrap())
                .is_none()
        );
        assert!(
            a.blocks("shop.test", "198.51.100.1".parse().unwrap())
                .is_none()
        );

        // Another process (the CLI) switches it off: seen at the next check.
        let mut s = load(&dir.join(FILE)).unwrap();
        s.sites.clear();
        std::thread::sleep(Duration::from_millis(20));
        save(&dir.join(FILE), &s).unwrap();
        m.refresh();
        assert!(m.active().get("erp.test").is_none());

        // A broken file keeps what was there.
        m.set("erp.test", Some(entry(None, &[]).unwrap())).unwrap();
        fs::write(dir.join(FILE), "{ not json").unwrap();
        m.refresh();
        assert!(m.active().get("erp.test").is_some());

        assert!(entry(None, &["not-an-ip".into()]).is_err());
        assert!(entry(Some("x".repeat(501)), &[]).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
