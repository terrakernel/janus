//! Watches the config file and the certificate files, so a change takes effect without a
//! `SIGHUP`:
//!
//! - **Config file changed:** a full reload, exactly as `SIGHUP` does (which also re-reads
//!   every certificate file).
//! - **A certificate or key file changed** (certbot renewal, a new Cloudflare Origin CA
//!   certificate): only that certificate is read again and swapped in. Open connections keep
//!   the one they started with; new handshakes get the new one.
//!
//! Files are polled (`stat`, following symlinks, every [`CHECK_EVERY`]) rather than watched
//! with inotify/kqueue: the same code on Linux, FreeBSD and macOS, and it follows certbot's
//! `live/` symlinks being pointed at new files, which inode-based watches miss.
//!
//! A change is acted on once the files have stopped changing for one check, so a config
//! half-written by an editor, or certbot replacing the certificate and the key one after the
//! other, is read only when complete. Something that can't be loaded is logged once and
//! the running certificate or config stays; it's tried again when the files change again.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustls::sign::CertifiedKey;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::reload::Reloader;
use crate::runtime::Runtime;
use crate::tls::{self, FileCert, acme::CertInfo};

/// How often the files are looked at.
pub const CHECK_EVERY: Duration = Duration::from_secs(2);

/// What identifies a file's content without reading it: modification time (ns), change
/// time, size, device and inode (a file replaced by a rename, or a symlink pointed at another
/// file, gets a new inode). `None`: the file doesn't exist or can't be read.
type Stamp = Option<(i64, i64, i64, i64, u64, u64, u64)>;

fn stamp(path: &Path) -> Stamp {
    std::fs::metadata(path).ok().map(|m| {
        (
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
            m.size(),
            m.dev(),
            m.ino(),
        )
    })
}

/// One watched thing (the config file, or a cert + key pair).
#[derive(Debug, Clone, PartialEq)]
struct Seen<S> {
    /// What was loaded (or failed to load) last.
    applied: S,
    /// What the previous check saw: a change is acted on when two checks agree.
    last: S,
}

impl<S: Clone + PartialEq> Seen<S> {
    fn new(now: S) -> Self {
        Self {
            applied: now.clone(),
            last: now,
        }
    }

    /// Whether `now` is a change that has settled (and so should be acted on).
    fn settled_change(&mut self, now: S) -> bool {
        if now == self.applied {
            self.last = now;
            return false;
        }
        if now != self.last {
            self.last = now;
            return false;
        }
        true
    }

    fn mark_applied(&mut self, now: S) {
        self.applied = now.clone();
        self.last = now;
    }
}

type Pair = (PathBuf, PathBuf);

pub struct Watcher {
    reloader: Reloader,
    config: Option<(PathBuf, Seen<Stamp>)>,
    certs: HashMap<Pair, Seen<(Stamp, Stamp)>>,
}

impl Watcher {
    /// Takes the current state of the files as the starting point (they were just loaded).
    pub fn new(reloader: Reloader) -> Self {
        let mut w = Self {
            reloader,
            config: None,
            certs: HashMap::new(),
        };
        let rt = w.reloader.shared.load();
        w.config = rt.config.source.clone().map(|p| {
            let s = stamp(&p);
            (p, Seen::new(s))
        });
        w.track_new(&rt);
        w
    }

    /// Checks every [`CHECK_EVERY`] until shutdown.
    pub async fn run(mut self, shutdown: CancellationToken) {
        let mut every = tokio::time::interval(CHECK_EVERY);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        every.tick().await; // the first tick is immediate
        loop {
            tokio::select! {
                _ = every.tick() => {}
                () = shutdown.cancelled() => return,
            }
            self.check().await;
        }
    }

    /// Starts tracking the running config's certificate files that aren't tracked yet (as
    /// loaded: they were read when the config was), and forgets those no longer used.
    fn track_new(&mut self, rt: &Runtime) {
        let mut keep = HashMap::new();
        for f in rt.certs.files() {
            let key = (f.cert.clone(), f.key.clone());
            let seen = self
                .certs
                .remove(&key)
                .unwrap_or_else(|| Seen::new((stamp(&f.cert), stamp(&f.key))));
            keep.insert(key, seen);
        }
        self.certs = keep;
    }

    /// One look at the files; acts on settled changes.
    pub async fn check(&mut self) {
        // Stat in the blocking pool: a slow disk or network mount mustn't stall a worker.
        let config_path = self.config.as_ref().map(|(p, _)| p.clone());
        let pairs: Vec<Pair> = self.certs.keys().cloned().collect();
        let Ok((config_now, certs_now)) = tokio::task::spawn_blocking(move || {
            let c = config_path.as_deref().map(stamp);
            let p: Vec<(Pair, (Stamp, Stamp))> = pairs
                .into_iter()
                .map(|(cert, key)| {
                    let s = (stamp(&cert), stamp(&key));
                    ((cert, key), s)
                })
                .collect();
            (c, p)
        })
        .await
        else {
            return;
        };

        if let (Some((path, seen)), Some(now)) = (&mut self.config, config_now)
            && seen.settled_change(now)
        {
            seen.mark_applied(now);
            info!(file = %path.display(), "configuration file changed: reloading");
            if self.reloader.reload_logged().await {
                // The reload read every certificate file again.
                for (pair, now) in certs_now {
                    if let Some(seen) = self.certs.get_mut(&pair) {
                        seen.mark_applied(now);
                    }
                }
            }
            let rt = self.reloader.shared.load();
            self.track_new(&rt);
            return;
        }

        let mut changed = Vec::new();
        for (pair, now) in certs_now {
            if let Some(seen) = self.certs.get_mut(&pair)
                && seen.settled_change(now)
            {
                seen.mark_applied(now);
                changed.push(pair);
            }
        }
        if changed.is_empty() {
            return;
        }
        let lock = self.reloader.lock.clone();
        let _one_at_a_time = lock.lock().await;
        let rt = self.reloader.shared.load();
        for (cert, key) in changed {
            if let Some(f) = rt
                .certs
                .files()
                .iter()
                .find(|f| f.cert == cert && f.key == key)
            {
                self.reload_cert(&rt, f.clone()).await;
            }
        }
        // A new runtime (SIGHUP while this ran) may use other files.
        let rt = self.reloader.shared.load();
        self.track_new(&rt);
    }

    async fn reload_cert(&self, rt: &Runtime, f: FileCert) {
        let mode = rt.config.tls.mode;
        let sites = f.sites.join(", ");
        let loaded = {
            let f = f.clone();
            tokio::task::spawn_blocking(move || f.load(&tls::provider(mode))).await
        };
        let ck = match loaded {
            Ok(Ok(ck)) => ck,
            Ok(Err(e)) => {
                self.reloader.metrics.cert_reloaded(false);
                warn!(
                    site = %sites,
                    error = %format!("{e:#}"),
                    "certificate files changed but can't be loaded; still serving the previous \
                     certificate. Fixed files are picked up when they change again (or on SIGHUP)"
                );
                return;
            }
            Err(_) => return, // blocking task panicked or was cancelled at shutdown
        };
        let parse = |ck: &CertifiedKey| ck.cert.first().and_then(|der| CertInfo::parse(der).ok());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let missing = |info: &CertInfo| -> Vec<String> {
            f.domains
                .iter()
                .filter(|d| !info.covers(std::slice::from_ref(d)))
                .cloned()
                .collect()
        };
        let Some(info) = parse(&ck) else {
            f.slot.set(ck);
            self.reloader.metrics.cert_reloaded(true);
            info!(site = %sites, file = %f.cert.display(), "certificate reloaded from its files");
            return;
        };
        // Swapping a working certificate for one that leaves names out would break those
        // names now; intended domain changes come with a config change (a full reload).
        if let Some(current) = f.slot.get().as_deref().and_then(parse)
            && current.not_after > now
        {
            let lost: Vec<String> = missing(&info)
                .into_iter()
                .filter(|d| current.covers(std::slice::from_ref(d)))
                .collect();
            if !lost.is_empty() {
                self.reloader.metrics.cert_reloaded(false);
                warn!(
                    site = %sites,
                    file = %f.cert.display(),
                    "the new certificate doesn't cover {}, which the current one does; still \
                     serving the current one (until it expires, or a SIGHUP loads the files as \
                     they are)",
                    lost.join(", ")
                );
                return;
            }
        }
        f.slot.set(ck);
        self.reloader.metrics.cert_reloaded(true);
        info!(
            site = %sites,
            file = %f.cert.display(),
            days_left = (info.not_after - now) / 86_400,
            "certificate reloaded from its files"
        );
        let missing = missing(&info);
        if !missing.is_empty() {
            warn!(
                site = %sites,
                file = %f.cert.display(),
                "the new certificate doesn't cover {}: browsers will refuse those names",
                missing.join(", ")
            );
        }
        if info.not_after <= now {
            warn!(site = %sites, file = %f.cert.display(), "the new certificate has already expired");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_is_acted_on_once_it_has_settled() {
        let mut s = Seen::new(1);
        assert!(!s.settled_change(1), "no change");
        assert!(!s.settled_change(2), "first sight of a change waits");
        assert!(!s.settled_change(3), "still changing");
        assert!(s.settled_change(3), "settled");
        s.mark_applied(3);
        assert!(!s.settled_change(3));
        // Changed and changed back before settling: nothing to do.
        assert!(!s.settled_change(4));
        assert!(!s.settled_change(3));
        assert!(!s.settled_change(3));
    }

    #[test]
    fn stamps_notice_replacement_by_rename() {
        let dir = std::env::temp_dir().join(format!("janus-watch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.pem");
        std::fs::write(&f, "one").unwrap();
        let before = stamp(&f);
        assert!(before.is_some());
        // Same size, written elsewhere and renamed over it.
        std::fs::write(dir.join("b.pem"), "two").unwrap();
        std::fs::rename(dir.join("b.pem"), &f).unwrap();
        assert_ne!(stamp(&f), before);
        std::fs::remove_file(&f).unwrap();
        assert_eq!(stamp(&f), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
