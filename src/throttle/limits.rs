//! General per-IP limits, for every request (login throttling is the parent module):
//!
//! - **Scanners:** requests for paths Odoo never serves (`/.env`, `/wp-login.php`, …; see
//!   `route::scanner_probe`) are answered `404` by Janus; [`SCAN_HITS`] of them within
//!   [`SCAN_WINDOW`] block the address entirely: 10 min, then 1 h, then 24 h. So do
//!   `not_found_per_minute` different paths Odoo answered `404` for within a minute (a
//!   scanner trying URLs from a word list; see [`NotFound`]).
//! - **Rate:** requests that reach Odoo (cache hits are free), per IP: a burst of a tenth
//!   of `requests_per_minute`, refilled at `requests_per_minute`.
//! - **Waiting on Odoo:** at most `max_concurrent` requests per IP inside Odoo at once; more
//!   wait in line in Janus (see [`Limits::request`]), so a slow Odoo means waiting, not
//!   errors. Websocket and longpolling, which hold a request open by design, don't count.
//! - **Connections:** at most `max_connections` open per TCP peer (Cloudflare's addresses,
//!   shared by all its visitors, and loopback are exempt).
//!
//! Keys are [`IpKey`]s (IPv6 per /64). The state is split into [`SHARDS`] independently
//! locked maps, so requests from different addresses rarely wait on each other.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use tracing::warn;

use super::{IpKey, Settings};

const SHARDS: usize = 64;
/// Bound on tracked addresses per shard; idle ones are dropped first.
const MAX_PER_SHARD: usize = 4096;
const PRUNE_EVERY: Duration = Duration::from_secs(60);
/// Probe hits within [`SCAN_WINDOW`] that block an address.
pub const SCAN_HITS: usize = 3;
pub const SCAN_WINDOW: Duration = Duration::from_secs(10 * 60);
const SCAN_BLOCKS: [Duration; 3] = [
    Duration::from_secs(10 * 60),
    Duration::from_secs(3600),
    Duration::from_secs(24 * 3600),
];
/// After this long without a probe, escalation starts over.
const SCAN_LEVEL_RESET: Duration = Duration::from_secs(7 * 86_400);
/// The window for counting an address's 404s.
const NOT_FOUND_WINDOW: Duration = Duration::from_secs(60);
/// Bits in [`NotFound`]'s map.
const NOT_FOUND_BITS: u32 = 512;
/// Highest `not_found_per_minute` the map can count to with useful accuracy.
pub const MAX_NOT_FOUND_PER_MINUTE: u32 = 1000;
/// At most one warning per address and problem in this time.
const WARN_EVERY: Duration = Duration::from_secs(10 * 60);

/// Why a request or connection was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Blocked after probing for paths Odoo doesn't have.
    Scanner(Duration),
    /// Over the request rate; retry after.
    Rate(Duration),
    /// Too many requests waiting in line for Odoo.
    Busy,
    /// Waited in line for the request's whole timeout (Odoo is that slow).
    TimedOut,
}

impl Refused {
    pub fn retry_after(self) -> Duration {
        match self {
            Refused::Scanner(d) | Refused::Rate(d) => d,
            Refused::Busy | Refused::TimedOut => Duration::from_secs(1),
        }
    }
}

/// How many *different* paths Odoo answered `404` for to one address in the current minute,
/// estimated from a 512-bit map of path hashes (linear counting: within a few percent up to
/// about 1000). Repeats of a path set the same bit, so a page with broken links reloaded by a
/// whole office counts its broken links once; a scanner's word list counts every entry. 64
/// bytes, allocated on an address's first 404.
#[derive(Debug)]
struct NotFound {
    start: Instant,
    bits: [u64; (NOT_FOUND_BITS / 64) as usize],
}

impl NotFound {
    fn new(now: Instant) -> Self {
        Self {
            start: now,
            bits: [0; (NOT_FOUND_BITS / 64) as usize],
        }
    }

    /// Adds a path's hash; returns the estimated number of different paths this minute.
    fn add(&mut self, hash: u64, now: Instant) -> f64 {
        if now - self.start >= NOT_FOUND_WINDOW {
            *self = Self::new(now);
        }
        let b = (hash % u64::from(NOT_FOUND_BITS)) as usize;
        self.bits[b / 64] |= 1 << (b % 64);
        let set: u32 = self.bits.iter().map(|w| w.count_ones()).sum();
        if set >= NOT_FOUND_BITS {
            return f64::INFINITY;
        }
        let m = f64::from(NOT_FOUND_BITS);
        -m * (1.0 - f64::from(set) / m).ln()
    }
}

#[derive(Debug)]
struct Entry {
    tokens: f64,
    tokens_at: Instant,
    in_flight: u32,
    /// Requests waiting in line for one of `in_flight` to finish, and their wake-up.
    waiting: u32,
    slot_free: Arc<Notify>,
    connections: u32,
    probes: VecDeque<Instant>,
    blocked_until: Option<Instant>,
    level: usize,
    last_probe: Option<Instant>,
    not_found: Option<Box<NotFound>>,
    warned_rate: Option<Instant>,
    warned_conns: Option<Instant>,
    last_seen: Instant,
}

impl Entry {
    fn new(now: Instant, burst: f64) -> Self {
        Self {
            tokens: burst,
            tokens_at: now,
            in_flight: 0,
            waiting: 0,
            slot_free: Arc::default(),
            connections: 0,
            probes: VecDeque::new(),
            blocked_until: None,
            level: 0,
            last_probe: None,
            not_found: None,
            warned_rate: None,
            warned_conns: None,
            last_seen: now,
        }
    }

    fn blocked(&self, now: Instant) -> Option<Duration> {
        self.blocked_until.filter(|&t| t > now).map(|t| t - now)
    }

    /// Blocks the address as a scanner, for longer each time (escalation starts over after a
    /// week without scanning).
    fn block_scanner(&mut self, now: Instant) -> Duration {
        if self.last_probe.is_some_and(|t| now - t > SCAN_LEVEL_RESET) {
            self.level = 0;
        }
        self.last_probe = Some(now);
        let d = SCAN_BLOCKS[self.level.min(SCAN_BLOCKS.len() - 1)];
        self.level += 1;
        self.blocked_until = Some(now + d);
        self.probes.clear();
        self.not_found = None;
        d
    }

    fn warn_rate(&mut self, now: Instant, ip: IpAddr, limit: &str) {
        if self.warned_rate.is_none_or(|t| now - t > WARN_EVERY) {
            self.warned_rate = Some(now);
            warn!(client = %ip, limit, "limiting requests from this address (add it to throttle.allow_from if it's a trusted integration)");
        }
    }

    fn busy(&self, now: Instant) -> bool {
        self.in_flight > 0
            || self.waiting > 0
            || self.connections > 0
            || self.blocked(now).is_some()
    }

    /// Nothing here that isn't the default any more.
    fn idle(&self, now: Instant) -> bool {
        !self.busy(now)
            && now - self.last_seen > SCAN_WINDOW
            && self.last_probe.is_none_or(|t| now - t > SCAN_LEVEL_RESET)
    }
}

#[derive(Default)]
struct Shard {
    map: HashMap<IpKey, Entry>,
    last_prune: Option<Instant>,
}

impl Shard {
    fn prune(&mut self, now: Instant) {
        if self.last_prune.is_some_and(|t| now - t < PRUNE_EVERY) && self.map.len() <= MAX_PER_SHARD
        {
            return;
        }
        self.last_prune = Some(now);
        self.map.retain(|_, e| !e.idle(now));
        if self.map.len() > MAX_PER_SHARD {
            // An attacker cycling addresses: drop the longest-idle ones that hold nothing.
            let mut idle: Vec<(Instant, IpKey)> = self
                .map
                .iter()
                .filter(|(_, e)| !e.busy(now))
                .map(|(k, e)| (e.last_seen, *k))
                .collect();
            idle.sort_by_key(|(t, _)| *t);
            let excess = self.map.len() - MAX_PER_SHARD * 9 / 10;
            for (_, k) in idle.into_iter().take(excess) {
                self.map.remove(&k);
            }
        }
    }
}

/// Process-wide per-IP state (outlives reloads; settings come from the live config).
pub struct Limits {
    shards: Box<[Mutex<Shard>]>,
    /// Keyed per process, so a scanner can't choose paths that land on the same bit.
    path_hasher: RandomState,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            path_hasher: RandomState::new(),
        }
    }
}

/// A request counted as waiting on Odoo; dropping it ends the count.
pub struct Ticket {
    limits: Arc<Limits>,
    key: IpKey,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.limits.with(self.key, |e, _| {
            e.in_flight = e.in_flight.saturating_sub(1);
            if e.waiting > 0 {
                e.slot_free.notify_one();
            }
        });
    }
}

/// A request's place in its address's line; leaving it (admitted, timed out, or the client
/// went away) ends the count.
struct InLine<'a> {
    limits: &'a Limits,
    key: IpKey,
    admitted: bool,
}

impl Drop for InLine<'_> {
    fn drop(&mut self) {
        let admitted = self.admitted;
        self.limits.with(self.key, |e, _| {
            e.waiting = e.waiting.saturating_sub(1);
            // Leaving without the place it may just have been woken for: pass it on.
            if !admitted && e.waiting > 0 {
                e.slot_free.notify_one();
            }
        });
    }
}

/// Longest line of requests waiting per address before more are refused.
fn max_waiting(s: &Settings) -> u32 {
    s.max_concurrent.saturating_mul(8).max(64)
}

/// An open connection, counted until dropped.
pub struct ConnTicket {
    limits: Arc<Limits>,
    key: IpKey,
}

impl std::fmt::Debug for ConnTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnTicket")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl Drop for ConnTicket {
    fn drop(&mut self) {
        self.limits.with(self.key, |e, _| {
            e.connections = e.connections.saturating_sub(1)
        });
    }
}

fn burst(s: &Settings) -> f64 {
    (f64::from(s.requests_per_minute) / 10.0).max(10.0)
}

impl Limits {
    fn shard(&self, key: IpKey) -> &Mutex<Shard> {
        // A fixed hasher: the shard only spreads the lock; the map inside is DoS-resistant.
        let h =
            std::hash::BuildHasherDefault::<std::collections::hash_map::DefaultHasher>::default()
                .hash_one(key);
        &self.shards[(h as usize) % self.shards.len()]
    }

    /// Runs `f` on the entry for `key` if it exists.
    fn with<R>(&self, key: IpKey, f: impl FnOnce(&mut Entry, Instant) -> R) -> Option<R> {
        let mut shard = self.shard(key).lock().expect("not poisoned");
        let now = Instant::now();
        shard.map.get_mut(&key).map(|e| f(e, now))
    }

    fn entry<R>(
        &self,
        s: &Settings,
        key: IpKey,
        now: Instant,
        f: impl FnOnce(&mut Entry) -> R,
    ) -> R {
        let mut shard = self.shard(key).lock().expect("not poisoned");
        shard.prune(now);
        let e = shard
            .map
            .entry(key)
            .or_insert_with(|| Entry::new(now, burst(s)));
        e.last_seen = now;
        f(e)
    }

    fn exempt(s: &Settings, ip: IpAddr) -> bool {
        !s.enabled || s.allow.iter().any(|c| c.contains(ip))
    }

    /// Whether `ip` is blocked as a scanner (checked for every request).
    pub fn blocked(&self, s: &Settings, ip: IpAddr, now: Instant) -> Option<Refused> {
        if Self::exempt(s, ip) || !s.block_scanners {
            return None;
        }
        let key = IpKey::new(ip);
        let mut shard = self.shard(key).lock().expect("not poisoned");
        shard
            .map
            .get_mut(&key)
            .and_then(|e| e.blocked(now))
            .map(Refused::Scanner)
    }

    /// A request for a path only scanners ask for. Returns the block if this one started it.
    pub fn probe(
        &self,
        s: &Settings,
        site: &str,
        ip: IpAddr,
        path: &str,
        now: Instant,
    ) -> Option<Duration> {
        if Self::exempt(s, ip) || !s.block_scanners {
            return None;
        }
        self.entry(s, IpKey::new(ip), now, |e| {
            if e.last_probe.is_some_and(|t| now - t > SCAN_LEVEL_RESET) {
                e.level = 0;
            }
            e.last_probe = Some(now);
            while e.probes.front().is_some_and(|&t| now - t > SCAN_WINDOW) {
                e.probes.pop_front();
            }
            e.probes.push_back(now);
            if e.probes.len() < SCAN_HITS || e.blocked(now).is_some() {
                return None;
            }
            let d = e.block_scanner(now);
            warn!(
                site, client = %ip, last_path = path, block_secs = d.as_secs(),
                "blocking this address: it probed for paths Odoo doesn't have (a vulnerability scanner)"
            );
            Some(d)
        })
    }

    /// Odoo answered `404` for `path_and_query`. Returns the block if this one started it.
    pub fn not_found(
        &self,
        s: &Settings,
        site: &str,
        ip: IpAddr,
        path_and_query: &str,
        now: Instant,
    ) -> Option<Duration> {
        let limit = s.not_found_per_minute;
        if Self::exempt(s, ip) || !s.block_scanners || limit == 0 {
            return None;
        }
        let hash = self.path_hasher.hash_one(path_and_query);
        self.entry(s, IpKey::new(ip), now, |e| {
            if e.blocked(now).is_some() {
                return None;
            }
            let distinct = e
                .not_found
                .get_or_insert_with(|| Box::new(NotFound::new(now)))
                .add(hash, now);
            if distinct < f64::from(limit) {
                return None;
            }
            let d = e.block_scanner(now);
            warn!(
                site, client = %ip, last_path = path_and_query, block_secs = d.as_secs(), limit,
                "blocking this address: within a minute it asked for {limit} different paths \
                 that Odoo answered 404 (a scanner trying URLs; if that's wrong, raise \
                 throttle.not_found_per_minute or add the address to throttle.allow_from)"
            );
            Some(d)
        })
    }

    /// A request about to go to Odoo. `Ok(None)`: not limited (disabled or allowlisted).
    ///
    /// Over `max_concurrent`, the request waits in line for one of the address's own earlier
    /// requests to finish, for at most `max_wait`: a slow Odoo makes that address's users
    /// wait (as they would anyway) instead of showing them errors, and still can't let one
    /// address take more than its share of Odoo's workers. Refused only when the line is
    /// absurdly long ([`Refused::Busy`]) or the wait used up `max_wait` ([`Refused::TimedOut`]).
    pub async fn request(
        self: &Arc<Self>,
        s: &Settings,
        ip: IpAddr,
        concurrent: bool,
        now: Instant,
        max_wait: Duration,
    ) -> Result<Option<Ticket>, Refused> {
        if Self::exempt(s, ip) {
            return Ok(None);
        }
        let key = IpKey::new(ip);
        let started = now;
        let admit = self.entry(s, key, started, |e| {
            let now = started;
            if s.requests_per_minute > 0 {
                let per_sec = f64::from(s.requests_per_minute) / 60.0;
                e.tokens = (e.tokens + (now - e.tokens_at).as_secs_f64() * per_sec).min(burst(s));
                e.tokens_at = now;
                if e.tokens < 1.0 {
                    e.warn_rate(now, ip, "requests_per_minute");
                    let wait = Duration::from_secs_f64((1.0 - e.tokens) / per_sec);
                    return Err(Refused::Rate(wait.max(Duration::from_secs(1))));
                }
                e.tokens -= 1.0;
            }
            if !concurrent || s.max_concurrent == 0 {
                return Ok(None);
            }
            if e.in_flight < s.max_concurrent {
                e.in_flight += 1;
                return Ok(Some(None));
            }
            if e.waiting >= max_waiting(s) {
                e.warn_rate(
                    now,
                    ip,
                    "max_concurrent (and the line of waiting requests is full)",
                );
                return Err(Refused::Busy);
            }
            e.waiting += 1;
            Ok(Some(Some(e.slot_free.clone())))
        })?;
        let notify = match admit {
            None => return Ok(None),
            Some(None) => {
                return Ok(Some(Ticket {
                    limits: self.clone(),
                    key,
                }));
            }
            Some(Some(notify)) => notify,
        };

        let mut place = InLine {
            limits: self,
            key,
            admitted: false,
        };
        let deadline = Instant::now() + max_wait;
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable(); // registered before checking: no wake-up is missed
            let got = self
                .with(key, |e, _| {
                    let free = s.max_concurrent == 0 || e.in_flight < s.max_concurrent;
                    if free {
                        e.in_flight += 1;
                    }
                    free
                })
                .unwrap_or(true);
            if got {
                place.admitted = true;
                return Ok(Some(Ticket {
                    limits: self.clone(),
                    key,
                }));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || tokio::time::timeout(left, notified).await.is_err() {
                return Err(Refused::TimedOut);
            }
        }
    }

    /// A new connection from TCP peer `peer` (not a Cloudflare address: the caller checks).
    /// `None`: refused, close it.
    pub fn connect(
        self: &Arc<Self>,
        s: &Settings,
        peer: IpAddr,
        now: Instant,
    ) -> Option<Option<ConnTicket>> {
        if Self::exempt(s, peer) || peer.is_loopback() || s.max_connections == 0 {
            return Some(None);
        }
        let key = IpKey::new(peer);
        self.entry(s, key, now, |e| {
            if e.connections >= s.max_connections {
                if e.warned_conns.is_none_or(|t| now - t > WARN_EVERY) {
                    e.warned_conns = Some(now);
                    warn!(client = %peer, max_connections = s.max_connections, "refusing connections from this address: too many open");
                }
                return None;
            }
            e.connections += 1;
            Some(Some(ConnTicket { limits: self.clone(), key }))
        })
    }

    /// (addresses tracked, addresses blocked as scanners), for `/metrics`.
    pub fn stats(&self, now: Instant) -> (usize, usize) {
        let (mut tracked, mut blocked) = (0, 0);
        for shard in &self.shards {
            let shard = shard.lock().expect("not poisoned");
            tracked += shard.map.len();
            blocked += shard
                .map
                .values()
                .filter(|e| e.blocked_until.is_some_and(|t| t > now))
                .count();
        }
        (tracked, blocked)
    }

    #[cfg(test)]
    fn prune_all(&self, now: Instant) {
        for sh in &self.shards {
            let mut sh = sh.lock().unwrap();
            sh.last_prune = None;
            sh.prune(now);
        }
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap().map.len())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            enabled: true,
            allow: vec!["10.0.0.0/8".parse().unwrap()],
            ip_failures: 5,
            login_failures: 10,
            requests_per_minute: 600, // burst 60, then 10/s
            max_concurrent: 4,
            max_connections: 3,
            block_scanners: true,
            not_found_per_minute: 100,
        }
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn different_paths_are_counted_closely_and_repeats_not_at_all() {
        let h = RandomState::new();
        let t0 = Instant::now();
        for n in [10_u32, 50, 100, 300, 1000] {
            let mut nf = NotFound::new(t0);
            let mut est = 0.0;
            for i in 0..n {
                est = nf.add(h.hash_one(format!("/wordlist/{n}/{i}")), t0);
            }
            let err = (est - f64::from(n)).abs() / f64::from(n);
            assert!(err < 0.2, "{n} paths estimated as {est:.0}");
        }
        // 30 broken links reloaded 200 times: still about 30.
        let mut nf = NotFound::new(t0);
        let mut est = 0.0;
        for _ in 0..200 {
            for i in 0..30 {
                est = nf.add(h.hash_one(format!("/web/image/broken/{i}")), t0);
            }
        }
        assert!(est < 40.0, "{est}");
        // A new minute starts over.
        assert!(nf.add(h.hash_one("/x"), t0 + NOT_FOUND_WINDOW) < 2.0);
    }

    #[test]
    fn many_different_404s_block_like_probes() {
        let (l, s) = (Limits::default(), settings());
        let t0 = Instant::now();
        let a = ip("198.51.100.9");
        let mut blocked_at = None;
        for i in 0..200 {
            if let Some(d) = l.not_found(&s, "erp", a, &format!("/admin{i}.bak"), t0) {
                blocked_at = Some((i, d));
                break;
            }
        }
        let (i, d) = blocked_at.expect("a word list gets blocked");
        assert!((80..=120).contains(&i), "after {i}");
        assert_eq!(d, SCAN_BLOCKS[0]);
        assert_eq!(l.blocked(&s, a, t0), Some(Refused::Scanner(d)));
        // Same escalation as probes: three probes after it → the next level.
        let t1 = t0 + d + Duration::from_secs(1);
        for _ in 0..2 {
            assert_eq!(l.probe(&s, "erp", a, "/.env", t1), None);
        }
        assert_eq!(l.probe(&s, "erp", a, "/.env", t1), Some(SCAN_BLOCKS[1]));

        // An office reloading pages with broken links, all day: never.
        let office = ip("198.51.100.10");
        for minute in 0..60 {
            for _ in 0..50 {
                for link in 0..40 {
                    let t = t0 + Duration::from_secs(60 * minute);
                    assert_eq!(
                        l.not_found(&s, "erp", office, &format!("/web/image/{link}"), t),
                        None
                    );
                }
            }
        }
        // Slower than the limit: 90 a minute for an hour.
        let slow = ip("198.51.100.11");
        for minute in 0..60_u64 {
            for i in 0..90 {
                let t = t0 + Duration::from_secs(60 * minute);
                assert_eq!(
                    l.not_found(&s, "erp", slow, &format!("/p/{minute}/{i}"), t),
                    None
                );
            }
        }
        // Allowlisted, turned off, or scanner blocking off.
        let quiet = |s: &Settings, who: &str| {
            (0..300).all(|i| {
                l.not_found(s, "erp", ip(who), &format!("/q/{i}"), t0)
                    .is_none()
            })
        };
        assert!(quiet(&s, "10.9.9.9"));
        let off = Settings {
            not_found_per_minute: 0,
            ..settings()
        };
        assert!(quiet(&off, "198.51.100.12"));
        let off = Settings {
            block_scanners: false,
            ..settings()
        };
        assert!(quiet(&off, "198.51.100.13"));
    }

    #[test]
    fn scanners_are_blocked_with_escalation() {
        let (l, s) = (Limits::default(), settings());
        let t0 = Instant::now();
        let a = ip("198.51.100.1");
        assert_eq!(l.probe(&s, "erp", a, "/.env", t0), None);
        assert_eq!(l.probe(&s, "erp", a, "/.git/config", t0), None);
        assert_eq!(l.blocked(&s, a, t0), None);
        assert_eq!(
            l.probe(&s, "erp", a, "/wp-login.php", t0),
            Some(SCAN_BLOCKS[0])
        );
        assert_eq!(
            l.blocked(&s, a, t0 + Duration::from_secs(60)),
            Some(Refused::Scanner(SCAN_BLOCKS[0] - Duration::from_secs(60)))
        );
        assert_eq!(l.blocked(&s, ip("198.51.100.2"), t0), None, "others aren't");
        // Over; three more → the next level.
        let t1 = t0 + SCAN_BLOCKS[0] + Duration::from_secs(1);
        assert_eq!(l.blocked(&s, a, t1), None);
        for _ in 0..2 {
            assert_eq!(l.probe(&s, "erp", a, "/.env", t1), None);
        }
        assert_eq!(l.probe(&s, "erp", a, "/.env", t1), Some(SCAN_BLOCKS[1]));
        // Spread out over more than the window: never blocked.
        let b = ip("198.51.100.3");
        for i in 0..10 {
            assert_eq!(l.probe(&s, "erp", b, "/.env", t0 + SCAN_WINDOW * i), None);
        }
        // Allowlisted (a pen-tester), or turned off.
        for _ in 0..5 {
            assert_eq!(l.probe(&s, "erp", ip("10.1.2.3"), "/.env", t0), None);
        }
        let off = Settings {
            block_scanners: false,
            ..settings()
        };
        for _ in 0..5 {
            assert_eq!(l.probe(&off, "erp", ip("198.51.100.4"), "/.env", t0), None);
        }
    }

    const WAIT: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn request_rate() {
        let (l, s) = (Arc::new(Limits::default()), settings());
        let t0 = Instant::now();
        let a = ip("2001:db8:1:2::1");
        // Burst of 60…
        for _ in 0..60 {
            assert!(l.request(&s, a, false, t0, WAIT).await.is_ok());
        }
        // …then refused, also for the same /64.
        let other = ip("2001:db8:1:2::99");
        assert!(matches!(
            l.request(&s, other, false, t0, WAIT).await,
            Err(Refused::Rate(_))
        ));
        // 10/s refill: half a second later, 5 more.
        let t1 = t0 + Duration::from_millis(500);
        for _ in 0..5 {
            assert!(l.request(&s, a, false, t1, WAIT).await.is_ok());
        }
        assert!(l.request(&s, a, false, t1, WAIT).await.is_err());
        // Allowlisted: never limited.
        for _ in 0..200 {
            assert!(
                l.request(&s, ip("10.9.9.9"), false, t0, WAIT)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    /// A slow Odoo: requests over `max_concurrent` wait for the address's own earlier ones
    /// instead of failing; other addresses aren't held up.
    #[tokio::test]
    async fn over_the_concurrency_limit_requests_wait_in_line() {
        let s = Settings {
            requests_per_minute: 0,
            ..settings()
        }; // max_concurrent 4
        let l = Arc::new(Limits::default());
        let b = ip("198.51.100.7");
        let now = Instant::now;
        let mut inside: Vec<Ticket> = Vec::new();
        for _ in 0..4 {
            inside.push(l.request(&s, b, true, now(), WAIT).await.unwrap().unwrap());
        }
        // The fifth waits…
        let (l2, s2) = (l.clone(), s.clone());
        let fifth = tokio::spawn(async move { l2.request(&s2, b, true, now(), WAIT).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!fifth.is_finished());
        // …while another address goes straight in.
        assert!(
            l.request(&s, ip("198.51.100.8"), true, now(), WAIT)
                .await
                .unwrap()
                .is_some()
        );
        // One of b's requests finishes: the fifth gets its place.
        inside.pop();
        let _fifth = fifth.await.unwrap().unwrap().expect("admitted"); // 4 inside again
        // Nobody finishes in time: the whole wait is used up, then 504-worthy.
        let t = Instant::now();
        assert_eq!(
            l.request(&s, b, true, now(), Duration::from_millis(100))
                .await
                .err(),
            Some(Refused::TimedOut)
        );
        assert!(t.elapsed() >= Duration::from_millis(100));
    }

    #[tokio::test]
    async fn clients_leaving_the_line_dont_strand_the_others() {
        let s = Settings {
            requests_per_minute: 0,
            max_concurrent: 1,
            ..settings()
        };
        let l = Arc::new(Limits::default());
        let a = ip("203.0.113.50");
        let inside = l
            .request(&s, a, true, Instant::now(), WAIT)
            .await
            .unwrap()
            .unwrap();
        // Two wait; the first in line gives up (client disconnected) right as the place frees.
        let spawn_waiter = || {
            let (l, s) = (l.clone(), s.clone());
            tokio::spawn(async move {
                l.request(&s, a, true, Instant::now(), WAIT)
                    .await
                    .map(|t| t.is_some())
            })
        };
        let first = spawn_waiter();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let second = spawn_waiter();
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(inside);
        first.abort();
        let t = Instant::now();
        assert_eq!(second.await.unwrap(), Ok(true));
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "the freed place reached the second waiter"
        );
    }

    #[tokio::test]
    async fn the_line_has_an_end() {
        let s = Settings {
            requests_per_minute: 0,
            max_concurrent: 1,
            ..settings()
        };
        let l = Arc::new(Limits::default());
        let a = ip("203.0.113.60");
        let _inside = l
            .request(&s, a, true, Instant::now(), WAIT)
            .await
            .unwrap()
            .unwrap();
        let waiters: Vec<_> = (0..max_waiting(&s))
            .map(|_| {
                let (l, s) = (l.clone(), s.clone());
                tokio::spawn(
                    async move { l.request(&s, a, true, Instant::now(), WAIT).await.is_ok() },
                )
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            l.request(&s, a, true, Instant::now(), WAIT).await.err(),
            Some(Refused::Busy)
        );
        for w in waiters {
            w.abort();
        }
    }

    #[test]
    fn connections_are_capped_per_address() {
        let (l, s) = (Arc::new(Limits::default()), settings());
        let now = Instant::now();
        let a = ip("203.0.113.5");
        let mut open: Vec<_> = (0..3)
            .map(|_| l.connect(&s, a, now).unwrap().unwrap())
            .collect();
        assert!(l.connect(&s, a, now).is_none());
        assert!(
            l.connect(&s, ip("203.0.113.6"), now).is_some(),
            "per address"
        );
        assert!(
            l.connect(&s, ip("127.0.0.1"), now)
                .is_some_and(|t| t.is_none()),
            "loopback exempt"
        );
        open.pop();
        assert!(l.connect(&s, a, now).is_some());
    }

    #[tokio::test]
    async fn idle_addresses_are_forgotten() {
        let (l, s) = (Arc::new(Limits::default()), settings());
        let t0 = Instant::now();
        for i in 0..1000u32 {
            let _ = l
                .request(
                    &s,
                    IpAddr::from(std::net::Ipv4Addr::from(0xC633_6400u32 + i)),
                    false,
                    t0,
                    WAIT,
                )
                .await;
        }
        let _ = l.probe(&s, "erp", ip("192.0.2.200"), "/.env", t0);
        let held = l.connect(&s, ip("203.0.113.9"), t0).unwrap();
        assert_eq!(l.tracked(), 1002);
        l.prune_all(t0 + SCAN_WINDOW + Duration::from_secs(1));
        // Left: the open connection, and the recent prober (its escalation level counts).
        assert_eq!(l.tracked(), 2);
        drop(held);
        l.prune_all(t0 + SCAN_LEVEL_RESET + Duration::from_secs(1));
        assert_eq!(l.tracked(), 0);
    }
}
