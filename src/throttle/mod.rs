//! Login throttling: per-IP and per-account failure tracking with escalating blocks, plus
//! request-rate limits on endpoints with side effects (password reset mails, sign-ups).
//! State is per Janus instance, in memory; counters are split per site.
//!
//! - **Per IP** (IPv6 per /64): `ip_failures` failed logins within [`WINDOW`] block that IP's
//!   login attempts for 1 min, then 5 min, 15 min, 1 h on repeat (reset after a day without
//!   failures). Other requests from the IP (a logged-in office behind the same NAT) go on.
//! - **Per account** (site + login name): `login_failures` failures within [`WINDOW`], from any
//!   mix of IPs, lock the login name the same way, except for IPs that logged into it
//!   successfully before, so an attacker can't lock the real user out of their usual place.
//! - **In flight:** an IP can't have more login attempts waiting on Odoo than it has failures
//!   left, so a burst of parallel guesses can't all get through before the first one fails.
//! - **Rate** (token buckets per IP): login forms 20 at once then one per 3 s; 2FA codes 10
//!   then one per 6 s; password reset and sign-up 5 then one per 3 min.
//! - **Shared addresses** (an office behind NAT): every 5 different accounts that logged in
//!   successfully from an address in the last 30 days multiply its failed-login limit and its
//!   login and 2FA rates by one more, up to 4× (5 accounts: 10 failures; 15 or more: 20).
//!   Learning takes real logins to real accounts, so an address that only ever fails keeps
//!   the strict limit; the per-account lock is unchanged.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tracing::{info, warn};

use crate::config::{Cidr, ThrottleConfig};

pub mod limits;
pub use limits::Limits;

/// Failures older than this don't count.
pub const WINDOW: Duration = Duration::from_secs(15 * 60);
/// Block lengths, escalating with each block.
const BLOCKS: [Duration; 4] = [
    Duration::from_secs(60),
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
    Duration::from_secs(60 * 60),
];
/// After this long without a failure, escalation starts over.
const LEVEL_RESET: Duration = Duration::from_secs(24 * 3600);
/// IPs remembered per account as having logged in successfully.
const KNOWN_IPS: usize = 16;
const KNOWN_IP_TTL: Duration = Duration::from_secs(30 * 86_400);
/// Every this many accounts that logged in from an address raise its limits one step...
const SHARED_STEP: usize = 5;
/// ...up to this multiple of the configured limits.
const SHARED_MAX_FACTOR: u32 = 4;
/// How long a successful login counts toward an address being shared.
const SHARED_TTL: Duration = Duration::from_secs(30 * 86_400);
/// Accounts remembered per address (enough to reach the cap, with room for turnover).
const SHARED_ACCOUNTS: usize = 32;
/// Bound on tracked IPs and accounts; idle entries are dropped first.
const MAX_ENTRIES: usize = 100_000;
const PRUNE_EVERY: Duration = Duration::from_secs(60);

/// What a request is, for throttling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Password login: `/web/login`, `/web/session/authenticate`, RPC `common.login/authenticate`.
    Login,
    /// 2FA code: `/web/login/totp`.
    Totp,
    /// RPC data call with credentials (`object.execute_kw`): failures count, no rate limit.
    Api,
    ResetPassword,
    Signup,
}

impl Kind {
    /// (burst, one more every) — `None`: no rate limit.
    fn rate(self) -> Option<(f64, Duration)> {
        match self {
            Kind::Login => Some((20.0, Duration::from_secs(3))),
            Kind::Totp => Some((10.0, Duration::from_secs(6))),
            Kind::ResetPassword | Kind::Signup => Some((5.0, Duration::from_secs(180))),
            Kind::Api => None,
        }
    }

    /// Whether Odoo's answer says if the credentials were right.
    pub fn has_outcome(self) -> bool {
        matches!(self, Kind::Login | Kind::Totp | Kind::Api)
    }

    fn index(self) -> usize {
        self as usize
    }
}

/// Why a request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deny {
    IpBlocked(Duration),
    AccountLocked(Duration),
    /// Too many requests (token bucket) or attempts in flight.
    Rate(Duration),
}

impl Deny {
    pub fn retry_after(self) -> Duration {
        match self {
            Deny::IpBlocked(d) | Deny::AccountLocked(d) | Deny::Rate(d) => d,
        }
    }

    pub fn reason(self) -> &'static str {
        match self {
            Deny::IpBlocked(_) => "ip blocked after failed logins",
            Deny::AccountLocked(_) => "account locked after failed logins",
            Deny::Rate(_) => "too many requests",
        }
    }
}

/// Settings from `[throttle]`, resolved per runtime (reloadable).
#[derive(Debug, Clone)]
pub struct Settings {
    pub enabled: bool,
    pub allow: Vec<Cidr>,
    pub ip_failures: u32,
    pub login_failures: u32,
    pub requests_per_minute: u32,
    pub max_concurrent: u32,
    pub max_connections: u32,
    pub block_scanners: bool,
    /// Different paths Odoo answers `404` for, per address and minute, that block it as a
    /// scanner (0 = off).
    pub not_found_per_minute: u32,
}

impl From<&ThrottleConfig> for Settings {
    fn from(c: &ThrottleConfig) -> Self {
        Self {
            enabled: c.enabled,
            allow: c.allow_from.clone(),
            ip_failures: c.ip_failures.max(1),
            login_failures: c.login_failures.max(1),
            requests_per_minute: c.requests_per_minute,
            max_concurrent: c.max_concurrent,
            max_connections: c.max_connections,
            block_scanners: c.block_scanners,
            not_found_per_minute: c.not_found_per_minute.min(limits::MAX_NOT_FOUND_PER_MINUTE),
        }
    }
}

/// The address an attacker controls as one unit: IPv4 /32, IPv6 /64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpKey(IpAddr);

impl IpKey {
    pub fn new(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V6(v6) => {
                let s = v6.segments();
                Self(IpAddr::V6(Ipv6Addr::new(
                    s[0], s[1], s[2], s[3], 0, 0, 0, 0,
                )))
            }
            v4 => Self(v4),
        }
    }
}

#[derive(Debug, Default)]
struct Failures {
    /// Recent failures, with the login they were for (per-IP tracking), so a success clears
    /// only failures for the same login: logging into one's own account must not wipe the
    /// failures from guessing someone else's password. Failures without a login (2FA codes)
    /// are never cleared by a success; they expire.
    recent: VecDeque<(Instant, Option<String>)>,
    blocked_until: Option<Instant>,
    /// Index into [`BLOCKS`] for the next block.
    level: usize,
    last_failure: Option<Instant>,
}

impl Failures {
    fn blocked(&self, now: Instant) -> Option<Duration> {
        self.blocked_until.filter(|&t| t > now).map(|t| t - now)
    }

    fn expire(&mut self, now: Instant) {
        while self.recent.front().is_some_and(|(t, _)| now - *t > WINDOW) {
            self.recent.pop_front();
        }
        if self.last_failure.is_some_and(|t| now - t > LEVEL_RESET) {
            self.level = 0;
        }
    }

    /// Records a failure; returns the block length if this one started a block.
    fn record(&mut self, now: Instant, login: Option<&str>, threshold: u32) -> Option<Duration> {
        self.expire(now);
        self.recent.push_back((now, login.map(str::to_owned)));
        self.last_failure = Some(now);
        if self.recent.len() >= threshold as usize {
            let d = BLOCKS[self.level.min(BLOCKS.len() - 1)];
            self.level += 1;
            self.blocked_until = Some(now + d);
            self.recent.clear();
            return Some(d);
        }
        None
    }

    fn idle(&self, now: Instant) -> bool {
        self.blocked(now).is_none()
            && self.recent.back().is_none_or(|(t, _)| now - *t > WINDOW)
            && self.last_failure.is_none_or(|t| now - t > LEVEL_RESET)
    }
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

#[derive(Debug, Default)]
struct IpState {
    failures: Failures,
    buckets: [Option<Bucket>; 5],
    in_flight: u32,
    last_seen: Option<Instant>,
    /// Accounts that logged in successfully from here, and when (last time).
    accounts: Vec<(String, Instant)>,
}

impl IpState {
    /// How many times the configured login limits this address gets (1 to
    /// [`SHARED_MAX_FACTOR`]): many people logging in from one address is an office.
    fn factor(&mut self, now: Instant) -> u32 {
        self.accounts.retain(|(_, t)| now - *t < SHARED_TTL);
        (1 + (self.accounts.len() / SHARED_STEP) as u32).min(SHARED_MAX_FACTOR)
    }

    /// Records a successful login; returns the new factor if it went up.
    fn learn(&mut self, login: &str, now: Instant) -> Option<u32> {
        let before = self.factor(now);
        match self.accounts.iter_mut().find(|(l, _)| l == login) {
            Some((_, t)) => *t = now,
            None => {
                if self.accounts.len() >= SHARED_ACCOUNTS {
                    let oldest = (0..self.accounts.len())
                        .min_by_key(|&i| self.accounts[i].1)
                        .expect("not empty");
                    self.accounts.swap_remove(oldest);
                }
                self.accounts.push((login.to_owned(), now));
            }
        }
        let after = self.factor(now);
        (after > before).then_some(after)
    }
}

#[derive(Debug, Default)]
struct AccountState {
    failures: Failures,
    known: Vec<(IpKey, Instant)>,
    last_seen: Option<Instant>,
}

#[derive(Default)]
struct State {
    ips: HashMap<(Arc<str>, IpKey), IpState>,
    accounts: HashMap<(Arc<str>, String), AccountState>,
    last_prune: Option<Instant>,
}

/// Process-wide throttle state (outlives reloads; settings come from the live config).
#[derive(Default)]
pub struct Throttle {
    state: Mutex<State>,
}

/// An attempt that was let through; report its outcome with [`Throttle::outcome`] (or drop
/// it, which only ends the in-flight count).
pub struct Attempt {
    throttle: Arc<Throttle>,
    site: Arc<str>,
    ip: IpKey,
    raw_ip: IpAddr,
    login: Option<String>,
    counted: bool,
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if self.counted {
            let mut st = self.throttle.state.lock().expect("not poisoned");
            if let Some(s) = st.ips.get_mut(&(self.site.clone(), self.ip)) {
                s.in_flight = s.in_flight.saturating_sub(1);
            }
        }
    }
}

/// Normalizes a login name for keying (Odoo compares logins case-insensitively in practice:
/// they're usually emails).
pub fn login_key(login: &str) -> String {
    let l = login.trim().to_lowercase();
    match l.char_indices().nth(256) {
        Some((i, _)) => l[..i].to_owned(),
        None => l,
    }
}

impl Throttle {
    /// Decides whether to let an attempt through. `Ok(None)`: not throttled at all
    /// (disabled or allowlisted).
    pub fn check(
        self: &Arc<Self>,
        s: &Settings,
        site: &Arc<str>,
        ip: IpAddr,
        kind: Kind,
        login: Option<&str>,
        now: Instant,
    ) -> Result<Option<Attempt>, Deny> {
        if !s.enabled || s.allow.iter().any(|c| c.contains(ip)) {
            return Ok(None);
        }
        let key = IpKey::new(ip);
        let login = login.map(login_key).filter(|l| !l.is_empty());
        let mut guard = self.state.lock().expect("not poisoned");
        let st = &mut *guard;
        st.maybe_prune(now);

        let ip_state = st.ips.entry((site.clone(), key)).or_default();
        ip_state.last_seen = Some(now);
        ip_state.failures.expire(now);
        if let Some(d) = ip_state.failures.blocked(now) {
            return Err(Deny::IpBlocked(d));
        }
        let factor = ip_state.factor(now);
        if kind.has_outcome() && kind != Kind::Api {
            let left =
                (s.ip_failures * factor).saturating_sub(ip_state.failures.recent.len() as u32);
            if ip_state.in_flight >= left.max(1) {
                return Err(Deny::Rate(Duration::from_secs(1)));
            }
        }
        // Password reset and sign-up stay at their rate: an office doesn't need more.
        if let Some((burst, every)) = kind.rate().map(|(burst, every)| match kind {
            Kind::Login | Kind::Totp => (burst * f64::from(factor), every / factor),
            _ => (burst, every),
        }) {
            let b = ip_state.buckets[kind.index()].get_or_insert(Bucket {
                tokens: burst,
                at: now,
            });
            b.tokens = (b.tokens + (now - b.at).as_secs_f64() / every.as_secs_f64()).min(burst);
            b.at = now;
            if b.tokens < 1.0 {
                let wait = every.mul_f64(1.0 - b.tokens);
                return Err(Deny::Rate(wait.max(Duration::from_secs(1))));
            }
            b.tokens -= 1.0;
        }
        let counted = kind.has_outcome() && kind != Kind::Api;
        if counted {
            ip_state.in_flight += 1;
        }

        if let Some(l) = &login
            && let Some(acct) = st.accounts.get_mut(&(site.clone(), l.clone()))
        {
            acct.last_seen = Some(now);
            acct.failures.expire(now);
            let known = acct
                .known
                .iter()
                .any(|(k, t)| *k == key && now - *t < KNOWN_IP_TTL);
            if let Some(d) = acct.failures.blocked(now)
                && !known
            {
                if counted && let Some(s) = st.ips.get_mut(&(site.clone(), key)) {
                    s.in_flight = s.in_flight.saturating_sub(1);
                }
                return Err(Deny::AccountLocked(d));
            }
        }
        Ok(Some(Attempt {
            throttle: self.clone(),
            site: site.clone(),
            ip: key,
            raw_ip: ip,
            login,
            counted,
        }))
    }

    /// Records what Odoo said about an attempt's credentials.
    pub fn outcome(&self, s: &Settings, attempt: &Attempt, success: bool, now: Instant) {
        let mut guard = self.state.lock().expect("not poisoned");
        let st = &mut *guard;
        let site = &attempt.site;
        if success {
            if let Some(ip) = st.ips.get_mut(&(site.clone(), attempt.ip)) {
                // Only failures for this login name. A 2FA code has none (the form carries
                // only the code), so a 2FA success clears nothing: otherwise logging into
                // one's own 2FA account would wipe the guesses at someone else's code.
                if attempt.login.is_some() {
                    ip.failures.recent.retain(|(_, l)| *l != attempt.login);
                }
                if let Some(l) = &attempt.login
                    && let Some(f) = ip.learn(l, now)
                {
                    info!(
                        site = %site, client = %attempt.raw_ip, accounts = ip.accounts.len(), factor = f,
                        "shared address (several accounts log in from it): its login limits are raised"
                    );
                }
            }
            if let Some(l) = &attempt.login {
                let acct = st.accounts.entry((site.clone(), l.clone())).or_default();
                acct.last_seen = Some(now);
                acct.known
                    .retain(|(k, t)| *k != attempt.ip && now - *t < KNOWN_IP_TTL);
                acct.known.push((attempt.ip, now));
                if acct.known.len() > KNOWN_IPS {
                    acct.known.remove(0);
                }
            }
            return;
        }
        let ip_state = st.ips.entry((site.clone(), attempt.ip)).or_default();
        let factor = ip_state.factor(now);
        let threshold = s.ip_failures * factor;
        if let Some(d) = ip_state
            .failures
            .record(now, attempt.login.as_deref(), threshold)
        {
            warn!(
                site = %site, client = %attempt.raw_ip, login = attempt.login.as_deref().unwrap_or("-"),
                block_secs = d.as_secs(), failures = threshold,
                shared_accounts = ip_state.accounts.len(),
                "blocking login attempts from this address after repeated failures"
            );
        }
        if let Some(l) = &attempt.login {
            let acct = st.accounts.entry((site.clone(), l.clone())).or_default();
            acct.last_seen = Some(now);
            if let Some(d) = acct.failures.record(now, None, s.login_failures) {
                warn!(
                    site = %site, login = %l, last_client = %attempt.raw_ip, lock_secs = d.as_secs(),
                    failures = s.login_failures,
                    "locking login attempts for this account after repeated failures (addresses that logged in before are exempt)"
                );
            }
        }
    }
}

impl Throttle {
    /// Addresses whose login limits are raised because several accounts log in from them
    /// (counted per site), for `/metrics`.
    pub fn shared_addresses(&self, now: Instant) -> usize {
        let mut st = self.state.lock().expect("not poisoned");
        st.ips
            .values_mut()
            .map(|s| s.factor(now))
            .filter(|&f| f > 1)
            .count()
    }
}

impl State {
    fn maybe_prune(&mut self, now: Instant) {
        let due = self.last_prune.is_none_or(|t| now - t > PRUNE_EVERY);
        let full = self.ips.len() > MAX_ENTRIES || self.accounts.len() > MAX_ENTRIES;
        if !due && !full {
            return;
        }
        self.last_prune = Some(now);
        self.ips.retain(|_, s| {
            s.accounts.retain(|(_, t)| now - *t < SHARED_TTL);
            !(s.failures.idle(now)
                && s.in_flight == 0
                && s.accounts.is_empty()
                && s.last_seen.is_none_or(|t| now - t > WINDOW))
        });
        self.accounts.retain(|_, a| {
            a.known.retain(|(_, t)| now - *t < KNOWN_IP_TTL);
            !(a.failures.idle(now) && a.known.is_empty())
        });
        // Still too many (an attacker cycling addresses): drop the longest-idle unblocked ones.
        fn shrink<K: Clone + Eq + std::hash::Hash, V>(
            map: &mut HashMap<K, V>,
            now: Instant,
            keep: impl Fn(&V) -> bool,
            seen: impl Fn(&V) -> Option<Instant>,
        ) {
            if map.len() <= MAX_ENTRIES {
                return;
            }
            let mut idle: Vec<(Instant, K)> = map
                .iter()
                .filter(|(_, v)| !keep(v))
                .map(|(k, v)| (seen(v).unwrap_or(now), k.clone()))
                .collect();
            idle.sort_by_key(|(t, _)| *t);
            let excess = map.len() - MAX_ENTRIES * 9 / 10;
            for (_, k) in idle.into_iter().take(excess) {
                map.remove(&k);
            }
        }
        // What was learned from successful logins is kept: an attacker cycling addresses
        // can't make Janus forget the offices (and can't add any without real logins).
        shrink(
            &mut self.ips,
            now,
            |s| s.failures.blocked(now).is_some() || s.in_flight > 0 || !s.accounts.is_empty(),
            |s| s.last_seen,
        );
        shrink(
            &mut self.accounts,
            now,
            |a| a.failures.blocked(now).is_some(),
            |a| a.last_seen,
        );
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
            requests_per_minute: 0,
            max_concurrent: 0,
            max_connections: 0,
            block_scanners: false,
            not_found_per_minute: 0,
        }
    }

    fn site() -> Arc<str> {
        "erp.test".into()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// One attempt from `from` for `login` that fails (or succeeds).
    fn attempt(
        t: &Arc<Throttle>,
        from: &str,
        login: &str,
        ok: bool,
        now: Instant,
    ) -> Result<(), Deny> {
        let s = settings();
        let a = t
            .check(&s, &site(), ip(from), Kind::Login, Some(login), now)?
            .expect("throttled");
        t.outcome(&s, &a, ok, now);
        Ok(())
    }

    #[test]
    fn ip_blocks_escalate_and_expire() {
        let t = Arc::new(Throttle::default());
        let mut now = Instant::now();
        // A different login each time, so only the per-IP limit is involved.
        let counter = std::cell::Cell::new(0);
        let next = || {
            counter.set(counter.get() + 1);
            counter.get()
        };
        for _ in 0..5 {
            attempt(&t, "203.0.113.7", &format!("user{}", next()), false, now).unwrap();
        }
        assert_eq!(
            attempt(&t, "203.0.113.7", "other", false, now),
            Err(Deny::IpBlocked(BLOCKS[0]))
        );
        // Another address and another site are unaffected.
        attempt(&t, "203.0.113.8", &format!("user{}", next()), false, now).unwrap();
        let s = settings();
        assert!(
            t.check(
                &s,
                &"shop.test".into(),
                ip("203.0.113.7"),
                Kind::Login,
                None,
                now
            )
            .is_ok()
        );

        now += BLOCKS[0] + Duration::from_secs(1);
        for _ in 0..5 {
            attempt(&t, "203.0.113.7", &format!("user{}", next()), false, now).unwrap();
        }
        assert_eq!(
            attempt(&t, "203.0.113.7", &format!("user{}", next()), false, now),
            Err(Deny::IpBlocked(BLOCKS[1]))
        );

        // A day later escalation starts over.
        now += LEVEL_RESET + BLOCKS[1];
        for _ in 0..5 {
            attempt(&t, "203.0.113.7", &format!("user{}", next()), false, now).unwrap();
        }
        assert_eq!(
            attempt(&t, "203.0.113.7", &format!("user{}", next()), false, now),
            Err(Deny::IpBlocked(BLOCKS[0]))
        );
    }

    #[test]
    fn failures_outside_the_window_and_successes_reset() {
        let t = Arc::new(Throttle::default());
        let mut now = Instant::now();
        for _ in 0..4 {
            attempt(&t, "198.51.100.1", "a", false, now).unwrap();
        }
        now += WINDOW + Duration::from_secs(1);
        for _ in 0..4 {
            attempt(&t, "198.51.100.1", "a", false, now).unwrap();
        }
        attempt(&t, "198.51.100.1", "a", true, now).unwrap();
        for _ in 0..4 {
            attempt(&t, "198.51.100.1", "a", false, now).unwrap();
        }
        attempt(&t, "198.51.100.1", "a", false, now).unwrap(); // 5th: blocks
        assert!(matches!(
            attempt(&t, "198.51.100.1", "a", false, now),
            Err(Deny::IpBlocked(_))
        ));
    }

    #[test]
    fn own_account_success_does_not_clear_guesses() {
        let t = Arc::new(Throttle::default());
        let now = Instant::now();
        for _ in 0..2 {
            for i in 0..2 {
                attempt(&t, "198.51.100.9", &format!("victim{i}"), false, now).unwrap();
            }
            // The attacker logs into their own portal account in between.
            attempt(&t, "198.51.100.9", "attacker", true, now).unwrap();
        }
        attempt(&t, "198.51.100.9", "victim0", false, now).unwrap(); // 5th failure
        assert!(matches!(
            attempt(&t, "198.51.100.9", "victim1", false, now),
            Err(Deny::IpBlocked(_))
        ));
    }

    #[test]
    fn own_2fa_success_does_not_clear_code_guesses() {
        // Found against Odoo 19: 2FA attempts carry no login name, and a success used to
        // clear every failure without one.
        let t = Arc::new(Throttle::default());
        let (s, now, from) = (settings(), Instant::now(), ip("198.51.100.7"));
        let totp = |ok: bool| -> Result<(), Deny> {
            let a = t
                .check(&s, &site(), from, Kind::Totp, None, now)?
                .expect("throttled");
            t.outcome(&s, &a, ok, now);
            Ok(())
        };
        for _ in 0..4 {
            totp(false).unwrap(); // the victim's code
        }
        totp(true).unwrap(); // the attacker's own account
        totp(false).unwrap(); // 5th wrong code
        assert!(matches!(totp(false), Err(Deny::IpBlocked(_))));
    }

    #[test]
    fn shared_addresses_get_more_room() {
        let t = Arc::new(Throttle::default());
        let mut now = Instant::now();
        let office = "203.0.113.50";
        // 4 colleagues: not yet shared (an attacker with a few portal accounts isn't either).
        for i in 0..4 {
            attempt(&t, office, &format!("staff{i}"), true, now).unwrap();
        }
        for i in 0..4 {
            attempt(&t, office, &format!("typo{i}"), false, now).unwrap();
        }
        assert!(matches!(attempt(&t, office, "typo", false, now), Ok(())));
        assert!(matches!(
            attempt(&t, office, "typo", false, now),
            Err(Deny::IpBlocked(_))
        ));

        // The 5th colleague (a day later): ×2, 10 failures.
        now += LEVEL_RESET + BLOCKS[0];
        attempt(&t, office, "staff4", true, now).unwrap();
        attempt(&t, office, "Staff4", true, now).unwrap(); // the same account
        for i in 0..10 {
            attempt(&t, office, &format!("typo{i}"), false, now).unwrap();
        }
        assert!(matches!(
            attempt(&t, office, "typo", false, now),
            Err(Deny::IpBlocked(_))
        ));

        // 40 colleagues (over the morning): capped at ×4, 20 failures.
        now += LEVEL_RESET + BLOCKS[1];
        for i in 0..40 {
            attempt(&t, office, &format!("staff{i}"), true, now).unwrap();
            now += Duration::from_secs(3);
        }
        for i in 0..20 {
            attempt(&t, office, &format!("typo{i}"), false, now).unwrap();
        }
        assert!(matches!(
            attempt(&t, office, "typo", false, now),
            Err(Deny::IpBlocked(_))
        ));
        assert_eq!(t.shared_addresses(now), 1);

        // Kept while idle (pruning), forgotten 30 days after the last login.
        now += LEVEL_RESET + BLOCKS[2];
        t.state.lock().unwrap().maybe_prune(now);
        for i in 0..20 {
            attempt(&t, office, &format!("typo{i}"), false, now).unwrap();
        }
        now += SHARED_TTL;
        t.state.lock().unwrap().maybe_prune(now);
        assert_eq!(t.shared_addresses(now), 0);
        for i in 0..5 {
            attempt(&t, office, &format!("typo{i}"), false, now).unwrap();
        }
        assert!(matches!(
            attempt(&t, office, "typo", false, now),
            Err(Deny::IpBlocked(_))
        ));
    }

    #[test]
    fn shared_addresses_log_in_faster() {
        let t = Arc::new(Throttle::default());
        let s = settings();
        let mut now = Instant::now();
        let try_login = |from: &str, now| {
            t.check(&s, &site(), ip(from), Kind::Login, None, now)
                .map(drop)
        };
        // A plain address: 20 login forms at once.
        for _ in 0..20 {
            try_login("198.51.100.20", now).unwrap();
        }
        assert!(matches!(
            try_login("198.51.100.20", now),
            Err(Deny::Rate(_))
        ));
        // An office with 15 accounts (learned over days): 80 at once, then one per 0.75 s.
        for i in 0..15 {
            attempt(&t, "198.51.100.21", &format!("staff{i}"), true, now).unwrap();
            now += Duration::from_secs(3600);
        }
        for _ in 0..80 {
            try_login("198.51.100.21", now).unwrap();
        }
        assert!(matches!(
            try_login("198.51.100.21", now),
            Err(Deny::Rate(_))
        ));
        try_login("198.51.100.21", now + Duration::from_millis(750)).unwrap();
        // Password resets aren't raised.
        let reset = |from: &str| {
            t.check(&s, &site(), ip(from), Kind::ResetPassword, None, now)
                .map(drop)
        };
        for _ in 0..5 {
            reset("198.51.100.21").unwrap();
        }
        assert!(matches!(reset("198.51.100.21"), Err(Deny::Rate(_))));
    }

    #[test]
    fn ipv6_counts_per_64_and_allowlist_is_exempt() {
        let t = Arc::new(Throttle::default());
        let now = Instant::now();
        for i in 1..=5 {
            attempt(&t, &format!("2001:db8:1:2::{i}"), "x", false, now).unwrap();
        }
        assert!(matches!(
            attempt(&t, "2001:db8:1:2:ffff::1", "x", false, now),
            Err(Deny::IpBlocked(_))
        ));
        attempt(&t, "2001:db8:1:3::1", "x", false, now).unwrap();
        let s = settings();
        for _ in 0..50 {
            assert!(
                t.check(&s, &site(), ip("10.1.2.3"), Kind::Login, Some("x"), now)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn account_lock_spares_known_addresses() {
        let t = Arc::new(Throttle::default());
        let now = Instant::now();
        // The real user logs in from the office once.
        attempt(&t, "192.0.2.10", "Alice@Example.com", true, now).unwrap();
        // A botnet tries alice's password from many addresses, 2 tries each.
        for i in 0..5 {
            for _ in 0..2 {
                attempt(
                    &t,
                    &format!("203.0.113.{i}"),
                    "alice@example.com",
                    false,
                    now,
                )
                .unwrap();
            }
        }
        assert_eq!(
            attempt(&t, "203.0.113.99", "ALICE@example.com", false, now),
            Err(Deny::AccountLocked(BLOCKS[0]))
        );
        // Alice, from the office, still gets in; other accounts aren't affected.
        attempt(&t, "192.0.2.10", "alice@example.com", true, now).unwrap();
        attempt(&t, "203.0.113.99", "bob@example.com", false, now).unwrap();
    }

    #[test]
    fn rate_limits_and_in_flight() {
        let t = Arc::new(Throttle::default());
        let s = settings();
        let mut now = Instant::now();
        for _ in 0..5 {
            drop(
                t.check(
                    &s,
                    &site(),
                    ip("192.0.2.1"),
                    Kind::ResetPassword,
                    Some("a"),
                    now,
                )
                .unwrap(),
            );
        }
        let Err(Deny::Rate(wait)) =
            t.check(&s, &site(), ip("192.0.2.1"), Kind::ResetPassword, None, now)
        else {
            panic!("not rate limited");
        };
        assert!(
            wait > Duration::from_secs(170) && wait <= Duration::from_secs(180),
            "{wait:?}"
        );
        now += Duration::from_secs(181);
        assert!(
            t.check(&s, &site(), ip("192.0.2.1"), Kind::ResetPassword, None, now)
                .is_ok()
        );

        // Parallel logins: at most `ip_failures` in flight while none has an outcome yet.
        let held: Vec<_> = (0..5)
            .map(|_| {
                t.check(&s, &site(), ip("192.0.2.2"), Kind::Login, None, now)
                    .unwrap()
            })
            .collect();
        assert_eq!(
            t.check(&s, &site(), ip("192.0.2.2"), Kind::Login, None, now)
                .err(),
            Some(Deny::Rate(Duration::from_secs(1)))
        );
        drop(held);
        assert!(
            t.check(&s, &site(), ip("192.0.2.2"), Kind::Login, None, now)
                .is_ok()
        );
        // API calls aren't rate limited or capped in flight.
        let api: Vec<_> = (0..100)
            .map(|_| {
                t.check(&s, &site(), ip("192.0.2.3"), Kind::Api, None, now)
                    .unwrap()
            })
            .collect();
        assert_eq!(api.len(), 100);
    }

    #[test]
    fn state_stays_bounded() {
        let t = Arc::new(Throttle::default());
        let s = settings();
        let now = Instant::now();
        for i in 0..(MAX_ENTRIES as u32 + 5_000) {
            let a = IpAddr::from(std::net::Ipv4Addr::from(0x0b00_0000 + i));
            drop(t.check(&s, &site(), a, Kind::Api, None, now));
        }
        assert!(t.state.lock().unwrap().ips.len() <= MAX_ENTRIES + 1);
    }
}
