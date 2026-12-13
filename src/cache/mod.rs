//! In-memory cache for Odoo's static files and versioned asset bundles (`/web/assets/*`,
//! `/web/static/*`, `/<module>/static/*`), shared by all sites (keys include the site).
//!
//! What's stored follows Odoo's own headers: a `200` with `Cache-Control: public` and a
//! `max-age`, no `Set-Cookie`, no `Vary` beyond `Accept-Encoding`, not already encoded.
//! Each entry keeps the identity body and, once computed in the background, brotli and
//! gzip variants at the highest setting; until then, hits are compressed on the fly.
//!
//! Replacement: LRU, bounded by `[cache] memory` (bytes of bodies and headers).
//! TODO: LFU / W-TinyLFU policies.
//!
//! Coalescing: concurrent misses for one key send one request to Odoo. The first becomes the
//! [`Leader`]; the others wait for what it stores ([`Cache::join`]).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Response, StatusCode};
use tokio::sync::watch;

use crate::body::{self, Body};
use crate::compress::{self, Encoding};

/// Longest a response is kept, whatever its `max-age`.
const MAX_TTL: Duration = Duration::from_secs(365 * 86_400);

/// Cache key: site name and path with query.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    pub site: Arc<str>,
    pub path_and_query: String,
}

/// A cached response.
pub struct Entry {
    pub status: StatusCode,
    /// End-to-end headers as sent to clients (already rewritten by `to_client`), without
    /// `Content-Length`.
    pub headers: HeaderMap,
    pub body: Bytes,
    expires: Instant,
    variants: Mutex<Variants>,
}

#[derive(Default)]
struct Variants {
    br: Option<Bytes>,
    gzip: Option<Bytes>,
}

impl Entry {
    fn size(&self) -> usize {
        let v = self.variants.lock().expect("not poisoned");
        let headers: usize = self
            .headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len() + 32)
            .sum();
        self.body.len()
            + v.br.as_ref().map_or(0, Bytes::len)
            + v.gzip.as_ref().map_or(0, Bytes::len)
            + headers
            + 256
    }

    fn variant(&self, enc: Encoding) -> Option<Bytes> {
        let v = self.variants.lock().expect("not poisoned");
        match enc {
            Encoding::Br => v.br.clone(),
            Encoding::Gzip => v.gzip.clone(),
        }
    }

    /// Builds the response for a client. `enc`: what the client accepts.
    pub fn respond(
        &self,
        method: &Method,
        req_headers: &HeaderMap,
        enc: Option<Encoding>,
    ) -> Response<Body> {
        let mut headers = self.headers.clone();
        if let Some(etag) = headers.get(header::ETAG)
            && if_none_match(req_headers, etag)
        {
            let mut resp = Response::new(body::empty());
            *resp.status_mut() = StatusCode::NOT_MODIFIED;
            for name in [
                header::ETAG,
                header::CACHE_CONTROL,
                header::VARY,
                header::EXPIRES,
                header::LAST_MODIFIED,
            ] {
                for v in headers.get_all(&name) {
                    resp.headers_mut().append(name.clone(), v.clone());
                }
            }
            return resp;
        }
        let compressible =
            compress::compressible_type(&headers) && self.body.len() as u64 >= compress::MIN_SIZE;
        let precompressed = enc
            .filter(|_| compressible)
            .and_then(|e| Some((e, self.variant(e)?)));
        let on_the_fly = precompressed.is_none();
        let body = match precompressed {
            Some((e, bytes)) => {
                compress::mark_encoded(&mut headers, e, Some(bytes.len()));
                bytes
            }
            None => {
                headers.insert(header::CONTENT_LENGTH, HeaderValue::from(self.body.len()));
                self.body.clone()
            }
        };
        let mut resp = Response::new(if *method == Method::HEAD {
            body::empty()
        } else {
            body::full(body)
        });
        *resp.status_mut() = self.status;
        *resp.headers_mut() = headers;
        if on_the_fly {
            // Variant not ready yet (or client wants identity): compress on the fly if useful.
            return compress::apply(resp, method, enc);
        }
        resp
    }
}

/// `If-None-Match` against an ETag (weak comparison, as for GET).
fn if_none_match(req: &HeaderMap, etag: &HeaderValue) -> bool {
    let strip = |s: &str| s.trim().trim_start_matches("W/").to_owned();
    let Ok(etag) = etag.to_str() else {
        return false;
    };
    let etag = strip(etag);
    req.get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim() == "*" || strip(t) == etag)
}

/// How long a response from Odoo may be cached; `None`: not cacheable.
pub fn ttl(status: StatusCode, headers: &HeaderMap) -> Option<Duration> {
    if status != StatusCode::OK
        || headers.contains_key(header::SET_COOKIE)
        || headers.contains_key(header::CONTENT_ENCODING)
        || headers.contains_key(header::CONTENT_RANGE)
    {
        return None;
    }
    let vary_ok = headers
        .get_all(header::VARY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .all(|v| v.trim().eq_ignore_ascii_case("accept-encoding") || v.trim().is_empty());
    if !vary_ok {
        return None;
    }
    let mut public = false;
    let mut max_age = None;
    for v in headers.get_all(header::CACHE_CONTROL) {
        let Ok(v) = v.to_str() else { return None };
        for d in v.split(',') {
            let d = d.trim().to_ascii_lowercase();
            match d.split_once('=') {
                Some(("s-maxage" | "max-age", n)) => {
                    let n: u64 = n.trim_matches('"').parse().ok()?;
                    // s-maxage (shared caches) wins over max-age.
                    if d.starts_with("s-maxage") || max_age.is_none() {
                        max_age = Some(n);
                    }
                }
                _ => match d.as_str() {
                    "public" => public = true,
                    "private" | "no-store" | "no-cache" => return None,
                    _ => {}
                },
            }
        }
    }
    let secs = max_age.filter(|n| public && *n > 0)?;
    Some(Duration::from_secs(secs).min(MAX_TTL))
}

/// Whether a request may be answered from (or fill) the cache: GET/HEAD, no `Range`, and a
/// path that's already canonical, so `/web/static/../content/42` can never be stored as a
/// static file (Odoo would serve `/web/content/42`, which depends on the session).
pub fn request_cacheable(method: &Method, path: &str, headers: &HeaderMap) -> bool {
    (method == Method::GET || method == Method::HEAD)
        && !headers.contains_key(header::RANGE)
        && !headers.contains_key(header::AUTHORIZATION)
        && canonical(path)
}

fn canonical(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains('%')
        && !path.contains('\\')
        && !path.contains("//")
        && path.split('/').skip(1).all(|seg| seg != "." && seg != "..")
}

/// The cache. `None` capacity (memory = 0) makes every lookup miss without locking.
pub struct Cache {
    cap: usize,
    /// Largest single entry (bodies plus variants).
    max_entry: usize,
    inner: Mutex<Lru>,
    /// Misses being fetched from Odoo right now. Locked before `inner`, never after.
    flights: Mutex<HashMap<Key, watch::Receiver<Landed>>>,
    /// Keys whose last answer couldn't be stored, until when: misses for them go straight to
    /// Odoo instead of waiting for each other (Varnish's "hit-for-miss").
    passes: Mutex<HashMap<Key, Instant>>,
}

/// How long a key whose answer couldn't be stored skips coalescing.
const PASS_FOR: Duration = Duration::from_secs(60);
/// Most keys remembered that way (scanners asking for missing files make many).
const MAX_PASSES: usize = 4096;

/// How a leader's fetch ended, as its followers see it.
#[derive(Clone)]
pub enum Landed {
    Pending,
    /// Stored: answer from this entry.
    Stored(Arc<Entry>),
    /// Odoo's answer can't be shared (not cacheable, too big): ask Odoo yourself.
    NotStored,
    /// The leader went away without an answer (its client left, it was refused, Odoo failed
    /// for it): one of the followers takes over.
    Abandoned,
}

/// What a miss does: answer from an entry stored meanwhile, fetch for everyone, wait, or
/// (its answers can't be stored lately) just go to Odoo.
pub enum Join {
    Hit(Arc<Entry>),
    Lead(Leader),
    Follow(watch::Receiver<Landed>),
    Pass,
}

/// The request fetching a key for everyone. Dropped without [`Leader::land`]: abandoned.
pub struct Leader {
    cache: Arc<Cache>,
    key: Key,
    tx: watch::Sender<Landed>,
}

impl Leader {
    /// Tells the followers how it went.
    pub fn land(self, how: Landed) {
        if matches!(how, Landed::NotStored) {
            self.cache.pass(&self.key);
        }
        self.tx.send_replace(how);
        // Drop removes the flight; `send_replace` above makes Drop's own send a no-op.
    }
}

impl Drop for Leader {
    fn drop(&mut self) {
        self.tx.send_if_modified(|l| {
            if matches!(l, Landed::Pending) {
                *l = Landed::Abandoned;
                true
            } else {
                false
            }
        });
        let mut flights = self.cache.flights.lock().expect("not poisoned");
        if flights
            .get(&self.key)
            .is_some_and(|rx| rx.same_channel(&self.tx.subscribe()))
        {
            flights.remove(&self.key);
        }
    }
}

/// Waits for the leader; `Abandoned` if it vanished.
pub async fn follow(mut rx: watch::Receiver<Landed>) -> Landed {
    match rx.wait_for(|l| !matches!(l, Landed::Pending)).await {
        Ok(l) => l.clone(),
        Err(_) => Landed::Abandoned,
    }
}

#[derive(Default)]
struct Lru {
    map: HashMap<Key, (Arc<Entry>, u64)>,
    order: BTreeMap<u64, Key>,
    tick: u64,
    used: usize,
}

impl Lru {
    fn touch(&mut self, key: &Key) {
        self.tick += 1;
        let tick = self.tick;
        if let Some((_, t)) = self.map.get_mut(key) {
            self.order.remove(t);
            *t = tick;
            self.order.insert(tick, key.clone());
        }
    }

    fn remove(&mut self, key: &Key) {
        if let Some((e, t)) = self.map.remove(key) {
            self.order.remove(&t);
            self.used = self.used.saturating_sub(e.size());
        }
    }
}

/// Stats for logs and (later) the dashboard.
#[derive(Debug, Clone, Copy, Default)]
pub struct Stats {
    pub entries: usize,
    pub bytes: usize,
}

impl Cache {
    pub fn new(cap: u64) -> Self {
        let cap = usize::try_from(cap).unwrap_or(usize::MAX);
        Self {
            cap,
            max_entry: (cap / 8).min(64 << 20),
            inner: Mutex::default(),
            flights: Mutex::default(),
            passes: Mutex::default(),
        }
    }

    /// After a miss: lead the fetch for `key`, follow the one under way, or (if one just
    /// landed) answer from what it stored.
    pub fn join(self: &Arc<Self>, key: &Key) -> Join {
        let mut flights = self.flights.lock().expect("not poisoned");
        if let Some(rx) = flights.get(key) {
            return Join::Follow(rx.clone());
        }
        {
            let mut passes = self.passes.lock().expect("not poisoned");
            match passes.get(key) {
                Some(until) if *until > Instant::now() => return Join::Pass,
                Some(_) => {
                    passes.remove(key);
                }
                None => {}
            }
        }
        // A leader stores before its flight is removed: no flight, but maybe an entry now.
        if let Some(e) = self.get(key) {
            return Join::Hit(e);
        }
        let (tx, rx) = watch::channel(Landed::Pending);
        flights.insert(key.clone(), rx);
        Join::Lead(Leader {
            cache: self.clone(),
            key: key.clone(),
            tx,
        })
    }

    /// Remembers that `key`'s answer couldn't be stored.
    fn pass(&self, key: &Key) {
        let now = Instant::now();
        let mut passes = self.passes.lock().expect("not poisoned");
        if passes.len() >= MAX_PASSES {
            passes.retain(|_, until| *until > now);
            if passes.len() >= MAX_PASSES {
                passes.clear();
            }
        }
        passes.insert(key.clone(), now + PASS_FOR);
    }

    /// Fetches under way.
    #[cfg(test)]
    pub fn flights(&self) -> usize {
        self.flights.lock().expect("not poisoned").len()
    }

    pub fn enabled(&self) -> bool {
        self.cap > 0
    }

    /// Largest body worth reading in full to cache it.
    pub fn max_body(&self) -> usize {
        // Room for the two compressed variants too.
        self.max_entry / 2
    }

    pub fn get(&self, key: &Key) -> Option<Arc<Entry>> {
        if !self.enabled() {
            return None;
        }
        let mut lru = self.inner.lock().expect("not poisoned");
        let entry = lru.map.get(key).map(|(e, _)| e.clone())?;
        if entry.expires <= Instant::now() {
            lru.remove(key);
            return None;
        }
        lru.touch(key);
        Some(entry)
    }

    /// Stores a response and returns the entry; the caller computes its variants.
    pub fn insert(
        &self,
        key: Key,
        status: StatusCode,
        mut headers: HeaderMap,
        body: Bytes,
        ttl: Duration,
    ) -> Option<Arc<Entry>> {
        if !self.enabled() || body.len() > self.max_body() {
            return None;
        }
        headers.remove(header::CONTENT_LENGTH);
        // Per-response headers that mustn't be replayed to other clients.
        for h in [
            header::DATE,
            header::AGE,
            HeaderName::from_static("x-request-id"),
        ] {
            headers.remove(h);
        }
        let entry = Arc::new(Entry {
            status,
            headers,
            body,
            expires: Instant::now() + ttl,
            variants: Mutex::default(),
        });
        let mut lru = self.inner.lock().expect("not poisoned");
        lru.remove(&key);
        lru.tick += 1;
        let tick = lru.tick;
        lru.used += entry.size();
        lru.map.insert(key.clone(), (entry.clone(), tick));
        lru.order.insert(tick, key);
        self.evict(&mut lru);
        Some(entry)
    }

    /// Adds precompressed variants to an entry (if it's still cached) and re-accounts it.
    pub fn add_variants(&self, key: &Key, entry: &Arc<Entry>, br: Bytes, gzip: Bytes) {
        let mut lru = self.inner.lock().expect("not poisoned");
        let Some((current, _)) = lru.map.get(key) else {
            return;
        };
        if !Arc::ptr_eq(current, entry) {
            return; // replaced meanwhile
        }
        let before = entry.size();
        {
            let mut v = entry.variants.lock().expect("not poisoned");
            // Keep a variant only if it's smaller.
            v.br = (br.len() < entry.body.len()).then_some(br);
            v.gzip = (gzip.len() < entry.body.len()).then_some(gzip);
        }
        lru.used = lru.used - before + entry.size();
        self.evict(&mut lru);
    }

    fn evict(&self, lru: &mut Lru) {
        while lru.used > self.cap {
            let Some((_, key)) = lru.order.pop_first() else {
                break;
            };
            if let Some((e, _)) = lru.map.remove(&key) {
                lru.used = lru.used.saturating_sub(e.size());
            }
        }
    }

    pub fn stats(&self) -> Stats {
        let lru = self.inner.lock().expect("not poisoned");
        Stats {
            entries: lru.map.len(),
            bytes: lru.used,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn ttl_rules() {
        let ok = StatusCode::OK;
        let year = Some(MAX_TTL);
        assert_eq!(
            ttl(
                ok,
                &hm(&[("cache-control", "public, max-age=31536000, immutable")])
            ),
            year
        );
        assert_eq!(
            ttl(ok, &hm(&[("cache-control", "public, max-age=604800")])),
            Some(Duration::from_secs(604_800))
        );
        assert_eq!(
            ttl(ok, &hm(&[("cache-control", "max-age=600")])),
            None,
            "not public"
        );
        assert_eq!(
            ttl(ok, &hm(&[("cache-control", "public, max-age=0")])),
            None
        );
        assert_eq!(
            ttl(
                ok,
                &hm(&[("cache-control", "public, no-cache, max-age=60")])
            ),
            None
        );
        assert_eq!(
            ttl(
                ok,
                &hm(&[("cache-control", "public, max-age=60, s-maxage=10")])
            ),
            Some(Duration::from_secs(10))
        );
        let cc = ("cache-control", "public, max-age=60");
        assert_eq!(ttl(ok, &hm(&[cc, ("set-cookie", "session_id=x")])), None);
        assert_eq!(ttl(ok, &hm(&[cc, ("vary", "Cookie")])), None);
        assert!(ttl(ok, &hm(&[cc, ("vary", "Accept-Encoding")])).is_some());
        assert_eq!(ttl(ok, &hm(&[cc, ("content-encoding", "gzip")])), None);
        assert_eq!(ttl(StatusCode::NOT_FOUND, &hm(&[cc])), None);
        assert_eq!(ttl(ok, &hm(&[])), None);
    }

    #[test]
    fn only_canonical_paths() {
        let get = Method::GET;
        let none = HeaderMap::new();
        assert!(request_cacheable(&get, "/web/static/img/Logo.png", &none));
        assert!(request_cacheable(
            &get,
            "/web/assets/1a2b/web.assets_web.min.js",
            &none
        ));
        for bad in [
            "/web/static/../content/42",
            "/web/static/./x",
            "/web/static//x",
            "/web/static/%2e%2e/content/42",
            "/web/static/..",
            "/web/static\\..\\content",
        ] {
            assert!(!request_cacheable(&get, bad, &none), "{bad}");
        }
        assert!(!request_cacheable(&Method::POST, "/web/static/x", &none));
        assert!(!request_cacheable(
            &get,
            "/web/static/x",
            &hm(&[("range", "bytes=0-10")])
        ));
    }

    fn key(p: &str) -> Key {
        Key {
            site: "erp.test".into(),
            path_and_query: p.into(),
        }
    }

    #[test]
    fn lru_eviction_and_expiry() {
        let cache = Cache::new(64 << 10);
        let body = Bytes::from(vec![b'x'; 3000]);
        let day = Duration::from_secs(86_400);
        for i in 0..40 {
            cache.insert(
                key(&format!("/{i}")),
                StatusCode::OK,
                HeaderMap::new(),
                body.clone(),
                day,
            );
            if i >= 1 {
                cache.get(&key("/0")); // keep /0 hot
            }
        }
        let s = cache.stats();
        assert!(s.bytes <= 64 << 10, "{s:?}");
        assert!(s.entries < 40);
        assert!(
            cache.get(&key("/0")).is_some(),
            "recently used entry evicted"
        );
        assert!(cache.get(&key("/1")).is_none(), "oldest entry kept");
        assert!(cache.get(&key("/39")).is_some());

        cache.insert(
            key("/short"),
            StatusCode::OK,
            HeaderMap::new(),
            body.clone(),
            Duration::ZERO,
        );
        assert!(cache.get(&key("/short")).is_none());
        assert!(
            Cache::new(0)
                .insert(key("/a"), StatusCode::OK, HeaderMap::new(), body, day)
                .is_none()
        );
    }

    #[tokio::test]
    async fn responses_from_entries() {
        use http_body_util::BodyExt;
        let cache = Cache::new(1 << 20);
        let text = Bytes::from("body { color: red } ".repeat(200));
        let headers = hm(&[
            ("content-type", "text/css"),
            ("etag", "\"v1\""),
            ("cache-control", "public, max-age=60"),
        ]);
        let e = cache
            .insert(
                key("/a.css"),
                StatusCode::OK,
                headers,
                text.clone(),
                Duration::from_secs(60),
            )
            .unwrap();

        // Variant not ready: compressed on the fly.
        let r = e.respond(&Method::GET, &HeaderMap::new(), Some(Encoding::Br));
        assert_eq!(r.headers()[header::CONTENT_ENCODING], "br");
        let streamed = r.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(compress::tests::decode(&streamed, Encoding::Br), text);

        let br = compress::compress_bytes(&text, Encoding::Br);
        let gz = compress::compress_bytes(&text, Encoding::Gzip);
        cache.add_variants(&key("/a.css"), &e, br.clone(), gz);
        let r = e.respond(&Method::GET, &HeaderMap::new(), Some(Encoding::Br));
        assert_eq!(
            r.headers()[header::CONTENT_LENGTH],
            br.len().to_string().as_str()
        );
        assert_eq!(r.headers()[header::ETAG], "W/\"v1\"");
        assert_eq!(r.into_body().collect().await.unwrap().to_bytes(), br);

        let r = e.respond(&Method::GET, &HeaderMap::new(), None);
        assert_eq!(
            r.headers()[header::CONTENT_LENGTH],
            text.len().to_string().as_str()
        );
        assert!(!r.headers().contains_key(header::CONTENT_ENCODING));

        let r = e.respond(
            &Method::GET,
            &hm(&[("if-none-match", "W/\"v1\"")]),
            Some(Encoding::Br),
        );
        assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
        let r = e.respond(&Method::HEAD, &HeaderMap::new(), Some(Encoding::Gzip));
        assert_eq!(r.headers()[header::CONTENT_ENCODING], "gzip");
        assert!(r.into_body().collect().await.unwrap().to_bytes().is_empty());
    }

    #[tokio::test]
    async fn concurrent_misses_follow_one_leader() {
        let cache = Arc::new(Cache::new(1 << 20));
        let k = key("/web/assets/a.js");
        let Join::Lead(leader) = cache.join(&k) else {
            panic!("first miss leads")
        };
        let Join::Follow(a) = cache.join(&k) else {
            panic!("second follows")
        };
        let Join::Follow(b) = cache.join(&k) else {
            panic!("third follows")
        };
        assert!(
            matches!(cache.join(&key("/other")), Join::Lead(_)),
            "per key"
        );
        let waiting = tokio::spawn(follow(a));
        let entry = cache
            .insert(
                k.clone(),
                StatusCode::OK,
                HeaderMap::new(),
                Bytes::from_static(b"x"),
                Duration::from_secs(60),
            )
            .unwrap();
        leader.land(Landed::Stored(entry));
        assert!(matches!(waiting.await.unwrap(), Landed::Stored(e) if e.body == "x"));
        assert!(matches!(follow(b).await, Landed::Stored(_)));
        assert_eq!(cache.flights(), 0);
        // Landed and stored: a late miss answers from the entry.
        assert!(matches!(cache.join(&k), Join::Hit(_)));
    }

    #[tokio::test]
    async fn a_vanished_leader_hands_over() {
        let cache = Arc::new(Cache::new(1 << 20));
        let k = key("/web/static/a.css");
        let Join::Lead(leader) = cache.join(&k) else {
            panic!()
        };
        let Join::Follow(rx) = cache.join(&k) else {
            panic!()
        };
        drop(leader);
        assert!(matches!(follow(rx).await, Landed::Abandoned));
        assert_eq!(cache.flights(), 0);
        let Join::Lead(next) = cache.join(&k) else {
            panic!("a follower takes over")
        };
        let Join::Follow(rx) = cache.join(&k) else {
            panic!()
        };
        next.land(Landed::NotStored);
        assert!(matches!(follow(rx).await, Landed::NotStored));
        assert!(
            matches!(cache.join(&k), Join::Pass),
            "not storable lately: straight to Odoo"
        );
        cache
            .passes
            .lock()
            .unwrap()
            .insert(k.clone(), Instant::now());
        assert!(
            matches!(cache.join(&k), Join::Lead(_)),
            "expired: lead again"
        );
    }
}
