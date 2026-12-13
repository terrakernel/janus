//! Odoo path classes. Every request falls into exactly one [`Route`].

use std::borrow::Cow;

/// A request path, and the same path as Odoo's router would see it (see [`normalize`]):
/// worked out once per request and shared by every check that needs it.
pub struct OdooPath<'a> {
    raw: &'a str,
    norm: Cow<'a, str>,
}

impl<'a> OdooPath<'a> {
    pub fn new(raw: &'a str) -> Self {
        Self {
            raw,
            norm: normalize(raw),
        }
    }

    /// Whether this is `target` (lowercase, normalized), with or without a website language
    /// prefix.
    pub fn is(&self, target: &str) -> bool {
        let p = &*self.norm;
        p == target || strip_lang(p) == Some(target)
    }
}

/// What kind of Odoo endpoint a request is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// `/websocket*` (Odoo 16+ bus) → gevent port, with upgrade.
    Websocket,
    /// `/longpolling/*` (Odoo ≤ 15 bus) → gevent port.
    Longpolling,
    /// `/web/assets/*`: versioned bundles.
    Assets,
    /// `/web/static/*`, `/<module>/static/*`.
    Static,
    /// `/web/database/*`, `/xmlrpc/db`, `/xmlrpc/2/db`: blocked unless allowlisted.
    DbManager,
    /// `/jsonrpc`: the `db` service is reachable here too, so the body is inspected.
    JsonRpc,
    /// Login, password reset, signup (throttled: see `auth`).
    Login,
    Default,
}

impl Route {
    /// Classifies a request path. Security-relevant classes (`DbManager`, `JsonRpc`) are
    /// matched on a normalized path, as Odoo's router would see it: percent-decoded,
    /// duplicate slashes and dot segments removed, case-insensitive, and with a leading
    /// website language segment (`/fr_FR/…`) ignored. So `/web//%64atabase/../database/manager`
    /// is still the database manager.
    #[cfg(test)]
    pub fn classify(raw_path: &str) -> Self {
        Self::of(&OdooPath::new(raw_path))
    }

    pub fn of(path: &OdooPath<'_>) -> Self {
        let p = &*path.norm;

        if is_db_manager(p) || strip_lang(p).is_some_and(is_db_manager) {
            return Self::DbManager;
        }
        if p == "/jsonrpc" || strip_lang(p) == Some("/jsonrpc") {
            return Self::JsonRpc;
        }
        // Routing classes below only pick a port or a cache policy; Odoo answers the same
        // whichever port it receives them on, so they match the raw path.
        let raw = path.raw;
        if raw.starts_with("/websocket") {
            Self::Websocket
        } else if raw.starts_with("/longpolling/") || raw == "/longpolling" {
            Self::Longpolling
        } else if raw.starts_with("/web/assets/") {
            Self::Assets
        } else if is_static(raw) {
            Self::Static
        } else if matches!(
            raw,
            "/web/login" | "/web/session/authenticate" | "/web/reset_password" | "/web/signup"
        ) {
            Self::Login
        } else {
            Self::Default
        }
    }
}

fn is_db_manager(p: &str) -> bool {
    p == "/web/database"
        || p.starts_with("/web/database/")
        || p == "/xmlrpc/db"
        || p == "/xmlrpc/2/db"
}

/// `/<module>/static/…`
fn is_static(p: &str) -> bool {
    let mut segs = p.split('/').skip(1);
    matches!((segs.next(), segs.next()), (Some(m), Some("static")) if !m.is_empty())
        && p.matches('/').count() >= 3
}

/// Drops a leading language segment (`/fr`, `/fr_fr`, `/pt-br`, `/sr@latin`), which Odoo's
/// website routing strips before matching. Input is already lowercase.
fn strip_lang(p: &str) -> Option<&str> {
    let rest = p.strip_prefix('/')?;
    let (seg, tail) = rest.split_once('/')?;
    let (base, script) = match seg.split_once('@') {
        Some((b, s)) => (b, Some(s)),
        None => (seg, None),
    };
    let (lang, region) = match base.split_once(['_', '-']) {
        Some((l, r)) => (l, Some(r)),
        None => (base, None),
    };
    let alpha = |s: &str, lo: usize, hi: usize| {
        (lo..=hi).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase())
    };
    let ok = alpha(lang, 2, 3)
        && region.is_none_or(|r| {
            (2..=4).contains(&r.len()) && r.bytes().all(|b| b.is_ascii_alphanumeric())
        })
        && script.is_none_or(|s| alpha(s, 2, 8));
    ok.then(|| &p[seg.len() + 1..]).filter(|_| !tail.is_empty())
}

/// A path only vulnerability scanners ask for: Odoo never serves it, and no website page,
/// attachment or redirect of a real site has it. Deliberately narrow (a false positive blocks
/// a real visitor): not generic `*.php` (migrated sites redirect old `/contact.php` links),
/// not `/wp-content/` (old image links), not words a website page could be named.
pub fn scanner_probe(raw: &str) -> bool {
    scanner_probe_path(&OdooPath::new(raw))
}

pub fn scanner_probe_path(path: &OdooPath<'_>) -> bool {
    let p = &*path.norm;
    let first = p[1..].split('/').next().unwrap_or("");
    (first.starts_with('.') && first != ".well-known")
        || matches!(
            first,
            "wp-admin"
                | "wp-login.php"
                | "wp-config.php"
                | "xmlrpc.php"
                | "phpmyadmin"
                | "cgi-bin"
                | "boaform"
                | "hnap1"
        )
        || p.starts_with("/vendor/phpunit")
}

/// Percent-decodes, lowercases, removes empty and `.` segments and resolves `..`.
/// Always returns a path starting with `/` and without a trailing slash (except `/`).
/// Most paths are already like that and are returned as they are.
fn normalize(raw: &str) -> Cow<'_, str> {
    if already_normal(raw) {
        Cow::Borrowed(raw)
    } else {
        Cow::Owned(normalize_slow(raw))
    }
}

/// Whether [`normalize`] would return `raw` unchanged: starts with `/`, plain lowercase
/// ASCII without `%` or `\`, no empty, `.` or `..` segments, no trailing slash.
fn already_normal(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.first() != Some(&b'/') {
        return false;
    }
    if b.len() == 1 {
        return true;
    }
    if b[b.len() - 1] == b'/' {
        return false;
    }
    for (i, &c) in b.iter().enumerate().skip(1) {
        if c == b'%' || c == b'\\' || !c.is_ascii() || c.is_ascii_uppercase() {
            return false;
        }
        let seg_start = b[i - 1] == b'/';
        if seg_start && c == b'/' {
            return false;
        }
        if seg_start && c == b'.' {
            let seg = b[i..].split(|&x| x == b'/').next().unwrap_or_default();
            if seg == b"." || seg == b".." {
                return false;
            }
        }
    }
    true
}

fn normalize_slow(raw: &str) -> String {
    let decoded = percent_decode(raw).to_lowercase();
    let mut segs: Vec<&str> = Vec::new();
    for seg in decoded.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            s => segs.push(s),
        }
    }
    let mut out = String::with_capacity(decoded.len() + 1);
    for s in &segs {
        out.push('/');
        out.push_str(s);
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fast_path_only_skips_paths_that_are_already_normal() {
        for p in [
            "/",
            "/web",
            "/web/login",
            "/web/static/src/x.js",
            "/a.b/c",
            "/.well-known/x",
            "/a/.b",
            "/a..b",
            "/x_y-z~1",
        ] {
            assert!(already_normal(p), "{p}");
            assert_eq!(normalize_slow(p), p);
        }
        for p in [
            "",
            "web",
            "/web/",
            "//web",
            "/web//login",
            "/./web",
            "/web/.",
            "/web/..",
            "/web/../x",
            "/WEB",
            "/w%65b",
            "/web\\login",
            "/wéb",
            "/a/./b",
        ] {
            assert!(!already_normal(p), "{p}");
        }
        // Generated paths over the characters that matter: whenever the fast path keeps a
        // path, the full normalization agrees.
        let alphabet: Vec<char> = "/./.%aA\\b1_-é~2".chars().collect();
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut kept = 0;
        for _ in 0..200_000 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let len = 1 + (seed >> 59) as usize;
            let mut p = String::from("/");
            let mut x = seed;
            for _ in 0..len {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                p.push(alphabet[(x >> 33) as usize % alphabet.len()]);
            }
            if already_normal(&p) {
                kept += 1;
                assert_eq!(normalize_slow(&p), p, "fast path kept {p:?}");
            }
            assert_eq!(normalize(&p), normalize_slow(&p), "{p:?}");
        }
        assert!(
            kept > 1000,
            "the generator should produce normal paths too ({kept})"
        );
    }

    #[test]
    fn scanner_probes_are_narrow() {
        for p in [
            "/.env",
            "/.env.production",
            "/.git/config",
            "/%2Eaws/credentials",
            "/./.ssh/id_rsa",
            "/WP-LOGIN.PHP",
            "/wp-admin/install.php",
            "/xmlrpc.php",
            "/phpMyAdmin/",
            "/cgi-bin/luci",
            "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
            "/boaform/admin/formLogin",
            "/HNAP1",
        ] {
            assert!(scanner_probe(p), "{p}");
        }
        // Real visitors can ask for these: old links on a migrated website, Odoo routes,
        // website pages, Outlook, security.txt.
        for p in [
            "/",
            "/odoo",
            "/.well-known/security.txt",
            "/contact.php",
            "/index.php",
            "/wp-content/uploads/logo.png",
            "/wp-includes/x.js",
            "/actuator",
            "/admin",
            "/autodiscover/autodiscover.xml",
            "/web/content/12/.htaccess",
            "/xmlrpc/2/common",
            "/shop/phpmyadmin-book",
        ] {
            assert!(!scanner_probe(p), "{p}");
        }
    }
    use Route::*;

    #[test]
    fn classes() {
        assert_eq!(Route::classify("/websocket"), Websocket);
        assert_eq!(Route::classify("/websocket/peek_notifications"), Websocket);
        assert_eq!(Route::classify("/longpolling/poll"), Longpolling);
        assert_eq!(
            Route::classify("/web/assets/1/web.assets_web.min.js"),
            Assets
        );
        assert_eq!(Route::classify("/web/static/img/logo.png"), Static);
        assert_eq!(Route::classify("/sale/static/src/x.js"), Static);
        assert_eq!(Route::classify("/static"), Default);
        assert_eq!(Route::classify("/web/login"), Login);
        assert_eq!(Route::classify("/jsonrpc"), JsonRpc);
        assert_eq!(Route::classify("/web"), Default);
        assert_eq!(Route::classify("/"), Default);
        assert_eq!(Route::classify("/web/databases-are-fun"), Default);
    }

    #[test]
    fn db_manager_evasions_are_caught() {
        for p in [
            "/web/database/manager",
            "/web/database/selector",
            "/web/database",
            "/web/database/",
            "/xmlrpc/db",
            "/xmlrpc/2/db",
            "/xmlrpc/2/db/",
            "//web//database/manager",
            "/web/%64atabase/manager",
            "/web%2Fdatabase/manager",
            "/WEB/Database/Manager",
            "/web/./database/manager",
            "/web/x/../database/manager",
            "/fr_FR/web/database/manager",
            "/fr/web/database/manager",
            "/sr@latin/web/database/manager",
            "/web\\database/manager",
        ] {
            assert_eq!(Route::classify(p), DbManager, "{p}");
        }
        for p in ["/jsonrpc/", "//jsonrpc", "/%6asonrpc", "/en_US/jsonrpc"] {
            assert_eq!(Route::classify(p), JsonRpc, "{p}");
        }
        assert_eq!(Route::classify("/shop/web/database/manager"), Default);
    }

    #[test]
    fn percent_decoding_edges() {
        assert_eq!(percent_decode("%41%"), "A%");
        assert_eq!(percent_decode("%4"), "%4");
        assert_eq!(percent_decode("%zz"), "%zz");
        assert_eq!(normalize("/a/../../b/"), "/b");
        assert_eq!(normalize(""), "/");
    }
}
