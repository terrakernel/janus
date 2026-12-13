# Janus
A reverse proxy built only for Odoo. It terminates TLS, works out of the box, and needs no nginx-style configuration.

**License:** MIT

## Philosophy: works out of the box
Janus is **not** a general-purpose proxy. It knows how Odoo works, so the things you normally write by hand in nginx (websocket routing, proxy headers, static caching, db manager lockdown, login rate limits) are built-in defaults.

- A minimal deployment needs only a domain and the Odoo address:
  ```sh
  janus --domain erp.example.com --odoo 127.0.0.1:8069
  ```
- Every default is safe for production. Configuration is for *overriding* defaults, not for making things work.
- Janus never asks for a "location block" or a regex. Overrides use Odoo concepts (e.g. "allow database manager from 10.0.0.0/8"), not HTTP plumbing.
- `janus check` validates the config and prints the **effective** settings (defaults plus overrides), so nothing is hidden.

## Goals
- Replace nginx as the proxy in front of Odoo, with zero to minimal configuration
- High performance, with measurable targets (see [Performance targets](#performance-targets))
- Modern TLS: TLS 1.3 with post-quantum hybrid key exchange by default
- Secure by default for an internet-facing Odoo

## Non-goals
- Being a general-purpose reverse proxy / load balancer
- Proxying arbitrary non-Odoo backends (beyond what Odoo deployments need)
- Search-engine crawling and indexing (`robots.txt`, `X-Robots-Tag`, `noindex`): Odoo's website module already manages them (Website › Configuration › Settings › SEO, per-page indexing), and on e-commerce sites the people who set them are Odoo's admins, not whoever runs Janus. Janus passes Odoo's answers through unchanged and adds no indexing headers of its own (decided 2026-12-13).

## Deployment topologies
Janus can run on the **same host** as Odoo or on a **separate host** (an edge or DMZ box in front of one or more Odoo servers). Its OS doesn't depend on Odoo's.

| | Same host | Separate host |
|---|---|---|
| Odoo address | `127.0.0.1:8069` (default) | e.g. `10.0.0.5:8069` |
| gevent/websocket port | probed on `127.0.0.1:8072` | probed on the same host, `10.0.0.5:8072` |
| `X-Accel-Redirect` filestore serving | on automatically (local filestore) | only if the filestore is mounted on the Janus host (NFS etc.); otherwise off |
| Janus → Odoo link | loopback, plain HTTP | whatever the operator chooses (see below) |
| Odoo must listen on | `127.0.0.1` only | private interface only, firewalled to accept **only** the Janus host |

Requirements when on a separate host:
- **Odoo must not be reachable except through Janus.** With `proxy_mode = True`, Odoo trusts `X-Forwarded-*` from any client, so a directly reachable Odoo lets anyone spoof their IP and skip Janus's throttling and admin path blocking. `janus check` warns if the upstream address isn't loopback or private (RFC 1918 / ULA).
- **Janus does not manage the security of the Janus → Odoo link.** Setups vary too much (loopback, private VLAN, WireGuard, a TLS terminator in front of Odoo), so this is the operator's network concern. Janus just follows the address:
  - `10.0.0.5:8069` or `http://10.0.0.5:8069` → plain HTTP (default; Odoo has no native TLS)
  - `https://odoo.internal:443` → TLS with standard certificate verification against the system trust store. The only extra knob is an optional `upstream_ca` file for internal or self-signed CAs.
  - No upstream mTLS, cert pinning, or other upstream TLS features are planned.
- **Health checks and connection pooling** matter more over a network: keepalive pool to upstream, active health checks, and a clear `502`/`503` page when Odoo is down.

## Supported OS
Janus can run on a different host than Odoo (see [Deployment topologies](#deployment-topologies)), so its OS doesn't depend on Odoo's. FreeBSD matters as an edge-box OS even though Odoo itself rarely runs on BSD.

| Tier | OS | Status |
|---|---|---|
| 1 | **Linux** (x86_64, aarch64) | Production. All features, tested in CI on every change. May use Linux-only optimizations (io_uring, kTLS, seccomp, `SO_REUSEPORT` + BPF steering). |
| 2 | **FreeBSD** (x86_64, aarch64) | Production. Tested in CI (VM runner); verified by hand on 15.2 (see Distribution). Same features except Linux-only optimizations; uses FreeBSD equivalents where they exist (`sendfile`, `SO_REUSEPORT_LB`, Capsicum later). |
| — | **macOS** | Development and testing only. Not supported in production. |
| — | **OpenBSD** | Not supported in v1. Reconsider once aws-lc (needed for PQC) is proven there and Rust's OpenBSD target matures (currently tier 3). pledge/unveil would be a nice fit then. |
| — | NetBSD, Windows | Not supported. |

Rule: all OS-specific code lives in the `platform` module behind `cfg(target_os)`, so adding or dropping an OS is a local change.

## Language and stack
- Rust, edition 2024. **MSRV = the latest stable Rust at the first release**, raised only in minor releases and stated in `Cargo.toml` (`rust-version`)
- **tokio**: async, multi-threaded runtime
- **hyper 1.x + hyper-util**: HTTP/1.1 + HTTP/2 server *and* upstream client (no axum; see [Architecture](#architecture))
- **tokio-rustls / rustls** with the **`aws-lc-rs`** provider: TLS 1.3 + X25519MLKEM768
- **tower**: selected middleware only (timeouts, concurrency limits)
- After v1: **h3 + h3-quinn** for HTTP/3

## Architecture

### Decision: hyper everywhere, no axum
- **Proxy data path → hyper directly.** A proxy needs full control: streaming bodies both ways, peeking at `/jsonrpc` bodies and replaying them, raw WebSocket tunneling (`hyper::upgrade` + `copy_bidirectional`, no frame decoding), hop-by-hop header handling, `X-Accel-Redirect` interception, and per-connection info (real IP, TLS version, PQC) passed in from the accept loop. Routing is a fixed set of Odoo path classes, so a router adds nothing.
- **Admin dashboard → hyper too.** It's small (about 5–10 routes, Basic auth, embedded static UI, SSE, `/metrics`), so a `match (method, path)` covers it. This gives one HTTP stack and one accept/shutdown/drain path, fewer dependencies, and a smaller attack surface.
- **Escape hatch:** if the admin UI ever grows into a real app, an axum `Router` (a tower `Service`) can be mounted on the admin listener only, with no restructuring.
- **Transport-agnostic core:** `JanusService` works on `http::Request`/`http::Response`, so an HTTP/3 listener (h3 + quinn) can feed the same service later.

### Request flow
```
                 ┌──────────────────────── public listeners ───────────────────────┐
 :80  ─────────► │ redirect → HTTPS, ACME HTTP-01 challenges                       │
 :443 ─────────► │ accept (tokio TcpListener)                                      │
                 │   → peer IP; Cloudflare range check / Authenticated Origin Pulls │
                 │   → rustls handshake (SNI → cert, ALPN h2/http1.1, PQC group)   │
                 │   → ConnInfo { real_ip, sni, tls_version, pqc, cf_headers }     │
                 │   → hyper_util auto::Builder (HTTP/1.1 + HTTP/2, upgrades)       │
                 │   → JanusService                                                │
                 │        1. throttle / connection limits (keyed on real_ip)       │
                 │        2. classify path → Route                                 │
                 │        3. admin path guard (+ /jsonrpc "service":"db" sniff)    │
                 │        4. cache lookup (static/assets only)                     │
                 │        5. upstream: pooled hyper client → Odoo :8069            │
                 │             └─ websocket/longpolling → Odoo :8072 (tunnel)       │
                 │        6. response: X-Accel-Redirect → filestore sendfile,      │
                 │           compression, security headers, cache fill            │
                 └─────────────────────────────────────────────────────────────────┘
 127.0.0.1:8099 ► admin listener: dashboard, /api/*, SSE, /metrics (Basic auth)
```

`Route` is a closed enum (`Websocket`, `Longpolling`, `Assets`, `Static`, `DbManager`, `JsonRpc`, `Login`, `Default`), so every Odoo path class is handled explicitly.

### Shared state and hot reload
- The active config, site table (hostname → site, exact entries plus a wildcard suffix index), TLS certificate resolver, route table, and Cloudflare IP ranges live in one immutable `Arc<Runtime>` behind `ArcSwap`.
- Sites can be added or removed through hot reload. Requests in flight and open websockets to a removed site finish; new requests for it get `421`.
- Reload (`SIGHUP` / config file change): parse → validate → build a new `Runtime` → swap atomically. In-flight requests keep the old `Arc` until they finish. An invalid config is rejected and the old one stays live.
- Metrics: lock-free counters and histograms shared by the proxy and admin listeners.
- Graceful shutdown: stop accepting, signal connections to close (HTTP/2 GOAWAY, `Connection: close`), drain with a deadline, including websocket tunnels.

### Module layout (initial)
```
src/
  main.rs          CLI (run, check, hash-password), tokio runtime builder ([runtime] settings, affinity)
  config/          TOML + CLI flags → validated Config; defaults; effective-config printer
  runtime.rs       Arc<Runtime> + ArcSwap; reload orchestration
  listener/        accept loops, ConnInfo, graceful shutdown/drain
  tls/             rustls config, SNI cert resolver, ACME, cert reload, enforcement modes
  cloudflare/      IP ranges (bundled + refresh), real client IP, Cloudflare-only mode
  site/            site table, hostname matching (exact + wildcard), per-site settings, 421 handling
  proxy/           JanusService, Route classification, header rewriting, upstream client
    websocket.rs   upgrade + bidirectional tunnel
    jsonrpc.rs     body peek for db-service blocking
    accel.rs       X-Accel-Redirect → filestore
  odoo/            version probe, gevent port discovery, health checks
  cache/           in-memory cache, policies (LRU / LFU / W-TinyLFU), cacheability rules
  throttle/        rate limits, sensitive-endpoint limits, abuse scoring, blocks
  compress/        brotli / gzip
  admin/           dashboard routes, Basic auth (argon2), SSE, /metrics, embedded UI
  metrics/         counters, histograms, exporters
  pages/           built-in error pages, per-site overrides, maintenance mode
  logging/         tracing setup, access/event log formats, file reopen on SIGUSR1
  platform/        OS-specific code: sendfile, socket options, privilege drop, sandboxing (Linux/FreeBSD)
```

---

## Odoo integration (built-in, no config needed)

### Upstream auto-discovery
- Given the Odoo HTTP address (default `127.0.0.1:8069`), Janus also probes the gevent/longpolling port (default `8072`, per-site `gevent_port`) at startup and every 30 s.
- Both bus generations are routed the same way, so routing needs no version probe:
  - Odoo 16+: `/websocket*` → gevent port, with WebSocket upgrade
  - Odoo ≤ 15: `/longpolling/*` → gevent port
- If the gevent port isn't reachable (e.g. `workers = 0` threaded mode), websocket and longpolling traffic falls back to the main port, and Janus logs a warning. It switches back when the port answers again.
- The Odoo version (`/web/webclient/version_info`) is probed for the dashboard only.
- **Implemented: Odoo version.** `POST /web/webclient/version_info` (JSON-RPC, `auth="none"`, the same route in Odoo 16 and 19; it answers without a database) → `result.server_version` (`19.0`, `17.0+e`, `saas~18.2`). Asked when a site starts, every 10 minutes, as soon as Odoo accepts connections again after being down (a restart is when an upgrade happens), and every 2 minutes while unknown; at most 5 s, in the background (never delays startup or a reload). Logged the first time ("Odoo version") and when it changes ("Odoo version changed", from/to); the last known version survives reloads, so a reload logs nothing and shows it straight away. A failed request keeps what was known (logged at `debug`). Only plain version strings are kept (letters, digits, `.+~-_`, ≤ 40 characters), since the value goes into a metrics label and the dashboard. Shown in the dashboard's sites table and as `janus_odoo_version_info{site,version} 1`. Verified with the release binary and fake Odoos: both sites' versions shown in light and dark mode; an "upgrade" (17.0+e stopped, 18.0+e started) noticed on the first probe after it came back; SIGHUP logged nothing new. Verified against a real Odoo 19 (podman image): `19.0-20261203` (the image's dated build) shown and in the metric.

### Proxy headers for `proxy_mode`
Set automatically on every upstream request:
- `X-Forwarded-For` (the real client IP; see [Cloudflare](#cloudflare))
- `X-Forwarded-Host`
- `X-Forwarded-Proto`
- `X-Real-IP`

`janus check` reminds the user that Odoo must run with `proxy_mode = True`. If possible, Janus also detects a missing `proxy_mode` at runtime (for example, wrong-scheme redirects coming back from upstream) and warns.

### `X-Accel-Redirect` / filestore serving
- When Odoo runs with `x_sendfile = True`, it answers downloads of files in its filestore (attachments, images, **and the `/web/assets/` bundles**, which are attachments too) with headers only: `Content-Length: 0`, `X-Sendfile: <data_dir>/filestore/<db>/<ab>/<sha1>` and `X-Accel-Redirect: /web/filestore/<db>/<ab>/<sha1>`. Files outside the filestore (addon `static/` files) are never handed over. Janus sends the file, so the Odoo worker is free as soon as it has checked access, instead of pushing the whole file through Python.
- **Implemented.** Nothing to switch on in Janus: when an answer carries `X-Accel-Redirect`, Janus sends the file.
  - **Where:** the site's `filestore` (the folder holding one folder per database). Unset: the root is taken from `X-Sendfile` minus `<db>/<ab>/<sha1>`, which works when Janus sees Odoo's paths (same machine, no container in between). If that folder doesn't exist on the Janus host, the download fails with `502` and a warning to set `filestore`.
  - **Safety:** only Odoo's own layout is accepted: `/web/filestore/<db>/<2 hex>/<40 hex>`, the directory being the hash's first two characters and `<db>` matching Odoo's database name rule (`^[A-Za-z0-9][A-Za-z0-9_.-]+$`). Anything else is refused (`502`, logged) before a file is touched, so no path can leave the filestore whatever the header says. The file is opened with `O_NOFOLLOW` and must be a regular file. `X-Sendfile`, `X-Accel-Redirect` and nginx's other `X-Accel-*` headers never reach the client (they reveal server paths).
  - **HTTP:** Janus answers `Range` itself (single ranges; `206`, `416`; `If-Range` against Odoo's `ETag`/`Last-Modified`; several ranges get the whole file), `HEAD` gets the headers, Odoo's `304` passes through. Odoo's other headers (`Content-Type`, `Content-Disposition`, `ETag`, `Cache-Control`) are kept. Compressible files (CSV, text, SVG, JSON…) are compressed like any response. Odoo's own non-success answers (`404` without access, …) pass through without any file being read.
  - **Cache:** a filestore file on a cacheable path (the asset bundles) goes into the cache exactly as if Odoo had sent the bytes, so bundles are still precompressed once (brotli 11) and served from memory. Without this the cache would either store Odoo's empty body or never cache bundles.
  - **No zero-copy:** with TLS the bytes must be encrypted in user space, so `sendfile(2)` doesn't apply (kernel TLS would allow it; not used). Files are read in 256 KiB chunks on the blocking pool.
  - **Missing file** (`<root>` exists, file doesn't): `404` and a warning. **Unreadable** (permissions): `502` and a warning about access. `janus check` shows the filestore per site and warns when a configured one isn't readable; after dropping root, Janus warns if the `janus` user can't read it.
  - **Access log:** `"filestore": true` (JSON) / `filestore` (text).
  - **Verified against Odoo 19** (`x_sendfile = True`, Odoo in a container, the data folder shared with Janus on the host, so `X-Sendfile` named a path that didn't exist for Janus and the configured `filestore` had to be used): a 20 MiB attachment came through with the right sha256 in 0.02 s while Odoo sent 0 bytes; ranges (`1000000-1999999`, `-100`), `If-None-Match` → `304`, `HEAD`, no session → Odoo's `404` and no file read; a 5.3 MiB CSV went out as 538 KiB brotli; the three asset bundles were read from the filestore once, cached, precompressed (JS 5,560,825 → 917,238 bytes, same as without `x_sendfile`) and then served from memory in about 5 ms.
  - **Not handled:** Odoo on another machine without the filestore mounted on the Janus host. Then leave `x_sendfile` off in Odoo (downloads would fail with `502`; the log says why).

### Static and asset caching
Built-in rules (in-memory cache):

| Path | Cached | Notes |
|---|---|---|
| `/web/assets/*` | Yes, long TTL | Versioned bundles (Odoo 17+); immutable |
| `/web/static/*`, `/<module>/static/*` | Yes | Honors upstream `Cache-Control` / `ETag` |
| `/web/image/*`, `/web/content/*` | **No** (shared cache) | Depend on access rights and the session |
| Anything with `Set-Cookie`, or `Cache-Control: private/no-store` | **No** | |

- Several cache replacement policies, selectable: LRU (default), LFU, W-TinyLFU
- Memory cap configurable (default: 256 MiB)
- Cache key includes host + path + query + `Accept-Encoding` variant
- **Implemented (LRU only so far):**
  - `[cache] memory = "256MiB"` (`"0"` = off); restart-only. Shared by all sites; keys are site + path + query.
  - Stored only when Odoo allows a shared cache: `200`, `Cache-Control: public` with `max-age`/`s-maxage` > 0 (TTL = that, capped at a year), no `private`/`no-store`/`no-cache`, no `Set-Cookie`, no `Vary` other than `Accept-Encoding`, not already encoded, `Content-Length` known and ≤ 1/16 of the cap (16 MiB at the default).
  - Only for `GET`/`HEAD` without `Range` or `Authorization`, and only when the path is already canonical (no `%`, `//`, `\`, `.` or `..` segments): `/web/static/../content/42` is classified as static by its raw path but Odoo serves `/web/content/42`, which depends on the session, so such requests always go to Odoo.
  - One entry holds the identity body plus brotli (quality 11) and gzip (level 9) variants, computed once in the background after the first fill; until they're ready, hits are compressed on the fly. A variant is kept only if smaller.
  - Hits answer `If-None-Match` with `304`, and `HEAD` without a body. The access log marks `cache: "hit"` / `"miss"`.
  - **Request coalescing.** Concurrent `GET` misses for one key send one request to Odoo: the first leads (through the per-address limits as usual); the others wait, outside the per-address limits since they don't reach Odoo, and are answered from the entry the leader stores, each with its own `If-None-Match`, encoding and method. They're marked `cache: "coalesced"` in the access log and `janus_cache_requests_total{result="coalesced"}`, and count as hits in the dashboard's hit share. As soon as the leader knows Odoo's answer can't be stored (status, headers, size), the waiting requests go to Odoo themselves; that key then skips coalescing for 60 s (Varnish's "hit-for-miss"; at most 4,096 keys remembered), so uncacheable answers such as 404s for missing files don't make requests wait for each other. If the leader goes away without an answer (its client left, it was refused by its address's limits, Odoo failed or timed out for it), one waiting request takes over. Waiting counts against the request's own timeout, so a request never waits longer than it would for Odoo; past it, `504`. `HEAD` doesn't coalesce.
  - Measured with the release binary and a fake Odoo that takes 0.8 s per bundle: 50 browsers asking for the same cold 1 MB bundle at once → Odoo asked once, all 50 answered in 1.07 s.
  - Not yet: LFU / W-TinyLFU.
  - Measured with Odoo 19 (empty database, `mail` + `contacts`): `web.assets_web.min.js` 5,560,825 → 917,238 bytes (brotli 11, precompressed in 4.1 s), the two CSS bundles ~955 KB → ~97 KB each; a cold load's asset bytes go from 7.8 MB to 1.2 MB. Served from cache: 7 ms instead of 28 ms for the JS bundle on loopback, without touching Odoo.

### Request bodies
- Request bodies are streamed to upstream, not buffered (large imports and attachments).
- **Implemented: reading Odoo's answers ahead of slow clients** (`src/spool.rs`). An Odoo worker is busy until its answer is fully written, so a big export to a slow client used to hold a worker for minutes. Answers of unknown length or at least 64 KiB (not HEAD, not cached, not filestore files, not websockets) go through a spool: a task reads Odoo's answer as fast as Odoo writes it; the client reads at its pace. Up to 1 MiB per answer in memory, then an unlinked temp file in `<state_dir>/spool` (directory 0700, created while preparing the state dir, and tightened if an earlier version left it 0755, which the state dir's permission check refused at the next start; files 0600; leftovers removed at startup; space freed when the answer ends or the client leaves). Chunks are passed on as they arrive, so streamed answers aren't delayed. Caps: 1 GiB per answer, 8 GiB on disk in all; past a cap, or if the disk fails, it falls back to backpressure (read from Odoo only as fast as the client takes it), which is what happened before. Metrics: `janus_spool_disk_bytes`, `janus_spooled_responses_total`, `janus_spooled_bytes_total`. Verified: a 40 MB answer to a client limited to 2 MB/s, Odoo done in 0.01 s, the client got it intact in 20 s; disk back to 0 after a finished and an aborted download.
- Default max body size: 128 MiB (configurable).

### Upstream timeouts
- Sensible default per-request timeouts
- Longer timeouts for known long-running endpoints (reports, imports, exports)
- Long-lived connections (websocket/longpolling) are exempt from request timeouts but have idle/keepalive handling
- All of these can be overridden per path prefix
- **Implemented:** the timeout covers sending the request (body included) until Odoo's response headers arrive.
  - Default 5 min. 15 min for `/report/`, `/web/export/`, `/base_import/`, `/web/dataset/call_button`, attachment uploads (`/web/binary/upload*`, `/mail/attachment/upload`, `/html_editor/attachment/`, `/web_editor/attachment/`), and any request whose body is over 8 MiB (a slow upload counts toward it).
  - `timeout = "10m"` per site replaces the 5 min default; the slow endpoints above get at least 15 min, or the site's `timeout` if that's longer (a site default never shortens them).
  - `[site.timeouts]`: `"/prefix" = "30m"` (`s`, `m`, `h`, combinable: `"1h30m"`); the longest matching prefix wins over `timeout` and the built-ins. `"/"` there would match every path and so also replace the 15 min for reports: `janus check` warns and points to `timeout`. Expiry answers `504`.
  - Connecting to Odoo: 5 s (a down Odoo fails fast with `502`). Time spent waiting in line for `max_concurrent` comes out of the same timeout.
  - **Odoo's own limit:** with workers, Odoo stops any request after `limit_time_real` (default 120 s), long before Janus's 5 min. `janus check` reminds to raise it to the longest timeout configured (Janus can't read `odoo.conf`).
  - Websocket handshake: 30 s; the tunnel itself has none.

### Administrative path protection (on by default)
Blocked from public access by default, allowlisted by IP/CIDR:
- `/web/database/*` (manager, selector, create, duplicate, backup, restore, drop, change_password)
- The `db` service via `/xmlrpc/2/db` and `/xmlrpc/db`
- The `db` service via `/jsonrpc`. Janus inspects the JSON body for `"service": "db"`, because this can't be blocked by path. The body is read in full (bounded by `max_body`) and replayed. Anything Janus can't parse strictly (not a JSON object, duplicate keys, `params` given as a list of pairs) is rejected with `400`, so a parser difference between Janus and Python can't sneak a `db` call through. Allowlisted IPs skip the inspection.
- Path matching for these rules uses the path as Odoo's router sees it: percent-decoded, duplicate slashes and dot segments removed, case-insensitive, and with a leading website language segment (`/fr_FR/...`) ignored.
- Users can add their own paths to block or allow (e.g. `/web/signup`)

### Multi-site routing (several Odoo instances)
One Janus can front **several independent Odoo instances**: different customers, databases, or PostgreSQL servers. This is multi-tenancy, **not** clustering: each site maps to one Odoo instance.

**Routing key: hostname.**
- **SNI selects the certificate. The HTTP `Host` / `:authority` selects the site (Odoo instance).**
- Routing must not use SNI. With HTTP/2 connection coalescing, browsers reuse one connection for several hostnames that share an IP and a certificate (wildcard or SAN), so the SNI of the connection may not match the host of a given request. Routing on SNI would send one customer's requests to another customer's Odoo.
- If a request's Host isn't covered by the certificate presented on that connection, Janus answers `421 Misdirected Request`, and the client retries on a new connection.
- "Covered" means the Host maps to the same certificate as the connection's SNI. Sites that name the same cert/key files share one loaded certificate, so a SAN certificate covering several sites still allows coalescing.
- Path-based routing (`/client-a/...`) is **not supported**: Odoo assumes it is served at `/` (`web.base.url`, assets, redirects, website).

**Two routing layers, no overlap:**
1. Janus: hostname → Odoo instance (upstream address)
2. Odoo: hostname → database within that instance (`dbfilter = ^%d$` / `^%h$`); Janus passes `Host` through unchanged

Example: `*.erp.example.com` → one shared Odoo with `dbfilter = ^%d$` (one database per customer subdomain), while `erp.bigcustomer.com` → its own dedicated Odoo.

**Matching rules:**
- An exact hostname beats a wildcard. Overlapping wildcards, or the same hostname in two sites, are a config error (`janus check`).
- **Unknown hostnames are rejected**, with no catch-all by default. The TLS handshake fails when SNI matches no site; a request with an unmatched Host gets `421`. A catch-all Odoo would let anyone probe hostnames or run `dbfilter` attacks against it.
- Requests without SNI (raw IP access) are rejected.

**Per-site vs. global settings:**
- Per site: domains, Odoo address, gevent port, certificate (ACME or files), filestore path, admin path allowlist, body size limit, timeouts, extra blocked paths.
- Global: listeners, TLS mode, Cloudflare, throttling (keyed on client IP, with counters split per site), cache memory cap (cache keys include the site), dashboard.

**Not in scope:** clustering one Odoo database across several Odoo servers (load balancing, sticky sessions). Sticky sessions are not planned; Odoo clusters need shared sessions and filestore anyway. The config keeps `odoo` as a single address for now but parses it in a way that can later accept a list without breaking existing configs.

---

## TLS
- TLS 1.3 by default, with X25519MLKEM768 (hybrid post-quantum) preferred
- TLS 1.2 fallback for older clients (no PQC; PQC exists only in TLS 1.3)
- **Enforcement modes** (`tls.mode`):
  - `compat` (default): TLS 1.3 + PQC preferred, TLS 1.2 allowed
  - `tls13`: reject TLS 1.2
  - `pqc-only`: reject any handshake that doesn't negotiate a PQC hybrid group
- Certificates:
  - **Built-in ACME (Let's Encrypt)** by default for explicitly listed hostnames: no certbot needed. v1 uses **HTTP-01 only**. Details:
    - One certificate per site, covering all its domains, with a fresh ECDSA P-256 key per issuance.
    - Stored as one PEM file (key + chain, mode 0600) per site under `<state_dir>/acme/<ca>/certs/`, replaced by an atomic rename. Accounts and certificates are kept per CA, so staging and production never mix.
    - At startup, stored certificates load before serving. Missing, expired, or no-longer-covering ones (domains changed) are issued in the background; until then that site's handshakes fail while other sites serve normally.
    - Renewal time comes from the CA's ARI window (RFC 9773, random point inside it) when offered, else two thirds into the lifetime; re-evaluated at least every 6 h, so an early-renewal request from the CA is honoured. Renewal orders name the replaced certificate (`replaces`).
    - If the CA no longer knows the stored account (`accountDoesNotExist`: deactivated, or a restarted test CA), Janus registers a new one once and retries straight away.
    - Failures retry with backoff (2 min → 6 h, below Let's Encrypt's failed-validation limit), and the current certificate keeps serving. The error log includes the CA's reason per domain and a port-80/DNS hint.
    - `[acme]`: `email` (optional), `staging` (Let's Encrypt staging), `directory` + `ca_root` (another CA, or Pebble for tests). CLI: `--acme-email`, `--acme-staging`, `--state-dir`.
    - ACME sites require the plain-HTTP listener (config error otherwise); `janus check` warns when no listener is on port 80 for Let's Encrypt.
  - Manual cert/key files (including Cloudflare Origin CA certificates), picked up through cert hot reload when renewed externally
  - **Wildcard sites** (`*.erp.example.com`) are for SaaS/hosted setups. In v1 their certificate comes **from files**: a Cloudflare Origin CA wildcard cert (free, long-lived) when behind Cloudflare, or a wildcard issued externally (e.g. certbot + DNS plugin). `janus check` errors if a wildcard site has no certificate files.
  - After v1: built-in **DNS-01** (Cloudflare API first) for wildcard certs, and **on-demand TLS** for SaaS customers pointing their own domains (`erp.customer.com`) at Janus. On-demand TLS would issue per-hostname certs through HTTP-01 on the first handshake, gated by an allowlist or callback so it can't be abused.
  - Certificates reload without dropping connections (on file change or reload signal)
- HTTP → HTTPS redirect on port 80. It also answers ACME HTTP-01 challenges (`/.well-known/acme-challenge/<token>`) for any Host, since the token is the secret.
- HSTS and default security headers (`X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options: SAMEORIGIN`), each overridable

## Protocols
- HTTP/1.1 and HTTP/2 to clients (ALPN)
- WebSocket upgrade (for Odoo's bus)
- HTTP/3 / QUIC: later, not in v1
- Compression: brotli and gzip for compressible responses that aren't already compressed upstream
  - **Implemented.** Odoo compresses nothing itself. `Accept-Encoding` is negotiated with q-values (brotli preferred). Compressed: text/*, JSON, JavaScript, XML, SVG, wasm, ttf/otf/eot, ico/bmp. Not: images and fonts already compressed (png, jpg, woff2), `text/event-stream`, `HEAD`, `204`/`206`/`304`, responses with `Content-Encoding`, `Content-Range` or `Cache-Control: no-transform`, bodies under 1 KiB.
  - Streaming (brotli 4 / gzip 5) for responses from Odoo; precompressed variants for cached assets (see caching). Compressed responses lose `Content-Length`, get `Vary: Accept-Encoding` and a weak ETag.
  - Per site: `compress = false` turns it off (e.g. if BREACH matters for a site: compressing HTML/JSON that contains a secret next to attacker-controlled text over TLS can leak the secret through response sizes; the same trade-off as nginx `gzip on`, which Odoo's deployment guide recommends).
  - No measurable latency cost on small JSON-RPC answers (median 6.5 ms either way; 1,972 → 608 bytes).

## Cloudflare
- **Auto-detected**: if the TCP peer is in Cloudflare's published IP ranges, Janus trusts `CF-Connecting-IP` as the real client IP and captures other CF headers (`CF-Ray`, `CF-IPCountry`, `CF-Visitor`) for logs and metrics.
- If the peer is **not** in a Cloudflare range, CF headers are ignored, so the client IP can't be spoofed.
- Cloudflare IP ranges are bundled and refreshed periodically from Cloudflare's published list.
- Optional **Authenticated Origin Pulls** (mTLS: only accept connections presenting Cloudflare's client certificate), per site.
- Optional "Cloudflare-only" mode: reject non-Cloudflare peers entirely.
- Without Cloudflare, works directly with no changes.
- **Implemented** (including Authenticated Origin Pulls, below):
  - **Per request, not per connection.** Cloudflare sends many visitors' requests over one connection to the origin, so the client is decided for each request: TCP peer in Cloudflare's ranges → `CF-Connecting-IP` (a missing or unparsable header leaves the peer, e.g. Cloudflare's health checks). That client is what the throttle, the database-manager allowlist, `X-Forwarded-For`/`X-Real-IP` to Odoo, websocket logs and the access log use. IPv4-mapped IPv6 addresses count as IPv4 on both sides.
  - **Forgeries:** from any other peer, `CF-Connecting-IP`, `CF-IPCountry`, `CF-Ray`, `CF-Visitor`, `True-Client-IP` and the rest are removed before the request reaches Odoo (modules that read `CF-IPCountry` can't be fooled). From Cloudflare they're passed on.
  - **Access log:** `cf_ray` and `country` (JSON), `cf-ray=… country=…` (text).
  - **Ranges:** bundled (Cloudflare's 15 IPv4 + 7 IPv6 ranges, checked against the live list by an `--ignored` test). Refreshed daily from `https://api.cloudflare.com/client/v4/ips` (system CA roots), but **only once Cloudflare is in use**: after the first request from a Cloudflare address, or with `mode = "only"`. An install that doesn't use Cloudflare never contacts it. An answer that looks wrong (too few or too many ranges, a prefix shorter than /8 or /16, IPv6 in the IPv4 list) is rejected so a broken answer can't make Janus trust the whole internet; on failure the current ranges stay and it retries hourly (one warning per outage). Kept in memory only (the bundled list is the fallback after a restart).
  - **`mode = "only"`:** connections from other addresses are closed before the TLS handshake (logged at `debug`). Loopback stays allowed for local health checks. Note that being a Cloudflare address doesn't prove it's *your* Cloudflare zone (anyone can point a Cloudflare-proxied name at any IP); Authenticated Origin Pulls with your own certificate does (below), and SNI already limits such traffic to your configured hostnames.
  - **"Flexible" SSL detection:** with Cloudflare's SSL mode "Flexible", Cloudflare forwards HTTPS visits as plain HTTP, and the usual redirect to HTTPS loops forever. Janus recognizes it (`CF-Visitor: {"scheme":"https"}` on port 80 from Cloudflare) and answers `400` with a page saying to set "Full (strict)", plus one warning in the log.
  - **Config:** `[cloudflare] mode = "auto" | "only" | "off"` (default `auto`), `refresh = true`. Reloadable.
- **Implemented: Authenticated Origin Pulls** (mTLS from Cloudflare to Janus), per site, because Cloudflare turns it on per zone or hostname and one Janus may serve sites both behind and outside Cloudflare.
  - `[[site]] cloudflare_origin_pulls = true`: Cloudflare's shared origin-pull certificate, its CA bundled (`origin-pull.cloudflare.net`, valid to 2029-11-01, SHA-256 `9A:1A:…:A2:B9`, from Cloudflare's docs). That proves the connection comes from Cloudflare, but any Cloudflare account can make Cloudflare present it (`janus check` says so). `= "/path/ca.pem"`: certificates issued by that CA, i.e. your own certificate uploaded to Cloudflare (per zone or per hostname), which proves it's your zone. Default `false`. Reloadable; an unreadable CA file fails startup, `check` and reload (the previous config stays).
  - **Only those sites ask for a client certificate.** The ClientHello is read first (`LazyConfigAcceptor`) and its SNI picks the TLS settings: the usual ones, or ones requiring a certificate from the site's CA (one set per CA, each with its own session tickets and cache, so a session from a connection without a client certificate can't be resumed into one that needs it). Visitors of other sites never see a certificate request (a browser could otherwise prompt for one). A missing or untrusted certificate fails the handshake.
  - **Per request too:** with HTTP/2, a connection opened for another hostname on the same certificate could otherwise carry requests for the protected site; such requests get `421` (as for hostnames not covered by the connection's certificate), so the client opens a connection for the site itself. A connection only counts for the CA it was verified against.
  - When Cloudflare itself (a peer in its ranges) connects without a client certificate, the feature is off on Cloudflare's side and the site is unreachable through Cloudflare: Janus warns (at most every 10 min) and says where to turn it on. From any other address a missing certificate is expected (someone reaching the origin directly) and only logged at `debug`. Local health checks against such a site need a client certificate too; use the admin listener's `/health` instead.
  - `janus check` shows each site's setting, and notes origin pulls with `[cloudflare] mode = "off"` (the visitors' addresses from Cloudflare's headers wouldn't be used).
  - Verified with the release binary (curl, certificates made with openssl): the zone's client certificate → `200`; none → handshake refused ("peer sent no certificates"); another CA's → refused (`UnknownIssuer`); a site without the setting on the same server certificate: `200`, and its handshake carries no certificate request. Not tested behind real Cloudflare (needs a public host). Note: LibreSSL's `openssl x509 -req` signs with SHA-1 unless given `-sha256`, and rustls rejects SHA-1 signatures.

## Throttling / abuse protection
- Keyed on the real client IP (after Cloudflare resolution)
- Global per-IP request rate limit plus connection limit (acts as a general limiter)
- **Stricter built-in limits on sensitive Odoo endpoints**:
  - `/web/login`
  - `/web/session/authenticate`
  - `/web/reset_password`
  - `/web/signup`
  - `/web/database/*` (if allowlisted)
- Suspicious-behavior detection (repeated failed logins, path scanning, high 4xx rate) escalates to temporary blocks
- Responses: `429` with `Retry-After`
- Allowlist for trusted IPs/CIDRs (offices, monitoring)
- **State is per Janus instance (in memory), not shared.** Several Janus instances behind a load balancer each enforce their own limits. That's acceptable for abuse protection, and it avoids a Redis-style dependency that would break "works out of the box". Shared state can be reconsidered later if a real need appears.
- **Implemented: per-address limits and scanner blocking**, including the "high 4xx rate" signal (as many different 404s; the dashboard shows refusals, not yet a per-address view). False positives are the main risk (an office of 50 behind one NAT, integrations making thousands of calls), so the defaults only stop clear abuse. Keyed on the real client IP (IPv6 per /64); `allow_from` exempts from everything. State is split into 64 independently locked shards (each at most 4096 addresses, idle ones pruned), so requests from different addresses rarely wait on each other. Cost: about 0.1 µs per request (9 million checks per second on one core, measured on an M-series Mac; 12 million on its 4 performance cores).
  - **Scanners:** requests for paths Odoo never serves and no real visitor asks for are answered `404` by Janus (Odoo isn't asked): a first path segment starting with `.` (`/.env`, `/.git`, `/.aws`; but not `/.well-known`), `/wp-admin`, `/wp-login.php`, `/wp-config.php`, `/xmlrpc.php`, `/phpmyadmin`, `/cgi-bin`, `/vendor/phpunit`, `/boaform`, `/hnap1`, matched on the normalized path (`/%2egit` counts). Three within 10 min block the address entirely (`403` with `Retry-After`) for 10 min, then 1 h, then 24 h; escalation resets after a week without probes. Port 80 counts too. Deliberately not on the list: generic `*.php` (migrated websites redirect old `/contact.php` links with Odoo's redirects), `/wp-content` (old image links), `/autodiscover` (Outlook), and words a website page could be named (`/actuator`, `/admin`).
  - **Scanners trying URLs** (the "high 4xx rate" signal): an address that asks, within a minute, for `not_found_per_minute` (100) *different* paths that Odoo answers `404` is blocked like a probing scanner, sharing its escalation (10 min, 1 h, 24 h). Only Odoo's own 404s count (not Janus's pages, not missing filestore files); path and query are what's compared. Different paths are counted with a 512-bit map of path hashes per address (64 bytes, allocated on its first 404, reset each minute; linear counting, within a few percent up to the maximum setting of 1000; hashes keyed per process so a scanner can't pick colliding paths). That's what separates the cases: an office of 50 reloading pages with 30 broken links counts 30, however often; a word list (`gobuster`, `ffuf`, `nuclei`: hundreds per second) counts every entry. Other 4xx codes don't count: Odoo answers access problems with redirects or JSON-RPC errors, and `400`/`405` from a broken integration repeat the same few URLs. Crawlers revisiting old URLs after a site migration stay well under 100 different misses a minute per address. Verified with the release binary: 600 requests for 30 broken links → never blocked; a 300-entry word list from another address → blocked after 101 (`403`, `Retry-After: 600`, logged at `warn` with the last path), the first address unaffected.
  - **Request rate:** requests that reach Odoo (cache hits are free), `requests_per_minute` (6000) per address with a burst of a tenth (600): only floods. Over it: `429` with `Retry-After` and its own message ("Too many requests from your address"), not the login throttle's.
  - **Inside Odoo at once:** at most `max_concurrent` (32) requests per address, counted until Odoo's response headers arrive. Websocket and longpolling don't count (they hold a request open by design and go to the gevent port). **More requests wait in line in Janus**, not refused: requests waiting on Odoo ≈ request rate × Odoo's response time, so when Odoo is slow (3 s per request) an office of 50 behind one address reaches 32 at only ~11 requests/s. Refusing then would show that office errors exactly when Odoo is struggling, and help nobody if it's the only office. Waiting in line gives them the slowness they'd see anyway, and still keeps one address from taking all of Odoo's workers while others wait. The wait comes out of the request's own timeout (5 min, 15 for reports/exports), so a request never takes longer in total than without the limit; a request that waits the whole timeout gets the same `504` a slow Odoo would cause. Only an absurdly long line (8 × `max_concurrent`, at least 64, i.e. 256 by default) is refused: `429`, `Retry-After: 1`. Finishing a request wakes the next one in line; a client that gives up while waiting passes its wake-up on.
  - **Connections:** at most `max_connections` (1000) open per TCP peer, checked before the TLS handshake (over it: closed). A websocket keeps its connection counted while open. Cloudflare's addresses (all its visitors share them) and loopback aren't counted.
  - **Logs:** a block, and the first refusal of an address per 10 min, at `warn` with the address and which limit; each refusal at `debug`.
  - **Config:** `[throttle] requests_per_minute`, `max_concurrent`, `max_connections`, `not_found_per_minute` (0 turns each off), `block_scanners` (also turns off the 404 count). Reloadable; the counters survive reloads.
- **Implemented: login throttling** (see below).
  - **What's an attempt.** Matched on the path as Odoo routes it (percent-decoded, slashes and dot segments resolved, case-insensitive, optional language prefix and trailing slash), so `/fr_FR/web/login` and `/web//login` count:

    | Endpoint | Kind | Login name | Failure when Odoo answers |
    |---|---|---|---|
    | `POST /web/login` | login | form `login` | `200` (the login page again); `303`/`302` is success |
    | `POST /web/login/totp` | 2FA code | — | `200`; `303`/`302` is success |
    | `POST /web/session/authenticate` | login | JSON `params.login` | JSON-RPC `error`, or no `uid` |
    | `/jsonrpc` `common.login` / `common.authenticate` | login | `args[1]` | `false`/`null`, or an error |
    | `/xmlrpc[/2]/common` `login` / `authenticate` | login | 2nd param | `<boolean>0</boolean>` or a fault |
    | `/jsonrpc` `object.*`, `/xmlrpc[/2]/object` | API call | `uid:<args[1]>` | an `AccessDenied` error / fault code 3 |
    | `POST /web/reset_password` | reset | form `login` | (rate only: it sends email) |
    | `POST /web/signup` | sign-up | — | (rate only) |

  - **Per IP** (IPv6 per /64, counters per site): `ip_failures` (5) failures within 15 min block the address's *login attempts and API calls* for 1 min, then 5 min, 15 min, 1 h on repeat; escalation resets after a day without failures. Browsing and logged-in sessions from that address are unaffected (an office behind one NAT keeps working).
  - **Shared addresses** (an office behind one NAT): five typos across a whole office would otherwise block everyone's logins. So each address remembers the accounts that logged in successfully from it (30 days, up to 32), and every 5 different accounts multiply its failed-login limit and its login/2FA rates by one more, capped at 4×: 5 accounts → 10 failures and 40 logins at once (1 per 1.5 s), 15 or more → 20 failures and 80 at once (1 per 0.75 s). Password reset and sign-up keep their rate. No configuration; `allow_from` remains for exempting an address entirely.
    - Why it's safe: it takes real successful logins to real accounts, so an address that only ever fails keeps the limit of 5, and 1–4 accounts (an attacker's own portal logins) change nothing. The most an attacker gains by signing up 15+ portal accounts on a site with open sign-up is 20 guesses per 15 min instead of 5, still escalating, and the per-account lock still stops guessing at one account.
    - Learned addresses survive pruning, including the "too many addresses" shrink, so an attacker cycling IPv6 /64s can't make Janus forget the offices. The login-rate bucket's ceiling rises with the factor but its tokens refill at the usual pace.
    - Logged at `info` when an address's factor goes up; `/metrics`: `janus_login_shared_addresses`; block warnings carry `shared_accounts`.
  - **What a success clears:** only that address's failures *for the same login* (a 2FA code has no login name, so a 2FA success clears nothing). Otherwise an attacker with their own (portal) account could log into it between guesses at someone else's password and never be blocked. Likewise only `303`/`302` count as success: werkzeug answers `POST /web//login` with a `308` to the clean URL, which says nothing about the password (and Odoo's `404` for a language prefix without the website module neither).
  - **Per account** (site + lowercased login): `login_failures` (10) failures within 15 min from any mix of addresses lock that login the same way, except for addresses that logged into it successfully before (kept 30 days, 16 per account), so a distributed attacker can't lock the real user out of their usual place.
  - **In flight:** an address can't have more password attempts waiting on Odoo than it has failures left, so a burst of parallel guesses can't all pass before the first one fails.
  - **Rate:** login 20 at once then 1 per 3 s; 2FA 10 then 1 per 6 s; reset password and sign-up 5 then 1 per 3 min. API calls with good credentials are never limited.
  - **Answer:** `429` with `Retry-After` (seconds), as HTML or a JSON-RPC error; Odoo isn't asked. Blocks and locks are logged at `warn` with site, address and login; individual refusals at `debug`.
  - **Config:** `[throttle] enabled = true`, `allow_from = [CIDRs]` (never throttled), `ip_failures = 5`, `login_failures = 10`. Reloadable; the counters themselves survive reloads.
  - **Memory:** at most 100k tracked addresses and 100k accounts; idle entries are pruned every minute, and the longest-idle unblocked ones go first when full.
  - **Verified against Odoo 19** (`base`, `mail`, `auth_totp`): its answers to right/wrong passwords are exactly the signals in the table (form `303`/`200`; `authenticate`/`login` uid/`False` over JSON-RPC and XML-RPC; `execute_kw` `AccessDenied` / fault code 3). Through Janus: 5 failures → `429` with `Retry-After: 60`; the `308` and own-account bypasses get blocked; 50 good API calls aren't limited; 40 parallel wrong `authenticate` calls → 5 reach Odoo, 35 get `429`. **2FA verified against Odoo 19** (`auth_totp`, a browser-style client with CSRF tokens and session cookies): a right code is `303` to `/odoo`, a wrong one `200` with the form again, as Janus assumes; 5 wrong codes from one address → `429` from the 6th. Found there and fixed: a 2FA attempt has no login name, and a success used to clear every failure without one, so logging into one's own 2FA account between guesses wiped the count (a success now clears only failures for its own login name; 2FA failures just expire). Odoo has its own limit here: 5 code checks per user per hour from any address (`auth.totp.rate.limit.log`, cleared on success), which also means anyone who knows a user's password can hold that user's 2FA for an hour; Janus's per-address limit comes on top and protects every user from one address.
  - **Why not rely on Odoo:** Odoo has a login cooldown (`base.login_cooldown_after` failures → `base.login_cooldown_duration`), but it is kept in each worker process's memory, so with N workers an attacker gets about N× the attempts, and it has no per-account lock or 2FA-code limit.

## Operations

### Config
- One small config file (TOML), optional: CLI flags cover the minimal case
- Listeners: `[listen] https = ["0.0.0.0:443", "[::]:443"]` and `http = ["0.0.0.0:80", "[::]:80"]` by default (`--listen-https`, `--listen-http`). IPv6 sockets are v6-only, so both families bind side by side on Linux and FreeBSD; a host without IPv6 just logs a warning. `http = []` turns port 80 off.
- `janus check`: validate the config and print the effective settings (like `nginx -t`, but more informative)
- Hot reload on `SIGHUP` or a file change: validated first, then applied atomically; an invalid config is rejected and the old one stays live (logged as an error)
- Graceful shutdown and connection draining on reload or restart (websockets included)
- Changing **listener addresses or ports** or **runtime/thread settings** needs a restart, not a reload. Janus has already dropped the privileges needed to bind ports below 1024 (see [Privileges](#privileges)), and the tokio runtime is built once at startup. Everything else (sites, certificates, limits, TLS mode) reloads live.
- **Reload details (implemented: `SIGHUP` and file watching):**
  - Re-reads the config file with the command-line flags given at startup; re-reads certificate files, so certificates renewed by another tool (certbot, Cloudflare Origin CA) take effect on `SIGHUP`.
  - Restart-only settings keep their running values, with a warning: `[listen]`, `[runtime]`, `state_dir`, `user`/`group`, `[acme]`, `[log]`, `[cache]`, `[dashboard] listen` (its password and `metrics_auth` reload).
  - ACME sites whose domains are unchanged keep their certificate and renewal task; a site whose domains changed gets a new certificate; removed sites stop renewing. Adding the *first* ACME site needs a restart (the state directory is set up while still root).
  - Open connections keep working; each request uses the config that was live when it started. A connection whose site was removed is answered `421` (and its certificate is gone for new handshakes).
  - After dropping root, Janus warns at startup about config or certificate files the `janus` user can't read, since the next reload would fail on them.
  - systemd: `ExecReload=/bin/kill -HUP $MAINPID`; FreeBSD rc.d: `service janus reload`.
- **Implemented: watching the config and certificate files** (`src/watch.rs`).
  - Every 2 s, `stat` (following symlinks) of the config file and of each site's `cert`/`key` files: modification and change time (ns), size, device, inode. Polling instead of inotify/kqueue: one code path on Linux, FreeBSD and macOS; certbot re-points the symlinks in `live/` at new files in `archive/`, which inode watches don't follow; and the cost is a few `stat` calls.
  - A change is acted on once two checks in a row see the same state (it has stopped changing), so an editor's half-written file, or certbot replacing the certificate and then the key, is read when complete. Something that fails is logged once and not retried until the files change again (or `SIGHUP`).
  - Config file changed: a full reload, the same as `SIGHUP` (which re-reads every certificate file too). Reloads, from either trigger, run one at a time.
  - Certificate or key changed: only that pair is read again and put in its slot (shared by every site naming the same files); new handshakes get it, open connections keep theirs. Kept out, with a warning, when the key doesn't match the certificate, or when the new certificate leaves out a name of those sites that the current one covers and the current one hasn't expired (an intended domain change comes with a config change, which loads the files as they are). Logged: days left; a warning if it has already expired or misses a name.
  - Metrics: `janus_certificate_reloads_total{result=ok|failed}`; `janus_reloads_total` now counts file-triggered reloads too.
  - Not watched: `error_pages` directories and the filestore (read per request or on reload). A config file that didn't exist at startup isn't picked up later.

### Runtime and threads
How many threads and cores Janus (tokio) may use, set in the `[runtime]` section or with CLI flags:

| Key | CLI flag | Default | Meaning |
|---|---|---|---|
| `workers` | `--workers` | `"auto"` | Number of tokio worker threads (the async threads that run all connections). `"auto"` = available CPUs, from `std::thread::available_parallelism`, which respects cgroup CPU quotas and cpusets (containers, systemd `CPUQuota=`) on Linux. Integer = exact count, minimum 1. |
| `blocking_threads` | `--blocking-threads` | `64` | Upper bound on tokio's blocking pool (filestore reads, cert/config file I/O, argon2 password checks). Threads are created on demand and exit when idle. Tokio's own default (512) is too high for a proxy. |
| `cpu_affinity` | `--cpu-affinity` | off | Optional list of CPU IDs, e.g. `[2, 3, 4, 5]`. Pins the worker threads to those cores (round-robin) and, with `workers = "auto"`, sets the worker count to the list's length. Useful when Odoo runs on the same host: keep Janus on a few cores and leave the rest for Odoo. Linux (`sched_setaffinity`) and FreeBSD (`cpuset_setaffinity`); ignored with a warning on macOS. |

- The **admin listener** (dashboard, `/metrics`) shares the same runtime. Its load is negligible.
- `janus check` prints the effective values and where they came from (e.g. `workers = 4 (auto: cgroup quota 4.0 CPUs on 16-core host)`).
- Same-host tip (documented, not enforced): Janus needs far fewer cores than Odoo. 1–2 workers handle typical small or medium Odoo traffic; size Odoo's `workers` first and give Janus what's left over.

### Observability
- Logging via `tracing`. See [Logging](#logging) for destinations and formats.
- Both monitoring paths ship in v1, served by the same admin listener on **`127.0.0.1:8099`** by default (next to Odoo's 8069/8072; avoids Prometheus's 9090). The address is configurable, and a Unix socket is also allowed.
- **Built-in admin dashboard**: a small static UI embedded in the binary (no external assets, works offline) with performance graphs (req/s, latency percentiles, upstream health per site, cache hit rate, TLS version/PQC share, throttle events)
  - Live updates through SSE; keeps a short in-memory history (e.g. the last 1–24 h), with no long-term storage
  - Listens on localhost only by default
  - Username + **argon2-hashed** password in the config (`janus hash-password` helper)
- **Prometheus `/metrics`** endpoint on the same listener, for long-term storage and alerting in an existing Prometheus/Grafana stack. Its auth can be toggled separately so a local Prometheus scraper can reach it.
- Upstream health checks, with the status shown on the dashboard
- **Implemented: the dashboard.**
  - One page, `src/admin/ui/` (HTML, CSS, JS, no libraries, about 30 KB), built into the binary with `include_str!`; no external requests (CSP `default-src 'self'`, no framing). Light and dark follow the system setting; colors from a validated categorical palette (colorblind-checked), status shown as icon + label, never color alone.
  - Filters (one row): last hour / last 24 hours, site (or all). In the URL hash, so a view can be bookmarked.
  - Tiles (last 5 min): requests/s, server-error share, Odoo p95 (and median), cache hit share, post-quantum share of TLS handshakes (last hour), open connections and websockets.
  - Charts: requests/s; 4xx and 5xx per second; Odoo response time p50/p95/p99 (from the histogram buckets, interpolated); refused by Janus per minute (per 30 min over 24 h), grouped as logins / per-address limits / scanners / other (all sites: some are refused before the site is known). Each has a crosshair tooltip (keyboard: arrows), a legend, end labels when they don't collide, and a table view of the same data.
  - Sites table: Odoo main and websocket port status, Odoo's version, requests/s, 5xx share, Odoo p95, cache hits, websockets, certificate days left (warning under 21, critical under 7; "pending" while ACME works).
  - Recent events: the last 200 events Janus logged at info and above (its own targets only, whatever `JANUS_LOG` says), newest first; a repeat of the newest (same level, message, site, within 10 min) bumps a count instead of adding a line.
  - Data: `/api/state` (tiles, sites, events, cache and address counts), `/api/history?range=1h|24h&site=` (points), `/api/live?site=` (SSE: every 5 s the newest point and the state; the 24 h view refetches when a minute completes; streams end at shutdown so draining isn't held up).
  - History (`metrics::history`): every 5 s (on the clock) the counters are read and the difference kept: 720 points at 5 s, 1,440 at 1 min; per site: requests by class, Odoo-time histogram, cache hits/misses, websockets; globally: refusals, handshakes, open connections. About 0.2 MB per site; lost on restart.
  - Access: with a password set, Basic auth (as for `/metrics`). Without one, only on a local listener (loopback or Unix socket), and only for a `Host` that is `localhost` or an IP address, so a web page can't read it through DNS rebinding. A non-local listener without a password refuses the dashboard and says how to set one. `/metrics` and `/health` skip the `Host` check (scrapers use any name).
- **Implemented: the admin listener and `/metrics`.**
  - `[dashboard] listen`: `ip:port` (default `127.0.0.1:8099`), `unix:/path` (made `0660` and handed to the service user; a socket left by an earlier run is replaced, any other file is refused), or `off`. HTTP/1.1 only.
  - Routes: `/metrics` (Prometheus text format 0.0.4), `/health` (`ok`, never a password), the dashboard (above). Others: `404`; methods other than GET/HEAD: `405`.
  - Basic auth against an argon2id PHC hash (`janus hash-password`: asks twice without echo on a terminal, reads one line from a pipe). `/metrics` asks only with `metrics_auth = true`. A verified `Authorization` value is remembered for 10 min together with the hash it matched, so a scraper doesn't cost an argon2 run (about 40 ms) per request and a new password takes effect at once. At most two argon2 runs at a time; a wrong password is answered after 1 s. The password and `metrics_auth` are read per request (reloadable); `listen` is restart-only.
  - `janus check` warns when `listen` is reachable from other machines: without a password, `/metrics` is open to that network; with one, it crosses it unencrypted (prefer an SSH tunnel).
  - Counters are plain atomics recorded when a response's body ends (the access log's body wrapper, which now runs with the log off too): a handful of relaxed atomic adds per request. Per-site counters are kept by site name, so they survive reloads; a site removed by a reload stops being shown. Requests that matched no site count as `site="-"`.
  - Metrics: `janus_requests_total{site,code}`, `janus_response_bytes_total`, `janus_request_duration_seconds` (histogram, arrival to end of body), `janus_odoo_response_seconds` (histogram, until Odoo's headers; a 504 counts its wait), `janus_cache_requests_total{result}`, `janus_filestore_downloads_total`, `janus_websockets_open`, `janus_odoo_failures_total{kind=unreachable|timeout}`, `janus_odoo_up{site,port=http|gevent}`, `janus_odoo_version_info{site,version}`, `janus_syslog_dropped_total`, `janus_certificate_expiry_timestamp_seconds{site}`, `janus_tls_handshakes_total{version,key_exchange}`, `janus_tls_handshake_failures_total`, `janus_connections_total`, `janus_connections_open`, `janus_plain_http_requests_total`, `janus_refused_total{reason}` (login IP/account/rate, per-address rate, waiting line full/timed out, scanner probe/blocked, database manager, max_connections, not Cloudflare), `janus_cache_entries|bytes|capacity_bytes`, `janus_addresses_tracked|blocked`, `janus_access_log_dropped_total`, `janus_reloads_total{result}`, `janus_build_info{version}`, `janus_start_time_seconds`.
  - Odoo's main port is now probed like the gevent port (TCP connect every 30 s); going down or coming back is logged.

### Logging
- **Two streams:**
  - **Access log**: one line per request (site, real client IP, method, path, status, bytes, duration, upstream time, cache hit, TLS version/PQC, CF-Ray)
  - **Event log**: startup, reloads, warnings, errors, throttle and block events
- **Default destination: stdout (access) and stderr (events).** This works with journald under systemd, with Docker, and with FreeBSD's daemon(8)/syslog redirection, without any config.
- **Formats:** JSON (default when not a TTY) or human-readable (default on a TTY); access logs can also use the nginx `combined` format so existing log tooling keeps working.
- **Other destinations (optional):** file path (reopened on `SIGUSR1` for logrotate/newsyslog), syslog, or `off`.
- **Implemented: syslog** (`src/logging/syslog.rs`), for both streams, each chosen on its own:
  - Config: `[log] access = "syslog"`, `events = "stderr" | "syslog"` (default `stderr`), `syslog_facility = "daemon"` (also `user`, `local0`–`local7`), `syslog_socket` (only when the daemon doesn't listen at `/dev/log`, `/var/run/log` or `/var/run/syslog`, tried in that order; e.g. a chroot or container). Restart-only, like the rest of `[log]`.
  - Lines go to the local daemon's datagram socket as `<PRI>janus[PID]: message`; the daemon adds time and host (rsyslog, syslog-ng, journald and FreeBSD's syslogd accept this). Forwarding to another machine is left to the daemon, which already does it well (TLS, queues, retries).
  - Events: severity from the level (error 3, warning 4, info 6, debug 7), text then `key=value` fields. Access lines are sent at info, in the configured `access_format` (`auto` means JSON here; `combined` suits existing syslog tooling). Control characters become spaces; lines are cut at 8 KiB on Linux, 2 KiB on FreeBSD and macOS (their limit for a local datagram).
  - **Never slows requests.** Events are sent without waiting: a full socket drops the line. The access log's writer thread (not the requests) waits up to 100 ms per line for a busy daemon, then drops it. Linux blocks on a full socket; FreeBSD and macOS answer `ENOBUFS` at once, so Janus retries every 2 ms within those 100 ms. If the daemon restarts, the next line reconnects. Lost lines are counted in `janus_syslog_dropped_total`. A failing access log (any destination) is reported once when it starts failing and once when it works again, with the number of lines lost (it used to warn on every line).
  - No reachable socket fails startup with what to do; `janus check` says the same as a note and shows the settings.
  - Verified with the release binary against a stand-in daemon (a Python datagram socket): priorities right (local1: warning 140, info 142, error 139), stderr and stdout stay empty. The daemon restarted: the next line was delivered. The daemon gone: requests unaffected (~11 ms), lines counted as dropped. The daemon stalled (SIGSTOP) during 300 requests: median 0.9 ms, max 4.8 ms; one warning, then "access log is being written again lost=49", and 251 of the 300 lines still delivered. macOS's own syslogd accepts lines on `/var/run/syslog` but doesn't keep them (not even a plain datagram from Python). **Verified against the real daemons:** Linux (RHEL 10, journald on `/dev/log`): every line in `journalctl -t janus` with the right priority, facility and pid. FreeBSD 15.2 syslogd (`/var/run/log`, `local1.*` routed to a file): both streams arrive; warnings also reach `/var/log/messages` (its default for notice and up); after `service syslogd restart` Janus, by then running as `janus`, reconnects; syslogd stalled with SIGSTOP during 300 requests: requests unaffected (max 1 ms), ENOBUFS retried, one warning then "access log is being written again lost=29". (syslogd folds identical consecutive lines into "last message repeated N times".) On Linux each sending socket has its own buffer, so a stalled daemon fills each of Janus's two sockets separately.
- Never logs request bodies, cookies, `Authorization` headers, or Odoo session IDs.
- **Access log details:**
  - Config: `[log] access = "stdout" | "off" | "syslog" | "/abs/path"`, `access_format = "auto" | "json" | "text" | "combined"` (CLI: `--access-log`, `--access-log-format`). Files are opened in append mode, mode 0640.
  - The line is written when the response body has been sent or the client went away, so `bytes` (body bytes sent) and `duration_ms` are real; `complete: false` marks downloads the client abandoned. Websocket upgrades are logged at the `101`.
  - Fields (JSON): `time` (arrival, UTC), `client`, `site` (null if no site matched), `host`, `method`, `uri`, `proto`, `status`, `bytes`, `duration_ms`, `upstream_ms` (to Odoo's response headers; null if Janus answered itself), `tls`, `pqc`, `referer`, `user_agent`, `complete`. Requests on the plain-HTTP listener (redirects, ACME challenges) are logged too.
  - Odoo puts secrets in some URLs, so the values of the query parameters `access_token`, `token`, `password`, `passwd`, `session_id`, `api_key` (and `*_<name>` variants such as `signup_token`) are replaced with `[redacted]`, in the URI and the referer.
  - A dedicated writer thread formats and writes; request tasks only enqueue. If the queue (16k lines) is full, lines are dropped and the count is reported in the event log, rather than slowing requests.

### Error pages
- Built-in minimal, unbranded HTML pages (also served as JSON for `/jsonrpc`, `/web/dataset/*` and other JSON-RPC requests, so the Odoo web client shows a sensible error instead of failing to parse HTML):
  - `502` Odoo unreachable, `503` maintenance or unhealthy upstream, `504` upstream timeout, `429` throttled (with `Retry-After`), `403` blocked admin path, `421` unknown or misdirected host
- Per-site override: `error_pages = "/etc/janus/pages/bigcustomer/"` containing `502.html`, `503.html`, etc. (static files loaded at startup and reload, no templating).
- **Maintenance mode** per site: toggled through the admin API or `janus maintenance <site> on|off`. It returns `503` with the maintenance page while still letting allowlisted IPs through (useful during Odoo module upgrades).
- **Implemented: error pages and maintenance mode.**
  - Pages Janus makes itself carry a marker (a response extension); a site's `error_pages` replace the body of those only, and only HTML ones (JSON-RPC errors stay JSON so the web client can show them). Odoo's own error responses pass through untouched. Files: `<code>.html` for 400, 403, 404, 413, 429, 500, 502, 503, 504, and `maintenance.html` (falls back to `503.html`, then the built-in page). Each at most 1 MiB; a missing or unreadable directory fails startup, `janus check` and reload (the previous config stays).
  - Maintenance state is a file, `<state_dir>/maintenance.json` (site name → since, message, extra allowed addresses), written atomically (temp file + rename, 0600; when written by root, handed to the state dir's owner). The CLI writes it without talking to the running process; Janus checks it every second (by mtime, size and inode) and swaps the parsed state in. So it needs no control socket, works while Janus is stopped, and survives restarts in the middle of an upgrade. The state dir is now always prepared at startup, not only with ACME.
  - While on: every request to the site gets `503` + `Retry-After: 60` and the maintenance page (with the message, HTML-escaped; it refreshes every 30 s) or a JSON-RPC error; websocket upgrades too. Let through: `admin_paths.allow_from` and the `--allow` addresses. ACME challenges on port 80 are unaffected (they're answered before any site logic).
  - The dashboard switches it with `POST /api/maintenance` (behind the dashboard's password or local-only rule). Against cross-site requests from a browser: JSON content type and an `X-Janus` header (both force a CORS preflight that Janus never approves) and a same-origin `Origin` when one is sent.
  - Planned 503s aren't errors: they count in `janus_requests_total{code="503"}`, in `janus_refused_total{reason="maintenance"}` and in `janus_maintenance_responses_total{site}`, but the dashboard's 5xx figures leave them out. `janus_maintenance{site}` is 1 while on. Turning it on logs a warning; off, a notice.

## Packaging and deployment

### Distribution (v1)
- **Linux** (x86_64, aarch64): static musl binary tarballs (with mimalloc as the allocator to avoid musl's slow malloc), plus `.deb` and `.rpm` packages that include a systemd unit, a `janus` system user, and the default directories.
- **FreeBSD** (x86_64, aarch64): binary tarball with an rc.d script and a newsyslog entry ([`dist/janus.newsyslog.conf`](dist/janus.newsyslog.conf)); an official port/pkg after v1.
- **Verified on FreeBSD 15.2-RELEASE** (amd64, a KVM VM, 2026-12-13): builds with the packaged Rust 1.98 (aws-lc included, no extra steps beyond `pkg install rust cmake`), all tests pass. Installed as the rc script's header says (`pw useradd`, `install`, `sysrc`): `service janus configtest|start|status|reload|restart|stop` work; daemon(8) stays root, Janus drops to `janus` (uid/gid shown in the log), listens on 80/443 over IPv4 and IPv6, creates `/var/db/janus` 0700 for `janus`; restarts keep working. `[runtime] cpu_affinity` pins the workers through `cpuset_setaffinity` (checked with `cpuset -g -t`); a CPU outside the process's cpuset is refused; `workers = auto` follows a `cpuset -l` restriction. syslog through FreeBSD's syslogd (see Logging). In front of a real Odoo 19 (in podman on the host): login, web client, brotli asset bundles from the cache, websocket upgrade to the gevent port, `web.base.url` = `https://…` (proxy headers), Odoo version shown.
  - **Found and fixed:** the rc script put only Janus's pid in `/var/run/janus.pid`, so newsyslog (pointed at it) sent SIGHUP to Janus, which reloaded its config, while daemon(8) kept writing into the rotated (and compressed, so unlinked) file: every line after the first rotation was lost until a restart. Now daemon(8) also writes its own pid (`-P /var/run/janus.daemon.pid`) and the shipped newsyslog entry signals it; daemon reopens the file (`-H`). Verified: after `newsyslog -F`, new lines go to the new file and Janus isn't reloaded. The entry for a separate access log file (SIGUSR1 to Janus) verified too.
- **Docker / OCI image**: `scratch`/distroless base, multi-arch, runs as non-root.
- **`cargo install janus`** for everyone else (needs cmake and clang for aws-lc).
- Release artifacts are checksummed and signed; a reproducible build is a goal, not a v1 requirement.
- Dependency licenses are checked in CI with `cargo-deny` (permissive licenses only, compatible with MIT; aws-lc's ISC/Apache-2.0/OpenSSL terms are fine).

### Privileges
- **Never runs requests as root.**
- **Linux + systemd:** runs as the `janus` user from the start, using `AmbientCapabilities=CAP_NET_BIND_SERVICE` for ports 80/443. The unit ([`dist/janus.service`](dist/janus.service)) ships with hardening on (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, `SystemCallFilter=@system-service`, and so on); `systemd-analyze security` rates it 1.6. `ExecStartPre` runs `janus check --quiet`, which loads every certificate file as `janus`, so permission problems stop the start with a clear error.
  - **Verified on RHEL 10.3 (systemd 257, SELinux enforcing), December 2026.** The install
    steps from the unit's header worked, with a test certificate and a stand-in Odoo.
    - What was checked:
      - `janus check` passed as `janus` (`ExecStartPre`).
      - Janus ran as `janus` with only `CAP_NET_BIND_SERVICE` (capability mask `0x400`),
        `NoNewPrivs` and a seccomp filter. SELinux ran it as `unconfined_service_t`, the
        usual type for a binary in `/usr/local/bin`, and logged no denials (`ausearch -m AVC`).
      - Ports 80 and 443 opened over IPv4 and IPv6. HTTPS used X25519MLKEM768, port 80
        redirected to HTTPS, and Odoo received `X-Forwarded-For` and `X-Forwarded-Proto`.
      - systemd created `/var/lib/janus` (`janus`, 0700), `/var/log/janus` and `/run/janus`
        (`janus`, 0750). The access log was written there.
      - `systemctl restart` drained and stopped Janus in 2 ms. `systemctl reload` re-read
        the config.
      - `sudo janus maintenance … on` showed the maintenance page within a second. Turning it
        off from the dashboard API, as `janus`, worked: the file root wrote is handed to
        `janus`.
      - `systemd-analyze security`: 1.6, the same as on Debian.
    - **Found and fixed:** the unit had `ConfigurationDirectory=janus`. systemd wants that
      directory 0755 and warned at every start that `/etc/janus` (0750, holding the private
      key) was different. Setting 0750 in the unit would make systemd create it as
      `root:root` 0750, which `janus` can't read. The unit now leaves `/etc/janus` alone, and
      its install steps create it as `root:janus` 0750.
    - **Found and documented:** RHEL's `sudo` leaves `/usr/local/bin` out of the PATH, so
      `sudo janus maintenance` answers "command not found". The README gives the full path.
      `.rpm` packages, which install into `/usr/bin`, won't have this problem.
- **Linux, any start:** `PR_SET_NO_NEW_PRIVS` is set before any thread exists, so nothing Janus could be tricked into executing can gain privileges.
- **Started as root** (FreeBSD rc.d, plain Linux without systemd): Janus binds its listeners, opens its files, then **drops to the `janus` user/group** before accepting connections. It refuses to keep running as root after startup unless `--allow-root` is given (for containers that remap root).
  - `user = "janus"` / `group` in the config (CLI `--user`, `--group`); group defaults to the user's primary group. Supplementary groups come from the group database (`initgroups`), so membership in `odoo` carries over.
  - Order: check the user exists (before anything else, so a missing user fails fast) → set up the ACME state dir and `chown -R` it to the user → bind listeners, open the access log → `initgroups`, `setgid`, `setuid` → verify root can't be regained → serve.
  - A missing user is a startup error that says how to create it. Started as root on an OS other than Linux/FreeBSD: refused unless `--allow-root`.
  - Log rotation: the access log file is opened as root; after rotation the reopened file must be writable by `janus` (logrotate: `create 0640 janus adm`; newsyslog: owner `janus`, signal 30 = SIGUSR1 to Janus's pid). The log file of daemon(8) (`janus_logfile`, stdout and stderr) is rotated by signalling daemon(8) instead, see `dist/janus.newsyslog.conf`.
- **Filestore access** (`X-Accel-Redirect`): the `janus` user needs read-only access to the Odoo filestore, e.g. through membership in the `odoo` group (systemd: `SupplementaryGroups=odoo`; `ProtectHome=read-only` if the filestore is under `/home`). `janus check` warns if a configured filestore isn't readable; after dropping root, Janus warns if the `janus` user can't read it.
- Sandboxing (seccomp on Linux, Capsicum on FreeBSD): after v1.

### File layout
| | Linux | FreeBSD |
|---|---|---|
| Config | `/etc/janus/janus.toml` | `/usr/local/etc/janus/janus.toml` |
| State (ACME account keys, issued certs) | `/var/lib/janus/` | `/var/db/janus/` |
| Custom error pages (optional) | `/etc/janus/pages/` | `/usr/local/etc/janus/pages/` |
| Logs (only if file logging is enabled) | `/var/log/janus/` | `/var/log/janus/` |

- The state dir is owned by `janus`, mode `0700`; private keys are `0600`. `janus check` errors on looser permissions.
- All paths can be overridden (`--config`, `state_dir`).
- Running without a config file (`janus --domain … --odoo …`) still needs a writable state dir for ACME. It defaults to the paths above, or `./janus-state/` with a warning when they aren't writable (development/macOS).

## Configuration examples

### Minimal config example
```toml
domain = "erp.example.com"
odoo   = "127.0.0.1:8069"
# everything else is a default
```

The top-level `domain` + `odoo` form is shorthand for a single `[[site]]`. Mixing the shorthand with `[[site]]` blocks is a config error.

### Multi-site example with overrides
```toml
[runtime]
workers      = 4              # default "auto" = all available CPUs
cpu_affinity = [0, 1, 2, 3]   # optional: pin Janus to these cores

[tls]
mode = "tls13"

# Shared instance: one database per customer subdomain (Odoo dbfilter = ^%d$)
[[site]]
domain = ["*.erp.example.com"]
odoo   = "10.0.0.5:8069"
cert   = "/etc/janus/certs/erp.example.com.pem"   # wildcard: from files in v1 (e.g. Cloudflare Origin CA)
key    = "/etc/janus/certs/erp.example.com.key"

# Dedicated instance for one customer, on its own PostgreSQL
[[site]]
domain = ["erp.bigcustomer.com"]
odoo   = "10.0.0.6:8069"
filestore = "/mnt/odoo-bigcustomer/filestore"
timeout   = "10m"

[site.admin_paths]
allow_from = ["203.0.113.0/24"]

[site.limits]
max_body = "512MiB"

[site.timeouts]
"/report/" = "1h"

[dashboard]
user          = "admin"
password_hash = "$argon2id$..."
```

---

## Performance targets
*Targets to be validated with benchmarks against nginx on the same hardware before v1; the numbers may be adjusted, but the comparison stays a release gate.*
- p99 added latency vs. direct-to-Odoo: < 1 ms (uncached, keepalive)
- Throughput: ≥ nginx req/s per core for cached static assets
- Memory: bounded by cache cap + per-connection overhead; no unbounded buffering
- TLS handshakes/s per core, with PQC hybrid vs. classical, measured

**Measured against nginx (December 2026), as an internal check.** The goal was to find
out where Janus costs more than nginx, and fix what could be fixed. These numbers are not
for publishing: one machine, loopback, and one load generator.

- **Setup.**
  - Machine: Ryzen 5 7600X (6 cores, 12 threads), RHEL 10.3, performance governor.
  - CPU pinning: each proxy on 4 threads (2 cores: CPUs 0,1,6,7), the backend on 4 others,
    and the load generator ([oha](https://github.com/hatoo/oha) 1.16) on the last 4.
    Rootless podman can't pin containers, so every process is pinned with `taskset`.
  - TLS on both sides: TLS 1.3 with X25519MLKEM768.
  - nginx 1.29 (podman): 4 workers, `reuseport`. Without `reuseport` one worker took
    most connections and nginx looked slower than it is.
  - Janus: release build, 4 workers.
  - Both: access logs off. Janus also had `throttle.allow_from = ["127.0.0.1"]`, because all
    load comes from one address.
  - Backend: nginx serving a static file, kept alive. Each figure is the median of 3
    alternating 12-second runs. CPU per request is the proxy's CPU time divided by the
    requests answered.
- **Results.**

  | Scenario | Janus | nginx |
  |---|---|---|
  | A: HTTP/1.1 keep-alive, 1 KB, 64 connections | 145k req/s, 21 µs/req, p99 0.69 ms | 172k req/s, 18 µs/req, p99 0.56 ms |
  | B: HTTP/2, 1 KB, 8 connections × 16 streams | 131k req/s, 24 µs/req | 186k req/s, 15 µs/req |
  | C: a new TLS connection per request, 32 at once | 16.5k/s, 208 µs each | 9.9k/s, 378 µs each |
  | D: 1 MB responses, keep-alive, 16 connections | 8.0 GB/s, 413 µs/req | 4.9 GB/s, 623 µs/req |
  | E: fixed 80k req/s (A's traffic) | p99 5.0 ms, 21 µs/req | p99 1.2 ms, 17 µs/req |
  | E: fixed 40k req/s | p99 1.0 ms | p99 0.6 ms |
  | Odoo 19: `web.assets_web.min.js` (4.1 MB) with a session cookie, 16 connections | 16.4k/s, 190 µs/req, 696 KB sent | 130/s, 30.6 ms/req, 1,135 KB sent |
  | Odoo 19: `/web/login` at 50/s | p50 6.4 ms, p99 8.5 ms | p50 6.0 ms, p99 8.1 ms |

  - **Where Janus wins.**
    - New TLS connections: 1.7× as many per second, at 0.55× the CPU each.
    - Large bodies: 1.6× more throughput. nginx buffers them to temporary files by default.
    - Odoo's asset bundles. Janus serves them from its cache as brotli-11, compressed once.
      With Odoo's recommended config, nginx gzips the 4 MB bundle again for every response:
      160× more CPU per bundle, and 63% more bytes sent.
  - **Where Janus costs more.**
    - Tiny proxied requests: Janus spends 3.5 µs more per HTTP/1.1 request than nginx (21 µs
      against 18 µs), and 9 µs more per HTTP/2 request (24 µs against 15 µs).
    - In practice Odoo is the limit long before this. One `/web/login` takes Odoo about
      6 ms, and against Odoo both proxies give the same latency.
- **Found and fixed (scenario A went from 136k to 145k req/s, B from 124k to 131k).**
  - We profiled with [pprof-rs](https://github.com/tikv/pprof-rs) sampling a release build,
    because perf needs root there.
  - Janus's own code took 37% of the CPU in A. The rest was TLS, hyper's server and client,
    and the scheduler. After the fixes, Janus's own code takes 26%.
  - **The path was normalized seven times per request**, each time allocating: once for
    the route, once for the scanner check, and five times in the login detector. Now it's
    normalized once per request (`OdooPath`), and a path that is already plain (lowercase
    ASCII, no `%`, `\`, empty, `.` or `..` segments, no trailing slash) is used as it is,
    without copying. A test checks the shortcut against the full normalization on 200,000
    generated paths.
  - **Header stripping** looked up each of the 16 hop-by-hop and forwarding header names. Now
    it makes one pass over the headers that are actually present, and allocates only when
    something needs removing.
  - **The Cloudflare header scrub** looked up 9 names on every request. Now it returns at
    once when none of them is present.
  - **Encoding negotiation** lowercased each `Accept-Encoding` token into a new string. Now
    it compares without allocating.
  - **The upstream URI** was rebuilt from text and parsed again. Now it reuses the parsed
    path.
- **Not changed, on purpose.**
  - Odoo answers an asset bundle requested without a session cookie with a new anonymous
    session (`Set-Cookie`). Neither proxy caches such an answer, and that's correct. Browsers
    get a session from the first page they load, so their asset requests carry a cookie and
    get the cached copy.
  - Uncached compressible answers (brotli quality 4, gzip level 5) cost Janus about twice the
    CPU of nginx's default gzip level 1, for about 20% fewer bytes. This only applies to
    answers that can't be cached.
- **Open.**
  - At a fixed rate, Janus's slowest 1% of requests are slower than nginx's: 0.3–0.8% of
    requests take over 2 ms, against 0.15–0.25% for nginx. The slow requests come in bursts
    of about 100 ms. These checks were tried and made no difference:
    - glibc trimming its heap: switching it off didn't help.
    - Backend reconnects: the backend keeps connections open for 10M requests.
    - Two Janus workers instead of four: much worse.
  - Still to compare: the remaining HTTP/2 gap (hyper's h2 server), and classical against
    post-quantum handshakes.

## Open questions
*None at the moment.*
