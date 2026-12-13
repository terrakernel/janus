# Janus

A reverse proxy built only for Odoo. It terminates TLS (TLS 1.3 with post-quantum key
exchange), works out of the box, and needs no nginx-style configuration.

```sh
janus --domain erp.example.com --odoo 127.0.0.1:8069
```

**Status:** early development. Works: TLS 1.3 + post-quantum, HTTP/1.1 and HTTP/2,
site selection by hostname, websockets, Odoo proxy headers, database manager lockdown,
built-in Let's Encrypt (HTTP-01, renewal via ARI), access log (JSON / text / nginx
`combined`, file reopen on SIGUSR1), logging to syslog (either log or both), config reload on SIGHUP or when the config file changes, renewed certificate files picked up
automatically (certbot, Cloudflare Origin CA), dropping root to the
`janus` user, brotli/gzip compression, in-memory cache for Odoo's asset bundles and static
files (when many browsers ask for the same file at once, Odoo is asked once), per-path timeouts, login throttling (per IP and per account, browser and RPC logins), per-address limits
(request rate, requests waiting on Odoo, connections) and blocking of vulnerability scanners (known probe paths, or 404s for many different
paths in a minute),
filestore downloads (Odoo's `x_sendfile = True`; Janus sends the files),
the real client IP behind Cloudflare (detected automatically) and Cloudflare's Authenticated
Origin Pulls (per site), a built-in dashboard (with each site's Odoo version) and
Prometheus `/metrics` on the admin listener, maintenance mode and per-site error pages,
reading Odoo's answers ahead of slow clients (spooled to disk, so Odoo's workers are freed).
Compared with nginx on the same machine, Janus makes 1.7× more new TLS connections per second,
moves large answers 1.6× faster and serves Odoo's asset bundles with about 1/160 of the CPU.
On tiny proxied requests it spends a few microseconds more per request. Odoo itself takes
milliseconds per request, so this doesn't show behind Odoo
(see "Performance targets" in DESIGN.md). See [DESIGN.md](DESIGN.md) for the design.

## Development

```sh
cargo build                # needs a C compiler (aws-lc)
cargo test
cargo run -- check --domain erp.example.com
cargo run -- check --config examples/janus.toml   # errors until the cert files it names exist
```

In production, the one-line form gets its certificate from Let's Encrypt. It needs port 80
reachable from the internet and DNS for the domain pointing at this server:

```sh
janus --domain erp.example.com --odoo 127.0.0.1:8069 --acme-email ops@example.com
```

Add `--acme-staging` while testing, to stay clear of Let's Encrypt's rate limits.

Run locally against an Odoo on port 8069, without root, with your own certificate:

```sh
cargo run -- --domain erp.test --odoo 127.0.0.1:8069 \
  --cert erp.pem --key erp.key \
  --listen-https 127.0.0.1:8443 --listen-http 127.0.0.1:8080
curl --resolve erp.test:8443:127.0.0.1 --cacert erp.pem https://erp.test:8443/web/login
```

On macOS, generate test certificates with `-pkeyopt ec_param_enc:named_curve` (LibreSSL
otherwise writes explicit curve parameters, which rustls and browsers reject).

Logs: `JANUS_LOG=debug cargo run -- …`

## Running as a service

**Linux (systemd):** [`dist/janus.service`](dist/janus.service) runs Janus as the `janus`
user with only `CAP_NET_BIND_SERVICE`, and with systemd's sandboxing on
(`systemd-analyze security janus`: 1.6, "OK"). Installation steps are at the top of the file.

```sh
systemctl reload janus     # re-read the config now (SIGHUP); a bad config keeps the old one live
journalctl -u janus -f     # events and the access log
```

**FreeBSD (rc.d):** [`dist/janus.rc`](dist/janus.rc). Janus starts as root, binds its ports,
then switches to the `janus` user (`--user`/`--group` to change it). Tested on FreeBSD 15.2.
Install [`dist/janus.newsyslog.conf`](dist/janus.newsyslog.conf) too, so `/var/log/janus.log` is
rotated without losing lines.

```sh
sysrc janus_enable=YES && service janus start
service janus reload       # SIGHUP
service janus configtest   # janus check
```

To send the logs to syslog instead (on FreeBSD, or to have rsyslog forward them), set
`[log] events = "syslog"` and/or `access = "syslog"`, with `syslog_facility` (default
`daemon`) to route them in `syslog.conf`. Janus talks to the local daemon's socket and never
waits on it: when it's busy or gone, lines are dropped and counted in
`janus_syslog_dropped_total`, and requests carry on as usual.

Certificate files from another tool (certbot) must be readable by `janus`, e.g.
`chgrp janus privkey.pem && chmod 640 privkey.pem`. `janus check` (run as `janus`) and the
startup log catch this.

Janus checks the config file and the certificate files every 2 seconds, so no reload is
needed after editing the config or after certbot renews (no `--deploy-hook` either):

- A changed config file is reloaded as with `SIGHUP`, once it has stopped changing. A config
  that doesn't load is logged as an error and the running one stays.
- A changed certificate or key file is read again and used for new connections; open
  connections are unaffected. It's skipped, with a warning, when the certificate and key
  don't belong together (yet), or when the new certificate leaves out a name the current one
  covers; the current certificate keeps serving, and the files are tried again when they
  change. Symlinks (certbot's `live/` directory) are followed.
- `janus_certificate_reloads_total{result}` and `janus_reloads_total{result}` on `/metrics`
  count both, for alerting.

### Filestore downloads

With `x_sendfile = True` in `odoo.conf`, Odoo only checks access and Janus sends the file
(attachments, images, asset bundles) from the filestore, so Odoo's workers aren't tied up
pushing downloads. Janus must be able to read the filestore:

- same machine: add `janus` to Odoo's group (systemd: `SupplementaryGroups=odoo`, and
  `ProtectHome=read-only` if the filestore is under `/home`);
- Odoo in a container or on another machine: mount the filestore on the Janus host and set
  `filestore = "/path/to/filestore"` for the site (the folder that holds one folder per
  database). Without access to the filestore, leave `x_sendfile` off.

### Maintenance mode

While you upgrade Odoo, visitors get a "down for maintenance" page (`503`, rechecked every
30 seconds) instead of half-migrated screens or errors:

```sh
sudo janus maintenance erp.example.com on --message "Upgrading to Odoo 19, back at 14:00"
sudo janus maintenance erp.example.com on --allow 203.0.113.7   # you can still check the site
sudo janus maintenance                                          # which sites are in maintenance
sudo janus maintenance erp.example.com off
```

On RHEL, Fedora, Rocky and Alma, `sudo` leaves `/usr/local/bin` out of the PATH, so it answers
`sudo: janus: command not found`: write `sudo /usr/local/bin/janus maintenance …` there.

The site's admin addresses (`admin_paths.allow_from`) and any `--allow` address still reach
Odoo. A running Janus applies the change within a second; it's kept in the state dir, so it
survives a restart. The dashboard can switch it too. Running `on` again replaces the message
and the addresses.

**Your own pages:** `error_pages = "/etc/janus/pages/erp"` for a site, with any of
`502.html`, `503.html`, `504.html`, `maintenance.html` (and `400`, `403`, `404`, `413`,
`429`, `500`), served as they are in place of Janus's pages. They replace only pages Janus
makes itself (Odoo's own error pages pass through), are read at startup and on reload, and
must be self-contained (inline CSS and images): while the site is down, nothing else on it
loads.

### Monitoring

**Dashboard:** open `http://localhost:8099/` on the server (from your machine:
`ssh -L 8099:localhost:8099 server`, then the same address). It shows requests, errors,
Odoo's response times, what Janus refused (logins, limits, scanners), each site's Odoo and
certificate status, and recent events, for the last hour or 24 hours, updating live. It
keeps that history in memory only. Without a password it's served only on a local address;
to set one, run `janus hash-password` and put `user` and `password_hash` under
`[dashboard]`.

**Prometheus:** Janus serves metrics at `http://127.0.0.1:8099/metrics` (the admin listener;
`[dashboard] listen` moves it, `"unix:/run/janus/admin.sock"` for a Unix socket, `"off"`
turns it off). `/health` answers `ok` while Janus runs. Among the metrics: requests by site
and status code, response times (Janus and Odoo), whether Odoo is accepting connections,
certificate expiry, cache hits, TLS handshakes (post-quantum share), and everything Janus
refused itself (logins, rates, scanners). For example:

```yaml
# alert rules
- alert: OdooDown
  expr: janus_odoo_up{port="http"} == 0 unless on(site) janus_maintenance == 1
  for: 2m
- alert: ServerErrors   # maintenance pages are planned 503s: left out
  expr: |
    sum by (site) (rate(janus_requests_total{code=~"5.."}[5m]))
      - sum by (site) (rate(janus_maintenance_responses_total[5m]))
      > 0.05 * sum by (site) (rate(janus_requests_total[5m]))
  for: 5m
- alert: CertificateExpiresSoon
  expr: janus_certificate_expiry_timestamp_seconds - time() < 14 * 86400
```

A local Prometheus scrapes it without a password. To ask for one, run
`janus hash-password`, put `user`, `password_hash` and `metrics_auth = true` under
`[dashboard]`.

## License

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 TERRAKERNEL. PTE. LTD
