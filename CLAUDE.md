# Janus

A reverse proxy built only for Odoo, in Rust: TLS 1.3 with post-quantum key exchange
(X25519MLKEM768), built-in Let's Encrypt, and no nginx-style configuration needed.
MIT licence. **DESIGN.md is the source of truth**: read the section you're changing, and
update it (an "Implemented: …" block) whenever behaviour changes. Also update README.md: its
status line and the user-facing sections.

## Commands

- `cargo build`, `cargo build --release`
- `cargo test -q` runs about 130 tests, including the end-to-end tests in `src/e2e_tests.rs`,
  which use a fake Odoo, real TLS and the admin listener.
- `cargo fmt` and `cargo clippy --all-targets -q` must both be clean before a task is done.
- `janus check --config FILE` prints the resolved config and notes.
  `examples/janus.toml` fails `check` only because its certificate files don't exist; that's
  expected.

## Stack and layout

- **Stack:** Rust 2024; tokio, hyper 1, rustls with aws-lc-rs, arc-swap, tracing, serde_json,
  argon2, nix.
- **Body type:** one everywhere, `crate::body::Body` (a `BoxBody<Bytes, BoxError>`).
- **Request path:** `src/listener` (accept, TLS, port 80) → `src/proxy/mod.rs`
  (`Proxy::handle` → `forward`).
- **Odoo-specific checks:** `src/site`, `src/throttle`, `src/cache`, `src/compress`,
  `src/pages`.
- **Long-lived state:** objects on `Proxy` (`metrics`, `maintenance`, `spool`) outlive config
  reloads. The config and site table are swapped with arc-swap (`src/reload.rs`,
  `src/runtime.rs`).
- **Admin listener:** `src/admin`, serving the dashboard (`ui/` is embedded with
  `include_str!`), `/metrics`, `/api/*`, and `POST /api/maintenance`.
- **State dir:** `<state_dir>` (default `/var/lib/janus`) holds the ACME data,
  `maintenance.json` and `spool/`. It is always prepared at startup, before dropping root.

## How work is done here

- **Test against the real thing**, not just unit tests: run the release binary against a
  fake Odoo (a small Python `http.server`) or real Odoo 19 in Docker. Then do mutation checks:
  break the new logic on purpose, confirm a test fails, and restore it.
- **Local ports:** 18443 (https), 18080 (http), 18099 (admin), 18069 (fake Odoo). Port 8080
  on the user's Mac belongs to another app.
- **Scratch files** go in the session scratchpad. Stop only processes you started, by pid.
- **Docker:** the user is short on disk. Remove every image, container, volume and network you
  created. Never prune globally, and never touch the user's own volumes.
- **Dashboard charts:** follow the dataviz skill. Validate the palette with its script and
  look at screenshots taken with headless Chrome over CDP, in light and dark mode.
- **Writing:** user-facing text (logs, `check` notes, docs) uses plain words and says what
  happens and what to do about it.
