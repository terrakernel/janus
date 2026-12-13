//! Janus: a reverse proxy built only for Odoo. See DESIGN.md.

mod admin;
mod body;
mod cache;
mod cloudflare;
mod compress;
mod config;
mod listener;
mod logging;
mod maintenance;
mod metrics;
mod odoo;
mod pages;
mod platform;
mod proxy;
mod reload;
mod runtime;
mod site;
mod spool;
mod throttle;
mod tls;
mod watch;

#[cfg(test)]
mod e2e_tests;

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{info, warn};

use crate::cache::Cache;
use crate::config::{CliOverrides, Config, RuntimeConfig};
use crate::logging::access::AccessLog;
use crate::platform::affinity;
use crate::platform::privileges::{self, Plan};
use crate::proxy::Proxy;
use crate::reload::Reloader;
use crate::runtime::{Runtime, Shared};
use crate::tls::AcmeManager;
use crate::tls::acme::{self, Acme, Challenges};

/// How long open connections (and long requests) get to finish after SIGTERM.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Parser)]
#[command(name = "janus", version, about = "A reverse proxy built only for Odoo")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    #[command(flatten)]
    overrides: CliOverrides,
}

#[derive(Subcommand)]
enum Command {
    /// Run the proxy (the default when no subcommand is given)
    Run,
    /// Validate the config (and load its certificate files) and print the effective settings
    Check {
        /// Print only warnings and errors (for systemd's ExecStartPre)
        #[arg(long, short)]
        quiet: bool,
    },
    /// Hash a dashboard password (argon2) for the config file
    HashPassword,
    /// Turn maintenance mode on or off for a site (no arguments: list sites in maintenance)
    Maintenance {
        /// Any of the site's domains
        site: Option<String>,
        state: Option<OnOff>,
        /// Shown on the maintenance page (e.g. "Upgrading to Odoo 19, back at 14:00")
        #[arg(long)]
        message: Option<String>,
        /// Also let this address (or CIDR range) through, besides the site's admin addresses;
        /// repeatable
        #[arg(long, value_name = "IP")]
        allow: Vec<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum OnOff {
    On,
    Off,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    logging::init();
    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cli: Cli) -> Result<()> {
    match cli.command.unwrap_or(Command::Run) {
        Command::Run => run(Config::load(&cli.overrides)?, cli.overrides),
        Command::Check { quiet } => check(&Config::load(&cli.overrides)?, quiet),
        Command::HashPassword => hash_password(),
        Command::Maintenance {
            site,
            state,
            message,
            allow,
        } => maintenance_cmd(&Config::load(&cli.overrides)?, site, state, message, &allow),
    }
}

fn run(config: Config, cli: CliOverrides) -> Result<()> {
    logging::apply_events(&config.log)?; // everything from here on goes where configured
    if !platform::PRODUCTION_OS {
        warn!("this OS is supported for development and testing only");
    }
    for note in config_notes(&config) {
        warn!("{note}");
    }
    // Decide about root first, so a missing `janus` user fails before anything happens.
    let privileges = privileges::plan(&config.user, config.group.as_deref(), config.allow_root)?;
    privileges::no_new_privs()?; // before any thread exists
    let tokio_rt = build_tokio(&config.runtime)?;
    let workers = config.runtime.effective_workers();
    let rt = Runtime::build(config, None)?;

    // The state dir (ACME account and certificates, maintenance mode): prepared before
    // dropping root, so it can be created and handed over. ACME issuing starts once
    // listeners are up.
    let state_dir = acme::prepare_state_dir(rt.config.state_dir.as_deref())?;
    let challenges = Arc::new(Challenges::default());
    let acme = if rt.acme_targets.is_empty() {
        None
    } else {
        info!(state_dir = %state_dir.display(), ca = rt.config.acme.directory_url(), "ACME enabled");
        Some(Arc::new(Acme::new(
            &rt.config.acme,
            &state_dir,
            challenges.clone(),
        )?))
    };
    if let Plan::Drop(target) = &privileges {
        privileges::chown_tree(&state_dir, target)?;
    }

    tokio_rt.block_on(async move {
        let https = listener::bind(&rt.config.listen.https)?;
        let http = listener::bind(&rt.config.listen.http)?;
        let owner = match &privileges {
            Plan::Drop(t) => Some((t.uid, t.gid)),
            _ => None,
        };
        let admin_listener = admin::Listener::bind(&rt.config.dashboard, owner)?;
        let access = Arc::new(AccessLog::start(&rt.config.log)?);

        // Everything that needs root is done: ports bound, files open.
        match &privileges {
            Plan::Drop(target) => {
                privileges::drop_to(target)?;
                info!(user = %target.name, uid = target.uid, gid = target.gid, "dropped root privileges");
                for note in reload_readability(&rt.config) {
                    warn!("{note}");
                }
            }
            Plan::StayRoot => warn!("running as root (--allow-root)"),
            Plan::Unprivileged => {}
        }

        let shutdown = CancellationToken::new();
        let tasks = TaskTracker::new();
        logging::reopen_on_sigusr1(access.clone())?;
        let cache = Arc::new(Cache::new(rt.config.cache.memory.0));
        let proxy = Arc::new(Proxy::new(
            shutdown.clone(),
            tasks.clone(),
            access.clone(),
            cache,
        ));
        odoo::start_probes(&rt.sites.sites, shutdown.clone()).await;
        proxy.maintenance.set_dir(&state_dir);
        proxy.spool.set_dir(&state_dir.join(spool::DIR));
        tokio::spawn(proxy.maintenance.clone().watch(shutdown.clone()));
        let acme = acme.map(|acme| {
            let manager = Arc::new(AcmeManager::new(acme, shutdown.clone()));
            manager.sync(&rt.acme_targets); // loads stored certificates; starts renewal tasks
            manager
        });

        let addrs = |ls: &[tokio::net::TcpListener]| -> Vec<String> {
            ls.iter()
                .filter_map(|l| l.local_addr().ok())
                .map(|a| a.to_string())
                .collect()
        };
        info!(
            version = env!("CARGO_PKG_VERSION"),
            workers = %workers,
            sites = rt.sites.sites.len(),
            tls_mode = %rt.config.tls.mode,
            https = ?addrs(&https),
            http = ?addrs(&http),
            "janus started"
        );

        let shared = Shared::new(rt);
        tokio::spawn(
            proxy
                .cloudflare
                .clone()
                .refresh_loop(shared.clone(), shutdown.clone()),
        );
        tokio::spawn(metrics::history::run(
            proxy.metrics.clone(),
            shared.clone(),
            shutdown.clone(),
        ));
        for l in https {
            tokio::spawn(listener::serve_https(l, shared.clone(), proxy.clone()));
        }
        if let Some(l) = admin_listener {
            tokio::spawn(admin::serve(l, shared.clone(), proxy.clone()));
        }
        for l in http {
            tokio::spawn(listener::serve_http(
                l,
                shared.clone(),
                proxy.clone(),
                challenges.clone(),
            ));
        }
        let reloader = Reloader {
            shared,
            cli,
            acme,
            shutdown: shutdown.clone(),
            metrics: proxy.metrics.clone(),
            lock: Arc::default(),
        };
        tokio::spawn(watch::Watcher::new(reloader.clone()).run(shutdown.clone()));
        reloader.on_sighup()?;

        listener::shutdown_signal().await?;
        info!(timeout = ?DRAIN_TIMEOUT, "shutting down: draining connections");
        shutdown.cancel();
        tasks.close();
        if tokio::time::timeout(DRAIN_TIMEOUT, tasks.wait())
            .await
            .is_err()
        {
            warn!(
                open = tasks.len(),
                "drain timeout reached; closing remaining connections"
            );
        }
        access.close();
        info!("stopped");
        Ok(())
    })
}

/// After dropping root: files a reload will read that this user can't, so the problem shows
/// now instead of at the next reload.
fn reload_readability(config: &Config) -> Vec<String> {
    let files = config.source.iter().chain(
        config
            .sites
            .iter()
            .flat_map(|s| s.cert.iter().chain(s.key.iter())),
    );
    let mut notes = Vec::new();
    for site in &config.sites {
        if let Some(dir) = &site.error_pages
            && let Err(e) = std::fs::read_dir(dir)
        {
            notes.push(format!(
                "site `{}`: error_pages {} isn't readable after dropping root ({e}); a reload \
                 (SIGHUP) will fail until it is",
                site.domain[0],
                dir.display(),
            ));
        }
        if let Some(fs) = &site.filestore
            && let Err(e) = std::fs::read_dir(fs)
        {
            notes.push(format!(
                "site `{}`: filestore {} isn't readable after dropping root ({e}); downloads Odoo \
                 hands over with X-Accel-Redirect will fail (add `{}` to Odoo's group)",
                site.domain[0],
                fs.display(),
                config.user,
            ));
        }
    }
    for f in files {
        if let Err(e) = std::fs::File::open(f) {
            notes.push(format!(
                "{} isn't readable after dropping root ({e}); reloading it (on SIGHUP, or \
                 when it changes) will fail until it is (e.g. `chgrp {} {0}` and make it \
                 group-readable)",
                f.display(),
                config.group.as_deref().unwrap_or(&config.user),
            ));
        }
    }
    notes
}

/// Warnings about the config that don't stop Janus from running.
pub(crate) fn config_notes(config: &Config) -> Vec<String> {
    let mut notes = Vec::new();
    for site in &config.sites {
        if site.cloudflare_origin_pulls != config::OriginPulls::Off
            && config.cloudflare.mode == config::CloudflareMode::Off
        {
            notes.push(format!(
                "site `{}`: cloudflare_origin_pulls is set but [cloudflare] mode = \"off\", so the \
                 visitors' addresses from Cloudflare's headers aren't used (set mode = \"auto\" or \
                 \"only\")",
                site.domain[0]
            ));
        }
    }
    if (config.log.events == config::EventDest::Syslog
        || config.log.access == config::AccessDest::Syslog)
        && let Some(missing) = logging::syslog::missing_socket(&config.log)
    {
        notes.push(format!(
            "[log] sends to syslog, but {missing}; Janus won't start like this"
        ));
    }
    let max_404 = throttle::limits::MAX_NOT_FOUND_PER_MINUTE;
    if config.throttle.not_found_per_minute > max_404 {
        notes.push(format!(
            "throttle.not_found_per_minute = {} is more than Janus can count; using {max_404}",
            config.throttle.not_found_per_minute
        ));
    }
    for site in &config.sites {
        let name = &site.domain[0];
        if let Some(fs) = &site.filestore
            && let Err(e) = std::fs::read_dir(fs)
        {
            notes.push(format!(
                "site `{name}`: filestore {} isn't readable ({e}); if Odoo runs with \
                 x_sendfile = True, its downloads will fail",
                fs.display()
            ));
        }
        if let Some(t) = site.timeouts.get("/") {
            notes.push(format!(
                "site `{name}`: `[site.timeouts]` \"/\" = \"{t}\" applies to every path, so it also \
                 replaces the 15m for reports, exports and imports; use `timeout = \"{t}\"` for the \
                 site's default instead"
            ));
        }
        if site.odoo.is_private() == Some(false) {
            notes.push(format!(
                "site `{name}`: Odoo address {} is public. Odoo with proxy_mode trusts \
                 X-Forwarded-For from anyone who reaches it: firewall it so only Janus can",
                site.odoo
            ));
        }
    }
    if config.uses_acme() && config.acme.is_letsencrypt() {
        if !config.listen.http.iter().any(|a| a.port() == 80) {
            notes.push(
                "Let's Encrypt validates on port 80, but [listen] http has no port-80 address: \
                 issuing will fail unless port 80 is forwarded to it"
                    .into(),
            );
        }
        if config.acme.staging {
            notes.push(
                "[acme] staging: certificates are for testing; browsers won't trust them".into(),
            );
        }
    }
    if config.dashboard.remote() {
        let d = &config.dashboard;
        notes.push(if d.password_hash.is_none() {
            format!(
                "[dashboard] listen = \"{}\" is reachable from other machines with no password: \
                 anyone who can connect sees /metrics, and the dashboard is refused until a \
                 password is set. Keep it on a private network, or set `user`, \
                 `password_hash` (and `metrics_auth = true`)",
                d.listen
            )
        } else {
            format!(
                "[dashboard] listen = \"{}\" is plain HTTP: the password crosses the network \
                 unencrypted. Prefer 127.0.0.1 with an SSH tunnel, or a private network",
                d.listen
            )
        });
    }
    notes
}

/// Where maintenance mode is kept: the state dir as Janus uses it (the development
/// fallback `./janus-state` if that's where Janus put it).
fn maintenance_file(config: &Config) -> std::path::PathBuf {
    let (dir, explicit) = config::state_dir(config.state_dir.as_deref());
    let local = std::path::Path::new("janus-state");
    if !explicit && !dir.is_dir() && local.is_dir() {
        return local.join(maintenance::FILE);
    }
    dir.join(maintenance::FILE)
}

/// `janus maintenance [<site> on|off]`: writes the maintenance file; a running Janus
/// applies it within a second.
fn maintenance_cmd(
    config: &Config,
    site: Option<String>,
    state: Option<OnOff>,
    message: Option<String>,
    allow: &[String],
) -> Result<()> {
    let path = maintenance_file(config);
    let current = maintenance::load_or_default(&path)?;
    let Some(site) = site else {
        if current.sites.is_empty() {
            println!("No site is in maintenance.");
        }
        for (name, e) in &current.sites {
            println!(
                "{name}: in maintenance (switched on {})",
                local_time(e.since)
            );
            if let Some(m) = &e.message {
                println!("  message: {m}");
            }
            if !e.allow.is_empty() {
                println!("  also let through: {}", e.allow.join(", "));
            }
        }
        return Ok(());
    };
    let want = site.trim().trim_end_matches('.').to_ascii_lowercase();
    let Some(cfg) = config
        .sites
        .iter()
        .find(|s| s.domain.iter().any(|d| d.eq_ignore_ascii_case(&want)))
    else {
        let known: Vec<&str> = config.sites.iter().map(|s| s.domain[0].as_str()).collect();
        bail!(
            "no site `{site}` in the config (sites: {})",
            known.join(", ")
        );
    };
    let name = cfg.domain[0].clone();
    let Some(state) = state else {
        match current.sites.get(&name) {
            Some(e) => println!(
                "{name}: in maintenance (switched on {})",
                local_time(e.since)
            ),
            None => println!("{name}: not in maintenance"),
        }
        return Ok(());
    };
    let mut next = current.clone();
    match state {
        OnOff::On => {
            next.sites
                .insert(name.clone(), maintenance::entry(message, allow)?);
        }
        OnOff::Off => {
            if message.is_some() || !allow.is_empty() {
                bail!("--message and --allow go with `on`");
            }
            if next.sites.remove(&name).is_none() {
                println!("{name} was not in maintenance.");
                return Ok(());
            }
        }
    }
    if let Some(dir) = path.parent()
        && !dir.is_dir()
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("creating the state dir {}", dir.display()))?;
    }
    maintenance::save(&path, &next).map_err(|e| {
        let denied = e.chain().any(|c| {
            c.downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
        });
        if denied {
            e.context("permission denied: run it with sudo (or as the user Janus runs as)")
        } else {
            e
        }
    })?;
    match state {
        OnOff::On => {
            let admins: Vec<String> = cfg
                .admin_paths
                .allow_from
                .iter()
                .map(ToString::to_string)
                .collect();
            println!("{name} is in maintenance: visitors get the maintenance page (503).");
            let through: Vec<String> = admins.iter().chain(allow.iter()).cloned().collect();
            if through.is_empty() {
                println!(
                    "Nobody gets through to Odoo. To check the upgrade yourself, add --allow <your IP> \
                     (or set admin_paths.allow_from for the site)."
                );
            } else {
                println!("Let through: {}", through.join(", "));
            }
        }
        OnOff::Off => println!("{name} is out of maintenance."),
    }
    println!(
        "A running Janus applies this within a second ({}).",
        path.display()
    );
    Ok(())
}

fn local_time(unix: u64) -> String {
    let ago = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_sub(unix);
    let (h, m) = (ago / 3600, ago % 3600 / 60);
    if h > 0 {
        format!("{h} h {m} min ago")
    } else if m > 0 {
        format!("{m} min ago")
    } else {
        "just now".into()
    }
}

/// `janus hash-password`: reads a password (twice, without echo, on a terminal; one line
/// otherwise) and prints its argon2id hash for `[dashboard] password_hash`.
fn hash_password() -> Result<()> {
    use argon2::password_hash::PasswordHasher;
    use std::io::{BufRead, IsTerminal, Write};
    let stdin = std::io::stdin();
    let read_line = |prompt: &str| -> Result<String> {
        let tty = stdin.is_terminal();
        if tty {
            eprint!("{prompt}");
            std::io::stderr().flush()?;
        }
        // No echo while typing on a terminal.
        let saved = if tty {
            use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
            let saved = tcgetattr(&stdin)?;
            let mut quiet = saved.clone();
            quiet.local_flags.remove(LocalFlags::ECHO);
            tcsetattr(&stdin, SetArg::TCSANOW, &quiet)?;
            Some(saved)
        } else {
            None
        };
        let mut line = String::new();
        let read = stdin.lock().read_line(&mut line);
        if let Some(saved) = saved {
            nix::sys::termios::tcsetattr(&stdin, nix::sys::termios::SetArg::TCSANOW, &saved)?;
            eprintln!();
        }
        read?;
        Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    };
    let password = read_line("Password: ")?;
    if password.is_empty() {
        bail!("empty password");
    }
    if stdin.is_terminal() && read_line("Again: ")? != password {
        bail!("the passwords don't match");
    }
    if password.chars().count() < 12 {
        eprintln!("warning: a password under 12 characters is easy to guess");
    }
    let hash = argon2::Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow::anyhow!("hashing: {e}"))?;
    println!("{hash}");
    if std::io::stdout().is_terminal() {
        eprintln!(
            "\nPut it in the config:\n\n[dashboard]\nuser          = \"admin\"\npassword_hash = \"{hash}\""
        );
    }
    Ok(())
}

/// Builds the tokio runtime from `[runtime]`. Done once at startup.
fn build_tokio(rc: &RuntimeConfig) -> Result<tokio::runtime::Runtime> {
    let workers = rc.effective_workers();
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder
        .worker_threads(workers.count)
        .max_blocking_threads(rc.blocking_threads)
        .thread_name("janus-rt")
        .enable_all();

    if let Some(cpus) = rc.cpu_affinity.clone() {
        if affinity::SUPPORTED {
            affinity::validate(&cpus)?;
            // Workers start first, so they get one CPU each in list order;
            // blocking threads continue round-robin over the same set.
            let next = Arc::new(AtomicUsize::new(0));
            builder.on_thread_start(move || {
                let cpu = cpus[next.fetch_add(1, Ordering::Relaxed) % cpus.len()];
                if !affinity::pin_current_thread(cpu) {
                    warn!(cpu, "failed to pin thread to CPU");
                }
            });
        } else {
            warn!("[runtime] cpu_affinity is ignored on this OS");
        }
    }
    Ok(builder.build()?)
}

fn acme_ca(config: &Config) -> &'static str {
    match (config.acme.is_letsencrypt(), config.acme.staging) {
        (true, false) => "Let's Encrypt",
        (true, true) => "Let's Encrypt staging",
        (false, _) => "custom CA",
    }
}

/// `janus check`: validate and print the effective settings.
fn check(config: &Config, quiet: bool) -> Result<()> {
    let rc = &config.runtime;
    if let Some(cpus) = &rc.cpu_affinity {
        affinity::validate(cpus)?;
    }
    // Loads every certificate file, as startup and reload would: catches unreadable or
    // mismatched files (run as the service user, it also catches permissions).
    Runtime::build(config.clone(), None)?;
    if quiet {
        for note in config_notes(config) {
            eprintln!("warning: {note}");
        }
        return Ok(());
    }

    let maintenance = maintenance::load_or_default(&maintenance_file(config)).unwrap_or_default();
    let source = config.source.as_ref().map_or_else(
        || "(none: CLI flags only)".to_owned(),
        |p| p.display().to_string(),
    );
    let affinity_str = match &rc.cpu_affinity {
        None => "off".to_owned(),
        Some(cpus) if affinity::SUPPORTED => format!("{cpus:?}"),
        Some(cpus) => format!("{cpus:?} (ignored on this OS)"),
    };

    println!("config                    {source}");
    println!("runtime.workers           {}", rc.effective_workers());
    println!("runtime.blocking_threads  {}", rc.blocking_threads);
    println!("runtime.cpu_affinity      {affinity_str}");
    let list = |v: &[std::net::SocketAddr]| {
        if v.is_empty() {
            "off".to_owned()
        } else {
            v.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    println!("listen.https              {}", list(&config.listen.https));
    println!("listen.http               {}", list(&config.listen.http));
    println!(
        "user                      {}{} (when started as root{})",
        config.user,
        config
            .group
            .as_ref()
            .map(|g| format!(":{g}"))
            .unwrap_or_default(),
        if config.allow_root {
            "; --allow-root: stays root"
        } else {
            ""
        }
    );
    println!("tls.mode                  {}", config.tls.mode);
    let t = &config.throttle;
    if t.enabled {
        let allow: Vec<String> = t.allow_from.iter().map(ToString::to_string).collect();
        println!(
            "throttle                  block IP after {} / account after {} failed logins in 15m \
             (offices: up to {}, learned from logins){}",
            t.ip_failures,
            t.login_failures,
            t.ip_failures * 4,
            if allow.is_empty() {
                String::new()
            } else {
                format!("; not for {}", allow.join(", "))
            }
        );
        let n = |v: u32, what: &str| {
            if v == 0 {
                "off".to_owned()
            } else {
                format!("{v} {what}")
            }
        };
        println!(
            "  per address             {}, {} inside Odoo at once (more wait in line), {} open{}",
            n(t.requests_per_minute, "requests/min to Odoo"),
            n(t.max_concurrent, "requests"),
            n(t.max_connections, "connections"),
            match (t.block_scanners, t.not_found_per_minute) {
                (false, _) => "; scanners not blocked".to_owned(),
                (true, 0) => "; scanners blocked (3 probes → 10m, 1h, 24h)".to_owned(),
                (true, n) => format!(
                    "; scanners blocked (3 probes, or 404s for {} different paths in a \
                     minute → 10m, 1h, 24h)",
                    n.min(throttle::limits::MAX_NOT_FOUND_PER_MINUTE)
                ),
            }
        );
    } else {
        println!("throttle                  off");
    }
    let cf = &config.cloudflare;
    println!(
        "cloudflare                {}{}",
        match cf.mode {
            config::CloudflareMode::Auto =>
                "auto: real client IP from CF-Connecting-IP on requests from Cloudflare's addresses",
            config::CloudflareMode::Only =>
                "only: real client IP from Cloudflare; connections from other addresses (except loopback) refused",
            config::CloudflareMode::Off => "off: CF-* headers ignored",
        },
        if cf.mode != config::CloudflareMode::Off && !cf.refresh {
            "; ranges not refreshed"
        } else {
            ""
        }
    );
    println!(
        "cache.memory              {}",
        if config.cache.memory.0 == 0 {
            "off".to_owned()
        } else {
            config.cache.memory.to_string()
        }
    );
    println!(
        "log.access                {} ({})",
        config.log.access, config.log.access_format
    );
    println!("log.events                {}", config.log.events);
    if config.log.events == config::EventDest::Syslog
        || config.log.access == config::AccessDest::Syslog
    {
        println!("log.syslog_facility       {}", config.log.syslog_facility);
        if let Some(p) = &config.log.syslog_socket {
            println!("log.syslog_socket         {}", p.display());
        }
    }
    if config.uses_acme() {
        let (dir, explicit) = config::state_dir(config.state_dir.as_deref());
        let note = match (dir.exists(), explicit) {
            (true, _) => {
                acme::check_permissions(&dir)?;
                ""
            }
            (false, true) => " (will be created)",
            (false, false) => " (will be created; ./janus-state if not writable)",
        };
        println!("state_dir                 {}{note}", dir.display());
        println!("acme.ca                   {}", config.acme.directory_url());
        println!(
            "acme.email                {}",
            config.acme.email.as_deref().unwrap_or("(none)")
        );
    }
    let d = &config.dashboard;
    println!(
        "dashboard.listen          {}{}",
        d.listen,
        match (d.listen()?, &d.password_hash, d.metrics_auth) {
            (config::AdminListen::Off, ..) => String::new(),
            (_, None, _) if d.remote() => " (/metrics, /health; dashboard needs a password)".into(),
            (_, None, _) => " (dashboard, /metrics, /health; no password)".into(),
            (_, Some(_), false) => " (dashboard with password, /metrics without, /health)".into(),
            (_, Some(_), true) => " (dashboard and /metrics with password, /health)".into(),
        }
    );
    for (i, site) in config.sites.iter().enumerate() {
        let cert = match &site.cert {
            Some(path) => format!("files ({})", path.display()),
            None => format!("ACME ({})", acme_ca(config)),
        };
        let allow = if site.admin_paths.allow_from.is_empty() {
            "nobody".to_owned()
        } else {
            site.admin_paths
                .allow_from
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        println!(
            "site[{}]                   {}",
            i + 1,
            site.domain.join(", ")
        );
        println!("  odoo                    {}", site.odoo);
        println!(
            "  websocket               {} (main port if unreachable)",
            site.odoo.with_port(site.gevent_port)
        );
        println!("  cert                    {cert}");
        match &site.cloudflare_origin_pulls {
            config::OriginPulls::Off => {}
            config::OriginPulls::Cloudflare => println!(
                "  origin pulls            Cloudflare's shared client certificate (proves Cloudflare, \
                 not your account)"
            ),
            config::OriginPulls::Ca(p) => println!(
                "  origin pulls            client certificates from your CA {}",
                p.display()
            ),
        }
        println!("  max_body                {}", site.limits.max_body);
        println!(
            "  compress                {}",
            if site.compress { "brotli, gzip" } else { "off" }
        );
        let timeouts: Vec<String> = site
            .timeouts
            .iter()
            .map(|(p, t)| format!("{p} {t}"))
            .collect();
        println!(
            "  timeouts                {} default{}, {} reports/exports/imports/uploads{}{}",
            site.timeout
                .map_or_else(|| "5m".to_owned(), |t| t.to_string()),
            if site.timeout.is_some() {
                " (site)"
            } else {
                ""
            },
            config::Timeout(
                site.timeout
                    .map_or(std::time::Duration::from_secs(900), |t| t
                        .0
                        .max(std::time::Duration::from_secs(900)))
            ),
            if timeouts.is_empty() { "" } else { "; " },
            timeouts.join(", ")
        );
        println!(
            "  filestore               {}",
            site.filestore.as_ref().map_or_else(
                || "from Odoo's X-Sendfile (when Odoo runs with x_sendfile = True)".to_owned(),
                |f| f.display().to_string()
            )
        );
        println!("  database manager from   {allow}");
        if let Some(dir) = &site.error_pages {
            // Loaded (and so validated) by Runtime::build above.
            let names = pages::Custom::load(dir)
                .map(|c| c.names())
                .unwrap_or_default();
            println!(
                "  error pages             {} ({})",
                dir.display(),
                if names.is_empty() {
                    "none found: built-in pages".to_owned()
                } else {
                    names.join(", ")
                }
            );
        }
        match maintenance.sites.get(&site.domain[0]) {
            Some(e) => println!(
                "  maintenance             ON (switched on {}){}",
                local_time(e.since),
                e.message
                    .as_ref()
                    .map(|m| format!(": {m}"))
                    .unwrap_or_default()
            ),
            None => println!(
                "  maintenance             off (`janus maintenance {} on`)",
                site.domain[0]
            ),
        }
    }
    for note in config_notes(config) {
        println!("warning: {note}");
    }
    println!(
        "note: run Odoo with proxy_mode = True so it reads the client IP and scheme from Janus"
    );
    // Odoo (with workers) kills requests after limit_time_real (default 120 s): Janus waiting
    // longer than that changes nothing.
    let longest = config
        .sites
        .iter()
        .flat_map(|s| {
            let default = s.timeout.map_or(site::DEFAULT_TIMEOUT, |t| t.0);
            [default, site::LONG_TIMEOUT.max(default)]
                .into_iter()
                .chain(s.timeouts.values().map(|t| t.0))
        })
        .max()
        .unwrap_or(site::LONG_TIMEOUT);
    println!(
        "note: Odoo with workers stops any request after limit_time_real (default 120s); for the \
         timeouts above to matter, set it in odoo.conf, e.g. limit_time_real = {}",
        longest.as_secs()
    );
    if !platform::PRODUCTION_OS {
        println!("note: this OS is supported for development and testing only");
    }
    println!("OK");
    Ok(())
}
