//! Built-in ACME (Let's Encrypt): HTTP-01 issuance and renewal.
//!
//! - Certificates are stored per CA in `<state_dir>/acme/<ca>/certs/<site>.pem`, private key
//!   and chain in one file (mode 0600), replaced by an atomic rename.
//! - At startup, stored certificates are loaded before serving; missing or expired ones are
//!   issued in the background. Until a site has a certificate, its TLS handshakes fail.
//! - Renewal follows the CA's ARI window (RFC 9773) when offered, else two thirds into the
//!   certificate's lifetime. Failures retry with backoff; the current certificate keeps
//!   serving meanwhile.
//! - Challenge responses are served by the plain-HTTP listener from [`Challenges`].
//!
//! TODO: on-demand TLS and DNS-01 (after v1).

use std::collections::HashMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, CertificateIdentifier, ChallengeType,
    Identifier, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use rcgen::{CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::CertificateDer;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::certs::{AcmeTarget, certified_key_from_pem};
use crate::config::{self, AcmeConfig};

/// Re-evaluate the renewal time at least this often (a CA may move the ARI window, e.g.
/// ahead of a mass revocation).
const RECHECK_INTERVAL: Duration = Duration::from_secs(6 * 3600);
/// Retry delays after failed issuance. Let's Encrypt allows 5 failed validations per
/// hostname per hour, so the early retries stay below that.
const BACKOFF: [Duration; 6] = [
    Duration::from_secs(2 * 60),
    Duration::from_secs(10 * 60),
    Duration::from_secs(30 * 60),
    Duration::from_secs(3600),
    Duration::from_secs(3 * 3600),
    Duration::from_secs(6 * 3600),
];
/// How long to wait for the CA to validate challenges, and to issue.
const ORDER_TIMEOUT: Duration = Duration::from_secs(120);

pub const CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";

// ---------------------------------------------------------------------------
// HTTP-01 challenge responses
// ---------------------------------------------------------------------------

/// Pending HTTP-01 challenges: token → key authorization.
#[derive(Default)]
pub struct Challenges(Mutex<HashMap<String, String>>);

impl Challenges {
    /// The response for `/.well-known/acme-challenge/<token>`, if one is pending.
    pub fn get(&self, token: &str) -> Option<String> {
        self.0.lock().expect("not poisoned").get(token).cloned()
    }

    pub(crate) fn insert(&self, token: String, key_auth: String) {
        self.0.lock().expect("not poisoned").insert(token, key_auth);
    }

    fn remove(&self, token: &str) {
        self.0.lock().expect("not poisoned").remove(token);
    }
}

/// Removes this order's challenge tokens when issuance ends, however it ends.
struct ChallengeGuard<'a> {
    challenges: &'a Challenges,
    tokens: Vec<String>,
}

impl ChallengeGuard<'_> {
    fn add(&mut self, token: String, key_auth: String) {
        self.challenges.insert(token.clone(), key_auth);
        self.tokens.push(token);
    }
}

impl Drop for ChallengeGuard<'_> {
    fn drop(&mut self) {
        for t in &self.tokens {
            self.challenges.remove(t);
        }
    }
}

// ---------------------------------------------------------------------------
// State dir
// ---------------------------------------------------------------------------

/// Resolves and prepares the state dir (mode 0700). The default location falls back to
/// `./janus-state` with a warning when it can't be created or written (development, macOS);
/// a configured one must work.
pub fn prepare_state_dir(configured: Option<&Path>) -> Result<PathBuf> {
    let (path, explicit) = config::state_dir(configured);
    match ensure_writable_dir(&path) {
        Ok(()) => {}
        Err(e) if !explicit => {
            let fallback = std::env::current_dir()?.join("janus-state");
            warn!(
                default = %path.display(), error = %e, fallback = %fallback.display(),
                "state dir not writable; using a local one (set state_dir for production)"
            );
            ensure_writable_dir(&fallback)
                .with_context(|| format!("state dir {}", fallback.display()))?;
            prepare_spool_dir(&fallback)?;
            check_permissions(&fallback)?;
            return Ok(fallback);
        }
        Err(e) => return Err(e).with_context(|| format!("state dir {}", path.display())),
    }
    prepare_spool_dir(&path)?;
    check_permissions(&path)?;
    Ok(path)
}

/// `<state_dir>/spool` (answers read ahead of slow clients), mode 0700. Versions before
/// this one created it 0755, which the permission check then refused at the next start:
/// Janus made it, so it's tightened here rather than reported.
fn prepare_spool_dir(state_dir: &Path) -> Result<()> {
    let dir = state_dir.join(crate::spool::DIR);
    DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .or_else(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => Ok(()),
            _ => Err(e),
        })
        .with_context(|| format!("creating {}", dir.display()))?;
    let meta = fs::symlink_metadata(&dir)?;
    if meta.is_dir() && meta.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 700 {}", dir.display()))?;
    }
    Ok(())
}

fn ensure_writable_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    let probe = path.join(".write-test");
    fs::write(&probe, b"")?;
    fs::remove_file(&probe)
}

/// Errors if anything under `dir` is accessible by group or others: it holds private keys.
pub fn check_permissions(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir).with_context(|| format!("reading {}", dir.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        let fix = if meta.is_dir() {
            "chmod 700"
        } else {
            "chmod 600"
        };
        bail!(
            "{} holds private keys but is accessible by others (mode {mode:o}); run `{fix} {}`",
            dir.display(),
            dir.display()
        );
    }
    if meta.is_dir() {
        for entry in fs::read_dir(dir)? {
            check_permissions(&entry?.path())?;
        }
    }
    Ok(())
}

/// Writes `data` to `path` with mode 0600, atomically (temp file + rename).
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp); // `mode` only applies to new files
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(&tmp, path)
}

// ---------------------------------------------------------------------------
// Certificate metadata
// ---------------------------------------------------------------------------

/// What renewal needs to know about a certificate.
#[derive(Debug, Clone)]
pub struct CertInfo {
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    /// DNS names, lowercase.
    pub names: Vec<String>,
    /// ARI identifier (authority key id + serial), if the certificate has an AKI.
    ari_id: Option<CertificateIdentifier<'static>>,
}

impl CertInfo {
    pub fn parse(der: &CertificateDer<'_>) -> Result<Self> {
        use x509_parser::extensions::GeneralName;
        let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref())
            .map_err(|e| anyhow!("parsing certificate: {e}"))?;
        let names = match cert.subject_alternative_name() {
            Ok(Some(san)) => san
                .value
                .general_names
                .iter()
                .filter_map(|g| match g {
                    GeneralName::DNSName(n) => Some(n.to_ascii_lowercase()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        Ok(Self {
            not_before: cert.validity().not_before.timestamp(),
            not_after: cert.validity().not_after.timestamp(),
            names,
            ari_id: CertificateIdentifier::try_from(der)
                .ok()
                .map(CertificateIdentifier::into_owned),
        })
    }

    pub fn covers(&self, domains: &[String]) -> bool {
        domains.iter().all(|d| self.names.contains(d))
    }

    /// Two thirds into the lifetime: Let's Encrypt's advice when ARI isn't available.
    fn default_renewal(&self) -> i64 {
        self.not_before + (self.not_after - self.not_before) * 2 / 3
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// A uniformly random point in `[start, end)`, as RFC 9773 asks, so many servers don't
/// renew at the same moment.
fn random_between(start: i64, end: i64) -> i64 {
    if end <= start {
        return start;
    }
    let mut buf = [0u8; 8];
    if aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut buf)
        .is_err()
    {
        return start;
    }
    let span = (end - start) as u64;
    start + (u64::from_le_bytes(buf) % span) as i64
}

// ---------------------------------------------------------------------------
// The manager
// ---------------------------------------------------------------------------

pub struct Acme {
    directory_url: String,
    letsencrypt: bool,
    email: Option<String>,
    ca_root: Option<PathBuf>,
    /// `<state_dir>/acme/<ca>`
    dir: PathBuf,
    challenges: Arc<Challenges>,
    provider: CryptoProvider,
}

impl Acme {
    pub fn new(cfg: &AcmeConfig, state_dir: &Path, challenges: Arc<Challenges>) -> Result<Self> {
        let dir = state_dir.join("acme").join(cfg.directory_id());
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir.join("certs"))
            .with_context(|| format!("creating {}", dir.display()))?;
        Ok(Self {
            directory_url: cfg.directory_url().to_owned(),
            letsencrypt: cfg.is_letsencrypt(),
            email: cfg.email.clone(),
            ca_root: cfg.ca_root.clone(),
            dir,
            challenges,
            provider: aws_lc_rs::default_provider(),
        })
    }

    fn cert_path(&self, site: &str) -> PathBuf {
        self.dir.join("certs").join(format!("{site}.pem"))
    }

    /// Loads a stored certificate into the site's slot if it's still usable: covers all the
    /// site's domains and hasn't expired. Called at startup, before serving.
    pub fn load_stored(&self, target: &AcmeTarget) -> Option<CertInfo> {
        let path = self.cert_path(&target.name);
        let pem = match fs::read(&path) {
            Ok(pem) => pem,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                info!(site = %target.name, "no certificate yet; requesting one from {}", self.ca_name());
                return None;
            }
            Err(e) => {
                warn!(site = %target.name, path = %path.display(), error = %e, "can't read stored certificate");
                return None;
            }
        };
        let loaded = certified_key_from_pem(&pem, &self.provider).and_then(|ck| {
            let info = CertInfo::parse(ck.end_entity_cert()?)?;
            Ok((ck, info))
        });
        let (ck, info) = match loaded {
            Ok(x) => x,
            Err(e) => {
                warn!(site = %target.name, path = %path.display(), error = %e, "stored certificate is unusable; requesting a new one");
                return None;
            }
        };
        if !info.covers(&target.domains) {
            info!(site = %target.name, "site domains changed; requesting a new certificate");
            return None;
        }
        if info.not_after <= now() {
            warn!(site = %target.name, "stored certificate has expired; requesting a new one");
            return None;
        }
        target.slot.set(ck);
        info!(
            site = %target.name,
            days_left = (info.not_after - now()) / 86_400,
            "loaded certificate"
        );
        Some(info)
    }

    fn ca_name(&self) -> &str {
        if self.letsencrypt {
            "Let's Encrypt"
        } else {
            &self.directory_url
        }
    }

    /// Starts the background work: the ACME account, then one task per site that issues
    /// and renews. `stored` is what [`Self::load_stored`] returned for each target.
    fn account_builder(&self) -> Result<instant_acme::AccountBuilder> {
        Ok(match &self.ca_root {
            Some(root) => Account::builder_with_root(root)?,
            None => Account::builder()?,
        })
    }

    /// Loads the stored account, or registers one.
    async fn account(&self) -> Result<Account> {
        let path = self.dir.join("account.json");
        match fs::read(&path) {
            Ok(bytes) => {
                let creds: AccountCredentials = serde_json::from_slice(&bytes)
                    .with_context(|| format!("reading {}", path.display()))?;
                Ok(self.account_builder()?.from_credentials(creds).await?)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => self.register().await,
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Registers a new account and stores it, replacing any previous one.
    async fn register(&self) -> Result<Account> {
        let path = self.dir.join("account.json");
        let contact = self.email.as_ref().map(|e| format!("mailto:{e}"));
        let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
        let new = NewAccount {
            contact: &contacts,
            terms_of_service_agreed: true,
            only_return_existing: false,
        };
        let (account, creds) = self
            .account_builder()?
            .create(&new, self.directory_url.clone(), None)
            .await?;
        let json = serde_json::to_vec_pretty(&creds)?;
        let p = path.clone();
        tokio::task::spawn_blocking(move || write_private(&p, &json))
            .await?
            .with_context(|| format!("writing {}", path.display()))?;
        info!(
            ca = %self.directory_url, id = account.id(),
            "registered ACME account (this accepts the CA's terms of service / subscriber agreement)"
        );
        Ok(account)
    }

    /// Keeps one site's certificate current, until `shutdown` (Janus stops, or a reload
    /// removed or changed the site).
    async fn manage(
        self: Arc<Self>,
        accounts: Arc<SharedAccount>,
        target: AcmeTarget,
        mut current: Option<CertInfo>,
        shutdown: CancellationToken,
    ) {
        let mut failures = 0usize;
        loop {
            let Some(account) = accounts.get(&self, &shutdown).await else {
                return;
            };
            if let Some(info) = &current {
                let at = self.renewal_time(&account, info).await;
                let wait = (at - now()).max(0) as u64;
                if wait > 0 {
                    debug!(site = %target.name, in_hours = wait / 3600, "next renewal check");
                    let nap = Duration::from_secs(wait).min(RECHECK_INTERVAL);
                    if sleep_or_shutdown(nap, &shutdown).await {
                        return;
                    }
                    if Duration::from_secs(wait) > RECHECK_INTERVAL {
                        continue; // re-evaluate (ARI may have moved)
                    }
                }
            }

            let renewing = current.is_some();
            let result = tokio::select! {
                r = self.issue(&account, &target, current.as_ref()) => r,
                () = shutdown.cancelled() => return,
            };
            match result {
                Ok(info) => {
                    failures = 0;
                    info!(
                        site = %target.name,
                        domains = %target.domains.join(", "),
                        days_valid = (info.not_after - now()) / 86_400,
                        "{} certificate",
                        if renewing { "renewed" } else { "obtained" }
                    );
                    current = Some(info);
                }
                Err(e) if account_gone(&e) => {
                    // The CA no longer knows the stored account (deactivated, or a test CA
                    // that restarted): register a new one and retry at once.
                    warn!(site = %target.name, "the CA no longer knows the ACME account; registering a new one");
                    if let Err(e) = accounts.replace(&self, account.id()).await {
                        let delay = BACKOFF[failures.min(BACKOFF.len() - 1)];
                        failures += 1;
                        warn!(error = %format!("{e:#}"), retry_in = ?delay, "ACME account registration failed");
                        if sleep_or_shutdown(delay, &shutdown).await {
                            return;
                        }
                    }
                }
                Err(e) => {
                    let delay = BACKOFF[failures.min(BACKOFF.len() - 1)];
                    failures += 1;
                    warn!(
                        site = %target.name, error = %format!("{e:#}"), retry_in = ?delay,
                        "{}",
                        if renewing {
                            "certificate renewal failed; the current certificate keeps serving"
                        } else {
                            "could not obtain a certificate; HTTPS for this site is down until it works"
                        }
                    );
                    if sleep_or_shutdown(delay, &shutdown).await {
                        return;
                    }
                }
            }
        }
    }

    /// When to renew: inside the CA's ARI window if it has one, else two thirds into the
    /// lifetime.
    async fn renewal_time(&self, account: &Account, info: &CertInfo) -> i64 {
        if let Some(id) = &info.ari_id {
            match account.renewal_info(id).await {
                Ok((ri, _)) => {
                    let w = ri.suggested_window;
                    return random_between(w.start.unix_timestamp(), w.end.unix_timestamp());
                }
                Err(instant_acme::Error::Unsupported(_)) => {}
                Err(e) => debug!(error = %e, "ARI lookup failed; using the default renewal time"),
            }
        }
        info.default_renewal()
    }

    /// One ACME order: HTTP-01 for every domain, then a fresh P-256 key and CSR. The new
    /// certificate is stored, then swapped in.
    async fn issue(
        &self,
        account: &Account,
        target: &AcmeTarget,
        replacing: Option<&CertInfo>,
    ) -> Result<CertInfo> {
        let ids: Vec<Identifier> = target
            .domains
            .iter()
            .map(|d| Identifier::Dns(d.clone()))
            .collect();
        let mut order = match replacing.and_then(|i| i.ari_id.clone()) {
            // Naming the replaced certificate lets the CA exempt the renewal from rate limits.
            Some(id) => match account.new_order(&NewOrder::new(&ids).replaces(id)).await {
                Ok(o) => o,
                Err(e) => {
                    debug!(site = %target.name, error = %e, "order with `replaces` refused; retrying without");
                    account
                        .new_order(&NewOrder::new(&ids))
                        .await
                        .context("creating order")?
                }
            },
            None => account
                .new_order(&NewOrder::new(&ids))
                .await
                .context("creating order")?,
        };

        let mut guard = ChallengeGuard {
            challenges: &self.challenges,
            tokens: Vec::new(),
        };
        {
            let mut authzs = order.authorizations();
            while let Some(authz) = authzs.next().await {
                let mut authz = authz.context("fetching authorization")?;
                match authz.status {
                    AuthorizationStatus::Pending => {}
                    AuthorizationStatus::Valid => continue,
                    other => bail!("authorization for {} is {other:?}", authz.identifier()),
                }
                let mut challenge = authz
                    .challenge(ChallengeType::Http01)
                    .ok_or_else(|| anyhow!("the CA offered no HTTP-01 challenge"))?;
                guard.add(
                    challenge.token.clone(),
                    challenge.key_authorization().as_str().to_owned(),
                );
                challenge.set_ready().await.context("accepting challenge")?;
            }
        }

        let policy = RetryPolicy::new().timeout(ORDER_TIMEOUT);
        let status = order.poll_ready(&policy).await;
        if !matches!(status, Ok(OrderStatus::Ready)) {
            let detail = self.failure_detail(&mut order).await;
            return Err(match status {
                Err(e) => anyhow!("{e}{detail}"),
                Ok(s) => anyhow!("order is {s:?}{detail}"),
            });
        }
        drop(guard);

        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::new(target.domains.clone())?;
        params.distinguished_name = DistinguishedName::new();
        let csr = params.serialize_request(&key)?;
        order
            .finalize_csr(csr.der())
            .await
            .context("finalizing order")?;
        let chain = order
            .poll_certificate(&policy)
            .await
            .context("downloading certificate")?;

        let bundle = format!("{}{chain}", key.serialize_pem());
        let ck = certified_key_from_pem(bundle.as_bytes(), &self.provider)?;
        let info = CertInfo::parse(ck.end_entity_cert()?)?;
        if !info.covers(&target.domains) {
            bail!(
                "issued certificate doesn't cover {}",
                target.domains.join(", ")
            );
        }
        let path = self.cert_path(&target.name);
        let p = path.clone();
        tokio::task::spawn_blocking(move || write_private(&p, bundle.as_bytes()))
            .await?
            .with_context(|| format!("writing {}", path.display()))?;
        target.slot.set(ck);
        Ok(info)
    }

    /// Why validation failed, from the challenges' error documents, plus a hint.
    async fn failure_detail(&self, order: &mut Order) -> String {
        let mut out = String::new();
        let mut authzs = order.authorizations();
        while let Some(Ok(mut authz)) = authzs.next().await {
            let Ok(state) = authz.refresh().await else {
                continue;
            };
            let ident = state.identifier().to_string();
            for c in &state.challenges {
                if let Some(p) = &c.error {
                    out.push_str(&format!("; {ident}: {p}"));
                }
            }
        }
        if self.letsencrypt {
            out.push_str(
                " (Let's Encrypt must reach http://<domain>/.well-known/acme-challenge/ on port 80: \
                 check that DNS points at this server and port 80 is open)",
            );
        }
        out
    }
}

/// The account all site tasks use. Replaced at most once per lost account, by whichever
/// task notices first; the others pick up the new one.
/// The ACME account, shared by all sites; loaded or registered on first use.
#[derive(Default)]
struct SharedAccount(tokio::sync::Mutex<Option<Account>>);

impl SharedAccount {
    /// The account, retrying with backoff until it's available. `None` once `stop` fires.
    async fn get(&self, acme: &Acme, stop: &CancellationToken) -> Option<Account> {
        let mut current = tokio::select! {
            guard = self.0.lock() => guard,
            () = stop.cancelled() => return None,
        };
        let mut failures = 0;
        while current.is_none() {
            let result = tokio::select! {
                r = acme.account() => r,
                () = stop.cancelled() => return None,
            };
            match result {
                Ok(a) => *current = Some(a),
                Err(e) => {
                    let delay = BACKOFF[failures.min(BACKOFF.len() - 1)];
                    failures += 1;
                    warn!(ca = %acme.directory_url, error = %format!("{e:#}"), retry_in = ?delay, "ACME account unavailable");
                    if sleep_or_shutdown(delay, stop).await {
                        return None;
                    }
                }
            }
        }
        current.clone()
    }

    async fn replace(&self, acme: &Acme, lost_id: &str) -> Result<()> {
        let mut current = self.0.lock().await;
        if current.as_ref().is_none_or(|a| a.id() == lost_id) {
            *current = Some(acme.register().await?);
        }
        Ok(())
    }
}

/// One renewal task per ACME site. On reload, [`Self::sync`] keeps the tasks of unchanged
/// sites (their certificate slots carry over), stops those of removed or changed sites and
/// starts new ones.
pub struct AcmeManager {
    acme: Arc<Acme>,
    account: Arc<SharedAccount>,
    /// Site name → (domains, task stop token).
    running: std::sync::Mutex<HashMap<String, (Vec<String>, CancellationToken)>>,
    shutdown: CancellationToken,
}

impl AcmeManager {
    pub fn new(acme: Arc<Acme>, shutdown: CancellationToken) -> Self {
        Self {
            acme,
            account: Arc::default(),
            running: std::sync::Mutex::default(),
            shutdown,
        }
    }

    /// Brings the tasks in line with `targets`. A new site's stored certificate is loaded
    /// into its slot here (blocking file I/O), so it serves at once if it has one.
    /// Must be called from within the tokio runtime.
    pub fn sync(&self, targets: &[AcmeTarget]) {
        let mut running = self.running.lock().expect("not poisoned");
        running.retain(|name, (domains, stop)| {
            let keep = targets
                .iter()
                .any(|t| &t.name == name && &t.domains == domains);
            if !keep {
                debug!(site = %name, "stopping certificate management");
                stop.cancel();
            }
            keep
        });
        for t in targets {
            if running.contains_key(&t.name) {
                continue;
            }
            let stored = self.acme.load_stored(t);
            let stop = self.shutdown.child_token();
            running.insert(t.name.clone(), (t.domains.clone(), stop.clone()));
            tokio::spawn(
                self.acme
                    .clone()
                    .manage(self.account.clone(), t.clone(), stored, stop),
            );
        }
    }
}

/// Whether an issuance error says the CA doesn't know our account.
fn account_gone(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        matches!(
            e.downcast_ref::<instant_acme::Error>(),
            Some(instant_acme::Error::Api(p))
                if p.r#type.as_deref() == Some("urn:ietf:params:acme:error:accountDoesNotExist")
        )
    })
}

/// Sleeps; returns `true` if shutdown started instead.
async fn sleep_or_shutdown(d: Duration, shutdown: &CancellationToken) -> bool {
    tokio::select! {
        () = tokio::time::sleep(d) => false,
        () = shutdown.cancelled() => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn manager_sync_keeps_stops_and_starts_tasks() {
        let dir = std::env::temp_dir().join(format!("janus-acme-sync-{}", std::process::id()));
        let cfg = AcmeConfig {
            directory: Some("https://127.0.0.1:9/directory".into()),
            ..AcmeConfig::default()
        };
        let acme = Acme::new(&cfg, &dir, Arc::default()).unwrap();
        let m = AcmeManager::new(Arc::new(acme), CancellationToken::new());
        let target = |name: &str, domains: &[&str]| AcmeTarget {
            name: name.into(),
            domains: domains.iter().map(|d| (*d).to_owned()).collect(),
            slot: Arc::default(),
        };
        let tokens = |m: &AcmeManager| -> HashMap<String, CancellationToken> {
            m.running
                .lock()
                .unwrap()
                .iter()
                .map(|(k, (_, t))| (k.clone(), t.clone()))
                .collect()
        };

        m.sync(&[target("a.test", &["a.test"]), target("b.test", &["b.test"])]);
        let first = tokens(&m);
        assert_eq!(first.len(), 2);

        // a.test unchanged, b.test gains a domain, c.test is new.
        m.sync(&[
            target("a.test", &["a.test"]),
            target("b.test", &["b.test", "www.b.test"]),
            target("c.test", &["c.test"]),
        ]);
        let second = tokens(&m);
        assert!(!first["a.test"].is_cancelled());
        assert!(first["b.test"].is_cancelled());
        assert!(!second["b.test"].is_cancelled());
        assert_eq!(second.len(), 3);

        m.sync(&[]);
        assert!(second.values().all(CancellationToken::is_cancelled));
        assert!(tokens(&m).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cert_info_and_default_renewal() {
        let ck = rcgen::generate_simple_self_signed(vec![
            "erp.example.com".into(),
            "Shop.Example.com".into(),
        ])
        .unwrap();
        let info = CertInfo::parse(ck.cert.der()).unwrap();
        assert_eq!(info.names, ["erp.example.com", "shop.example.com"]);
        assert!(info.covers(&["shop.example.com".into()]));
        assert!(!info.covers(&["new.example.com".into()]));
        assert!(info.not_after > info.not_before);
        let r = info.default_renewal();
        assert!(r > info.not_before && r < info.not_after);
        assert_eq!(
            r - info.not_before,
            (info.not_after - info.not_before) * 2 / 3
        );
    }

    #[test]
    fn detects_lost_account() {
        let problem: instant_acme::Problem = serde_json::from_str(
            r#"{"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"gone","status":400}"#,
        )
        .unwrap();
        let err = anyhow::Error::from(instant_acme::Error::Api(problem)).context("creating order");
        assert!(account_gone(&err));
        let other: instant_acme::Problem =
            serde_json::from_str(r#"{"type":"urn:ietf:params:acme:error:rateLimited"}"#).unwrap();
        assert!(!account_gone(&anyhow::Error::from(
            instant_acme::Error::Api(other)
        )));
        assert!(!account_gone(&anyhow!("unrelated")));
    }

    #[test]
    fn random_renewal_stays_in_window() {
        for _ in 0..100 {
            let t = random_between(1_000, 2_000);
            assert!((1_000..2_000).contains(&t));
        }
        assert_eq!(random_between(5, 5), 5);
        assert_eq!(random_between(9, 3), 9);
    }

    #[test]
    fn challenge_guard_cleans_up() {
        let c = Challenges::default();
        {
            let mut g = ChallengeGuard {
                challenges: &c,
                tokens: Vec::new(),
            };
            g.add("tok".into(), "tok.thumb".into());
            assert_eq!(c.get("tok").as_deref(), Some("tok.thumb"));
        }
        assert_eq!(c.get("tok"), None);
    }

    #[test]
    fn private_files_and_permission_check() {
        let dir = std::env::temp_dir().join(format!("janus-acme-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        ensure_writable_dir(&dir).unwrap();
        let f = dir.join("k.pem");
        write_private(&f, b"one").unwrap();
        write_private(&f, b"two").unwrap();
        assert_eq!(fs::read(&f).unwrap(), b"two");
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(check_permissions(&dir).is_ok());
        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        let err = check_permissions(&dir).unwrap_err().to_string();
        assert!(err.contains("chmod 600"), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn state_dir_survives_a_restart_with_its_spool_dir() {
        let dir = std::env::temp_dir().join(format!("janus-state-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        prepare_state_dir(Some(&dir)).unwrap();
        let spool = dir.join(crate::spool::DIR);
        assert_eq!(
            fs::metadata(&spool).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // As left by an earlier version: tightened, not refused.
        fs::set_permissions(&spool, fs::Permissions::from_mode(0o755)).unwrap();
        prepare_state_dir(Some(&dir)).unwrap();
        assert_eq!(
            fs::metadata(&spool).unwrap().permissions().mode() & 0o777,
            0o700
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
