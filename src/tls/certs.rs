//! Certificates by hostname. Each site has a [`CertSlot`] that can be filled or replaced
//! while running (ACME issuance and renewal) without touching open connections.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use arc_swap::ArcSwapOption;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::config::SiteConfig;
use crate::site::{HostMap, normalize_host};

/// One site's certificate, replaceable at runtime. Empty until ACME has issued one: TLS
/// handshakes for that site fail until then.
#[derive(Default)]
pub struct CertSlot(ArcSwapOption<CertifiedKey>);

impl CertSlot {
    pub fn get(&self) -> Option<Arc<CertifiedKey>> {
        self.0.load_full()
    }

    pub fn set(&self, ck: CertifiedKey) {
        self.0.store(Some(Arc::new(ck)));
    }
}

impl fmt::Debug for CertSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.load().is_some() {
            "CertSlot(loaded)"
        } else {
            "CertSlot(empty)"
        })
    }
}

/// A site whose certificate comes from ACME.
#[derive(Debug, Clone)]
pub struct AcmeTarget {
    /// First domain; names the stored certificate file.
    pub name: String,
    /// All the site's domains (lowercase); the certificate covers every one.
    pub domains: Vec<String>,
    pub slot: Arc<CertSlot>,
}

/// A certificate loaded from files (`cert`/`key` in the config). Watched while running, so
/// a certificate renewed by another tool (certbot, Cloudflare Origin CA) is picked up.
#[derive(Debug, Clone)]
pub struct FileCert {
    pub cert: PathBuf,
    pub key: PathBuf,
    /// The sites using it (their first domains), for logs.
    pub sites: Vec<String>,
    /// Every domain of those sites (lowercase), to warn when a new certificate misses one.
    pub domains: Vec<String>,
    pub slot: Arc<CertSlot>,
}

impl FileCert {
    /// Reads the files again (blocking). The slot is left alone: the caller decides.
    pub fn load(&self, provider: &CryptoProvider) -> Result<CertifiedKey> {
        load_certified_key(&self.cert, &self.key, provider)
    }
}

/// SNI → certificate. A handshake without SNI, or with a name no site covers, fails.
#[derive(Default)]
pub struct CertStore {
    by_host: HostMap<Arc<CertSlot>>,
    files: Vec<FileCert>,
}

impl fmt::Debug for CertStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CertStore")
    }
}

impl CertStore {
    /// Loads certificate files, and makes an empty slot per ACME site (returned as targets
    /// for the ACME manager to fill). Sites that name the same cert/key files share one slot,
    /// so a request may move between them on one connection (see [`Self::covers`]).
    ///
    /// On reload, `previous` are the running ACME targets: a site with the same name and
    /// domains keeps its slot, so its certificate (and renewal task) carries over.
    pub fn build(
        sites: &[SiteConfig],
        provider: &CryptoProvider,
        previous: &[AcmeTarget],
    ) -> Result<(Self, Vec<AcmeTarget>)> {
        // (cert, key) → index in `store.files`.
        let mut from_files: HashMap<(PathBuf, PathBuf), usize> = HashMap::new();
        let mut store = Self::default();
        let mut acme = Vec::new();
        for site in sites {
            let lower = || site.domain.iter().map(|d| d.to_ascii_lowercase());
            let slot = match (&site.cert, &site.key) {
                (Some(cert), Some(key)) => match from_files.get(&(cert.clone(), key.clone())) {
                    Some(&i) => {
                        let f = &mut store.files[i];
                        f.sites.push(site.domain[0].to_ascii_lowercase());
                        f.domains.extend(lower());
                        f.slot.clone()
                    }
                    None => {
                        let slot = Arc::new(CertSlot::default());
                        slot.set(
                            load_certified_key(cert, key, provider)
                                .with_context(|| format!("site `{}`", site.domain[0]))?,
                        );
                        from_files.insert((cert.clone(), key.clone()), store.files.len());
                        store.files.push(FileCert {
                            cert: cert.clone(),
                            key: key.clone(),
                            sites: vec![site.domain[0].to_ascii_lowercase()],
                            domains: lower().collect(),
                            slot: slot.clone(),
                        });
                        slot
                    }
                },
                _ => {
                    let name = site.domain[0].to_ascii_lowercase();
                    let domains: Vec<String> =
                        site.domain.iter().map(|d| d.to_ascii_lowercase()).collect();
                    let slot = previous
                        .iter()
                        .find(|t| t.name == name && t.domains == domains)
                        .map_or_else(Arc::default, |t| t.slot.clone());
                    acme.push(AcmeTarget {
                        name,
                        domains,
                        slot: slot.clone(),
                    });
                    slot
                }
            };
            for d in &site.domain {
                store.by_host.insert(&d.to_ascii_lowercase(), slot.clone());
            }
        }
        Ok((store, acme))
    }

    /// Certificates loaded from files, one per distinct cert/key pair.
    pub fn files(&self) -> &[FileCert] {
        &self.files
    }

    /// When the certificate for site `name` (its first domain, maybe `*.…`) expires, in unix
    /// seconds. `None` while an ACME slot is empty.
    pub fn not_after(&self, name: &str) -> Option<i64> {
        let slot = match name.strip_prefix("*.") {
            Some(suffix) => self.by_host.get(&format!("_.{suffix}")),
            None => self.by_host.get(name),
        }?;
        let ck = slot.get()?;
        let der = ck.cert.first()?;
        let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref()).ok()?;
        Some(cert.validity().not_after.timestamp())
    }

    /// Whether a request for `host` may be served on a connection whose SNI was `sni`:
    /// both names must map to the same certificate. Otherwise the client gets `421` and
    /// retries on a fresh connection (HTTP/2 connection coalescing).
    pub fn covers(&self, sni: &str, host: &str) -> bool {
        sni == host
            || matches!(
                (self.by_host.get(sni), self.by_host.get(host)),
                (Some(a), Some(b)) if Arc::ptr_eq(a, b)
            )
    }
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = normalize_host(hello.server_name()?)?;
        self.by_host.get(&host)?.get()
    }
}

fn load_certified_key(cert: &Path, key: &Path, provider: &CryptoProvider) -> Result<CertifiedKey> {
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| anyhow!("reading certificate {}: {e}", cert.display()))?;
    if chain.is_empty() {
        bail!("{}: no certificates found in PEM file", cert.display());
    }
    let key_der = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| anyhow!("reading private key {}: {e}", key.display()))?;
    CertifiedKey::from_der(chain, key_der, provider).map_err(|e| {
        anyhow!(
            "{} / {}: {e} (does the key belong to the certificate? EC keys need named-curve encoding)",
            cert.display(),
            key.display()
        )
    })
}

/// A certificate chain plus its private key from one PEM bundle (how ACME certificates are
/// stored: one file, so replacing it is a single atomic rename).
pub fn certified_key_from_pem(pem: &[u8], provider: &CryptoProvider) -> Result<CertifiedKey> {
    let chain = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow!("reading certificates: {e}"))?;
    if chain.is_empty() {
        bail!("no certificates in PEM bundle");
    }
    let key =
        PrivateKeyDer::from_pem_slice(pem).map_err(|e| anyhow!("reading private key: {e}"))?;
    CertifiedKey::from_der(chain, key, provider).map_err(|e| anyhow!("{e}"))
}
