//! TLS: rustls (aws-lc-rs) with X25519MLKEM768 preferred, enforcement modes
//! (compat / tls13 / pqc-only), SNI certificate resolver, ACME.
//! Certificates from files are watched and reloaded when they change (`crate::watch`).

pub mod acme;
mod certs;

pub use acme::AcmeManager;
#[cfg(test)]
pub use certs::certified_key_from_pem;
pub use certs::{AcmeTarget, CertStore, FileCert};

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::server::{ServerConnection, WebPkiClientVerifier};
use rustls::{NamedGroup, ProtocolVersion, RootCertStore, ServerConfig};

use crate::config::{OriginPulls, SiteConfig, TlsMode};
use crate::site::HostMap;

/// Cloudflare's origin-pull CA (zone-level Authenticated Origin Pulls), from
/// <https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem>; valid
/// until 2029-11-01.
const CLOUDFLARE_ORIGIN_PULL_CA: &[u8] = include_bytes!("../cloudflare/origin_pull_ca.pem");

/// The crypto provider for a TLS mode: aws-lc-rs, X25519MLKEM768 preferred.
/// `pqc-only` offers only hybrid post-quantum groups, so a client without one fails the
/// handshake (and TLS 1.2, which has no PQC, is impossible).
pub fn provider(mode: TlsMode) -> CryptoProvider {
    let mut p = aws_lc_rs::default_provider();
    if mode == TlsMode::PqcOnly {
        use aws_lc_rs::kx_group::{SECP256R1MLKEM768, SECP384R1MLKEM1024, X25519MLKEM768};
        p.kx_groups = vec![X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024];
    }
    p
}

/// Builds the rustls server config for the given mode and certificates; with `client_roots`,
/// a client certificate issued by one of them is required.
pub fn server_config(
    mode: TlsMode,
    provider: CryptoProvider,
    certs: Arc<CertStore>,
    client_roots: Option<RootCertStore>,
) -> Result<Arc<ServerConfig>> {
    let versions: &[&rustls::SupportedProtocolVersion] = match mode {
        TlsMode::Compat => &[&rustls::version::TLS13, &rustls::version::TLS12],
        TlsMode::Tls13 | TlsMode::PqcOnly => &[&rustls::version::TLS13],
    };
    let provider = Arc::new(provider);
    let builder =
        ServerConfig::builder_with_provider(provider.clone()).with_protocol_versions(versions)?;
    let builder = match client_roots {
        None => builder.with_no_client_auth(),
        Some(roots) => builder.with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| anyhow!("client certificate verifier: {e}"))?,
        ),
    };
    let mut cfg = builder.with_cert_resolver(certs);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg.ticketer = aws_lc_rs::Ticketer::new()?;
    Ok(Arc::new(cfg))
}

/// The TLS settings of one runtime, chosen per handshake by the ClientHello's SNI: the usual
/// ones, or, for sites with Authenticated Origin Pulls, ones that require a client
/// certificate from that site's CA. Each has its own session tickets and cache, so a session
/// from a connection without a client certificate can't be resumed into one that needs it.
pub struct Handshakes {
    open: Arc<ServerConfig>,
    /// CA key (`OriginPulls::key`) → settings requiring its client certificates.
    pulls: HashMap<Arc<str>, Arc<ServerConfig>>,
    /// Hostname → CA key, for the sites that require one.
    by_host: HostMap<Arc<str>>,
}

impl Handshakes {
    /// Reads the CA files of sites with Authenticated Origin Pulls (blocking).
    pub fn build(mode: TlsMode, sites: &[SiteConfig], certs: &Arc<CertStore>) -> Result<Self> {
        let mut pulls = HashMap::new();
        let mut by_host = HostMap::default();
        for site in sites {
            let Some(key) = site.cloudflare_origin_pulls.key() else {
                continue;
            };
            if !pulls.contains_key(&key) {
                let roots =
                    origin_pull_roots(&site.cloudflare_origin_pulls).with_context(|| {
                        format!("site `{}`: cloudflare_origin_pulls", site.domain[0])
                    })?;
                let cfg = server_config(mode, provider(mode), certs.clone(), Some(roots))?;
                pulls.insert(key.clone(), cfg);
            }
            for d in &site.domain {
                by_host.insert(&d.to_ascii_lowercase(), key.clone());
            }
        }
        Ok(Self {
            open: server_config(mode, provider(mode), certs.clone(), None)?,
            pulls,
            by_host,
        })
    }

    /// The settings for a ClientHello naming `sni` (normalized), and the CA whose client
    /// certificate they require.
    pub fn choose(&self, sni: Option<&str>) -> (Arc<ServerConfig>, Option<Arc<str>>) {
        match sni.and_then(|h| self.by_host.get(h)) {
            Some(key) => (self.pulls[key].clone(), Some(key.clone())),
            None => (self.open.clone(), None),
        }
    }
}

/// The CA certificates a site's Authenticated Origin Pulls accept.
fn origin_pull_roots(pulls: &OriginPulls) -> Result<RootCertStore> {
    let certs: Vec<CertificateDer<'static>> = match pulls {
        OriginPulls::Off => bail!("not enabled"),
        OriginPulls::Cloudflare => CertificateDer::pem_slice_iter(CLOUDFLARE_ORIGIN_PULL_CA)
            .collect::<Result<_, _>>()
            .map_err(|e| anyhow!("bundled Cloudflare CA: {e}"))?,
        OriginPulls::Ca(path) => CertificateDer::pem_file_iter(path)
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|e| anyhow!("reading CA {}: {e}", path.display()))?,
    };
    if certs.is_empty() {
        bail!("no certificates found in the CA file");
    }
    let mut roots = RootCertStore::empty();
    for c in certs {
        roots
            .add(c)
            .map_err(|e| anyhow!("CA certificate not usable: {e}"))?;
    }
    Ok(roots)
}

/// What a finished handshake negotiated, for logs and metrics.
#[derive(Debug, Clone, Copy)]
pub struct Negotiated {
    pub version: &'static str,
    pub group: Option<NamedGroup>,
}

impl Negotiated {
    pub fn of(conn: &ServerConnection) -> Self {
        let version = match conn.protocol_version() {
            Some(ProtocolVersion::TLSv1_3) => "TLSv1.3",
            Some(ProtocolVersion::TLSv1_2) => "TLSv1.2",
            _ => "other",
        };
        Self {
            version,
            group: conn.negotiated_key_exchange_group().map(|g| g.name()),
        }
    }

    pub fn pqc(&self) -> bool {
        self.group.is_some_and(|g| g.post_quantum_secure())
    }
}
