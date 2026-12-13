//! `[acme]` and `state_dir`: built-in certificates from Let's Encrypt (or another ACME CA).

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use serde::Deserialize;

/// Let's Encrypt's production directory.
pub const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// Let's Encrypt's staging directory: untrusted certificates, generous rate limits.
pub const LETSENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

#[cfg(target_os = "freebsd")]
pub const DEFAULT_STATE_DIR: &str = "/var/db/janus";
#[cfg(not(target_os = "freebsd"))]
pub const DEFAULT_STATE_DIR: &str = "/var/lib/janus";

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AcmeConfig {
    /// Contact address registered with the CA. Optional.
    pub email: Option<String>,
    /// Use Let's Encrypt's staging environment (for testing; browsers don't trust it).
    pub staging: bool,
    /// Another ACME CA's directory URL (overrides Let's Encrypt).
    pub directory: Option<String>,
    /// Extra root certificate (PEM) to trust when talking to the ACME server; for test CAs
    /// such as Pebble.
    pub ca_root: Option<PathBuf>,
}

impl AcmeConfig {
    pub fn directory_url(&self) -> &str {
        match (&self.directory, self.staging) {
            (Some(url), _) => url,
            (None, true) => LETSENCRYPT_STAGING,
            (None, false) => LETSENCRYPT,
        }
    }

    /// Whether the CA is Let's Encrypt, which validates HTTP-01 on port 80 only.
    pub fn is_letsencrypt(&self) -> bool {
        self.directory.is_none()
    }

    /// A short, filesystem-safe name for the CA, so accounts and certificates from
    /// different CAs (production vs staging) are kept apart in the state dir.
    pub fn directory_id(&self) -> String {
        match (&self.directory, self.staging) {
            (None, false) => "letsencrypt".to_owned(),
            (None, true) => "letsencrypt-staging".to_owned(),
            (Some(url), _) => {
                let rest = url.split_once("://").map_or(url.as_str(), |(_, r)| r);
                let id: String = rest
                    .trim_end_matches('/')
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                id.trim_matches('.').to_owned()
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.staging && self.directory.is_some() {
            bail!("[acme] set either `staging` or `directory`, not both");
        }
        if let Some(url) = &self.directory
            && !url.starts_with("https://")
        {
            bail!("[acme] directory must be an https:// URL, got `{url}`");
        }
        if let Some(email) = &self.email {
            let ok = email
                .split_once('@')
                .is_some_and(|(user, host)| !user.is_empty() && host.contains('.'))
                && !email.contains([' ', ',', '<', '>']);
            if !ok {
                bail!("[acme] email `{email}` doesn't look like an email address");
            }
        }
        Ok(())
    }
}

/// Where the state dir is, and whether it was configured or is the default.
pub fn state_dir(configured: Option<&Path>) -> (PathBuf, bool) {
    match configured {
        Some(p) => (p.to_owned(), true),
        None => (PathBuf::from(DEFAULT_STATE_DIR), false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directories() {
        let mut a = AcmeConfig::default();
        assert_eq!(a.directory_url(), LETSENCRYPT);
        assert_eq!(a.directory_id(), "letsencrypt");
        a.staging = true;
        assert_eq!(a.directory_id(), "letsencrypt-staging");
        let a = AcmeConfig {
            directory: Some("https://localhost:14000/dir".into()),
            ..Default::default()
        };
        assert_eq!(a.directory_id(), "localhost_14000_dir");
        assert!(!a.is_letsencrypt());
        let a = AcmeConfig {
            directory: Some("https://../../etc".into()),
            ..Default::default()
        };
        assert!(!a.directory_id().contains('/'));
        assert!(!a.directory_id().starts_with('.'));
    }

    #[test]
    fn validation() {
        let ok = AcmeConfig {
            email: Some("ops@example.com".into()),
            ..Default::default()
        };
        assert!(ok.validate().is_ok());
        for bad in [
            AcmeConfig {
                email: Some("nope".into()),
                ..Default::default()
            },
            AcmeConfig {
                staging: true,
                directory: Some("https://x/dir".into()),
                ..Default::default()
            },
            AcmeConfig {
                directory: Some("http://x/dir".into()),
                ..Default::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }
}
