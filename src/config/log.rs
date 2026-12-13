//! `[log]`: where the access log and the event log (startup, warnings, errors) go, and in
//! which format. Filter the event log with `JANUS_LOG`.

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Deserializer};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogConfig {
    /// `"stdout"` (default), `"off"`, `"syslog"`, or an absolute file path (reopened on
    /// SIGUSR1).
    pub access: AccessDest,
    pub access_format: AccessFormat,
    /// The event log: `"stderr"` (default) or `"syslog"`.
    pub events: EventDest,
    /// Syslog facility for both logs [default: daemon].
    pub syslog_facility: Facility,
    /// The syslog daemon's socket, when it isn't in the usual place (`/dev/log`,
    /// `/var/run/log`, `/var/run/syslog`), e.g. one rsyslog opens inside a chroot.
    pub syslog_socket: Option<PathBuf>,
}

/// Where the event log goes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventDest {
    #[default]
    Stderr,
    Syslog,
}

impl fmt::Display for EventDest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Stderr => "stderr",
            Self::Syslog => "syslog",
        })
    }
}

/// Syslog facilities Janus may log under.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Facility {
    User,
    #[default]
    Daemon,
    Local0,
    Local1,
    Local2,
    Local3,
    Local4,
    Local5,
    Local6,
    Local7,
}

impl Facility {
    pub fn code(self) -> u8 {
        match self {
            Self::User => 1,
            Self::Daemon => 3,
            Self::Local0 => 16,
            Self::Local1 => 17,
            Self::Local2 => 18,
            Self::Local3 => 19,
            Self::Local4 => 20,
            Self::Local5 => 21,
            Self::Local6 => 22,
            Self::Local7 => 23,
        }
    }
}

impl fmt::Display for Facility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = format!("{self:?}").to_ascii_lowercase();
        f.write_str(&s)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AccessDest {
    #[default]
    Stdout,
    Off,
    Syslog,
    File(PathBuf),
}

impl FromStr for AccessDest {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "stdout" => Ok(Self::Stdout),
            "off" => Ok(Self::Off),
            "syslog" => Ok(Self::Syslog),
            p if p.starts_with('/') => Ok(Self::File(PathBuf::from(p))),
            _ => Err(format!(
                "access log `{s}`: expected \"stdout\", \"off\", \"syslog\" or an absolute file path"
            )),
        }
    }
}

impl<'de> Deserialize<'de> for AccessDest {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for AccessDest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stdout => f.write_str("stdout"),
            Self::Off => f.write_str("off"),
            Self::Syslog => f.write_str("syslog"),
            Self::File(p) => write!(f, "{}", p.display()),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum AccessFormat {
    /// Readable text on a terminal, JSON otherwise.
    #[default]
    Auto,
    Json,
    Text,
    /// nginx `combined`, for existing log tooling.
    Combined,
}

impl fmt::Display for AccessFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Auto => "auto",
            Self::Json => "json",
            Self::Text => "text",
            Self::Combined => "combined",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syslog_settings() {
        let c: LogConfig = toml::from_str(
            "access = \"syslog\"\nevents = \"syslog\"\nsyslog_facility = \"local3\"\n",
        )
        .unwrap();
        assert_eq!(c.access, AccessDest::Syslog);
        assert_eq!(c.events, EventDest::Syslog);
        assert_eq!(c.syslog_facility.code(), 19);
        assert_eq!(c.syslog_facility.to_string(), "local3");
        let d = LogConfig::default();
        assert_eq!(
            (d.events, d.syslog_facility),
            (EventDest::Stderr, Facility::Daemon)
        );
        assert!(toml::from_str::<LogConfig>("syslog_facility = \"kern\"").is_err());
        assert!(toml::from_str::<LogConfig>("events = \"/var/log/janus.log\"").is_err());
    }
}
