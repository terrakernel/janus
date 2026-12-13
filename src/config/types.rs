//! Small value types parsed from config strings: Odoo addresses, byte sizes, durations,
//! CIDR ranges.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use http::uri::Authority;
use serde::{Deserialize, Deserializer};

/// Lets a `FromStr` type be read straight from a TOML string, with its parse error
/// reported at the right line.
macro_rules! deserialize_from_str {
    ($($t:ty),*) => {$(
        impl<'de> Deserialize<'de> for $t {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
            }
        }
    )*};
}
deserialize_from_str!(Upstream, ByteSize, Cidr, Timeout);

// ---------------------------------------------------------------------------
// Upstream (Odoo) address
// ---------------------------------------------------------------------------

/// Default Odoo HTTP port, used when an address has no port.
pub const ODOO_HTTP_PORT: u16 = 8069;

/// An Odoo address: `10.0.0.5:8069`, `http://10.0.0.5:8069`, `odoo.internal`, `[::1]:8069`.
/// Plain HTTP only for now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    host: String,
    port: u16,
    authority: Authority,
}

impl Upstream {
    pub fn new(host: &str, port: u16) -> Result<Self, String> {
        let authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let authority = authority
            .parse()
            .map_err(|_| format!("invalid Odoo address `{authority}`"))?;
        Ok(Self {
            host: host.to_owned(),
            port,
            authority,
        })
    }

    /// `host:port`, as used in upstream request URIs.
    pub fn authority(&self) -> &Authority {
        &self.authority
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The same host on another port (the gevent / websocket port).
    pub fn with_port(&self, port: u16) -> Self {
        Self::new(&self.host, port).expect("host was already validated")
    }

    /// `Some(true)` for loopback / private (RFC 1918, ULA) addresses, `Some(false)` for
    /// public ones, `None` for hostnames (unknown until resolved).
    pub fn is_private(&self) -> Option<bool> {
        let ip: IpAddr = self.host.parse().ok()?;
        Some(match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                    || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local
                    || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback() || v4.is_private())
            }
        })
    }
}

impl FromStr for Upstream {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let rest = if let Some(rest) = s.strip_prefix("http://") {
            rest
        } else if s.starts_with("https://") {
            return Err(format!(
                "`{s}`: TLS from Janus to Odoo (https://) isn't supported yet; use a plain address"
            ));
        } else if s.contains("://") {
            return Err(format!("`{s}`: only http:// addresses are supported"));
        } else {
            s
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ']) {
            return Err(format!(
                "invalid Odoo address `{s}` (expected e.g. `127.0.0.1:8069`; no path)"
            ));
        }

        // `[v6]:port`, `[v6]`, `host:port`, `host`
        let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
            let (host, after) = v6
                .split_once(']')
                .ok_or_else(|| format!("invalid Odoo address `{s}`"))?;
            match after.strip_prefix(':') {
                Some(p) => (host, Some(p)),
                None if after.is_empty() => (host, None),
                None => return Err(format!("invalid Odoo address `{s}`")),
            }
        } else if rest.matches(':').count() > 1 {
            return Err(format!(
                "invalid Odoo address `{s}`: put IPv6 addresses in brackets, e.g. `[::1]:8069`"
            ));
        } else {
            match rest.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (rest, None),
            }
        };
        let port = match port {
            Some(p) => p
                .parse()
                .map_err(|_| format!("invalid port in Odoo address `{s}`"))?,
            None => ODOO_HTTP_PORT,
        };
        if host.is_empty() {
            return Err(format!("invalid Odoo address `{s}`"));
        }
        Self::new(host, port)
    }
}

impl fmt::Display for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.authority.fmt(f)
    }
}

// ---------------------------------------------------------------------------
// Durations
// ---------------------------------------------------------------------------

/// A duration such as `"90s"`, `"10m"`, `"1h"` or `"1h30m"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeout(pub Duration);

impl FromStr for Timeout {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("invalid duration `{s}` (expected e.g. `90s`, `10m`, `1h`)");
        let mut rest = s.trim();
        let mut total: u64 = 0;
        if rest.is_empty() {
            return Err(bad());
        }
        while !rest.is_empty() {
            let split = rest.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?;
            let (num, tail) = rest.split_at(split);
            let n: u64 = num.parse().map_err(|_| bad())?;
            let unit_len = tail
                .find(|c: char| c.is_ascii_digit())
                .unwrap_or(tail.len());
            let (unit, tail) = tail.split_at(unit_len);
            let mult = match unit {
                "s" => 1,
                "m" => 60,
                "h" => 3600,
                _ => return Err(bad()),
            };
            total = n
                .checked_mul(mult)
                .and_then(|x| total.checked_add(x))
                .ok_or_else(bad)?;
            rest = tail;
        }
        if total == 0 {
            return Err(format!("duration `{s}` must be more than zero"));
        }
        Ok(Self(Duration::from_secs(total)))
    }
}

impl fmt::Display for Timeout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.0.as_secs();
        match s {
            s if s % 3600 == 0 => write!(f, "{}h", s / 3600),
            s if s % 60 == 0 => write!(f, "{}m", s / 60),
            s => write!(f, "{s}s"),
        }
    }
}

// ---------------------------------------------------------------------------
// Byte sizes
// ---------------------------------------------------------------------------

/// A size such as `"512MiB"`, `"100MB"`, `"1GiB"` or `"1048576"` (bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteSize(pub u64);

impl FromStr for ByteSize {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let t = s.trim();
        let split = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
        let (num, unit) = t.split_at(split);
        let n: u64 = num
            .parse()
            .map_err(|_| format!("invalid size `{s}` (expected e.g. `512MiB`)"))?;
        let mult: u64 = match unit.trim().to_ascii_lowercase().as_str() {
            "" | "b" => 1,
            "k" | "kb" => 1_000,
            "kib" => 1 << 10,
            "m" | "mb" => 1_000_000,
            "mib" => 1 << 20,
            "g" | "gb" => 1_000_000_000,
            "gib" => 1 << 30,
            _ => {
                return Err(format!(
                    "invalid size unit in `{s}` (use KiB, MiB, GiB, KB, MB, GB)"
                ));
            }
        };
        n.checked_mul(mult)
            .map(ByteSize)
            .ok_or_else(|| format!("size `{s}` is too large"))
    }
}

impl fmt::Display for ByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.0;
        for (unit, size) in [("GiB", 1u64 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)] {
            if n >= size && n.is_multiple_of(size) {
                return write!(f, "{}{unit}", n / size);
            }
        }
        write!(f, "{n}B")
    }
}

// ---------------------------------------------------------------------------
// CIDR ranges
// ---------------------------------------------------------------------------

/// An IP range (`203.0.113.0/24`, `2001:db8::/32`) or a single address (`10.0.0.7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn is_ipv6(&self) -> bool {
        self.addr.is_ipv6()
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let err = || format!("invalid IP or CIDR range `{s}` (expected e.g. `203.0.113.0/24`)");
        let (ip, prefix) = match s.split_once('/') {
            Some((ip, p)) => (ip, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = ip.trim().parse().map_err(|_| err())?;
        let addr = addr.to_canonical();
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p.trim().parse::<u8>().map_err(|_| err())?,
            None => max,
        };
        if prefix > max {
            return Err(err());
        }
        Ok(Self { addr, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_forms() {
        let u: Upstream = "10.0.0.5:8069".parse().unwrap();
        assert_eq!(u.authority().as_str(), "10.0.0.5:8069");
        assert_eq!(u.is_private(), Some(true));

        let u: Upstream = "http://odoo.internal".parse().unwrap();
        assert_eq!(u.authority().as_str(), "odoo.internal:8069");
        assert_eq!(u.is_private(), None);

        let u: Upstream = "[::1]:9000".parse().unwrap();
        assert_eq!(u.authority().as_str(), "[::1]:9000");
        assert_eq!(u.with_port(8072).authority().as_str(), "[::1]:8072");

        assert_eq!(
            "8.8.8.8:8069".parse::<Upstream>().unwrap().is_private(),
            Some(false)
        );
        assert!("https://odoo:443".parse::<Upstream>().is_err());
        assert!("10.0.0.5:8069/web".parse::<Upstream>().is_err());
        assert!("::1:8069".parse::<Upstream>().is_err());
        assert!("10.0.0.5:99999".parse::<Upstream>().is_err());
    }

    #[test]
    fn byte_sizes() {
        assert_eq!("512MiB".parse::<ByteSize>().unwrap().0, 512 << 20);
        assert_eq!("100 MB".parse::<ByteSize>().unwrap().0, 100_000_000);
        assert_eq!("42".parse::<ByteSize>().unwrap().0, 42);
        assert_eq!(ByteSize(128 << 20).to_string(), "128MiB");
        assert!("12XB".parse::<ByteSize>().is_err());
        assert!("MiB".parse::<ByteSize>().is_err());
    }

    #[test]
    fn cidr_matching() {
        let net: Cidr = "203.0.113.0/24".parse().unwrap();
        assert!(net.contains("203.0.113.77".parse().unwrap()));
        assert!(!net.contains("203.0.114.1".parse().unwrap()));
        assert!(net.contains("::ffff:203.0.113.5".parse().unwrap()));

        let one: Cidr = "10.0.0.7".parse().unwrap();
        assert!(one.contains("10.0.0.7".parse().unwrap()));
        assert!(!one.contains("10.0.0.8".parse().unwrap()));

        let all: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("1.2.3.4".parse().unwrap()));
        assert!(!all.contains("::1".parse().unwrap()));

        let v6: Cidr = "2001:db8::/32".parse().unwrap();
        assert!(v6.contains("2001:db8:1::1".parse().unwrap()));
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
    }
}
