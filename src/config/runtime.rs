//! `[runtime]`: how many threads and cores Janus (tokio) may use.
//! These settings are read once at startup; changing them needs a restart.

use std::fmt;
use std::num::NonZeroUsize;
use std::str::FromStr;

use anyhow::{Result, bail};
use serde::{Deserialize, Deserializer, de::Error as _};

pub const DEFAULT_BLOCKING_THREADS: usize = 64;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RuntimeConfig {
    /// Tokio worker threads.
    pub workers: Workers,
    /// Upper bound on tokio's blocking pool (filestore reads, file I/O, argon2).
    pub blocking_threads: usize,
    /// Optional CPU IDs to pin threads to (Linux, FreeBSD).
    pub cpu_affinity: Option<Vec<usize>>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            workers: Workers::Auto,
            blocking_threads: DEFAULT_BLOCKING_THREADS,
            cpu_affinity: None,
        }
    }
}

/// The worker count actually used, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveWorkers {
    pub count: usize,
    pub reason: WorkersReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkersReason {
    Configured,
    /// `auto` with `cpu_affinity`: one worker per pinned CPU.
    AutoAffinity,
    /// `auto`: available parallelism (respects cgroup quotas / cpusets on Linux).
    AutoAvailable,
    /// `auto`, but available parallelism couldn't be determined.
    AutoFallback,
}

impl RuntimeConfig {
    pub fn validate(&self) -> Result<()> {
        if self.blocking_threads == 0 {
            bail!("[runtime] blocking_threads must be at least 1");
        }
        if let Some(cpus) = &self.cpu_affinity {
            if cpus.is_empty() {
                bail!("[runtime] cpu_affinity must list at least one CPU (or be omitted)");
            }
            let mut sorted = cpus.clone();
            sorted.sort_unstable();
            if sorted.windows(2).any(|w| w[0] == w[1]) {
                bail!("[runtime] cpu_affinity lists a CPU more than once");
            }
        }
        Ok(())
    }

    pub fn effective_workers(&self) -> EffectiveWorkers {
        match (self.workers, &self.cpu_affinity) {
            (Workers::Fixed(n), _) => EffectiveWorkers {
                count: n.get(),
                reason: WorkersReason::Configured,
            },
            (Workers::Auto, Some(cpus)) => EffectiveWorkers {
                count: cpus.len(),
                reason: WorkersReason::AutoAffinity,
            },
            (Workers::Auto, None) => match std::thread::available_parallelism() {
                Ok(n) => EffectiveWorkers {
                    count: n.get(),
                    reason: WorkersReason::AutoAvailable,
                },
                Err(_) => EffectiveWorkers {
                    count: 1,
                    reason: WorkersReason::AutoFallback,
                },
            },
        }
    }
}

impl fmt::Display for EffectiveWorkers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let why = match self.reason {
            WorkersReason::Configured => "configured",
            WorkersReason::AutoAffinity => "auto: one per cpu_affinity entry",
            WorkersReason::AutoAvailable => "auto: available CPUs (cgroup/cpuset aware)",
            WorkersReason::AutoFallback => "auto: CPU count unavailable, falling back to 1",
        };
        write!(f, "{} ({why})", self.count)
    }
}

/// `workers = "auto"` or `workers = 4`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Workers {
    #[default]
    Auto,
    Fixed(NonZeroUsize),
}

impl FromStr for Workers {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.eq_ignore_ascii_case("auto") {
            return Ok(Workers::Auto);
        }
        s.parse::<NonZeroUsize>()
            .map(Workers::Fixed)
            .map_err(|_| format!("invalid workers `{s}`: expected \"auto\" or a number ≥ 1"))
    }
}

impl fmt::Display for Workers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Workers::Auto => f.write_str("auto"),
            Workers::Fixed(n) => write!(f, "{n}"),
        }
    }
}

impl<'de> Deserialize<'de> for Workers {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Num(i64),
            Str(String),
        }
        match Raw::deserialize(d)? {
            Raw::Num(n) => usize::try_from(n)
                .ok()
                .and_then(NonZeroUsize::new)
                .map(Workers::Fixed)
                .ok_or_else(|| D::Error::custom("workers must be \"auto\" or a number ≥ 1")),
            Raw::Str(s) => s.parse().map_err(D::Error::custom),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<RuntimeConfig, toml::de::Error> {
        toml::from_str(text)
    }

    #[test]
    fn defaults() {
        let rc = parse("").unwrap();
        assert_eq!(rc.workers, Workers::Auto);
        assert_eq!(rc.blocking_threads, DEFAULT_BLOCKING_THREADS);
        assert!(rc.cpu_affinity.is_none());
        assert!(rc.effective_workers().count >= 1);
    }

    #[test]
    fn workers_forms() {
        assert_eq!(parse("workers = \"auto\"").unwrap().workers, Workers::Auto);
        assert_eq!(
            parse("workers = 3").unwrap().workers,
            Workers::Fixed(3.try_into().unwrap())
        );
        assert!(parse("workers = 0").is_err());
        assert!(parse("workers = -1").is_err());
        assert!(parse("workers = \"lots\"").is_err());
    }

    #[test]
    fn auto_with_affinity_uses_cpu_count() {
        let rc = parse("cpu_affinity = [2, 3, 5]").unwrap();
        let eff = rc.effective_workers();
        assert_eq!(eff.count, 3);
        assert_eq!(eff.reason, WorkersReason::AutoAffinity);
    }

    #[test]
    fn invalid_affinity() {
        assert!(parse("cpu_affinity = []").unwrap().validate().is_err());
        assert!(parse("cpu_affinity = [1, 1]").unwrap().validate().is_err());
        assert!(parse("blocking_threads = 0").unwrap().validate().is_err());
    }
}
