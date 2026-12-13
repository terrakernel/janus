//! Pinning runtime threads to CPUs (`[runtime] cpu_affinity`).
//! Linux: `sched_setaffinity`; FreeBSD: `cpuset_setaffinity`. Ignored on macOS.

use anyhow::Result;

/// Whether CPU pinning is supported on this OS.
pub const SUPPORTED: bool = cfg!(any(target_os = "linux", target_os = "freebsd"));

/// Checks that every requested CPU is available to this process
/// (exists and is inside the process's current cpuset).
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub fn validate(cpus: &[usize]) -> Result<()> {
    use anyhow::{Context, bail};

    let mut available: Vec<usize> = core_affinity::get_core_ids()
        .context("could not read the CPUs available to this process")?
        .into_iter()
        .map(|c| c.id)
        .collect();
    available.sort_unstable();
    for cpu in cpus {
        if available.binary_search(cpu).is_err() {
            bail!(
                "cpu_affinity: CPU {cpu} is not available to this process (available: {available:?})"
            );
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
pub fn validate(_cpus: &[usize]) -> Result<()> {
    Ok(())
}

/// Pins the calling thread to `cpu`. Returns `false` if pinning failed or isn't supported.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub fn pin_current_thread(cpu: usize) -> bool {
    core_affinity::set_for_current(core_affinity::CoreId { id: cpu })
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
pub fn pin_current_thread(_cpu: usize) -> bool {
    false
}
