//! OS-specific code: CPU affinity, sendfile, socket options, privilege drop, sandboxing.
//! Everything that differs between Linux and FreeBSD lives here, behind `cfg(target_os)`.

#[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")))]
compile_error!("Janus supports Linux and FreeBSD (production) and macOS (development) only");

pub mod affinity;
pub mod privileges;

/// macOS is supported for development and testing only.
pub const PRODUCTION_OS: bool = cfg!(any(target_os = "linux", target_os = "freebsd"));
