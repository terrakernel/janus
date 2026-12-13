//! Dropping root: when started as root (FreeBSD rc.d, Linux without systemd), Janus binds its
//! ports and opens its files, then switches to an unprivileged user before serving.
//!
//! Under systemd, Janus is started as `janus` directly (with `CAP_NET_BIND_SERVICE`), and
//! nothing here applies.

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::{MetadataExt, chown};
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use nix::unistd::{self, Group, User};
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use nix::unistd::{Gid, Uid};

/// The user to run as after startup.
#[derive(Debug, Clone)]
pub struct Target {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
}

/// What to do about privileges, decided before serving.
#[derive(Debug)]
pub enum Plan {
    /// Not root: nothing to drop.
    Unprivileged,
    /// Root, and `--allow-root` says to stay root.
    StayRoot,
    Drop(Target),
}

/// Decides from the effective uid. Looks up the user (and group, if given) when it matters.
pub fn plan(user: &str, group: Option<&str>, allow_root: bool) -> Result<Plan> {
    if !unistd::geteuid().is_root() {
        return Ok(Plan::Unprivileged);
    }
    if allow_root {
        return Ok(Plan::StayRoot);
    }
    if !cfg!(any(target_os = "linux", target_os = "freebsd")) {
        bail!(
            "running as root isn't supported on this OS (development only): run as a normal user \
             with --listen-https 127.0.0.1:8443 --listen-http 127.0.0.1:8080, or pass --allow-root"
        );
    }
    let u = User::from_name(user)
        .with_context(|| format!("looking up user `{user}`"))?
        .ok_or_else(|| {
            anyhow!(
                "started as root, but user `{user}` doesn't exist. Create it \
                 (e.g. `useradd --system --no-create-home janus` / `pw useradd janus -d /nonexistent -s /usr/sbin/nologin`), \
                 choose another with --user, or pass --allow-root"
            )
        })?;
    if u.uid.is_root() {
        bail!("user `{user}` is root; pick an unprivileged user, or pass --allow-root");
    }
    let gid = match group {
        None => u.gid,
        Some(g) => {
            Group::from_name(g)
                .with_context(|| format!("looking up group `{g}`"))?
                .ok_or_else(|| anyhow!("group `{g}` doesn't exist"))?
                .gid
        }
    };
    Ok(Plan::Drop(Target {
        name: u.name,
        uid: u.uid.as_raw(),
        gid: gid.as_raw(),
    }))
}

/// Linux: no execve may ever gain privileges (setuid binaries, file capabilities). Janus never
/// executes anything; this makes sure nothing it could be tricked into running gains root.
/// Applies to the calling thread and threads created after it, so call it before the tokio
/// runtime starts. (systemd's `NoNewPrivileges=yes` does the same.)
#[cfg(target_os = "linux")]
pub fn no_new_privs() -> Result<()> {
    nix::sys::prctl::set_no_new_privs().context("prctl(PR_SET_NO_NEW_PRIVS)")
}

#[cfg(not(target_os = "linux"))]
pub fn no_new_privs() -> Result<()> {
    Ok(())
}

/// Gives `dir` and everything in it to the target user, so it can keep writing there
/// (ACME certificates, account). Symlinks are not followed.
pub fn chown_tree(dir: &Path, t: &Target) -> Result<()> {
    let meta = fs::symlink_metadata(dir).with_context(|| format!("reading {}", dir.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.uid() != t.uid || meta.gid() != t.gid {
        chown(dir, Some(t.uid), Some(t.gid))
            .with_context(|| format!("chown {} to {}", dir.display(), t.name))?;
    }
    if meta.is_dir() {
        for entry in fs::read_dir(dir)? {
            chown_tree(&entry?.path(), t)?;
        }
    }
    Ok(())
}

/// Switches the whole process (every thread) to the target user: supplementary groups from
/// the group database (e.g. `odoo`, for filestore access), then gid, then uid. Verifies that
/// root can't be regained.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub fn drop_to(t: &Target) -> Result<()> {
    let name = CString::new(t.name.as_str())?;
    let gid = Gid::from_raw(t.gid);
    unistd::initgroups(&name, gid).context("initgroups")?;
    unistd::setgid(gid).context("setgid")?;
    unistd::setuid(Uid::from_raw(t.uid)).context("setuid")?;
    if unistd::setuid(Uid::from_raw(0)).is_ok() || unistd::geteuid().is_root() {
        bail!("still able to become root after dropping privileges; refusing to continue");
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
pub fn drop_to(_: &Target) -> Result<()> {
    bail!("dropping privileges is only supported on Linux and FreeBSD")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_depends_on_who_runs_it() {
        let missing = "janus-test-no-such-user";
        if unistd::geteuid().is_root() {
            // CI containers run tests as root.
            let err = plan(missing, None, false).unwrap_err().to_string();
            assert!(err.contains("doesn't exist"), "{err}");
            assert!(matches!(plan(missing, None, true).unwrap(), Plan::StayRoot));
            assert!(plan("root", None, false).is_err());
            match plan("nobody", None, false).unwrap() {
                Plan::Drop(t) => assert!(t.uid != 0 && t.name == "nobody"),
                other => panic!("{other:?}"),
            }
        } else {
            assert!(matches!(
                plan(missing, None, false).unwrap(),
                Plan::Unprivileged
            ));
        }
    }
}
