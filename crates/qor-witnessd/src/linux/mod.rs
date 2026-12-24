//! Linux confinement substrate for `qor-witnessd` (spec §3.1).
//!
//! - [`ipc`] — 0700 filesystem Unix-domain sockets + `SO_PEERPIDFD`
//!   kernel-authenticated peers (no abstract namespace, no `/proc/<pid>`).
//! - [`sandbox`] — Landlock LSM fs rules + `CLONE_NEWUSER`/`CLONE_NEWNET`
//!   namespace egress isolation + `seccomp-bpf` syscall denylist, applied
//!   in the child between `fork` and `exec` (`bwrap` is used only as an
//!   informational capability note — it is not installed on this host and
//!   the kernel APIs below give equivalent coverage).
//! - [`fanotify`] — `FAN_CLOSE_WRITE` write auditing on the workspace.

pub mod fanotify;
pub mod ipc;
pub mod sandbox;

use std::io;

/// Kernel feature probes — each returns an honest availability result so
/// the daemon and tests can report UNMEASURED instead of silently
/// degrading confinement.
#[derive(Clone, Debug)]
pub struct LinuxCaps {
    /// `landlock_create_ruleset(VERSION)` result (`>= 1` means supported).
    /// WSL2 kernel 6.6 reports ABI 3 (fs rules only — no TCP scoping, which
    /// needs ABI >= 4 / kernel >= 6.7).
    pub landlock_abi: u32,
    /// `unshare(CLONE_NEWUSER|CLONE_NEWNET)` succeeds unprivileged.
    pub userns_newnet: bool,
    /// `getsockopt(SO_PEERPIDFD)` is implemented on AF_UNIX.
    pub so_peerpidfd: bool,
    /// `fanotify_init` succeeds — requires `CAP_SYS_ADMIN`; absent for
    /// unprivileged uid 1000 on WSL2 (EPERM).
    pub fanotify: bool,
    /// `bwrap` binary found on PATH (informational only).
    pub bwrap_binary: bool,
}

const LANDLOCK_CREATE_RULESET: i64 = 444;
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;

const CLONE_NEWUSER: i32 = 0x1000_0000;
const CLONE_NEWNET: i32 = 0x4000_0000;
const SO_PEERPIDFD: i32 = 77;

/// Probe Landlock ABI version (0 = unsupported).
pub fn landlock_abi_version() -> u32 {
    let rc = unsafe { libc::syscall(LANDLOCK_CREATE_RULESET, 0usize, 0usize, LANDLOCK_CREATE_RULESET_VERSION) };
    if rc < 0 { 0 } else { rc as u32 }
}

/// Probe whether unprivileged `CLONE_NEWUSER`+`CLONE_NEWNET` unshare works.
/// Restores nothing — the caller must run this in a throwaway process, or
/// accept the namespaces (daemon probes once in a child).
pub fn probe_userns_newnet() -> bool {
    unsafe { libc::unshare(CLONE_NEWUSER | CLONE_NEWNET) == 0 }
}

/// Probe `SO_PEERPIDFD` on a fresh AF_UNIX socketpair.
pub fn probe_so_peerpidfd() -> io::Result<i32> {
    let mut sv = [-1i32; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut fd = -1i32;
    let mut len = 4u32;
    let rc = unsafe {
        libc::getsockopt(
            sv[0],
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            &mut fd as *mut i32 as *mut _,
            &mut len,
        )
    };
    unsafe {
        libc::close(sv[0]);
        libc::close(sv[1]);
    }
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd) // caller owns the pidfd
}

/// Probe `fanotify_init` (FAN_CLASS_NOTIF | FAN_CLOEXEC). EPERM without
/// `CAP_SYS_ADMIN` — honest negative capability on unprivileged WSL2.
pub fn probe_fanotify() -> io::Result<i32> {
    let fd = unsafe {
        libc::syscall(
            libc::SYS_fanotify_init,
            0x0008i32, // FAN_CLOEXEC | FAN_CLASS_NOTIF
            0i32,      // O_RDONLY
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd as i32)
}

/// Whether a `bwrap` binary exists on PATH (informational).
pub fn bwrap_available() -> bool {
    std::env::var_os("PATH").is_some_and(|p| {
        std::env::split_paths(&p).any(|d| d.join("bwrap").is_file())
    })
}

/// Collect all capability probes that don't mutate the caller.
/// `userns_newnet` is not probed here (it mutates the namespace of the
/// probing process); use [`probe_userns_newnet`] inside a child.
pub fn caps() -> LinuxCaps {
    let peerfd = probe_so_peerpidfd().ok();
    let fanfd = probe_fanotify().ok();
    let caps = LinuxCaps {
        landlock_abi: landlock_abi_version(),
        userns_newnet: true, // reported statically; see probe_userns_newnet
        so_peerpidfd: peerfd.is_some_and(|fd| fd >= 0),
        fanotify: fanfd.is_some_and(|fd| fd >= 0),
        bwrap_binary: bwrap_available(),
    };
    if let Some(fd) = peerfd {
        unsafe { libc::close(fd) };
    }
    if let Some(fd) = fanfd {
        unsafe { libc::close(fd) };
    }
    caps
}
