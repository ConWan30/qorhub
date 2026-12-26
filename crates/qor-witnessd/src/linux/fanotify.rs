//! fanotify write auditing: `FAN_CLOSE_WRITE` events on the workspace
//! directory give the supervisor a tamper-evident stream of every file a
//! sandboxed (or native) child closed after writing.
//!
//! Requires `CAP_SYS_ADMIN` in the initial user namespace — on WSL2 as
//! unprivileged uid 1000 `fanotify_init` returns `EPERM`, and this module
//! reports that honestly instead of pretending coverage.

use crate::tree_hash::{bind_witnessed_writes, WitnessedWriteTaint};
use crate::WitnessError;
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};

const FAN_CLOEXEC: u32 = 0x0008;
const FAN_CLASS_NOTIF: u32 = 0x0000;
const FAN_MARK_ADD: u32 = 0x0001;
const FAN_CLOSE_WRITE: u64 = 0x0000_0008;
const FAN_EVENT_ON_CHILD: u64 = 0x0800_0000;

/// fanotify mark flags layout for `fanotify_mark(fd, flags, mask, dirfd, path)`.
const AT_FDCWD: i32 = -100;

#[repr(C)]
struct FanotifyEventMetadata {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64,
    fd: i32,
    pid: i32,
}

/// Non-blocking fanotify watcher over one directory subtree.
#[derive(Debug)]
pub struct FanotifyAudit {
    fd: RawFd,
}

impl FanotifyAudit {
    /// `fanotify_init` + mark `dir` for `FAN_CLOSE_WRITE` on descendants.
    /// Returns `Err(EPERM)` where the kernel refuses unprivileged use.
    pub fn start(dir: &Path) -> Result<Self, WitnessError> {
        let fd = unsafe {
            libc::syscall(
                libc::SYS_fanotify_init,
                FAN_CLOEXEC | FAN_CLASS_NOTIF,
                libc::O_RDONLY | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(WitnessError::Io(io::Error::last_os_error()));
        }
        let fd = fd as RawFd;
        let c = CString::new(dir.as_os_str().as_bytes()).map_err(|_| {
            WitnessError::Io(io::Error::new(io::ErrorKind::InvalidInput, "dir NUL"))
        })?;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_fanotify_mark,
                fd,
                FAN_MARK_ADD,
                FAN_CLOSE_WRITE | FAN_EVENT_ON_CHILD,
                AT_FDCWD,
                c.as_ptr(),
            )
        };
        if rc < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(WitnessError::Io(e));
        }
        // Non-blocking reads for drain-style polling.
        Ok(FanotifyAudit { fd })
    }

    /// Drain pending events; returns `(pid, path)` for each closed-for-write
    /// file whose path could be resolved via `/proc/self/fd/<event-fd>`.
    pub fn poll(&self) -> io::Result<Vec<(i32, PathBuf)>> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 8192];
        loop {
            let n = unsafe {
                libc::read(self.fd, buf.as_mut_ptr() as *mut _, buf.len())
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::WouldBlock {
                    break;
                }
                return Err(e);
            }
            if n == 0 {
                break;
            }
            let mut off = 0usize;
            while off + core::mem::size_of::<FanotifyEventMetadata>() <= n as usize {
                let meta = unsafe {
                    core::ptr::read_unaligned(
                        buf.as_ptr().add(off) as *const FanotifyEventMetadata
                    )
                };
                if meta.fd >= 0 {
                    // /proc/self/fd/<fd> -> absolute path of the written file.
                    let link = format!("/proc/self/fd/{}", meta.fd);
                    if let Ok(p) = std::fs::read_link(&link) {
                        out.push((meta.pid, p));
                    }
                    unsafe { libc::close(meta.fd) };
                }
                if meta.event_len == 0 {
                    break;
                }
                off += meta.event_len as usize;
            }
            if (n as usize) < buf.len() {
                break;
            }
        }
        Ok(out)
    }

    /// Drains pending `FAN_CLOSE_WRITE` events inside `root` and binds each
    /// written file to `high_water_taint` and the RFC 6962 `tree:products` root.
    pub fn collect_witnessed_writes(
        &self,
        root: &Path,
        high_water_taint: &str,
    ) -> Result<(String, Vec<WitnessedWriteTaint>), WitnessError> {
        let events = self.poll()?;
        let written: Vec<PathBuf> = events
            .into_iter()
            .filter_map(|(_, p)| p.starts_with(root).then_some(p))
            .collect();
        bind_witnessed_writes(root, &written, high_water_taint)
    }
}

impl Drop for FanotifyAudit {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}
