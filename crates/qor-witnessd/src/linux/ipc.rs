//! Witness IPC endpoint: `0700` filesystem Unix-domain socket +
//! `SO_PEERPIDFD` kernel-authenticated peers (spec §3.1, T6).
//!
//! - **Filesystem sockets only.** Abstract-namespace names are refused
//!   outright — they have no filesystem permissions and can't be scoped
//!   to a 0700 directory.
//! - **`SO_PEERPIDFD` or nothing.** Peer identity comes from the kernel's
//!   pidfd for the accepted socket. Any failure to obtain it
//!   (`ENOPROTOOPT`, `EMFILE`, …) fails closed — there is no fallback to
//!   racy `/proc/<pid>` credential scraping.
//! - The pidfd *is* the credential: it pins the exact peer process, immune
//!   to PID reuse TOCTOU. `pid_of()` derives the numeric pid from our own
//!   `/proc/self/fdinfo/<pidfd>` for logging — never a peer lookup.

use crate::WitnessError;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

const SO_PEERPIDFD: i32 = 77;

/// A bound IPC endpoint: filesystem UDS inside a 0700 directory.
#[derive(Debug)]
pub struct IpcEndpoint {
    dir: PathBuf,
    sock_path: PathBuf,
    listener: std::os::unix::net::UnixListener,
}

impl IpcEndpoint {
    /// Bind `<dir>/w.sock` after creating `dir` with mode 0700 and setting
    /// the socket file itself to 0700. Refuses abstract names by
    /// construction — the argument is a real path only.
    pub fn bind(dir: impl AsRef<Path>) -> Result<Self, WitnessError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let sock_path = dir.join("w.sock");
        if sock_path.exists() {
            fs::remove_file(&sock_path)?;
        }
        let listener = std::os::unix::net::UnixListener::bind(&sock_path)?;
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o700))?;
        Ok(IpcEndpoint {
            dir,
            sock_path,
            listener,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.sock_path
    }
    pub fn dir(&self) -> &Path {
        &self.dir
    }
    pub fn listener(&self) -> &std::os::unix::net::UnixListener {
        &self.listener
    }

    /// Accept one connection and return the stream plus the kernel pidfd
    /// for the peer. Fails closed on any `SO_PEERPIDFD` error — no
    /// `/proc` fallback exists here by design.
    pub fn accept_authenticated(&self) -> Result<AuthenticatedPeer, WitnessError> {
        let (stream, _) = self.listener.accept()?;
        let pidfd = peer_pidfd(&stream)?;
        Ok(AuthenticatedPeer { stream, pidfd })
    }
}

/// An accepted peer carrying its kernel pidfd credential.
#[derive(Debug)]
pub struct AuthenticatedPeer {
    pub stream: UnixStream,
    /// Kernel process-descriptor fd for the peer (owning handle).
    pub pidfd: RawFd,
}

impl AuthenticatedPeer {
    /// Numeric pid derived from our own `/proc/self/fdinfo` entry for the
    /// pidfd — kernel-pinned, not a peer `/proc/<pid>` lookup.
    pub fn pid(&self) -> io::Result<u32> {
        pidfd_to_pid(self.pidfd)
    }

    /// Whether the peer's numeric pid is in `expected` (None = any pid).
    pub fn pid_allowed(&self, expected: Option<&[u32]>) -> io::Result<bool> {
        match expected {
            None => Ok(true),
            Some(list) => Ok(list.contains(&self.pid()?)),
        }
    }
}

impl Drop for AuthenticatedPeer {
    fn drop(&mut self) {
        unsafe { libc::close(self.pidfd) };
    }
}

/// Kernel `SO_PEERPIDFD` for an accepted Unix stream. Any syscall or
/// socket-option failure is a hard error — never silently degraded.
pub fn peer_pidfd(stream: &UnixStream) -> Result<RawFd, WitnessError> {
    let mut pidfd: i32 = -1;
    let mut len: u32 = 4;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            &mut pidfd as *mut i32 as *mut _,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(WitnessError::Io(io::Error::last_os_error()));
    }
    if pidfd < 0 {
        return Err(WitnessError::Io(io::Error::other(
            "SO_PEERPIDFD returned invalid fd",
        )));
    }
    Ok(pidfd)
}

/// Map a pidfd to its numeric pid via `/proc/self/fdinfo` (kernel truth,
/// immune to pid reuse — the pidfd pins the process).
pub fn pidfd_to_pid(pidfd: RawFd) -> io::Result<u32> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{pidfd}"))?;
    for line in info.lines() {
        if let Some(v) = line.strip_prefix("Pid:").or_else(|| line.strip_prefix("pid:")) {
            return v
                .trim()
                .parse::<u32>()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()));
        }
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "fdinfo lacks pid"))
}
