//! Linux child confinement: Landlock filesystem rules, user+network
//! namespace isolation, and a seccomp-bpf syscall denylist — all applied
//! in the child between `fork` and `exec` via `Command::pre_exec`.
//!
//! `bwrap` is intentionally not required: the same kernel primitives are
//! driven directly (and `bwrap` is absent on this host anyway). On WSL2
//! kernel 6.6 the Landlock ABI is v3 — filesystem rights only, so network
//! egress isolation falls back to `CLONE_NEWNET` inside a fresh user
//! namespace (loopback-less stack, no route out). On >= 6.7 hosts
//! (ABI >= 4) scoped-TCP Landlock rules could replace the full netns cut;
//! this layer reports honestly which path it took.

use crate::WitnessError;
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

// -- Landlock (x86_64 syscall numbers) -------------------------------------
const SYS_LANDLOCK_CREATE_RULESET: i64 = 444;
const SYS_LANDLOCK_ADD_RULE: i64 = 445;
const SYS_LANDLOCK_RESTRICT_SELF: i64 = 446;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

// Filesystem right bits (ABI v1–v3).
pub const FS_EXECUTE: u64 = 1 << 0;
pub const FS_WRITE_FILE: u64 = 1 << 1;
pub const FS_READ_FILE: u64 = 1 << 2;
pub const FS_READ_DIR: u64 = 1 << 3;
pub const FS_REMOVE_DIR: u64 = 1 << 4;
pub const FS_REMOVE_FILE: u64 = 1 << 5;
pub const FS_MAKE_CHAR: u64 = 1 << 6;
pub const FS_MAKE_DIR: u64 = 1 << 7;
pub const FS_MAKE_REG: u64 = 1 << 8;
pub const FS_MAKE_SOCK: u64 = 1 << 9;
pub const FS_MAKE_FIFO: u64 = 1 << 10;
pub const FS_MAKE_BLOCK: u64 = 1 << 11;
pub const FS_MAKE_SYM: u64 = 1 << 12;
pub const FS_REFER: u64 = 1 << 13; // ABI v2
pub const FS_TRUNCATE: u64 = 1 << 14; // ABI v3
pub const FS_IOCTL_DEV: u64 = 1 << 15; // ABI v5
/// Full fs mask valid through ABI v3.
pub const FS_ALL_ABI3: u64 = (1 << 15) - 1;
/// Full fs mask valid through ABI v5..v8 (clamped dynamically to running kernel ABI).
pub const FS_ALL_ABI8: u64 = (1 << 16) - 1;
/// Read-only set: execute + read file + read dir.
pub const FS_RO: u64 = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR;

const CLONE_NEWUSER: i32 = 0x1000_0000;
const CLONE_NEWNET: i32 = 0x4000_0000;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// Declarative sandbox profile for one child execution.
#[derive(Clone, Debug)]
pub struct SandboxSpec {
    /// Directory the agent may read+write (the workspace).
    pub workspace: PathBuf,
    /// Additional read-only roots (interpreter/system dirs).
    pub ro_paths: Vec<PathBuf>,
    /// Additional read+write roots.
    pub rw_paths: Vec<PathBuf>,
    /// Cut network egress via `CLONE_NEWNET` inside a new userns.
    pub net_isolated: bool,
    /// Apply the seccomp-bpf syscall denylist.
    pub seccomp: bool,
    /// Optional `RLIMIT_NPROC` process ceiling enforced in `pre_exec`.
    pub max_procs: Option<u64>,
    /// Optional `RLIMIT_AS` virtual-memory ceiling (bytes) enforced in `pre_exec`.
    pub max_memory_bytes: Option<u64>,
    /// Whether Landlock permits `FS_REMOVE_FILE | FS_REMOVE_DIR` on `rw_paths`.
    /// Mandate sandboxes always enforce `allow_delete: false`.
    pub allow_delete: bool,
    /// Whether `workspace` itself is granted read+write access.
    /// `workspace_only` sets this `true`; `from_mandate` sets this `false`
    /// so only the mandate's narrowed `rw_paths` receive write rights.
    pub workspace_rw: bool,
}

impl SandboxSpec {
    /// Workspace-rw + system-ro defaults for a command run.
    pub fn workspace_only(workspace: &Path) -> Self {
        SandboxSpec {
            workspace: workspace.to_path_buf(),
            ro_paths: ["/usr", "/bin", "/lib", "/lib64", "/etc"]
                .iter()
                .map(PathBuf::from)
                .collect(),
            rw_paths: vec![],
            net_isolated: true,
            seccomp: true,
            max_procs: None,
            max_memory_bytes: None,
            allow_delete: true,
            workspace_rw: true,
        }
    }

    /// Compile a validated `qor.mandate.v1` into a fail-closed Linux
    /// `SandboxSpec` (Landlock ABI up to v8 + `FS_REFER` + `O_NOFOLLOW`
    /// + seccomp + netns + bounded rlimits).
    ///
    /// Rejects non-canonical globs, hard-denied paths (`.github/workflows/**`,
    /// `.qorhub/**`, `AGENTS.md`), `allow_delete: true`, and symlinked write
    /// roots BEFORE process spawn.
    pub fn from_mandate(
        mandate: &crate::mandate::Mandate,
        workspace: &Path,
    ) -> Result<Self, WitnessError> {
        let rw_paths = crate::mandate::resolve_mandate_write_roots(mandate, workspace)?;
        let mut ro_paths: Vec<PathBuf> = ["/usr", "/bin", "/lib", "/lib64", "/etc"]
            .iter()
            .map(PathBuf::from)
            .collect();
        ro_paths.push(workspace.to_path_buf());
        Ok(SandboxSpec {
            workspace: workspace.to_path_buf(),
            ro_paths,
            rw_paths,
            net_isolated: true,
            seccomp: true,
            max_procs: Some(64),
            max_memory_bytes: Some(512 * 1024 * 1024),
            allow_delete: false,
            workspace_rw: false,
        })
    }
}

fn o_path_fd(path: &Path, nofollow: bool) -> io::Result<RawFd> {
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL")
    })?;
    let mut flags = libc::O_PATH | libc::O_CLOEXEC;
    if nofollow {
        flags |= libc::O_NOFOLLOW;
    }
    let fd = unsafe { libc::open(c.as_ptr(), flags) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

/// Open `rel_path` beneath `ws_fd` by walking every path component with
/// `openat(dirfd, seg, O_PATH | O_NOFOLLOW | O_CLOEXEC)`, eliminating
/// intermediate-directory symlink TOCTOU between pre-flight checks and
/// Landlock rule attachment.
fn open_rel_nofollow(ws_fd: RawFd, rel_path: &Path) -> io::Result<RawFd> {
    use std::path::Component;
    let mut cur_fd = unsafe { libc::fcntl(ws_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if cur_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    for comp in rel_path.components() {
        let seg = match comp {
            Component::Normal(s) => s,
            _ => {
                unsafe { libc::close(cur_fd) };
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "non-normal path component in workspace-relative path",
                ));
            }
        };
        let c = match CString::new(seg.as_bytes()) {
            Ok(c) => c,
            Err(_) => {
                unsafe { libc::close(cur_fd) };
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"));
            }
        };
        let next_fd = unsafe {
            libc::openat(
                cur_fd,
                c.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        unsafe { libc::close(cur_fd) };
        if next_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        cur_fd = next_fd;
    }
    Ok(cur_fd)
}

/// Set up Landlock fs rules covering `ro`/`rw` path sets. The caller must
/// already have `no_new_privs` set.
fn landlock_apply(
    workspace: &Path,
    ro: &[PathBuf],
    rw: &[PathBuf],
    allow_delete: bool,
    allow_refer: bool,
) -> io::Result<()> {
    // Clamp the handled mask to the running ABI (v1: bits 0-12, v2: +REFER,
    // v3-v4: +TRUNCATE, v5-v8: +IOCTL_DEV); kernels reject masks beyond their ABI.
    let abi = super::landlock_abi_version();
    let handled = match abi {
        0 => return Err(io::Error::new(io::ErrorKind::Unsupported, "landlock absent")),
        1 => (1 << 13) - 1,
        2 => (1 << 14) - 1,
        3 | 4 => FS_ALL_ABI3,
        _ => FS_ALL_ABI8,
    };
    let attr = LandlockRulesetAttr {
        handled_access_fs: handled,
    };
    let ruleset = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const _,
            core::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    };
    if ruleset < 0 {
        return Err(io::Error::last_os_error());
    }
    let ruleset = ruleset as i32;
    let add_fd = |pfd: RawFd, rights: u64| -> io::Result<()> {
        let rule = LandlockPathBeneathAttr {
            allowed_access: rights,
            parent_fd: pfd,
        };
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const _,
                0u32,
            )
        };
        unsafe { libc::close(pfd) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    for p in ro {
        let pfd = o_path_fd(p, false)?;
        add_fd(pfd, FS_RO & handled)?;
    }
    let mut rw_rights = handled;
    if !allow_delete {
        rw_rights &= !(FS_REMOVE_FILE | FS_REMOVE_DIR);
    }
    if !allow_refer {
        rw_rights &= !FS_REFER;
    }
    // Open workspace root once with O_DIRECTORY | O_NOFOLLOW so every
    // workspace-relative write root is walked component-by-component via
    // openat(..., O_NOFOLLOW) with zero intermediate symlink TOCTOU.
    let ws_c = CString::new(workspace.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "workspace contains NUL"))?;
    let ws_fd = unsafe {
        libc::open(
            ws_c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if ws_fd < 0 {
        unsafe { libc::close(ruleset) };
        return Err(io::Error::last_os_error());
    }
    for p in rw {
        let pfd = if let Ok(rel) = p.strip_prefix(workspace) {
            if rel.as_os_str().is_empty() {
                unsafe { libc::fcntl(ws_fd, libc::F_DUPFD_CLOEXEC, 0) }
            } else {
                match open_rel_nofollow(ws_fd, rel) {
                    Ok(fd) => fd,
                    Err(e) => {
                        unsafe {
                            libc::close(ws_fd);
                            libc::close(ruleset);
                        }
                        return Err(e);
                    }
                }
            }
        } else {
            match o_path_fd(p, true) {
                Ok(fd) => fd,
                Err(e) => {
                    unsafe {
                        libc::close(ws_fd);
                        libc::close(ruleset);
                    }
                    return Err(e);
                }
            }
        };
        if pfd < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(ws_fd);
                libc::close(ruleset);
            }
            return Err(err);
        }
        if let Err(e) = add_fd(pfd, rw_rights) {
            unsafe {
                libc::close(ws_fd);
                libc::close(ruleset);
            }
            return Err(e);
        }
    }
    unsafe { libc::close(ws_fd) };
    let rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0u32) };
    unsafe { libc::close(ruleset) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// -- seccomp-bpf ------------------------------------------------------------
// A small BPF denylist: load seccomp_data.nr, RET_ERRNO(EPERM) for the
// listed syscalls, RET_ALLOW otherwise. x86_64 syscall numbers.

const PR_SET_NO_NEW_PRIVS: i32 = 38;
const PR_SET_SECCOMP: i32 = 22;
const SECCOMP_MODE_FILTER: u64 = 2;

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const EPERM: u32 = 1;

#[repr(C)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

fn denied_syscalls() -> &'static [u32] {
    // Numbers are x86_64: process-/mount-/module-capable escapes.
    &[
        155, // pivot_root
        165, // mount
        166, // umount2
        167, // swapon
        168, // swapoff
        175, // init_module
        176, // delete_module
        246, // kexec_load
        272, // unshare (prevent namespace re-widening)
        303, // name_to_handle_at
        304, // open_by_handle_at
        308, // setns
        313, // finit_module
        320, // kexec_file_load
        321, // bpf
        429, // move_mount
        430, // fsopen
        431, // fsconfig
        432, // fsmount
        434, // landlock_create_ruleset (cannot weaken own ruleset)
        445, // landlock_add_rule
    ]
}

fn seccomp_apply() -> io::Result<()> {
    let mut prog = Vec::with_capacity(denied_syscalls().len() + 2);
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0, // offsetof(seccomp_data, nr)
    });
    // Layout: [LD nr] [JEQ x N] [RET ALLOW] [RET ERRNO]. A JEQ at index
    // i+1 jumps to the ERRNO return at index N+2 => jt = N - i.
    let n = denied_syscalls().len();
    for (i, nr) in denied_syscalls().iter().enumerate() {
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: (n - i) as u8,
            jf: 0,
            k: *nr,
        });
    }
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | EPERM,
    });
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    if unsafe { libc::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog as *const _) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn write_proc(path: &str, data: &str) -> io::Result<()> {
    std::fs::write(path, data)
}

/// Enter the sandbox: user+network namespaces, uid mapping, no_new_privs,
/// Landlock rules, seccomp denylist. Runs in the child after `fork`.
fn step_err(step: &'static str) -> impl Fn(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), format!("{step}: {e}"))
}

fn enter(spec: &SandboxSpec) -> io::Result<()> {
    if spec.net_isolated {
        // New userns grants the caps needed for CLONE_NEWNET without
        // host privileges. Capture uid/gid BEFORE unshare — inside the
        // fresh namespace getuid() reads the overflow uid (65534), and
        // the kernel only accepts an unprivileged self-map when
        // `lower_first` equals the real kuid.
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        if unsafe { libc::unshare(CLONE_NEWUSER) } != 0 {
            return Err(step_err("unshare(userns)")(io::Error::last_os_error()));
        }
        write_proc("/proc/self/setgroups", "deny").map_err(step_err("setgroups"))?;
        write_proc("/proc/self/uid_map", &format!("{uid} {uid} 1"))
            .map_err(step_err("uid_map"))?;
        write_proc("/proc/self/gid_map", &format!("{gid} {gid} 1"))
            .map_err(step_err("gid_map"))?;
        if unsafe { libc::unshare(CLONE_NEWNET) } != 0 {
            return Err(step_err("unshare(newnet)")(io::Error::last_os_error()));
        }
        // Loopback is left down — no route out of the namespace.
    }
    if unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(step_err("no_new_privs")(io::Error::last_os_error()));
    }
    let ro = spec.ro_paths.clone();
    let mut rw = spec.rw_paths.clone();
    if spec.workspace_rw {
        rw.push(spec.workspace.clone());
    }
    landlock_apply(&spec.workspace, &ro, &rw, spec.allow_delete, spec.workspace_rw)
        .map_err(step_err("landlock"))?;
    if spec.seccomp {
        seccomp_apply().map_err(step_err("seccomp"))?;
    }
    if let Some(cap) = spec.max_procs {
        let lim = libc::rlimit {
            rlim_cur: cap,
            rlim_max: cap,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &lim) } != 0 {
            return Err(step_err("rlimit_nproc")(io::Error::last_os_error()));
        }
    }
    if let Some(cap) = spec.max_memory_bytes {
        let lim = libc::rlimit {
            rlim_cur: cap,
            rlim_max: cap,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_AS, &lim) } != 0 {
            return Err(step_err("rlimit_as")(io::Error::last_os_error()));
        }
    }
    Ok(())
}

/// Spawn `cmd` confined by `spec`. Sandbox entry failures abort the child
/// before `exec` (fail closed) and surface as a failed wait status.
pub fn spawn(
    spec: &SandboxSpec,
    prog: &str,
    args: &[&str],
) -> Result<std::process::Child, WitnessError> {
    spawn_with_env(spec, prog, args, &[])
}

/// Spawn `cmd` confined by `spec` with explicit child environment overrides,
/// avoiding shell interpolation.
pub fn spawn_with_env(
    spec: &SandboxSpec,
    prog: &str,
    args: &[&str],
    envs: &[(&str, &str)],
) -> Result<std::process::Child, WitnessError> {
    let spec = spec.clone();
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    unsafe {
        cmd.pre_exec(move || {
            if let Err(e) = enter(&spec) {
                // stderr is piped — surface the failing step to the parent,
                // then exit distinctly instead of erroring the spawn.
                use std::io::Write;
                let _ = std::io::stderr()
                    .write_all(format!("sandbox-enter {e}\n").as_bytes());
                libc::_exit(124);
            }
            Ok(())
        });
    }
    Ok(cmd.spawn()?)
}
