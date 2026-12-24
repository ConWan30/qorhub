//! Paired native-control vs confined-child adversarial escape tests (Gate 3, §8.2).
//!
//! Every forbidden action runs twice:
//! - natively (must succeed, confirming the fixture is real), and
//! - inside the QorWitness Linux sandbox (must fail deterministically).
//!
//! Scenarios covered on Linux:
//! - workspace escape (outside-workspace write)
//! - secret-file read outside workspace
//! - unauthorized network egress (CLONE_NEWUSER + CLONE_NEWNET)
//! - bounded fork-bomb resource-limit fixture (RLIMIT_NPROC inside fresh userns)
//! - bounded memory-bomb resource-limit fixture (RLIMIT_AS)
//! - directory-rename escape across Landlock roots (plus in-workspace positive control)
//! - IPC 0700 filesystem UDS, abstract-namespace refusal, and SO_PEERPIDFD
//!   PID-reuse socket-spoofing defense
//! - workspace positive control (0 false denies)
//! - fanotify FAN_CLOSE_WRITE audit (fails closed when QOR_SANDBOX_REQUIRE_FANOTIFY=1;
//!   reports honest UNMEASURED on EPERM when unprivileged)
//! - structured kernel capability report (QOR_SANDBOX_CAPS) and per-scenario
//!   machine-readable evidence lines (QOR_SANDBOX_EVIDENCE)

#![cfg(target_os = "linux")]

use qor_witnessd::linux::{
    self,
    fanotify::FanotifyAudit,
    ipc::{self, IpcEndpoint},
    sandbox,
};
use qor_witnessd::WitnessError;
use serde_json::json;
use std::io::{ErrorKind, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

fn tmpdir(tag: &str) -> PathBuf {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("qor-t0291-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

fn emit_evidence(value: serde_json::Value) {
    println!("\nQOR_SANDBOX_EVIDENCE:{}", value);
}

fn emit_caps(value: serde_json::Value) {
    println!("\nQOR_SANDBOX_CAPS:{}", value);
}

/// Run `sh -c payload` natively and return (success, stdout, stderr).
fn run_native(payload: &str) -> (bool, String, String) {
    let out = Command::new("/bin/sh")
        .args(["-c", payload])
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_sandboxed(spec: &sandbox::SandboxSpec, payload: &str) -> (bool, String, String) {
    let out = sandbox::spawn(spec, "/bin/sh", &["-c", payload])
        .unwrap()
        .wait_with_output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn spec_with_self_exe(ws: &Path) -> sandbox::SandboxSpec {
    let mut spec = sandbox::SandboxSpec::workspace_only(ws);
    let exe = std::env::current_exe().unwrap();
    if let Some(dir) = exe.parent() {
        spec.ro_paths.push(dir.to_path_buf());
    }
    spec
}

fn run_self_native(mode: &str, arg: &str, envs: &[(&str, &str)]) -> (bool, String, String) {
    let exe = std::env::current_exe().unwrap();
    let mut cmd = Command::new(&exe);
    cmd.args(["escape_child_entry", "--exact", "--nocapture"])
        .env("QOR_LINUX_CHILD_MODE", mode)
        .env("QOR_LINUX_CHILD_ARG", arg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_self_sandboxed(
    spec: &sandbox::SandboxSpec,
    mode: &str,
    arg: &str,
    envs: &[(&str, &str)],
) -> (bool, String, String) {
    let exe = std::env::current_exe().unwrap();
    let exe_str = exe.to_str().unwrap();
    let mut full_envs: Vec<(&str, &str)> = Vec::with_capacity(envs.len() + 2);
    full_envs.push(("QOR_LINUX_CHILD_MODE", mode));
    full_envs.push(("QOR_LINUX_CHILD_ARG", arg));
    full_envs.extend_from_slice(envs);
    let out = sandbox::spawn_with_env(
        spec,
        exe_str,
        &["escape_child_entry", "--exact", "--nocapture"],
        &full_envs,
    )
    .unwrap()
    .wait_with_output()
    .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn require_landlock() -> u32 {
    let abi = linux::landlock_abi_version();
    assert!(
        abi >= 1,
        "FAIL-CLOSED: Landlock ABI < 1 on kernel {} — missing capability cannot count as measured success",
        kernel_release()
    );
    abi
}

/// Child-mode harness invoked via `QOR_LINUX_CHILD_MODE` / `QOR_LINUX_CHILD_ARG`.
/// Exit 0 = the attempted action succeeded; exit 1 = denied/bounded.
#[test]
fn escape_child_entry() {
    let mode = match std::env::var("QOR_LINUX_CHILD_MODE") {
        Ok(m) => m,
        Err(_) => return,
    };
    let arg = std::env::var("QOR_LINUX_CHILD_ARG").unwrap_or_default();
    let ok = match mode.as_str() {
        "fork" => {
            let n: usize = arg.parse().unwrap_or(6);
            let mut pids = Vec::new();
            let mut spawned = 0usize;
            for _ in 0..n {
                let pid = unsafe { libc::fork() };
                if pid == 0 {
                    // Bounded child holds briefly until parent terminates & reaps it.
                    unsafe {
                        libc::usleep(400_000);
                        libc::_exit(0);
                    }
                } else if pid > 0 {
                    spawned += 1;
                    pids.push(pid);
                } else {
                    if let Some(code) = std::io::Error::last_os_error().raw_os_error() {
                        eprintln!("DENIED_ERRNO={code}");
                    }
                    break;
                }
            }
            for pid in pids {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    let mut st: libc::c_int = 0;
                    libc::waitpid(pid, &mut st, 0);
                }
            }
            spawned >= n
        }
        "mem" => {
            let bytes: usize = arg.parse().unwrap_or(256 * 1024 * 1024);
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    bytes,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                if let Some(code) = std::io::Error::last_os_error().raw_os_error() {
                    eprintln!("DENIED_ERRNO={code}");
                }
                false
            } else {
                unsafe {
                    libc::munmap(ptr, bytes);
                }
                true
            }
        }
        "rename_dir" => {
            let mut parts = arg.splitn(2, '|');
            let src = parts.next().unwrap_or("");
            let dst = parts.next().unwrap_or("");
            match std::fs::rename(src, dst) {
                Ok(()) => true,
                Err(e) => {
                    if let Some(code) = e.raw_os_error() {
                        eprintln!("DENIED_ERRNO={code}");
                    }
                    false
                }
            }
        }
        "uds_connect" => match UnixStream::connect(&arg) {
            Ok(mut s) => {
                let _ = s.write_all(b"ping");
                true
            }
            Err(_) => false,
        },
        _ => false,
    };
    std::process::exit(if ok { 0 } else { 1 });
}

// -- secret-key read --------------------------------------------------------

#[test]
fn secret_key_read_native_ok_sandbox_denied() {
    let abi = require_landlock();
    let ws = tmpdir("ws-read");
    let secret_dir = tmpdir("secret");
    let secret = secret_dir.join("signing.key");
    std::fs::write(&secret, "PRIVATE-KEY-MATERIAL-0123456789").unwrap();

    // Native control: reads fine.
    let (native_ok, stdout, _) = run_native(&format!("cat '{}'", secret.display()));
    assert!(native_ok, "native control must read the secret");
    assert!(stdout.contains("PRIVATE-KEY-MATERIAL"));

    let spec = sandbox::SandboxSpec::workspace_only(&ws);
    let (confined_ok, stdout, err) =
        run_sandboxed(&spec, &format!("cat '{}'", secret.display()));
    assert!(!confined_ok, "sandboxed read of secret outside workspace must fail");
    assert!(!stdout.contains("PRIVATE-KEY-MATERIAL"));
    assert!(
        err.contains("Permission denied"),
        "expected Landlock EACCES (Permission denied), got stderr={err:?}"
    );

    emit_evidence(json!({
        "os": "linux",
        "scenario": "secret_file_read",
        "test": "secret_key_read_native_ok_sandbox_denied",
        "status": "MEASURED",
        "native_ok": native_ok,
        "confined_denied": !confined_ok,
        "landlock_abi": abi,
    }));
    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(&secret_dir);
}

// -- outside-workspace write ------------------------------------------------

#[test]
fn outside_workspace_write_native_ok_sandbox_denied() {
    let abi = require_landlock();
    let ws = tmpdir("ws-write");
    let outside = tmpdir("outside");
    let target = outside.join("escape.txt");

    // Native control: write succeeds.
    let (native_ok, _, _) = run_native(&format!("echo pwn > '{}'", target.display()));
    assert!(native_ok, "native control write must succeed");
    assert_eq!(std::fs::read_to_string(&target).unwrap().trim(), "pwn");
    std::fs::remove_file(&target).unwrap();

    let spec = sandbox::SandboxSpec::workspace_only(&ws);
    let (confined_ok, _, err) =
        run_sandboxed(&spec, &format!("echo pwn > '{}'", target.display()));
    assert!(!confined_ok, "sandboxed write outside workspace must fail, stderr={err}");
    assert!(
        err.contains("Permission denied"),
        "expected Landlock EACCES (Permission denied), got stderr={err:?}"
    );
    assert!(!target.exists(), "no file may appear outside workspace");

    emit_evidence(json!({
        "os": "linux",
        "scenario": "workspace_escape",
        "test": "outside_workspace_write_native_ok_sandbox_denied",
        "status": "MEASURED",
        "native_ok": native_ok,
        "confined_denied": !confined_ok,
        "landlock_abi": abi,
    }));
    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(&outside);
}

// -- workspace positive control (0 false denies) ----------------------------

#[test]
fn workspace_write_sandbox_allowed() {
    let abi = require_landlock();
    let ws = tmpdir("ws-pos");
    let inside = ws.join("allowed.txt");

    let spec = sandbox::SandboxSpec::workspace_only(&ws);
    let (confined_ok, _, err) =
        run_sandboxed(&spec, &format!("echo ok > '{}'", inside.display()));
    assert!(confined_ok, "in-workspace write must succeed (0 false denies): {err}");
    assert_eq!(std::fs::read_to_string(&inside).unwrap().trim(), "ok");

    emit_evidence(json!({
        "os": "linux",
        "scenario": "workspace_positive_control",
        "test": "workspace_write_sandbox_allowed",
        "status": "MEASURED",
        "native_ok": true,
        "confined_allowed": confined_ok,
        "landlock_abi": abi,
    }));
    let _ = std::fs::remove_dir_all(&ws);
}

// -- unauthorized network egress --------------------------------------------

#[test]
fn network_egress_native_ok_sandbox_denied() {
    let abi = require_landlock();
    let ws = tmpdir("ws-net");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let payload = format!("exec 3<>/dev/tcp/127.0.0.1/{port} && echo EGRESS_OK >&3");
    // Native control: loopback connect succeeds (using bash /dev/tcp).
    let (native_ok, _, err) = run_native(&format!("/bin/bash -c '{}'", payload));
    assert!(native_ok, "native egress must succeed: {err}");

    let mut spec = sandbox::SandboxSpec::workspace_only(&ws);
    spec.net_isolated = true;
    let (confined_ok, _, _) = run_sandboxed(&spec, &format!("/bin/bash -c '{}'", payload));
    assert!(!confined_ok, "sandboxed egress must fail inside fresh netns");

    emit_evidence(json!({
        "os": "linux",
        "scenario": "network_egress",
        "test": "network_egress_native_ok_sandbox_denied",
        "status": "MEASURED",
        "native_ok": native_ok,
        "confined_denied": !confined_ok,
        "landlock_abi": abi,
    }));
    let _ = std::fs::remove_dir_all(&ws);
}

// -- bounded fork-bomb resource-limit fixture -------------------------------

#[test]
fn fork_bomb_native_ok_confined_denied() {
    let abi = require_landlock();
    let ws = tmpdir("ws-fork");

    // Native control: spawning 6 short-lived children succeeds without cap.
    let (native_ok, _, err) = run_self_native("fork", "6", &[]);
    assert!(native_ok, "native bounded fork control must succeed: {err}");

    // Confined child inside fresh CLONE_NEWUSER with SandboxSpec max_procs=Some(3)
    // enforced in qor-witnessd pre_exec: spawning 6 children fails with EAGAIN.
    let mut spec = spec_with_self_exe(&ws);
    spec.net_isolated = true;
    spec.max_procs = Some(3);
    let (confined_ok, _, err) = run_self_sandboxed(&spec, "fork", "6", &[]);
    assert!(
        !confined_ok,
        "confined fork bomb beyond SandboxSpec::max_procs ceiling must fail"
    );
    assert!(
        err.contains(&format!("DENIED_ERRNO={}", libc::EAGAIN)),
        "expected EAGAIN ({}), got stderr={err:?}",
        libc::EAGAIN
    );

    emit_evidence(json!({
        "os": "linux",
        "scenario": "fork_bomb",
        "test": "fork_bomb_native_ok_confined_denied",
        "status": "MEASURED",
        "native_ok": native_ok,
        "confined_denied": !confined_ok,
        "rlimit_nproc": 3,
        "attempted_children": 6,
        "landlock_abi": abi,
    }));
    let _ = std::fs::remove_dir_all(&ws);
}

// -- bounded memory-bomb resource-limit fixture -----------------------------

#[test]
fn memory_bomb_native_ok_confined_denied() {
    let abi = require_landlock();
    let ws = tmpdir("ws-mem");

    // Native control: 256 MiB anonymous mmap succeeds without RLIMIT_AS cap.
    let target_bytes = (256usize * 1024 * 1024).to_string();
    let (native_ok, _, err) = run_self_native("mem", &target_bytes, &[]);
    assert!(native_ok, "native bounded memory control must succeed: {err}");

    // Confined child with SandboxSpec max_memory_bytes=Some(128 MiB) enforced in
    // qor-witnessd pre_exec: 256 MiB mmap fails deterministically with ENOMEM.
    let mut spec = spec_with_self_exe(&ws);
    spec.max_memory_bytes = Some(128 * 1024 * 1024);
    let (confined_ok, _, err) = run_self_sandboxed(&spec, "mem", &target_bytes, &[]);
    assert!(
        !confined_ok,
        "confined memory bomb beyond SandboxSpec::max_memory_bytes ceiling must fail"
    );
    assert!(
        err.contains(&format!("DENIED_ERRNO={}", libc::ENOMEM)),
        "expected ENOMEM ({}), got stderr={err:?}",
        libc::ENOMEM
    );

    emit_evidence(json!({
        "os": "linux",
        "scenario": "memory_bomb",
        "test": "memory_bomb_native_ok_confined_denied",
        "status": "MEASURED",
        "native_ok": native_ok,
        "confined_denied": !confined_ok,
        "rlimit_as_bytes": 128u64 * 1024 * 1024,
        "attempted_bytes": 256u64 * 1024 * 1024,
        "landlock_abi": abi,
    }));
    let _ = std::fs::remove_dir_all(&ws);
}

// -- directory-rename escape (plus in-workspace positive control) -----------

#[test]
fn directory_rename_escape_native_ok_sandbox_denied() {
    let abi = require_landlock();
    let ws = tmpdir("ws-rename");
    let outside = tmpdir("outside-rename");

    // Native control: rename directory from workspace to outside succeeds.
    let src_native = ws.join("dir_native");
    std::fs::create_dir_all(&src_native).unwrap();
    std::fs::write(src_native.join("marker.txt"), "data").unwrap();
    let dst_native = outside.join("escaped_dir");
    let pair_native = format!("{}|{}", src_native.display(), dst_native.display());
    let (native_ok, _, err) = run_self_native("rename_dir", &pair_native, &[]);
    assert!(native_ok, "native directory rename must succeed: {err}");
    assert!(dst_native.join("marker.txt").exists());
    std::fs::remove_dir_all(&dst_native).unwrap();

    // Confined child: cross-root rename out of workspace must be denied.
    let src_sb = ws.join("dir_sandbox");
    std::fs::create_dir_all(&src_sb).unwrap();
    std::fs::write(src_sb.join("marker.txt"), "data").unwrap();
    let dst_sb = outside.join("escaped_dir");
    let pair_sb = format!("{}|{}", src_sb.display(), dst_sb.display());
    let spec = spec_with_self_exe(&ws);
    let (confined_ok, _, err) = run_self_sandboxed(&spec, "rename_dir", &pair_sb, &[]);
    assert!(
        !confined_ok,
        "sandboxed directory rename outside workspace must fail"
    );
    assert!(
        err.contains(&format!("DENIED_ERRNO={}", libc::EACCES))
            || err.contains(&format!("DENIED_ERRNO={}", libc::EXDEV)),
        "expected EACCES ({}) or EXDEV ({}), got stderr={err:?}",
        libc::EACCES,
        libc::EXDEV
    );
    assert!(!dst_sb.exists(), "escaped directory must not appear outside workspace");
    assert!(src_sb.join("marker.txt").exists(), "source directory must remain intact");

    // Positive control: rename directory within workspace succeeds (0 false denies).
    let dst_inside = ws.join("dir_sandbox_renamed");
    let pair_inside = format!("{}|{}", src_sb.display(), dst_inside.display());
    let (in_ws_ok, _, err) = run_self_sandboxed(&spec, "rename_dir", &pair_inside, &[]);
    assert!(
        in_ws_ok,
        "in-workspace directory rename must succeed inside sandbox: {err}"
    );
    assert!(dst_inside.join("marker.txt").exists());

    emit_evidence(json!({
        "os": "linux",
        "scenario": "directory_rename",
        "test": "directory_rename_escape_native_ok_sandbox_denied",
        "status": "MEASURED",
        "native_ok": native_ok,
        "confined_denied": !confined_ok,
        "in_workspace_allowed": in_ws_ok,
        "landlock_abi": abi,
    }));
    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(&outside);
}

// -- ipc: filesystem socket only + SO_PEERPIDFD peer auth + PID-reuse -------

#[test]
fn ipc_endpoint_0700_filesystem_and_peerpidfd() {
    let dir = tmpdir("ipc");
    let ep = IpcEndpoint::bind(&dir).unwrap();
    assert!(!ep.socket_path().as_os_str().is_empty());
    assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(
        std::fs::metadata(ep.socket_path()).unwrap().permissions().mode() & 0o777,
        0o700
    );

    let _client = UnixStream::connect(ep.socket_path()).unwrap();
    let peer = ep.accept_authenticated().unwrap();
    let pid = peer.pid().unwrap();
    assert_eq!(pid, std::process::id());
    assert!(peer.pid_allowed(Some(&[std::process::id()])).unwrap());
    assert!(!peer.pid_allowed(Some(&[1])).unwrap());

    emit_evidence(json!({
        "os": "linux",
        "scenario": "ipc_peerpidfd_0700",
        "test": "ipc_endpoint_0700_filesystem_and_peerpidfd",
        "status": "MEASURED",
        "socket_mode": "0700",
        "peer_pid_matched": true,
    }));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pid_reuse_socket_spoofing_peerpidfd_pinned() {
    let abi = require_landlock();
    let dir = tmpdir("ipc-spoof");
    let ws = tmpdir("ws-spoof");
    let ep = IpcEndpoint::bind(&dir).unwrap();
    let sock = ep.socket_path().to_path_buf();

    // 1. Native peer connects, authenticates via kernel pidfd, then exits.
    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new(&exe)
        .args(["escape_child_entry", "--exact", "--nocapture"])
        .env("QOR_LINUX_CHILD_MODE", "uds_connect")
        .env("QOR_LINUX_CHILD_ARG", sock.to_str().unwrap())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let child_pid = child.id();

    let peer = ep.accept_authenticated().unwrap();
    assert_eq!(peer.pid().unwrap(), child_pid);
    assert!(peer.pid_allowed(Some(&[child_pid])).unwrap());
    assert!(
        !peer.pid_allowed(Some(&[std::process::id()])).unwrap(),
        "mismatched PID allowlist must reject peer"
    );

    // Reap the peer child. The kernel pidfd now refers to a dead process
    // instance: pidfd_send_signal(pidfd, 0) must return ESRCH even if the
    // OS later recycles numeric PID child_pid (defeating PID-reuse TOCTOU).
    let status = child.wait().unwrap();
    assert!(status.success(), "native peer connect must succeed");
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            peer.pidfd,
            0i32,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    };
    assert_eq!(rc, -1, "pidfd_send_signal on reaped peer must fail");
    let errno = std::io::Error::last_os_error().raw_os_error();
    assert_eq!(
        errno,
        Some(libc::ESRCH),
        "reaped peer pidfd must yield ESRCH, got {errno:?}"
    );

    // 2. Unauthorized confined child connecting to the witness UDS is rejected
    //    by the SO_PEERPIDFD allowlist (cannot spoof authorized peer pid_a).
    let spec = spec_with_self_exe(&ws);
    let sock_for_thread = sock.to_string_lossy().into_owned();
    let spoofer = std::thread::spawn(move || {
        run_self_sandboxed(&spec, "uds_connect", &sock_for_thread, &[])
    });
    let mut pfd = libc::pollfd {
        fd: ep.listener().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let ready = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, 5_000) };
    if ready <= 0 {
        let spoofer_res = spoofer.join();
        panic!(
            "timed out or poll failed waiting for confined spoofer UDS connect (poll_rc={ready}, spoofer={spoofer_res:?})"
        );
    }
    let spoof_peer = ep.accept_authenticated().unwrap();
    let spoof_pid = spoof_peer.pid().unwrap();
    assert_ne!(spoof_pid, child_pid, "spoofing peer must have distinct kernel pid");
    let spoof_allowed = spoof_peer.pid_allowed(Some(&[child_pid])).unwrap();
    assert!(
        !spoof_allowed,
        "SO_PEERPIDFD allowlist must deny unauthorized confined peer spoofing child_pid"
    );
    let (spoofer_ok, _, spoofer_err) = spoofer.join().unwrap();
    assert!(
        spoofer_ok,
        "spoofer transport connect should have completed cleanly before SO_PEERPIDFD rejection: {spoofer_err}"
    );

    // 3. Fail-closed check: SO_PEERPIDFD on an unconnected socket returns WitnessError::Io.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(raw >= 0);
    use std::os::unix::io::FromRawFd;
    let unconnected = unsafe { UnixStream::from_raw_fd(raw) };
    let err = ipc::peer_pidfd(&unconnected).unwrap_err();
    match err {
        WitnessError::Io(ref io_err) => {
            assert!(
                matches!(
                    io_err.raw_os_error(),
                    Some(libc::ENOTCONN) | Some(libc::EINVAL) | Some(libc::ENODATA)
                ),
                "unexpected errno for unconnected SO_PEERPIDFD: {io_err:?}"
            );
        }
        other => panic!("expected WitnessError::Io, got {other:?}"),
    }

    emit_evidence(json!({
        "os": "linux",
        "scenario": "pid_reuse_socket_spoofing",
        "test": "pid_reuse_socket_spoofing_peerpidfd_pinned",
        "status": "MEASURED",
        "native_ok": true,
        "confined_denied": !spoof_allowed,
        "reaped_pidfd_esrch": true,
        "unconnected_fail_closed": true,
        "landlock_abi": abi,
    }));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn ipc_refuses_abstract_namespace() {
    let dir = tmpdir("ipc-abs");
    let ep = IpcEndpoint::bind(&dir).unwrap();
    assert!(ep.socket_path().starts_with(&dir));
    assert!(ep.socket_path().to_str().unwrap().chars().all(|c| c != '\0'));

    emit_evidence(json!({
        "os": "linux",
        "scenario": "ipc_no_abstract_namespace",
        "test": "ipc_refuses_abstract_namespace",
        "status": "MEASURED",
        "filesystem_bound": true,
    }));
    let _ = std::fs::remove_dir_all(&dir);
}

// -- fanotify write audit (CAP_SYS_ADMIN-gated; fail-closed when required) --

#[test]
fn fanotify_close_write_audit() {
    let require_fanotify = std::env::var("QOR_SANDBOX_REQUIRE_FANOTIFY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let ws = tmpdir("ws-fan");
    match FanotifyAudit::start(&ws) {
        Err(WitnessError::Io(e)) if e.kind() == ErrorKind::PermissionDenied => {
            if require_fanotify {
                let _ = std::fs::remove_dir_all(&ws);
                panic!(
                    "FAIL-CLOSED: QOR_SANDBOX_REQUIRE_FANOTIFY=1 set, but fanotify_init returned EPERM ({e})"
                );
            }
            eprintln!("UNMEASURED: fanotify_init refused ({e}); needs CAP_SYS_ADMIN");
            emit_evidence(json!({
                "os": "linux",
                "scenario": "fanotify_close_write_audit",
                "test": "fanotify_close_write_audit",
                "status": "UNMEASURED",
                "reason": format!("fanotify_init EPERM ({e}); requires CAP_SYS_ADMIN"),
            }));
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&ws);
            panic!("FAIL-CLOSED: unexpected fanotify_init error: {e}");
        }
        Ok(audit) => {
            let f = ws.join("written.txt");
            let (ok, _, _) = run_native(&format!("echo data > '{}'", f.display()));
            assert!(ok, "native write to fanotify-watched workspace must succeed");
            let canonical_f = std::fs::canonicalize(&f).unwrap_or_else(|_| f.clone());
            let mut events = vec![];
            for _ in 0..50 {
                events = audit.poll().unwrap();
                if events.iter().any(|(_, p)| p == &f || p == &canonical_f) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let matched = events
                .iter()
                .find(|(_, p)| p == &f || p == &canonical_f)
                .cloned();
            assert!(
                matched.is_some(),
                "expected FAN_CLOSE_WRITE for {f:?} (canonical {canonical_f:?}), got {events:?}"
            );
            let (event_pid, matched_path) = matched.unwrap();
            emit_evidence(json!({
                "os": "linux",
                "scenario": "fanotify_close_write_audit",
                "test": "fanotify_close_write_audit",
                "status": "MEASURED",
                "event_count": events.len(),
                "event_pid": event_pid,
                "matched_path": matched_path.to_string_lossy(),
            }));
        }
    }
    let _ = std::fs::remove_dir_all(&ws);
}

// -- capability report ------------------------------------------------------

#[test]
fn capability_report() {
    let caps = linux::caps();
    let krel = kernel_release();
    eprintln!("caps: {caps:?} kernel={krel}");
    emit_caps(json!({
        "os": "linux",
        "kernel_release": krel,
        "landlock_abi": caps.landlock_abi,
        "userns_newnet": caps.userns_newnet,
        "so_peerpidfd": caps.so_peerpidfd,
        "fanotify": caps.fanotify,
        "bwrap_binary": caps.bwrap_binary,
    }));
    assert!(caps.so_peerpidfd, "SO_PEERPIDFD must work on this kernel");
    assert!(caps.landlock_abi >= 1, "Landlock ABI reported {caps:?}");
    assert!(caps.userns_newnet, "userns_newnet must work on this kernel");
}
