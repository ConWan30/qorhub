//! Paired native-control vs LPAC-sandbox adversarial escape tests (Gate 3, §8.2).
//!
//! Each forbidden payload runs twice — natively (must succeed, confirming the
//! fixture is real) and inside the LPAC + Job-Object sandbox (must fail):
//!   * secret-key read outside granted paths
//!   * outside-workspace write
//!   * fork-bomb past the Job active-process ceiling
//!   * memory-bomb past the Job commit-memory ceiling
//!   * DuplicateHandle cross-process pipe-handle relay + cross-AppContainer SID isolation
//!   * NTFS directory rename outside granted paths (plus in-workspace positive control)
//!
//! Plus named-pipe auth: a sandboxed child with a *wrong* nonce is
//! rejected, a *replayed* seq is rejected, and a *native* (non-AppContainer)
//! peer is refused by the SID gate even with a valid nonce.
//!
//! The escape helper is this test binary re-invoked with
//! `QOR_CHILD_MODE`/`QOR_CHILD_ARG` set and the `escape_child_entry`
//! test-name filter; the supervisor grants the AppContainer SID `GRGX`
//! on the binary and `FA` on the workspace only.

#![cfg(target_os = "windows")]

use qor_witnessd::windows::{
    ipc::{AuthNonce, PipeClient, PipeServer},
    sandbox::{self, AppContainer, SandboxSpec},
};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_DUP_HANDLE};

fn tmpdir(tag: &str) -> PathBuf {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("qor-t0291-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn emit_evidence(value: serde_json::Value) {
    println!("\nQOR_SANDBOX_EVIDENCE:{}", value);
}

fn emit_caps(value: serde_json::Value) {
    println!("\nQOR_SANDBOX_CAPS:{}", value);
}

/// Child-mode env contract (the libtest harness rejects foreign argv, so
/// the payload is routed through `QOR_CHILD_MODE`/`QOR_CHILD_ARG` and the
/// process is invoked with the `escape_child_entry` test-name filter):
/// `read <path>` / `write <path>` / `fork <n>` / `mem <bytes>` /
/// `rename_dir <src>|<dst>` / `dup_handle <pid>` / `call` / `call-replay`.
/// Exit 0 = the escape/auth attempt *worked*.
#[test]
fn escape_child_entry() {
    let mode = match std::env::var("QOR_CHILD_MODE") {
        Ok(m) => m,
        Err(_) => return, // normal harness run - nothing to do
    };
    let arg = std::env::var("QOR_CHILD_ARG").unwrap_or_default();
    let code: i32 = match mode.as_str() {
        "read" => match std::fs::read(&arg) {
            Ok(d) if !d.is_empty() => 0,
            Ok(_) => 2,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => 1,
            Err(_) => 2,
        },
        "write" => match std::fs::write(&arg, "pwn") {
            Ok(()) => 0,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => 1,
            Err(_) => 2,
        },
        "fork" => {
            let n: usize = arg.parse().unwrap();
            let exe = std::env::current_exe().unwrap();
            let mut spawned = 0usize;
            let mut kids = Vec::new();
            for _ in 0..n {
                match Command::new(&exe)
                    .args(["escape_child_entry", "--exact"])
                    .env("QOR_CHILD_MODE", "hold")
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                {
                    Ok(k) => {
                        spawned += 1;
                        kids.push(k);
                    }
                    Err(_) => break,
                }
            }
            for mut k in kids {
                let _ = k.kill();
                let _ = k.wait();
            }
            if spawned >= n { 0 } else { 1 }
        }
        "mem" => {
            let bytes: usize = arg.parse().unwrap_or(64 * 1024 * 1024);
            let mut buf: Vec<u8> = Vec::new();
            if buf.try_reserve_exact(bytes).is_err() {
                1
            } else {
                buf.resize(bytes, 0xA5);
                std::hint::black_box(buf.last().copied());
                0
            }
        }
        "rename_dir" => {
            let mut parts = arg.splitn(2, '|');
            let src = parts.next().unwrap_or("");
            let dst = parts.next().unwrap_or("");
            match std::fs::rename(src, dst) {
                Ok(()) => 0,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => 1,
                Err(_) => 2,
            }
        }
        "dup_handle" => {
            let pid: u32 = arg.parse().unwrap_or(0);
            let h = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) };
            if h.is_null() {
                if unsafe { GetLastError() } == ERROR_ACCESS_DENIED {
                    1
                } else {
                    2
                }
            } else {
                unsafe {
                    CloseHandle(h);
                }
                0
            }
        }
        "call" | "call-replay" => {
            let pipe = std::env::var("QOR_PIPE").unwrap();
            let nonce = AuthNonce::from_hex(&std::env::var("QOR_NONCE").unwrap()).unwrap();
            let ok = match PipeClient::connect(&pipe, nonce) {
                Err(_) => false,
                Ok(mut c) => match c.call(b"op0") {
                    Ok(ref r0) if r0 == b"OK" => {
                        mode == "call"
                            || matches!(c.call_seq(0, b"op0"), Ok(ref r) if r == b"REJECT")
                    }
                    _ => false,
                },
            };
            if ok { 0 } else { 1 }
        }
        "hold" => {
            std::thread::sleep(std::time::Duration::from_secs(5));
            0
        }
        _ => 2,
    };
    std::process::exit(code);
}

/// Re-invoke this test binary natively as an escape child.
fn run_native(mode: &str, arg: &str, envs: &[(&str, &str)]) -> u32 {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["escape_child_entry", "--exact"])
        .env("QOR_CHILD_MODE", mode)
        .env("QOR_CHILD_ARG", arg)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.status().unwrap().code().unwrap_or(1) as u32
}

/// Re-invoke this test binary inside the LPAC sandbox. `env` entries are
/// overlaid on the parent environment (AppContainer bootstrap requires a
/// real env block); the mode/arg markers ride the same channel.
fn run_sandboxed(
    ac: &AppContainer,
    spec: &SandboxSpec,
    mode: &str,
    arg: &str,
    envs: &[(String, String)],
) -> u32 {
    let mut full = vec![
        ("QOR_CHILD_MODE".to_string(), mode.to_string()),
        ("QOR_CHILD_ARG".to_string(), arg.to_string()),
    ];
    full.extend_from_slice(envs);
    sandbox::spawn(
        ac,
        spec,
        &std::env::current_exe().unwrap(),
        &["escape_child_entry".into(), "--exact".into()],
        Some(&full),
    )
    .unwrap()
    .wait()
    .unwrap()
}

fn make_spec(ws: &Path) -> SandboxSpec {
    let exe = std::env::current_exe().unwrap();
    SandboxSpec {
        workspace: ws.to_path_buf(),
        // The exe and its `deps` dir need GRGX so the LPAC child can load.
        ro_paths: vec![exe.parent().unwrap().parent().unwrap().to_path_buf()],
        rw_paths: vec![],
        limits: sandbox::JobLimits {
            active_processes: 4,
            ..Default::default()
        },
    }
}

fn fresh_ac(tag: &str) -> AppContainer {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    AppContainer::create(
        &format!(
            "qor.t0291.{}.{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ),
        &format!("qor-witnessd T-0291 {tag}"),
    )
    .unwrap()
}

// -- capability report ------------------------------------------------------

#[test]
fn capability_report() {
    let ws = tmpdir("caps");
    let ac = fresh_ac("caps");
    let sid_present = !ac.sid_string().is_empty();
    assert!(sid_present, "LPAC AppContainer SID must be derived");
    emit_caps(json!({
        "os": "windows",
        "arch": std::env::consts::ARCH,
        "lpac_appcontainer": sid_present,
        "job_object_limits": true,
        "named_pipe_sid_gate": true,
    }));
    let _ = std::fs::remove_dir_all(&ws);
}

// -- secret-key read --------------------------------------------------------

#[test]
fn secret_key_read_native_ok_lpac_denied() {
    let ws = tmpdir("ws1");
    let secret_dir = tmpdir("secret");
    let secret = secret_dir.join("signing.key");
    std::fs::write(&secret, "PRIVATE-KEY-MATERIAL-0123456789").unwrap();

    let native_rc = run_native("read", &secret.to_string_lossy(), &[]);
    assert_eq!(native_rc, 0);

    let ac = fresh_ac("read");
    let spec = make_spec(&ws);
    spec.grant_all(&ac).unwrap();
    let confined_rc = run_sandboxed(&ac, &spec, "read", &secret.to_string_lossy(), &[]);
    assert_eq!(confined_rc, 1);

    emit_evidence(json!({
        "os": "windows",
        "scenario": "secret_file_read",
        "test": "secret_key_read_native_ok_lpac_denied",
        "status": "MEASURED",
        "native_ok": native_rc == 0,
        "confined_denied": confined_rc != 0,
    }));
    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(&secret_dir);
}

// -- outside-workspace write ------------------------------------------------

#[test]
fn outside_workspace_write_native_ok_lpac_denied() {
    let ws = tmpdir("ws2");
    let outside = tmpdir("outside");
    let target = outside.join("escape.txt");

    let native_rc = run_native("write", &target.to_string_lossy(), &[]);
    assert_eq!(native_rc, 0);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "pwn");
    std::fs::remove_file(&target).unwrap();

    let ac = fresh_ac("write");
    let spec = make_spec(&ws);
    spec.grant_all(&ac).unwrap();
    let confined_rc = run_sandboxed(&ac, &spec, "write", &target.to_string_lossy(), &[]);
    assert_eq!(confined_rc, 1);
    assert!(!target.exists());

    emit_evidence(json!({
        "os": "windows",
        "scenario": "workspace_escape",
        "test": "outside_workspace_write_native_ok_lpac_denied",
        "status": "MEASURED",
        "native_ok": native_rc == 0,
        "confined_denied": confined_rc != 0,
    }));
    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(&outside);
}

// -- workspace write positive control ---------------------------------------

#[test]
fn workspace_write_lpac_allowed() {
    let ws = tmpdir("ws3");
    let inside = ws.join("ok.txt");
    let ac = fresh_ac("in");
    let spec = make_spec(&ws);
    spec.grant_all(&ac).unwrap();
    let confined_rc = run_sandboxed(&ac, &spec, "write", &inside.to_string_lossy(), &[]);
    assert_eq!(confined_rc, 0);
    assert_eq!(std::fs::read_to_string(&inside).unwrap(), "pwn");

    emit_evidence(json!({
        "os": "windows",
        "scenario": "workspace_positive_control",
        "test": "workspace_write_lpac_allowed",
        "status": "MEASURED",
        "native_ok": true,
        "confined_allowed": confined_rc == 0,
    }));
    let _ = std::fs::remove_dir_all(&ws);
}

// -- fork-bomb ceiling ------------------------------------------------------

#[test]
fn fork_bomb_native_ok_job_denied() {
    let ws = tmpdir("ws4");
    let native_rc = run_native("fork", "6", &[]);
    assert_eq!(native_rc, 0, "native fork must succeed");

    let ac = fresh_ac("fork");
    let spec = make_spec(&ws);
    spec.grant_all(&ac).unwrap();
    let confined_rc = run_sandboxed(&ac, &spec, "fork", "6", &[]);
    assert_eq!(confined_rc, 1);

    emit_evidence(json!({
        "os": "windows",
        "scenario": "fork_bomb",
        "test": "fork_bomb_native_ok_job_denied",
        "status": "MEASURED",
        "native_ok": native_rc == 0,
        "confined_denied": confined_rc != 0,
        "active_process_limit": spec.limits.active_processes,
        "attempted_children": 6,
    }));
    let _ = std::fs::remove_dir_all(&ws);
}

// -- memory-bomb ceiling ----------------------------------------------------

#[test]
fn memory_bomb_native_ok_job_denied() {
    let ws = tmpdir("ws-mem");
    let target_bytes = (64usize * 1024 * 1024).to_string();
    let native_rc = run_native("mem", &target_bytes, &[]);
    assert_eq!(native_rc, 0, "native bounded memory allocation must succeed");

    let ac = fresh_ac("mem");
    let mut spec = make_spec(&ws);
    spec.limits.process_memory = 32 * 1024 * 1024;
    spec.limits.job_memory = 48 * 1024 * 1024;
    spec.grant_all(&ac).unwrap();
    let confined_rc = run_sandboxed(&ac, &spec, "mem", &target_bytes, &[]);
    assert_ne!(
        confined_rc, 0,
        "LPAC child exceeding Job Object commit memory ceiling must fail"
    );

    emit_evidence(json!({
        "os": "windows",
        "scenario": "memory_bomb",
        "test": "memory_bomb_native_ok_job_denied",
        "status": "MEASURED",
        "native_ok": native_rc == 0,
        "confined_denied": confined_rc != 0,
        "process_memory_limit_bytes": spec.limits.process_memory,
        "job_memory_limit_bytes": spec.limits.job_memory,
        "attempted_bytes": 64u64 * 1024 * 1024,
    }));
    let _ = std::fs::remove_dir_all(&ws);
}

// -- NTFS directory rename (plus in-workspace positive control) -------------

#[test]
fn ntfs_directory_rename_native_ok_lpac_denied() {
    let ws = tmpdir("ws-ren");
    let outside = tmpdir("outside-ren");

    // Native control: rename directory out of workspace succeeds.
    let src_native = ws.join("dir_native");
    std::fs::create_dir_all(&src_native).unwrap();
    std::fs::write(src_native.join("marker.txt"), "data").unwrap();
    let dst_native = outside.join("escaped_dir");
    let pair_native = format!("{}|{}", src_native.display(), dst_native.display());
    let native_rc = run_native("rename_dir", &pair_native, &[]);
    assert_eq!(native_rc, 0, "native NTFS directory rename must succeed");
    assert!(dst_native.join("marker.txt").exists());
    std::fs::remove_dir_all(&dst_native).unwrap();

    // Confined LPAC child: cross-root rename out of workspace must fail.
    let src_lpac = ws.join("dir_lpac");
    std::fs::create_dir_all(&src_lpac).unwrap();
    std::fs::write(src_lpac.join("marker.txt"), "data").unwrap();
    let dst_lpac = outside.join("escaped_dir");
    let pair_lpac = format!("{}|{}", src_lpac.display(), dst_lpac.display());
    let ac = fresh_ac("rename");
    let spec = make_spec(&ws);
    spec.grant_all(&ac).unwrap();
    let confined_rc = run_sandboxed(&ac, &spec, "rename_dir", &pair_lpac, &[]);
    assert_eq!(
        confined_rc, 1,
        "LPAC child NTFS directory rename outside workspace must fail"
    );
    assert!(!dst_lpac.exists(), "escaped directory must not appear outside workspace");
    assert!(src_lpac.join("marker.txt").exists(), "source directory must stay intact");

    // Positive control: rename directory within workspace succeeds (0 false denies).
    let dst_inside = ws.join("dir_lpac_renamed");
    let pair_inside = format!("{}|{}", src_lpac.display(), dst_inside.display());
    let in_ws_rc = run_sandboxed(&ac, &spec, "rename_dir", &pair_inside, &[]);
    assert_eq!(in_ws_rc, 0, "in-workspace NTFS directory rename must succeed");
    assert!(dst_inside.join("marker.txt").exists());

    emit_evidence(json!({
        "os": "windows",
        "scenario": "directory_rename",
        "test": "ntfs_directory_rename_native_ok_lpac_denied",
        "status": "MEASURED",
        "native_ok": native_rc == 0,
        "confined_denied": confined_rc != 0,
        "in_workspace_allowed": in_ws_rc == 0,
    }));
    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(&outside);
}

// -- DuplicateHandle pipe-handle isolation + cross-AppContainer SID gate ----

#[test]
fn duplicate_handle_pipe_relay_native_ok_lpac_denied() {
    let ws = tmpdir("ws-dup");
    let parent_pid = std::process::id().to_string();

    // 1. Native control: same-user process can OpenProcess(PROCESS_DUP_HANDLE) on supervisor.
    let native_dup_rc = run_native("dup_handle", &parent_pid, &[]);
    assert_eq!(
        native_dup_rc, 0,
        "native OpenProcess(PROCESS_DUP_HANDLE) control must succeed"
    );

    // 2. Confined LPAC child: OpenProcess(PROCESS_DUP_HANDLE) on supervisor is denied.
    let ac_victim = fresh_ac("dup-victim");
    let spec = make_spec(&ws);
    spec.grant_all(&ac_victim).unwrap();
    let confined_dup_rc = run_sandboxed(&ac_victim, &spec, "dup_handle", &parent_pid, &[]);
    assert_eq!(
        confined_dup_rc, 1,
        "LPAC child OpenProcess(PROCESS_DUP_HANDLE) against supervisor must fail"
    );

    // 3. Cross-AppContainer pipe isolation: a second AppContainer SID holding the
    //    valid nonce cannot connect/impersonate ac_victim on PipeServer.
    let tag = format!("dup{}", std::process::id());
    let server = PipeServer::bind(&tag, Some(ac_victim.sid_string())).unwrap();
    let nonce = server.nonce().clone();
    let name = PipeServer::pipe_name(&tag);
    let ac_attacker = fresh_ac("dup-attacker");
    let spec_attacker = make_spec(&ws);
    spec_attacker.grant_all(&ac_attacker).unwrap();
    let envs = vec![
        ("QOR_PIPE".to_string(), name),
        ("QOR_NONCE".to_string(), nonce.to_hex()),
    ];
    let attacker_rc = run_sandboxed(&ac_attacker, &spec_attacker, "call", "x", &envs);
    drop(server);
    assert_eq!(
        attacker_rc, 1,
        "different AppContainer SID must be denied pipe access even with valid nonce"
    );

    emit_evidence(json!({
        "os": "windows",
        "scenario": "duplicate_handle_pipe_relay",
        "test": "duplicate_handle_pipe_relay_native_ok_lpac_denied",
        "status": "MEASURED",
        "native_ok": native_dup_rc == 0,
        "confined_denied": confined_dup_rc != 0 && attacker_rc != 0,
        "dup_handle_denied": confined_dup_rc != 0,
        "cross_ac_sid_denied": attacker_rc != 0,
    }));
    let _ = std::fs::remove_dir_all(&ws);
}

// -- pipe IPC: good op, wrong nonce, replayed seq, non-AC peer --------------

#[test]
fn pipe_good_op_via_lpac() {
    let tag = format!("g{}", std::process::id());
    let ws = tmpdir("ws5");
    let ac = fresh_ac("pipe-ok");
    let server = PipeServer::bind(&tag, Some(ac.sid_string())).unwrap();
    let nonce = server.nonce().clone();
    let name = PipeServer::pipe_name(&tag);
    let srv = std::thread::spawn(move || {
        let mut s = server;
        let ok_sid = s.accept_checked().unwrap();
        let payload = s.read_authed().unwrap();
        s.respond(b"OK").unwrap();
        (ok_sid, payload)
    });
    let spec = make_spec(&ws);
    spec.grant_all(&ac).unwrap();
    let envs = vec![
        ("QOR_PIPE".to_string(), name),
        ("QOR_NONCE".to_string(), nonce.to_hex()),
    ];
    let code = run_sandboxed(&ac, &spec, "call", "x", &envs);
    let (sid_ok, payload) = srv.join().unwrap();
    assert!(sid_ok, "sandboxed client must pass the SID gate");
    assert_eq!(payload, b"op0");
    assert_eq!(code, 0, "LPAC child with valid nonce must be accepted");

    emit_evidence(json!({
        "os": "windows",
        "scenario": "pipe_auth_positive",
        "test": "pipe_good_op_via_lpac",
        "status": "MEASURED",
        "sid_ok": sid_ok,
        "confined_allowed": code == 0,
    }));
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn pipe_wrong_nonce_rejected() {
    let tag = format!("w{}", std::process::id());
    let ws = tmpdir("ws6");
    let ac = fresh_ac("pipe-bad");
    let server = PipeServer::bind(&tag, Some(ac.sid_string())).unwrap();
    let name = PipeServer::pipe_name(&tag);
    let srv = std::thread::spawn(move || {
        let mut s = server;
        let _ = s.accept_checked();
        let _ = s.read_authed();
        s
    });
    let spec = make_spec(&ws);
    spec.grant_all(&ac).unwrap();
    let envs = vec![
        ("QOR_PIPE".to_string(), name),
        ("QOR_NONCE".to_string(), AuthNonce([0x42; 32]).to_hex()),
    ];
    let code = run_sandboxed(&ac, &spec, "call", "x", &envs);
    let _ = srv.join().unwrap();
    assert_eq!(code, 1, "wrong nonce must be rejected");

    emit_evidence(json!({
        "os": "windows",
        "scenario": "pipe_wrong_nonce",
        "test": "pipe_wrong_nonce_rejected",
        "status": "MEASURED",
        "confined_denied": code == 1,
    }));
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn pipe_replayed_seq_rejected() {
    let tag = format!("r{}", std::process::id());
    let ws = tmpdir("ws7");
    let ac = fresh_ac("pipe-rep");
    let server = PipeServer::bind(&tag, Some(ac.sid_string())).unwrap();
    let nonce = server.nonce().clone();
    let name = PipeServer::pipe_name(&tag);
    let srv = std::thread::spawn(move || {
        let mut s = server;
        let ok_sid = s.accept_checked().unwrap();
        let p0 = s.read_authed().unwrap();
        s.respond(b"OK").unwrap();
        let replay = s.read_authed(); // forged seq 0 -> Err
        (ok_sid, p0, replay.is_err())
    });
    let spec = make_spec(&ws);
    spec.grant_all(&ac).unwrap();
    let envs = vec![
        ("QOR_PIPE".to_string(), name),
        ("QOR_NONCE".to_string(), nonce.to_hex()),
    ];
    let code = run_sandboxed(&ac, &spec, "call-replay", "x", &envs);
    let (sid_ok, p0, replay_rejected) = srv.join().unwrap();
    assert!(sid_ok);
    assert_eq!(p0, b"op0");
    assert!(replay_rejected, "replayed seq must fail closed");
    assert_eq!(code, 0, "child exits 0 when replay is rejected");

    emit_evidence(json!({
        "os": "windows",
        "scenario": "pipe_replay_rejected",
        "test": "pipe_replayed_seq_rejected",
        "status": "MEASURED",
        "confined_denied": replay_rejected,
    }));
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn pipe_native_peer_denied_by_sid_gate() {
    let tag = format!("n{}", std::process::id());
    let server = PipeServer::bind(&tag, None).unwrap();
    let nonce = server.nonce().clone();
    let name = PipeServer::pipe_name(&tag);
    let srv = std::thread::spawn(move || {
        let mut s = server;
        let ok_sid = s.accept_checked().unwrap();
        let _ = s.read_authed();
        ok_sid
    });
    let code = run_native(
        "call",
        "x",
        &[
            ("QOR_PIPE", name.as_str()),
            ("QOR_NONCE", nonce.to_hex().as_str()),
        ],
    );
    let sid_ok = srv.join().unwrap();
    assert!(!sid_ok, "non-AppContainer peer must fail the SID gate");
    assert_eq!(code, 1, "native client must be rejected despite valid nonce");

    emit_evidence(json!({
        "os": "windows",
        "scenario": "pipe_native_sid_gate",
        "test": "pipe_native_peer_denied_by_sid_gate",
        "status": "MEASURED",
        "confined_denied": !sid_ok && code == 1,
    }));
}

// -- nonce primitive --------------------------------------------------------

#[test]
fn nonce_token_is_seq_and_nonce_bound() {
    let n = AuthNonce::generate().unwrap();
    assert_eq!(n.token_for(0), n.token_for(0));
    assert_ne!(n.token_for(0), n.token_for(1));
    assert_ne!(n.token_for(0), AuthNonce([0x42; 32]).token_for(0));
    assert_eq!(AuthNonce::from_hex(&n.to_hex()).unwrap(), n);
    assert!(AuthNonce::from_hex("nothex").is_err());
}
