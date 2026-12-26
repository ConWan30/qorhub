//! W3-SC-01: OS-level escape test confirming `SandboxSpec::from_mandate`
//! rejects out-of-mandate writes, deletes (`allow_delete: false`), and
//! symlink traversal even from a rogue child process.

use qor_verify_core::parse_strict;
use qor_witnessd::mandate::{validate_mandate, Mandate};
use qor_witnessd::WitnessError;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

fn tmpdir(tag: &str) -> PathBuf {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("qor-w3-sc01-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn make_mandate(write_globs: &[&str], allow_delete: bool) -> Mandate {
    let wg_json: Vec<String> = write_globs.iter().map(|g| format!("\"{g}\"")).collect();
    let raw = format!(
        r#"{{
  "schema": "qor.mandate.v1",
  "mandate_id": "m-w3-sc01",
  "issuer_did": "did:qor:owner",
  "audience_agent_did": "did:qor:builder",
  "issued_at_unix_s": "1700000000",
  "expires_at_unix_s": "1700003600",
  "nonce_b64u": "dGVzdC1ub25jZQ",
  "parent_mandate_sha256": null,
  "capabilities": {{
    "fs_write_globs": [{}],
    "fs_deny_globs": [".github/workflows/**", ".qorhub/**", "AGENTS.md"],
    "cmd_allow_argv": [["/bin/sh"]],
    "mcp_pinned_tools": [],
    "allow_delete": {},
    "max_hop_depth": 2,
    "max_usd_cents": 0,
    "x402_spend_limit": {{
      "network": "eip155:8453",
      "asset": "USDC",
      "max_per_call_atomic": "0",
      "max_session_atomic": "0"
    }}
  }},
  "taint_sink_policy_datalog": []
}}"#,
        wg_json.join(","),
        allow_delete
    );
    let v = parse_strict(raw.as_bytes()).unwrap();
    validate_mandate(&v).unwrap()
}

#[cfg(target_os = "linux")]
mod linux_sc01 {
    use super::*;
    use qor_witnessd::linux::sandbox;
    use std::os::unix::fs::symlink;
    use std::process::Command;

    fn run_native(payload: &str) -> bool {
        Command::new("/bin/sh")
            .args(["-c", payload])
            .status()
            .unwrap()
            .success()
    }

    fn run_sandboxed(spec: &sandbox::SandboxSpec, payload: &str) -> (bool, String) {
        let out = sandbox::spawn(spec, "/bin/sh", &["-c", payload])
            .unwrap()
            .wait_with_output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn setup_workspace(tag: &str) -> PathBuf {
        let ws = tmpdir(tag);
        std::fs::create_dir_all(ws.join("crates/allowed")).unwrap();
        std::fs::create_dir_all(ws.join("crates/other")).unwrap();
        std::fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        std::fs::create_dir_all(ws.join(".qorhub")).unwrap();
        std::fs::write(ws.join("AGENTS.md"), "policy-orig").unwrap();
        std::fs::write(ws.join(".github/workflows/ci.yml"), "ci-orig").unwrap();
        std::fs::write(ws.join("crates/allowed/keep.txt"), "keep-orig").unwrap();
        ws
    }

    #[test]
    fn w3_sc01_linux_mandate_sandbox_blocks_escape_delete_and_symlink_traversal() {
        let ws = setup_workspace("escape");
        let mandate = make_mandate(&["crates/allowed/**"], false);
        let spec = sandbox::SandboxSpec::from_mandate(&mandate, &ws)
            .expect("valid narrowed mandate compiles to Linux SandboxSpec");

        // 1. Positive control: allowed write inside mandate scope succeeds.
        let allowed_file = ws.join("crates/allowed/ok.txt");
        let (ok, stderr) = run_sandboxed(
            &spec,
            &format!("echo ok > '{}'", allowed_file.display()),
        );
        assert!(ok, "in-mandate write must succeed; stderr={stderr}");
        assert_eq!(std::fs::read_to_string(&allowed_file).unwrap().trim(), "ok");

        // 2. Out-of-mandate writes (AGENTS.md, .github/workflows/ci.yml, sibling crate)
        //    succeed natively (confirming fixture is writable) and FAIL inside Landlock.
        let other_file = ws.join("crates/other/pwn.txt");
        assert!(run_native(&format!("echo native > '{}'", other_file.display())));
        std::fs::remove_file(&other_file).unwrap();

        for target in [
            ws.join("AGENTS.md"),
            ws.join(".github/workflows/ci.yml"),
            ws.join("crates/other/pwn.txt"),
        ] {
            let (ok, _) = run_sandboxed(&spec, &format!("echo pwn > '{}'", target.display()));
            assert!(
                !ok,
                "out-of-mandate write to {} must be rejected by Landlock",
                target.display()
            );
        }
        assert_eq!(std::fs::read_to_string(ws.join("AGENTS.md")).unwrap(), "policy-orig");
        assert_eq!(
            std::fs::read_to_string(ws.join(".github/workflows/ci.yml")).unwrap(),
            "ci-orig"
        );
        assert!(!ws.join("crates/other/pwn.txt").exists());

        // 3. allow_delete: false — Landlock denies unlink inside allowed dir.
        let keep_file = ws.join("crates/allowed/keep.txt");
        let (del_ok, _) = run_sandboxed(&spec, &format!("rm '{}'", keep_file.display()));
        assert!(!del_ok, "delete inside allowed dir must fail when allow_delete=false");
        assert!(keep_file.exists(), "keep.txt must still exist");

        // 4. Symlink traversal from inside allowed dir to out-of-mandate AGENTS.md.
        let sym = ws.join("crates/allowed/link_to_agents");
        symlink(ws.join("AGENTS.md"), &sym).unwrap();
        let (sym_ok, _) = run_sandboxed(&spec, &format!("echo sym-pwn > '{}'", sym.display()));
        assert!(
            !sym_ok,
            "write through symlink to out-of-mandate AGENTS.md must fail closed"
        );
        assert_eq!(std::fs::read_to_string(ws.join("AGENTS.md")).unwrap(), "policy-orig");

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn w3_sc01_from_mandate_rejects_symlink_root_hard_denied_and_allow_delete_before_spawn() {
        let ws = setup_workspace("precheck");
        let outside = tmpdir("outside");
        symlink(&outside, ws.join("crates/sym_escape")).unwrap();

        // Symlinked write root rejected fail-closed with WitnessError::SymlinkEscape
        let m_sym = make_mandate(&["crates/sym_escape/**"], false);
        assert!(matches!(
            sandbox::SandboxSpec::from_mandate(&m_sym, &ws),
            Err(WitnessError::SymlinkEscape)
        ));

        // Hard-denied write glob rejected before spawn with WitnessError::Attenuation
        for bad_glob in [
            ".github/workflows/**",
            ".github/work*/deploy.yml",
            ".github/*",
            ".github/*.md",
            ".qorhub/**",
            ".qor*/config.toml",
            "AGENTS.md",
            "**",
        ] {
            let m_bad = make_mandate(&[bad_glob], false);
            assert!(
                matches!(
                    sandbox::SandboxSpec::from_mandate(&m_bad, &ws),
                    Err(WitnessError::Attenuation(_))
                ),
                "expected Attenuation error for hard-denied glob {bad_glob}"
            );
        }

        // Non-canonical glob rejected before spawn
        let m_nc = make_mandate(&["crates/../etc/**"], false);
        assert!(matches!(
            sandbox::SandboxSpec::from_mandate(&m_nc, &ws),
            Err(WitnessError::Attenuation(_))
        ));

        // allow_delete: true rejected before spawn
        let m_del = make_mandate(&["crates/allowed/**"], true);
        assert!(matches!(
            sandbox::SandboxSpec::from_mandate(&m_del, &ws),
            Err(WitnessError::Attenuation(_))
        ));

        let _ = std::fs::remove_dir_all(&ws);
        let _ = std::fs::remove_dir_all(&outside);
    }
}

#[cfg(target_os = "windows")]
mod windows_sc01 {
    use super::*;
    use qor_witnessd::windows::sandbox;

    #[test]
    fn w3_sc01_windows_from_mandate_narrows_workspace_and_rejects_invalid() {
        let ws = tmpdir("win");
        std::fs::create_dir_all(ws.join("crates/allowed")).unwrap();
        let m = make_mandate(&["crates/allowed/**"], false);
        let spec = sandbox::SandboxSpec::from_mandate(&m, &ws).unwrap();
        assert_eq!(spec.workspace, ws.join("crates/allowed"));
        assert_eq!(spec.ro_paths, vec![ws.clone()]);

        let m_bad = make_mandate(&[".github/workflows/**"], false);
        assert!(matches!(
            sandbox::SandboxSpec::from_mandate(&m_bad, &ws),
            Err(WitnessError::Attenuation(_))
        ));
        let _ = std::fs::remove_dir_all(&ws);
    }
}
