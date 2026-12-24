#!/usr/bin/env python3
"""Reproducible Phase 4 Gate 4 memory-safety and fuzzing harness.

Subcommands:
  run              Execute selected or all Gate 4 jobs without installing
                   missing tools; emit per-job JSON artifacts, logs,
                   SHA-256 digests, and an aggregated Gate 4 summary.
  aggregate        Validate and aggregate an artifact directory fail-closed.
  negative-control Demonstrate fail-closed rejection on missing jobs,
                   contradictory artifacts, replay/fuzz conflation,
                   digest mismatch, and UNMEASURED jobs.

Exit codes:
  0  PASS (or negative-control suite confirmed all fail-closed rejections)
  1  Gate 4 FAIL or UNMEASURED (fail-closed)
  2  Missing required job, malformed/contradictory artifact, digest mismatch, or setup error
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from schema import (  # noqa: E402
    ASAN_LSAN_CRATES,
    DEFAULT_FUZZ_MAX_TOTAL_TIME_SECS,
    DEFAULT_FUZZ_SEED,
    EXIT_ARTIFACT_ERROR,
    EXIT_GATE_FAIL,
    EXIT_PASS,
    JOB_SCHEMA_VERSION,
    JOB_SPECS,
    PINNED_NIGHTLY_RE,
    PINNED_NIGHTLY_TOOLCHAIN,
    PINNED_STABLE_TOOLCHAIN,
    REQUIRED_JOB_IDS,
    SUPPORTED_MIRI_CRATES,
    UNSUPPORTED_MIRI_PATHS,
    ContradictoryArtifactError,
    DigestMismatchError,
    MissingRequiredJobError,
    Phase4SafetyError,
    SetupError,
    aggregate_results,
    sha256_bytes,
    validate_job_artifact,
)

# Conventional timeout exit status (124, matching coreutils timeout),
# recorded as a structured FAIL artifact.
TIMEOUT_EXIT_CODE = 124
# Miri interprets the full PQ test suites slowly: in CI run 51464807046 the
# qor-lounge-a2a extension_tests alone took 1227.79s and the job was still
# progressing when the default 1800s harness timeout killed it. Give Miri a
# larger, still-bounded budget.
MIRI_TIMEOUT_SECS = 7200


def _probe_cmd(cmd: Sequence[str], cwd: Path) -> Tuple[Optional[int], str]:
    try:
        proc = subprocess.run(
            list(cmd),
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=30,
        )
        out = (proc.stdout or proc.stderr or "").strip()
        first_line = out.splitlines()[0] if out else ""
        return proc.returncode, first_line
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None, "unavailable"


def collect_tool_versions(repo_root: Path, nightly_toolchain: str) -> Dict[str, str]:
    """Probe installed tool versions read-only without installing anything."""
    versions: Dict[str, str] = {}
    probes = {
        "rustc": ["rustc", "--version"],
        "cargo": ["cargo", "--version"],
        "python3": [sys.executable, "--version"],
        "node": ["node", "--version"],
        "wasm-pack": ["wasm-pack", "--version"],
    }
    for name, cmd in probes.items():
        rc, line = _probe_cmd(cmd, repo_root)
        versions[name] = line if rc == 0 else "unavailable"

    rc, _ = _probe_cmd(["rustup", "toolchain", "list"], repo_root)
    if rc == 0:
        proc = subprocess.run(
            ["rustup", "toolchain", "list"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=30,
        )
        toolchains = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        has_nightly = any(t.startswith(nightly_toolchain) for t in toolchains)
        versions["pinned_nightly"] = nightly_toolchain if has_nightly else "unavailable"
    else:
        versions["pinned_nightly"] = "unavailable"

    rc_fuzz, line_fuzz = _probe_cmd(["cargo", "fuzz", "--version"], repo_root)
    versions["cargo-fuzz"] = line_fuzz if rc_fuzz == 0 else "unavailable"

    if versions["pinned_nightly"] != "unavailable":
        rc_miri, line_miri = _probe_cmd(
            ["cargo", f"+{nightly_toolchain}", "miri", "--version"], repo_root
        )
        versions["cargo-miri"] = line_miri if rc_miri == 0 else "unavailable"
    else:
        versions["cargo-miri"] = "unavailable"

    rc_targets, _ = _probe_cmd(["rustup", "target", "list", "--installed"], repo_root)
    if rc_targets == 0:
        proc_t = subprocess.run(
            ["rustup", "target", "list", "--installed"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=30,
        )
        installed_targets = {ln.strip() for ln in proc_t.stdout.splitlines() if ln.strip()}
        versions["wasm32-unknown-unknown"] = (
            "installed" if "wasm32-unknown-unknown" in installed_targets else "unavailable"
        )
    else:
        versions["wasm32-unknown-unknown"] = "unavailable"

    if versions["pinned_nightly"] != "unavailable":
        try:
            proc_c = subprocess.run(
                [
                    "rustup",
                    "component",
                    "list",
                    "--toolchain",
                    nightly_toolchain,
                    "--installed",
                ],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                timeout=30,
            )
            components = [ln.strip() for ln in proc_c.stdout.splitlines() if ln.strip()]
            has_rust_src = proc_c.returncode == 0 and any(
                c == "rust-src" or c.startswith("rust-src-") for c in components
            )
            versions["rust-src"] = "installed" if has_rust_src else "unavailable"
        except (FileNotFoundError, subprocess.TimeoutExpired, UnicodeDecodeError):
            versions["rust-src"] = "unavailable"
    else:
        versions["rust-src"] = "unavailable"

    return versions


def _write_log(out_dir: Path, job_id: str, text: str) -> Tuple[str, str]:
    logs_dir = out_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    rel = f"logs/{job_id}.log"
    data = text.encode("utf-8")
    (out_dir / rel).write_bytes(data)
    return rel, sha256_bytes(data)


ASAN_LSAN_TARGET = "x86_64-unknown-linux-gnu"
# Sibling binary that crates/qorlounge-d/tests/phase3.rs (stdio_bridge_against_daemon)
# expects next to qorlounge-d; prebuilt so the test does not run its own nested
# cargo build without --target.
ASAN_LSAN_PREBUILD_PACKAGES: Tuple[str, ...] = ("qorlounge-mcp",)
ASAN_LSAN_TARGET_RUSTFLAGS_VAR = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS"
ASAN_LSAN_SANITIZER_FLAGS: Tuple[str, ...] = ("-Z", "sanitizer=address")


def _split_rustflags(value: str, encoded: bool = False) -> List[str]:
    if not value:
        return []
    return value.split("\x1f") if encoded else value.split()


def _strip_sanitizer_flags(flags: Sequence[str]) -> List[str]:
    """Drop every '-Z sanitizer=...' / '-Zsanitizer=...' flag from a flag list."""
    out: List[str] = []
    i = 0
    while i < len(flags):
        tok = flags[i]
        if tok == "-Z" and i + 1 < len(flags) and flags[i + 1].startswith("sanitizer="):
            i += 2
            continue
        if tok.startswith("-Zsanitizer="):
            i += 1
            continue
        out.append(tok)
        i += 1
    return out


def _asan_lsan_env(base_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Environment overrides for the ASAN/LSAN job.

    The sanitizer flag goes only into the target-specific rustflags variable
    for x86_64-unknown-linux-gnu (the triple passed via --target). Host units,
    including proc-macro crates such as zeroize_derive, are compiled for the
    host and must not receive sanitizer flags, so any inherited host flag
    variables (RUSTFLAGS, CARGO_ENCODED_RUSTFLAGS, RUSTDOCFLAGS) that carry a
    sanitizer flag are rewritten without it. Existing target rustflags are
    preserved: the target-specific variable if set, otherwise the flags the
    target would have inherited (encoded or plain RUSTFLAGS).
    """
    src = dict(os.environ if base_env is None else base_env)
    overrides: Dict[str, str] = {}
    for var, encoded in (
        ("RUSTFLAGS", False),
        ("CARGO_ENCODED_RUSTFLAGS", True),
        ("RUSTDOCFLAGS", False),
    ):
        if var in src:
            flags = _split_rustflags(src[var], encoded)
            stripped = _strip_sanitizer_flags(flags)
            if stripped != flags:
                overrides[var] = ("\x1f" if encoded else " ").join(stripped)

    if ASAN_LSAN_TARGET_RUSTFLAGS_VAR in src:
        target_flags = _split_rustflags(src[ASAN_LSAN_TARGET_RUSTFLAGS_VAR])
    elif "CARGO_ENCODED_RUSTFLAGS" in src:
        target_flags = _split_rustflags(src["CARGO_ENCODED_RUSTFLAGS"], True)
    else:
        target_flags = _split_rustflags(src.get("RUSTFLAGS", ""))
    target_flags = _strip_sanitizer_flags(target_flags) + list(ASAN_LSAN_SANITIZER_FLAGS)
    overrides[ASAN_LSAN_TARGET_RUSTFLAGS_VAR] = " ".join(target_flags)
    # detect_leaks=1 makes LeakSanitizer run as part of the ASan runtime.
    overrides["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
    return overrides


MIRI_TEST_HARNESS_ARGS: Tuple[str, ...] = (
    "--",
    "--test-threads=1",
    "-Z",
    "unstable-options",
    "--report-time",
)

MIRI_TEST_RESULT_RE = re.compile(
    r"^test result:\s+(ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;",
    re.MULTILINE,
)


def _check_miri_test_results(log_text: str) -> Optional[str]:
    """Fail closed if Miri ran zero test summaries, failed any test, or ignored any test."""
    matches = MIRI_TEST_RESULT_RE.findall(log_text)
    if not matches:
        return "no 'test result:' summary observed in Miri output"
    total_failed = 0
    total_ignored = 0
    non_ok = 0
    for outcome, _passed, failed, ignored in matches:
        if outcome != "ok":
            non_ok += 1
        total_failed += int(failed)
        total_ignored += int(ignored)
    if non_ok or total_failed:
        return f"Miri reported non-ok summary (non_ok={non_ok}, failed={total_failed})"
    if total_ignored:
        return f"Miri reported {total_ignored} ignored test(s); ignored tests are forbidden under Gate 4"
    return None


def _miri_env(base_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Enable read-only host fixture access under Miri while keeping all UB checks active."""
    src = dict(os.environ if base_env is None else base_env)
    existing = src.get("MIRIFLAGS", "").split()
    if "-Zmiri-disable-isolation" not in existing:
        existing.append("-Zmiri-disable-isolation")
    return {"MIRIFLAGS": " ".join(existing)}


def _run_miri_per_crate(
    cmds: Sequence[Sequence[str]], repo_root: Path, env: Optional[Dict[str, str]] = None
) -> Tuple[int, float, str]:
    """Run each crate's Miri command in order within one overall budget.

    Stops at the first failing crate (fail closed). The combined log
    records every command, its exit code and its elapsed time, and the
    same progress lines are printed to stdout for live CI visibility.
    """
    started = time.monotonic()
    logs: List[str] = []
    rc = 0
    for crate_cmd in cmds:
        remaining = MIRI_TIMEOUT_SECS - (time.monotonic() - started)
        label = " ".join(crate_cmd)
        if remaining <= 0:
            rc = TIMEOUT_EXIT_CODE
            logs.append(f"[TIMEOUT] Miri budget of {MIRI_TIMEOUT_SECS}s exhausted before: {label}\n")
            break
        print(f"[miri] start: {label}", flush=True)
        crate_rc, crate_elapsed, crate_log = _run_subprocess(
            list(crate_cmd), repo_root, env=env, timeout=max(1, int(remaining)), stream=True
        )
        print(
            f"[miri] done: {label} exit={crate_rc} elapsed_secs={crate_elapsed}",
            flush=True,
        )
        logs.append(
            f"[miri] crate command exit={crate_rc} elapsed_secs={crate_elapsed}\n{crate_log}"
        )
        if crate_rc != 0:
            rc = crate_rc
            break
    return rc, round(time.monotonic() - started, 3), "\n".join(logs)


def _run_subprocess(
    cmd: Sequence[str],
    cwd: Path,
    env: Optional[Dict[str, str]] = None,
    timeout: int = 1800,
    stream: bool = False,
) -> Tuple[int, float, str]:
    started = time.monotonic()
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    def _text(value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")
        return str(value)

    # Run in a new session so a timeout kills the whole process tree
    # (cargo -> miri / libFuzzer children), not only the direct child.
    if stream:
        proc = subprocess.Popen(
            list(cmd),
            cwd=str(cwd),
            env=merged_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            bufsize=1,
            start_new_session=True,
        )
        chunks: List[str] = []

        def _reader() -> None:
            assert proc.stdout is not None
            for line in proc.stdout:
                chunks.append(line)
                print(line, end="", flush=True)

        reader = threading.Thread(target=_reader, daemon=True)
        reader.start()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            proc.wait()
            reader.join(timeout=10)
            elapsed = round(time.monotonic() - started, 3)
            combined = (
                f"$ {' '.join(cmd)}\n"
                f"[cwd={cwd.name} exit_code={TIMEOUT_EXIT_CODE} duration_secs={elapsed} "
                f"timeout_secs={timeout}]\n"
                f"--- output ---\n{''.join(chunks)}\n"
                f"[TIMEOUT] command exceeded {timeout}s and was killed\n"
            )
            return TIMEOUT_EXIT_CODE, elapsed, combined
        reader.join(timeout=30)
        elapsed = round(time.monotonic() - started, 3)
        combined = (
            f"$ {' '.join(cmd)}\n"
            f"[cwd={cwd.name} exit_code={proc.returncode} duration_secs={elapsed}]\n"
            f"--- output ---\n{''.join(chunks)}\n"
        )
        return proc.returncode, elapsed, combined

    proc = subprocess.Popen(
        list(cmd),
        cwd=str(cwd),
        env=merged_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        try:
            stdout, stderr = proc.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            stdout, stderr = "", ""
        elapsed = round(time.monotonic() - started, 3)
        combined = (
            f"$ {' '.join(cmd)}\n"
            f"[cwd={cwd.name} exit_code={TIMEOUT_EXIT_CODE} duration_secs={elapsed} "
            f"timeout_secs={timeout}]\n"
            f"--- stdout ---\n{_text(stdout)}\n"
            f"--- stderr ---\n{_text(stderr)}\n"
            f"[TIMEOUT] command exceeded {timeout}s and was killed\n"
        )
        return TIMEOUT_EXIT_CODE, elapsed, combined
    except UnicodeDecodeError as exc:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        proc.wait()
        elapsed = round(time.monotonic() - started, 3)
        combined = (
            f"$ {' '.join(cmd)}\n"
            f"[cwd={cwd.name} exit_code=1 duration_secs={elapsed}]\n"
            f"[DECODE_ERROR] command output is not valid UTF-8: {exc}\n"
        )
        return 1, elapsed, combined
    elapsed = round(time.monotonic() - started, 3)
    combined = (
        f"$ {' '.join(cmd)}\n"
        f"[cwd={cwd.name} exit_code={proc.returncode} duration_secs={elapsed}]\n"
        f"--- stdout ---\n{stdout}\n"
        f"--- stderr ---\n{stderr}\n"
    )
    return proc.returncode, elapsed, combined


def _make_unmeasured_artifact(
    job_id: str,
    command: List[str],
    toolchain: str,
    tool_versions: Dict[str, str],
    blocker: str,
    out_dir: Path,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    spec = JOB_SPECS[job_id]
    log_text = (
        f"[UNMEASURED] job_id={job_id}\n"
        f"command={' '.join(command)}\n"
        f"blocker={blocker}\n"
    )
    log_rel, log_sha = _write_log(out_dir, job_id, log_text)
    artifact: Dict[str, Any] = {
        "schema_version": JOB_SCHEMA_VERSION,
        "job_id": job_id,
        "category": spec["category"],
        "satisfies_continuous_fuzz": spec["satisfies_continuous_fuzz"],
        "status": "UNMEASURED",
        "exit_code": None,
        "command": command,
        "toolchain": toolchain,
        "duration_secs": 0.0,
        "tool_versions": tool_versions,
        "crashes": 0,
        "sanitizer_errors": 0,
        "leaks": 0,
        "residual_secret_bytes": 0,
        "blocker": blocker,
        "log_file": log_rel,
        "log_sha256": log_sha,
    }
    if extra:
        artifact.update(extra)
    return artifact


def run_job(
    job_id: str,
    repo_root: Path,
    out_dir: Path,
    tool_versions: Dict[str, str],
    nightly_toolchain: str,
    fuzz_seed: int,
    fuzz_max_time: int,
) -> Dict[str, Any]:
    if job_id not in JOB_SPECS:
        raise SetupError(f"unknown job_id: {job_id!r}")
    spec = JOB_SPECS[job_id]
    category = spec["category"]

    if category == "deterministic_replay":
        cmd = [
            "cargo",
            "test",
            "-p",
            "qor-verify-core",
            "--test",
            "fuzz_corpus_replay",
            "--",
            "--nocapture",
        ]
        if tool_versions.get("cargo") == "unavailable":
            return _make_unmeasured_artifact(
                job_id,
                cmd,
                PINNED_STABLE_TOOLCHAIN,
                tool_versions,
                "cargo executable is unavailable on this host",
                out_dir,
            )
        rc, elapsed, log_text = _run_subprocess(cmd, repo_root)
        log_rel, log_sha = _write_log(out_dir, job_id, log_text)
        return {
            "schema_version": JOB_SCHEMA_VERSION,
            "job_id": job_id,
            "category": category,
            "satisfies_continuous_fuzz": False,
            "status": "PASS" if rc == 0 else "FAIL",
            "exit_code": rc,
            "command": cmd,
            "toolchain": PINNED_STABLE_TOOLCHAIN,
            "duration_secs": elapsed,
            "tool_versions": tool_versions,
            "crashes": 0 if rc == 0 else 1,
            "sanitizer_errors": 0,
            "leaks": 0,
            "residual_secret_bytes": 0,
            "blocker": None,
            "log_file": log_rel,
            "log_sha256": log_sha,
        }

    if category == "continuous_fuzz":
        target = spec["target"]
        fuzz_dir = spec["fuzz_dir"]
        corpus_dir = spec["corpus_dir"]
        cmd = [
            "cargo",
            f"+{nightly_toolchain}",
            "fuzz",
            "run",
            "--fuzz-dir",
            fuzz_dir,
            target,
            corpus_dir,
            "--",
            f"-seed={fuzz_seed}",
            f"-max_total_time={fuzz_max_time}",
        ]
        extra = {
            "target": target,
            "seed": fuzz_seed,
            "max_total_time_secs": fuzz_max_time,
        }
        missing_tools = []
        if tool_versions.get("pinned_nightly") == "unavailable":
            missing_tools.append(f"rustup toolchain {nightly_toolchain}")
        if tool_versions.get("cargo-fuzz") == "unavailable":
            missing_tools.append("cargo-fuzz")
        if missing_tools:
            return _make_unmeasured_artifact(
                job_id,
                cmd,
                nightly_toolchain,
                tool_versions,
                f"required tool(s) unavailable locally: {', '.join(missing_tools)}",
                out_dir,
                extra=extra,
            )
        rc, elapsed, log_text = _run_subprocess(cmd, repo_root)
        log_rel, log_sha = _write_log(out_dir, job_id, log_text)
        crashes = 0 if rc == 0 else 1
        return {
            "schema_version": JOB_SCHEMA_VERSION,
            "job_id": job_id,
            "category": category,
            "satisfies_continuous_fuzz": True,
            "target": target,
            "seed": fuzz_seed,
            "max_total_time_secs": fuzz_max_time,
            "status": "PASS" if rc == 0 else "FAIL",
            "exit_code": rc,
            "command": cmd,
            "toolchain": nightly_toolchain,
            "duration_secs": elapsed,
            "tool_versions": tool_versions,
            "crashes": crashes,
            "sanitizer_errors": 0,
            "leaks": 0,
            "residual_secret_bytes": 0,
            "blocker": None,
            "log_file": log_rel,
            "log_sha256": log_sha,
        }

    if category == "miri":
        target_crate = spec["crate"]
        cargo_args = list(spec.get("cargo_args", ()))
        miri_cmds = []
        for crate in SUPPORTED_MIRI_CRATES:
            if crate == target_crate:
                miri_cmds.append(
                    ["cargo", f"+{nightly_toolchain}", "miri", "test", "--release", "-p", crate]
                    + cargo_args
                    + list(MIRI_TEST_HARNESS_ARGS)
                )
        if not miri_cmds:
            raise SetupError(
                f"Miri job {job_id} crate {target_crate!r} is not in SUPPORTED_MIRI_CRATES"
            )
        cmd = miri_cmds[0]
        extra = {
            "crate": target_crate,
            "cargo_args": cargo_args,
            "supported_crates": list(SUPPORTED_MIRI_CRATES),
            "unsupported_paths": UNSUPPORTED_MIRI_PATHS,
        }
        missing_tools = []
        if tool_versions.get("pinned_nightly") == "unavailable":
            missing_tools.append(f"rustup toolchain {nightly_toolchain}")
        if tool_versions.get("cargo-miri") == "unavailable":
            missing_tools.append("miri component (cargo-miri)")
        if missing_tools:
            return _make_unmeasured_artifact(
                job_id,
                cmd,
                nightly_toolchain,
                tool_versions,
                f"required tool(s) unavailable locally: {', '.join(missing_tools)}",
                out_dir,
                extra=extra,
            )
        rc, elapsed, log_text = _run_miri_per_crate(miri_cmds, repo_root, env=_miri_env())
        if rc == 0:
            result_err = _check_miri_test_results(log_text)
            if result_err is not None:
                rc = 1
                log_text = f"{log_text}\n[miri] FAIL-CLOSED: {result_err}\n"
        log_rel, log_sha = _write_log(out_dir, job_id, log_text)
        return {
            "schema_version": JOB_SCHEMA_VERSION,
            "job_id": job_id,
            "category": category,
            "satisfies_continuous_fuzz": False,
            "crate": target_crate,
            "cargo_args": cargo_args,
            "supported_crates": list(SUPPORTED_MIRI_CRATES),
            "unsupported_paths": UNSUPPORTED_MIRI_PATHS,
            "status": "PASS" if rc == 0 else "FAIL",
            "exit_code": rc,
            "command": cmd,
            "toolchain": nightly_toolchain,
            "duration_secs": elapsed,
            "tool_versions": tool_versions,
            "crashes": 0,
            "sanitizer_errors": 0 if rc == 0 else 1,
            "leaks": 0,
            "residual_secret_bytes": 0,
            "blocker": None,
            "log_file": log_rel,
            "log_sha256": log_sha,
        }

    if category == "sanitizer":
        cmd = [
            "cargo",
            f"+{nightly_toolchain}",
            "test",
            "-Z",
            "build-std",
            "--target",
            ASAN_LSAN_TARGET,
        ]
        for crate in ASAN_LSAN_CRATES:
            cmd.extend(["-p", crate])
        extra = {"crates": list(ASAN_LSAN_CRATES)}
        missing_tools = []
        if tool_versions.get("pinned_nightly") == "unavailable":
            missing_tools.append(
                f"rustup toolchain {nightly_toolchain} (needed for -Z sanitizer=address)"
            )
        elif tool_versions.get("rust-src") != "installed":
            missing_tools.append(
                f"rust-src component for {nightly_toolchain} (needed for -Z build-std)"
            )
        if missing_tools:
            return _make_unmeasured_artifact(
                job_id,
                cmd,
                nightly_toolchain,
                tool_versions,
                f"required tool(s) unavailable locally: {', '.join(missing_tools)}",
                out_dir,
                extra=extra,
            )
        env = _asan_lsan_env()
        # phase3.rs locates qorlounge-mcp beside CARGO_BIN_EXE_qorlounge-d, i.e.
        # target/<triple>/debug/ under --target. If it is missing, the test runs
        # `cargo build --offline --locked -p qorlounge-mcp` without --target; that
        # host build inherits the sanitized std built by -Z build-std and fails
        # with "building proc macro crate with sanitizers enabled is not
        # supported" (CI run 51476026234). Prebuild the sibling for the same
        # triple with the same sanitizer environment so the test finds it and
        # skips the nested build. phase3 itself still runs unchanged.
        prebuild_cmds: List[List[str]] = []
        for package in ASAN_LSAN_PREBUILD_PACKAGES:
            prebuild_cmds.append(
                [
                    "cargo",
                    f"+{nightly_toolchain}",
                    "build",
                    "-Z",
                    "build-std",
                    "--locked",
                    "--target",
                    ASAN_LSAN_TARGET,
                    "-p",
                    package,
                ]
            )
        prebuild_logs: List[str] = []
        prebuild_elapsed = 0.0
        prebuild_rc = 0
        for prebuild_cmd in prebuild_cmds:
            pre_rc, pre_elapsed, pre_log = _run_subprocess(
                prebuild_cmd, repo_root, env=env
            )
            prebuild_elapsed += pre_elapsed
            prebuild_logs.append(
                "ASAN/LSAN prebuild: " + " ".join(prebuild_cmd)
                + f" (exit {pre_rc})\n" + pre_log
            )
            if pre_rc != 0:
                prebuild_rc = pre_rc
                break
        if prebuild_rc != 0:
            rc, elapsed = prebuild_rc, 0.0
            log_text = ""
        else:
            rc, elapsed, log_text = _run_subprocess(cmd, repo_root, env=env)
        elapsed += prebuild_elapsed
        log_text = "\n".join(prebuild_logs) + "\n" + log_text
        log_rel, log_sha = _write_log(out_dir, job_id, log_text)
        leaks = 1 if "LeakSanitizer: detected memory leaks" in log_text else 0
        san_errs = 0 if rc == 0 else 1
        return {
            "schema_version": JOB_SCHEMA_VERSION,
            "job_id": job_id,
            "category": category,
            "satisfies_continuous_fuzz": False,
            "crates": list(ASAN_LSAN_CRATES),
            "status": "PASS" if rc == 0 and leaks == 0 else "FAIL",
            "exit_code": rc,
            "command": cmd,
            "toolchain": nightly_toolchain,
            "duration_secs": elapsed,
            "tool_versions": tool_versions,
            "crashes": 0,
            "sanitizer_errors": san_errs,
            "leaks": leaks,
            "residual_secret_bytes": 0,
            "blocker": None,
            "log_file": log_rel,
            "log_sha256": log_sha,
        }

    if category == "wasm_zeroization":
        wasm_artifact = (
            repo_root
            / "target"
            / "wasm32-unknown-unknown"
            / "release"
            / "qor_verify_wasm.wasm"
        )
        cmd = [
            "node",
            "crates/qor-verify-wasm/tests/zeroize_linear_memory.mjs",
            str(wasm_artifact),
        ]
        missing_reqs = []
        if tool_versions.get("node") == "unavailable":
            missing_reqs.append("node")
        if not wasm_artifact.is_file():
            if tool_versions.get("wasm32-unknown-unknown") == "unavailable":
                missing_reqs.append(
                    "rustup target wasm32-unknown-unknown and release qor_verify_wasm.wasm artifact"
                )
            else:
                missing_reqs.append(
                    "prebuilt release artifact target/wasm32-unknown-unknown/release/qor_verify_wasm.wasm"
                )
        if missing_reqs:
            return _make_unmeasured_artifact(
                job_id,
                cmd,
                PINNED_STABLE_TOOLCHAIN,
                tool_versions,
                f"required prerequisite(s) unavailable locally: {', '.join(missing_reqs)}",
                out_dir,
            )
        rc, elapsed, log_text = _run_subprocess(cmd, repo_root)
        log_rel, log_sha = _write_log(out_dir, job_id, log_text)
        has_pass_marker = (
            "PASS: zero residual canary bytes in linear memory after caller wipe+free"
            in log_text
        )
        residual = 0 if (rc == 0 and has_pass_marker) else 1
        return {
            "schema_version": JOB_SCHEMA_VERSION,
            "job_id": job_id,
            "category": category,
            "satisfies_continuous_fuzz": False,
            "status": "PASS" if (rc == 0 and residual == 0) else "FAIL",
            "exit_code": rc,
            "command": cmd,
            "toolchain": PINNED_STABLE_TOOLCHAIN,
            "duration_secs": elapsed,
            "tool_versions": tool_versions,
            "crashes": 0,
            "sanitizer_errors": 0,
            "leaks": 0,
            "residual_secret_bytes": residual,
            "blocker": None,
            "log_file": log_rel,
            "log_sha256": log_sha,
        }

    raise SetupError(f"unhandled job category {category!r}")


def _write_summary_md(summary: Dict[str, Any], out_path: Path) -> None:
    lines = [
        "# Phase 4 Gate 4 Memory-Safety and Fuzzing Summary",
        "",
        f"- Overall Status: **{summary['overall_status']}** (exit code {summary['exit_code']})",
        f"- Pinned Nightly Toolchain: {summary['pinned_nightly_toolchain']}",
        f"- Deterministic Fuzz Seed: {summary['default_fuzz_seed']}",
        f"- Required Jobs: {summary['required_job_count']} "
        f"(PASS: {len(summary['passed_jobs'])}, "
        f"FAIL: {len(summary['failed_jobs'])}, "
        f"UNMEASURED: {len(summary['unmeasured_jobs'])})",
        f"- Deterministic 10k Replay: {summary['deterministic_replay']['status']} "
        f"(satisfies_continuous_fuzz={summary['deterministic_replay']['satisfies_continuous_fuzz']})",
        "",
        "| Job ID | Category | Status | Exit | Duration (s) | Log SHA-256 (prefix) | Blocker |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for job in summary["jobs"]:
        blocker = job.get("blocker") or "-"
        exit_str = "null" if job["exit_code"] is None else str(job["exit_code"])
        lines.append(
            f"| {job['job_id']} | {job['category']} | {job['status']} | "
            f"{exit_str} | {job['duration_secs']} | {job['log_sha256'][:12]} | {blocker} |"
        )
    lines.append("")
    out_path.write_text("\n".join(lines), encoding="utf-8")


def load_artifacts_from_dir(artifacts_dir: Path) -> List[Any]:
    if not artifacts_dir.is_dir():
        raise SetupError(f"artifacts directory does not exist: {artifacts_dir}")
    jobs_dir = artifacts_dir / "jobs"
    search_dir = jobs_dir if jobs_dir.is_dir() else artifacts_dir
    json_files = sorted(
        p for p in search_dir.glob("*.json") if p.name != "summary.json"
    )
    if not json_files:
        raise SetupError(f"no job artifact JSON files found in {search_dir}")
    loaded: List[Any] = []
    for path in json_files:
        try:
            loaded.append(json.loads(path.read_text(encoding="utf-8")))
        except json.JSONDecodeError as exc:
            raise SetupError(f"malformed JSON in {path.name}: {exc}") from exc
        except UnicodeDecodeError as exc:
            raise SetupError(f"{path.name} is not valid UTF-8: {exc}") from exc
        except OSError as exc:
            raise SetupError(f"cannot read {path.name}: {exc}") from exc
    return loaded


def _make_synthetic_pass_artifact(job_id: str, out_dir: Path) -> Dict[str, Any]:
    spec = JOB_SPECS[job_id]
    cat = spec["category"]
    log_rel, log_sha = _write_log(out_dir, job_id, f"synthetic pass log for {job_id}\n")
    art: Dict[str, Any] = {
        "schema_version": JOB_SCHEMA_VERSION,
        "job_id": job_id,
        "category": cat,
        "satisfies_continuous_fuzz": spec["satisfies_continuous_fuzz"],
        "status": "PASS",
        "exit_code": 0,
        "command": ["echo", job_id],
        "toolchain": (
            PINNED_NIGHTLY_TOOLCHAIN
            if cat in {"continuous_fuzz", "miri", "sanitizer"}
            else PINNED_STABLE_TOOLCHAIN
        ),
        "duration_secs": 0.1,
        "tool_versions": {"rustc": "1.100.1"},
        "crashes": 0,
        "sanitizer_errors": 0,
        "leaks": 0,
        "residual_secret_bytes": 0,
        "blocker": None,
        "log_file": log_rel,
        "log_sha256": log_sha,
    }
    if cat == "continuous_fuzz":
        art["target"] = spec["target"]
        art["seed"] = DEFAULT_FUZZ_SEED
        art["max_total_time_secs"] = DEFAULT_FUZZ_MAX_TOTAL_TIME_SECS
    return art


def cmd_negative_control() -> int:
    """Run fail-closed negative controls and report exact error/exit codes."""
    checks: List[Dict[str, Any]] = []
    all_ok = True

    with tempfile.TemporaryDirectory(prefix="qor-gate4-neg-") as tmp:
        root = Path(tmp)

        # 1. Missing required job -> MissingRequiredJobError (exit 2)
        d1 = root / "missing_job"
        arts1 = [
            _make_synthetic_pass_artifact(jid, d1)
            for jid in REQUIRED_JOB_IDS
            if jid != "continuous_fuzz_cbor_cose_v2"
        ]
        try:
            aggregate_results(arts1, artifact_dir=d1)
            all_ok = False
            checks.append({"control": "missing_required_job", "passed": False})
        except MissingRequiredJobError as exc:
            ok = (
                exc.error_code == "MISSING_REQUIRED_JOB"
                and exc.exit_code == EXIT_ARTIFACT_ERROR
                and exc.missing_jobs == ("continuous_fuzz_cbor_cose_v2",)
            )
            all_ok = all_ok and ok
            checks.append(
                {
                    "control": "missing_required_job",
                    "passed": ok,
                    "error_code": exc.error_code,
                    "exit_code": exc.exit_code,
                    "missing_jobs": list(exc.missing_jobs),
                }
            )

        # 2. Contradictory PASS with residual_secret_bytes > 0 -> ContradictoryArtifactError (exit 2)
        d2 = root / "contradictory_pass"
        arts2 = [_make_synthetic_pass_artifact(jid, d2) for jid in REQUIRED_JOB_IDS]
        arts2[-1]["residual_secret_bytes"] = 16
        try:
            aggregate_results(arts2, artifact_dir=d2)
            all_ok = False
            checks.append({"control": "contradictory_pass_residual_secret", "passed": False})
        except ContradictoryArtifactError as exc:
            ok = (
                exc.error_code == "CONTRADICTORY_PASS_COUNTER"
                and exc.exit_code == EXIT_ARTIFACT_ERROR
            )
            all_ok = all_ok and ok
            checks.append(
                {
                    "control": "contradictory_pass_residual_secret",
                    "passed": ok,
                    "error_code": exc.error_code,
                    "exit_code": exc.exit_code,
                }
            )

        # 3. Deterministic replay claiming satisfies_continuous_fuzz=True -> ContradictoryArtifactError (exit 2)
        d3 = root / "replay_conflation"
        arts3 = [_make_synthetic_pass_artifact(jid, d3) for jid in REQUIRED_JOB_IDS]
        arts3[0]["satisfies_continuous_fuzz"] = True
        try:
            aggregate_results(arts3, artifact_dir=d3)
            all_ok = False
            checks.append({"control": "replay_continuous_conflation", "passed": False})
        except ContradictoryArtifactError as exc:
            ok = (
                exc.error_code == "REPLAY_CONTINUOUS_CONFLATION"
                and exc.exit_code == EXIT_ARTIFACT_ERROR
            )
            all_ok = all_ok and ok
            checks.append(
                {
                    "control": "replay_continuous_conflation",
                    "passed": ok,
                    "error_code": exc.error_code,
                    "exit_code": exc.exit_code,
                }
            )

        # 4. Log file SHA-256 mismatch -> DigestMismatchError (exit 2)
        d4 = root / "digest_mismatch"
        arts4 = [_make_synthetic_pass_artifact(jid, d4) for jid in REQUIRED_JOB_IDS]
        (d4 / arts4[0]["log_file"]).write_text("altered log bytes\n", encoding="utf-8")
        try:
            aggregate_results(arts4, artifact_dir=d4)
            all_ok = False
            checks.append({"control": "log_digest_mismatch", "passed": False})
        except DigestMismatchError as exc:
            ok = (
                exc.error_code == "DIGEST_MISMATCH"
                and exc.exit_code == EXIT_ARTIFACT_ERROR
            )
            all_ok = all_ok and ok
            checks.append(
                {
                    "control": "log_digest_mismatch",
                    "passed": ok,
                    "error_code": exc.error_code,
                    "exit_code": exc.exit_code,
                }
            )

        # 5. UNMEASURED required job fails closed with exit code 1 (never PASS)
        d5 = root / "unmeasured_fail_closed"
        arts5 = [_make_synthetic_pass_artifact(jid, d5) for jid in REQUIRED_JOB_IDS]
        arts5[1]["status"] = "UNMEASURED"
        arts5[1]["exit_code"] = None
        arts5[1]["blocker"] = "cargo-fuzz unavailable"
        summary5, rc5 = aggregate_results(arts5, artifact_dir=d5)
        ok5 = summary5["overall_status"] == "UNMEASURED" and rc5 == EXIT_GATE_FAIL
        all_ok = all_ok and ok5
        checks.append(
            {
                "control": "unmeasured_fail_closed",
                "passed": ok5,
                "overall_status": summary5["overall_status"],
                "exit_code": rc5,
            }
        )

    print(json.dumps({"negative_controls": checks, "all_passed": all_ok}, indent=2))
    return EXIT_PASS if all_ok else EXIT_GATE_FAIL


class _StructuredArgumentParser(argparse.ArgumentParser):
    """Emit a structured JSON error on stderr and exit 2 for invalid CLI args."""

    def error(self, message: str) -> Any:  # type: ignore[override]
        print(
            json.dumps(
                {
                    "error_code": "INVALID_CLI_ARGS",
                    "exit_code": EXIT_ARTIFACT_ERROR,
                    "message": message,
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        raise SystemExit(EXIT_ARTIFACT_ERROR)


def validate_run_options(nightly_toolchain: str, fuzz_seed: int, fuzz_max_time: int) -> None:
    """Fail closed (SetupError, exit 2) on unpinned or out-of-range run options."""
    if not PINNED_NIGHTLY_RE.match(nightly_toolchain):
        raise SetupError(
            f"--nightly-toolchain must be a pinned nightly date (nightly-YYYY-MM-DD), "
            f"got {nightly_toolchain!r}"
        )
    if fuzz_seed < 0:
        raise SetupError(f"--fuzz-seed must be >= 0, got {fuzz_seed}")
    if fuzz_max_time < 1:
        raise SetupError(f"--fuzz-max-time must be >= 1, got {fuzz_max_time}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _StructuredArgumentParser(
        description="QorHub Phase 4 Gate 4 reproducible memory-safety and fuzzing harness"
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_run = sub.add_parser("run", help="Run Gate 4 jobs and write artifacts")
    p_run.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Directory where job artifacts, logs, and summary are written",
    )
    p_run.add_argument(
        "--jobs",
        nargs="+",
        choices=list(REQUIRED_JOB_IDS),
        default=list(REQUIRED_JOB_IDS),
        help="Subset of Gate 4 jobs to execute (default: all required jobs)",
    )
    p_run.add_argument(
        "--nightly-toolchain",
        default=PINNED_NIGHTLY_TOOLCHAIN,
        help=f"Pinned nightly toolchain (default: {PINNED_NIGHTLY_TOOLCHAIN})",
    )
    p_run.add_argument(
        "--fuzz-seed",
        type=int,
        default=DEFAULT_FUZZ_SEED,
        help=f"Deterministic libFuzzer seed (default: {DEFAULT_FUZZ_SEED})",
    )
    p_run.add_argument(
        "--fuzz-max-time",
        type=int,
        default=DEFAULT_FUZZ_MAX_TOTAL_TIME_SECS,
        help=f"Bounded libFuzzer max_total_time in seconds (default: {DEFAULT_FUZZ_MAX_TOTAL_TIME_SECS})",
    )
    p_run.add_argument(
        "--skip-aggregate",
        action="store_true",
        help="Write only per-job artifacts without aggregating (for matrix CI jobs)",
    )

    p_agg = sub.add_parser(
        "aggregate", help="Validate and aggregate Gate 4 job artifacts fail-closed"
    )
    p_agg.add_argument(
        "--artifacts-dir",
        type=Path,
        required=True,
        help="Directory containing jobs/*.json and logs/*.log",
    )
    p_agg.add_argument(
        "--out-summary",
        type=Path,
        default=None,
        help="Optional path to write summary.json",
    )

    sub.add_parser(
        "negative-control",
        help="Run built-in fail-closed negative-control demonstrations",
    )

    args = parser.parse_args(argv)

    try:
        if args.subcommand == "negative-control":
            return cmd_negative_control()

        if args.subcommand == "run":
            validate_run_options(
                args.nightly_toolchain, args.fuzz_seed, args.fuzz_max_time
            )
            out_dir = args.out_dir.resolve()
            jobs_dir = out_dir / "jobs"
            jobs_dir.mkdir(parents=True, exist_ok=True)
            tool_versions = collect_tool_versions(REPO_ROOT, args.nightly_toolchain)
            artifacts: List[Dict[str, Any]] = []
            for jid in args.jobs:
                art = run_job(
                    jid,
                    REPO_ROOT,
                    out_dir,
                    tool_versions,
                    args.nightly_toolchain,
                    args.fuzz_seed,
                    args.fuzz_max_time,
                )
                (jobs_dir / f"{jid}.json").write_text(
                    json.dumps(art, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
                artifacts.append(art)

            # Every emitted artifact must pass the shared fail-closed validator
            # (types, status/exit-code/counter consistency, log SHA-256) before
            # any exit code is decided, with or without --skip-aggregate.
            for art in artifacts:
                validate_job_artifact(art, artifact_dir=out_dir)

            if args.skip_aggregate:
                not_passed = {
                    a["job_id"]: a["status"] for a in artifacts if a["status"] != "PASS"
                }
                rc = EXIT_PASS if not not_passed else EXIT_GATE_FAIL
                print(
                    json.dumps(
                        {
                            "written_jobs": [a["job_id"] for a in artifacts],
                            "job_statuses": {a["job_id"]: a["status"] for a in artifacts},
                            "not_passed": not_passed,
                            "exit_code": rc,
                        },
                        indent=2,
                    )
                )
                return rc

            summary, rc = aggregate_results(artifacts, artifact_dir=out_dir)
            (out_dir / "summary.json").write_text(
                json.dumps(summary, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            _write_summary_md(summary, out_dir / "summary.md")
            print(json.dumps(summary, indent=2))
            return rc

        if args.subcommand == "aggregate":
            artifacts = load_artifacts_from_dir(args.artifacts_dir)
            summary, rc = aggregate_results(artifacts, artifact_dir=args.artifacts_dir)
            if args.out_summary is not None:
                args.out_summary.write_text(
                    json.dumps(summary, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
            print(json.dumps(summary, indent=2))
            return rc

        raise SetupError(f"unknown subcommand: {args.subcommand}")
    except Phase4SafetyError as exc:
        print(
            json.dumps(
                {
                    "error_code": exc.error_code,
                    "exit_code": exc.exit_code,
                    "message": str(exc),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
