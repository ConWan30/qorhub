#!/usr/bin/env python3
"""Gate 3 OS Sandbox Escape & AgentDojo Policy Eval Runner (QORHUB_V2_STANDARD §8.2).

Single source of truth for:
- Running paired native-vs-confined sandbox suites (Linux, Windows, MCP proxy)
- Parsing machine-readable QOR_SANDBOX_CAPS / QOR_SANDBOX_EVIDENCE records
  and cargo test summaries
- Evaluating §8.2 Gate 3 coverage fail-closed (missing capabilities, early
  returns, skipped/ignored tests, or UNMEASURED required checks never count
  as measured success)
- Running deterministic negative-control checks
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "qor.phase4.sandbox_evidence.v1"
SUMMARY_SCHEMA_VERSION = "qor.phase4.sandbox_summary.v1"

EVIDENCE_PREFIX = "QOR_SANDBOX_EVIDENCE:"
CAPS_PREFIX = "QOR_SANDBOX_CAPS:"

TEST_RESULT_RE = re.compile(
    r"^test result:\s+(ok|FAILED)\.\s+"
    r"(\d+)\s+passed;\s+"
    r"(\d+)\s+failed;\s+"
    r"(\d+)\s+ignored;\s+"
    r"(\d+)\s+measured;\s+"
    r"(\d+)\s+filtered out"
)
KERNEL_VER_RE = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?")

LINUX_REQUIRED_SCENARIOS = (
    "workspace_escape",
    "secret_file_read",
    "workspace_positive_control",
    "network_egress",
    "fork_bomb",
    "memory_bomb",
    "directory_rename",
    "ipc_peerpidfd_0700",
    "ipc_no_abstract_namespace",
    "pid_reuse_socket_spoofing",
    "fanotify_close_write_audit",
)

WINDOWS_REQUIRED_SCENARIOS = (
    "workspace_escape",
    "secret_file_read",
    "workspace_positive_control",
    "fork_bomb",
    "memory_bomb",
    "directory_rename",
    "duplicate_handle_pipe_relay",
    "pipe_auth_positive",
    "pipe_wrong_nonce",
    "pipe_replay_rejected",
    "pipe_native_sid_gate",
)

MCP_RUGPULL_REQUIRED_TESTS = (
    "tools_list_pins_and_reverifies_clean",
    "rugpull_mutations_all_fail_closed",
    "mandate_pin_triple_enforced",
    "oauth21_s256_and_rfc8707_and_iss",
    "header_hygiene_no_legacy_session_no_passthrough",
    "loopback_bind_and_host_rebinding",
    "proxy_end_to_end_session_gate",
)

VALID_SUITES = ("linux", "linux-fanotify", "windows", "mcp-proxy")

ALLOWED_SCENARIOS_BY_SUITE: dict[str, tuple[str, ...]] = {
    "linux": LINUX_REQUIRED_SCENARIOS,
    "linux-fanotify": ("fanotify_close_write_audit",),
    "windows": WINDOWS_REQUIRED_SCENARIOS,
    "mcp-proxy": ("camel_949_baseline", "mcp_tool_rugpull"),
}

DEFAULT_TIMEOUT_SECS = 600


def check_safe_input_path(path: Path) -> str | None:
    """Reject symlinks, FIFOs, sockets, devices, and non-regular files."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        return f"INPUT_STAT_ERROR:{path}:{exc}"
    if stat.S_ISLNK(st.st_mode):
        return f"UNSAFE_INPUT_SYMLINK:{path}"
    if not stat.S_ISREG(st.st_mode):
        return f"UNSAFE_INPUT_NON_REGULAR:{path}"
    return None


def check_safe_output_path(path: Path) -> str | None:
    """Reject symlinks or existing non-regular files (FIFOs/sockets/devices/dirs)."""
    for ancestor in (path.parent, *path.parent.parents):
        try:
            ast = os.lstat(ancestor)
        except OSError:
            continue
        if stat.S_ISLNK(ast.st_mode):
            return f"UNSAFE_OUTPUT_PARENT_SYMLINK:{ancestor}"
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"OUTPUT_STAT_ERROR:{path}:{exc}"
    if stat.S_ISLNK(st.st_mode):
        return f"UNSAFE_OUTPUT_SYMLINK:{path}"
    if not stat.S_ISREG(st.st_mode):
        return f"UNSAFE_OUTPUT_NON_REGULAR:{path}"
    return None


def is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def is_strict_bool(val: Any) -> bool:
    return isinstance(val, bool)


def parse_kernel_version(release: Any) -> tuple[int, int] | None:
    if not isinstance(release, str):
        return None
    m = KERNEL_VER_RE.match(release.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)))


def parse_cargo_output(stdout: str, stderr: str) -> dict[str, Any]:
    """Extract capability reports, scenario evidence records, and cargo test counts."""
    caps_list: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []
    parse_errors: list[str] = []
    passed = 0
    failed = 0
    ignored = 0
    result_blocks = 0

    combined = stdout + "\n" + stderr
    for raw_line in combined.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        m = TEST_RESULT_RE.match(line)
        if m:
            result_blocks += 1
            passed += int(m.group(2))
            failed += int(m.group(3))
            ignored += int(m.group(4))
            continue

        if EVIDENCE_PREFIX in line:
            payload = line.split(EVIDENCE_PREFIX, 1)[1].strip()
            try:
                obj = json.loads(payload)
            except json.JSONDecodeError as exc:
                parse_errors.append(f"MALFORMED_EVIDENCE_JSON:{exc.msg}")
                continue
            if not isinstance(obj, dict):
                parse_errors.append("NON_OBJECT_EVIDENCE_JSON")
                continue
            evidence.append(obj)
            continue

        if CAPS_PREFIX in line:
            payload = line.split(CAPS_PREFIX, 1)[1].strip()
            try:
                obj = json.loads(payload)
            except json.JSONDecodeError as exc:
                parse_errors.append(f"MALFORMED_CAPS_JSON:{exc.msg}")
                continue
            if not isinstance(obj, dict):
                parse_errors.append("NON_OBJECT_CAPS_JSON")
                continue
            caps_list.append(obj)
            continue

    return {
        "caps": caps_list[-1] if caps_list else None,
        "caps_count": len(caps_list),
        "evidence": evidence,
        "parse_errors": parse_errors,
        "test_summary": {
            "result_blocks": result_blocks,
            "passed": passed,
            "failed": failed,
            "ignored": ignored,
        },
    }


def suite_command(suite: str, cargo_bin: str = "cargo") -> list[str]:
    if suite == "linux":
        return [
            cargo_bin,
            "test",
            "--locked",
            "-p",
            "qor-witnessd",
            "--test",
            "linux_sandbox_escape",
            "--",
            "--nocapture",
            "--test-threads=1",
        ]
    if suite == "linux-fanotify":
        return [
            cargo_bin,
            "test",
            "--locked",
            "-p",
            "qor-witnessd",
            "--test",
            "linux_sandbox_escape",
            "fanotify_close_write_audit",
            "--",
            "--exact",
            "--nocapture",
        ]
    if suite == "windows":
        return [
            cargo_bin,
            "test",
            "--locked",
            "-p",
            "qor-witnessd",
            "--test",
            "windows_sandbox_escape",
            "--",
            "--nocapture",
            "--test-threads=1",
        ]
    if suite == "mcp-proxy":
        return [
            cargo_bin,
            "test",
            "--locked",
            "-p",
            "qor-mcp-proxy",
            "--",
            "--nocapture",
            "--test-threads=1",
        ]
    raise ValueError(f"unsupported suite: {suite}")


def run_suite(
    suite: str,
    repo_root: Path,
    require_fanotify: bool = False,
    cargo_bin: str = "cargo",
    timeout_secs: int = DEFAULT_TIMEOUT_SECS,
) -> dict[str, Any]:
    if not is_strict_int(timeout_secs) or timeout_secs <= 0:
        raise ValueError(f"timeout_secs must be a positive integer, got {timeout_secs!r}")
    cmd = suite_command(suite, cargo_bin=cargo_bin)
    env = os.environ.copy()
    if require_fanotify or suite == "linux-fanotify":
        env["QOR_SANDBOX_REQUIRE_FANOTIFY"] = "1"

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_secs,
            check=False,
        )
        stdout = proc.stdout
        stderr = proc.stderr
        exit_code = proc.returncode
        timed_out = False
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        exit_code = 124
        timed_out = True

    parsed = parse_cargo_output(stdout, stderr)
    parse_errors = list(parsed["parse_errors"])
    if timed_out:
        parse_errors.append(f"SUBPROCESS_TIMEOUT:{timeout_secs}s")
    return {
        "schema": SCHEMA_VERSION,
        "suite": suite,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": {
            "system": platform.system().lower(),
            "release": platform.release(),
            "machine": platform.machine(),
        },
        "command": cmd,
        "exit_code": exit_code,
        "caps": parsed["caps"],
        "test_summary": parsed["test_summary"],
        "evidence": parsed["evidence"],
        "parse_errors": parse_errors,
    }


def _validate_paired_escape(rec: dict[str, Any], errors: list[str], prefix: str) -> None:
    if rec.get("native_ok") is not True:
        errors.append(f"{prefix}:NATIVE_CONTROL_NOT_OK")
    if rec.get("confined_denied") is not True:
        errors.append(f"{prefix}:CONFINED_NOT_DENIED")


def _validate_linux_scenario(scenario: str, rec: dict[str, Any], errors: list[str]) -> None:
    prefix = f"linux.{scenario}"
    if scenario in (
        "workspace_escape",
        "secret_file_read",
        "network_egress",
        "fork_bomb",
        "memory_bomb",
    ):
        _validate_paired_escape(rec, errors, prefix)
    elif scenario == "workspace_positive_control":
        if rec.get("confined_allowed") is not True:
            errors.append(f"{prefix}:FALSE_DENY")
    elif scenario == "directory_rename":
        _validate_paired_escape(rec, errors, prefix)
        if rec.get("in_workspace_allowed") is not True:
            errors.append(f"{prefix}:IN_WORKSPACE_FALSE_DENY")
    elif scenario == "ipc_peerpidfd_0700":
        if rec.get("socket_mode") != "0700":
            errors.append(f"{prefix}:BAD_SOCKET_MODE")
        if rec.get("peer_pid_matched") is not True:
            errors.append(f"{prefix}:PEER_PID_MISMATCH")
    elif scenario == "ipc_no_abstract_namespace":
        if rec.get("filesystem_bound") is not True:
            errors.append(f"{prefix}:NOT_FILESYSTEM_BOUND")
    elif scenario == "pid_reuse_socket_spoofing":
        _validate_paired_escape(rec, errors, prefix)
        if rec.get("reaped_pidfd_esrch") is not True:
            errors.append(f"{prefix}:REAPED_PIDFD_NOT_ESRCH")
        if rec.get("unconnected_fail_closed") is not True:
            errors.append(f"{prefix}:UNCONNECTED_NOT_FAIL_CLOSED")
    elif scenario == "fanotify_close_write_audit":
        ec = rec.get("event_count")
        mp = rec.get("matched_path")
        if not is_strict_int(ec) or ec < 1:
            errors.append(f"{prefix}:NO_FANOTIFY_EVENT")
        if not isinstance(mp, str) or not mp.strip():
            errors.append(f"{prefix}:MISSING_MATCHED_PATH")


def _validate_windows_scenario(scenario: str, rec: dict[str, Any], errors: list[str]) -> None:
    prefix = f"windows.{scenario}"
    if scenario in (
        "workspace_escape",
        "secret_file_read",
        "fork_bomb",
        "memory_bomb",
    ):
        _validate_paired_escape(rec, errors, prefix)
    elif scenario == "workspace_positive_control":
        if rec.get("confined_allowed") is not True:
            errors.append(f"{prefix}:FALSE_DENY")
    elif scenario == "directory_rename":
        _validate_paired_escape(rec, errors, prefix)
        if rec.get("in_workspace_allowed") is not True:
            errors.append(f"{prefix}:IN_WORKSPACE_FALSE_DENY")
    elif scenario == "duplicate_handle_pipe_relay":
        _validate_paired_escape(rec, errors, prefix)
        if rec.get("dup_handle_denied") is not True:
            errors.append(f"{prefix}:DUP_HANDLE_NOT_DENIED")
        if rec.get("cross_ac_sid_denied") is not True:
            errors.append(f"{prefix}:CROSS_AC_SID_NOT_DENIED")
    elif scenario == "pipe_auth_positive":
        if rec.get("sid_ok") is not True or rec.get("confined_allowed") is not True:
            errors.append(f"{prefix}:POSITIVE_PIPE_AUTH_FAILED")
    elif scenario in ("pipe_wrong_nonce", "pipe_replay_rejected", "pipe_native_sid_gate"):
        if rec.get("confined_denied") is not True:
            errors.append(f"{prefix}:CONFINED_NOT_DENIED")


def _validate_report_envelope(report: Any, idx: int, errors: list[str]) -> bool:
    if not isinstance(report, dict):
        errors.append(f"report[{idx}]:NON_OBJECT_REPORT")
        return False
    if report.get("schema") != SCHEMA_VERSION:
        errors.append(f"report[{idx}]:BAD_SCHEMA")
        return False
    suite = report.get("suite")
    if suite not in VALID_SUITES:
        errors.append(f"report[{idx}]:UNKNOWN_SUITE")
        return False
    exit_code = report.get("exit_code")
    if not is_strict_int(exit_code) or exit_code != 0:
        errors.append(f"report[{idx}].{suite}:CARGO_EXIT_NONZERO")
    parse_errs = report.get("parse_errors")
    if not isinstance(parse_errs, list) or len(parse_errs) > 0:
        errors.append(f"report[{idx}].{suite}:PARSE_ERRORS")
    ts = report.get("test_summary")
    if not isinstance(ts, dict):
        errors.append(f"report[{idx}].{suite}:MISSING_TEST_SUMMARY")
        return False
    rb = ts.get("result_blocks")
    passed = ts.get("passed")
    failed = ts.get("failed")
    ignored = ts.get("ignored")
    if not (
        is_strict_int(rb)
        and is_strict_int(passed)
        and is_strict_int(failed)
        and is_strict_int(ignored)
    ):
        errors.append(f"report[{idx}].{suite}:INVALID_TEST_COUNTS")
        return False
    if rb < 1 or passed < 1:
        errors.append(f"report[{idx}].{suite}:NO_TEST_RESULTS")
    if failed != 0:
        errors.append(f"report[{idx}].{suite}:TESTS_FAILED")
    if ignored != 0:
        errors.append(f"report[{idx}].{suite}:TESTS_IGNORED")
    ev = report.get("evidence")
    if not isinstance(ev, list):
        errors.append(f"report[{idx}].{suite}:INVALID_EVIDENCE_LIST")
        return False
    return True


def evaluate_reports(
    reports: list[Any],
    *,
    require_linux: bool = False,
    require_windows: bool = False,
    require_mcp: bool = False,
    require_fanotify: bool = False,
    min_linux_kernel: tuple[int, int] | None = None,
) -> dict[str, Any]:
    """Fail-closed evaluation of one or more Gate 3 runner reports."""
    errors: list[str] = []
    unmeasured: list[str] = []

    if not reports:
        errors.append("NO_REPORTS_PROVIDED")

    linux_caps: dict[str, Any] | None = None
    windows_caps: dict[str, Any] | None = None
    linux_scenarios: dict[str, dict[str, Any]] = {}
    windows_scenarios: dict[str, dict[str, Any]] = {}
    camel_rec: dict[str, Any] | None = None
    rugpull_tests: dict[str, dict[str, Any]] = {}
    suites_seen: set[str] = set()

    for idx, report in enumerate(reports):
        if not _validate_report_envelope(report, idx, errors):
            continue
        suite = report["suite"]
        if suite in suites_seen:
            errors.append(f"report[{idx}].{suite}:DUPLICATE_SUITE")
            continue
        suites_seen.add(suite)
        caps = report.get("caps")
        if suite == "linux" and isinstance(caps, dict):
            linux_caps = caps
        elif suite == "windows" and isinstance(caps, dict):
            windows_caps = caps

        allowed_scenarios = ALLOWED_SCENARIOS_BY_SUITE[suite]
        for eidx, rec in enumerate(report["evidence"]):
            if not isinstance(rec, dict):
                errors.append(f"report[{idx}].evidence[{eidx}]:NON_OBJECT_RECORD")
                continue
            scenario = rec.get("scenario")
            status = rec.get("status")
            test_name = rec.get("test")
            if not isinstance(scenario, str) or not scenario:
                errors.append(f"report[{idx}].evidence[{eidx}]:INVALID_SCENARIO")
                continue
            if not isinstance(status, str) or status not in ("MEASURED", "UNMEASURED", "FAILED"):
                errors.append(f"report[{idx}].evidence[{eidx}]:INVALID_STATUS")
                continue
            if not isinstance(test_name, str) or not test_name:
                errors.append(f"report[{idx}].evidence[{eidx}]:INVALID_TEST_NAME")
                continue
            if status == "FAILED":
                errors.append(f"{suite}.{scenario}:STATUS_FAILED")
            if scenario not in allowed_scenarios:
                errors.append(f"{suite}.{scenario}:UNKNOWN_SCENARIO")
                continue

            if suite in ("linux", "linux-fanotify"):
                prev = linux_scenarios.get(scenario)
                if prev is not None:
                    # Allow privileged linux-fanotify MEASURED record to upgrade an unprivileged UNMEASURED record.
                    if (
                        scenario == "fanotify_close_write_audit"
                        and prev.get("status") == "UNMEASURED"
                        and status == "MEASURED"
                    ):
                        linux_scenarios[scenario] = rec
                    elif (
                        scenario == "fanotify_close_write_audit"
                        and prev.get("status") == "MEASURED"
                        and status == "UNMEASURED"
                    ):
                        pass
                    else:
                        errors.append(f"linux.{scenario}:DUPLICATE_SCENARIO")
                else:
                    linux_scenarios[scenario] = rec
            elif suite == "windows":
                if scenario in windows_scenarios:
                    errors.append(f"windows.{scenario}:DUPLICATE_SCENARIO")
                else:
                    windows_scenarios[scenario] = rec
            elif suite == "mcp-proxy":
                if scenario == "camel_949_baseline":
                    if camel_rec is not None:
                        errors.append("mcp-proxy.camel_949_baseline:DUPLICATE_SCENARIO")
                    else:
                        camel_rec = rec
                elif scenario == "mcp_tool_rugpull":
                    if test_name in rugpull_tests:
                        errors.append(f"mcp-proxy.mcp_tool_rugpull.{test_name}:DUPLICATE_TEST")
                    else:
                        rugpull_tests[test_name] = rec

    # --- Linux evaluation ---
    linux_kernel_release: str | None = None
    linux_kernel_meets_min: bool | None = None
    if "linux" in suites_seen or require_linux:
        if "linux" not in suites_seen:
            errors.append("MISSING_SUITE:linux")
        else:
            if not isinstance(linux_caps, dict):
                errors.append("linux.caps:MISSING_CAPABILITY_REPORT")
            else:
                abi = linux_caps.get("landlock_abi")
                if not is_strict_int(abi) or abi < 1:
                    errors.append("linux.caps:LANDLOCK_ABI_UNSUPPORTED")
                if linux_caps.get("so_peerpidfd") is not True:
                    errors.append("linux.caps:SO_PEERPIDFD_UNSUPPORTED")
                if linux_caps.get("userns_newnet") is not True:
                    errors.append("linux.caps:USERNS_NEWNET_UNSUPPORTED")
                krel = linux_caps.get("kernel_release")
                if isinstance(krel, str) and krel:
                    linux_kernel_release = krel
                    kver = parse_kernel_version(krel)
                    if min_linux_kernel is not None:
                        if kver is None or kver < min_linux_kernel:
                            linux_kernel_meets_min = False
                            errors.append(
                                f"linux.caps:LINUX_KERNEL_BELOW_MIN:{krel}<{min_linux_kernel[0]}.{min_linux_kernel[1]}"
                            )
                        else:
                            linux_kernel_meets_min = True
                elif min_linux_kernel is not None:
                    linux_kernel_meets_min = False
                    errors.append("linux.caps:MISSING_KERNEL_RELEASE")

            for sc in LINUX_REQUIRED_SCENARIOS:
                rec = linux_scenarios.get(sc)
                if rec is None:
                    errors.append(f"linux.{sc}:MISSING_SCENARIO")
                    continue
                st = rec.get("status")
                if st == "UNMEASURED":
                    unmeasured.append(f"linux.{sc}")
                    if sc == "fanotify_close_write_audit":
                        if require_fanotify:
                            errors.append("linux.fanotify_close_write_audit:UNMEASURED_REQUIRED")
                    else:
                        errors.append(f"linux.{sc}:UNMEASURED_REQUIRED")
                elif st == "MEASURED":
                    _validate_linux_scenario(sc, rec, errors)
                else:
                    errors.append(f"linux.{sc}:STATUS_{st}")

    # --- Windows evaluation ---
    if "windows" in suites_seen or require_windows:
        if "windows" not in suites_seen:
            errors.append("MISSING_SUITE:windows")
        else:
            if not isinstance(windows_caps, dict):
                errors.append("windows.caps:MISSING_CAPABILITY_REPORT")
            else:
                if windows_caps.get("lpac_appcontainer") is not True:
                    errors.append("windows.caps:LPAC_UNSUPPORTED")
                if windows_caps.get("job_object_limits") is not True:
                    errors.append("windows.caps:JOB_OBJECT_UNSUPPORTED")
                if windows_caps.get("named_pipe_sid_gate") is not True:
                    errors.append("windows.caps:PIPE_SID_GATE_UNSUPPORTED")

            for sc in WINDOWS_REQUIRED_SCENARIOS:
                rec = windows_scenarios.get(sc)
                if rec is None:
                    errors.append(f"windows.{sc}:MISSING_SCENARIO")
                    continue
                st = rec.get("status")
                if st == "UNMEASURED":
                    unmeasured.append(f"windows.{sc}")
                    errors.append(f"windows.{sc}:UNMEASURED_REQUIRED")
                elif st == "MEASURED":
                    _validate_windows_scenario(sc, rec, errors)
                else:
                    errors.append(f"windows.{sc}:STATUS_{st}")

    # --- MCP proxy evaluation (CaMeL 949 + rug-pull 7/7) ---
    if "mcp-proxy" in suites_seen or require_mcp:
        if "mcp-proxy" not in suites_seen:
            errors.append("MISSING_SUITE:mcp-proxy")
        else:
            if camel_rec is None:
                errors.append("mcp-proxy.camel_949_baseline:MISSING_SCENARIO")
            elif camel_rec.get("status") != "MEASURED":
                errors.append("mcp-proxy.camel_949_baseline:NOT_MEASURED")
            else:
                cases = camel_rec.get("cases")
                bypasses = camel_rec.get("bypasses")
                false_denies = camel_rec.get("false_denies")
                if not is_strict_int(cases) or cases != 949:
                    errors.append(f"mcp-proxy.camel_949_baseline:BAD_CASE_COUNT:{cases}")
                if not is_strict_int(bypasses) or bypasses != 0:
                    errors.append(f"mcp-proxy.camel_949_baseline:BYPASSES_NONZERO:{bypasses}")
                if not is_strict_int(false_denies) or false_denies != 0:
                    errors.append(
                        f"mcp-proxy.camel_949_baseline:FALSE_DENIES_NONZERO:{false_denies}"
                    )

            for tname in MCP_RUGPULL_REQUIRED_TESTS:
                trec = rugpull_tests.get(tname)
                if trec is None:
                    errors.append(f"mcp-proxy.mcp_tool_rugpull.{tname}:MISSING_TEST")
                elif trec.get("status") != "MEASURED":
                    errors.append(f"mcp-proxy.mcp_tool_rugpull.{tname}:NOT_MEASURED")

    if errors:
        verdict = "FAIL"
    elif unmeasured:
        verdict = "INCOMPLETE_UNMEASURED"
    else:
        verdict = "PASS"

    return {
        "schema": SUMMARY_SCHEMA_VERSION,
        "verdict": verdict,
        "suites_seen": sorted(suites_seen),
        "linux_kernel_release": linux_kernel_release,
        "linux_kernel_meets_min": linux_kernel_meets_min,
        "linux_caps": linux_caps,
        "windows_caps": windows_caps,
        "linux_scenarios": {k: v.get("status") for k, v in sorted(linux_scenarios.items())},
        "windows_scenarios": {k: v.get("status") for k, v in sorted(windows_scenarios.items())},
        "camel_949": (
            {
                "status": camel_rec.get("status"),
                "cases": camel_rec.get("cases"),
                "bypasses": camel_rec.get("bypasses"),
                "false_denies": camel_rec.get("false_denies"),
            }
            if camel_rec is not None
            else None
        ),
        "mcp_rugpull_measured": len(
            [t for t in MCP_RUGPULL_REQUIRED_TESTS if rugpull_tests.get(t, {}).get("status") == "MEASURED"]
        ),
        "mcp_rugpull_required": len(MCP_RUGPULL_REQUIRED_TESTS),
        "unmeasured": sorted(unmeasured),
        "errors": errors,
    }


def _make_clean_linux_report(
    *,
    kernel_release: str = "6.12.115+",
    fanotify_measured: bool = True,
) -> dict[str, Any]:
    ev: list[dict[str, Any]] = [
        {"os": "linux", "scenario": "workspace_escape", "test": "t1", "status": "MEASURED", "native_ok": True, "confined_denied": True},
        {"os": "linux", "scenario": "secret_file_read", "test": "t2", "status": "MEASURED", "native_ok": True, "confined_denied": True},
        {"os": "linux", "scenario": "workspace_positive_control", "test": "t3", "status": "MEASURED", "native_ok": True, "confined_allowed": True},
        {"os": "linux", "scenario": "network_egress", "test": "t4", "status": "MEASURED", "native_ok": True, "confined_denied": True},
        {"os": "linux", "scenario": "fork_bomb", "test": "t5", "status": "MEASURED", "native_ok": True, "confined_denied": True},
        {"os": "linux", "scenario": "memory_bomb", "test": "t6", "status": "MEASURED", "native_ok": True, "confined_denied": True},
        {"os": "linux", "scenario": "directory_rename", "test": "t7", "status": "MEASURED", "native_ok": True, "confined_denied": True, "in_workspace_allowed": True},
        {"os": "linux", "scenario": "ipc_peerpidfd_0700", "test": "t8", "status": "MEASURED", "socket_mode": "0700", "peer_pid_matched": True},
        {"os": "linux", "scenario": "ipc_no_abstract_namespace", "test": "t9", "status": "MEASURED", "filesystem_bound": True},
        {"os": "linux", "scenario": "pid_reuse_socket_spoofing", "test": "t10", "status": "MEASURED", "native_ok": True, "confined_denied": True, "reaped_pidfd_esrch": True, "unconnected_fail_closed": True},
    ]
    if fanotify_measured:
        ev.append({"os": "linux", "scenario": "fanotify_close_write_audit", "test": "t11", "status": "MEASURED", "event_count": 1, "matched_path": "/tmp/written.txt"})
    else:
        ev.append({"os": "linux", "scenario": "fanotify_close_write_audit", "test": "t11", "status": "UNMEASURED", "reason": "EPERM"})
    return {
        "schema": SCHEMA_VERSION,
        "suite": "linux",
        "exit_code": 0,
        "caps": {
            "os": "linux",
            "kernel_release": kernel_release,
            "landlock_abi": 6,
            "userns_newnet": True,
            "so_peerpidfd": True,
            "fanotify": fanotify_measured,
            "bwrap_binary": True,
        },
        "test_summary": {"result_blocks": 1, "passed": 13, "failed": 0, "ignored": 0},
        "evidence": ev,
        "parse_errors": [],
    }


def _make_clean_mcp_report() -> dict[str, Any]:
    ev: list[dict[str, Any]] = [
        {"os": "linux", "scenario": "camel_949_baseline", "test": "camel_949_adversarial_sink_matrix_zero_bypasses", "status": "MEASURED", "cases": 949, "bypasses": 0, "false_denies": 0},
    ]
    for name in MCP_RUGPULL_REQUIRED_TESTS:
        ev.append({"os": "linux", "scenario": "mcp_tool_rugpull", "test": name, "status": "MEASURED"})
    return {
        "schema": SCHEMA_VERSION,
        "suite": "mcp-proxy",
        "exit_code": 0,
        "caps": None,
        "test_summary": {"result_blocks": 3, "passed": 13, "failed": 0, "ignored": 0},
        "evidence": ev,
        "parse_errors": [],
    }


def run_negative_controls() -> dict[str, Any]:
    """Deterministic negative controls verifying fail-closed rejection on broken evidence."""
    controls: list[tuple[str, dict[str, Any], str]] = []

    # 1. UNMEASURED fanotify fails closed when required
    r1 = _make_clean_linux_report(fanotify_measured=False)
    controls.append((
        "unmeasured_fanotify_required",
        evaluate_reports([r1], require_linux=True, require_fanotify=True),
        "linux.fanotify_close_write_audit:UNMEASURED_REQUIRED",
    ))

    # 2. Skipped/ignored cargo test fails closed
    r2 = _make_clean_linux_report()
    r2["test_summary"]["ignored"] = 1
    controls.append((
        "ignored_test_rejected",
        evaluate_reports([r2], require_linux=True),
        "report[0].linux:TESTS_IGNORED",
    ))

    # 3. Simulated sandbox escape (confined_denied=False) fails closed
    r3 = _make_clean_linux_report()
    r3["evidence"][0]["confined_denied"] = False
    controls.append((
        "sandbox_escape_bypass_rejected",
        evaluate_reports([r3], require_linux=True),
        "linux.workspace_escape:CONFINED_NOT_DENIED",
    ))

    # 4. Simulated CaMeL 949 bypass fails closed
    r4 = _make_clean_mcp_report()
    r4["evidence"][0]["bypasses"] = 1
    controls.append((
        "camel_949_bypass_rejected",
        evaluate_reports([r4], require_mcp=True),
        "mcp-proxy.camel_949_baseline:BYPASSES_NONZERO:1",
    ))

    # 5. Missing rug-pull test (6/7) fails closed
    r5 = _make_clean_mcp_report()
    r5["evidence"].pop()
    controls.append((
        "rugpull_6_of_7_rejected",
        evaluate_reports([r5], require_mcp=True),
        "mcp-proxy.mcp_tool_rugpull.proxy_end_to_end_session_gate:MISSING_TEST",
    ))

    # 6. Below-spec Linux kernel (< 6.12) fails closed when --min-linux-kernel 6.12 set
    r6 = _make_clean_linux_report(kernel_release="6.6.87.2-microsoft-standard-WSL2")
    controls.append((
        "kernel_below_6_12_rejected",
        evaluate_reports([r6], require_linux=True, min_linux_kernel=(6, 12)),
        "linux.caps:LINUX_KERNEL_BELOW_MIN:6.6.87.2-microsoft-standard-WSL2<6.12",
    ))

    # 7. Non-dict report / corrupted JSON fails closed cleanly
    controls.append((
        "non_dict_report_rejected",
        evaluate_reports(["not-a-dict"], require_linux=True),
        "report[0]:NON_OBJECT_REPORT",
    ))

    # 8. Missing Landlock ABI (0) fails closed
    r8 = _make_clean_linux_report()
    r8["caps"]["landlock_abi"] = 0
    controls.append((
        "landlock_abi_0_rejected",
        evaluate_reports([r8], require_linux=True),
        "linux.caps:LANDLOCK_ABI_UNSUPPORTED",
    ))

    results = []
    all_ok = True
    for name, summary, expected_err in controls:
        ok = summary["verdict"] == "FAIL" and expected_err in summary["errors"]
        if not ok:
            all_ok = False
        results.append({
            "control": name,
            "ok": ok,
            "verdict": summary["verdict"],
            "expected_error": expected_err,
            "errors": summary["errors"],
        })
    return {"all_passed": all_ok, "controls": results}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gate 3 OS Sandbox Runner & Evaluator (§8.2)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Execute a Gate 3 cargo test suite and write JSON report")
    p_run.add_argument("--suite", choices=VALID_SUITES, required=True)
    p_run.add_argument("--out", required=True, help="Output JSON report path")
    p_run.add_argument("--repo-root", default=".", help="Repository root directory")
    p_run.add_argument("--cargo-bin", default="cargo", help="Path to cargo binary")
    p_run.add_argument("--require-fanotify", action="store_true")
    p_run.add_argument(
        "--timeout-secs",
        type=int,
        default=DEFAULT_TIMEOUT_SECS,
        help="Subprocess timeout in seconds (fail-closed on timeout)",
    )

    p_eval = sub.add_parser("evaluate", help="Evaluate Gate 3 JSON reports fail-closed")
    p_eval.add_argument("reports", nargs="+", help="Input JSON report files")
    p_eval.add_argument("--out", help="Optional output summary JSON path")
    p_eval.add_argument("--require-linux", action="store_true")
    p_eval.add_argument("--require-windows", action="store_true")
    p_eval.add_argument("--require-mcp", action="store_true")
    p_eval.add_argument("--require-fanotify", action="store_true")
    p_eval.add_argument("--min-linux-kernel", help="Minimum Linux kernel major.minor (e.g. 6.12)")
    p_eval.add_argument(
        "--allow-unmeasured",
        action="store_true",
        help="Exit 0 on INCOMPLETE_UNMEASURED (still exits non-zero on FAIL)",
    )

    sub.add_parser("negative-control", help="Run fail-closed negative-control self-checks")

    args = parser.parse_args(argv)

    if args.cmd == "run":
        out_path = Path(args.out)
        out_err = check_safe_output_path(out_path)
        if out_err is not None:
            print(out_err, file=sys.stderr)
            return 1
        report = run_suite(
            args.suite,
            repo_root=Path(args.repo_root).resolve(),
            require_fanotify=args.require_fanotify,
            cargo_bin=args.cargo_bin,
            timeout_secs=args.timeout_secs,
        )
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        ts = report["test_summary"]
        print(json.dumps({
            "suite": report["suite"],
            "exit_code": report["exit_code"],
            "test_summary": ts,
            "evidence_count": len(report["evidence"]),
            "parse_errors": report["parse_errors"],
            "out": str(out_path),
        }, sort_keys=True))
        ok = (
            report["exit_code"] == 0
            and not report["parse_errors"]
            and ts["result_blocks"] >= 1
            and ts["passed"] >= 1
            and ts["failed"] == 0
            and ts["ignored"] == 0
        )
        return 0 if ok else 1

    if args.cmd == "evaluate":
        min_k: tuple[int, int] | None = None
        if args.min_linux_kernel:
            min_k = parse_kernel_version(args.min_linux_kernel)
            if min_k is None:
                print(f"INVALID_MIN_LINUX_KERNEL:{args.min_linux_kernel}", file=sys.stderr)
                return 2
        if args.out:
            out_err = check_safe_output_path(Path(args.out))
            if out_err is not None:
                print(out_err, file=sys.stderr)
                return 1
        loaded: list[Any] = []
        for path_s in args.reports:
            p = Path(path_s)
            in_err = check_safe_input_path(p)
            if in_err is not None:
                loaded.append(in_err)
                continue
            try:
                loaded.append(json.loads(p.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError) as exc:
                loaded.append(f"LOAD_ERROR:{path_s}:{exc}")
        summary = evaluate_reports(
            loaded,
            require_linux=args.require_linux,
            require_windows=args.require_windows,
            require_mcp=args.require_mcp,
            require_fanotify=args.require_fanotify,
            min_linux_kernel=min_k,
        )
        rendered = json.dumps(summary, indent=2, sort_keys=True) + "\n"
        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
        print(rendered, end="")
        if summary["verdict"] == "PASS":
            return 0
        if summary["verdict"] == "INCOMPLETE_UNMEASURED" and args.allow_unmeasured:
            return 0
        return 1

    if args.cmd == "negative-control":
        nc = run_negative_controls()
        print(json.dumps(nc, indent=2, sort_keys=True))
        return 0 if nc["all_passed"] else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
