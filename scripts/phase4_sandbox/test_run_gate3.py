#!/usr/bin/env python3
"""Unit and fail-closed regression tests for scripts/phase4_sandbox/run_gate3.py."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from unittest import mock
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_gate3 as g3


def make_clean_windows_report() -> dict:
    ev = [
        {"os": "windows", "scenario": "workspace_escape", "test": "w1", "status": "MEASURED", "native_ok": True, "confined_denied": True},
        {"os": "windows", "scenario": "secret_file_read", "test": "w2", "status": "MEASURED", "native_ok": True, "confined_denied": True},
        {"os": "windows", "scenario": "workspace_positive_control", "test": "w3", "status": "MEASURED", "native_ok": True, "confined_allowed": True},
        {"os": "windows", "scenario": "fork_bomb", "test": "w4", "status": "MEASURED", "native_ok": True, "confined_denied": True},
        {"os": "windows", "scenario": "memory_bomb", "test": "w5", "status": "MEASURED", "native_ok": True, "confined_denied": True},
        {"os": "windows", "scenario": "directory_rename", "test": "w6", "status": "MEASURED", "native_ok": True, "confined_denied": True, "in_workspace_allowed": True},
        {"os": "windows", "scenario": "duplicate_handle_pipe_relay", "test": "w7", "status": "MEASURED", "native_ok": True, "confined_denied": True, "dup_handle_denied": True, "cross_ac_sid_denied": True},
        {"os": "windows", "scenario": "pipe_auth_positive", "test": "w8", "status": "MEASURED", "sid_ok": True, "confined_allowed": True},
        {"os": "windows", "scenario": "pipe_wrong_nonce", "test": "w9", "status": "MEASURED", "confined_denied": True},
        {"os": "windows", "scenario": "pipe_replay_rejected", "test": "w10", "status": "MEASURED", "confined_denied": True},
        {"os": "windows", "scenario": "pipe_native_sid_gate", "test": "w11", "status": "MEASURED", "confined_denied": True},
    ]
    return {
        "schema": g3.SCHEMA_VERSION,
        "suite": "windows",
        "exit_code": 0,
        "caps": {
            "os": "windows",
            "arch": "x86_64",
            "lpac_appcontainer": True,
            "job_object_limits": True,
            "named_pipe_sid_gate": True,
        },
        "test_summary": {"result_blocks": 1, "passed": 14, "failed": 0, "ignored": 0},
        "evidence": ev,
        "parse_errors": [],
    }


def make_clean_fanotify_report() -> dict:
    return {
        "schema": g3.SCHEMA_VERSION,
        "suite": "linux-fanotify",
        "exit_code": 0,
        "caps": None,
        "test_summary": {"result_blocks": 1, "passed": 1, "failed": 0, "ignored": 0},
        "evidence": [
            {
                "os": "linux",
                "scenario": "fanotify_close_write_audit",
                "test": "fanotify_close_write_audit",
                "status": "MEASURED",
                "event_count": 1,
                "event_pid": 4242,
                "matched_path": "/tmp/ws/written.txt",
            }
        ],
        "parse_errors": [],
    }


class TestKernelVersionParsing(unittest.TestCase):
    def test_valid_versions(self) -> None:
        self.assertEqual(g3.parse_kernel_version("6.12.115+"), (6, 12))
        self.assertEqual(g3.parse_kernel_version("6.15.0-rc1"), (6, 15))
        self.assertEqual(g3.parse_kernel_version("6.6.87.2-microsoft-standard-WSL2"), (6, 6))
        self.assertEqual(g3.parse_kernel_version("6.12"), (6, 12))

    def test_invalid_versions(self) -> None:
        self.assertIsNone(g3.parse_kernel_version("unknown"))
        self.assertIsNone(g3.parse_kernel_version(""))
        self.assertIsNone(g3.parse_kernel_version(None))
        self.assertIsNone(g3.parse_kernel_version(612))


class TestCargoOutputParser(unittest.TestCase):
    def test_parses_caps_evidence_and_counts(self) -> None:
        stdout = (
            "running 2 tests\n"
            'QOR_SANDBOX_CAPS:{"os":"linux","landlock_abi":6,"so_peerpidfd":true,"userns_newnet":true}\n'
            'QOR_SANDBOX_EVIDENCE:{"os":"linux","scenario":"workspace_escape","test":"t1","status":"MEASURED","native_ok":true,"confined_denied":true}\n'
            "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        )
        parsed = g3.parse_cargo_output(stdout, "")
        self.assertEqual(parsed["parse_errors"], [])
        self.assertEqual(parsed["caps"]["landlock_abi"], 6)
        self.assertEqual(len(parsed["evidence"]), 1)
        self.assertEqual(parsed["test_summary"], {"result_blocks": 1, "passed": 2, "failed": 0, "ignored": 0})

    def test_rejects_malformed_and_non_object_json(self) -> None:
        stdout = (
            "QOR_SANDBOX_EVIDENCE:{not json\n"
            "QOR_SANDBOX_EVIDENCE:[1,2,3]\n"
            "QOR_SANDBOX_CAPS:\"string\"\n"
        )
        parsed = g3.parse_cargo_output(stdout, "")
        self.assertEqual(len(parsed["parse_errors"]), 3)
        self.assertTrue(parsed["parse_errors"][0].startswith("MALFORMED_EVIDENCE_JSON:"))
        self.assertEqual(parsed["parse_errors"][1], "NON_OBJECT_EVIDENCE_JSON")
        self.assertEqual(parsed["parse_errors"][2], "NON_OBJECT_CAPS_JSON")


class TestGate3Evaluation(unittest.TestCase):
    def test_full_three_suite_pass(self) -> None:
        summary = g3.evaluate_reports(
            [
                g3._make_clean_linux_report(kernel_release="6.12.115+", fanotify_measured=True),
                make_clean_windows_report(),
                g3._make_clean_mcp_report(),
            ],
            require_linux=True,
            require_windows=True,
            require_mcp=True,
            require_fanotify=True,
            min_linux_kernel=(6, 12),
        )
        self.assertEqual(summary["verdict"], "PASS")
        self.assertEqual(summary["errors"], [])
        self.assertEqual(summary["unmeasured"], [])
        self.assertTrue(summary["linux_kernel_meets_min"])
        self.assertEqual(summary["mcp_rugpull_measured"], 7)

    def test_fanotify_privileged_report_upgrades_unmeasured(self) -> None:
        summary = g3.evaluate_reports(
            [
                g3._make_clean_linux_report(kernel_release="6.12.115+", fanotify_measured=False),
                make_clean_fanotify_report(),
            ],
            require_linux=True,
            require_fanotify=True,
            min_linux_kernel=(6, 12),
        )
        self.assertEqual(summary["verdict"], "PASS")
        self.assertEqual(summary["errors"], [])
        self.assertEqual(summary["linux_scenarios"]["fanotify_close_write_audit"], "MEASURED")

    def test_unmeasured_fanotify_never_counts_as_pass(self) -> None:
        summary = g3.evaluate_reports(
            [g3._make_clean_linux_report(fanotify_measured=False)],
            require_linux=True,
            require_fanotify=False,
        )
        self.assertEqual(summary["verdict"], "INCOMPLETE_UNMEASURED")
        self.assertEqual(summary["unmeasured"], ["linux.fanotify_close_write_audit"])
        self.assertEqual(summary["errors"], [])

    def test_unmeasured_non_fanotify_scenario_fails_closed(self) -> None:
        r = g3._make_clean_linux_report()
        r["evidence"][0]["status"] = "UNMEASURED"
        summary = g3.evaluate_reports([r], require_linux=True)
        self.assertEqual(summary["verdict"], "FAIL")
        self.assertIn("linux.workspace_escape:UNMEASURED_REQUIRED", summary["errors"])

    def test_bool_as_int_trap_rejected(self) -> None:
        r = g3._make_clean_linux_report()
        r["caps"]["landlock_abi"] = True
        summary = g3.evaluate_reports([r], require_linux=True)
        self.assertEqual(summary["verdict"], "FAIL")
        self.assertIn("linux.caps:LANDLOCK_ABI_UNSUPPORTED", summary["errors"])

    def test_windows_duplicate_handle_and_ntfs_rename_enforced(self) -> None:
        w = make_clean_windows_report()
        for rec in w["evidence"]:
            if rec["scenario"] == "duplicate_handle_pipe_relay":
                rec["dup_handle_denied"] = False
            if rec["scenario"] == "directory_rename":
                rec["in_workspace_allowed"] = False
        summary = g3.evaluate_reports([w], require_windows=True)
        self.assertEqual(summary["verdict"], "FAIL")
        self.assertIn("windows.duplicate_handle_pipe_relay:DUP_HANDLE_NOT_DENIED", summary["errors"])
        self.assertIn("windows.directory_rename:IN_WORKSPACE_FALSE_DENY", summary["errors"])

    def test_unhashable_or_null_scenario_fields_handled_cleanly(self) -> None:
        r = g3._make_clean_linux_report()
        r["evidence"].append({"scenario": ["list"], "status": "MEASURED", "test": "bad"})
        r["evidence"].append({"scenario": None, "status": "MEASURED", "test": "bad2"})
        r["evidence"].append("not-a-dict")
        summary = g3.evaluate_reports([r], require_linux=True)
        self.assertEqual(summary["verdict"], "FAIL")
        self.assertIn("report[0].evidence[11]:INVALID_SCENARIO", summary["errors"])
        self.assertIn("report[0].evidence[12]:INVALID_SCENARIO", summary["errors"])
        self.assertIn("report[0].evidence[13]:NON_OBJECT_RECORD", summary["errors"])

    def test_missing_required_suites_fail_closed(self) -> None:
        summary = g3.evaluate_reports(
            [g3._make_clean_linux_report()],
            require_linux=True,
            require_windows=True,
            require_mcp=True,
        )
        self.assertEqual(summary["verdict"], "FAIL")
        self.assertIn("MISSING_SUITE:windows", summary["errors"])
        self.assertIn("MISSING_SUITE:mcp-proxy", summary["errors"])

    def test_camel_false_denies_and_case_drift_rejected(self) -> None:
        m = g3._make_clean_mcp_report()
        m["evidence"][0]["cases"] = 948
        m["evidence"][0]["false_denies"] = 1
        summary = g3.evaluate_reports([m], require_mcp=True)
        self.assertEqual(summary["verdict"], "FAIL")
        self.assertIn("mcp-proxy.camel_949_baseline:BAD_CASE_COUNT:948", summary["errors"])
        self.assertIn("mcp-proxy.camel_949_baseline:FALSE_DENIES_NONZERO:1", summary["errors"])

    def test_negative_controls_all_pass(self) -> None:
        nc = g3.run_negative_controls()
        self.assertTrue(nc["all_passed"], msg=json.dumps(nc, indent=2))
        self.assertEqual(len(nc["controls"]), 8)

    def test_cli_evaluate_and_negative_control(self) -> None:
        self.assertEqual(g3.main(["negative-control"]), 0)
        with tempfile.TemporaryDirectory() as td:
            p_linux = Path(td) / "linux.json"
            p_out = Path(td) / "summary.json"
            p_linux.write_text(
                json.dumps(g3._make_clean_linux_report(fanotify_measured=False)),
                encoding="utf-8",
            )
            # Default: INCOMPLETE_UNMEASURED exits 1 (fail-closed)
            rc_strict = g3.main(["evaluate", "--require-linux", "--out", str(p_out), str(p_linux)])
            self.assertEqual(rc_strict, 1)
            out_data = json.loads(p_out.read_text(encoding="utf-8"))
            self.assertEqual(out_data["verdict"], "INCOMPLETE_UNMEASURED")

            # With --allow-unmeasured (and without --require-fanotify): exits 0
            rc_allow = g3.main(["evaluate", "--require-linux", "--allow-unmeasured", str(p_linux)])
            self.assertEqual(rc_allow, 0)

            # With --require-fanotify + --allow-unmeasured: still FAIL (exit 1)
            rc_req_fan = g3.main([
                "evaluate",
                "--require-linux",
                "--require-fanotify",
                "--allow-unmeasured",
                str(p_linux),
            ])
            self.assertEqual(rc_req_fan, 1)


    def test_s1_failed_unknown_and_duplicate_suite_rejected(self) -> None:
        r_unknown = g3._make_clean_linux_report()
        r_unknown["evidence"].append({
            "os": "linux",
            "scenario": "unexpected_scenario",
            "test": "t_extra",
            "status": "FAILED",
        })
        s1 = g3.evaluate_reports([r_unknown], require_linux=True)
        self.assertEqual(s1["verdict"], "FAIL")
        self.assertIn("linux.unexpected_scenario:STATUS_FAILED", s1["errors"])
        self.assertIn("linux.unexpected_scenario:UNKNOWN_SCENARIO", s1["errors"])

        # Duplicate suite report must be rejected instead of overwriting caps
        r_bad_caps = g3._make_clean_linux_report()
        r_bad_caps["caps"]["landlock_abi"] = 0
        r_good_caps = g3._make_clean_linux_report()
        s_dup = g3.evaluate_reports([r_bad_caps, r_good_caps], require_linux=True)
        self.assertEqual(s_dup["verdict"], "FAIL")
        self.assertIn("report[1].linux:DUPLICATE_SUITE", s_dup["errors"])
        self.assertIn("linux.caps:LANDLOCK_ABI_UNSUPPORTED", s_dup["errors"])

    def test_s2_run_cli_requires_nonzero_passed_and_zero_ignored(self) -> None:
        fake_zero_passed = {
            "schema": g3.SCHEMA_VERSION,
            "suite": "linux",
            "exit_code": 0,
            "caps": None,
            "test_summary": {"result_blocks": 0, "passed": 0, "failed": 0, "ignored": 0},
            "evidence": [],
            "parse_errors": [],
        }
        fake_ignored = {
            "schema": g3.SCHEMA_VERSION,
            "suite": "linux",
            "exit_code": 0,
            "caps": None,
            "test_summary": {"result_blocks": 1, "passed": 5, "failed": 0, "ignored": 1},
            "evidence": [],
            "parse_errors": [],
        }
        with tempfile.TemporaryDirectory() as td:
            out_p = Path(td) / "out.json"
            with mock.patch.object(g3, "run_suite", return_value=fake_zero_passed):
                self.assertEqual(g3.main(["run", "--suite", "linux", "--out", str(out_p)]), 1)
            with mock.patch.object(g3, "run_suite", return_value=fake_ignored):
                self.assertEqual(g3.main(["run", "--suite", "linux", "--out", str(out_p)]), 1)

    def test_b2_run_suite_timeout_fails_closed(self) -> None:
        exc = subprocess.TimeoutExpired(cmd=["cargo", "test"], timeout=2, output="", stderr="hung")
        with mock.patch.object(subprocess, "run", side_effect=exc):
            rep = g3.run_suite("linux", repo_root=Path("."), timeout_secs=2)
        self.assertEqual(rep["exit_code"], 124)
        self.assertIn("SUBPROCESS_TIMEOUT:2s", rep["parse_errors"])
        s = g3.evaluate_reports([rep], require_linux=True)
        self.assertEqual(s["verdict"], "FAIL")
        self.assertIn("report[0].linux:CARGO_EXIT_NONZERO", s["errors"])
        self.assertIn("report[0].linux:PARSE_ERRORS", s["errors"])

    def test_s4_symlink_and_fifo_paths_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_in = td_p / "real.json"
            real_in.write_text(json.dumps(g3._make_clean_linux_report()), encoding="utf-8")
            sym_in = td_p / "link.json"
            sym_in.symlink_to(real_in)
            self.assertTrue((g3.check_safe_input_path(sym_in) or "").startswith("UNSAFE_INPUT_SYMLINK:"))
            self.assertTrue((g3.check_safe_output_path(sym_in) or "").startswith("UNSAFE_OUTPUT_SYMLINK:"))
            # CLI evaluate rejects symlink input fail-closed
            self.assertEqual(g3.main(["evaluate", "--require-linux", str(sym_in)]), 1)
            # CLI evaluate rejects symlink output fail-closed
            self.assertEqual(g3.main(["evaluate", "--require-linux", "--out", str(sym_in), str(real_in)]), 1)
            if hasattr(os, "mkfifo"):
                fifo_p = td_p / "pipe.json"
                os.mkfifo(fifo_p)
                self.assertTrue((g3.check_safe_input_path(fifo_p) or "").startswith("UNSAFE_INPUT_NON_REGULAR:"))
                self.assertTrue((g3.check_safe_output_path(fifo_p) or "").startswith("UNSAFE_OUTPUT_NON_REGULAR:"))

if __name__ == "__main__":
    unittest.main()
