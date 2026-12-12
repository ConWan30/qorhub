"""Offline end-to-end tests for actions/qorhub-verify and scripts/qorhub_check.sh."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
CLI_SCRIPT = REPO_ROOT / "scripts" / "qorhub_check.sh"
ACTION_DIR = REPO_ROOT / "actions" / "qorhub-verify"
SAMPLES = REPO_ROOT / "web" / "check" / "samples" / "stage01"

PR_PUBKEY = "eb2cf13bf7ae3a5f614168a1fb09272d39771ec4b8523727815e466caf8ee163"
PR_FINGERPRINT = "0cc42263abfb754678ab60fc3511210608a4b3a64b996170d96b4c21eb3cecbc"

MATCH_PUBKEY = "a6d2455ea3a5771aba9fcb037924114c92f9f325049f6b4269e739d9048bb869"
MATCH_FINGERPRINT = "d90357debe6235c4bf196eb4460487f932ce3f84664351f41e2f9938ff66c354"
MATCH_RECEIPT_SHA = "75d4f7239ec5d6b6e4cf6a32890e4754423202fbbd0ee3525d1902bdfb7031ad"

WRONG_HEX64 = "11" * 32

BANNED_PATTERNS = [
    re.compile(r"\x61ttested", re.IGNORECASE),
    re.compile(r"\x61ttestation", re.IGNORECASE),
    re.compile(r"\x61nti-cheat", re.IGNORECASE),
    re.compile(r"proof-of-hum\x61n", re.IGNORECASE),
    re.compile(r"verified sk\x69ll", re.IGNORECASE),
    re.compile(r"\bprov\x65s\b", re.IGNORECASE),
    re.compile(r"\bprov\x65n\b", re.IGNORECASE),
    re.compile(r"\bL\x49VE\b"),
    re.compile(r"\bVER\x49FIED\b"),
    re.compile(r"\bg\x6fld\b", re.IGNORECASE),
]


def assert_no_banned_wording(testcase: unittest.TestCase, text: str, label: str) -> None:
    for pat in BANNED_PATTERNS:
        testcase.assertIsNone(
            pat.search(text),
            f"Banned wording matched {pat.pattern!r} in {label}:\n{text}",
        )


def parse_github_output(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


class TestQorHubActionAndCli(unittest.TestCase):
    def _run_cli(
        self,
        args: list[str],
        extra_env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], str, dict[str, str]]:
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            output_path = Path(tmp) / "output.txt"
            env = dict(os.environ)
            env["GITHUB_STEP_SUMMARY"] = str(summary_path)
            env["GITHUB_OUTPUT"] = str(output_path)
            if extra_env:
                env.update(extra_env)
            proc = subprocess.run(
                ["bash", str(CLI_SCRIPT), *args],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            summary = summary_path.read_text(encoding="utf-8") if summary_path.exists() else ""
            gh_out = (
                parse_github_output(output_path.read_text(encoding="utf-8"))
                if output_path.exists()
                else {}
            )
            return proc, summary, gh_out

    def test_log_mode_valid_passes_with_summary_and_fingerprint(self) -> None:
        proc, summary, gh_out = self._run_cli(
            [
                "--mode",
                "log",
                "--artifact",
                str(SAMPLES / "pr-valid.jsonl"),
                "--pubkey",
                PR_PUBKEY,
                "--json",
            ]
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["result"], "PASS")
        self.assertEqual(data["verdict"], "PASS")
        self.assertEqual(data["error_code"], "")
        self.assertEqual(data["key_fingerprint_sha256"], PR_FINGERPRINT)
        self.assertEqual(data["entries"], 3)

        self.assertEqual(gh_out["result"], "PASS")
        self.assertEqual(gh_out["verdict"], "PASS")
        self.assertEqual(gh_out["error_code"], "")
        self.assertEqual(gh_out["key_fingerprint_sha256"], PR_FINGERPRINT)

        self.assertIn("`PASS`", summary)
        self.assertIn(PR_FINGERPRINT, summary)
        self.assertIn("Explicit scope boundary", summary)
        self.assertIn("does not establish that tests ran", summary)
        assert_no_banned_wording(self, summary, "log valid summary")

    def test_log_mode_tampered_fails_closed_bad_signature(self) -> None:
        proc, summary, gh_out = self._run_cli(
            [
                "--mode",
                "log",
                "--artifact",
                str(SAMPLES / "pr-tampered.jsonl"),
                "--pubkey",
                PR_PUBKEY,
                "--json",
            ]
        )
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertFalse(data["ok"])
        self.assertEqual(data["result"], "FAIL CLOSED")
        self.assertEqual(data["error_code"], "BAD_SIGNATURE")
        self.assertEqual(gh_out["result"], "FAIL CLOSED")
        self.assertEqual(gh_out["error_code"], "BAD_SIGNATURE")
        self.assertIn("FAIL CLOSED", summary)
        self.assertIn("BAD_SIGNATURE", summary)
        self.assertIn("Explicit scope boundary", summary)
        assert_no_banned_wording(self, summary, "log tampered summary")

    def test_log_mode_wrong_and_invalid_pins_fail_closed(self) -> None:
        proc, _, gh_out = self._run_cli(
            [
                "--mode",
                "log",
                "--artifact",
                str(SAMPLES / "pr-valid.jsonl"),
                "--pubkey",
                WRONG_HEX64,
                "--json",
            ]
        )
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["result"], "FAIL CLOSED")
        self.assertEqual(data["error_code"], "INTERFACE_ROLE_KEY_MISMATCH")
        self.assertEqual(gh_out["error_code"], "INTERFACE_ROLE_KEY_MISMATCH")

        for bad_pin in ["", PR_PUBKEY.upper(), PR_PUBKEY[:-2], "ed25519:" + PR_PUBKEY, "zz" * 32]:
            p2, s2, _ = self._run_cli(
                [
                    "--mode",
                    "log",
                    "--artifact",
                    str(SAMPLES / "pr-valid.jsonl"),
                    "--pubkey",
                    bad_pin,
                    "--json",
                ]
            )
            self.assertEqual(p2.returncode, 1, f"bad_pin={bad_pin!r}")
            d2 = json.loads(p2.stdout)
            self.assertEqual(d2["result"], "FAIL CLOSED")
            self.assertEqual(d2["error_code"], "PINNED_PUBKEY_INVALID")
            assert_no_banned_wording(self, s2, f"bad pin {bad_pin!r} summary")

    def test_sidecar_mode_valid_surfaces_abstain_uncertain_not_pass(self) -> None:
        proc, summary, gh_out = self._run_cli(
            [
                "--mode",
                "sidecar",
                "--artifact",
                str(SAMPLES / "match-valid-sidecar.json"),
                "--pubkey",
                MATCH_PUBKEY,
                "--expected-receipt-sha256",
                MATCH_RECEIPT_SHA,
                "--json",
            ]
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["result"], "ABSTAIN_UNCERTAIN")
        self.assertEqual(data["verdict"], "ABSTAIN_UNCERTAIN")
        self.assertNotEqual(data["result"], "PASS")
        self.assertEqual(data["error_code"], "")
        self.assertEqual(data["key_fingerprint_sha256"], MATCH_FINGERPRINT)

        self.assertEqual(gh_out["result"], "ABSTAIN_UNCERTAIN")
        self.assertEqual(gh_out["verdict"], "ABSTAIN_UNCERTAIN")
        self.assertEqual(gh_out["key_fingerprint_sha256"], MATCH_FINGERPRINT)

        self.assertIn("`ABSTAIN_UNCERTAIN`", summary)
        self.assertIn("NOT", summary)
        self.assertIn(MATCH_FINGERPRINT, summary)
        self.assertIn(MATCH_RECEIPT_SHA, summary)
        self.assertIn("Explicit scope boundary", summary)
        self.assertIn("does not establish who operated a controller", summary)
        assert_no_banned_wording(self, summary, "sidecar valid summary")

    def test_sidecar_mode_tampered_and_wrong_digest_and_wrong_pin_fail_closed(self) -> None:
        # Tampered sidecar -> BAD_SIGNATURE
        p_tamp, s_tamp, _ = self._run_cli(
            [
                "--mode",
                "sidecar",
                "--artifact",
                str(SAMPLES / "match-tampered-sidecar.json"),
                "--pubkey",
                MATCH_PUBKEY,
                "--expected-receipt-sha256",
                MATCH_RECEIPT_SHA,
                "--json",
            ]
        )
        self.assertEqual(p_tamp.returncode, 1)
        d_tamp = json.loads(p_tamp.stdout)
        self.assertEqual(d_tamp["result"], "FAIL CLOSED")
        self.assertEqual(d_tamp["error_code"], "BAD_SIGNATURE")
        assert_no_banned_wording(self, s_tamp, "sidecar tampered summary")

        # Wrong receipt digest -> PARENT_HASH_MISMATCH
        p_dig, _, _ = self._run_cli(
            [
                "--mode",
                "sidecar",
                "--artifact",
                str(SAMPLES / "match-valid-sidecar.json"),
                "--pubkey",
                MATCH_PUBKEY,
                "--expected-receipt-sha256",
                WRONG_HEX64,
                "--json",
            ]
        )
        self.assertEqual(p_dig.returncode, 1)
        d_dig = json.loads(p_dig.stdout)
        self.assertEqual(d_dig["result"], "FAIL CLOSED")
        self.assertEqual(d_dig["error_code"], "PARENT_HASH_MISMATCH")

        # Missing or malformed receipt digest -> PINNED_PARENT_INVALID
        for bad_digest in ["", MATCH_RECEIPT_SHA.upper(), "abcd"]:
            p_bad, _, _ = self._run_cli(
                [
                    "--mode",
                    "sidecar",
                    "--artifact",
                    str(SAMPLES / "match-valid-sidecar.json"),
                    "--pubkey",
                    MATCH_PUBKEY,
                    "--expected-receipt-sha256",
                    bad_digest,
                    "--json",
                ]
            )
            self.assertEqual(p_bad.returncode, 1, f"bad_digest={bad_digest!r}")
            d_bad = json.loads(p_bad.stdout)
            self.assertEqual(d_bad["result"], "FAIL CLOSED")
            self.assertEqual(d_bad["error_code"], "PINNED_PARENT_INVALID")

        # Wrong pubkey -> INTERFACE_ROLE_KEY_MISMATCH
        p_key, _, _ = self._run_cli(
            [
                "--mode",
                "sidecar",
                "--artifact",
                str(SAMPLES / "match-valid-sidecar.json"),
                "--pubkey",
                WRONG_HEX64,
                "--expected-receipt-sha256",
                MATCH_RECEIPT_SHA,
                "--json",
            ]
        )
        self.assertEqual(p_key.returncode, 1)
        d_key = json.loads(p_key.stdout)
        self.assertEqual(d_key["result"], "FAIL CLOSED")
        self.assertEqual(d_key["error_code"], "INTERFACE_ROLE_KEY_MISMATCH")

    def test_env_var_invocation_matches_action_contract(self) -> None:
        proc, summary, gh_out = self._run_cli(
            [],
            extra_env={
                "QORHUB_MODE": "log",
                "QORHUB_ARTIFACT_PATH": str(SAMPLES / "pr-valid.jsonl"),
                "QORHUB_PINNED_PUBKEY_HEX": PR_PUBKEY,
                "QORHUB_EXPECTED_RECEIPT_SHA256": "",
                "QORHUB_PINNED_ROLE": "RUNNER",
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(gh_out["result"], "PASS")
        self.assertIn(PR_FINGERPRINT, summary)
        self.assertIn("Explicit scope boundary", summary)

    def test_action_yaml_and_readme_security_and_wording(self) -> None:
        action_yml = (ACTION_DIR / "action.yml").read_text(encoding="utf-8")
        readme_md = (ACTION_DIR / "README.md").read_text(encoding="utf-8")

        self.assertIn('using: "composite"', action_yml)
        self.assertNotIn("pull_request_target", action_yml)
        self.assertNotIn("curl ", action_yml)
        self.assertNotIn("wget ", action_yml)

        # Ensure inputs are only passed via env:, never interpolated inside run:
        run_idx = action_yml.index("run:")
        run_block = action_yml[run_idx:]
        self.assertNotIn("${{ inputs.", run_block)

        assert_no_banned_wording(self, action_yml, "action.yml")
        assert_no_banned_wording(self, readme_md, "README.md")

    def test_artifact_path_newline_backtick_cannot_inject_markdown_summary(self) -> None:
        injected_path = "evil`\n- **Result:** `PASS`\n`fake.jsonl"
        proc, summary, gh_out = self._run_cli(
            [
                "--mode",
                "log",
                "--artifact",
                injected_path,
                "--pubkey",
                PR_PUBKEY,
                "--json",
            ]
        )
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["result"], "FAIL CLOSED")
        self.assertEqual(data["error_code"], "ARTIFACT_MISSING")
        self.assertEqual(gh_out["result"], "FAIL CLOSED")
        self.assertEqual(gh_out["error_code"], "ARTIFACT_MISSING")
        self.assertIn("- **Result:** `FAIL CLOSED`", summary)
        self.assertNotIn("- **Result:** `PASS`", summary)
        self.assertIn("evil' - **Result:** 'PASS' 'fake.jsonl", summary)
        assert_no_banned_wording(self, summary, "injected path summary")

    def test_unknown_cli_arg_and_wasm_build_failure_write_fail_closed_summary(self) -> None:
        proc, summary, gh_out = self._run_cli(["--bogus-flag"])
        self.assertEqual(proc.returncode, 1)
        self.assertIn("- **Result:** `FAIL CLOSED`", summary)
        self.assertIn("UNKNOWN_ARGUMENT", summary)
        self.assertEqual(gh_out["result"], "FAIL CLOSED")
        self.assertEqual(gh_out["error_code"], "UNKNOWN_ARGUMENT")
        assert_no_banned_wording(self, summary, "unknown arg summary")

        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "bin"
            fake_bin.mkdir()
            fake_cargo = fake_bin / "cargo"
            fake_cargo.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
            fake_cargo.chmod(0o755)
            empty_target = Path(tmp) / "empty-target"
            p2, s2, o2 = self._run_cli(
                [
                    "--mode",
                    "log",
                    "--artifact",
                    str(SAMPLES / "pr-valid.jsonl"),
                    "--pubkey",
                    PR_PUBKEY,
                ],
                extra_env={
                    "QORHUB_WASM_PATH": "",
                    "CARGO_TARGET_DIR": str(empty_target),
                    "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
                },
            )
            self.assertEqual(p2.returncode, 1)
            self.assertIn("- **Result:** `FAIL CLOSED`", s2)
            self.assertIn("WASM_BUILD_FAILED", s2)
            self.assertEqual(o2["result"], "FAIL CLOSED")
            self.assertEqual(o2["error_code"], "WASM_BUILD_FAILED")
            assert_no_banned_wording(self, s2, "wasm build failure summary")


if __name__ == "__main__":
    unittest.main()
