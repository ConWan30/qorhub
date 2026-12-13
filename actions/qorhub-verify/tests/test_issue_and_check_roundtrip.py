"""Offline end-to-end tests for scripts/qorhub_issue.py, Stage 02 QUICKSTART.md, and scripts/qorhub_check.sh."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
ISSUE_CLI = REPO_ROOT / "scripts" / "qorhub_issue.py"
CHECK_CLI = REPO_ROOT / "scripts" / "qorhub_check.sh"
QUICKSTART_DOC = REPO_ROOT / "docs" / "pilot" / "stage02" / "QUICKSTART.md"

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


class TestIssueAndCheckRoundTrip(unittest.TestCase):
    def _run_issue(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(ISSUE_CLI), *args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )

    def _run_check(self, args: list[str], summary_path: Path) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["GITHUB_STEP_SUMMARY"] = str(summary_path)
        return subprocess.run(
            ["bash", str(CHECK_CLI), *args],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_keygen_permissions_refuse_overwrite_and_gitignore_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            key_path = tmp_dir / "signer.key"

            res = self._run_issue(["keygen", "--out-key", str(key_path), "--json"])
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            data = json.loads(res.stdout)
            self.assertTrue(data["ok"])
            self.assertRegex(data["pubkey_hex"], r"^[0-9a-f]{64}$")
            expected_fp = hashlib.sha256(bytes.fromhex(data["pubkey_hex"])).hexdigest()
            self.assertEqual(data["key_fingerprint_sha256"], expected_fp)
            self.assertEqual(data["key_id"], "ed25519:" + data["pubkey_hex"])
            self.assertFalse(data["gitignore_warning"])
            self.assertNotIn("PRIVATE KEY", res.stdout + res.stderr)

            if os.name == "posix":
                mode = stat.S_IMODE(key_path.stat().st_mode)
                self.assertEqual(mode, 0o600)

            orig_key_bytes = key_path.read_bytes()

            # Refuses overwrite without --force
            res_dup = self._run_issue(["keygen", "--out-key", str(key_path), "--json"])
            self.assertEqual(res_dup.returncode, 1)
            dup_err = json.loads(res_dup.stdout)
            self.assertEqual(dup_err["error_code"], "KEY_EXISTS")
            self.assertEqual(key_path.read_bytes(), orig_key_bytes)

            # Allows overwrite with --force
            res_force = self._run_issue(["keygen", "--out-key", str(key_path), "--force", "--json"])
            self.assertEqual(res_force.returncode, 0, res_force.stderr + res_force.stdout)
            force_data = json.loads(res_force.stdout)
            self.assertNotEqual(force_data["pubkey_hex"], data["pubkey_hex"])

            # Gitignore warning inside unignored git repo, suppressed once ignored
            git_repo = tmp_dir / "ext-repo"
            git_repo.mkdir()
            subprocess.check_call(["git", "-C", str(git_repo), "init", "--quiet"])
            tracked_key = git_repo / "dev-signing.key"

            res_warn = self._run_issue(["keygen", "--out-key", str(tracked_key), "--json"])
            self.assertEqual(res_warn.returncode, 0, res_warn.stderr + res_warn.stdout)
            self.assertTrue(json.loads(res_warn.stdout)["gitignore_warning"])
            self.assertIn("NOT gitignored", res_warn.stderr)

            (git_repo / ".gitignore").write_text("*.key\n", encoding="utf-8")
            ignored_key = git_repo / "ignored-signing.key"
            res_clean = self._run_issue(["keygen", "--out-key", str(ignored_key), "--json"])
            self.assertEqual(res_clean.returncode, 0, res_clean.stderr + res_clean.stdout)
            self.assertFalse(json.loads(res_clean.stdout)["gitignore_warning"])
            self.assertNotIn("NOT gitignored", res_clean.stderr)

    def test_issue_two_entries_and_verify_with_qorhub_check_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            key_path = tmp_dir / "issuer.key"
            log_path = tmp_dir / "pr-work.jsonl"
            summary_path = tmp_dir / "summary.md"

            kg = self._run_issue(["keygen", "--out-key", str(key_path), "--json"])
            self.assertEqual(kg.returncode, 0, kg.stderr + kg.stdout)
            pub_info = json.loads(kg.stdout)
            pubkey_hex = pub_info["pubkey_hex"]
            fingerprint = pub_info["key_fingerprint_sha256"]

            # Issue entry 0 (trust_root)
            i0 = self._run_issue(
                [
                    "issue",
                    "--key",
                    str(key_path),
                    "--log",
                    str(log_path),
                    "--role",
                    "RUNNER",
                    "--summary",
                    "Initialize Stage 02 PR work log",
                    "--commit",
                    "abcdef1",
                    "--pr",
                    "42",
                    "--json",
                ]
            )
            self.assertEqual(i0.returncode, 0, i0.stderr + i0.stdout)
            d0 = json.loads(i0.stdout)
            self.assertTrue(d0["ok"])
            self.assertEqual(d0["seq"], 0)
            self.assertEqual(d0["entry_type"], "trust_root")
            self.assertEqual(d0["pubkey_hex"], pubkey_hex)

            # Issue entry 1 (hop)
            i1 = self._run_issue(
                [
                    "issue",
                    "--key",
                    str(key_path),
                    "--log",
                    str(log_path),
                    "--role",
                    "RUNNER",
                    "--summary",
                    "Attach unit test evidence summary",
                    "--commit",
                    "1234567890abcdef",
                    "--pr",
                    "42",
                    "--json",
                ]
            )
            self.assertEqual(i1.returncode, 0, i1.stderr + i1.stdout)
            d1 = json.loads(i1.stdout)
            self.assertTrue(d1["ok"])
            self.assertEqual(d1["seq"], 1)
            self.assertEqual(d1["entry_type"], "hop")
            self.assertEqual(d1["prev_hash"], d0["entry_hash"])

            # Verify round-trip via scripts/qorhub_check.sh
            chk_ok = self._run_check(
                ["--mode", "log", "--artifact", str(log_path), "--pubkey", pubkey_hex, "--json"],
                summary_path,
            )
            self.assertEqual(chk_ok.returncode, 0, chk_ok.stderr + chk_ok.stdout)
            chk_data = json.loads(chk_ok.stdout)
            self.assertTrue(chk_data["ok"])
            self.assertEqual(chk_data["result"], "PASS")
            self.assertEqual(chk_data["entries"], 2)
            self.assertEqual(chk_data["key_fingerprint_sha256"], fingerprint)

            summary_text = summary_path.read_text(encoding="utf-8")
            self.assertIn("`PASS`", summary_text)
            self.assertIn(fingerprint, summary_text)
            self.assertIn("Explicit scope boundary", summary_text)
            assert_no_banned_wording(self, summary_text, "roundtrip PASS summary")

            # Mutate 1 byte of the log -> BAD_SIGNATURE fail closed
            raw_log = log_path.read_bytes()
            self.assertNotIn(b"\r", raw_log)
            tampered_log = raw_log.replace(b"Attach unit test", b"Attach fake test", 1)
            self.assertNotEqual(tampered_log, raw_log)
            tampered_path = tmp_dir / "pr-tampered.jsonl"
            tampered_path.write_bytes(tampered_log)

            chk_tamp = self._run_check(
                ["--mode", "log", "--artifact", str(tampered_path), "--pubkey", pubkey_hex, "--json"],
                tmp_dir / "summary-tamp.md",
            )
            self.assertEqual(chk_tamp.returncode, 1)
            tamp_data = json.loads(chk_tamp.stdout)
            self.assertFalse(tamp_data["ok"])
            self.assertEqual(tamp_data["result"], "FAIL CLOSED")
            self.assertEqual(tamp_data["error_code"], "BAD_SIGNATURE")

            # Wrong caller pubkey on intact log -> INTERFACE_ROLE_KEY_MISMATCH fail closed
            wrong_pub = "22" * 32
            chk_wrong = self._run_check(
                ["--mode", "log", "--artifact", str(log_path), "--pubkey", wrong_pub, "--json"],
                tmp_dir / "summary-wrong.md",
            )
            self.assertEqual(chk_wrong.returncode, 1)
            wrong_data = json.loads(chk_wrong.stdout)
            self.assertEqual(wrong_data["result"], "FAIL CLOSED")
            self.assertEqual(wrong_data["error_code"], "INTERFACE_ROLE_KEY_MISMATCH")

    def test_issue_fail_closed_on_bad_inputs_and_broken_existing_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            key_path = tmp_dir / "signer.key"
            other_key_path = tmp_dir / "other.key"
            log_path = tmp_dir / "chain.jsonl"

            self.assertEqual(
                self._run_issue(["keygen", "--out-key", str(key_path)]).returncode, 0
            )
            self.assertEqual(
                self._run_issue(["keygen", "--out-key", str(other_key_path)]).returncode, 0
            )

            # Corrupt key file
            bad_key = tmp_dir / "bad.key"
            bad_key.write_text("not a valid pem key\n", encoding="utf-8")

            bad_cases = [
                (["--key", str(tmp_dir / "missing.key"), "--log", str(log_path), "--role", "RUNNER", "--summary", "ok", "--json"], "KEY_MISSING"),
                (["--key", str(bad_key), "--log", str(log_path), "--role", "RUNNER", "--summary", "ok", "--json"], "KEY_CORRUPT"),
                (["--key", str(key_path), "--log", str(log_path), "--role", "BAD ROLE!", "--summary", "ok", "--json"], "INVALID_ROLE"),
                (["--key", str(key_path), "--log", str(log_path), "--role", "RUNNER", "--summary", "   ", "--json"], "INVALID_SUMMARY"),
                (["--key", str(key_path), "--log", str(log_path), "--role", "RUNNER", "--summary", "ok", "--commit", "XYZ", "--json"], "INVALID_COMMIT"),
                (["--key", str(key_path), "--log", str(log_path), "--role", "RUNNER", "--summary", "ok", "--pr", "0", "--json"], "INVALID_PR"),
            ]
            for extra_args, expected_code in bad_cases:
                res = self._run_issue(["issue", *extra_args])
                self.assertEqual(res.returncode, 1, f"case={expected_code} out={res.stdout} err={res.stderr}")
                err = json.loads(res.stdout)
                self.assertEqual(err["error_code"], expected_code)
                self.assertFalse(log_path.exists())

            # Create valid 1-entry log
            ok0 = self._run_issue(
                [
                    "issue",
                    "--key",
                    str(key_path),
                    "--log",
                    str(log_path),
                    "--role",
                    "RUNNER",
                    "--summary",
                    "Initial valid entry",
                    "--json",
                ]
            )
            self.assertEqual(ok0.returncode, 0, ok0.stderr + ok0.stdout)
            intact_bytes = log_path.read_bytes()

            # Appending with an unauthorized key fails closed without modifying log
            unauth = self._run_issue(
                [
                    "issue",
                    "--key",
                    str(other_key_path),
                    "--log",
                    str(log_path),
                    "--role",
                    "RUNNER",
                    "--summary",
                    "Unauthorized signer attempt",
                    "--json",
                ]
            )
            self.assertEqual(unauth.returncode, 1)
            self.assertEqual(json.loads(unauth.stdout)["error_code"], "INTERFACE_ROLE_KEY_MISMATCH")
            self.assertEqual(log_path.read_bytes(), intact_bytes)

            # Corrupt existing log -> append fails closed without modifying log
            broken_bytes = intact_bytes.replace(b"Initial valid entry", b"Initial spoof entry", 1)
            log_path.write_bytes(broken_bytes)
            broken_append = self._run_issue(
                [
                    "issue",
                    "--key",
                    str(key_path),
                    "--log",
                    str(log_path),
                    "--role",
                    "RUNNER",
                    "--summary",
                    "Should fail on broken chain",
                    "--json",
                ]
            )
            self.assertEqual(broken_append.returncode, 1)
            self.assertEqual(json.loads(broken_append.stdout)["error_code"], "BAD_SIGNATURE")
            self.assertEqual(log_path.read_bytes(), broken_bytes)

    def test_concurrent_issue_preserves_all_entries_and_passes_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            key_path = tmp_dir / "concurrent.key"
            log_path = tmp_dir / "concurrent.jsonl"

            kg = self._run_issue(["keygen", "--out-key", str(key_path), "--json"])
            self.assertEqual(kg.returncode, 0, kg.stderr + kg.stdout)
            pubkey_hex = json.loads(kg.stdout)["pubkey_hex"]

            i0 = self._run_issue(
                [
                    "issue",
                    "--key",
                    str(key_path),
                    "--log",
                    str(log_path),
                    "--role",
                    "RUNNER",
                    "--summary",
                    "Init concurrent chain",
                    "--json",
                ]
            )
            self.assertEqual(i0.returncode, 0, i0.stderr + i0.stdout)

            procs = [
                subprocess.Popen(
                    [
                        sys.executable,
                        str(ISSUE_CLI),
                        "issue",
                        "--key",
                        str(key_path),
                        "--log",
                        str(log_path),
                        "--role",
                        "RUNNER",
                        "--summary",
                        f"Concurrent worker {idx}",
                        "--json",
                    ],
                    cwd=str(REPO_ROOT),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                for idx in range(1, 5)
            ]
            for idx, proc in enumerate(procs, start=1):
                out, err = proc.communicate(timeout=30)
                self.assertEqual(proc.returncode, 0, f"worker {idx} failed: out={out} err={err}")

            lock_path = log_path.with_name(f".{log_path.name}.lock")
            self.assertFalse(lock_path.exists())

            chk = self._run_check(
                ["--mode", "log", "--artifact", str(log_path), "--pubkey", pubkey_hex, "--json"],
                tmp_dir / "summary-conc.md",
            )
            self.assertEqual(chk.returncode, 0, chk.stderr + chk.stdout)
            chk_data = json.loads(chk.stdout)
            self.assertTrue(chk_data["ok"])
            self.assertEqual(chk_data["result"], "PASS")
            self.assertEqual(chk_data["entries"], 5)

    def test_held_lockfile_fails_closed_with_log_lock_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            key_path = tmp_dir / "locked.key"
            log_path = tmp_dir / "locked.jsonl"

            self.assertEqual(self._run_issue(["keygen", "--out-key", str(key_path)]).returncode, 0)
            self.assertEqual(
                self._run_issue(
                    [
                        "issue",
                        "--key",
                        str(key_path),
                        "--log",
                        str(log_path),
                        "--role",
                        "RUNNER",
                        "--summary",
                        "Base entry",
                    ]
                ).returncode,
                0,
            )
            intact = log_path.read_bytes()

            lock_path = log_path.with_name(f".{log_path.name}.lock")
            lock_path.write_text("99999\n", encoding="utf-8")

            env = dict(os.environ)
            env["QORHUB_LOCK_TIMEOUT_SEC"] = "0.1"
            res = subprocess.run(
                [
                    sys.executable,
                    str(ISSUE_CLI),
                    "issue",
                    "--key",
                    str(key_path),
                    "--log",
                    str(log_path),
                    "--role",
                    "RUNNER",
                    "--summary",
                    "Blocked by lock",
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 1)
            self.assertEqual(json.loads(res.stdout)["error_code"], "LOG_LOCK_TIMEOUT")
            self.assertEqual(log_path.read_bytes(), intact)
            self.assertTrue(lock_path.exists())

    def test_quickstart_doc_hygiene_and_security(self) -> None:
        self.assertTrue(QUICKSTART_DOC.is_file(), f"Missing {QUICKSTART_DOC}")
        doc = QUICKSTART_DOC.read_text(encoding="utf-8")
        self.assertIn("git clone https://github.com/ConWan30/qorhub.git", doc)
        self.assertIn('qorhub_issue.py" keygen', doc)
        self.assertIn('qorhub_issue.py" issue', doc)
        self.assertIn('[{"role":"RUNNER","key_id":"ed25519:', doc)
        self.assertIn("<PINNED_40_CHAR_QORHUB_COMMIT_SHA>", doc)
        self.assertNotIn("actions/qorhub-verify@main", doc)
        self.assertIn("pull_request:", doc)
        self.assertIn("pull_request_target", doc)  # explicit warning never to use it
        self.assertIn("scripts/qorhub_check.sh", doc)
        self.assertIn("https://conwan30.github.io/qorhub/check/", doc)
        self.assertIn("Scope boundary", doc)
        assert_no_banned_wording(self, doc, "docs/pilot/stage02/QUICKSTART.md")


if __name__ == "__main__":
    unittest.main()
