"""Offline end-to-end tests for actions/qorhub-verify and scripts/qorhub_check.sh."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "ideas" / "agent-hub-contract"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402
from qorhub_contract import jcs_bytes, sha256_hex  # noqa: E402
CLI_SCRIPT = REPO_ROOT / "scripts" / "qorhub_check.sh"
BUNDLE_SCRIPT = REPO_ROOT / "scripts" / "qorhub_bundle.py"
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
                encoding="utf-8",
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

    @staticmethod
    def _build_signed_receipt(
        home_seed: int = 1,
        ref_seed: int = 2,
        match_id: str = "m1",
    ) -> tuple[str, str, str, str]:
        home_sk = Ed25519PrivateKey.from_private_bytes(bytes([home_seed]) * 32)
        ref_sk = Ed25519PrivateKey.from_private_bytes(bytes([ref_seed]) * 32)
        home_pub = home_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        ref_pub = ref_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        home_kid = sha256_hex(bytes.fromhex(home_pub))[:16]
        ref_kid = sha256_hex(bytes.fromhex(ref_pub))[:16]
        unsigned = {
            "agreement": {"mismatches": [], "timelines_agree": None},
            "challenges": [],
            "checkpoints": {},
            "match": {
                "ended_ms": 2,
                "game": "demo",
                "match_id": match_id,
                "mode": "single",
                "platform": "pc",
                "scorebug_profile": "test",
                "started_ms": 1,
            },
            "players": [
                {"key_kind": "software", "player_id": "p", "pubkey": home_pub, "role": "home"}
            ],
            "referee": {"key_id": ref_kid, "key_kind": "local", "pubkey": ref_pub},
            "result": {
                "away_score": 0,
                "final_t_ms": 2,
                "home_score": 1,
                "method": "end_menu_read",
                "quarter": 1,
                "winner": "home",
            },
            "schema": "qor-receipt/v0",
            "signals": {},
            "trust_tier": "single-\u0061ttested",
        }
        payload = jcs_bytes(unsigned)
        signed = dict(
            unsigned,
            signatures={
                "players": {"home": {"key_id": home_kid, "sig": home_sk.sign(payload).hex()}},
                "referee": {"key_id": ref_kid, "sig": ref_sk.sign(payload).hex()},
            },
        )
        receipt_sha = sha256_hex(jcs_bytes(signed))
        return jcs_bytes(signed).decode("utf-8"), home_pub, ref_pub, receipt_sha

    def test_receipt_mode_valid_inline_file_pubkey_and_env(self) -> None:
        receipt_str, home_pub, ref_pub, receipt_sha = self._build_signed_receipt()
        ref_fp = hashlib.sha256(bytes.fromhex(ref_pub)).hexdigest()
        home_fp = hashlib.sha256(bytes.fromhex(home_pub)).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            receipt_path = tmp_dir / "receipt.json"
            receipt_path.write_text(receipt_str, encoding="utf-8")
            pins_path = tmp_dir / "pins.json"
            pins_obj = {
                "referee": ref_pub,
                "players": [{"handle": "home", "pubkey": home_pub}],
            }
            pins_path.write_text(json.dumps(pins_obj), encoding="utf-8")

            # 1. Inline --pins JSON
            p1, s1, o1 = self._run_cli(
                [
                    "--mode",
                    "receipt",
                    "--artifact",
                    str(receipt_path),
                    "--pins",
                    json.dumps({"referee": ref_pub}),
                    "--json",
                ]
            )
            self.assertEqual(p1.returncode, 0, p1.stderr + p1.stdout)
            d1 = json.loads(p1.stdout)
            self.assertTrue(d1["ok"])
            self.assertEqual(d1["result"], "PASS")
            self.assertEqual(d1["verdict"], "PASS")
            self.assertEqual(d1["error_code"], "")
            self.assertEqual(d1["schema"], "qor-receipt/v0")
            self.assertEqual(d1["match_id"], "m1")
            self.assertEqual(d1["receipt_jcs_sha256"], receipt_sha)
            self.assertEqual(d1["verified_signers"], ["home", "referee"])
            self.assertEqual(d1["key_fingerprint_sha256"], ref_fp)
            self.assertIn(
                "Receipt envelope signatures only; does not replay match evidence or decide a winner",
                d1["scope_boundary"],
            )
            self.assertEqual(o1["result"], "PASS")
            self.assertEqual(o1["verdict"], "PASS")
            self.assertEqual(o1["key_fingerprint_sha256"], ref_fp)
            self.assertIn("`PASS`", s1)
            self.assertIn("`m1`", s1)
            self.assertIn("`home, referee`", s1)
            self.assertIn(ref_fp, s1)
            self.assertIn(
                "Receipt envelope signatures only; does not replay match evidence or decide a winner",
                s1,
            )
            assert_no_banned_wording(self, s1, "receipt valid summary")

            # 2. --pins file path (referee + player)
            p2, s2, _ = self._run_cli(
                [
                    "--mode",
                    "receipt",
                    "--artifact",
                    str(receipt_path),
                    "--pins",
                    str(pins_path),
                    "--json",
                ]
            )
            self.assertEqual(p2.returncode, 0, p2.stderr + p2.stdout)
            d2 = json.loads(p2.stdout)
            self.assertTrue(d2["ok"])
            self.assertEqual(d2["verdict"], "PASS")
            self.assertIn(home_fp, s2)
            self.assertIn(ref_fp, s2)
            assert_no_banned_wording(self, s2, "receipt file pins summary")

            # 3. --pubkey shortcut
            p3, _, _ = self._run_cli(
                [
                    "--mode",
                    "receipt",
                    "--artifact",
                    str(receipt_path),
                    "--pubkey",
                    ref_pub,
                    "--json",
                ]
            )
            self.assertEqual(p3.returncode, 0, p3.stderr + p3.stdout)
            self.assertEqual(json.loads(p3.stdout)["verdict"], "PASS")

            # 4. Env var invocation matching action.yml contract
            p4, s4, o4 = self._run_cli(
                [],
                extra_env={
                    "QORHUB_MODE": "receipt",
                    "QORHUB_ARTIFACT_PATH": str(receipt_path),
                    "QORHUB_PINS": json.dumps(pins_obj),
                    "QORHUB_PINNED_PUBKEY_HEX": "",
                },
            )
            self.assertEqual(p4.returncode, 0, p4.stderr + p4.stdout)
            self.assertEqual(o4["result"], "PASS")
            self.assertIn(ref_fp, s4)

    def test_receipt_mode_fail_closed_cases(self) -> None:
        receipt_str, home_pub, ref_pub, _ = self._build_signed_receipt()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            receipt_path = tmp_dir / "receipt.json"
            receipt_path.write_text(receipt_str, encoding="utf-8")

            tampered_path = tmp_dir / "receipt-tampered.json"
            tampered_path.write_text(
                receipt_str.replace('"home_score":1', '"home_score":2', 1),
                encoding="utf-8",
            )

            bad_json_path = tmp_dir / "receipt-bad.json"
            bad_json_path.write_text("{not json", encoding="utf-8")

            # Tampered receipt -> BAD_SIGNATURE
            p_tamp, s_tamp, o_tamp = self._run_cli(
                [
                    "--mode",
                    "receipt",
                    "--artifact",
                    str(tampered_path),
                    "--pins",
                    json.dumps({"referee": ref_pub}),
                    "--json",
                ]
            )
            self.assertEqual(p_tamp.returncode, 1)
            d_tamp = json.loads(p_tamp.stdout)
            self.assertFalse(d_tamp["ok"])
            self.assertEqual(d_tamp["result"], "FAIL CLOSED")
            self.assertEqual(d_tamp["error_code"], "BAD_SIGNATURE")
            self.assertEqual(o_tamp["error_code"], "BAD_SIGNATURE")
            assert_no_banned_wording(self, s_tamp, "receipt tampered summary")

            # Wrong referee / player pin -> INTERFACE_ROLE_KEY_MISMATCH
            for args in [
                ["--pins", json.dumps({"referee": WRONG_HEX64})],
                ["--pubkey", WRONG_HEX64],
                ["--pins", json.dumps({"players": [{"handle": "home", "pubkey": WRONG_HEX64}]})],
            ]:
                p_wrong, _, o_wrong = self._run_cli(
                    ["--mode", "receipt", "--artifact", str(receipt_path), *args, "--json"]
                )
                self.assertEqual(p_wrong.returncode, 1, f"args={args}")
                self.assertEqual(json.loads(p_wrong.stdout)["error_code"], "INTERFACE_ROLE_KEY_MISMATCH")
                self.assertEqual(o_wrong["error_code"], "INTERFACE_ROLE_KEY_MISMATCH")

            # Missing trust root -> NO_TRUST_ROOT
            for args in [
                [],
                ["--pins", "{}"],
                ["--pins", '{"referee":null,"players":[]}'],
            ]:
                p_empty, s_empty, o_empty = self._run_cli(
                    ["--mode", "receipt", "--artifact", str(receipt_path), *args, "--json"]
                )
                self.assertEqual(p_empty.returncode, 1, f"args={args}")
                d_empty = json.loads(p_empty.stdout)
                self.assertEqual(d_empty["result"], "FAIL CLOSED")
                self.assertEqual(d_empty["error_code"], "NO_TRUST_ROOT")
                self.assertEqual(o_empty["error_code"], "NO_TRUST_ROOT")
                assert_no_banned_wording(self, s_empty, "receipt missing root summary")

            # Malformed pins / inputs
            malformed_cases = [
                (["--pins", json.dumps({"referee": ref_pub, "extra": 1})], "SCHEMA_ERROR"),
                (
                    [
                        "--pins",
                        json.dumps(
                            {
                                "players": [
                                    {"handle": "home", "pubkey": home_pub},
                                    {"handle": "home", "pubkey": home_pub},
                                ]
                            }
                        ),
                    ],
                    "SCHEMA_ERROR",
                ),
                (["--pins", json.dumps({"referee": ref_pub}), "--pubkey", ref_pub], "SCHEMA_ERROR"),
                (["--pins", json.dumps({"referee": ref_pub.upper()})], "PINNED_PUBKEY_INVALID"),
                (["--pins", json.dumps({"referee": "zz" * 32})], "PINNED_PUBKEY_INVALID"),
                (["--pubkey", ref_pub.upper()], "PINNED_PUBKEY_INVALID"),
                (["--pins", "not-json"], "JSON_PARSE_ERROR"),
            ]
            for extra_args, expected_code in malformed_cases:
                p_mal, _, _ = self._run_cli(
                    ["--mode", "receipt", "--artifact", str(receipt_path), *extra_args, "--json"]
                )
                self.assertEqual(p_mal.returncode, 1, f"extra_args={extra_args}")
                self.assertEqual(
                    json.loads(p_mal.stdout)["error_code"],
                    expected_code,
                    f"extra_args={extra_args}",
                )

            # Malformed receipt JSON -> JSON_PARSE_ERROR
            p_bad_json, _, _ = self._run_cli(
                [
                    "--mode",
                    "receipt",
                    "--artifact",
                    str(bad_json_path),
                    "--pins",
                    json.dumps({"referee": ref_pub}),
                    "--json",
                ]
            )
            self.assertEqual(p_bad_json.returncode, 1)
            self.assertEqual(json.loads(p_bad_json.stdout)["error_code"], "JSON_PARSE_ERROR")

    def test_receipt_mode_match_id_sanitized_in_step_summary(self) -> None:
        injected_match_id = "m1`\n- **Result:** `FAIL CLOSED`\n`injected"
        receipt_str, _, ref_pub, _ = self._build_signed_receipt(match_id=injected_match_id)
        with tempfile.TemporaryDirectory() as tmp:
            receipt_path = Path(tmp) / "receipt-injected.json"
            receipt_path.write_text(receipt_str, encoding="utf-8")
            proc, summary, gh_out = self._run_cli(
                [
                    "--mode",
                    "receipt",
                    "--artifact",
                    str(receipt_path),
                    "--pins",
                    json.dumps({"referee": ref_pub}),
                    "--json",
                ]
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertEqual(gh_out["result"], "PASS")
            self.assertIn("- **Result:** `PASS`", summary)
            self.assertNotIn("- **Result:** `FAIL CLOSED`", summary)
            self.assertIn("m1' - **Result:** 'FAIL CLOSED' 'injected", summary)
            assert_no_banned_wording(self, summary, "receipt injected match_id summary")

    @staticmethod
    def _build_signed_sidecar(
        seed: int,
        parent_sha: str,
        hud_status: str = "PASS",
    ) -> tuple[str, str]:
        sk = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
        pub_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        hud_entry: dict[str, object] = {
            "confidence_bps": 9000 if hud_status == "PASS" else 2000,
            "offset_us": 0,
            "sample_count": 10 if hud_status == "PASS" else 2,
            "status": hud_status,
        }
        if hud_status != "PASS":
            hud_entry["reason"] = "hud check"
        ch = {"confidence_bps": 9000, "offset_us": 0, "sample_count": 10, "status": "PASS"}
        unsigned = {
            "clock_sync": {"drift_ppm": 0, "hid_transport": "usb_0x01", "warmup_frames_dropped": 12},
            "correlations": {
                "haptics_rumble": dict(ch),
                "hdmi_audio_onset": dict(ch),
                "hid_inputs": dict(ch),
                "hud_events": hud_entry,
                "imu_volatile": dict(ch),
                "optical_flow": dict(ch),
            },
            "imu_privacy": {"ring_buffer_ms": 1000, "zeroized": True},
            "key_id": f"ed25519:{pub_hex}",
            "parent_receipt_jcs_sha256": parent_sha,
            "schema": "qortrio.sidecar.v1",
        }
        sig_hex = sk.sign(b"qortrio.sidecar.v1\n" + jcs_bytes(unsigned)).hex()
        signed = dict(unsigned, sig=sig_hex)
        return jcs_bytes(signed).decode("utf-8"), pub_hex

    @staticmethod
    def _build_signed_hash_stamp(seed: int, receipt_sha: str) -> tuple[str, str]:
        sk = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
        pub_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        key_id = sha256_hex(bytes.fromhex(pub_hex))[:16]
        claims = (
            "Auxiliary hash-only timestamp: records when this QorTime service observed these "
            "SHA-256 digests. Not a referee match ruling, no \x67old, and does not establish "
            "capture validity or who held the controller."
        )
        unsigned = {
            "alg": "Ed25519",
            "claims": claims,
            "client_nonce": "44" * 32,
            "digests": {
                "chunks": 12,
                "hand_timeline_head": "11" * 32,
                "hand_timeline_sha256": "22" * 32,
                "receipt_sha256": receipt_sha,
            },
            "issued_wall_ms": 1796980000000,
            "key_id": key_id,
            "ledger_seq": 7,
            "prev_ledger_sha256": "00" * 32,
            "schema": "qortime.aux.hash_stamp.v1",
            "service": "qortime-aux-hash-stamp",
        }
        u_bytes = jcs_bytes(unsigned)

        def frame(label: bytes, data: bytes) -> bytes:
            return len(label).to_bytes(8, "big") + label + len(data).to_bytes(8, "big") + data

        stamp_id = sha256_hex(frame(b"QORTIME-AUX-STAMP-ID-v1", u_bytes))
        sig_hex = sk.sign(frame(b"QORTIME-AUX-HASH-STAMP-v1", u_bytes)).hex()
        signed = {
            "public_key": pub_hex,
            "schema": "qortime.aux.hash_stamp.v1",
            "sig": sig_hex,
            "stamp_id": stamp_id,
            "unsigned_payload": unsigned,
        }
        return jcs_bytes(signed).decode("utf-8"), pub_hex

    @staticmethod
    def _build_signed_log_jsonl(seed: int, commit_sha: str) -> tuple[str, str, str]:
        sk = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
        pub_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        kid = f"ed25519:{pub_hex}"

        def sign_entry(seq: int, prev: str, entry_type: str, body: dict[str, object]) -> tuple[str, str]:
            unsigned = {
                "body": body,
                "entry_type": entry_type,
                "key_id": kid,
                "prev_hash": prev,
                "role": "RUNNER",
                "schema_version": "qorhub.log.v0.6",
                "seq": seq,
            }
            sig_hex = sk.sign(b"qorhub.log.v0.6\x00" + jcs_bytes(unsigned)).hex()
            signed = dict(unsigned, sig=sig_hex)
            raw = jcs_bytes(signed).decode("utf-8")
            return raw, sha256_hex(raw.encode("utf-8"))

        e0, h0 = sign_entry(0, "0" * 64, "trust_root", {"roles": [{"key_id": kid, "role": "RUNNER"}]})
        e1, h1 = sign_entry(1, h0, "hop", {"commit": commit_sha})
        return f"{e0}\n{e1}\n", pub_hex, h1

    @staticmethod
    def _run_bundler(args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(BUNDLE_SCRIPT), *args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def test_bundle_mode_e2e_match_and_agent_log_roundtrips(self) -> None:
        receipt_str, home_pub, ref_pub, receipt_sha = self._build_signed_receipt(1, 2, "m1")
        sidecar_abstain, sc_pub = self._build_signed_sidecar(3, receipt_sha, "ABSTAIN_UNCERTAIN")
        sidecar_pass, _ = self._build_signed_sidecar(3, receipt_sha, "PASS")
        sidecar_fail, _ = self._build_signed_sidecar(3, receipt_sha, "FAIL")
        stamp_match, st_pub = self._build_signed_hash_stamp(4, receipt_sha)
        commit_40 = "ab" * 20
        log_jsonl, runner_pub, log_head = self._build_signed_log_jsonl(5, commit_40)
        stamp_log, log_st_pub = self._build_signed_hash_stamp(6, log_head)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            rec_path = t / "receipt.json"
            rec_path.write_text(receipt_str, encoding="utf-8")
            sc_ab_path = t / "sidecar-abstain.json"
            sc_ab_path.write_text(sidecar_abstain, encoding="utf-8")
            sc_pass_path = t / "sidecar-pass.json"
            sc_pass_path.write_text(sidecar_pass, encoding="utf-8")
            sc_fail_path = t / "sidecar-fail.json"
            sc_fail_path.write_text(sidecar_fail, encoding="utf-8")
            st_match_path = t / "stamp-match.json"
            st_match_path.write_text(stamp_match, encoding="utf-8")
            manifest_match = t / "manifest-match.json"
            bundle_ab = t / "bundle-match-abstain.json"
            bundle_pass = t / "bundle-match-pass.json"
            bundle_fail = t / "bundle-match-fail.json"

            # 1. Generate manifest + pack 3-layer match bundle (ABSTAIN_UNCERTAIN)
            mk = self._run_bundler(
                [
                    "manifest",
                    "--label",
                    "e2e-match",
                    "--referee",
                    ref_pub,
                    "--player",
                    f"home={home_pub}",
                    "--sidecar-pubkey",
                    sc_pub,
                    "--stamp-pubkey",
                    st_pub,
                    "--out",
                    str(manifest_match),
                ]
            )
            self.assertEqual(mk.returncode, 0, mk.stdout + mk.stderr)
            manifest_sha = json.loads(mk.stdout)["manifest_jcs_sha256"]

            pk_ab = self._run_bundler(
                [
                    "pack",
                    "--kind",
                    "match",
                    "--receipt",
                    str(rec_path),
                    "--sidecar",
                    str(sc_ab_path),
                    "--hash-stamp",
                    str(st_match_path),
                    "--bundle-id",
                    "b-abstain",
                    "--out",
                    str(bundle_ab),
                ]
            )
            self.assertEqual(pk_ab.returncode, 0, pk_ab.stdout + pk_ab.stderr)

            # Verify file --manifest -> rc=0, ABSTAIN_UNCERTAIN (never upgraded to PASS)
            p_ab, s_ab, o_ab = self._run_cli(
                [
                    "--mode",
                    "bundle",
                    "--artifact",
                    str(bundle_ab),
                    "--manifest",
                    str(manifest_match),
                    "--json",
                ]
            )
            self.assertEqual(p_ab.returncode, 0, p_ab.stderr + p_ab.stdout)
            d_ab = json.loads(p_ab.stdout)
            self.assertTrue(d_ab["ok"])
            self.assertEqual(d_ab["result"], "ABSTAIN_UNCERTAIN")
            self.assertEqual(d_ab["verdict"], "ABSTAIN_UNCERTAIN")
            self.assertEqual(d_ab["bundle_kind"], "match")
            self.assertEqual(d_ab["bundle_scope"], "bundle-match-coupled-full")
            self.assertEqual(d_ab["manifest_jcs_sha256"], manifest_sha)
            self.assertEqual(d_ab["key_fingerprint_sha256"], manifest_sha)
            self.assertEqual(d_ab["receipt_jcs_sha256"], receipt_sha)
            self.assertEqual(o_ab["result"], "ABSTAIN_UNCERTAIN")
            self.assertEqual(o_ab["verdict"], "ABSTAIN_UNCERTAIN")
            self.assertEqual(o_ab["key_fingerprint_sha256"], manifest_sha)
            self.assertIn("`ABSTAIN_UNCERTAIN`", s_ab)
            self.assertIn("NOT", s_ab)
            self.assertIn("Explicit scope boundary", s_ab)
            assert_no_banned_wording(self, s_ab, "bundle abstain summary")

            # Verify inline --manifest + QORHUB_MANIFEST env var
            manifest_text = manifest_match.read_text(encoding="utf-8").strip()
            p_inline, _, _ = self._run_cli(
                ["--mode", "bundle", "--artifact", str(bundle_ab), "--manifest", manifest_text, "--json"]
            )
            self.assertEqual(p_inline.returncode, 0, p_inline.stderr + p_inline.stdout)
            self.assertEqual(json.loads(p_inline.stdout)["verdict"], "ABSTAIN_UNCERTAIN")

            p_env, _, o_env = self._run_cli(
                [],
                extra_env={
                    "QORHUB_MODE": "bundle",
                    "QORHUB_ARTIFACT_PATH": str(bundle_ab),
                    "QORHUB_MANIFEST": str(manifest_match),
                    "QORHUB_PINNED_PUBKEY_HEX": "",
                    "QORHUB_PINS": "",
                },
            )
            self.assertEqual(p_env.returncode, 0, p_env.stderr + p_env.stdout)
            self.assertEqual(o_env["verdict"], "ABSTAIN_UNCERTAIN")

            # 2. Match PASS bundle
            pk_pass = self._run_bundler(
                [
                    "pack",
                    "--kind",
                    "match",
                    "--receipt",
                    str(rec_path),
                    "--sidecar",
                    str(sc_pass_path),
                    "--hash-stamp",
                    str(st_match_path),
                    "--out",
                    str(bundle_pass),
                ]
            )
            self.assertEqual(pk_pass.returncode, 0, pk_pass.stdout + pk_pass.stderr)
            p_pass, s_pass, o_pass = self._run_cli(
                ["--mode", "bundle", "--artifact", str(bundle_pass), "--manifest", str(manifest_match), "--json"]
            )
            self.assertEqual(p_pass.returncode, 0, p_pass.stderr + p_pass.stdout)
            self.assertEqual(json.loads(p_pass.stdout)["verdict"], "PASS")
            self.assertEqual(o_pass["result"], "PASS")
            assert_no_banned_wording(self, s_pass, "bundle pass summary")

            # 3. Match FAIL sidecar bundle -> exit 1 (SIDECAR_CORRELATION_FAIL)
            pk_fail = self._run_bundler(
                [
                    "pack",
                    "--kind",
                    "match",
                    "--receipt",
                    str(rec_path),
                    "--sidecar",
                    str(sc_fail_path),
                    "--out",
                    str(bundle_fail),
                ]
            )
            self.assertEqual(pk_fail.returncode, 0, pk_fail.stdout + pk_fail.stderr)
            p_fail, _, o_fail = self._run_cli(
                ["--mode", "bundle", "--artifact", str(bundle_fail), "--manifest", str(manifest_match), "--json"]
            )
            self.assertEqual(p_fail.returncode, 1)
            d_fail = json.loads(p_fail.stdout)
            self.assertFalse(d_fail["ok"])
            self.assertEqual(d_fail["result"], "FAIL CLOSED")
            self.assertEqual(d_fail["error_code"], "SIDECAR_CORRELATION_FAIL")
            self.assertEqual(o_fail["verdict"], "FAIL")

            # 4. Agent log bundle with commit_sha + hash_stamp
            log_path = t / "agent.jsonl"
            log_path.write_text(log_jsonl, encoding="utf-8")
            st_log_path = t / "stamp-log.json"
            st_log_path.write_text(stamp_log, encoding="utf-8")
            manifest_log = t / "manifest-log.json"
            bundle_log = t / "bundle-log.json"

            mk_log = self._run_bundler(
                [
                    "manifest",
                    "--label",
                    "e2e-log",
                    "--role",
                    f"RUNNER=ed25519:{runner_pub}",
                    "--stamp-pubkey",
                    log_st_pub,
                    "--out",
                    str(manifest_log),
                ]
            )
            self.assertEqual(mk_log.returncode, 0, mk_log.stdout + mk_log.stderr)
            pk_log = self._run_bundler(
                [
                    "pack",
                    "--kind",
                    "agent_log",
                    "--log",
                    str(log_path),
                    "--commit-sha",
                    commit_40,
                    "--hash-stamp",
                    str(st_log_path),
                    "--out",
                    str(bundle_log),
                ]
            )
            self.assertEqual(pk_log.returncode, 0, pk_log.stdout + pk_log.stderr)
            p_log, s_log, o_log = self._run_cli(
                ["--mode", "bundle", "--artifact", str(bundle_log), "--manifest", str(manifest_log), "--json"]
            )
            self.assertEqual(p_log.returncode, 0, p_log.stderr + p_log.stdout)
            d_log = json.loads(p_log.stdout)
            self.assertEqual(d_log["verdict"], "PASS")
            self.assertEqual(d_log["bundle_kind"], "agent_log")
            self.assertEqual(d_log["bundle_scope"], "bundle-agent-log-and-stamp")
            self.assertEqual(d_log["entries"], 2)
            self.assertEqual(d_log["commit_sha"], commit_40)
            self.assertEqual(d_log["log_head_sha256"], log_head)
            self.assertEqual(o_log["result"], "PASS")
            assert_no_banned_wording(self, s_log, "bundle agent_log summary")

    def test_bundle_mode_fail_closed_cases_and_summary_sanitization(self) -> None:
        receipt_str, home_pub, ref_pub, receipt_sha = self._build_signed_receipt(1, 2, "m1")
        sidecar_ok, sc_pub = self._build_signed_sidecar(3, receipt_sha, "PASS")
        stamp_ok, st_pub = self._build_signed_hash_stamp(4, receipt_sha)
        commit_40 = "ab" * 20
        log_jsonl, runner_pub, log_head = self._build_signed_log_jsonl(5, commit_40)
        stamp_log, log_st_pub = self._build_signed_hash_stamp(6, log_head)

        manifest_obj = {
            "label": "neg-test",
            "players": [{"handle": "home", "pubkey": home_pub}],
            "referee": ref_pub,
            "roles": [{"key_id": f"ed25519:{runner_pub}", "role": "RUNNER"}],
            "schema": "qorhub.keys.v1",
            "sidecar_pubkey": sc_pub,
            "stamp_pubkey": st_pub,
        }
        bundle_match_obj = {
            "hash_stamp": json.loads(stamp_ok),
            "kind": "match",
            "receipt": json.loads(receipt_str),
            "schema": "qor.bundle.v1",
            "sidecar": json.loads(sidecar_ok),
        }

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            manifest_path = t / "manifest.json"
            manifest_path.write_text(json.dumps(manifest_obj), encoding="utf-8")
            bundle_path = t / "bundle.json"
            bundle_path.write_text(json.dumps(bundle_match_obj), encoding="utf-8")

            # 1. Missing --manifest -> NO_TRUST_ROOT
            p_nom, _, o_nom = self._run_cli(["--mode", "bundle", "--artifact", str(bundle_path), "--json"])
            self.assertEqual(p_nom.returncode, 1)
            self.assertEqual(json.loads(p_nom.stdout)["error_code"], "NO_TRUST_ROOT")
            self.assertEqual(o_nom["error_code"], "NO_TRUST_ROOT")

            # 2. Conflicting --pins / --pubkey -> SCHEMA_ERROR
            for conflict in (["--pins", "{}"], ["--pubkey", ref_pub]):
                p_conf, _, _ = self._run_cli(
                    ["--mode", "bundle", "--artifact", str(bundle_path), "--manifest", str(manifest_path), *conflict, "--json"]
                )
                self.assertEqual(p_conf.returncode, 1)
                self.assertEqual(json.loads(p_conf.stdout)["error_code"], "SCHEMA_ERROR")

            # 3. Symlink and broken-symlink manifest / pins -> MANIFEST_NOT_FILE / PINS_NOT_FILE
            if hasattr(os, "symlink"):
                sym_manifest = t / "sym-manifest.json"
                os.symlink(manifest_path, sym_manifest)
                p_sym, _, _ = self._run_cli(
                    ["--mode", "bundle", "--artifact", str(bundle_path), "--manifest", str(sym_manifest), "--json"]
                )
                self.assertEqual(p_sym.returncode, 1)
                self.assertEqual(json.loads(p_sym.stdout)["error_code"], "MANIFEST_NOT_FILE")

                broken_manifest = t / "broken-manifest.json"
                os.symlink(t / "does-not-exist.json", broken_manifest)
                p_brk_m, _, _ = self._run_cli(
                    ["--mode", "bundle", "--artifact", str(bundle_path), "--manifest", str(broken_manifest), "--json"]
                )
                self.assertEqual(p_brk_m.returncode, 1)
                self.assertEqual(json.loads(p_brk_m.stdout)["error_code"], "MANIFEST_NOT_FILE")

                rec_path = t / "rec-for-symlink.json"
                rec_path.write_text(receipt_str, encoding="utf-8")
                broken_pins = t / "broken-pins.json"
                os.symlink(t / "missing-pins.json", broken_pins)
                p_brk_p, _, _ = self._run_cli(
                    ["--mode", "receipt", "--artifact", str(rec_path), "--pins", str(broken_pins), "--json"]
                )
                self.assertEqual(p_brk_p.returncode, 1)
                self.assertEqual(json.loads(p_brk_p.stdout)["error_code"], "PINS_NOT_FILE")

            # 3b. Mismatched bundle kind vs scope prefix -> RESULT_SHAPE_INVALID (via isValidBundleResultShape)
            verify_url = (ACTION_DIR / "verify.mjs").as_uri()
            node_check = subprocess.run(
                [
                    "node",
                    "--input-type=module",
                    "-e",
                    (
                        f"import {{ isValidBundleResultShape }} from {json.dumps(verify_url)};"
                        "const h = 'a'.repeat(64);"
                        "const matchOk = { ok: true, schema: 'qor.bundle.v1', kind: 'match', verdict: 'PASS', "
                        "scope: 'bundle-match-coupled-full', trust: 'caller-pinned', bundle_jcs_sha256: h, "
                        "manifest_jcs_sha256: h, manifest_label: 'x', match_id: 'm1', receipt_jcs_sha256: h, "
                        "verified_signers: ['home', 'referee'] };"
                        "const badMatchScope = { ...matchOk, scope: 'bundle-agent-log-chain-only' };"
                        "const badLogScope = { ok: true, schema: 'qor.bundle.v1', kind: 'agent_log', verdict: 'PASS', "
                        "scope: 'bundle-match-coupled-full', trust: 'caller-pinned', bundle_jcs_sha256: h, "
                        "manifest_jcs_sha256: h, manifest_label: 'x', entries: 1, log_head_sha256: h };"
                        "if (!isValidBundleResultShape(matchOk)) process.exit(2);"
                        "if (isValidBundleResultShape(badMatchScope)) process.exit(3);"
                        "if (isValidBundleResultShape(badLogScope)) process.exit(4);"
                    ),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(node_check.returncode, 0, node_check.stderr + node_check.stdout)

            # 4. PRIVATE_KEY_FORBIDDEN in manifest and in bundle receipt.signals
            bad_manifest = dict(manifest_obj, seed="00")
            p_pk1, _, _ = self._run_cli(
                ["--mode", "bundle", "--artifact", str(bundle_path), "--manifest", json.dumps(bad_manifest), "--json"]
            )
            self.assertEqual(p_pk1.returncode, 1)
            self.assertEqual(json.loads(p_pk1.stdout)["error_code"], "PRIVATE_KEY_FORBIDDEN")

            bad_sig_bundle = json.loads(json.dumps(bundle_match_obj))
            bad_sig_bundle["receipt"]["signals"] = {"seed": "00"}
            bad_sig_path = t / "bundle-secret.json"
            bad_sig_path.write_text(json.dumps(bad_sig_bundle), encoding="utf-8")
            p_pk2, _, _ = self._run_cli(
                ["--mode", "bundle", "--artifact", str(bad_sig_path), "--manifest", str(manifest_path), "--json"]
            )
            self.assertEqual(p_pk2.returncode, 1)
            self.assertEqual(json.loads(p_pk2.stdout)["error_code"], "PRIVATE_KEY_FORBIDDEN")

            # 5. STAMP_DIGEST_MISMATCH
            wrong_stamp, _ = self._build_signed_hash_stamp(4, "ff" * 32)
            bad_st_bundle = dict(bundle_match_obj, hash_stamp=json.loads(wrong_stamp))
            bad_st_path = t / "bundle-bad-stamp.json"
            bad_st_path.write_text(json.dumps(bad_st_bundle), encoding="utf-8")
            p_st, _, _ = self._run_cli(
                ["--mode", "bundle", "--artifact", str(bad_st_path), "--manifest", str(manifest_path), "--json"]
            )
            self.assertEqual(p_st.returncode, 1)
            self.assertEqual(json.loads(p_st.stdout)["error_code"], "STAMP_DIGEST_MISMATCH")

            # 6. PARENT_HASH_MISMATCH
            wrong_sc, _ = self._build_signed_sidecar(3, "ee" * 32, "PASS")
            bad_sc_bundle = dict(bundle_match_obj, sidecar=json.loads(wrong_sc))
            bad_sc_path = t / "bundle-bad-sidecar.json"
            bad_sc_path.write_text(json.dumps(bad_sc_bundle), encoding="utf-8")
            p_sc, _, _ = self._run_cli(
                ["--mode", "bundle", "--artifact", str(bad_sc_path), "--manifest", str(manifest_path), "--json"]
            )
            self.assertEqual(p_sc.returncode, 1)
            self.assertEqual(json.loads(p_sc.stdout)["error_code"], "PARENT_HASH_MISMATCH")

            # 7. COMMIT_SHA_MISMATCH on agent_log bundle
            log_entries = [json.loads(line) for line in log_jsonl.splitlines()]
            log_manifest = dict(manifest_obj, stamp_pubkey=log_st_pub)
            bad_commit_bundle = {
                "commit_sha": "cc" * 20,
                "hash_stamp": json.loads(stamp_log),
                "kind": "agent_log",
                "log_entries": log_entries,
                "schema": "qor.bundle.v1",
            }
            bad_commit_path = t / "bundle-bad-commit.json"
            bad_commit_path.write_text(json.dumps(bad_commit_bundle), encoding="utf-8")
            p_cm, _, _ = self._run_cli(
                ["--mode", "bundle", "--artifact", str(bad_commit_path), "--manifest", json.dumps(log_manifest), "--json"]
            )
            self.assertEqual(p_cm.returncode, 1)
            self.assertEqual(json.loads(p_cm.stdout)["error_code"], "COMMIT_SHA_MISMATCH")

            # 8. Control chars in manifest.label / bundle_id fail closed; backticks & receipt match_id newlines sanitize cleanly
            bad_lbl_manifest = dict(manifest_obj, label="lbl\nnewline")
            p_bad_lbl, _, _ = self._run_cli(
                ["--mode", "bundle", "--artifact", str(bundle_path), "--manifest", json.dumps(bad_lbl_manifest), "--json"]
            )
            self.assertEqual(p_bad_lbl.returncode, 1)
            self.assertEqual(json.loads(p_bad_lbl.stdout)["error_code"], "MANIFEST_SCHEMA_INVALID")

            bad_bid_bundle = dict(bundle_match_obj, bundle_id="bid\nnewline")
            bad_bid_path = t / "bundle-bad-id.json"
            bad_bid_path.write_text(json.dumps(bad_bid_bundle), encoding="utf-8")
            p_bad_bid, _, _ = self._run_cli(
                ["--mode", "bundle", "--artifact", str(bad_bid_path), "--manifest", str(manifest_path), "--json"]
            )
            self.assertEqual(p_bad_bid.returncode, 1)
            self.assertEqual(json.loads(p_bad_bid.stdout)["error_code"], "BUNDLE_SCHEMA_INVALID")

            inj_match_id = "m1`\n- **Result:** `FAIL CLOSED`\n`z"
            inj_receipt_str, _, _, inj_receipt_sha = self._build_signed_receipt(1, 2, inj_match_id)
            inj_sidecar, _ = self._build_signed_sidecar(3, inj_receipt_sha, "PASS")
            inj_stamp, _ = self._build_signed_hash_stamp(4, inj_receipt_sha)
            inj_manifest = dict(manifest_obj, label="lbl` - **Result:** `FAIL CLOSED` `x")
            inj_bundle = {
                "bundle_id": "bid` - **Result:** `FAIL CLOSED` `y",
                "hash_stamp": json.loads(inj_stamp),
                "kind": "match",
                "receipt": json.loads(inj_receipt_str),
                "schema": "qor.bundle.v1",
                "sidecar": json.loads(inj_sidecar),
            }
            inj_bundle_path = t / "bundle-inj.json"
            inj_bundle_path.write_text(json.dumps(inj_bundle), encoding="utf-8")
            p_inj, s_inj, o_inj = self._run_cli(
                [
                    "--mode",
                    "bundle",
                    "--artifact",
                    str(inj_bundle_path),
                    "--manifest",
                    json.dumps(inj_manifest),
                    "--json",
                ]
            )
            self.assertEqual(p_inj.returncode, 0, p_inj.stderr + p_inj.stdout)
            self.assertEqual(o_inj["result"], "PASS")
            self.assertIn("- **Result:** `PASS`", s_inj)
            self.assertNotIn("- **Result:** `FAIL CLOSED`", s_inj)
            self.assertIn("lbl' - **Result:** 'FAIL CLOSED' 'x", s_inj)
            self.assertIn("bid' - **Result:** 'FAIL CLOSED' 'y", s_inj)
            self.assertIn("m1' - **Result:** 'FAIL CLOSED' 'z", s_inj)
            assert_no_banned_wording(self, s_inj, "bundle injected label summary")


if __name__ == "__main__":
    unittest.main()
