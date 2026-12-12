"""Tests for v0.7 transition vectors, pinned digest stability, and pin refusal."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from qorhub_pq.constants import VECTORS_MISMATCH, VERDICT_SET, PQError
from qorhub_pq.vectors import DEFAULT_PIN_PATH, DEFAULT_VECTORS_PATH, load_pin_digest, run_vectors

PACKAGE_ROOT = Path(__file__).resolve().parent.parent


class VectorsAndPinTests(unittest.TestCase):
    def test_vectors_two_runs_identical_and_pin_verified(self) -> None:
        r1 = run_vectors()
        r2 = run_vectors()
        self.assertEqual(r1["vectors_digest"], r2["vectors_digest"])
        self.assertEqual(r1["result_bytes"], r2["result_bytes"])
        self.assertEqual(r1["total"], 32)
        self.assertEqual(r1["passed"], 32)
        self.assertTrue(r1["pin_match"])
        self.assertEqual(r1["vectors_digest"], load_pin_digest(DEFAULT_PIN_PATH))

        by_id = {row["id"]: row for row in r1["result"]["results"]}
        for row in r1["result"]["results"]:
            self.assertIn(row["verdict"], VERDICT_SET)

        expected_codes = {
            "t01-keyid-ed25519-accept": ("ACCEPT", "OK"),
            "t02-keyid-unknown-suite-refuse": ("REFUSE", "BAD_KEY_ID"),
            "t03-keyid-uppercase-hex-refuse": ("REFUSE", "BAD_KEY_ID"),
            "t04-fingerprint-mldsa65-accept": ("ACCEPT", "OK"),
            "t05-fingerprint-hybrid-accept": ("ACCEPT", "OK"),
            "t06-fingerprint-mismatch-refuse": ("REJECT", "PQ_KEY_FINGERPRINT_MISMATCH"),
            "t07-sigset-reordered-raw-bytes-refuse": ("REFUSE", "NON_CANONICAL_BYTES"),
            "t08-sigset-stripped-pq-refuse": ("REJECT", "PQ_SIG_STRIPPED"),
            "t09-sigset-mixed-mismatch-refuse": ("REJECT", "PQ_SIG_SET_MISMATCH"),
            "t10-sigset-extra-component-refuse": ("REJECT", "PQ_SIG_SET_MISMATCH"),
            "t11-verify-ed25519-accept": ("ACCEPT", "OK"),
            "t12-verify-ed25519-tamper-refuse": ("REJECT", "PQ_SIG_INVALID"),
            "t13-verify-mldsa65-accept": ("ACCEPT", "OK"),
            "t14-verify-mldsa65-tamper-refuse": ("REJECT", "PQ_SIG_INVALID"),
            "t15-verify-hybrid-accept": ("ACCEPT", "OK"),
            "t16-verify-hybrid-pq-tamper-refuse": ("REJECT", "PQ_SIG_INVALID"),
            "t17-verify-mldsa87-accept": ("ACCEPT", "OK"),
            "t18-verify-slhdsa-256s-accept": ("ACCEPT", "OK"),
            "t19-policy-boundary-hybrid-accept": ("ACCEPT", "OK"),
            "t20-policy-classical-after-boundary-refuse": ("REJECT", "PQ_DOWNGRADE"),
            "t21-policy-hybrid-after-pq-only-refuse": ("REJECT", "PQ_DOWNGRADE"),
            "t22-policy-alg-not-allowed-refuse": ("REJECT", "PQ_ALG_NOT_ALLOWED"),
            "t23-policy-digest-mismatch-refuse": ("REJECT", "PQ_POLICY_MISMATCH"),
            "t24-policy-floor-loosened-refuse": ("REJECT", "PQ_POLICY_LOOSENED"),
            "t25-readiness-accept": ("ACCEPT", "OK"),
            "t26-readiness-owner-class-below-refuse": ("REJECT", "PQ_OWNER_CLASS_BELOW_POLICY"),
            "t27-readiness-seal-missing-incomplete": ("INCOMPLETE", "PQ_SEAL_MISSING"),
            "t28-readiness-verifier-unavailable-error": ("ERROR", "PQ_VERIFIER_UNAVAILABLE"),
            "t29-verify-hybrid-ed25519-tamper-refuse": ("REJECT", "PQ_SIG_INVALID"),
            "t30-verify-mldsa65-truncated-sig-refuse": ("REJECT", "PQ_SIG_INVALID"),
            "t31-verify-mldsa65-wrong-key-refuse": ("REJECT", "PQ_SIG_INVALID"),
            "t32-keyid-suite-prefix-swap-refuse": ("REJECT", "PQ_KEY_FINGERPRINT_MISMATCH"),
        }
        self.assertEqual(len(expected_codes), 32)
        for vid, (exp_verdict, exp_code) in expected_codes.items():
            self.assertIn(vid, by_id)
            self.assertEqual(by_id[vid]["verdict"], exp_verdict)
            self.assertEqual(by_id[vid]["code"], exp_code)

    def test_run_vectors_refuses_none_empty_or_missing_pin(self) -> None:
        for bad_pin in (None, "", "   ", "none", "NONE"):
            with self.subTest(bad_pin=bad_pin):
                with self.assertRaises(PQError) as ctx:
                    run_vectors(DEFAULT_VECTORS_PATH, pin_path=bad_pin)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.code, VECTORS_MISMATCH)

        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.sha256"
            with self.assertRaises(PQError) as ctx:
                run_vectors(DEFAULT_VECTORS_PATH, pin_path=missing)
            self.assertEqual(ctx.exception.code, VECTORS_MISMATCH)

            wrong = Path(tmp) / "wrong.sha256"
            wrong.write_bytes(b"0" * 64 + b"\n")
            with self.assertRaises(PQError) as ctx:
                run_vectors(DEFAULT_VECTORS_PATH, pin_path=wrong)
            self.assertEqual(ctx.exception.code, VECTORS_MISMATCH)

    def test_cli_refuses_pin_none(self) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(PACKAGE_ROOT)
        for bad in ("none", ""):
            proc = subprocess.run(
                [sys.executable, "-m", "qorhub_pq", "run-vectors", "--pin", bad],
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
                shell=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn(VECTORS_MISMATCH, proc.stderr)


if __name__ == "__main__":
    unittest.main()
