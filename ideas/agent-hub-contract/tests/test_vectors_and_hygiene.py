"""Tests for D3 conformance vectors, stdlib-only imports, LF endings, and PLAN Rule 8 wording."""

from __future__ import annotations

import ast
import re
import sys
import tempfile
import unittest
from pathlib import Path

from qorhub_contract.constants import (
    INTERFACE_CONTRACT_PIN_INVALID,
    VECTORS_MISMATCH,
    ContractError,
)
from qorhub_contract.schema import load_and_validate_contract
from qorhub_contract.vectors import _evaluate_vector, load_pin_digest, run_vectors

PACKAGE_ROOT = Path(__file__).resolve().parent.parent

# PLAN.md Rule 8 banned terms (assembled from parts so this test file itself stays clean)
BANNED_PATTERNS = (
    re.compile(r"\b" + "prove" + r"n\b", re.IGNORECASE),
    re.compile(r"\b" + "prove" + r"s\b", re.IGNORECASE),
    re.compile("anti" + "-cheat", re.IGNORECASE),
    re.compile("verified" + r"\s+" + "skill", re.IGNORECASE),
    re.compile(r"\b" + "attest" + r"ed\b", re.IGNORECASE),
    re.compile(r"\b" + "attest" + r"ation\b", re.IGNORECASE),
    re.compile("who" + "-held", re.IGNORECASE),
    re.compile("proof" + "-of-human", re.IGNORECASE),
    re.compile(r"\bis\s+" + "Con" + r"\b"),
    re.compile(r"\b" + "prove" + r"nance\b", re.IGNORECASE),
    re.compile(r"\b" + "so" + r"ny\b", re.IGNORECASE),
    re.compile(r"\b" + "e" + r"a\b", re.IGNORECASE),
    re.compile(r"\b" + "acti" + r"vision\b", re.IGNORECASE),
    re.compile(r"\b" + "nov" + r"el\b", re.IGNORECASE),
    re.compile(r"\b" + "fir" + r"st\b", re.IGNORECASE),
)


class VectorsAndHygieneTests(unittest.TestCase):
    def test_vectors_two_runs_identical_and_pin_verified(self) -> None:
        r1 = run_vectors()
        r2 = run_vectors()
        self.assertEqual(r1["vectors_digest"], r2["vectors_digest"])
        self.assertEqual(r1["result_bytes"], r2["result_bytes"])
        self.assertEqual(r1["passed"], r1["total"])
        self.assertEqual(r1["total"], 34)
        self.assertTrue(r1["pin_match"])
        self.assertEqual(r1["vectors_digest"], load_pin_digest())

        by_id = {row["id"]: row for row in r1["result"]["results"]}
        self.assertEqual(by_id["v05-jcs-float-refused"]["code"], "FLOAT_FORBIDDEN")
        self.assertEqual(by_id["v07-jcs-cr-refused"]["code"], "CR_FORBIDDEN")
        self.assertEqual(by_id["v09-jcs-dup-key-refused"]["code"], "DUPLICATE_KEY")
        self.assertEqual(by_id["v11-non-canonical-key-order-refused"]["code"], "NON_CANONICAL_BYTES")
        self.assertEqual(by_id["v14-key-id-raw-base64-refused"]["code"], "BAD_KEY_ID")
        self.assertEqual(by_id["v19-verdict-unmapped-refused"]["code"], "VERDICT_UNMAPPED_EXIT")

        # S2 + S5 new vectors
        expected_new = {
            "v20-jcs-neg-zero-refused": ("REFUSE", "NEGATIVE_ZERO_FORBIDDEN"),
            "v21-jcs-nan-refused": ("REFUSE", "NAN_OR_INFINITY_FORBIDDEN"),
            "v22-jcs-infinity-refused": ("REFUSE", "NAN_OR_INFINITY_FORBIDDEN"),
            "v23-jcs-leading-zero-refused": ("REFUSE", "JSON_PARSE_ERROR"),
            "v24-jcs-lone-surrogate-refused": ("REFUSE", "JSON_PARSE_ERROR"),
            "v25-jcs-invalid-utf8-refused": ("REFUSE", "JSON_PARSE_ERROR"),
            "v26-jcs-depth-over-32-refused": ("REFUSE", "JSON_PARSE_ERROR"),
            "v27-jcs-trailing-data-refused": ("REFUSE", "JSON_PARSE_ERROR"),
            "v28-pin-not-expired-boundary": ("ACCEPT", "OK"),
            "v29-pin-expired-refused": ("REFUSE", "INTERFACE_CONTRACT_PIN_EXPIRED"),
            "v30-pin-missing-clock-refused": ("REFUSE", "INTERFACE_CONTRACT_PIN_INVALID"),
            "v31-hop-role-builder-accepted": ("ACCEPT", "OK"),
            "v32-hop-role-owner-refused": ("REFUSE", "INTERFACE_ROLE_KEY_MISMATCH"),
            "v33-hop-role-worker-refused": ("REFUSE", "INTERFACE_ROLE_KEY_MISMATCH"),
            "v34-hop-role-unknown-refused": ("REFUSE", "INTERFACE_ROLE_KEY_MISMATCH"),
        }
        for vid, (exp_status, exp_code) in expected_new.items():
            self.assertIn(vid, by_id)
            self.assertEqual(by_id[vid]["status"], exp_status)
            self.assertEqual(by_id[vid]["code"], exp_code)

        # Missing now_ms key in pin_expiry_check vector refuses cleanly without KeyError
        missing_clock_res = _evaluate_vector(
            {"id": "missing-clock", "kind": "pin_expiry_check", "valid_until_ms": 100}
        )
        self.assertEqual(missing_clock_res["status"], "REFUSE")
        self.assertEqual(missing_clock_res["code"], INTERFACE_CONTRACT_PIN_INVALID)

    def test_run_vectors_refuses_none_or_skip_pin(self) -> None:
        for bad_pin in (None, "", "   ", "none", "NONE"):
            with self.subTest(bad_pin=bad_pin):
                with self.assertRaises(ContractError) as ctx:
                    run_vectors(pin_path=bad_pin)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.code, VECTORS_MISMATCH)

    def test_vectors_pin_mismatch_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_pin = Path(tmp) / "bad.sha256"
            bad_pin.write_bytes(b"0" * 64 + b"\n")
            with self.assertRaises(ContractError) as ctx:
                run_vectors(pin_path=bad_pin)
            self.assertEqual(ctx.exception.code, VECTORS_MISMATCH)

    def test_u0_own_contract_matches_live_tree_and_vectors(self) -> None:
        digest = run_vectors()["vectors_digest"]
        contract = load_and_validate_contract(
            PACKAGE_ROOT / "contract.json",
            canonical_only=True,
            verify_tree_sha=True,
            expected_vectors_digest=digest,
        )
        self.assertEqual(contract["package"], "qorhub-contract")

    def test_stdlib_only_imports(self) -> None:
        stdlib = sys.stdlib_module_names
        for py_file in (PACKAGE_ROOT / "qorhub_contract").rglob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, stdlib, f"non-stdlib import {top!r} in {py_file}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        top = node.module.split(".")[0]
                        self.assertIn(top, stdlib, f"non-stdlib import {top!r} in {py_file}")

    def test_lf_only_and_banned_word_scan_across_package(self) -> None:
        for path in sorted(PACKAGE_ROOT.rglob("*")):
            if path.is_dir():
                continue
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            raw = path.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR byte found in {path.relative_to(PACKAGE_ROOT)}")
            text = raw.decode("utf-8")
            rel = path.relative_to(PACKAGE_ROOT).as_posix()
            for pat in BANNED_PATTERNS:
                m = pat.search(text)
                self.assertIsNone(
                    m,
                    f"banned pattern {pat.pattern!r} matched {m.group(0)!r} in {rel}" if m else "",
                )


if __name__ == "__main__":
    unittest.main()
