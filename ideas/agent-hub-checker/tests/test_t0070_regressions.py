"""Regression tests for confirmed PR #9 blockers (T-0070)."""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

_PKG_ROOT = str(Path(__file__).resolve().parents[1])
if _PKG_ROOT not in sys.path:
    sys.path.insert(0, _PKG_ROOT)

from qorhub_replay.checker import check_log_bytes, parse_high_water, parse_trust_root_pin
from qorhub_replay.schema import validate_schema

FIX_DIR = Path(__file__).resolve().parent / "fixtures" / "t0070"


def _load_fixture(name: str) -> tuple[bytes, str]:
    raw = ("\n".join((FIX_DIR / name).read_text(encoding="utf-8").splitlines()) + "\n").encode("utf-8")
    first = raw.split(b"\n", 1)[0]
    pin = hashlib.sha256(first).hexdigest()
    return (raw, pin)


class TestT0070Regressions(unittest.TestCase):
    def test_control_baseline_single_accepts(self):
        raw, pin = _load_fixture("baseline-single.jsonl")
        rep, code = check_log_bytes(raw, trust_root_pin=pin, optional_checks="none")
        self.assertEqual(code, 0)
        self.assertEqual(rep["verdict"], "ACCEPT")

    def test_b1_advance_sig_trailing_newline_rejected(self):
        raw, pin = _load_fixture("B1-advance-sig-newline.jsonl")
        rep, code = check_log_bytes(raw, trust_root_pin=pin, optional_checks="none")
        self.assertEqual(code, 20)
        self.assertEqual(rep["reject"]["code"], "SCHEMA_ERROR")

    def test_b1_target_ref_trailing_newline_rejected(self):
        raw, pin = _load_fixture("B1-target-ref-newline.jsonl")
        rep, code = check_log_bytes(raw, trust_root_pin=pin, optional_checks="none")
        self.assertEqual(code, 20)
        self.assertEqual(rep["reject"]["code"], "SCHEMA_ERROR")

    def test_b1_task_id_and_cli_pin_hw_reject_trailing_newline(self):
        raw, pin = _load_fixture("B1-task-id-newline-last.jsonl")
        rep, code = check_log_bytes(raw, trust_root_pin=pin, optional_checks="none")
        self.assertEqual(code, 20)
        self.assertEqual(rep["reject"]["code"], "SCHEMA_ERROR")

        with self.assertRaises(ValueError):
            parse_trust_root_pin(pin + "\n")
        with self.assertRaises(ValueError):
            parse_high_water(f"0:{pin}\n")

        last_entry = json.loads(raw.decode("utf-8").splitlines()[-1])
        errs = validate_schema(last_entry)
        self.assertTrue(errs, "validate_schema must reject task_id ending in newline")

    def test_b2a_cross_task_nonce_reuse_rejected(self):
        raw, pin = _load_fixture("B2a-nonce-reuse.jsonl")
        rep, code = check_log_bytes(raw, trust_root_pin=pin, optional_checks="none")
        self.assertEqual(code, 10)
        all_codes = {c for t in rep["tasks"] for c in t["codes"]}
        self.assertIn("APPROVAL_NONCE_REUSE", all_codes)

    def test_b2b_invalid_advance_does_not_reset_repo_baseline(self):
        raw, pin = _load_fixture("B2b-invalid-advance-baseline.jsonl")
        rep, code = check_log_bytes(raw, trust_root_pin=pin, optional_checks="none")
        self.assertEqual(code, 10)
        by_tid = {t["task_id"]: t for t in rep["tasks"]}
        self.assertNotEqual(by_tid["T-B"]["verdict"], "ACCEPT")
        self.assertIn("BASELINE_NOT_LAST_APPROVED", by_tid["T-B"]["codes"])

    def test_b2c_cross_task_adequacy_reveal_rejected(self):
        raw, pin = _load_fixture("B2c-cross-task-adequacy-reveal.jsonl")
        rep, code = check_log_bytes(raw, trust_root_pin=pin, optional_checks="none")
        self.assertEqual(code, 10)
        by_tid = {t["task_id"]: t for t in rep["tasks"]}
        self.assertNotEqual(by_tid["T-B"]["verdict"], "ACCEPT")
        self.assertIn("ADEQUACY_WITHOUT_LOGGED_SUITE_REVEAL", by_tid["T-B"]["codes"])

    def test_b2d_cross_repo_prev_blast_rejected(self):
        raw, pin = _load_fixture("B2d-cross-repo-prev-blast.jsonl")
        rep, code = check_log_bytes(raw, trust_root_pin=pin, optional_checks="none")
        self.assertEqual(code, 10)
        by_tid = {t["task_id"]: t for t in rep["tasks"]}
        self.assertNotEqual(by_tid["T-B"]["verdict"], "ACCEPT")
        self.assertIn("PREV_BLAST_MISSING", by_tid["T-B"]["codes"])

    def test_b3_wrong_epoch_tests_run_not_silently_dropped(self):
        raw, pin = _load_fixture("B3-wrong-epoch-tests-run.jsonl")
        rep, code = check_log_bytes(raw, trust_root_pin=pin, optional_checks="none")
        self.assertEqual(code, 10)
        codes = set(rep["tasks"][0]["codes"])
        self.assertIn("STUB_ON_BUILD_RUN", codes)
        self.assertIn("TESTS_RUN_WRONG_COMMIT", codes)
        self.assertIn("BUILD_COMMIT_WRONG_EPOCH", codes)

    def test_b3_tests_run_before_first_seal_flagged(self):
        raw, pin = _load_fixture("B3-tests-run-before-first-seal.jsonl")
        rep, code = check_log_bytes(raw, trust_root_pin=pin, optional_checks="none")
        self.assertEqual(code, 10)
        codes = set(rep["tasks"][0]["codes"])
        self.assertIn("RUN_BEFORE_REVEAL", codes)

    def test_b3_wrong_epoch_tests_reveal_companion(self):
        raw, pin = _load_fixture("B3-wrong-epoch-tests-reveal.jsonl")
        rep, code = check_log_bytes(raw, trust_root_pin=pin, optional_checks="none")
        self.assertEqual(code, 10)
        codes = set(rep["tasks"][0]["codes"])
        self.assertIn("BUILD_COMMIT_WRONG_EPOCH", codes)
        self.assertIn("SUITE_HASH_MISMATCH", codes)

    def test_n1a_same_seq_hold_raises_gate_decision_mismatch(self):
        raw, pin = _load_fixture("N1a-broker-gate-decision.jsonl")
        rep, code = check_log_bytes(raw, trust_root_pin=pin, optional_checks="none")
        self.assertEqual(code, 10)
        codes = set(rep["tasks"][0]["codes"])
        self.assertIn("ROLE_NOT_ALLOWED_FOR_ENTRY_TYPE", codes)
        self.assertIn("GATE_DECISION_MISMATCH", codes)

    def test_n1b_earliest_log_wide_tripwire_preserved(self):
        raw, pin = _load_fixture("N1b-tripwire-overwrite.jsonl")
        rep, code = check_log_bytes(raw, trust_root_pin=pin, optional_checks="none")
        self.assertEqual(code, 10)
        by_tid = {t["task_id"]: t for t in rep["tasks"]}
        self.assertIn("GATE_DECISION_MISMATCH", by_tid["TASK-A"]["codes"])

    def test_n2_owner_alg_mismatch_does_not_flag_es256_not_run(self):
        raw, pin = _load_fixture("N2-owner-alg-mismatch-es256-flag.jsonl")
        rep, code = check_log_bytes(raw, trust_root_pin=pin, optional_checks="none")
        self.assertEqual(code, 10)
        codes = set(rep["tasks"][0]["codes"])
        self.assertIn("OWNER_ALG_MISMATCH", codes)
        self.assertNotIn("ES256_UNCHECKED", codes)
        self.assertNotIn("ES256_SIGNATURE", {c["check"] for c in rep["checks_not_run"]})


if __name__ == "__main__":
    unittest.main()
