"""Minimal v0.5 schema acceptance and canonical-mode checks."""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

_PKG_ROOT = str(Path(__file__).resolve().parents[1])
if _PKG_ROOT not in sys.path:
    sys.path.insert(0, _PKG_ROOT)

from qorhub_replay.checker import check_log_bytes  # noqa: E402
from qorhub_replay.strict_json import jcs_bytes  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures" / "t0070" / "baseline-single.jsonl"


class TestV05Schema(unittest.TestCase):
    def v05_line(self):
        entry = json.loads(FIX.read_text(encoding="utf-8").splitlines()[0])
        entry["schema_version"] = "qorhub.log.v0.5"
        return jcs_bytes(entry)

    def test_v05_schema_is_accepted_before_signature_validation(self):
        line = self.v05_line()
        pin = hashlib.sha256(line).hexdigest()
        report, code = check_log_bytes(line + b"\n", trust_root_pin=pin,
                                       mode="v0.5-canonical", optional_checks="none")
        self.assertEqual(code, 20)
        self.assertNotEqual(report["reject"]["code"], "SCHEMA_ERROR")
        self.assertEqual(report["reject"]["code"], "BAD_SIGNATURE")

    def test_v05_rejected_under_v04_compat_even_when_canonical(self):
        line = self.v05_line()
        pin = hashlib.sha256(line).hexdigest()
        report, code = check_log_bytes(line + b"\n", trust_root_pin=pin,
                                       mode="v0.4-compat", optional_checks="none")
        self.assertEqual(code, 20)
        self.assertEqual(report["reject"]["code"], "NON_CANONICAL_LINE")
        self.assertEqual(report["reject"]["field_path"], "/schema_version")

    def test_noncanonical_v05_line_rejected_in_canonical_mode(self):
        line = self.v05_line().replace(b'"seq":0', b'"seq": 0', 1)
        pin = hashlib.sha256(self.v05_line()).hexdigest()
        report, code = check_log_bytes(line + b"\n", trust_root_pin=pin,
                                       mode="v0.5-canonical", optional_checks="none")
        self.assertEqual(code, 20)
        self.assertEqual(report["reject"]["code"], "NON_CANONICAL_LINE")


if __name__ == "__main__":
    unittest.main()
