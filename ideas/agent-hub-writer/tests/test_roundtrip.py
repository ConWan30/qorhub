import tempfile
import unittest
from pathlib import Path

from writer_test_support import build_chain, ce, two_blast_specs
from qorhub_replay.checker import check_log_bytes
from qorhub_replay.strict_json import jcs_bytes, parse_strict_json_bytes


class RoundTripTests(unittest.TestCase):
    def assert_valid_chain(self, path, pin, expected_len):
        raw = path.read_bytes()
        lines = raw[:-1].split(b"\n")
        self.assertEqual(len(lines), expected_len)
        entries = []
        for line in lines:
            entry = parse_strict_json_bytes(line)
            entries.append(entry)
            self.assertEqual(line, jcs_bytes(entry))
            self.assertEqual(entry["schema_version"], "qorhub.log.v0.5")
        report, code = check_log_bytes(raw, trust_root_pin=pin, mode="v0.5-canonical", optional_checks="none")
        self.assertEqual(code, 0, report.get("reject") or report.get("hold_details"))
        self.assertEqual(report["verdict"], "ACCEPT")
        for cut in range(1, len(lines)):
            prefix = b"\n".join(lines[:cut]) + b"\n"
            prefix_report, prefix_code = check_log_bytes(
                prefix, trust_root_pin=pin, mode="v0.5-canonical", optional_checks="none")
            self.assertEqual(prefix_code, 12, (cut, prefix_report.get("reject"), prefix_report.get("hold_details")))
        return entries

    def test_18_entry_examples_chain_roundtrip_accepts(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            pin, head, results = build_chain(path, ce.specs())
            entries = self.assert_valid_chain(path, pin, 18)
            self.assertEqual(len(results), 18)
            self.assertTrue(head.startswith("17:"))

    def test_29_entry_reseal_chain_roundtrip_accepts(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            specs = ce.specs_reseal()
            pin, head, _ = build_chain(path, specs)
            self.assertEqual(len(specs), 29)
            self.assert_valid_chain(path, pin, 29)

    def test_two_blast_running_sum_chain_roundtrip_accepts(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            specs = two_blast_specs()
            pin, head, _ = build_chain(path, specs)
            entries = self.assert_valid_chain(path, pin, 19)
            blasts = [e for e in entries if e["entry_type"] == "blast_radius"]
            self.assertEqual(len(blasts), 2)
            self.assertEqual(blasts[1]["body"]["prev_blast_seq"], blasts[0]["seq"])

    def test_byte_identical_rebuild_with_fixed_inputs(self):
        with tempfile.TemporaryDirectory() as d:
            a = Path(d) / "a.jsonl"
            b = Path(d) / "b.jsonl"
            build_chain(a, ce.specs())
            build_chain(b, ce.specs())
            self.assertEqual(a.read_bytes(), b.read_bytes())


if __name__ == "__main__":
    unittest.main()
