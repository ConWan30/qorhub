"""T-0085: S3 HOLD Option 2 (Con, 2026-11-30 5:17 AM CST: "Go with your recommendations").

tripwire and gate_decision HOLD are admitted on held tasks but may add no HOLD code
beyond their own; forward work and recoveries after a log-wide tripwire stay refused.
These replace QorProof's earlier P5a / P5e expected refusals (see T-0085).
"""
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path

from writer_test_support import ExampleProvider, build_chain, ce, first_specs, read_entries
from qorhub_replay.checker import check_log_bytes
from qorhub_write.writer import SelfCheckError, _is_hold_only_record, append_entry, head_of

TW = {"kind": "CANARY", "detail_code": "EXAMPLE_CANARY", "related_seq": 1}
LW = {"kind": "CANARY", "detail_code": "EXAMPLE_CANARY", "related_seq": None}


def _blast_hold_specs():
    sp = list(ce.specs()[:15])
    a, r, lease, ts, fn = sp[14]

    def g(E, fn=fn):
        b = fn(E)
        c = {**b["counts"], "wall_clock_reads_added": 1}
        return {**b, "counts": c, "cumulative_counts": c, "violations": ce.violations("BUGFIX", c, c)}

    sp[14] = (a, r, lease, ts, g)
    return sp


def _gate(path, decision, rule_version="gate.v0.4"):
    return {"decision": decision,
            "reasons": ["BLAST_POLICY_HOLD"] if decision == "HOLD" else ["ALL_CHECKS_TRUE"],
            "rule_version": rule_version, "commit": ce.BUILD,
            "input_seqs": [x["seq"] for x in read_entries(path)], "needs_approval": True}


def _append(path, role, et, body, ts, key, lease=None, task_id=None):
    return append_entry(path, role=role, entry_type=et, task_id=task_id or ce.T, body=body,
                        key_provider=ExampleProvider(), ts_ms=ts, idempotency_key=key, lease_id=lease,
                        require_head=head_of(path), allow_example_keys=True)


def _hold_codes(path):
    raw = path.read_bytes()
    pin = sha256(raw.split(b"\n", 1)[0]).hexdigest()
    rep, code = check_log_bytes(raw, trust_root_pin=pin, mode="v0.5-canonical", optional_checks="none")
    return code, {d["rule_code"] for d in rep.get("hold_details", [])}


def _expire_body(grant):
    return {"lease_token_id": grant["body"]["lease_token_id"], "reason": "RELEASED",
            "last_check_in_seq": grant["seq"]}


class S3HoldOption2Tests(unittest.TestCase):

    def assertRefused(self, path, fn):
        before = path.read_bytes()
        with self.assertRaises(SelfCheckError) as cm:
            fn()
        self.assertEqual(cm.exception.exit_code, 10)
        self.assertEqual(path.read_bytes(), before)
        return cm.exception

    def test_hold_only_record_predicate(self):
        self.assertTrue(_is_hold_only_record({"entry_type": "tripwire", "body": TW}))
        self.assertTrue(_is_hold_only_record({"entry_type": "gate_decision", "body": {"decision": "HOLD"}}))
        self.assertFalse(_is_hold_only_record({"entry_type": "gate_decision", "body": {"decision": "ADVANCE"}}))
        for et in ("approval", "advance", "lease_expire", "lease_reclaim", "task_open", "tests_sealed",
                   "blast_radius", "contest_ruling"):
            self.assertFalse(_is_hold_only_record({"entry_type": et, "body": {"decision": "HOLD"}}))

    def test_second_tripwire_on_held_task_admitted_then_ordinary_work_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            build_chain(path, first_specs(5))
            _append(path, "RUNNER", "tripwire", TW, 1795952300000, "91" * 32)
            r = _append(path, "RUNNER", "tripwire", {**TW, "detail_code": "EXAMPLE_CANARY_2"},
                        1795952310000, "92" * 32)
            self.assertEqual(r["seq"], 6)
            code, codes = _hold_codes(path)
            self.assertEqual(code, 10)
            self.assertEqual(codes, {"TRIPWIRE_HOLD"})
            grant = next(e for e in read_entries(path) if e["entry_type"] == "lease_grant")
            exc = self.assertRefused(path, lambda: _append(path, "BROKER", "lease_expire", _expire_body(grant),
                                                           1795952320000, "93" * 32, lease=grant["lease_id"]))
            self.assertIn("ordinary append on held task", str(exc))

    def test_tripwire_may_not_add_codes_beyond_its_own(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            build_chain(path, first_specs(5))
            _append(path, "RUNNER", "tripwire", TW, 1795952300000, "94" * 32)
            reused = read_entries(path)[2]["idempotency_key"]
            exc = self.assertRefused(path, lambda: _append(
                path, "RUNNER", "tripwire", {**TW, "detail_code": "EXAMPLE_CANARY_3"}, 1795952310000, reused))
            self.assertIn("disallowed HOLD", str(exc))

    def test_gate_hold_after_blast_policy_hold_admitted_then_advance_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            build_chain(path, _blast_hold_specs())
            r = _append(path, "GATE", "gate_decision", _gate(path, "HOLD"), 1795953180000, "95" * 32)
            self.assertEqual(r["seq"], 15)
            code, codes = _hold_codes(path)
            self.assertEqual(code, 10)
            self.assertEqual(codes, {"BLAST_POLICY_HOLD"})
            self.assertRefused(path, lambda: _append(path, "GATE", "gate_decision", _gate(path, "ADVANCE"),
                                                     1795953190000, "96" * 32))
            approval_body = ce.specs()[16][4](read_entries(path))
            self.assertRefused(path, lambda: _append(path, "BROKER", "approval", approval_body,
                                                     1795953600000, "97" * 32))

    def test_gate_hold_may_not_add_codes_beyond_its_own(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            build_chain(path, _blast_hold_specs())
            exc = self.assertRefused(path, lambda: _append(path, "GATE", "gate_decision",
                                                           _gate(path, "HOLD", "gate.v9.9"),
                                                           1795953180000, "98" * 32))
            self.assertIn("disallowed HOLD", str(exc))

    def test_tripwire_after_log_wide_admitted_but_recoveries_and_new_work_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            build_chain(path, first_specs(5))
            _append(path, "RUNNER", "tripwire", LW, 1795952300000, "99" * 32)
            r = _append(path, "RUNNER", "tripwire", {**LW, "detail_code": "EXAMPLE_CANARY_2"},
                        1795952310000, "9a" * 32)
            self.assertEqual(r["seq"], 6)
            code, codes = _hold_codes(path)
            self.assertEqual(code, 10)
            self.assertEqual(codes, {"TRIPWIRE_HOLD", "TRIPWIRE_HOLD_LOG_WIDE"})
            grant = next(e for e in read_entries(path) if e["entry_type"] == "lease_grant")
            self.assertRefused(path, lambda: _append(path, "BROKER", "lease_expire", _expire_body(grant),
                                                     1795952320000, "9b" * 32, lease=grant["lease_id"]))
            open_body = ce.specs()[1][4](read_entries(path))
            self.assertRefused(path, lambda: _append(path, "MANAGER", "task_open", open_body,
                                                     1795952330000, "9c" * 32, task_id="TASK-OTHER"))


if __name__ == "__main__":
    unittest.main()
