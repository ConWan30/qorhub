import copy
import os
import tempfile
import unittest
from pathlib import Path

from writer_test_support import ExampleProvider, build_chain, canonical_body, ce, first_specs, read_entries
from qorhub_replay.strict_json import jcs_bytes
from qorhub_write.writer import (
    ConfirmPinError,
    SelfCheckError,
    TornTailError,
    UsageError,
    append_entry,
    head_of,
)


def spec_call(path, spec, head, attempt=1, **overrides):
    entry_type, role, lease, ts_ms, body_fn = spec
    body = overrides.pop("body") if "body" in overrides else canonical_body(entry_type, body_fn(read_entries(path)))
    args = dict(role=role, entry_type=entry_type, task_id=ce.T, body=body,
                key_provider=ExampleProvider(), ts_ms=ts_ms,
                idempotency_key=ce.idem(ce.T, entry_type, lease, attempt),
                lease_id=lease, require_head=head, allow_example_keys=True)
    args.update(overrides)
    return append_entry(path, **args)


class IntegrityTests(unittest.TestCase):
    def make_prefix(self, d, n=3):
        path = Path(d) / "log.jsonl"
        pin, head, results = build_chain(path, first_specs(n))
        return path, pin, head, results

    def test_missing_final_newline_refuses_append_and_head(self):
        with tempfile.TemporaryDirectory() as d:
            path, pin, head, _ = self.make_prefix(d)
            good_body = canonical_body("tests_run", ce.specs()[3][4](read_entries(path)))
            raw = path.read_bytes()
            path.write_bytes(raw[:-1])
            with self.assertRaises(TornTailError) as cm:
                head_of(path)
            self.assertEqual(cm.exception.exit_code, 20)
            with self.assertRaises(TornTailError):
                spec_call(path, ce.specs()[3], head, body=good_body)
            self.assertEqual(path.read_bytes(), raw[:-1])

    def test_truncated_last_complete_line_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            path, pin, head, _ = self.make_prefix(d)
            good_body = canonical_body("tests_run", ce.specs()[3][4](read_entries(path)))
            raw = path.read_bytes()
            lines = raw[:-1].split(b"\n")
            damaged = b"\n".join(lines[:-1] + [lines[-1][:40]]) + b"\n"
            path.write_bytes(damaged)
            with self.assertRaises(TornTailError):
                head_of(path)
            with self.assertRaises(TornTailError):
                spec_call(path, ce.specs()[3], head, body=good_body)
            self.assertEqual(path.read_bytes(), damaged)

    def test_noncanonical_on_disk_prefix_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            path, pin, head, _ = self.make_prefix(d)
            raw = path.read_bytes()
            first, rest = raw.split(b"\n", 1)
            changed = first.replace(b'"seq":0', b'"seq": 0', 1) + b"\n" + rest
            self.assertNotEqual(changed, raw)
            path.write_bytes(changed)
            with self.assertRaises(TornTailError):
                head_of(path)

    def test_require_head_missing_mismatch_and_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            path, pin, head3, results = self.make_prefix(d)
            old_head = results[1]["head"]
            spec = ce.specs()[3]
            with self.assertRaises(UsageError) as cm:
                spec_call(path, spec, head3, require_head=None)
            self.assertEqual(cm.exception.exit_code, 2)
            with self.assertRaises(SelfCheckError) as cm:
                spec_call(path, spec, head3, require_head=old_head)
            self.assertEqual(cm.exception.exit_code, 20)

            lines = path.read_bytes()[:-1].split(b"\n")
            rolled = Path(d) / "rolled.jsonl"
            rolled.write_bytes(b"\n".join(lines[:2]) + b"\n")
            with self.assertRaises(SelfCheckError) as cm:
                spec_call(rolled, ce.specs()[2], head3, require_head=head3)
            self.assertEqual(cm.exception.exit_code, 20)
            extended = spec_call(rolled, ce.specs()[2], old_head, require_head=old_head)
            self.assertTrue(extended["head"].startswith("2:"))

    def test_retry_same_key_is_idempotent_and_different_fields_refuse(self):
        with tempfile.TemporaryDirectory() as d:
            path, pin, head2, _ = self.make_prefix(d, 2)
            spec = ce.specs()[2]
            before = path.read_bytes()
            first = spec_call(path, spec, head2, require_head=head2)
            after = path.read_bytes()
            self.assertGreater(len(after), len(before))
            retry_pre = spec_call(path, spec, head2, require_head=head2)
            self.assertEqual(retry_pre["head"], first["head"])
            self.assertEqual(path.read_bytes(), after)
            retry = spec_call(path, spec, head2, require_head=first["head"])
            self.assertEqual(retry["head"], first["head"])
            self.assertEqual(path.read_bytes(), after)
            with self.assertRaises(SelfCheckError) as cm:
                spec_call(path, spec, head2, require_head=first["head"], ts_ms=spec[3] + 1)
            self.assertEqual(cm.exception.exit_code, 10)
            self.assertEqual(path.read_bytes(), after)


    def test_stale_sidecar_retry_refreshes_sidecar_and_head(self):
        with tempfile.TemporaryDirectory() as d:
            path, pin, head2, _ = self.make_prefix(d, 2)
            spec = ce.specs()[2]
            first = spec_call(path, spec, head2, require_head=head2)
            after = path.read_bytes()
            side = path.with_name(path.name + ".head")
            side.write_bytes((head2 + chr(10)).encode("ascii"))
            retry = spec_call(path, spec, head2, require_head=head2)
            self.assertEqual(retry["head"], first["head"])
            self.assertEqual(path.read_bytes(), after)
            self.assertEqual(side.read_bytes(), (first["head"] + chr(10)).encode("ascii"))
            self.assertEqual(head_of(path), first["head"])

    def test_retry_refuses_checker_rejected_head_and_preserves_stale_sidecar(self):
        with tempfile.TemporaryDirectory() as d:
            path, pin, head, results = self.make_prefix(d, 3)
            prior = results[1]["head"]
            lines = path.read_bytes()[:-1].split(b"\n")
            last = copy.deepcopy(read_entries(path)[-1])
            sig = last["sig"]
            last["sig"] = ("0" if sig[0] != "0" else "1") + sig[1:]
            tampered = jcs_bytes(last)
            path.write_bytes(b"\n".join(lines[:-1] + [tampered]) + b"\n")
            side = path.with_name(path.name + ".head")
            stale = (prior + "\n").encode("ascii")
            side.write_bytes(stale)
            before = path.read_bytes()
            with self.assertRaises(TornTailError):
                spec_call(path, ce.specs()[2], prior, require_head=prior,
                          body=last["body"], ts_ms=last["ts_ms"],
                          idempotency_key=last["idempotency_key"], lease_id=last["lease_id"])
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(side.read_bytes(), stale)

    def test_sidecar_and_head_are_exactly_new_complete_head(self):
        with tempfile.TemporaryDirectory() as d:
            path, pin, head, _ = self.make_prefix(d)
            side = path.with_name(path.name + ".head")
            self.assertEqual(side.read_bytes(), (head + "\n").encode("ascii"))
            self.assertEqual(head_of(path), head)

    def test_init_requires_matching_confirm_pin_and_writes_nothing_otherwise(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            spec = ce.specs()[0]
            body = canonical_body("trust_root", spec[4]([]))
            args = dict(role=spec[1], entry_type="trust_root", task_id=ce.T, body=body,
                        key_provider=ExampleProvider(), ts_ms=spec[3], idempotency_key="0" * 64,
                        lease_id=None, allow_example_keys=True)
            with self.assertRaises(ConfirmPinError) as cm:
                append_entry(path, **args)
            self.assertFalse(path.exists())
            pin = cm.exception.candidate_pin
            with self.assertRaises(ConfirmPinError):
                append_entry(path, confirm_pin="1" * 64, **args)
            self.assertFalse(path.exists())
            result = append_entry(path, confirm_pin=pin, **args)
            self.assertEqual(result["pin"], pin)

    def test_whitespace_suffixed_head_and_pin_are_usage_errors(self):
        with tempfile.TemporaryDirectory() as d:
            path, pin, head, _ = self.make_prefix(d, 2)
            spec = ce.specs()[2]
            with self.assertRaises(UsageError):
                spec_call(path, spec, head, require_head=head + "\n")
            with self.assertRaises(UsageError):
                spec_call(path, spec, head, require_head=head + " ")
            with self.assertRaises(UsageError):
                spec_call(path, spec, head, trust_root_pin=pin + "\n")

    def test_backward_timestamp_refused_and_future_monotone_recorded(self):
        with tempfile.TemporaryDirectory() as d:
            path, pin, head, _ = self.make_prefix(d, 2)
            spec = ce.specs()[2]
            with self.assertRaises(UsageError):
                spec_call(path, spec, head, ts_ms=ce.specs()[1][3] - 1)
            future = spec_call(path, spec, head, ts_ms=9007199254740991,
                               idempotency_key="f" * 64)
            self.assertTrue(future["head"].startswith("2:"))


if __name__ == "__main__":
    unittest.main()
