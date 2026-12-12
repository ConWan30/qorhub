import json
import tempfile
import unittest
from pathlib import Path

from qorhub.graph.brief import estimate_tokens
from qorhub.graph.sidecar_lessons import ingest_sidecar_lessons, sidecar_preflight


def record(**changes):
    return {"parent_receipt_jcs_sha256": "a" * 64, "slot": "hid_inputs",
            "status": "FAIL", "reason": "private detail", **changes}


class SidecarLessons(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "qorhub_lessons.jsonl"

    def write(self, rows):
        self.path.write_bytes(b"".join(json.dumps(r).encode() + b"\n" for r in rows))

    def test_identity_and_rank(self):
        rows = [record(), record(parent_receipt_jcs_sha256="b" * 64),
                record(reason="another"), record(slot="imu_volatile"),
                record(status="NOT_SCORABLE"), record(status="ABSTAIN_UNCERTAIN")]
        self.write(rows)
        lessons = ingest_sidecar_lessons(self.path)
        self.assertEqual([r["evidence_count"] for r in lessons], [2, 1, 1, 1, 1])
        self.assertEqual(len({r["lesson_id"] for r in lessons}), 5)
        self.assertEqual([r["severity"] for r in lessons], ["HIGH"] * 3 + ["MEDIUM", "LOW"])
        brief = sidecar_preflight(self.path)
        self.assertNotIn("private detail", json.dumps([lessons, brief]))
        self.write(reversed(rows))
        self.assertEqual(sidecar_preflight(self.path), brief)

    def test_slots(self):
        slots = {"hid_inputs", "imu_volatile", "hdmi_audio_onset", "haptics_rumble",
                 "optical_flow", "hud_events"}
        self.write(record(slot=s) for s in slots)
        self.assertEqual({r["slot"] for r in ingest_sidecar_lessons(self.path)}, slots)

    def test_raw_keys(self):
        for key in ("raw_imu_samples", "imu_samples", "gyro_samples", "accel_samples"):
            with self.subTest(key=key):
                self.write([record(), record(extra=[{key: [1, 2]}])])
                with self.assertRaisesRegex(ValueError, "^row 2: RAW_BIOMETRIC_FORBIDDEN$"):
                    sidecar_preflight(self.path)

    def test_invalid_fields(self):
        for patch, code in [
            ({"slot": "hid"}, "INVALID_SLOT"), ({"status": "PASS"}, "INVALID_STATUS"),
            ({"reason": " \t"}, "INVALID_REASON"), ({"reason": "\ud800"}, "INVALID_REASON"),
            ({"parent_receipt_jcs_sha256": "A" * 64}, "INVALID_PARENT"),
            ({"parent_receipt_jcs_sha256": "a" * 63}, "INVALID_PARENT"),
            ({"extra": [{"x": 1.5}]}, "FLOAT_FORBIDDEN"),
            ({"extra": float("nan")}, "FLOAT_FORBIDDEN"),
        ]:
            with self.subTest(patch=patch):
                self.write([record(), record(**patch)])
                with self.assertRaisesRegex(ValueError, f"^row 2: {code}$"):
                    ingest_sidecar_lessons(self.path)

    def test_invalid_jsonl(self):
        for line, code in [(b"\xff", "INVALID_JSON"), (b"{", "INVALID_JSON"),
                           (b"[]", "INVALID_RECORD"), (b'{"x":1,"x":2}', "DUPLICATE_KEY")]:
            self.path.write_bytes(line)
            with self.assertRaisesRegex(ValueError, f"^row 1: {code}$"):
                ingest_sidecar_lessons(self.path)

    def test_budget(self):
        self.write(record(reason=str(i)) for i in range(100))
        brief = sidecar_preflight(self.path)
        self.assertGreater(brief["included_count"], 0)
        self.assertEqual(brief["included_count"] + brief["dropped_count"], 100)
        self.assertEqual(brief["estimated_tokens"], estimate_tokens(brief["brief_text"]))
        self.assertLessEqual(brief["estimated_tokens"], 500)
