"""Tests for cross-process byte-identical JCS reports and §10.4 dual-backend Ed25519 parity."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_TESTS_DIR = str(Path(__file__).resolve().parent)
_PKG_ROOT = str(Path(__file__).resolve().parents[1])
for _p in (_PKG_ROOT, _TESTS_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from qorhub_replay.checker import check_log_bytes, format_report_jcs
from qorhub_replay.crypto import ed25519_verify_runtime

from stdlib_ed25519 import ed25519_verify_stdlib_strict
from test_v04_parity import V04_DIR, _load_v04_module

PKG_DIR = Path(__file__).resolve().parents[1]


class TestDeterminismAndCryptoCrosscheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ce = _load_v04_module()
        cls.log_path = V04_DIR / "examples.jsonl"
        cls.lf_log_bytes = ("\n".join(cls.log_path.read_text(encoding="utf-8").splitlines()) + "\n").encode("utf-8")
        cls.pin = (V04_DIR / "PINNED_TRUST_ROOT_SHA256").read_text(encoding="utf-8").strip()

    def test_in_process_and_cross_process_byte_identical_reports(self):
        log_b = self.lf_log_bytes
        rep1, c1 = check_log_bytes(log_b, trust_root_pin=self.pin, optional_checks="none")
        rep2, c2 = check_log_bytes(log_b, trust_root_pin=self.pin, optional_checks="none")
        self.assertEqual(c1, 0)
        self.assertEqual(c2, 0)
        self.assertEqual(format_report_jcs(rep1), format_report_jcs(rep2))

        outputs = []
        with tempfile.TemporaryDirectory() as tmpdir:
            lf_file = Path(tmpdir) / "examples.lf.jsonl"
            lf_file.write_bytes(self.lf_log_bytes)
            for hash_seed in ("1", "42"):
                env = dict(os.environ)
                env["PYTHONPATH"] = str(PKG_DIR)
                env["PYTHONHASHSEED"] = hash_seed
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "qorhub_replay",
                        "--log",
                        str(lf_file),
                        "--trust-root-pin",
                        self.pin,
                    ],
                    capture_output=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(proc.returncode, 11, proc.stderr.decode("utf-8", "replace"))
                outputs.append(proc.stdout)
        self.assertEqual(outputs[0], outputs[1])

    def test_dual_backend_ed25519_rfc8032_golden_and_edge_vectors(self):
        # 1) Official RFC 8032 §7.1 TV1 (empty message)
        tv1_pub = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
        tv1_sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        ok_rt, err_rt = ed25519_verify_runtime(tv1_pub, b"", tv1_sig)
        self.assertTrue(ok_rt, err_rt)
        self.assertTrue(ed25519_verify_stdlib_strict(tv1_pub, b"", tv1_sig))

        # Wrong message fails both identically
        ok_bad, _ = ed25519_verify_runtime(tv1_pub, b"tamper", tv1_sig)
        self.assertFalse(ok_bad)
        self.assertFalse(ed25519_verify_stdlib_strict(tv1_pub, b"tamper", tv1_sig))

        # 2) All 18 entries of v0.4 golden examples.jsonl
        entries = [json.loads(x) for x in self.log_path.read_text(encoding="utf-8").splitlines()]
        for e in entries:
            pub = bytes.fromhex(e["key_id"][8:])
            sig = bytes.fromhex(e["sig"])
            msg = self.ce.unsigned_bytes(e)
            rt_ok, rt_err = ed25519_verify_runtime(pub, msg, sig)
            st_ok = ed25519_verify_stdlib_strict(pub, msg, sig)
            self.assertTrue(rt_ok, f"seq {e['seq']} failed runtime: {rt_err}")
            self.assertEqual(rt_ok, st_ok)

        # 3) Edge vectors (§10.4): identity point, x==0 sign==1, non-canonical S == L, y >= q
        id_pt = bytes([1] + [0] * 31)
        x0_s1 = bytes([1] + [0] * 30 + [0x80])
        y_ge_q = (2**255 - 19).to_bytes(32, "little")
        s_eq_l = (2**252 + 27742317777372353535851937790883648493).to_bytes(32, "little")

        edge_cases = [
            (id_pt, id_pt + bytes(32)),
            (x0_s1, id_pt + bytes(32)),
            (y_ge_q, tv1_sig),
            (tv1_pub, tv1_sig[:32] + s_eq_l),
            (tv1_pub, id_pt + bytes(32)),
        ]
        for pub, sig in edge_cases:
            rt_ok, _ = ed25519_verify_runtime(pub, b"msg", sig)
            st_ok = ed25519_verify_stdlib_strict(pub, b"msg", sig)
            self.assertFalse(rt_ok)
            self.assertFalse(st_ok)


if __name__ == "__main__":
    unittest.main()
