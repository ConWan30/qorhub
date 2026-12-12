"""CLI must not strip whitespace from pin / high-water (T-0071 B1 residual)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_PKG_ROOT = str(Path(__file__).resolve().parents[1])
if _PKG_ROOT not in sys.path:
    sys.path.insert(0, _PKG_ROOT)

FIX = Path(__file__).resolve().parent / "fixtures" / "t0070" / "baseline-single.jsonl"


class TestT0071CliPinWhitespace(unittest.TestCase):
    def _run_cli(self, log_path: Path, pin: str, high_water: str | None = None) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env["PYTHONPATH"] = _PKG_ROOT
        cmd = [
            sys.executable,
            "-m",
            "qorhub_replay",
            "--log",
            str(log_path),
            "--trust-root-pin",
            pin,
            "--optional-checks",
            "none",
        ]
        if high_water is not None:
            cmd.extend(["--high-water-head", high_water])
        return subprocess.run(cmd, capture_output=True, env=env, check=False)

    def test_cli_rejects_whitespace_suffixed_pin_and_high_water(self):
        raw = ("\n".join(FIX.read_text(encoding="utf-8").splitlines()) + "\n").encode("utf-8")
        pin = hashlib.sha256(raw.split(b"\n", 1)[0]).hexdigest()
        last_line = raw.splitlines()[-1]
        last = json.loads(last_line)
        hw = f"{last['seq']}:{hashlib.sha256(last_line).hexdigest()}"

        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "baseline.jsonl"
            log_path.write_bytes(raw)

            rc_pin = self._run_cli(log_path, pin).returncode
            self.assertEqual(rc_pin, 0, "exact pin with --optional-checks none must exit 0")

            rc_hw = self._run_cli(log_path, pin, high_water=hw).returncode
            self.assertEqual(rc_hw, 0, "exact high-water head must exit 0 (control)")

            cases = {
                "pin+newline": (pin + "\n", None),
                "pin+space": (pin + " ", None),
                "high-water+newline": (pin, hw + "\n"),
            }
            for label, (case_pin, case_hw) in cases.items():
                with self.subTest(label=label):
                    proc = self._run_cli(log_path, case_pin, high_water=case_hw)
                    self.assertNotEqual(
                        proc.returncode,
                        0,
                        f"{label} must not exit 0; stderr={proc.stderr.decode('utf-8', 'replace')!r}",
                    )
                    self.assertIn(
                        proc.returncode,
                        (2, 20),
                        f"{label} expected usage 2 or REJECT 20, got {proc.returncode}",
                    )


if __name__ == "__main__":
    unittest.main()
