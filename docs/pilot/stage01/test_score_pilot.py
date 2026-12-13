import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).parent
TEMPLATE = HERE / "scorecard-template.csv"


class PilotTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "pilot.csv"
        with TEMPLATE.open() as src:
            self.header = next(csv.reader(src))
        self.rows = [[str(i), "AB"[i % 2], "valid-first", "yes", "yes", "yes",
                      "yes", "yes", str(i), "confused" if i == 1 else "", i % 2]
                     for i in range(10)]

    def run_cli(self, path):
        return subprocess.run([sys.executable, "-W", "error", HERE / "score_pilot.py",
                               path, "--json"], capture_output=True, text=True)

    def evaluate(self, error=None):
        with self.path.open("w", newline="") as output:
            csv.writer(output).writerows([self.header, *self.rows])
        result = self.run_cli(self.path)
        if error:
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertTrue(result.stderr.endswith("error: " + error + "\n"), result.stderr)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_blank(self):
        result = self.run_cli(TEMPLATE)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["decision"], "IN_PROGRESS")

    def test_threshold_and_stats(self):
        for i in range(2):
            self.rows[i][3] = self.rows[i][7] = "no"
        result = self.evaluate()
        self.assertEqual(result["decision"], "ADVANCE")
        self.assertEqual(result["overall"], dict(completed=10, passed=8, median_seconds=4.5,
                                                key_confusion=1, requested_second_record=5))
        self.assertEqual(result["tracks"]["B"]["median_seconds"], 5)
        self.assertEqual(result["tracks"]["A"]["passed"], 4)
        self.rows[2][4] = self.rows[2][7] = "no"
        self.assertEqual(self.evaluate()["decision"], "HOLD_REVISE")
        self.rows.pop()
        self.assertEqual(self.evaluate()["decision"], "HOLD_REVISE")
        self.rows.pop(0)
        self.assertEqual(self.evaluate()["decision"], "IN_PROGRESS")

    def test_inconsistent(self):
        for index in range(3, 8):
            self.rows[0][index] = "no"
            self.evaluate("line 2: session_pass disagrees with criteria")
            self.rows[0][index] = "yes"

    def test_invalid(self):
        for index, value, error in [
            (0, "1", "missing or duplicate participant_id"),
            (1, "B", "expected track A or B, maximum five each"),
            (2, "", "missing first_sample_order"),
            (4, "maybe", "invalid boolean in identified_edit"),
            (8, "NaN", "expected whole nonnegative time_to_first_check_sec"),
            (8, "\uff11", "expected whole nonnegative time_to_first_check_sec"),
            (10, "", "invalid boolean in requested_second_record"),
        ]:
            old = self.rows[0][index]
            self.rows[0][index] = value
            line = {0: 3, 1: 11}.get(index, 2)
            self.evaluate(f"line {line}: {error}")
            self.rows[0][index] = old
        self.rows[0].pop()
        self.evaluate("line 2: expected 11 columns")
        self.header.reverse()
        self.evaluate("header must match scorecard-template.csv")
