#!/usr/bin/env python3
"""Unit tests for scripts/check_release_audit.py (stdlib unittest only).

Run from the repository root:
    python3 -m unittest scripts/test_check_release_audit.py -v
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "check_release_audit", HERE / "check_release_audit.py"
)
cra = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(cra)

REV_A = "a" * 40
REV_B = "b" * 40

class RawStdout(str):
    """Raw cargo audit stdout, passed through without JSON encoding."""


VULN = {
    "advisory": {"id": "RUSTSEC-2026-0001", "title": "example"},
    "package": {"name": "example", "version": "1.0.0"},
}


class _Missing:
    pass


_MISSING = _Missing()


class _Default:
    pass


_DEFAULT = _Default()


def report(found=False, items=None, count=_DEFAULT, **extra):
    items = [] if items is None else items
    vulns = {"found": found, "list": items}
    if count is _DEFAULT:
        vulns["count"] = len(items)
    elif count is not _MISSING:
        vulns["count"] = count
    doc = {"vulnerabilities": vulns}
    doc.update(extra)
    return doc


def completed(returncode, stdout="", stderr=""):
    return subprocess.CompletedProcess(
        args=["cargo", "audit"], returncode=returncode, stdout=stdout, stderr=stderr
    )


class TempRepo(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.lock = self.root / "Cargo.lock"
        self.lock.write_text("# lock\n", encoding="utf-8")
        self.db = self.root / "advisory-db"
        self.db.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def run_main(self, *args, audit=None, revs=None):
        """Run main() with cargo audit and advisory_db_rev mocked.

        ``audit`` is the CompletedProcess cargo audit returns (or a callable).
        ``revs`` is a list of revisions returned by successive advisory_db_rev
        calls. Returns (exit_code, parsed_json_or_None, calls) where calls is
        the ordered list of mocked call names.
        """
        calls = []
        revs = list(revs or [REV_A])

        def fake_run(cmd, cwd):
            calls.append("audit")
            self.last_cmd = list(cmd)
            if callable(audit):
                return audit(cmd)
            return audit

        def fake_rev(db):
            calls.append("rev")
            return revs.pop(0)

        out, err = io.StringIO(), io.StringIO()
        argv = [
            "--lockfile", str(self.lock), "--db", str(self.db), "--json", *args
        ]
        with mock.patch.object(cra, "_run", side_effect=fake_run), \
                mock.patch.object(cra, "advisory_db_rev", side_effect=fake_rev), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cra.main(argv)
        text = out.getvalue() or err.getvalue()
        doc = json.loads(text) if text.strip() else None
        return rc, doc, calls

    def assert_setup_error(self, rc, doc, needle=None):
        self.assertEqual(rc, cra.EXIT_SETUP_ERROR)
        self.assertEqual(doc["verdict"], "SETUP_ERROR")
        if needle is not None:
            self.assertIn(needle, doc["error"])


class VerdictTests(TempRepo):
    def test_clean_report_passes(self):
        rc, doc, _ = self.run_main(audit=completed(0, json.dumps(report())))
        self.assertEqual(rc, cra.EXIT_PASS)
        self.assertEqual(doc["verdict"], "PASS")
        self.assertEqual(doc["vulnerability_count"], 0)
        self.assertEqual(doc["advisory_db_rev"], REV_A)

    def test_vulnerable_report_fails(self):
        body = json.dumps(report(True, [VULN]))
        rc, doc, _ = self.run_main(audit=completed(1, body))
        self.assertEqual(rc, cra.EXIT_VULNERABILITIES)
        self.assertEqual(doc["verdict"], "FAIL")
        self.assertEqual(doc["vulnerability_count"], 1)
        self.assertEqual(doc["vulnerabilities"][0]["id"], "RUSTSEC-2026-0001")

    def test_default_uses_no_fetch(self):
        self.run_main(audit=completed(0, json.dumps(report())))
        self.assertIn("--no-fetch", self.last_cmd)


class FailClosedJsonTests(TempRepo):
    def check(self, returncode, body, needle=None):
        stdout = body if isinstance(body, RawStdout) else json.dumps(body)
        rc, doc, _ = self.run_main(audit=completed(returncode, stdout))
        self.assert_setup_error(rc, doc, needle)

    def test_unexpected_exit_codes_are_setup_errors(self):
        for code in (2, 3, 101, -9, 127):
            with self.subTest(code=code):
                self.check(code, report(), f"unexpected code {code}")

    def test_unexpected_exit_code_with_vulnerabilities_is_setup_error(self):
        self.check(101, report(True, [VULN]), "unexpected code 101")

    def test_report_not_object(self):
        for body in ([], "x", 3, None, True):
            with self.subTest(body=body):
                self.check(0, body, "not an object")

    def test_vulnerabilities_missing_or_not_object(self):
        self.check(0, {}, "no vulnerabilities object")
        for bad in (None, [], "x", 1, True):
            with self.subTest(bad=bad):
                self.check(0, {"vulnerabilities": bad}, "no vulnerabilities object")

    def test_found_missing_or_not_bool(self):
        for bad in (None, 0, 1, "false", [], {}):
            with self.subTest(bad=bad):
                self.check(0, {"vulnerabilities": {"found": bad, "list": [], "count": 0}},
                           "found is not a boolean")
        self.check(0, {"vulnerabilities": {"list": [], "count": 0}},
                   "found is not a boolean")

    def test_list_missing_or_not_array(self):
        for bad in (None, {}, "x", 0):
            with self.subTest(bad=bad):
                self.check(0, {"vulnerabilities": {"found": False, "list": bad, "count": 0}},
                           "list is not an array")
        self.check(0, {"vulnerabilities": {"found": False, "count": 0}},
                   "list is not an array")

    def test_list_item_not_object(self):
        self.check(1, report(True, ["RUSTSEC-2026-0001"]), "list[0] is not an object")

    def test_count_missing(self):
        self.check(0, report(count=_MISSING), "count is missing")

    def test_count_not_non_negative_int(self):
        for bad in (True, False, "0", 0.0, None, -1, []):
            with self.subTest(bad=bad):
                self.check(0, report(count=bad), "count is not a non-negative integer")

    def test_count_contradicts_list(self):
        self.check(0, report(count=1), "contradictory: count 1")
        self.check(1, report(True, [VULN], count=0), "contradictory: count 0")

    def test_found_contradicts_list(self):
        self.check(0, report(True, [], count=0), "contradictory: found=True")
        self.check(1, report(False, [VULN]), "contradictory: found=False")

    def test_exit_code_contradicts_found(self):
        self.check(0, report(True, [VULN]), "exit code 0 contradicts")
        self.check(1, report(), "exit code 1 contradicts")

    def test_empty_or_invalid_json(self):
        self.check(0, RawStdout(""), "no output")
        self.check(0, RawStdout("{not json"), "not valid JSON")

    def test_validate_report_rejects_directly(self):
        with self.assertRaises(cra.SetupError):
            cra.validate_report(report(), 2)
        with self.assertRaises(cra.SetupError):
            cra.validate_report([], 0)

    def test_is_pass_requires_every_clean_signal(self):
        clean = report()["vulnerabilities"]
        self.assertTrue(cra.is_pass(0, clean))
        self.assertFalse(cra.is_pass(1, clean))
        self.assertFalse(cra.is_pass(0, {"found": True, "list": [], "count": 0}))
        self.assertFalse(cra.is_pass(0, {"found": False, "list": [VULN], "count": 0}))
        self.assertFalse(cra.is_pass(0, {"found": False, "list": [], "count": 1}))
        self.assertFalse(cra.is_pass(0, {"found": 0, "list": [], "count": 0}))


class DbRevAndFetchTests(TempRepo):
    def test_fetch_with_db_rev_is_rejected(self):
        rc, doc, calls = self.run_main(
            "--fetch", "--db-rev", REV_A, audit=completed(0, json.dumps(report()))
        )
        self.assert_setup_error(rc, doc, "--fetch cannot be combined with --db-rev")
        self.assertEqual(calls, [])

    def test_fetch_alone_reads_rev_after_audit(self):
        rc, doc, calls = self.run_main(
            "--fetch",
            audit=completed(0, json.dumps(report())),
            revs=[REV_B],
        )
        self.assertEqual(rc, cra.EXIT_PASS)
        self.assertEqual(calls, ["audit", "rev"])
        self.assertEqual(doc["advisory_db_rev"], REV_B)
        self.assertNotIn("--no-fetch", self.last_cmd)

    def test_fetch_alone_reports_post_fetch_rev_on_fail(self):
        rc, doc, calls = self.run_main(
            "--fetch",
            audit=completed(1, json.dumps(report(True, [VULN]))),
            revs=[REV_B],
        )
        self.assertEqual(rc, cra.EXIT_VULNERABILITIES)
        self.assertEqual(calls, ["audit", "rev"])
        self.assertEqual(doc["advisory_db_rev"], REV_B)

    def test_no_fetch_reads_rev_before_audit(self):
        rc, doc, calls = self.run_main(audit=completed(0, json.dumps(report())))
        self.assertEqual(rc, cra.EXIT_PASS)
        self.assertEqual(calls, ["rev", "audit"])

    def test_matching_pin_passes(self):
        rc, doc, _ = self.run_main(
            "--db-rev", REV_A, audit=completed(0, json.dumps(report()))
        )
        self.assertEqual(rc, cra.EXIT_PASS)
        self.assertEqual(doc["advisory_db_rev"], REV_A)

    def test_mismatching_pin_is_setup_error(self):
        rc, doc, calls = self.run_main(
            "--db-rev", REV_B, audit=completed(0, json.dumps(report()))
        )
        self.assert_setup_error(rc, doc, "does not match pinned")
        self.assertEqual(calls, ["rev"])

    def test_uppercase_pin_is_rejected(self):
        rc, doc, calls = self.run_main(
            "--db-rev", REV_A.upper(), audit=completed(0, json.dumps(report()))
        )
        self.assert_setup_error(rc, doc, "not a full 40-hex lowercase revision")
        self.assertEqual(calls, [])

    def test_short_pin_is_rejected(self):
        rc, doc, _ = self.run_main(
            "--db-rev", "abc", audit=completed(0, json.dumps(report()))
        )
        self.assert_setup_error(rc, doc, "not a full 40-hex lowercase revision")

    def test_missing_lockfile_is_setup_error(self):
        self.lock.unlink()
        rc, doc, _ = self.run_main(audit=completed(0, json.dumps(report())))
        self.assert_setup_error(rc, doc, "does not exist")


def git(cwd, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        cwd=str(cwd), check=True, capture_output=True, text=True,
    )


class AdvisoryDbRevTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Path(self._tmp.name) / "advisory-db"
        self.db.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def init_repo(self):
        git(self.db, "init", "-q")
        (self.db / "advisory.md").write_text("a\n", encoding="utf-8")
        git(self.db, "add", "advisory.md")
        git(self.db, "commit", "-q", "-m", "init")
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=str(self.db), check=True,
            capture_output=True, text=True,
        ).stdout.strip()
        return head

    def test_not_a_git_checkout(self):
        with self.assertRaises(cra.SetupError) as ctx:
            cra.advisory_db_rev(self.db)
        self.assertIn("not a git checkout", str(ctx.exception))

    def test_clean_checkout_returns_head(self):
        head = self.init_repo()
        self.assertEqual(cra.advisory_db_rev(self.db), head)
        self.assertRegex(head, r"^[0-9a-f]{40}$")

    def test_modified_tracked_file_is_setup_error(self):
        self.init_repo()
        (self.db / "advisory.md").write_text("changed\n", encoding="utf-8")
        with self.assertRaises(cra.SetupError) as ctx:
            cra.advisory_db_rev(self.db)
        self.assertIn("uncommitted or untracked changes", str(ctx.exception))

    def test_untracked_file_is_setup_error(self):
        self.init_repo()
        (self.db / "extra.md").write_text("x\n", encoding="utf-8")
        with self.assertRaises(cra.SetupError) as ctx:
            cra.advisory_db_rev(self.db)
        self.assertIn("uncommitted or untracked changes", str(ctx.exception))

    def test_staged_change_is_setup_error(self):
        self.init_repo()
        (self.db / "advisory.md").write_text("staged\n", encoding="utf-8")
        git(self.db, "add", "advisory.md")
        with self.assertRaises(cra.SetupError) as ctx:
            cra.advisory_db_rev(self.db)
        self.assertIn("uncommitted or untracked changes", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
