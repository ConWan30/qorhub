"""T-0087: four writer nits (Con, 2026-11-30 8:33 AM CST: "Proceed").

1. os.write / os.fsync failing after the append started: exit 3 (unchanged) with a plain
   message that the line may already be on disk and the log must be checked before any retry.
2. `head` on an empty or missing log: TornTailError exit 20, nothing on stdout.
3. `--ts-ms`: plain ASCII digits with an optional leading '-' only.
"""
import argparse
import contextlib
import errno
import importlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from writer_test_support import build_chain, canonical_body, ce, first_specs, open_append_fd, read_entries
from qorhub_write import writer as w
from qorhub_write.__main__ import _ts_ms_arg, main

PROVIDER_MODULE = "t0087_example_provider"
_PROVIDER_DIR = tempfile.mkdtemp(prefix="t0087-provider-")


def _provider_spec():
    src = Path(_PROVIDER_DIR) / (PROVIDER_MODULE + ".py")
    if not src.exists():
        src.write_text(
            "from writer_test_support import ExampleProvider\n"
            "_p = ExampleProvider()\n"
            "key_id = _p.key_id\n"
            "sign = _p.sign\n",
            encoding="utf-8",
        )
    if _PROVIDER_DIR not in sys.path:
        sys.path.insert(0, _PROVIDER_DIR)
    importlib.invalidate_caches()
    return PROVIDER_MODULE


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = main(argv)
        except SystemExit as exc:
            rc = exc.code
    return rc, out.getvalue(), err.getvalue()


def _append_argv(d, path, head, ts_text, key):
    spec = ce.specs()[3]
    body = canonical_body(spec[0], spec[4](read_entries(path)))
    body_file = Path(d) / "body.json"
    body_file.write_text(json.dumps(body), encoding="utf-8")
    argv = ["append", "--log", str(path), "--body-file", str(body_file),
            "--key-provider", _provider_spec(), "--ts-ms=" + ts_text, "--idempotency-key", key,
            "--require-head", head, "--task-id", ce.T, "--role", spec[1], "--entry-type", spec[0],
            "--allow-example-keys"]
    if spec[2] is not None:
        argv += ["--lease-id", spec[2]]
    return argv, spec


def _assert_after_write_message(case, msg):
    case.assertIn("may already be on disk", msg)
    case.assertIn("in part or in full", msg)
    case.assertIn("check the log before any retry", msg)
    case.assertNotIn("nothing was appended", msg)
    case.assertNotIn("internal error", msg)


class AppendIOErrorTests(unittest.TestCase):

    def test_partial_write_then_oserror(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            path.write_bytes(b"abc\n")
            fd = open_append_fd(path)
            real_write = os.write

            def half_then_fail(write_fd, data):
                real_write(write_fd, data[: len(data) // 2])
                raise OSError(errno.EIO, "simulated I/O error")

            try:
                with mock.patch.object(w.os, "write", side_effect=half_then_fail):
                    with self.assertRaises(w.AppendIOError) as cm:
                        w._write_line_fd(fd, b"next-line", 4)
            finally:
                os.close(fd)
            self.assertEqual(cm.exception.exit_code, 3)
            _assert_after_write_message(self, str(cm.exception))
            self.assertIn("log write", str(cm.exception))
            self.assertEqual(path.read_bytes(), b"abc\n" + b"next-line\n"[:5])

    def test_fsync_failure_after_full_write(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            path.write_bytes(b"abc\n")
            fd = open_append_fd(path)
            try:
                with mock.patch.object(w.os, "fsync", side_effect=OSError(errno.EIO, "simulated fsync error")):
                    with self.assertRaises(w.AppendIOError) as cm:
                        w._write_line_fd(fd, b"next", 4)
            finally:
                os.close(fd)
            self.assertEqual(cm.exception.exit_code, 3)
            _assert_after_write_message(self, str(cm.exception))
            self.assertIn("log fsync", str(cm.exception))
            self.assertEqual(path.read_bytes(), b"abc\nnext\n")

    def test_cli_fsync_failure_exit_3_with_plain_message(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            _pin, head, _ = build_chain(path, first_specs(3))
            side = path.with_name(path.name + ".head")
            side_before = side.read_bytes()
            before = path.read_bytes()
            argv, spec = _append_argv(d, path, head, str(ce.specs()[3][3]), "71" * 32)
            with mock.patch.object(w.os, "fsync", side_effect=OSError(errno.EIO, "simulated fsync error")):
                rc, out, err = _run(argv)
            self.assertEqual(rc, 3)
            self.assertEqual(out, "")
            _assert_after_write_message(self, err)
            now = path.read_bytes()
            self.assertTrue(now.startswith(before))
            self.assertGreater(len(now), len(before))  # the line did reach the file
            self.assertEqual(side.read_bytes(), side_before)  # sidecar not advanced

    def test_cli_sidecar_failure_exit_3_with_plain_message(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            _pin, head, _ = build_chain(path, first_specs(3))
            argv, _ = _append_argv(d, path, head, str(ce.specs()[3][3]), "72" * 32)
            with mock.patch.object(w.os, "replace", side_effect=OSError(errno.EACCES, "simulated replace error")):
                rc, out, err = _run(argv)
            self.assertEqual(rc, 3)
            _assert_after_write_message(self, err)
            self.assertIn("sidecar", err)

    def test_pre_write_refusal_wording_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            path.write_bytes(b"abc\n")
            fd = open_append_fd(path)
            try:
                with self.assertRaises(w.TornTailError) as cm:
                    w._write_line_fd(fd, b"next", 3)
            finally:
                os.close(fd)
            self.assertEqual(cm.exception.exit_code, 20)
            self.assertIn("nothing was appended", str(cm.exception))


class HeadEmptyLogTests(unittest.TestCase):

    def test_head_empty_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            path.write_bytes(b"")
            with self.assertRaises(w.TornTailError) as cm:
                w.head_of(path)
            self.assertEqual(cm.exception.exit_code, 20)
            rc, out, err = _run(["head", "--log", str(path)])
            self.assertEqual((rc, out), (20, ""))
            self.assertIn("empty log; there is no head yet", err)
            self.assertNotIn("internal error", err)
            self.assertEqual(path.read_bytes(), b"")
            self.assertFalse(path.with_name(path.name + ".head").exists())

    def test_head_missing_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "missing.jsonl"
            rc, out, err = _run(["head", "--log", str(path)])
            self.assertEqual((rc, out), (20, ""))
            self.assertIn("log not found; there is no head yet", err)
            self.assertFalse(path.exists())

    def test_head_nonempty_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            _pin, head, _ = build_chain(path, first_specs(2))
            rc, out, err = _run(["head", "--log", str(path)])
            self.assertEqual((rc, out, err), (0, head + "\n", ""))


class TsMsParsingTests(unittest.TestCase):

    def test_accepts_plain_ascii_digits_and_leading_minus(self):
        self.assertEqual(_ts_ms_arg("1795952300000"), 1795952300000)
        self.assertEqual(_ts_ms_arg("0"), 0)
        self.assertEqual(_ts_ms_arg("-5"), -5)

    def test_rejects_non_plain_forms(self):
        for bad in ("1_000", "1795_952_300_000", " 5", "5 ", "5\n", "+5", "--5", "-", "",
                    "1e3", "0x10", "5.0", "\uff15", "\u0661\u0662", "\u00b2"):
            with self.subTest(bad=bad):
                with self.assertRaises(argparse.ArgumentTypeError):
                    _ts_ms_arg(bad)

    def test_cli_refuses_underscore_ts_before_any_write(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            _pin, head, _ = build_chain(path, first_specs(3))
            before = path.read_bytes()
            side = path.with_name(path.name + ".head").read_bytes()
            ts = str(ce.specs()[3][3])
            underscored = ts[:4] + "_" + ts[4:]
            self.assertEqual(int(underscored), int(ts))  # int() alone would have taken it
            argv, _ = _append_argv(d, path, head, underscored, "73" * 32)
            rc, out, err = _run(argv)
            self.assertEqual(rc, 2)
            self.assertIn("--ts-ms", err)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(path.with_name(path.name + ".head").read_bytes(), side)

    def test_cli_plain_ts_still_appends(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            _pin, head, _ = build_chain(path, first_specs(3))
            argv, _ = _append_argv(d, path, head, str(ce.specs()[3][3]), "74" * 32)
            rc, out, err = _run(argv)
            self.assertEqual(rc, 0, err)
            self.assertEqual(out, w.head_of(path) + "\n")


if __name__ == "__main__":
    unittest.main()
