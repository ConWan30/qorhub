"""Real-key loading: keygen, FileKeyProvider fail-closed rules, --key-path / QORHUB_KEY_PATH, trusted keys.

Temp dirs only. The keys made here are throwaway test keys; nothing is printed or kept.
"""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from reel_test_support import KP  # noqa: F401  (sets sys.path)
from qorhub_reel.__main__ import main as cli_main
from qorhub_reel.canon import sha256_hex
from qorhub_reel.keys import (ExampleKeyProvider, FileKeyProvider, KeyFileError, generate_key_file,
                              load_trusted_key_ids, provider_for)
from qorhub_reel.ledger import LedgerError, append_line, parse_ledger, tip_hash

HEAD = "a" * 40
ENTRY = {"task_id": "T-0001", "head_sha": HEAD, "item": "SCOPE_OK", "status": "PASS",
         "reason_code": "", "artifact_sha256": None, "signer_role": "QorVolution"}
posix_only = unittest.skipUnless(os.name == "posix", "POSIX modes")


def run_cli(*argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    old = dict(os.environ)
    try:
        if env is not None:
            os.environ.update(env)
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = cli_main(list(argv))
            except SystemExit as e:
                code = e.code
    finally:
        os.environ.clear()
        os.environ.update(old)
    return code, out.getvalue(), err.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        os.environ.pop("QORHUB_KEY_PATH", None)
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.key = self.tmp / "keys" / "k.ed25519"
        self.key_id = generate_key_file(self.key)
        self.entry = self.tmp / "entry.json"
        self.entry.write_text(json.dumps(ENTRY))

    def tearDown(self):
        self._td.cleanup()


class KeygenTests(Base):
    @posix_only
    def test_modes_and_no_overwrite(self):
        self.assertEqual(stat.S_IMODE(os.stat(self.key).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.key.parent).st_mode), 0o700)
        with self.assertRaises(FileExistsError):
            generate_key_file(self.key)

    def test_cli_keygen_prints_only_key_id(self):
        out_path = self.tmp / "k2" / "key"
        code, out, err = run_cli("keygen", "--out", str(out_path))
        self.assertEqual(code, 0, err)
        seed = out_path.read_text().strip()
        self.assertEqual(len(seed), 64)
        self.assertNotIn(seed, out + err)
        self.assertEqual(json.loads(out)["key_id"], FileKeyProvider(out_path).key_id("x"))
        code2, _o, err2 = run_cli("keygen", "--out", str(out_path))
        self.assertEqual(code2, 2)
        self.assertIn("refusing to overwrite", err2)
        self.assertEqual(out_path.read_text().strip(), seed)

    def test_key_id_command_matches_and_hides_seed(self):
        code, out, err = run_cli("key-id", "--key-path", str(self.key))
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), {"key_id": self.key_id, "example_only_key": False})
        self.assertNotIn(self.key.read_text().strip(), out + err)


class FailClosedTests(Base):
    def assertRejects(self, path, needle=None):
        with self.assertRaises(KeyFileError) as cm:
            FileKeyProvider(path)
        if needle:
            self.assertIn(needle, str(cm.exception))
        led = self.tmp / "led.jsonl"
        code, out, err = run_cli("ledger-append", "--ledger", str(led), "--entry", str(self.entry),
                                 "--key-path", str(path))
        self.assertEqual(code, 2, (out, err))
        self.assertFalse(led.exists(), "nothing may be signed or written when the key is unusable")
        code, out, err = run_cli("ledger-append", "--ledger", str(led), "--entry", str(self.entry),
                                 env={"QORHUB_KEY_PATH": str(path)})
        self.assertEqual(code, 2)
        self.assertFalse(led.exists())

    def test_missing(self):
        self.assertRejects(self.tmp / "nope", "not readable")

    @posix_only
    def test_group_or_world_accessible(self):
        os.chmod(self.key, 0o640)
        self.assertRejects(self.key, "mode 0600")
        os.chmod(self.key, 0o604)
        self.assertRejects(self.key, "mode 0600")

    @posix_only
    def test_symlink(self):
        link = self.tmp / "link"
        link.symlink_to(self.key)
        self.assertRejects(link, "symlink")

    def test_directory(self):
        self.assertRejects(self.key.parent, "regular file")

    def test_malformed(self):
        bad = self.tmp / "bad"
        for content in (b"", b"zz" * 32, b"ab" * 31, b"AB" * 32, b"ab" * 32 + b"\n\n"):
            bad.write_bytes(content)
            os.chmod(bad, 0o600)
            self.assertRejects(bad, "64 lowercase hex")

    def test_error_text_has_no_key_material(self):
        bad = self.tmp / "bad"
        bad.write_bytes(b"ab" * 31 + b"cz")
        os.chmod(bad, 0o600)
        seed = bad.read_text().strip()
        code, out, err = run_cli("key-id", "--key-path", str(bad))
        self.assertEqual(code, 2)
        self.assertNotIn(seed, out + err)

    def test_empty_env_means_example_only(self):
        self.assertIsInstance(provider_for(""), ExampleKeyProvider)
        self.assertIsInstance(provider_for(None), ExampleKeyProvider)


class SignAndTrustTests(Base):
    def test_real_key_signs_and_verifies(self):
        led = self.tmp / "led.jsonl"
        code, out, err = run_cli("ledger-append", "--ledger", str(led), "--entry", str(self.entry),
                                 "--key-path", str(self.key))
        self.assertEqual(code, 0, err)
        res = json.loads(out)
        self.assertIs(res["example_only_key"], False)
        self.assertEqual(res["key_id"], self.key_id)
        data = led.read_bytes()
        self.assertEqual(parse_ledger(data)[0]["key_id"], self.key_id)
        self.assertNotEqual(self.key_id, ExampleKeyProvider().key_id("QorVolution"))

    def test_env_path_is_used(self):
        led = self.tmp / "led.jsonl"
        code, out, err = run_cli("ledger-append", "--ledger", str(led), "--entry", str(self.entry),
                                 env={"QORHUB_KEY_PATH": str(self.key)})
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["key_id"], self.key_id)

    def test_default_is_still_example_only_and_marked(self):
        led = self.tmp / "led.jsonl"
        code, out, _e = run_cli("ledger-append", "--ledger", str(led), "--entry", str(self.entry))
        self.assertEqual(code, 0)
        self.assertIs(json.loads(out)["example_only_key"], True)

    def _signed(self):
        led = self.tmp / "led.jsonl"
        self.assertEqual(run_cli("ledger-append", "--ledger", str(led), "--entry", str(self.entry),
                                 "--key-path", str(self.key))[0], 0)
        return led

    def test_trusted_keys_accept_and_reject(self):
        led = self._signed()
        data = led.read_bytes()
        tip = tip_hash(data)
        good = self.tmp / "TRUSTED_KEYS"
        good.write_text("# comment\n\n" + self.key_id + "\n")
        code, out, _e = run_cli("ledger-check", "--ledger", str(led), "--expected-tip", tip,
                                "--trusted-keys", str(good))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["trusted_keys"], "CHECKED")
        other = self.tmp / "OTHER"
        other.write_text(ExampleKeyProvider().key_id("QorVolution") + "\n")
        code, out, _e = run_cli("ledger-check", "--ledger", str(led), "--expected-tip", tip,
                                "--trusted-keys", str(other))
        self.assertEqual(code, 10)
        self.assertEqual(json.loads(out)["reject_codes"], ["LEDGER_BAD_SIG"])
        code, out, _e = run_cli("eligible", "--ledger", str(led), "--expected-len", "1", "--head", HEAD,
                                "--trusted-keys", str(other))
        self.assertEqual(code, 10)
        self.assertIn("LEDGER_INVALID:LEDGER_BAD_SIG", json.loads(out)["failed_items"])

    def test_without_trusted_keys_is_reported_not_checked(self):
        led = self._signed()
        code, out, _e = run_cli("ledger-check", "--ledger", str(led), "--expected-len", "1")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["trusted_keys"], "NOT_CHECKED")

    def test_bad_trusted_keys_file_is_bad_input(self):
        led = self._signed()
        t = self.tmp / "T"
        t.write_text("not-a-key\n")
        self.assertEqual(run_cli("ledger-check", "--ledger", str(led), "--expected-len", "1",
                                 "--trusted-keys", str(t))[0], 2)
        t.write_text("# only comments\n")
        with self.assertRaises(KeyFileError):
            load_trusted_key_ids(t)

    def test_tamper_and_trim_with_real_key(self):
        led = self.tmp / "led.jsonl"
        for item in ("SCOPE_OK", "FROZEN_CLEAN"):
            append_line(led, dict(ENTRY, item=item), FileKeyProvider(self.key))
        data = led.read_bytes()
        tip = tip_hash(data)
        tampered = data.replace(b'"status":"PASS"', b'"status":"FAIL"', 1)
        with self.assertRaises(LedgerError) as cm:
            parse_ledger(tampered, expected_len=2)
        self.assertIn(cm.exception.code, ("LEDGER_BAD_SIG", "LEDGER_SCHEMA"))
        trimmed = data.split(b"\n")[0] + b"\n"
        with self.assertRaises(LedgerError) as cm:
            parse_ledger(trimmed, expected_len=2)
        self.assertEqual(cm.exception.code, "LEDGER_TRUNCATED")
        with self.assertRaises(LedgerError) as cm:
            parse_ledger(trimmed, expected_tip=tip)
        self.assertEqual(cm.exception.code, "LEDGER_TRUNCATED")


if __name__ == "__main__":
    unittest.main()
