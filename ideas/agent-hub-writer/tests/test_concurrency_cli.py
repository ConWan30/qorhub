import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from writer_test_support import CHECKER_DIR, WRITER_DIR, build_chain, canonical_body, ce, first_specs, read_entries
from qorhub_write.writer import LockError, append_entry


class ConcurrencyAndCliTests(unittest.TestCase):
    def test_lock_is_fail_fast_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            _, head, _ = build_chain(path, first_specs(2))
            lock_path = path.with_name(path.name + ".lock")
            held = open(lock_path, "a+b")
            try:
                if os.name == "nt":
                    import msvcrt
                    held.seek(0)
                    msvcrt.locking(held.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                before = path.read_bytes()
                spec = ce.specs()[2]
                with self.assertRaises(LockError) as cm:
                    append_entry(path, role=spec[1], entry_type=spec[0], task_id=ce.T,
                                 body=canonical_body(spec[0], spec[4](read_entries(path))),
                                 key_provider=__import__("writer_test_support").ExampleProvider(),
                                 ts_ms=spec[3], idempotency_key="d" * 64, lease_id=spec[2],
                                 require_head=head, allow_example_keys=True)
                self.assertEqual(cm.exception.exit_code, 4)
                self.assertEqual(path.read_bytes(), before)
            finally:
                if os.name == "nt":
                    import msvcrt
                    held.seek(0)
                    msvcrt.locking(held.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(held.fileno(), fcntl.LOCK_UN)
                held.close()

    def test_cli_init_confirm_stdout_sidecar_and_head(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            log = base / "log.jsonl"
            provider = base / "cli_provider.py"
            provider.write_text(
                "from writer_test_support import ExampleProvider\n"
                "_p=ExampleProvider()\n"
                "def key_id(role): return _p.key_id(role)\n"
                "def sign(role,message): return _p.sign(role,message)\n",
                encoding="utf-8")
            spec = ce.specs()[0]
            body = canonical_body("trust_root", spec[4]([]))
            body_file = base / "body.json"
            body_file.write_text(json.dumps(body, separators=(",", ":")), encoding="utf-8")
            env = os.environ.copy()
            paths = [str(WRITER_DIR / "tests"), str(WRITER_DIR), str(CHECKER_DIR)]
            env["PYTHONPATH"] = os.pathsep.join(paths)
            cmd = [sys.executable, "-m", "qorhub_write", "init", "--log", str(log),
                   "--body-file", str(body_file), "--key-provider", "cli_provider",
                   "--ts-ms", str(spec[3]), "--idempotency-key", "0" * 64,
                   "--task-id", ce.T, "--allow-example-keys"]
            first = subprocess.run(cmd + ["--confirm-pin", "1" * 64], cwd=base, env=env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(first.returncode, 20, first.stderr.decode())
            self.assertFalse(log.exists())
            pin = first.stdout.decode().splitlines()[0]
            second = subprocess.run(cmd + ["--confirm-pin", pin], cwd=base, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(second.returncode, 0, second.stderr.decode())
            lines = second.stdout.decode().splitlines()
            self.assertEqual(lines[0], pin)
            self.assertEqual(lines[1], "0:" + pin)
            self.assertEqual((base / "log.jsonl.head").read_text(encoding="ascii"), "0:" + pin + "\n")
            third = subprocess.run([sys.executable, "-m", "qorhub_write", "head", "--log", str(log)],
                                   cwd=base, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(third.returncode, 0, third.stderr.decode())
            self.assertEqual(third.stdout.decode().strip(), "0:" + pin)


    def test_cli_duplicate_body_key_refused(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            log = base / "log.jsonl"
            _, head, _ = build_chain(log, first_specs(1))
            real = canonical_body("task_open", ce.specs()[1][4](read_entries(log)))
            alt = "cc" * 32
            body_obj = {
                "repo": real["repo"],
                "base_commit": real["base_commit"],
                "spend_cap_cents": real["spend_cap_cents"],
                "author_role": real["author_role"],
                "task_kind": real["task_kind"],
            }
            prefix = json.dumps(body_obj, separators=(",", ":"))
            body_txt = (
                prefix[:-1]
                + f',"title_sha256":"{real["title_sha256"]}","title_sha256":"{alt}","reviewer_rule":'
                + json.dumps(real["reviewer_rule"], separators=(",", ":"))
                + "}"
            )
            body_file = base / "body.json"
            body_file.write_text(body_txt, encoding="utf-8")
            provider = base / "cli_provider.py"
            provider.write_text(
                "from writer_test_support import ExampleProvider\n"
                "_p=ExampleProvider()\n"
                "def key_id(role): return _p.key_id(role)\n"
                "def sign(role,message): return _p.sign(role,message)\n",
                encoding="utf-8")
            env = os.environ.copy()
            env["PYTHONPATH"] = os.pathsep.join([str(WRITER_DIR / "tests"), str(WRITER_DIR), str(CHECKER_DIR)])
            before = log.read_bytes()
            proc = subprocess.run(
                [sys.executable, "-m", "qorhub_write", "append",
                 "--log", str(log), "--body-file", str(body_file),
                 "--key-provider", "cli_provider",
                 "--ts-ms", str(ce.specs()[1][3]),
                 "--idempotency-key", "11" * 32,
                 "--task-id", ce.T, "--role", "MANAGER", "--entry-type", "task_open",
                 "--require-head", head, "--allow-example-keys"],
                cwd=base, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(proc.returncode, 2, proc.stderr.decode())
            self.assertIn(b"strict JSON", proc.stderr)
            self.assertEqual(log.read_bytes(), before)
            self.assertEqual(len(read_entries(log)), 1)


if __name__ == "__main__":
    unittest.main()
