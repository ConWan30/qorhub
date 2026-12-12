import contextlib
import hashlib
import io
import errno
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from writer_test_support import ExampleProvider, build_chain, canonical_body, ce, first_specs, open_append_fd, read_entries, ROOT
from qorhub_replay.checker import check_log_bytes
from qorhub_write.writer import (
    EXPECTED_CHECKER_TREE_SHA256,
    EXPECTED_SCHEMA_SHA256,
    SelfCheckError,
    TornTailError,
    UsageError,
    _build,
    _write_line_fd,
    append_entry,
    checker_tree_digest,
    newline_stable_bytes,
)


class PolicyAndKeyTests(unittest.TestCase):

    def test_startup_pins_equal_computed_sibling_tree_digests(self):
        import qorhub_replay

        self.assertEqual(checker_tree_digest(), EXPECTED_CHECKER_TREE_SHA256)
        schema = ROOT / "ideas" / "agent-hub-checker" / "qorhub_replay" / "schemas" / "v0.4.json"
        self.assertEqual(hashlib.sha256(newline_stable_bytes(schema.read_bytes())).hexdigest(),
                         EXPECTED_SCHEMA_SHA256)
        self.assertEqual(newline_stable_bytes(bytes([97, 13, 10, 98, 13, 99, 10])), bytes([97, 10, 98, 10, 99, 10]))

    def test_v05_log_is_rejected_under_compat_mode(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            pin, _, _ = build_chain(path, first_specs(3))
            report, code = check_log_bytes(path.read_bytes(), trust_root_pin=pin,
                                           mode="v0.4-compat", optional_checks="none")
            self.assertEqual(code, 20)
            self.assertEqual(report["reject"]["code"], "NON_CANONICAL_LINE")

    def test_example_keys_refused_without_test_flag_and_not_in_runtime(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            spec = ce.specs()[0]
            body = canonical_body("trust_root", spec[4]([]))
            with self.assertRaises(UsageError):
                append_entry(path, role="BROKER", entry_type="trust_root", task_id=ce.T, body=body,
                             key_provider=ExampleProvider(), ts_ms=spec[3], idempotency_key="0" * 64,
                             confirm_pin="0" * 64)
            self.assertFalse(path.exists())
        runtime = ROOT / "ideas" / "agent-hub-writer" / "qorhub_write"
        text = "".join(p.read_text(encoding="utf-8") for p in runtime.glob("*.py"))
        self.assertNotIn("not-a-real-key", text)
        with self.assertRaises(ModuleNotFoundError):
            __import__("qorhub_write.example_provider")

    def test_provider_secret_text_does_not_reach_output_or_log(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            out = io.StringIO(); err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                build_chain(path, first_specs(3))
            marker = b"EXAMPLE-ONLY-not-a-real-key"
            self.assertNotIn(marker, out.getvalue().encode())
            self.assertNotIn(marker, err.getvalue().encode())
            self.assertNotIn(marker, path.read_bytes())

    def test_wrong_role_key_or_class_refuses_before_write(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            _, head, _ = build_chain(path, first_specs(2))
            spec = ce.specs()[2]
            before = path.read_bytes()
            with self.assertRaises(UsageError):
                append_entry(path, role="BROKER", entry_type="tests_sealed", task_id=ce.T,
                             body=canonical_body("tests_sealed", spec[4](read_entries(path))),
                             key_provider=ExampleProvider(), ts_ms=spec[3],
                             idempotency_key="e" * 64, lease_id=None, require_head=head,
                             allow_example_keys=True)
            self.assertEqual(path.read_bytes(), before)

    def test_tripwire_first_hold_allowed_then_ordinary_work_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            _, head, _ = build_chain(path, first_specs(2))
            tripwire_body = {"kind": "CANARY", "detail_code": "EXAMPLE_CANARY", "related_seq": None}
            result = append_entry(path, role="RUNNER", entry_type="tripwire", task_id=ce.T,
                                  body=tripwire_body, key_provider=ExampleProvider(), ts_ms=1795950010000,
                                  idempotency_key="a" * 64, require_head=head, allow_example_keys=True)
            self.assertTrue(result["head"].startswith("2:"))
            before = path.read_bytes()
            open_body = canonical_body("task_open", ce.specs()[1][4](read_entries(path)))
            with self.assertRaises(SelfCheckError) as cm:
                append_entry(path, role="MANAGER", entry_type="task_open", task_id="TASK-OTHER",
                             body=open_body, key_provider=ExampleProvider(), ts_ms=1795950020000,
                             idempotency_key="b" * 64, require_head=result["head"], allow_example_keys=True)
            self.assertEqual(cm.exception.exit_code, 10)
            self.assertEqual(path.read_bytes(), before)

    def test_ordinary_lease_expire_refused_on_tripwire_held_unexpired_lease(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            _, head, _ = build_chain(path, first_specs(5))
            grant = next(e for e in read_entries(path) if e["entry_type"] == "lease_grant")
            tw = append_entry(path, role="RUNNER", entry_type="tripwire", task_id=ce.T,
                              body={"kind": "CANARY", "detail_code": "EXAMPLE_CANARY", "related_seq": 1},
                              key_provider=ExampleProvider(), ts_ms=1795950470000,
                              idempotency_key="a" * 64, require_head=head, allow_example_keys=True)
            expire_body = {"lease_token_id": grant["body"]["lease_token_id"], "reason": "RELEASED",
                           "last_check_in_seq": grant["seq"]}
            before = path.read_bytes()
            with self.assertRaises(SelfCheckError) as cm:
                append_entry(path, role="BROKER", entry_type="lease_expire", task_id=ce.T,
                             body=expire_body, key_provider=ExampleProvider(), ts_ms=1795950480000,
                             idempotency_key="b" * 64, lease_id=grant["lease_id"],
                             require_head=tw["head"], allow_example_keys=True)
            self.assertEqual(cm.exception.exit_code, 10)
            self.assertEqual(path.read_bytes(), before)

    def test_expire_closing_flagged_missing_expiry_remains_allowed(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            pin, head, _ = build_chain(path, first_specs(5))
            grant = next(e for e in read_entries(path) if e["entry_type"] == "lease_grant")
            entries = read_entries(path)
            tripwire_body = {"kind": "CANARY", "detail_code": "EXAMPLE_CANARY", "related_seq": 1}
            entry, line = _build(entries, "RUNNER", "tripwire", ce.T, tripwire_body,
                                 grant["body"]["expires_at_ms"] + 10000, "d" * 64, None,
                                 ExampleProvider(), True)
            with open(path, "ab") as f:
                f.write(line + b"\n")
            report, code = check_log_bytes(path.read_bytes(), trust_root_pin=pin,
                                           mode="v0.5-canonical", optional_checks="none")
            self.assertEqual(code, 10)
            self.assertIn("MISSING_EXPIRY", {x["rule_code"] for x in report["hold_details"]})
            manual_head = f"{entry['seq']}:{hashlib.sha256(line).hexdigest()}"
            expire_body = {"lease_token_id": grant["body"]["lease_token_id"], "reason": "RELEASED",
                           "last_check_in_seq": grant["seq"]}
            result = append_entry(path, role="BROKER", entry_type="lease_expire", task_id=ce.T,
                                  body=expire_body, key_provider=ExampleProvider(),
                                  ts_ms=grant["body"]["expires_at_ms"] + 20000,
                                  idempotency_key="e" * 64, lease_id=grant["lease_id"],
                                  require_head=manual_head, allow_example_keys=True)
            self.assertEqual(result["seq"], entry["seq"] + 1)
            report, _ = check_log_bytes(path.read_bytes(), trust_root_pin=pin,
                                        mode="v0.5-canonical", optional_checks="none")
            close_flags = {(x["seq"], x["rule_code"]) for x in report["hold_details"]}
            self.assertNotIn((result["seq"], "MISSING_EXPIRY"), close_flags)

    def test_schema_shape_and_caps_refuse_before_sign(self):
        class CountingProvider:
            def __init__(self):
                self.inner = ExampleProvider()
                self.sign_calls = 0

            def key_id(self, role):
                return self.inner.key_id(role)

            def sign(self, role, message):
                self.sign_calls += 1
                return self.inner.sign(role, message)

        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            _, head, _ = build_chain(path, first_specs(2))
            base = canonical_body("task_open", ce.specs()[1][4](read_entries(path)))
            deep = dict(base)
            x = deep["reviewer_rule"] = {}
            for _ in range(34):
                x["x"] = {}
                x = x["x"]
            cases = [
                {**base, "title_sha256": "a" * 70000},
                {**base, "title_sha256": 12345},
                deep,
            ]
            before = path.read_bytes()
            for i, body in enumerate(cases):
                provider = CountingProvider()
                with self.assertRaises((SelfCheckError, UsageError)):
                    append_entry(path, role="MANAGER", entry_type="task_open", task_id=f"TASK-PRESIGN-{i}",
                                 body=body, key_provider=provider, ts_ms=1795950010000 + i,
                                 idempotency_key=f"{i:064x}", require_head=head, allow_example_keys=True)
                self.assertEqual(provider.sign_calls, 0)
            self.assertEqual(path.read_bytes(), before)

    def test_es256_owner_assertion_embedding_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            specs = ce.specs()
            _, head, _ = build_chain(path, specs[:16])
            body = canonical_body("approval", specs[16][4](read_entries(path)))
            body["webauthn"]["alg"] = -7
            before = path.read_bytes()
            with self.assertRaises(UsageError):
                append_entry(path, role="BROKER", entry_type="approval", task_id=ce.T, body=body,
                             key_provider=ExampleProvider(), ts_ms=specs[16][3], idempotency_key="c" * 64,
                             require_head=head, allow_example_keys=True)
            self.assertEqual(path.read_bytes(), before)

    def test_strict_caps_refuse_candidates_before_write(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            _, head, _ = build_chain(path, first_specs(2))
            base = canonical_body("task_open", ce.specs()[1][4](read_entries(path)))
            cases = []
            deep = base.copy(); x = deep["reviewer_rule"] = {}
            for _ in range(34):
                x["x"] = {}; x = x["x"]
            cases.append(deep)
            long_string = dict(base); long_string["title_sha256"] = "a" * 70000
            cases.append(long_string)
            big_int = dict(base); big_int["spend_cap_cents"] = 10**16
            cases.append(big_int)
            before = path.read_bytes()
            for i, body in enumerate(cases):
                with self.assertRaises((SelfCheckError, UsageError)):
                    append_entry(path, role="MANAGER", entry_type="task_open", task_id="TASK-CAP",
                                 body=body, key_provider=ExampleProvider(), ts_ms=1795950010000,
                                 idempotency_key=f"{i:064x}", require_head=head, allow_example_keys=True)
            self.assertEqual(path.read_bytes(), before)

    def test_checker_pin_mismatch_refuses_startup(self):
        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(tempfile.gettempdir()) / "empty-qorhub-replay-tree")
        proc = subprocess.run([sys.executable, "-c", "import qorhub_write.writer"],
                              cwd=ROOT / "ideas" / "agent-hub-writer", env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn(b"EXAMPLE-ONLY", proc.stdout + proc.stderr)


    def test_require_head_pin_and_retry_refuse_before_sign(self):
        class CountingProvider:
            def __init__(self):
                self.inner = ExampleProvider()
                self.sign_calls = 0

            def key_id(self, role):
                return self.inner.key_id(role)

            def sign(self, role, message):
                self.sign_calls += 1
                return self.inner.sign(role, message)

        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            pin, current, results = build_chain(path, first_specs(3))
            prior = results[-2]["head"]
            spec = ce.specs()[3]
            body = canonical_body(spec[0], spec[4](read_entries(path)))
            before = path.read_bytes()

            provider = CountingProvider()
            with self.assertRaises(SelfCheckError) as cm:
                append_entry(path, role=spec[1], entry_type=spec[0], task_id=ce.T, body=body,
                             key_provider=provider, ts_ms=spec[3], idempotency_key="b1" * 32,
                             lease_id=spec[2], require_head=prior, allow_example_keys=True)
            self.assertEqual(cm.exception.exit_code, 20)
            self.assertEqual(provider.sign_calls, 0)
            self.assertEqual(path.read_bytes(), before)

            provider = CountingProvider()
            with self.assertRaises(SelfCheckError) as cm:
                append_entry(path, role=spec[1], entry_type=spec[0], task_id=ce.T, body=body,
                             key_provider=provider, ts_ms=spec[3], idempotency_key="b2" * 32,
                             lease_id=spec[2], require_head=current, trust_root_pin="ab" * 32,
                             allow_example_keys=True)
            self.assertEqual(cm.exception.exit_code, 20)
            self.assertEqual(provider.sign_calls, 0)
            self.assertEqual(path.read_bytes(), before)

            last = read_entries(path)[-1]
            provider = CountingProvider()
            with self.assertRaises(SelfCheckError) as cm:
                append_entry(path, role=last["role"], entry_type=last["entry_type"], task_id=ce.T,
                             body=last["body"], key_provider=provider, ts_ms=last["ts_ms"] + 1,
                             idempotency_key=last["idempotency_key"], lease_id=last["lease_id"],
                             require_head=current, allow_example_keys=True)
            self.assertEqual(cm.exception.exit_code, 10)
            self.assertEqual(provider.sign_calls, 0)
            self.assertEqual(path.read_bytes(), before)

            provider = CountingProvider()
            result = append_entry(path, role=last["role"], entry_type=last["entry_type"], task_id=ce.T,
                                  body=last["body"], key_provider=provider, ts_ms=last["ts_ms"],
                                  idempotency_key=last["idempotency_key"], lease_id=last["lease_id"],
                                  require_head=current, allow_example_keys=True)
            self.assertEqual(result["head"], current)
            self.assertEqual(provider.sign_calls, 0)
            self.assertEqual(path.read_bytes(), before)

            provider = CountingProvider()
            result = append_entry(path, role=spec[1], entry_type=spec[0], task_id=ce.T, body=body,
                                  key_provider=provider, ts_ms=spec[3], idempotency_key="b3" * 32,
                                  lease_id=spec[2], require_head=current, allow_example_keys=True)
            self.assertEqual(provider.sign_calls, 1)
            self.assertNotEqual(path.read_bytes(), before)
            self.assertEqual(result["seq"], 3)

    def test_replace_after_check_refuses_swapped_path(self):
        class SwapOnSign:
            def __init__(self, path, swap):
                self.inner = ExampleProvider()
                self.path = path
                self.swap = swap

            def key_id(self, role):
                return self.inner.key_id(role)

            def sign(self, role, message):
                os.replace(self.swap, self.path)
                return self.inner.sign(role, message)

        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            _, current, _ = build_chain(path, first_specs(5))
            raw = path.read_bytes()
            lines = raw.split(b"\n")
            swap = Path(d) / "swap.jsonl"
            swap_bytes = lines[0] + b"\n" + lines[1] + b"\n"
            swap.write_bytes(swap_bytes)
            spec = ce.specs()[5]
            body = canonical_body(spec[0], spec[4](read_entries(path)))
            side = path.with_name(path.name + ".head")
            sidecar_before = side.read_bytes() if side.exists() else b""
            try:
                append_entry(path, role=spec[1], entry_type=spec[0], task_id=ce.T, body=body,
                             key_provider=SwapOnSign(path, swap), ts_ms=spec[3],
                             idempotency_key="51" * 32, lease_id=spec[2], require_head=current,
                             allow_example_keys=True)
                self.fail("append succeeded after a path-swap attempt")
            except TornTailError as exc:
                # POSIX: replace of the open path is allowed; the writer must refuse and
                # leave the swapped prefix in place (fail-closed, nothing new appended).
                self.assertEqual(exc.exit_code, 20)
                self.assertEqual(path.read_bytes(), swap_bytes)
                self.assertEqual(side.read_bytes() if side.exists() else b"", sidecar_before)
            except OSError as exc:
                # Windows: os.replace of an open log is denied (measured WinError 5).
                # Fail-closed: the original log and sidecar are unchanged; the swap file remains.
                winerror = getattr(exc, "winerror", None)
                self.assertTrue(
                    winerror == 5 or exc.errno in (errno.EACCES, errno.EPERM),
                    f"unexpected OSError: winerror={winerror} errno={exc.errno} {exc}",
                )
                self.assertEqual(path.read_bytes(), raw)
                self.assertTrue(swap.exists())
                self.assertEqual(swap.read_bytes(), swap_bytes)
                self.assertEqual(side.read_bytes() if side.exists() else b"", sidecar_before)

    def test_inplace_truncate_during_sign_refuses(self):
        class TruncateOnSign:
            def __init__(self, path, size):
                self.inner = ExampleProvider()
                self.path = path
                self.size = size

            def key_id(self, role):
                return self.inner.key_id(role)

            def sign(self, role, message):
                with open(self.path, "r+b") as f:
                    f.truncate(self.size)
                return self.inner.sign(role, message)

        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            _, current, _ = build_chain(path, first_specs(5))
            raw = path.read_bytes()
            lines = raw.split(b"\n")
            prefix = lines[0] + b"\n" + lines[1] + b"\n"
            side = path.with_name(path.name + ".head")
            sidecar_before = side.read_bytes()
            ino_before = path.stat().st_ino
            spec = ce.specs()[5]
            body = canonical_body(spec[0], spec[4](read_entries(path)))
            with self.assertRaises(TornTailError) as cm:
                append_entry(path, role=spec[1], entry_type=spec[0], task_id=ce.T, body=body,
                             key_provider=TruncateOnSign(path, len(prefix)), ts_ms=spec[3],
                             idempotency_key="51" * 32, lease_id=spec[2], require_head=current,
                             allow_example_keys=True)
            self.assertEqual(cm.exception.exit_code, 20)
            self.assertEqual(path.read_bytes(), prefix)
            self.assertEqual(path.stat().st_ino, ino_before)
            self.assertEqual(side.read_bytes(), sidecar_before)

    def test_write_line_fd_refuses_size_change_before_write(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            original = b"abc\n"
            path.write_bytes(original)
            fd = open_append_fd(path)
            try:
                with open(path, "r+b") as f:
                    f.truncate(0)
                with self.assertRaises(TornTailError) as cm:
                    _write_line_fd(fd, b"next", expected_size=len(original))
                self.assertEqual(cm.exception.exit_code, 20)
                self.assertIn("nothing was appended", str(cm.exception))
                self.assertEqual(path.read_bytes(), b"")
            finally:
                os.close(fd)

            path.write_bytes(original)
            fd = open_append_fd(path)
            try:
                os.write(fd, b"extra\n")
                os.fsync(fd)
                with self.assertRaises(TornTailError) as cm:
                    _write_line_fd(fd, b"next", expected_size=len(original))
                self.assertEqual(cm.exception.exit_code, 20)
                self.assertIn("nothing was appended", str(cm.exception))
                self.assertEqual(path.read_bytes(), original + b"extra\n")
            finally:
                os.close(fd)

    def test_write_line_fd_refuses_size_mismatch_after_write(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            original = b"abc\n"
            path.write_bytes(original)
            fd = open_append_fd(path)
            real_write = os.write

            def write_then_shrink(write_fd, data):
                n = real_write(write_fd, data)
                os.ftruncate(write_fd, len(original) + 1)
                return n

            try:
                os.write = write_then_shrink
                try:
                    with self.assertRaises(TornTailError) as cm:
                        _write_line_fd(fd, b"next-line", expected_size=len(original))
                    self.assertEqual(cm.exception.exit_code, 20)
                    msg = str(cm.exception)
                    self.assertNotIn("nothing was appended", msg)
                    self.assertIn("may already be on disk", msg)
                    self.assertIn("partial or full extra line", msg)
                    self.assertIn("before any retry", msg)
                finally:
                    os.write = real_write
                self.assertEqual(os.fstat(fd).st_size, len(original) + 1)
            finally:
                os.close(fd)

    def test_write_line_fd_accepts_matching_size(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            original = b"abc\n"
            path.write_bytes(original)
            fd = open_append_fd(path)
            try:
                _write_line_fd(fd, b"next", expected_size=len(original))
                self.assertEqual(path.read_bytes(), original + b"next\n")
                self.assertEqual(os.fstat(fd).st_size, len(original) + 5)
            finally:
                os.close(fd)

    def test_write_line_fd_refuses_same_size_overwrite_before_write(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            original = b"abc\ndef\n"
            digest = hashlib.sha256(original).hexdigest()
            for offset in (0, len(original) - 2):
                path.write_bytes(original)
                fd = open_append_fd(path)
                try:
                    with open(path, "r+b") as f:
                        f.seek(offset)
                        f.write(b"X")
                    tampered = path.read_bytes()
                    self.assertEqual(len(tampered), len(original))
                    with self.assertRaises(TornTailError) as cm:
                        _write_line_fd(fd, b"next", expected_size=len(original), expected_sha256=digest)
                    self.assertEqual(cm.exception.exit_code, 20)
                    self.assertIn("nothing was appended", str(cm.exception))
                    self.assertEqual(path.read_bytes(), tampered)
                finally:
                    os.close(fd)

    def test_write_line_fd_accepts_matching_digest(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log.jsonl"
            original = b"abc\n"
            path.write_bytes(original)
            fd = open_append_fd(path)
            try:
                _write_line_fd(fd, b"next", expected_size=len(original),
                               expected_sha256=hashlib.sha256(original).hexdigest())
                self.assertEqual(path.read_bytes(), original + b"next\n")
            finally:
                os.close(fd)
            empty = Path(d) / "empty.jsonl"
            fd = open_append_fd(empty, create=True)
            try:
                _write_line_fd(fd, b"first", expected_size=0, expected_sha256=hashlib.sha256(b"").hexdigest())
                self.assertEqual(empty.read_bytes(), b"first\n")
            finally:
                os.close(fd)

    def test_same_size_overwrite_during_sign_refuses(self):
        class OverwriteOnSign:
            def __init__(self, path, offset, byte):
                self.inner = ExampleProvider()
                self.path = path
                self.offset = offset
                self.byte = byte
                self.sign_calls = 0

            def key_id(self, role):
                return self.inner.key_id(role)

            def sign(self, role, message):
                self.sign_calls += 1
                with open(self.path, "r+b") as f:
                    f.seek(self.offset)
                    f.write(self.byte)
                return self.inner.sign(role, message)

        for which in ("last", "early"):
            with self.subTest(which=which), tempfile.TemporaryDirectory() as d:
                path = Path(d) / "log.jsonl"
                _, current, _ = build_chain(path, first_specs(5))
                raw = path.read_bytes()
                lines = raw.split(b"\n")
                idx = len(lines) - 2 if which == "last" else 1
                start = sum(len(l) + 1 for l in lines[:idx])
                marker = b'"prev_hash":"'
                offset = start + lines[idx].index(marker) + len(marker)
                byte = b"0" if raw[offset:offset + 1] != b"0" else b"1"
                tampered = raw[:offset] + byte + raw[offset + 1:]
                side = path.with_name(path.name + ".head")
                sidecar_before = side.read_bytes()
                ino_before = path.stat().st_ino
                provider = OverwriteOnSign(path, offset, byte)
                spec = ce.specs()[5]
                body = canonical_body(spec[0], spec[4](read_entries(path)))
                with self.assertRaises(TornTailError) as cm:
                    append_entry(path, role=spec[1], entry_type=spec[0], task_id=ce.T, body=body,
                                 key_provider=provider, ts_ms=spec[3],
                                 idempotency_key="61" * 32, lease_id=spec[2], require_head=current,
                                 allow_example_keys=True)
                self.assertEqual(cm.exception.exit_code, 20)
                self.assertIn("log bytes changed while locked", str(cm.exception))
                self.assertEqual(provider.sign_calls, 1)
                self.assertEqual(path.read_bytes(), tampered)
                self.assertEqual(path.stat().st_ino, ino_before)
                self.assertEqual(side.read_bytes(), sidecar_before)

    def test_banned_wording_scan_of_runtime(self):
        banned = ["anti-" + "cheat", "at" + "tested", "proof-of-" + "human", "pro" + "ven",
                  "pro" + "ves", "pro" + "venance", "who-" + "held", "is " + "con"]
        runtime = ROOT / "ideas" / "agent-hub-writer" / "qorhub_write"
        text = "".join(p.read_text(encoding="utf-8").lower() for p in runtime.glob("*.py"))
        for word in banned:
            self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
