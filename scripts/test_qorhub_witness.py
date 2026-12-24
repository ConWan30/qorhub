"""Offline conformance and local IPC regression tests for the witness CLI."""

import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import qorhub_witness as w

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts" / "qorhub_witness.py"
VECTORS = ROOT / "docs" / "witness" / "vectors"


def request():
    return {"type": "qor-witness-request/v0", "repo": {"head": "1" * 40,
            "tree": {"algorithm": "git-tree-sha1", "digest": "2" * 40}},
            "command": {"argv": ["test"], "exit_code": 0},
            "diff": {"sha256": "3" * 64, "files": 0, "added": 0, "deleted": 0},
            "started_ms": 0, "finished_ms": 1}


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.key = w.Ed25519PrivateKey.from_private_bytes(b"\x77" * 32)
        self.pin = w.public_bytes(self.key)

    def error(self, code, fn, *args):
        with self.assertRaises(w.WitnessError) as caught:
            fn(*args)
        self.assertEqual(caught.exception.code, code)

    def test_vectors(self):
        pins = json.loads((VECTORS / "keys.json").read_bytes())
        vector_pin = bytes.fromhex(pins["pin_pubkey_raw"])
        cases = json.loads((VECTORS / "expected.json").read_bytes())["cases"]
        self.assertEqual(len(cases), 28)
        for case in cases:
            with self.subTest(file=case["file"]):
                raw = (VECTORS / "fixtures" / case["file"]).read_bytes().replace(b"\r\n", b"\n")
                value = w.parse_json(raw)
                validate = w.validate_receipt if case["kind"] == "receipt" else w.validate_report
                if case["expect"] == "reject":
                    self.error("BAD_SCHEMA", validate, value)
                else:
                    validate(value)
                    if case["kind"] == "receipt":
                        if case["signature"] == "ok":
                            w.verify_receipt(raw, vector_pin)
                        else:
                            self.error("BAD_SIGNATURE", w.verify_receipt, raw, vector_pin)
        raw = (ROOT / "docs/witness/examples/receipt.example.json").read_bytes().replace(b"\r\n", b"\n")
        w.verify_receipt(raw, self.pin)

    def test_strict_json(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":{"b":1,"b":2}}', b'\xef\xbb\xbf{}',
                    b'{}\r', b'-0', b'1.0', b'NaN', b'Infinity', b'9007199254740992',
                    b'-9007199254740992', b'"\\ud800"', b'"\xff"', b'[' * 33 + b'0' + b']' * 33):
            with self.subTest(raw=raw):
                self.error("BAD_JSON", w.parse_json, raw)
        self.assertEqual(w.parse_json(b'[' * 32 + b'0' + b']' * 32), [[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]])
        self.assertEqual(w.jcs({"\ue000": 1, "\U00010000": 2}),
                         '{"\U00010000":2,"\ue000":1}'.encode())
        self.assertEqual(w.jcs({"x": "\r\n\t\x00"}), b'{"x":"\\r\\n\\t\\u0000"}')

    def test_closed_objects_and_types(self):
        paths = [(), ("repo",), ("repo", "tree"), ("command",), ("diff",)]
        for path in paths:
            value = request()
            node = value
            for key in path:
                node = node[key]
            node["extra"] = 0
            self.error("BAD_SCHEMA", w.validate_request, value)
        for algorithm, digest in (("git-tree-sha1", "0" * 64), ("git-tree-sha256", "0" * 40),
                                  ("sha256-manifest", "0" * 40), ([], "0" * 40)):
            value = request()
            value["repo"]["tree"] = {"algorithm": algorithm, "digest": digest}
            self.error("BAD_SCHEMA", w.validate_request, value)
        value = request()
        value["command"]["exit_code"] = True
        self.error("BAD_SCHEMA", w.validate_request, value)

    def test_signature_pin_report_and_nonce(self):
        raw = w.sign_request(w.jcs(request()), self.key)
        value = w.verify_receipt(raw, self.pin)
        other = w.parse_json(w.sign_request(w.jcs(request()), self.key))
        self.assertNotEqual(value["nonce"], other["nonce"])
        self.assertEqual(len(value["nonce"]), 32)
        report = w.outcome("RECORDED", raw=raw)
        w.verify_receipt(raw, self.pin, w.jcs(report))
        report["receipt_sha256"] = "0" * 64
        self.error("RECEIPT_DIGEST_MISMATCH", w.verify_receipt, raw, self.pin, w.jcs(report))
        value["command"]["exit_code"] = 8
        self.error("BAD_SIGNATURE", w.verify_receipt, w.jcs(value), self.pin)
        self.error("KEY_MISMATCH", w.verify_receipt, raw,
                   w.public_bytes(w.Ed25519PrivateKey.from_private_bytes(b"\x66" * 32)))
        self.error("NOT_RECORDED", w.verify_receipt, raw, self.pin,
                   w.jcs(w.outcome("UNCONFIRMED", "WITNESS_TIMEOUT")))

    def collect_response(self, raw):
        with mock.patch.object(w, "connect") as connect, mock.patch.object(w, "receive", return_value=raw):
            result = w.collect(request(), "local", self.pin, .2)
            connect.return_value.close.assert_called_once()
            return result

    def test_collector_response_gates(self):
        other_key = w.Ed25519PrivateKey.from_private_bytes(b"\x66" * 32)
        cases = [(b'{', "BAD_JSON"), (b'{}', "BAD_SCHEMA"),
                 (w.error_message("TOO_LARGE"), "TOO_LARGE"),
                 (w.error_message("BAD_REQUEST"), "BAD_REQUEST"),
                 (w.sign_request(w.jcs(request()), other_key), "KEY_MISMATCH")]
        changed = request()
        changed["command"]["exit_code"] = 3
        cases.append((w.sign_request(w.jcs(changed), self.key), "REQUEST_MISMATCH"))
        signed = w.parse_json(w.sign_request(w.jcs(request()), self.key))
        signed["sig"] = "0" * 128
        cases.append((w.jcs(signed), "BAD_SIGNATURE"))
        for raw, code in cases:
            with self.subTest(code=code):
                report, receipt = self.collect_response(raw)
                self.assertEqual(report, w.outcome("FAILED", code))
                self.assertIsNone(receipt)
        raw = w.sign_request(w.jcs(request()), self.key)
        report, receipt = self.collect_response(raw)
        self.assertEqual(report, w.outcome("RECORDED", raw=raw))
        self.assertEqual(receipt, raw)

    def test_wire_cap_before_body_read(self):
        stream = mock.Mock()
        stream.read.return_value = struct.pack(">I", w.WIRE_LIMIT + 1)
        self.error("TOO_LARGE", w.receive, stream, w.WIRE_LIMIT)
        stream.read.assert_called_once_with(4)
        stream.read.return_value = b""
        self.error("TRUNCATED_FRAME", w.receive, stream, w.WIRE_LIMIT)

    def test_collector_oversize(self):
        value = request()
        value["command"]["argv"] = ["a" * 4096] * 64
        with mock.patch.object(w, "connect") as connect:
            report, raw = w.collect(value, "local", self.pin, .1)
        self.assertEqual(report, w.outcome("FAILED", "TOO_LARGE"))
        self.assertIsNone(raw)
        connect.assert_not_called()

    def test_partial_response_is_failed(self):
        for failure in (TimeoutError(), OSError()):
            for count, status, code in ((1, "FAILED", "TRUNCATED_FRAME"),
                                        (0, "UNCONFIRMED", "WITNESS_TIMEOUT" if isinstance(failure, TimeoutError)
                                         else "WITNESS_UNREACHABLE")):
                with mock.patch.object(w, "connect") as connect, mock.patch.object(w, "receive", side_effect=failure):
                    connect.return_value.received = count
                    report, raw = w.collect(request(), "local", self.pin, .1)
                self.assertEqual(report, w.outcome(status, code))
                self.assertIsNone(raw)

    def test_error_schema_and_report_status(self):
        for value in ({"type": "qor-witness-error/v0", "code": [], "message": "x"},
                      {"type": "qor-witness-error/v0", "code": "OTHER", "message": "x"},
                      {"type": "qor-witness-error/v0", "code": "REFUSED", "message": ""}):
            self.error("BAD_SCHEMA", w.validate_error, value)
        for status in ([], "OTHER", True):
            self.error("BAD_SCHEMA", w.validate_report, {"schema": "qor-witness-report/v0", "status": status})


class LocalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.private = self.root / "private.raw"
        self.public = self.root / "public.hex"
        result = w.keygen(self.private, self.public)
        self.pin = bytes.fromhex(result["public_key"])
        self.endpoint = ("\\\\.\\pipe\\qor-witness-" + os.urandom(8).hex()
                         if os.name == "nt" else str(self.root / "w.sock"))
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "ConWan30")
        self.git("config", "user.email", "218774523+ConWan30@users.noreply.github.com")
        (self.repo / "test.txt").write_bytes(b"before\n")
        self.git("add", "test.txt")
        self.git("commit", "-qm", "fixture")

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

    def cli(self, *args, env=None):
        return subprocess.run([sys.executable, "-W", "error", str(CLI), *map(str, args)],
                              capture_output=True, env=env, timeout=20)

    def server(self, count):
        process = subprocess.Popen([sys.executable, "-W", "error", str(CLI), "serve",
                                    "--endpoint", self.endpoint, "--private-key", str(self.private),
                                    "--ledger-dir", str(self.root / "ledger"),
                                    "--max-requests", str(count)], stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE)

        def cleanup():
            if process.poll() is None:
                process.terminate()
            process.communicate(timeout=10)
        self.addCleanup(cleanup)
        deadline = time.monotonic() + 5
        while os.name == "posix" and not Path(self.endpoint).exists():
            self.assertIsNone(process.poll())
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.01)
        if os.name == "nt":
            import ctypes
            wait = ctypes.WinDLL("kernel32", use_last_error=True).WaitNamedPipeW
            wait.argtypes = [ctypes.c_wchar_p, ctypes.c_ulong]
            wait.restype = ctypes.c_int
            while not wait(self.endpoint, 50):
                if process.poll() is not None:
                    stdout, stderr = process.communicate(timeout=10)
                    self.fail(str((process.returncode, stdout, stderr)))
                self.assertLess(time.monotonic(), deadline)
                time.sleep(.01)
        return process

    def raw_request(self, raw, oversized=False):
        stream = w.connect(self.endpoint, 2)
        try:
            if oversized:
                stream.write(struct.pack(">I", w.WIRE_LIMIT + 1))
            else:
                w.send(stream, raw)
            response = w.receive(stream, w.RESPONSE_LIMIT)
            stream.write(b"\x00")
            return w.parse_json(response)
        finally:
            stream.close()

    def test_server_survives_bad_requests(self):
        process = self.server(5)
        self.assertEqual(self.raw_request(b"", True)["code"], "TOO_LARGE")
        for raw in (b"{", w.jcs(dict(request(), extra=1))):
            self.assertEqual(self.raw_request(raw)["code"], "BAD_REQUEST")
        value = request()
        value["repo"]["tree"]["digest"] = "0" * 64
        self.assertEqual(self.raw_request(w.jcs(value))["code"], "BAD_REQUEST")
        response = self.raw_request(w.jcs(request()))
        w.verify_receipt(w.jcs(response), self.pin)
        stdout, stderr = process.communicate(timeout=10)
        self.assertEqual((process.returncode, stdout, stderr), (0, b"", b""))
        self.assertEqual(len(list((self.root / "ledger").glob("*.json"))), 1)

    def test_roundtrip_both_trees_and_exit_codes(self):
        process = self.server(4)
        for algorithm in ("git-tree-sha1", "sha256-manifest"):
            for code in (0, 7):
                out = self.root / (algorithm + str(code))
                env = dict(os.environ, QOR_WITNESS_PRIVATE_KEY="sentinel")
                command = "import os,sys; assert not any(k.startswith('QOR_WITNESS_') for k in os.environ); sys.exit(" + str(code) + ")"
                result = self.cli("run", "--endpoint", self.endpoint, "--pinned-pubkey", self.public,
                                  "--repo", self.repo, "--out-dir", out, "--tree-alg", algorithm,
                                  "--test-path", "test.txt", "--", sys.executable, "-c", command, env=env)
                self.assertEqual(result.returncode, code, result.stderr + result.stdout)
                report = json.loads(result.stdout)
                self.assertEqual(report["status"], "RECORDED")
                report_path = next(out.glob("*.report.json"))
                receipt_path = Path(str(report_path).replace(".report.json", ".json"))
                receipt = w.verify_receipt(receipt_path.read_bytes(), self.pin, report_path.read_bytes())
                self.assertEqual(receipt["command"]["exit_code"], code)
                self.assertEqual(receipt["repo"]["tree"]["algorithm"], algorithm)
                try:
                    import jsonschema
                except ImportError:
                    jsonschema = None
                if jsonschema:
                    for name, value in (("qor-witness.v0.json", receipt), ("qor-witness-report.v0.json", report)):
                        schema = json.loads((ROOT / "docs/witness/schema" / name).read_bytes())
                        jsonschema.Draft202012Validator(schema).validate(value)
                check = self.cli("verify", "--receipt", receipt_path, "--pinned-pubkey", self.public,
                                 "--report", report_path)
                self.assertEqual((check.returncode, json.loads(check.stdout)), (0, {"status": "RECORDED"}))
        stdout, stderr = process.communicate(timeout=10)
        self.assertEqual((process.returncode, stdout, stderr), (0, b"", b""))

    def test_missing_witness_no_fabricated_receipt(self):
        for gate, expected in ((False, 7), (True, 125)):
            out = self.root / str(gate)
            args = ["run", "--endpoint", self.endpoint, "--pinned-pubkey", self.public,
                    "--repo", self.repo, "--out-dir", out, "--timeout-ms", "100"]
            if gate:
                args.append("--require-recorded")
            result = self.cli(*args, "--", sys.executable, "-c", "raise SystemExit(7)")
            self.assertEqual(result.returncode, expected, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report, w.outcome("UNCONFIRMED", "WITNESS_UNREACHABLE"))
            self.assertEqual([p.suffixes for p in out.iterdir()], [[".report", ".json"]])

    def test_real_wrong_key_collector(self):
        process = self.server(1)
        wrong = w.public_bytes(w.Ed25519PrivateKey.from_private_bytes(b"\x66" * 32))
        report, raw = w.collect(request(), self.endpoint, wrong, 2)
        self.assertEqual(report, w.outcome("FAILED", "KEY_MISMATCH"))
        self.assertIsNone(raw)
        process.communicate(timeout=10)
        self.assertEqual(process.returncode, 0)

    def test_manifest_and_diff(self):
        before, diff = w.repo_state(self.repo, "sha256-manifest", ["test.txt"])
        self.assertEqual(diff["files"], 0)
        (self.repo / "test.txt").write_bytes(b"after\nextra\n")
        after, diff = w.repo_state(self.repo, "sha256-manifest", ["test.txt"])
        self.assertNotEqual(before["tree"], after["tree"])
        self.assertEqual((diff["files"], diff["added"], diff["deleted"]), (1, 2, 1))
        content = b"after\nextra\n"
        blob = hashlib.sha1(b"blob " + str(len(content)).encode() + b"\x00" + content).hexdigest()
        self.assertEqual(after["tree"]["digest"], w.sha256(b"100644 test.txt\x00" + blob.encode()))
        (self.repo / "test.txt").write_bytes(content.replace(b"\n", b"\r\n"))
        normalized, _ = w.repo_state(self.repo, "sha256-manifest", [])
        self.assertEqual(normalized, after)
        (self.repo / "test.txt").write_bytes(b"+++ content\n--- content\n")
        _, diff = w.repo_state(self.repo, "sha256-manifest", ["test.txt"])
        self.assertEqual((diff["added"], diff["deleted"]), (2, 1))

    def test_unix_transport_family_and_timeout(self):
        if os.name != "posix":
            self.assertFalse(hasattr(w.WindowsPipe, "socket"))
            return
        original = socket.socket
        with mock.patch.object(w.socket, "socket", wraps=original) as create:
            with self.assertRaises(FileNotFoundError):
                w.connect(self.endpoint, .1)
        create.assert_called_once_with(socket.AF_UNIX, socket.SOCK_STREAM)
        left, right = socket.socketpair(socket.AF_UNIX)
        try:
            stream = w.UnixStream(left, .01)
            with self.assertRaises(TimeoutError):
                stream.read(1)
        finally:
            left.close()
            right.close()

    def test_no_overwrite_and_symlink(self):
        before = self.private.read_bytes()
        with self.assertRaises(w.WitnessError) as caught:
            w.keygen(self.private, self.public)
        self.assertEqual(caught.exception.code, "PATH_EXISTS")
        self.assertEqual(self.private.read_bytes(), before)
        if os.name == "posix":
            self.assertEqual(self.private.stat().st_mode & 0o777, 0o600)
            link = self.root / "link"
            link.symlink_to(self.private)
            with self.assertRaises(w.WitnessError) as caught:
                w.read_file(link)
            self.assertEqual(caught.exception.code, "UNSAFE_PATH")

    def test_verify_cli_digest_failure(self):
        key = w.Ed25519PrivateKey.from_private_bytes(self.private.read_bytes())
        receipt = self.root / "receipt.json"
        receipt.write_bytes(w.sign_request(w.jcs(request()), key))
        report = self.root / "report.json"
        report.write_bytes(w.jcs({"schema": "qor-witness-report/v0", "status": "RECORDED",
                                  "receipt_sha256": "0" * 64}))
        result = self.cli("verify", "--receipt", receipt, "--pinned-pubkey", self.public, "--report", report)
        self.assertEqual((result.returncode, json.loads(result.stdout)),
                         (1, {"error": "RECEIPT_DIGEST_MISMATCH"}))


if __name__ == "__main__":
    unittest.main()
