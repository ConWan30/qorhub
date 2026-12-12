"""Unit tests for qorhub_tools (pure Python stdlib, JCS strict bytes, U8 contract)."""

from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_PKG_ROOT = Path(__file__).resolve().parents[1]
_CONTRACT_PKG_ROOT = _PKG_ROOT.parent / "agent-hub-contract"
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))
if _CONTRACT_PKG_ROOT.is_dir() and str(_CONTRACT_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_CONTRACT_PKG_ROOT))

from qorhub_tools import (  # noqa: E402
    EXIT_ACCEPT,
    EXIT_ERROR,
    EXIT_REFUSE,
    VERDICT_MAP,
    ToolsError,
    VirtualClock,
    exit_code_for_verdict,
    fingerprint_log,
    fingerprint_log_json,
    fingerprint_tree,
    fingerprint_tree_json,
    jcs_bytes,
    jcs_dumps,
    lint_file,
    lint_stubs,
    run_conformance_vectors,
    sha256_hex,
    verdict_for_exit_code,
)
from qorhub_tools.__main__ import main  # noqa: E402

PINNED_VECTORS_DIGEST = "3b76c4e1647fde36b02d5bcf00af4435a60707ab243a91ff550051c204fc1110"

_BANNED_PATTERNS = (
    re.compile(r"\b" + "prove" + r"n\b", re.IGNORECASE),
    re.compile(r"\b" + "prove" + r"s\b", re.IGNORECASE),
    re.compile("anti" + "-cheat", re.IGNORECASE),
    re.compile("verified" + r"\s+" + "skill", re.IGNORECASE),
    re.compile(r"\b" + "attest" + r"ed\b", re.IGNORECASE),
    re.compile(r"\b" + "attest" + r"ation\b", re.IGNORECASE),
    re.compile("who" + "-held", re.IGNORECASE),
    re.compile("proof" + "-of-human", re.IGNORECASE),
    re.compile(r"\bis\s+" + "Con" + r"\b"),
    re.compile(r"\b" + "prove" + r"nance\b", re.IGNORECASE),
    re.compile(r"\b" + "so" + r"ny\b", re.IGNORECASE),
    re.compile(r"\b" + "e" + r"a\b", re.IGNORECASE),
    re.compile(r"\b" + "acti" + r"vision\b", re.IGNORECASE),
    re.compile(r"\b" + "nov" + r"el\b", re.IGNORECASE),
    re.compile(r"\b" + "fir" + r"st\b", re.IGNORECASE),
)


def _make_v06_log(output_digest_hop2: str | None = None) -> bytes:
    key_id = "ed25519:" + "1" * 64
    digest_hop2 = output_digest_hop2 or ("a" * 64)
    commit_head = "c" * 40
    trust_root = {
        "schema_version": "qorhub.log.v0.6",
        "seq": 0,
        "ts_ms": 1795950000000,
        "entry_type": "trust_root",
        "task_id": "TASK-U8",
        "role": "BROKER",
        "key_id": key_id,
        "idempotency_key": "0" * 64,
        "lease_id": None,
        "prev_hash": "0" * 64,
        "body": {
            "rules_version": "roles.v0.4",
            "roles": [{"role": "BROKER", "class": "BROKER", "key_id": key_id, "vendor": "HUB"}],
            "owner_rp_id": "desk.example",
            "owner_origin": "https://desk.example",
            "owner_credentials": [],
        },
        "sig": "2" * 128,
    }
    h0 = sha256_hex(jcs_bytes(trust_root))

    pin_fields = {
        "schema": "qorhub.contract_pin.v0",
        "trust_root_sha256": h0,
        "commit_head": commit_head,
        "nonce": "3" * 32,
        "valid_until_ms": 1795959990000,
        "contracts": [
            {
                "package": "agent-hub-tools",
                "contract_sha256": "4" * 64,
                "tree_sha": "5" * 40,
                "vectors_digest": PINNED_VECTORS_DIGEST,
                "roles": [{"role": "RUNNER", "class": "RUNNER", "key_id": key_id}],
            }
        ],
    }
    contract_pin = {
        "schema_version": "qorhub.log.v0.6",
        "seq": 1,
        "ts_ms": 1795950001000,
        "entry_type": "contract_pin",
        "task_id": "TASK-U8",
        "role": "BROKER",
        "key_id": key_id,
        "idempotency_key": "6" * 64,
        "lease_id": None,
        "prev_hash": h0,
        "body": {
            "fields": pin_fields,
            "fields_digest": sha256_hex(jcs_bytes(pin_fields)),
            "webauthn": {
                "credential_id": "RVhBTVBMRQ",
                "alg": -8,
                "authenticator_data": "AAAA",
                "client_data_json": "BBBB",
                "signature": "CCCC",
            },
        },
        "sig": "7" * 128,
    }
    h1 = sha256_hex(jcs_bytes(contract_pin))

    hop1 = {
        "schema_version": "qorhub.log.v0.6",
        "seq": 2,
        "ts_ms": 1795950002000,
        "entry_type": "hop",
        "task_id": "TASK-U8",
        "role": "RUNNER",
        "key_id": key_id,
        "idempotency_key": "8" * 64,
        "lease_id": None,
        "prev_hash": h1,
        "body": {
            "schema": "qorhub.hop.v0",
            "package": "agent-hub-runner",
            "contract_sha256": "9" * 64,
            "input_head": f"1:{h1}",
            "commit_head": commit_head,
            "consumed_schema": "qorhub.log.v0.6",
            "emitted_schema": "qorhub.runner.scan.v0",
            "byte_rule": "jcs-strict-v1",
            "key_id_format": "ed25519:<64-hex>",
            "output_digest": digest_hop2,
            "exit_code": 0,
            "verdict": "ACCEPT",
            "vectors_digest": PINNED_VECTORS_DIGEST,
        },
        "sig": "a" * 128,
    }
    h2 = sha256_hex(jcs_bytes(hop1))

    hop2 = {
        "schema_version": "qorhub.log.v0.6",
        "seq": 3,
        "ts_ms": 1795950003000,
        "entry_type": "hop",
        "task_id": "TASK-U8",
        "role": "RUNNER",
        "key_id": key_id,
        "idempotency_key": "b" * 64,
        "lease_id": None,
        "prev_hash": h2,
        "body": {
            "schema": "qorhub.hop.v0",
            "package": "agent-hub-tools",
            "contract_sha256": "4" * 64,
            "input_head": digest_hop2,
            "commit_head": commit_head,
            "consumed_schema": "qorhub.log.v0.6",
            "emitted_schema": "qorhub.tools.log_fingerprint.v0",
            "byte_rule": "jcs-strict-v1",
            "key_id_format": "ed25519:<64-hex>",
            "output_digest": "d" * 64,
            "exit_code": 0,
            "verdict": "ACCEPT",
            "vectors_digest": PINNED_VECTORS_DIGEST,
        },
        "sig": "c" * 128,
    }

    return b"\n".join(jcs_bytes(e) for e in (trust_root, contract_pin, hop1, hop2)) + b"\n"


class FingerprintTests(unittest.TestCase):
    def test_deterministic_and_sorted_posix_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "b.txt").write_bytes(b"bravo\n")
            (root / "sub").mkdir()
            (root / "sub" / "a.txt").write_bytes(b"alpha\n")
            (root / "__pycache__").mkdir()
            (root / "__pycache__" / "ignored.pyc").write_bytes(b"\x00\x01")

            run_one = fingerprint_tree(root)
            run_two = fingerprint_tree(root)
            self.assertEqual(run_one, run_two)
            self.assertEqual(run_one["algorithm"], "sha256")
            self.assertEqual(run_one["byte_rule"], "jcs-strict-v1")
            self.assertEqual(run_one["file_count"], 2)
            self.assertEqual(list(run_one["files"].keys()), ["b.txt", "sub/a.txt"])
            self.assertEqual(run_one["files"]["b.txt"]["size"], 6)
            self.assertEqual(run_one["files"]["sub/a.txt"]["size"], 6)

            canonical = fingerprint_tree_json(root)
            self.assertEqual(json.loads(canonical), run_one)

    def test_exclude_and_content_sensitivity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "keep.txt").write_bytes(b"v1")
            (root / "skip.log").write_bytes(b"noise")

            fp_v1 = fingerprint_tree(root, exclude=("*.log",))
            self.assertEqual(list(fp_v1["files"].keys()), ["keep.txt"])

            (root / "keep.txt").write_bytes(b"v2")
            fp_v2 = fingerprint_tree(root, exclude=("*.log",))
            self.assertNotEqual(fp_v1["tree_sha256"], fp_v2["tree_sha256"])

    def test_empty_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fp = fingerprint_tree(tmp)
            self.assertEqual(fp["file_count"], 0)
            self.assertEqual(fp["files"], {})
            self.assertEqual(len(fp["tree_sha256"]), 64)

    def test_jcs_utf16be_key_sorting_and_raw_utf8_bytes(self) -> None:
        from qorhub_contract.strict_jcs import jcs_bytes as contract_jcs_bytes

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # U+10000 (surrogate pair D800 DC00 in UTF-16-BE) sorts BEFORE U+FFFF in RFC 8785!
            (root / "\uffff.txt").write_bytes(b"bmp\n")
            (root / "\U00010000.txt").write_bytes(b"astral\n")
            (root / "caf\u00e9.txt").write_bytes(b"utf8\n")

            fp_one = fingerprint_tree(root)
            fp_two = fingerprint_tree(root)
            self.assertEqual(fp_one, fp_two)
            self.assertEqual(
                list(fp_one["files"].keys()),
                ["caf\u00e9.txt", "\U00010000.txt", "\uffff.txt"],
            )
            self.assertEqual(
                fp_one["tree_sha256"],
                sha256_hex(contract_jcs_bytes(fp_one["files"])),
            )
            raw_json_one = fingerprint_tree_json(root)
            raw_json_two = fingerprint_tree_json(root)
            self.assertEqual(raw_json_one, raw_json_two)
            self.assertEqual(raw_json_one.encode("utf-8"), contract_jcs_bytes(fp_one))
            self.assertNotIn("\\u", raw_json_one)


class LogFingerprintTests(unittest.TestCase):
    def test_log_fingerprint_v06_deterministic_and_output_sensitive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_a = Path(tmp) / "run_a.jsonl"
            log_b = Path(tmp) / "run_b.jsonl"
            log_a.write_bytes(_make_v06_log("a" * 64))
            log_b.write_bytes(_make_v06_log("e" * 64))

            res_a1 = fingerprint_log(log_a)
            res_a2 = fingerprint_log(log_a)
            self.assertEqual(res_a1, res_a2)
            self.assertEqual(fingerprint_log_json(log_a), fingerprint_log_json(log_a))

            self.assertEqual(res_a1["schema"], "qorhub.tools.log_fingerprint.v0")
            self.assertEqual(res_a1["byte_rule"], "jcs-strict-v1")
            self.assertEqual(res_a1["schema_version"], "qorhub.log.v0.6")
            self.assertEqual(res_a1["entry_count"], 4)
            self.assertEqual(res_a1["log_head_seq"], 3)
            self.assertTrue(res_a1["log_head"].startswith("3:"))
            self.assertEqual(len(res_a1["hop_outputs"]), 2)
            self.assertEqual(res_a1["hop_outputs"][0]["package"], "agent-hub-runner")
            self.assertEqual(res_a1["hop_outputs"][0]["output_digest"], "a" * 64)
            self.assertEqual(res_a1["hop_outputs"][1]["package"], "agent-hub-tools")
            self.assertEqual(res_a1["hop_outputs"][1]["output_digest"], "d" * 64)

            res_b = fingerprint_log(log_b)
            self.assertNotEqual(res_a1["log_fingerprint_sha256"], res_b["log_fingerprint_sha256"])
            self.assertNotEqual(res_a1["log_head"], res_b["log_head"])

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = main(["fingerprint", "--log", str(log_a)])
            self.assertEqual(rc, EXIT_ACCEPT)
            cli_payload = json.loads(buf.getvalue())
            self.assertEqual(cli_payload, res_a1)

            buf2 = io.StringIO()
            with mock.patch("sys.stdout", buf2):
                rc2 = main(["log-fingerprint", str(log_a)])
            self.assertEqual(rc2, EXIT_ACCEPT)
            self.assertEqual(buf.getvalue(), buf2.getvalue())

    def test_log_fingerprint_v05_with_cited_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "v05.jsonl"
            e0 = {
                "schema_version": "qorhub.log.v0.5",
                "seq": 0,
                "ts_ms": 1795950000000,
                "entry_type": "trust_root",
                "task_id": "T-1",
                "role": "BROKER",
                "key_id": "ed25519:" + "1" * 64,
                "idempotency_key": "0" * 64,
                "lease_id": None,
                "prev_hash": "0" * 64,
                "body": {"rules_version": "roles.v0.4", "roles": []},
                "sig": "2" * 128,
            }
            h0 = sha256_hex(jcs_bytes(e0))
            e1 = {
                "schema_version": "qorhub.log.v0.5",
                "seq": 1,
                "ts_ms": 1795950001000,
                "entry_type": "submit_result",
                "task_id": "T-1",
                "role": "BUILDER",
                "key_id": "ed25519:" + "1" * 64,
                "idempotency_key": "3" * 64,
                "lease_id": None,
                "prev_hash": h0,
                "body": {"output_sha256": "f" * 64},
                "sig": "4" * 128,
            }
            log_path.write_bytes(jcs_bytes(e0) + b"\n" + jcs_bytes(e1) + b"\n")
            fp = fingerprint_log(log_path)
            self.assertEqual(fp["schema_version"], "qorhub.log.v0.5")
            self.assertEqual(fp["hop_outputs"], [])
            self.assertEqual(len(fp["cited_outputs"]), 1)
            self.assertEqual(fp["cited_outputs"][0]["sha256"], "f" * 64)

    def test_log_fingerprint_refuses_bad_logs_and_errors_on_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            valid_bytes = _make_v06_log()

            cr_log = root / "cr.jsonl"
            cr_log.write_bytes(valid_bytes.replace(b"\n", b"\r\n"))

            non_canon = root / "non_canon.jsonl"
            line_zero, rest = valid_bytes.split(b"\n", 1)
            non_canon.write_bytes(line_zero.replace(b":", b": ") + b"\n" + rest)

            empty_log = root / "empty.jsonl"
            empty_log.write_bytes(b"")

            for bad_path in (cr_log, non_canon, empty_log):
                err_buf = io.StringIO()
                with mock.patch("sys.stderr", err_buf):
                    rc = main(["fingerprint", "--log", str(bad_path)])
                self.assertEqual(rc, EXIT_REFUSE)
                self.assertEqual(verdict_for_exit_code(rc), "REFUSE")
                err_obj = json.loads(err_buf.getvalue())
                self.assertFalse(err_obj["ok"])
                self.assertEqual(err_obj["verdict"], "REFUSE")

            missing_buf = io.StringIO()
            with mock.patch("sys.stderr", missing_buf):
                rc_missing = main(["fingerprint", "--log", str(root / "does_not_exist.jsonl")])
            self.assertEqual(rc_missing, EXIT_ERROR)
            self.assertEqual(verdict_for_exit_code(rc_missing), "ERROR")

            both_buf = io.StringIO()
            with mock.patch("sys.stderr", both_buf):
                rc_both = main(["fingerprint", str(root), "--log", str(cr_log)])
            self.assertEqual(rc_both, EXIT_ERROR)


class StubLintTests(unittest.TestCase):
    def test_detects_all_stub_forms_and_ignores_real_code(self) -> None:
        sample = '''
def stub_pass():
    pass

def stub_ellipsis():
    ...

def stub_raise_cls():
    raise NotImplementedError

def stub_raise_call():
    """With docstring."""
    raise NotImplementedError("todo")

def stub_docstring_only():
    """Only a docstring."""

async def stub_async_pass():
    pass

class Demo:
    def method_stub(self):
        ...

    def real_method(self, x):
        return x + 1

def real_function():
    """Real implementation."""
    value = 42
    return value
'''
        with tempfile.TemporaryDirectory() as tmp:
            py_file = Path(tmp) / "sample.py"
            py_file.write_text(sample, encoding="utf-8")

            findings = lint_file(py_file)
            by_name = {f.qualname: f.reason for f in findings}
            self.assertEqual(
                by_name,
                {
                    "stub_pass": "pass",
                    "stub_ellipsis": "ellipsis",
                    "stub_raise_cls": "raise-not-implemented",
                    "stub_raise_call": "raise-not-implemented",
                    "stub_docstring_only": "docstring-only",
                    "stub_async_pass": "pass",
                    "Demo.method_stub": "ellipsis",
                },
            )

    def test_lint_stubs_walks_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
            sub = root / "pkg"
            sub.mkdir()
            (sub / "todo.py").write_text("def wip():\n    pass\n", encoding="utf-8")

            findings = lint_stubs([root])
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].qualname, "wip")
            self.assertEqual(findings[0].reason, "pass")

    def test_stub_lint_on_agent_hub_tools_returns_zero_stubs(self) -> None:
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = main(["stub-lint", str(_PKG_ROOT), "--json"])
        self.assertEqual(rc, EXIT_ACCEPT)
        self.assertEqual(verdict_for_exit_code(rc), "ACCEPT")
        self.assertEqual(json.loads(buf.getvalue()), [])


class VirtualClockTests(unittest.TestCase):
    def test_default_start_and_advance(self) -> None:
        clock = VirtualClock()
        self.assertEqual(clock.now_utc(), datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc))
        self.assertEqual(clock.now_iso(), "2026-01-01T00:00:00Z")

        clock.advance(90)
        self.assertEqual(clock.now_iso(), "2026-01-01T00:01:30Z")
        clock.advance(0.5)
        self.assertEqual(clock.now_iso(), "2026-01-01T00:01:30.500000Z")

    def test_custom_start_formats_and_negative_advance_rejected(self) -> None:
        from_iso = VirtualClock("2026-06-15T12:00:00Z")
        self.assertEqual(from_iso.now_iso(), "2026-06-15T12:00:00Z")

        tz_plus_2 = timezone(timedelta(hours=2))
        from_dt = VirtualClock(datetime(2026, 6, 15, 14, 0, 0, tzinfo=tz_plus_2))
        self.assertEqual(from_dt.now_utc(), from_iso.now_utc())

        from_ts = VirtualClock(from_iso.timestamp())
        self.assertEqual(from_ts.now_utc(), from_iso.now_utc())

        with self.assertRaises(ValueError):
            from_iso.advance(-1)

        from_iso.set_utc("2026-07-01T00:00:00Z")
        self.assertEqual(from_iso.now_iso(), "2026-07-01T00:00:00Z")


class CliSmokeTests(unittest.TestCase):
    def test_cli_fingerprint_and_stub_lint_in_process(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.py").write_text("def ok():\n    return True\n", encoding="utf-8")

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = main(["fingerprint", str(root)])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["file_count"], 1)

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = main(["stub-lint", str(root), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue()), [])

            (root / "stub.py").write_text("def todo():\n    pass\n", encoding="utf-8")
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = main(["stub-lint", str(root), "--json"])
            self.assertEqual(rc, 1)
            findings = json.loads(buf.getvalue())
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["qualname"], "todo")

    def test_cli_subprocess_smoke(self) -> None:
        env = dict(os.environ)
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{_PKG_ROOT}{os.pathsep}{existing}" if existing else str(_PKG_ROOT)

        proc = subprocess.run(
            [sys.executable, "-m", "qorhub_tools", "fingerprint", str(_PKG_ROOT / "qorhub_tools")],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertGreaterEqual(payload["file_count"], 5)


class ContractAndVectorsTests(unittest.TestCase):
    def test_verdict_map_alignment(self) -> None:
        self.assertEqual(VERDICT_MAP, {"0": "ACCEPT", "1": "REFUSE", "2": "ERROR"})
        self.assertEqual(verdict_for_exit_code(0), "ACCEPT")
        self.assertEqual(verdict_for_exit_code(1), "REFUSE")
        self.assertEqual(verdict_for_exit_code(2), "ERROR")
        self.assertEqual(exit_code_for_verdict("ACCEPT"), 0)
        self.assertEqual(exit_code_for_verdict("REFUSE"), 1)
        self.assertEqual(exit_code_for_verdict("ERROR"), 2)
        with self.assertRaises(ToolsError):
            verdict_for_exit_code(99)
        with self.assertRaises(ToolsError):
            verdict_for_exit_code(True)  # type: ignore[arg-type]

    def test_conformance_vectors_match_u0_pin(self) -> None:
        vectors_path = _CONTRACT_PKG_ROOT / "vectors" / "conformance.v0.json"
        pin_path = _CONTRACT_PKG_ROOT / "vectors" / "conformance.v0.sha256"
        self.assertTrue(vectors_path.is_file())
        self.assertTrue(pin_path.is_file())

        r1 = run_conformance_vectors(vectors_path, pin_path)
        r2 = run_conformance_vectors(vectors_path, pin_path)
        self.assertEqual(r1["vectors_digest"], r2["vectors_digest"])
        self.assertEqual(r1["vectors_digest"], PINNED_VECTORS_DIGEST)
        self.assertEqual(r1["passed"], 34)
        self.assertEqual(r1["total"], 34)
        self.assertTrue(r1["pin_match"])

        from qorhub_contract.vectors import run_vectors as u0_run_vectors

        u0_res = u0_run_vectors(vectors_path, pin_path=pin_path)
        self.assertEqual(r1["result_bytes"], u0_res["result_bytes"])
        self.assertEqual(r1["vectors_digest"], u0_res["vectors_digest"])

        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = main(["run-vectors", "--vectors", str(vectors_path), "--pin", str(pin_path), "--digest-only"])
        self.assertEqual(rc, EXIT_ACCEPT)
        self.assertEqual(buf.getvalue().strip(), PINNED_VECTORS_DIGEST)

    def test_contract_json_matches_live_tree_and_vectors(self) -> None:
        from qorhub_contract.schema import load_and_validate_contract

        contract_path = _PKG_ROOT / "contract.json"
        self.assertTrue(contract_path.is_file())
        contract = load_and_validate_contract(
            contract_path,
            canonical_only=True,
            verify_tree_sha=True,
            expected_vectors_digest=PINNED_VECTORS_DIGEST,
        )
        self.assertEqual(contract["package"], "agent-hub-tools")
        self.assertEqual(contract["verdict_map"], VERDICT_MAP)
        self.assertEqual(contract["byte_rule"], "jcs-strict-v1")

    def test_stdlib_only_imports(self) -> None:
        stdlib = sys.stdlib_module_names
        for py_file in (_PKG_ROOT / "qorhub_tools").rglob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, stdlib, f"non-stdlib import {top!r} in {py_file}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        top = node.module.split(".")[0]
                        self.assertIn(top, stdlib, f"non-stdlib import {top!r} in {py_file}")

    def test_lf_only_and_hygiene_across_package(self) -> None:
        for path in sorted(_PKG_ROOT.rglob("*")):
            if path.is_dir():
                continue
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            raw = path.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR byte found in {path.relative_to(_PKG_ROOT)}")
            text = raw.decode("utf-8")
            rel = path.relative_to(_PKG_ROOT).as_posix()
            for pat in _BANNED_PATTERNS:
                m = pat.search(text)
                self.assertIsNone(
                    m,
                    f"banned pattern {pat.pattern!r} matched {m.group(0)!r} in {rel}" if m else "",
                )
            self.assertNotIn("C:\\" + "Users\\", text, f"personal path in {rel}")
            self.assertNotIn("/Us" + "ers/", text, f"personal path in {rel}")


if __name__ == "__main__":
    unittest.main()
