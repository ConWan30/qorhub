"""Unit tests for qorhub_harness gates, signed step ledger, hop emission, and offline CLI."""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
CONTRACT_ROOT = PACKAGE_ROOT.parent / "agent-hub-contract"
for _p in (str(PACKAGE_ROOT), str(CONTRACT_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from qorhub_contract.constants import (  # noqa: E402
    INTERFACE_ROLE_KEY_MISMATCH,
    KEY_ID_RE,
    LOG_SCHEMA_V06,
    NON_PASS_VERDICTS,
    ContractError,
)
from qorhub_contract.schema import validate_hop_body, validate_hop_entry  # noqa: E402
from qorhub_contract.strict_jcs import jcs_bytes, parse_canonical_jcs_bytes  # noqa: E402

from qorhub_harness import (  # noqa: E402
    BYTE_RULE_ID,
    GENESIS_PREV_HASH,
    HOP_ALLOWED_ROLE_CLASSES,
    KEY_ID_FORMAT,
    PASS_VERDICT,
    PINNED_VECTORS_DIGEST,
    RISKY_CATEGORIES,
    SAFE_CATEGORY,
    SCHEMA_VERSION,
    UNKNOWN_CATEGORY,
    ActionRequest,
    ConWordApproval,
    StepLedger,
    build_hop_body,
    build_hop_entry,
    canonical_json,
    emit_hop_record,
    evaluate_gate,
    generate_keypair,
    is_pass_verdict,
    load_harness_contract,
    private_key_to_b64,
    public_key_from_key_id,
    public_key_to_b64,
    public_key_to_key_id,
    verify_harness_vectors,
    verify_log,
)

# PLAN.md Rule 8 banned terms (assembled from parts so this test file stays clean)
_BANNED_PATTERNS = (
    re.compile(r"\b" + "prove" + r"n\b", re.IGNORECASE),
    re.compile(r"\b" + "prove" + r"s\b", re.IGNORECASE),
    re.compile("anti" + "-cheat", re.IGNORECASE),
    re.compile("verified" + r"\s+" + "skill", re.IGNORECASE),
    re.compile(r"\b" + "attest" + r"ed\b", re.IGNORECASE),
    re.compile(r"\b" + "attest" + r"ation\b", re.IGNORECASE),
    re.compile(r"\b" + "nov" + r"el\b", re.IGNORECASE),
    re.compile(r"\b" + "fir" + r"st\b", re.IGNORECASE),
    re.compile(r"\b" + "so" + r"ny\b", re.IGNORECASE),
    re.compile(r"\b" + "e" + r"a\b", re.IGNORECASE),
    re.compile(r"\b" + "acti" + r"vision\b", re.IGNORECASE),
    re.compile(r"C:[\\/]" + "Users" + r"[\\/]" + "Contr", re.IGNORECASE),
)

_ALLOWED_IMPORTS = frozenset(sys.stdlib_module_names) | frozenset(
    {"cryptography", "qorhub_contract", "qorhub_harness"}
)


class TestGates(unittest.TestCase):
    def test_safe_actions_allowed(self) -> None:
        safe_cases = [
            ActionRequest(kind="think", target="plan next refactor"),
            ActionRequest(kind="file_read", target="ideas/hub-harness/README.md"),
            ActionRequest(kind="command", target="python -m unittest discover -v"),
            ActionRequest(kind="tool_call", target="search_code", metadata={"query": "StepLedger"}),
        ]
        for action in safe_cases:
            decision = evaluate_gate(action)
            self.assertTrue(decision.allowed, f"Expected ALLOW for {action}")
            self.assertEqual(decision.verdict, "ALLOW")
            self.assertEqual(decision.category, SAFE_CATEGORY)

    def test_all_risky_categories_hard_stop_without_approval(self) -> None:
        risky_cases = [
            ("READ_SECRET", ActionRequest(kind="file_read", target=".env.local")),
            ("READ_SECRET", ActionRequest(kind="command", target="cat config/LITELLM_MASTER_KEY")),
            ("SPEND", ActionRequest(kind="tool_call", target="stripe_checkout")),
            ("PUSH_OR_MERGE", ActionRequest(kind="command", target="git push origin main")),
            ("PUSH_OR_MERGE", ActionRequest(kind="command", target="gh pr merge 42")),
            ("POST_EXTERNAL", ActionRequest(kind="tool_call", target="post_tweet")),
            ("EXPORT_FOOTAGE", ActionRequest(kind="command", target="upload match_clip.mp4")),
        ]
        seen = set()
        for expected_cat, action in risky_cases:
            decision = evaluate_gate(action)
            seen.add(expected_cat)
            self.assertFalse(decision.allowed)
            self.assertEqual(decision.verdict, "HARD_STOP")
            self.assertEqual(decision.category, expected_cat)
        self.assertEqual(seen, set(RISKY_CATEGORIES))

    def test_unknown_action_kind_fails_closed(self) -> None:
        action = ActionRequest(kind="raw_shell_bypass", target="echo hi")
        decision = evaluate_gate(action)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.verdict, "HARD_STOP")
        self.assertEqual(decision.category, UNKNOWN_CATEGORY)

    def test_version_bound_con_word_allows_matching_action(self) -> None:
        action = ActionRequest(kind="command", target="git push origin ag/test", action_version="v1-abc")
        approval = ConWordApproval(
            con_word="approved-by-con",
            action_version="v1-abc",
            category="PUSH_OR_MERGE",
        )
        decision = evaluate_gate(action, approval=approval)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.verdict, "ALLOW")
        self.assertEqual(decision.category, "PUSH_OR_MERGE")
        self.assertEqual(decision.action_version, "v1-abc")

    def test_mismatched_version_blocks_even_with_con_word(self) -> None:
        action = ActionRequest(kind="command", target="git push origin ag/test", action_version="v2-xyz")
        approval = ConWordApproval(
            con_word="approved-by-con",
            action_version="v1-abc",
            category="PUSH_OR_MERGE",
        )
        decision = evaluate_gate(action, approval=approval)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.verdict, "HARD_STOP")
        self.assertIn("action_version mismatch", decision.reason)

    def test_mismatched_category_and_empty_con_word_block(self) -> None:
        action = ActionRequest(kind="file_read", target="secrets/api_key.pem", action_version="v1")
        wrong_cat = ConWordApproval(con_word="yes", action_version="v1", category="SPEND")
        self.assertEqual(evaluate_gate(action, approval=wrong_cat).verdict, "HARD_STOP")

        empty_word = ConWordApproval(con_word="   ", action_version="v1", category="READ_SECRET")
        self.assertEqual(evaluate_gate(action, approval=empty_word).verdict, "HARD_STOP")


class TestLedger(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.log_path = Path(self.tmpdir.name) / "steps.jsonl"
        self.priv, self.pub = generate_keypair()

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _write_legacy_b64_ledger(self, path: Path, entries_spec: list[tuple[str, dict]]) -> None:
        lines: list[str] = []
        prev_hash = GENESIS_PREV_HASH
        for seq, (step_type, payload) in enumerate(entries_spec):
            body = {
                "schema": SCHEMA_VERSION,
                "session_id": "legacy-sess",
                "seq": seq,
                "ts": f"2026-12-04T00:00:0{seq}Z",
                "step_type": step_type,
                "payload": payload,
                "gate": {"verdict": "ALLOW"},
                "prev_hash": prev_hash,
            }
            canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            entry_hash = hashlib.sha256(canon.encode("utf-8")).hexdigest()
            sig = base64.b64encode(self.priv.sign(canon.encode("utf-8"))).decode("ascii")
            entry = dict(body)
            entry["entry_hash"] = entry_hash
            entry["sig"] = sig
            lines.append(json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
            prev_hash = entry_hash
        path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))

    def test_append_all_step_types_and_verify(self) -> None:
        ledger = StepLedger(self.log_path, self.priv, session_id="sess-1")
        e0 = ledger.append("think", {"note": "start"}, gate_decision={"verdict": "ALLOW"})
        e1 = ledger.append("file_read", {"path": "README.md"}, gate_decision={"verdict": "ALLOW"})
        e2 = ledger.append("command", {"cmd": "python -m unittest"}, gate_decision={"verdict": "ALLOW"})
        e3 = ledger.append("tool_call", {"tool": "search_code"}, gate_decision={"verdict": "ALLOW"})

        self.assertEqual(e0["schema"], SCHEMA_VERSION)
        self.assertEqual(e0["byte_rule"], BYTE_RULE_ID)
        self.assertRegex(e0["key_id"], KEY_ID_RE)
        self.assertEqual(e0["key_id"], public_key_to_key_id(self.pub))
        self.assertEqual(e0["prev_hash"], GENESIS_PREV_HASH)
        self.assertEqual(e1["prev_hash"], e0["entry_hash"])
        self.assertEqual(e2["prev_hash"], e1["entry_hash"])
        self.assertEqual(e3["prev_hash"], e2["entry_hash"])

        ok, msg = verify_log(self.log_path, self.pub)
        self.assertTrue(ok, msg)
        self.assertIn("4 entries", msg)

    def test_new_jcs_ledger_key_id_and_utf16_order(self) -> None:
        ledger = StepLedger(self.log_path, self.priv, session_id="sess-jcs")
        # U+10000 (surrogate 0xD800) sorts BEFORE U+E000 under RFC 8785 UTF-16-BE,
        # unlike Python codepoint sorting in json.dumps(sort_keys=True).
        ledger.append("think", {"\uE000": 1, "\U00010000": 2}, timestamp="2026-12-10T00:00:00Z")

        raw = self.log_path.read_bytes()
        self.assertNotIn(b"\r", raw)
        line = raw.splitlines()[0]
        parsed = parse_canonical_jcs_bytes(line)
        self.assertEqual(parsed["key_id"], public_key_to_key_id(self.pub))
        self.assertLess(
            line.index('"\U00010000"'.encode("utf-8")),
            line.index('"\uE000"'.encode("utf-8")),
        )

        # Verify using ed25519:<64-hex> key_id string, Ed25519PublicKey, and legacy b64 string
        key_id = public_key_to_key_id(self.pub)
        self.assertTrue(verify_log(self.log_path, key_id)[0])
        self.assertTrue(verify_log(self.log_path, self.pub)[0])
        self.assertTrue(verify_log(self.log_path, public_key_to_b64(self.pub))[0])

    def test_legacy_raw_base64_ledger_still_verifies(self) -> None:
        legacy_path = Path(self.tmpdir.name) / "legacy.jsonl"
        self._write_legacy_b64_ledger(
            legacy_path,
            [
                ("think", {"note": "old-format", "score": 1.5}),
                ("file_read", {"path": "README.md"}),
            ],
        )
        ok_pub, msg_pub = verify_log(legacy_path, self.pub)
        self.assertTrue(ok_pub, msg_pub)
        self.assertIn("legacy raw-base64", msg_pub)

        ok_b64, _ = verify_log(legacy_path, public_key_to_b64(self.pub))
        self.assertTrue(ok_b64)
        ok_kid, _ = verify_log(legacy_path, public_key_to_key_id(self.pub))
        self.assertTrue(ok_kid)

        # Tampering legacy entry still fails closed
        lines = legacy_path.read_text(encoding="utf-8").splitlines()
        tampered = json.loads(lines[1])
        tampered["payload"]["path"] = "EVIL.md"
        lines[1] = json.dumps(tampered, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        legacy_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        ok_bad, msg_bad = verify_log(legacy_path, public_key_to_b64(self.pub))
        self.assertFalse(ok_bad)
        self.assertIn("entry_hash mismatch", msg_bad)

    def test_jcs_ledger_rejects_non_canonical_cr_float_and_key_id_mismatch(self) -> None:
        ledger = StepLedger(self.log_path, self.priv, session_id="sess-strict")
        ledger.append("think", {"note": "clean"})
        raw_line = self.log_path.read_bytes().strip()

        # Non-canonical spacing
        spaced_path = Path(self.tmpdir.name) / "spaced.jsonl"
        spaced_path.write_bytes(raw_line.replace(b'"seq":0', b'"seq": 0') + b"\n")
        ok_sp, msg_sp = verify_log(spaced_path, public_key_to_key_id(self.pub))
        self.assertFalse(ok_sp)
        self.assertIn("NON_CANONICAL_BYTES", msg_sp)

        # CR byte
        cr_path = Path(self.tmpdir.name) / "cr.jsonl"
        cr_path.write_bytes(raw_line + b"\r\n")
        ok_cr, msg_cr = verify_log(cr_path, public_key_to_key_id(self.pub))
        self.assertFalse(ok_cr)
        self.assertIn("CR byte", msg_cr)

        # Float forbidden on append
        with self.assertRaises(ContractError) as ctx:
            ledger.append("think", {"bad_float": 1.25})
        self.assertEqual(ctx.exception.code, "FLOAT_FORBIDDEN")

        # Key ID mismatch
        _, other_pub = generate_keypair()
        ok_kid, msg_kid = verify_log(self.log_path, public_key_to_key_id(other_pub))
        self.assertFalse(ok_kid)
        self.assertIn("key_id mismatch", msg_kid)

    def test_tamper_payload_fails_verify(self) -> None:
        ledger = StepLedger(self.log_path, self.priv, session_id="sess-2")
        ledger.append("think", {"note": "clean"})
        ledger.append("command", {"cmd": "ls"})

        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        tampered = json.loads(lines[1])
        tampered["payload"]["cmd"] = "rm -rf /"
        lines[1] = canonical_json(tampered)
        self.log_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

        ok, msg = verify_log(self.log_path, self.pub)
        self.assertFalse(ok)
        self.assertIn("entry_hash mismatch", msg)

    def test_tamper_prev_hash_or_delete_entry_fails(self) -> None:
        ledger = StepLedger(self.log_path, self.priv, session_id="sess-3")
        ledger.append("think", {"note": "0"})
        ledger.append("think", {"note": "1"})
        ledger.append("think", {"note": "2"})

        # Drop middle entry -> seq / prev_hash mismatch
        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        self.log_path.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8", newline="\n")

        ok, _ = verify_log(self.log_path, self.pub)
        self.assertFalse(ok)

    def test_wrong_pubkey_and_empty_log_fail_closed(self) -> None:
        ledger = StepLedger(self.log_path, self.priv, session_id="sess-4")
        ledger.append("think", {"note": "ok"})

        _, other_pub = generate_keypair()
        ok, msg = verify_log(self.log_path, other_pub)
        self.assertFalse(ok)
        self.assertIn("key_id mismatch", msg)

        empty_path = Path(self.tmpdir.name) / "empty.jsonl"
        empty_path.write_text("", encoding="utf-8")
        ok_empty, _ = verify_log(empty_path, self.pub)
        self.assertFalse(ok_empty)


class TestContractHopAndVectors(unittest.TestCase):
    def test_vectors_digest_matches_u0_pin(self) -> None:
        r1 = verify_harness_vectors()
        r2 = verify_harness_vectors()
        self.assertEqual(r1["vectors_digest"], PINNED_VECTORS_DIGEST)
        self.assertEqual(r2["vectors_digest"], PINNED_VECTORS_DIGEST)
        self.assertTrue(r1["pin_match"])
        self.assertEqual(r1["passed"], r1["total"])

    def test_hop_body_and_entry_emission_and_verdict_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ledger_path = tmp_dir / "steps.jsonl"
            priv, pub = generate_keypair()
            ledger = StepLedger(ledger_path, priv, session_id="hop-sess")
            ledger.append("think", {"step": 1}, timestamp="2026-12-10T00:00:00Z")

            body = build_hop_body(
                input_head="1:" + "a" * 64,
                commit_head="b" * 40,
                output_bytes=ledger_path.read_bytes(),
                exit_code=0,
            )
            validate_hop_body(body)
            self.assertEqual(body["package"], "hub-harness")
            self.assertEqual(body["byte_rule"], BYTE_RULE_ID)
            self.assertEqual(body["key_id_format"], KEY_ID_FORMAT)
            self.assertEqual(body["verdict"], PASS_VERDICT)
            self.assertEqual(body["vectors_digest"], PINNED_VECTORS_DIGEST)
            self.assertTrue(is_pass_verdict(body["verdict"]))

            # Non-zero exit codes map to non-PASS verdicts
            body_rej = build_hop_body(
                input_head="1:" + "a" * 64,
                commit_head="b" * 40,
                output_bytes=ledger_path.read_bytes(),
                exit_code=1,
            )
            self.assertEqual(body_rej["verdict"], "REJECT")
            self.assertFalse(is_pass_verdict(body_rej["verdict"]))

            body_ref = build_hop_body(
                input_head="1:" + "a" * 64,
                commit_head="b" * 40,
                output_bytes=ledger_path.read_bytes(),
                exit_code=2,
            )
            self.assertEqual(body_ref["verdict"], "REFUSE")
            self.assertFalse(is_pass_verdict(body_ref["verdict"]))
            for non_pass in NON_PASS_VERDICTS:
                self.assertFalse(is_pass_verdict(non_pass))

            # Signed v0.6 hop entry
            entry = build_hop_entry(
                private_key=priv,
                seq=2,
                ts_ms=1795950002000,
                task_id="T-0163",
                role="RUNNER",
                prev_hash="c" * 64,
                body=body,
            )
            validate_hop_entry(entry)
            self.assertEqual(entry["key_id"], public_key_to_key_id(pub))

            # Verify v0.6 signature domain: "qorhub.log.v0.6" || 0x00 || jcs_bytes(without_sig)
            unsigned = {k: v for k, v in entry.items() if k != "sig"}
            signing_input = LOG_SCHEMA_V06.encode("ascii") + b"\x00" + jcs_bytes(unsigned)
            public_key_from_key_id(entry["key_id"]).verify(
                bytes.fromhex(entry["sig"]), signing_input
            )

            # Disallowed roles fail closed
            for bad_role in ("OWNER", "WORKER", "UNKNOWN"):
                with self.assertRaises(ContractError) as ctx:
                    build_hop_entry(
                        private_key=priv,
                        seq=2,
                        ts_ms=1795950002000,
                        task_id="T-0163",
                        role=bad_role,
                        prev_hash="c" * 64,
                        body=body,
                    )
                self.assertEqual(ctx.exception.code, INTERFACE_ROLE_KEY_MISMATCH)
            self.assertNotIn("OWNER", HOP_ALLOWED_ROLE_CLASSES)
            self.assertNotIn("WORKER", HOP_ALLOWED_ROLE_CLASSES)

            # Emit canonical LF-only hop record
            hop_out = tmp_dir / "hop.json"
            written = emit_hop_record(hop_out, entry)
            self.assertNotIn(b"\r", written)
            self.assertTrue(written.endswith(b"\n"))
            validate_hop_entry(parse_canonical_jcs_bytes(written[:-1]))

    def test_contract_json_lf_imports_and_wording_hygiene(self) -> None:
        contract = load_harness_contract(
            verify_tree_sha=True,
            expected_vectors_digest=PINNED_VECTORS_DIGEST,
        )
        self.assertEqual(contract["package"], "hub-harness")
        self.assertEqual(contract["byte_rule"], BYTE_RULE_ID)
        self.assertEqual(contract["key_id_format"], KEY_ID_FORMAT)
        self.assertEqual(contract["vectors_digest"], PINNED_VECTORS_DIGEST)

        for path in sorted(PACKAGE_ROOT.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            raw = path.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR found in {path}")
            if path.suffix == ".py":
                tree = ast.parse(raw.decode("utf-8"), filename=str(path))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            top = alias.name.split(".")[0]
                            self.assertIn(top, _ALLOWED_IMPORTS, f"Unexpected import {top} in {path}")
                    elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                        top = node.module.split(".")[0]
                        self.assertIn(top, _ALLOWED_IMPORTS, f"Unexpected import {top} in {path}")
            if path.name != "IDEA.md":
                text = raw.decode("utf-8")
                for pat in _BANNED_PATTERNS:
                    self.assertIsNone(pat.search(text), f"Banned pattern {pat.pattern} in {path}")


class TestCLISmoke(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        existing = env.get("PYTHONPATH", "")
        parts = [str(PACKAGE_ROOT), str(CONTRACT_ROOT)]
        if existing:
            parts.append(existing)
        env["PYTHONPATH"] = os.pathsep.join(parts)
        return subprocess.run(
            [sys.executable, "-m", "qorhub_harness", *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_cli_check_action_safe_and_blocked_and_approved(self) -> None:
        res_safe = self._run_cli("check-action", "--kind", "file_read", "--target", "README.md")
        self.assertEqual(res_safe.returncode, 0, res_safe.stderr)
        data_safe = json.loads(res_safe.stdout)
        self.assertEqual(data_safe["verdict"], "ALLOW")

        res_block = self._run_cli(
            "check-action",
            "--kind",
            "command",
            "--target",
            "git push origin main",
            "--action-version",
            "v-push-1",
        )
        self.assertEqual(res_block.returncode, 2, res_block.stderr)
        data_block = json.loads(res_block.stdout)
        self.assertEqual(data_block["verdict"], "HARD_STOP")
        self.assertEqual(data_block["category"], "PUSH_OR_MERGE")

        res_allow = self._run_cli(
            "check-action",
            "--kind",
            "command",
            "--target",
            "git push origin main",
            "--action-version",
            "v-push-1",
            "--con-word",
            "go",
            "--approval-version",
            "v-push-1",
            "--approval-category",
            "PUSH_OR_MERGE",
        )
        self.assertEqual(res_allow.returncode, 0, res_allow.stderr)
        data_allow = json.loads(res_allow.stdout)
        self.assertEqual(data_allow["verdict"], "ALLOW")

    def test_cli_verify_valid_and_tampered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "ledger.jsonl"
            priv, pub = generate_keypair()
            ledger = StepLedger(log_path, priv, session_id="cli-sess")
            ledger.append("think", {"step": 1})
            pubkey_b64 = public_key_to_b64(pub)
            pubkey_kid = public_key_to_key_id(pub)

            res_ok_b64 = self._run_cli("verify", "--log", str(log_path), "--pubkey", pubkey_b64)
            self.assertEqual(res_ok_b64.returncode, 0, res_ok_b64.stderr)
            self.assertTrue(json.loads(res_ok_b64.stdout)["ok"])

            res_ok_kid = self._run_cli("verify", "--log", str(log_path), "--pubkey", pubkey_kid)
            self.assertEqual(res_ok_kid.returncode, 0, res_ok_kid.stderr)
            self.assertTrue(json.loads(res_ok_kid.stdout)["ok"])

            # Corrupt signature
            entry = json.loads(log_path.read_text(encoding="utf-8").strip())
            entry["sig"] = "00" * 64
            log_path.write_text(canonical_json(entry) + "\n", encoding="utf-8", newline="\n")

            res_bad = self._run_cli("verify", "--log", str(log_path), "--pubkey", pubkey_kid)
            self.assertEqual(res_bad.returncode, 1, res_bad.stderr)
            self.assertFalse(json.loads(res_bad.stdout)["ok"])

    def test_cli_run_vectors_and_emit_hop(self) -> None:
        res_vec = self._run_cli("run-vectors")
        self.assertEqual(res_vec.returncode, 0, res_vec.stderr)
        vec_obj = json.loads(res_vec.stdout)
        self.assertTrue(vec_obj["pin_match"])
        self.assertEqual(vec_obj["vectors_digest"], PINNED_VECTORS_DIGEST)

        res_dig = self._run_cli("run-vectors", "--digest-only")
        self.assertEqual(res_dig.returncode, 0, res_dig.stderr)
        self.assertEqual(res_dig.stdout.strip(), PINNED_VECTORS_DIGEST)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ledger_path = tmp_dir / "steps.jsonl"
            priv, _ = generate_keypair()
            ledger = StepLedger(ledger_path, priv, session_id="cli-hop")
            ledger.append("think", {"step": 1})

            hop_out = tmp_dir / "hop.json"
            res_hop = self._run_cli(
                "emit-hop",
                "--input-head",
                "1:" + "a" * 64,
                "--commit-head",
                "b" * 40,
                "--output-file",
                str(ledger_path),
                "--exit-code",
                "0",
                "--sign-entry",
                "--seq",
                "2",
                "--ts-ms",
                "1795950002000",
                "--task-id",
                "T-0163",
                "--role",
                "RUNNER",
                "--prev-hash",
                "c" * 64,
                "--privkey",
                private_key_to_b64(priv),
                "--out",
                str(hop_out),
            )
            self.assertEqual(res_hop.returncode, 0, res_hop.stderr)
            hop_entry = json.loads(res_hop.stdout)
            validate_hop_entry(hop_entry)
            self.assertEqual(hop_entry["body"]["verdict"], PASS_VERDICT)
            self.assertTrue(hop_out.exists())


if __name__ == "__main__":
    unittest.main()
