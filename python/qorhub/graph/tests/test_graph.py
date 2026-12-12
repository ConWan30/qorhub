"""Offline unittest suite for python/qorhub/graph (T-0010 Failure-to-Guardrail Learning Graph)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[4]
_PYTHON_DIR = _REPO_ROOT / "python"
_EXTRA = [
    _PYTHON_DIR,
    _REPO_ROOT / "ideas" / "agent-hub-contract",
    _REPO_ROOT / "ideas" / "agent-hub-writer",
    _REPO_ROOT / "ideas" / "agent-hub-checker",
]
for _p in _EXTRA:
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from qorhub.forge import build_signed_policy, verify_role_record  # noqa: E402
from qorhub.forge.constants import LESSON_DOMAIN, LESSON_SCHEMA  # noqa: E402
from qorhub.forge.crypto import key_id_from_priv_hex  # noqa: E402
from qorhub.graph import (  # noqa: E402
    ACTION_PROMOTE,
    ACTION_PROPOSE,
    ACTION_RETIRE,
    BLOCK_VERDICT_REQUIRED,
    CHAIN_BROKEN,
    COUNTERFACTUAL_FAILED,
    COUNTERFACTUAL_INCOMPLETE,
    ENTRY_MALFORMED,
    INVALID_BUDGET,
    INVALID_SIGNATURE,
    INVALID_TRANSITION,
    LESSON_EXISTS,
    POLICY_INVALID,
    ROLE_KEY_MISMATCH,
    SEQ_GAP,
    ForgeError,
    append_entry,
    build_entry,
    build_lessons_snapshot,
    encode_entry,
    estimate_tokens,
    generate_preflight_brief,
    load_policy_roles,
    preflight_from_log,
    promote,
    propose,
    replay,
    retire,
    verify_lessons_log,
)
from qorhub.graph.gate import entry_body, entry_digest  # noqa: E402

COMMIT = "1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c"
MAIN = "a1b2c3d4e5f60718a1b2c3d4e5f60718a1b2c3d4"
EV_BASE = hashlib.sha256(b"baseline-log").hexdigest()
EV_REPRO = hashlib.sha256(b"repro-log").hexdigest()


def _seed(name: str) -> str:
    return hashlib.sha256(f"qorhub-graph-test-{name}".encode()).hexdigest()


def finding(verdict: str = "BLOCK") -> dict:
    return {"verdict": verdict, "finding_id": "F-0001", "commit_sha": COMMIT}


def cf(lesson_id: str = "L-1", **over) -> dict:
    out = {
        "lesson_id": lesson_id,
        "main_commit_sha": MAIN,
        "baseline_clean_passed": True,
        "baseline": {"command": "scripts/run_all_tests.sh", "exit_code": 0, "evidence_sha256": EV_BASE},
        "counterfactual_repro_failed": True,
        "repro": {"command": "scripts/run_all_tests.sh", "exit_code": 1, "evidence_sha256": EV_REPRO},
    }
    out.update(over)
    return out


class GraphBase(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.keys = {r: _seed(r) for r in ("builder", "reviewer", "gatekeeper", "owner")}
        roles = {r: key_id_from_priv_hex(k) for r, k in self.keys.items()}
        self.policy_bytes = build_signed_policy(roles, self.keys["owner"])
        self.policy_path = self.tmp / "policy.json"
        self.policy_path.write_bytes(self.policy_bytes)
        self.roles = load_policy_roles(self.policy_bytes)
        self.log = self.tmp / "lessons.jsonl"

    def tearDown(self) -> None:
        self._td.cleanup()

    def bytes_now(self) -> bytes:
        return self.log.read_bytes() if self.log.exists() else b""

    def assertRefused(self, code: str, fn, *args, exit_code: int = 1, **kwargs) -> ForgeError:
        before = self.bytes_now()
        with self.assertRaises(ForgeError) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(ctx.exception.code, code, ctx.exception.message)
        self.assertEqual(ctx.exception.exit_code, exit_code)
        self.assertEqual(self.bytes_now(), before, "store changed on refusal")
        self.assertFalse((self.tmp / "lessons.jsonl.tmp").exists())
        return ctx.exception

    def do_propose(self, lesson_id="L-1", *, role="reviewer", key=None, verdict="BLOCK", severity="HIGH", tags=("git",), paths=("python/qorhub/",), rule=None):
        return propose(
            self.log, self.roles, self.keys[key or role], role=role, lesson_id=lesson_id,
            finding=finding(verdict), rule=rule or f"Rule for {lesson_id}", severity=severity, tags=tags, paths=paths,
        )

    def do_promote(self, lesson_id="L-1", *, role="gatekeeper", main=MAIN, evidence=None):
        return promote(
            self.log, self.roles, self.keys[role], role=role, lesson_id=lesson_id,
            main_commit_sha=main, counterfactual=evidence if evidence is not None else cf(lesson_id),
        )

    def do_retire(self, lesson_id="L-1", *, role="owner"):
        return retire(self.log, self.roles, self.keys[role], role=role, lesson_id=lesson_id, reason="superseded")

    def status(self) -> dict:
        return verify_lessons_log(self.bytes_now(), self.roles)["lessons"]

    def next_entry(self, key_role: str, *, role=None, action=ACTION_PROPOSE, lesson_id="L-9", payload=None, seq=None, prev=None) -> dict:
        _state, tip, count = replay(self.bytes_now(), self.roles)
        if payload is None:
            payload = {"finding": finding(), "rule": "r", "severity": "LOW", "tags": [], "paths": []}
        return build_entry(
            self.keys[key_role], role=role or key_role, action=action, lesson_id=lesson_id, payload=payload,
            seq=count if seq is None else seq, prev_sha256=tip if prev is None else prev,
        )


class TestPropose(GraphBase):
    def test_01_builder_key_cannot_propose(self) -> None:
        self.assertRefused(ROLE_KEY_MISMATCH, self.do_propose, role="builder")
        # builder key claiming the reviewer role is also refused
        self.assertRefused(ROLE_KEY_MISMATCH, self.do_propose, role="reviewer", key="builder")
        self.assertFalse(self.log.exists())

    def test_02_accept_finding_refused(self) -> None:
        self.do_propose("L-0")
        self.assertRefused(BLOCK_VERDICT_REQUIRED, self.do_propose, "L-1", verdict="ACCEPT")
        self.assertEqual(self.status(), {"L-0": "CANDIDATE"})

    def test_02b_duplicate_and_malformed(self) -> None:
        self.do_propose("L-1")
        self.assertRefused(LESSON_EXISTS, self.do_propose, "L-1")
        self.assertRefused(ENTRY_MALFORMED, self.do_propose, "L-2", severity="URGENT")


class TestSignatures(GraphBase):
    def _forge(self, action: str, lesson_id: str, payload_a: dict, payload_b: dict, role: str) -> dict:
        good_a = self.next_entry(role, action=action, lesson_id=lesson_id, payload=payload_a)
        good_b = self.next_entry(role, action=action, lesson_id=lesson_id, payload=payload_b)
        forged = dict(good_b)
        forged["sig"] = good_a["sig"]  # real signature over a different body
        return forged

    def test_03_forged_signature_propose_promote_retire(self) -> None:
        pa = {"finding": finding(), "rule": "a", "severity": "LOW", "tags": [], "paths": []}
        pb = dict(pa, rule="b")
        forged = self._forge(ACTION_PROPOSE, "L-1", pa, pb, "reviewer")
        self.assertRefused(INVALID_SIGNATURE, append_entry, self.log, self.roles, forged)

        self.do_propose("L-1")
        qa = {"main_commit_sha": MAIN, "counterfactual": cf("L-1")}
        qb = {"main_commit_sha": MAIN, "counterfactual": cf("L-1", baseline={"command": "x", "exit_code": 0, "evidence_sha256": EV_BASE})}
        forged = self._forge(ACTION_PROMOTE, "L-1", qa, qb, "gatekeeper")
        self.assertRefused(INVALID_SIGNATURE, append_entry, self.log, self.roles, forged)

        forged = self._forge(ACTION_RETIRE, "L-1", {"reason": "a"}, {"reason": "b"}, "owner")
        self.assertRefused(INVALID_SIGNATURE, append_entry, self.log, self.roles, forged)
        self.assertEqual(self.status(), {"L-1": "CANDIDATE"})

    def test_03b_wrong_key_signature_under_pinned_key_id(self) -> None:
        attacker = hashlib.sha256(b"attacker").hexdigest()
        e = build_entry(attacker, role="reviewer", action=ACTION_PROPOSE, lesson_id="L-1",
                        payload={"finding": finding(), "rule": "r", "severity": "LOW", "tags": [], "paths": []},
                        seq=0, prev_sha256="0" * 64)
        e["signer_key_id"] = self.roles["reviewer"]
        e["entry_sha256"] = entry_digest(entry_body(e))
        self.assertRefused(INVALID_SIGNATURE, append_entry, self.log, self.roles, e)

    def test_03c_replay_rejects_forged_line(self) -> None:
        self.do_propose("L-1")
        prefix = self.bytes_now()
        forged = self._forge(ACTION_RETIRE, "L-1", {"reason": "a"}, {"reason": "b"}, "owner")
        with self.assertRaises(ForgeError) as ctx:
            verify_lessons_log(prefix + encode_entry(forged), self.roles)
        self.assertEqual((ctx.exception.code, ctx.exception.detail), (INVALID_SIGNATURE, {"line": 1}))


class TestChain(GraphBase):
    def test_04_seq_gap_and_broken_link(self) -> None:
        self.do_propose("L-1")
        self.assertRefused(SEQ_GAP, append_entry, self.log, self.roles, self.next_entry("reviewer", seq=2))
        self.assertRefused(CHAIN_BROKEN, append_entry, self.log, self.roles, self.next_entry("reviewer", prev="ab" * 32))

    def test_04b_tampered_body_breaks_digest(self) -> None:
        e = self.next_entry("reviewer")
        e["payload"] = dict(e["payload"], rule="changed after signing")
        self.assertRefused(CHAIN_BROKEN, append_entry, self.log, self.roles, e)

    def test_04c_replay_detects_dropped_and_tampered_lines(self) -> None:
        self.do_propose("L-1")
        self.do_propose("L-2")
        self.do_propose("L-3")
        lines = self.bytes_now().split(b"\n")[:-1]
        cases = [
            (lines[0] + b"\n" + lines[2] + b"\n", SEQ_GAP, 1),
            (lines[1] + b"\n", SEQ_GAP, 0),
            (lines[0].replace(b"Rule for L-1", b"Rule for L-X") + b"\n", CHAIN_BROKEN, 0),
            (lines[0] + b"\n" + lines[1].replace(b'"prev_sha256":"', b'"prev_sha256":"f', 1) + b"\n", ENTRY_MALFORMED, 1),
            (b'{"a": 1}\n', ENTRY_MALFORMED, 0),
            (lines[0], ENTRY_MALFORMED, 0),
        ]
        for raw, code, line in cases:
            with self.subTest(code=code, line=line):
                with self.assertRaises(ForgeError) as ctx:
                    verify_lessons_log(raw, self.roles)
                self.assertEqual(ctx.exception.code, code)
                self.assertEqual(ctx.exception.detail, {"line": line})


class TestCounterfactual(GraphBase):
    def test_05_one_way_checks_fail_closed(self) -> None:
        self.do_propose("L-1")
        bad = {
            "baseline_only": (COUNTERFACTUAL_FAILED, cf(counterfactual_repro_failed=False, repro={"command": "t", "exit_code": 0, "evidence_sha256": EV_REPRO})),
            "repro_only": (COUNTERFACTUAL_FAILED, cf(baseline_clean_passed=False, baseline={"command": "t", "exit_code": 1, "evidence_sha256": EV_BASE})),
            "baseline_flag_lies": (COUNTERFACTUAL_FAILED, cf(baseline={"command": "t", "exit_code": 3, "evidence_sha256": EV_BASE})),
            "repro_flag_lies": (COUNTERFACTUAL_FAILED, cf(repro={"command": "t", "exit_code": 0, "evidence_sha256": EV_REPRO})),
            "repro_flag_false": (COUNTERFACTUAL_FAILED, cf(counterfactual_repro_failed=False)),
            "baseline_flag_false": (COUNTERFACTUAL_FAILED, cf(baseline_clean_passed=False)),
            "wrong_lesson": (COUNTERFACTUAL_FAILED, cf("L-2")),
            "wrong_main": (COUNTERFACTUAL_FAILED, cf(main_commit_sha=COMMIT)),
            "same_evidence": (COUNTERFACTUAL_FAILED, cf(repro={"command": "t", "exit_code": 1, "evidence_sha256": EV_BASE})),
            "missing_repro": (COUNTERFACTUAL_INCOMPLETE, {k: v for k, v in cf().items() if k != "repro"}),
            "no_digest": (COUNTERFACTUAL_INCOMPLETE, cf(baseline={"command": "t", "exit_code": 0})),
            "flag_not_bool": (COUNTERFACTUAL_INCOMPLETE, cf(baseline_clean_passed=1)),
        }
        for name, (code, ev) in bad.items():
            with self.subTest(name):
                self.assertRefused(code, self.do_promote, evidence=ev)
        self.assertRefused(COUNTERFACTUAL_INCOMPLETE, self.do_promote, main="0" * 40, evidence=cf(main_commit_sha="0" * 40))
        self.assertEqual(self.status(), {"L-1": "CANDIDATE"})
        self.do_promote(role="reviewer")
        self.assertEqual(self.status(), {"L-1": "ACTIVE"})


class TestTransitions(GraphBase):
    def test_06_invalid_transitions_and_roles(self) -> None:
        self.assertRefused(INVALID_TRANSITION, self.do_promote, "L-404", evidence=cf("L-404"))
        self.do_propose("L-1")
        self.assertRefused(ROLE_KEY_MISMATCH, self.do_promote, role="builder")
        self.assertRefused(ROLE_KEY_MISMATCH, self.do_promote, role="owner")
        self.do_promote()
        self.assertRefused(INVALID_TRANSITION, self.do_promote)
        self.assertRefused(ROLE_KEY_MISMATCH, self.do_retire, role="builder")
        self.assertRefused(ROLE_KEY_MISMATCH, self.do_retire, role="gatekeeper")
        self.do_retire(role="reviewer")
        self.assertRefused(INVALID_TRANSITION, self.do_retire)
        self.assertRefused(INVALID_TRANSITION, self.do_promote)
        self.assertRefused(INVALID_TRANSITION, self.do_retire, "L-404")
        self.assertRefused(LESSON_EXISTS, self.do_propose, "L-1")
        self.assertEqual(self.status(), {"L-1": "RETIRED"})

    def test_06b_policy_pin_and_swapped_roles(self) -> None:
        self.do_propose("L-1")
        self.assertRefused(POLICY_INVALID, load_policy_roles, self.policy_bytes, pinned_sha256="0" * 64)
        self.assertRefused(POLICY_INVALID, load_policy_roles, self.policy_bytes.replace(b'"owner"', b'"ownex"', 1))
        swapped = dict(self.roles, reviewer=self.roles["gatekeeper"], gatekeeper=self.roles["reviewer"])
        with self.assertRaises(ForgeError) as ctx:
            verify_lessons_log(self.bytes_now(), swapped)
        self.assertEqual((ctx.exception.code, ctx.exception.detail), (ROLE_KEY_MISMATCH, {"line": 0}))
        with self.assertRaises(ForgeError) as ctx:
            verify_lessons_log(self.bytes_now(), {"owner": self.roles["owner"]})
        self.assertEqual(ctx.exception.code, POLICY_INVALID)


class TestPreflight(GraphBase):
    def _seed_lessons(self) -> None:
        for lid, sev in (("L-a", "LOW"), ("L-b", "CRITICAL"), ("L-c", "HIGH"), ("L-d", "HIGH"), ("L-cand", "CRITICAL"), ("L-ret", "CRITICAL")):
            self.do_propose(lid, severity=sev)
        for lid in ("L-a", "L-b", "L-c", "L-d", "L-ret"):
            self.do_promote(lid, evidence=cf(lid))
        self.do_retire("L-ret")

    def brief(self, **kw) -> dict:
        return preflight_from_log(self.bytes_now(), self.roles, **kw)

    def test_07_only_active_ranked_and_budgeted(self) -> None:
        self._seed_lessons()
        full = self.brief(max_rules=10, max_tokens=10_000)
        ids = [r["lesson_id"] for r in full["rules"]]
        self.assertEqual(ids, ["L-b", "L-d", "L-c", "L-a"])  # severity, then newer promotion, then id
        self.assertNotIn("L-cand", ids)
        self.assertNotIn("L-ret", ids)
        self.assertEqual(full, self.brief(max_rules=10, max_tokens=10_000))

        two = self.brief(max_rules=2, max_tokens=10_000)
        self.assertEqual(([r["lesson_id"] for r in two["rules"]], two["included_count"], two["dropped_count"]), (["L-b", "L-d"], 2, 2))

        c0, c1 = (r["estimated_tokens"] for r in full["rules"][:2])
        tight = self.brief(max_rules=10, max_tokens=c0 + c1 - 1)
        self.assertEqual((tight["included_count"], tight["dropped_count"], tight["estimated_tokens"]), (1, 3, c0))
        exact = self.brief(max_rules=10, max_tokens=c0 + c1)
        self.assertEqual((exact["included_count"], exact["estimated_tokens"]), (2, c0 + c1))
        none = self.brief(max_rules=10, max_tokens=c0 - 1)
        self.assertEqual((none["included_count"], none["dropped_count"], none["estimated_tokens"], none["brief_text"]), (0, 4, 0, ""))
        for b in (full, two, tight, exact, none):
            self.assertLessEqual(b["estimated_tokens"], b["max_tokens"])
            self.assertLessEqual(b["included_count"], b["max_rules"])
            self.assertEqual(b["estimated_tokens"], sum(estimate_tokens(r["line"]) for r in b["rules"]))

    def test_07b_invalid_budgets(self) -> None:
        self._seed_lessons()
        for mr, mt in ((0, 10), (10, 0), (-1, 10), (10, -5), (True, 10), (10, "9")):
            with self.subTest(mr=mr, mt=mt):
                self.assertRefused(INVALID_BUDGET, self.brief, max_rules=mr, max_tokens=mt, exit_code=2)

    def test_07c_scope_filter(self) -> None:
        self.do_propose("L-x", tags=("ci",), paths=("scripts/",), severity="LOW")
        self.do_propose("L-y", tags=("git",), paths=("python/qorhub/",), severity="HIGH")
        self.do_promote("L-x", evidence=cf("L-x"))
        self.do_promote("L-y", evidence=cf("L-y"))
        b = self.brief(max_rules=5, max_tokens=500, paths=["scripts/run_all_tests.sh"])
        self.assertEqual([r["lesson_id"] for r in b["rules"]], ["L-x"])
        b = self.brief(max_rules=5, max_tokens=500, tags=["ci", "git"], paths=["scripts/x"])
        self.assertEqual([(r["lesson_id"], r["scope_match"]) for r in b["rules"]], [("L-x", 2), ("L-y", 1)])
        self.assertEqual(estimate_tokens("abcd"), 1)
        self.assertEqual(estimate_tokens("abcde"), 2)
        self.assertRefused(INVALID_BUDGET, generate_preflight_brief, {}, max_rules=0, max_tokens=1, exit_code=2)


class TestCliAndSnapshot(GraphBase):
    no_pin = False

    def cli(self, *args: str, stdin: bytes = b"") -> tuple[int, dict]:
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(str(p) for p in _EXTRA)
        env.update({f"QG_{r.upper()}": k for r, k in self.keys.items()})
        if args and args[0] == "verify" and not self.no_pin and "--policy-sha256" not in args:
            args = (*args, "--policy-sha256", hashlib.sha256(self.policy_bytes).hexdigest())
        cp = subprocess.run(
            [sys.executable, "-W", "error", "-m", "qorhub.graph", *args, "--log", str(self.log), "--policy", str(self.policy_path)],
            input=stdin, capture_output=True, env=env, cwd=str(self.tmp), check=False,
        )
        stream = cp.stdout if cp.returncode == 0 else cp.stderr
        lines = stream.decode().splitlines()
        self.assertEqual(len(lines), 1, cp.stderr.decode())
        return cp.returncode, json.loads(lines[0])

    def test_08_happy_path_cli(self) -> None:
        fpath = self.tmp / "finding.json"
        fpath.write_text(json.dumps(finding()), encoding="utf-8")
        accept = self.tmp / "accept.json"
        accept.write_text(json.dumps(finding("ACCEPT")), encoding="utf-8")
        evpath = self.tmp / "evidence.json"
        evpath.write_text(json.dumps(cf("L-1")), encoding="utf-8")
        one_way = self.tmp / "oneway.json"
        one_way.write_text(json.dumps(cf("L-1", counterfactual_repro_failed=False)), encoding="utf-8")

        rc, out = self.cli("propose", "--key", "env:QG_BUILDER", "--role", "builder", "--lesson-id", "L-1", "--finding", str(fpath), "--rule", "r", "--severity", "HIGH")
        self.assertEqual((rc, out["code"]), (1, ROLE_KEY_MISMATCH))
        rc, out = self.cli("propose", "--key", "env:QG_REVIEWER", "--role", "reviewer", "--lesson-id", "L-1", "--finding", str(accept), "--rule", "r", "--severity", "HIGH")
        self.assertEqual((rc, out["code"]), (1, BLOCK_VERDICT_REQUIRED))
        self.assertFalse(self.log.exists())

        rc, out = self.cli("propose", "--key", "env:QG_REVIEWER", "--role", "reviewer", "--lesson-id", "L-1", "--finding", str(fpath),
                           "--rule", "Run the full sweep before pushing", "--severity", "HIGH", "--tag", "ci", "--path", "scripts/")
        self.assertEqual((rc, out["ok"], out["seq"], out["action"]), (0, True, 0, ACTION_PROPOSE))
        rc, out = self.cli("preflight", "--max-rules", "3", "--max-tokens", "100")
        self.assertEqual((rc, out["included_count"]), (0, 0))
        rc, out = self.cli("promote", "--key", "env:QG_GATEKEEPER", "--role", "gatekeeper", "--lesson-id", "L-1", "--main-commit", MAIN, "--evidence", str(one_way))
        self.assertEqual((rc, out["code"]), (1, COUNTERFACTUAL_FAILED))
        rc, out = self.cli("promote", "--key", "-", "--role", "gatekeeper", "--lesson-id", "L-1", "--main-commit", MAIN, "--evidence", str(evpath),
                           stdin=self.keys["gatekeeper"].encode())
        self.assertEqual((rc, out["seq"], out["action"]), (0, 1, ACTION_PROMOTE))
        rc, out = self.cli("verify")
        self.assertEqual((rc, out["entry_count"], out["lessons"]), (0, 2, {"L-1": "ACTIVE"}))
        rc, out = self.cli("preflight", "--max-rules", "3", "--max-tokens", "100", "--path", "scripts/run_all_tests.sh")
        self.assertEqual((rc, out["included_count"], out["brief_text"]), (0, 1, "- [L-1] HIGH: Run the full sweep before pushing"))
        rc, out = self.cli("preflight", "--max-rules", "0", "--max-tokens", "100")
        self.assertEqual((rc, out["code"]), (2, INVALID_BUDGET))
        keyfile = self.tmp / "owner.key"
        keyfile.write_text(self.keys["owner"], encoding="utf-8")
        rc, out = self.cli("retire", "--key", str(keyfile), "--role", "owner", "--lesson-id", "L-1", "--reason", "superseded")
        self.assertEqual((rc, out["seq"], out["action"]), (0, 2, ACTION_RETIRE))
        rc, out = self.cli("verify")
        self.assertEqual((rc, out["entry_count"], out["lessons"]), (0, 3, {"L-1": "RETIRED"}))
        rc, out = self.cli("preflight", "--max-rules", "3", "--max-tokens", "100")
        self.assertEqual((rc, out["included_count"], out["dropped_count"]), (0, 0, 0))
        rc, out = self.cli("verify", "--policy-sha256", "0" * 64)
        self.assertEqual((rc, out["code"]), (1, POLICY_INVALID))

    def test_08b_snapshot_passes_forge_lessons_gate(self) -> None:
        self.do_propose("L-1")
        self.do_promote()
        snap = build_lessons_snapshot(self.bytes_now(), self.roles, self.keys["reviewer"])
        doc = verify_role_record(snap, expected_role="reviewer", expected_schema=LESSON_SCHEMA, domain=LESSON_DOMAIN, policy_roles=self.roles)
        self.assertEqual((doc["payload"]["entry_count"], doc["payload"]["lessons"]), (2, {"L-1": "ACTIVE"}))
        snap_bad = build_lessons_snapshot(self.bytes_now(), self.roles, self.keys["gatekeeper"])
        with self.assertRaises(ForgeError) as ctx:
            verify_role_record(snap_bad, expected_role="reviewer", expected_schema=LESSON_SCHEMA, domain=LESSON_DOMAIN, policy_roles=self.roles)
        self.assertEqual(ctx.exception.code, ROLE_KEY_MISMATCH)


class TestReviewFixes(GraphBase):
    def test_10_b1_extra_top_level_key_refused_on_append(self) -> None:
        self.do_propose("L-1")
        entry = self.next_entry("reviewer", lesson_id="L-2")
        entry["extra"] = "x"
        err = self.assertRefused(ENTRY_MALFORMED, append_entry, self.log, self.roles, entry)
        self.assertIn("exactly", err.message)
        missing = dict(entry)
        del missing["extra"]
        del missing["sig"]
        self.assertRefused(ENTRY_MALFORMED, append_entry, self.log, self.roles, missing)
        self.assertRefused(ENTRY_MALFORMED, append_entry, self.log, self.roles, [missing])
        self.assertEqual(self.status(), {"L-1": "CANDIDATE"})
        self.do_propose("L-2")
        self.assertEqual(verify_lessons_log(self.bytes_now(), self.roles)["entry_count"], 2)

    def _signed_propose(self, payload: dict, lesson_id: str = "L-2") -> dict:
        _state, tip, count = replay(self.bytes_now(), self.roles)
        return build_entry(self.keys["reviewer"], role="reviewer", action=ACTION_PROPOSE, lesson_id=lesson_id,
                           payload=payload, seq=count, prev_sha256=tip)

    def test_11_s1_unhashable_severity_is_entry_malformed(self) -> None:
        self.do_propose("L-1")
        for bad in (["HIGH"], {"HIGH": 1}):
            with self.subTest(bad=bad):
                payload = {"finding": finding(), "rule": "r", "severity": bad, "tags": [], "paths": []}
                self.assertRefused(ENTRY_MALFORMED, append_entry, self.log, self.roles, self._signed_propose(payload))
                self.assertRefused(ENTRY_MALFORMED, self.do_propose, "L-3", severity=bad)
                raw = self.bytes_now() + encode_entry(self._signed_propose(payload))
                with self.assertRaises(ForgeError) as ctx:
                    verify_lessons_log(raw, self.roles)
                self.assertEqual((ctx.exception.code, ctx.exception.detail), (ENTRY_MALFORMED, {"line": 1}))
        self.assertEqual(self.status(), {"L-1": "CANDIDATE"})

    def raw_cli(self, *args: str, log: Path | None = None) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(str(p) for p in _EXTRA)
        return subprocess.run(
            [sys.executable, "-W", "error", "-m", "qorhub.graph", *args, "--log", str(log or self.log), "--policy", str(self.policy_path)],
            capture_output=True, env=env, cwd=str(self.tmp), check=False,
        )

    def test_12_s2_verify_requires_policy_pin(self) -> None:
        self.do_propose("L-1")
        cp = self.raw_cli("verify")
        self.assertEqual(cp.returncode, 2, cp.stderr.decode())
        self.assertEqual(cp.stdout, b"")
        out = json.loads(cp.stderr.decode())
        self.assertEqual((out["ok"], out["code"]), (False, POLICY_INVALID))
        self.assertIn("--policy-sha256 is required", out["message"])
        ok = self.raw_cli("verify", "--policy-sha256", hashlib.sha256(self.policy_bytes).hexdigest())
        self.assertEqual((ok.returncode, json.loads(ok.stdout.decode())["entry_count"]), (0, 1))
        # an unpinned attacker policy is never reached on verify
        attacker = self.tmp / "attacker.json"
        keys = {r: hashlib.sha256(f"attacker-{r}".encode()).hexdigest() for r in ("builder", "reviewer", "gatekeeper", "owner")}
        from qorhub.forge import build_signed_policy
        attacker.write_bytes(build_signed_policy({r: key_id_from_priv_hex(k) for r, k in keys.items()}, keys["owner"]))
        cp = subprocess.run(
            [sys.executable, "-W", "error", "-m", "qorhub.graph", "verify", "--log", str(self.log), "--policy", str(attacker)],
            capture_output=True, env=dict(os.environ, PYTHONPATH=os.pathsep.join(str(p) for p in _EXTRA)), check=False,
        )
        self.assertEqual((cp.returncode, json.loads(cp.stderr.decode())["code"]), (2, POLICY_INVALID))

    def test_13_s3_verify_missing_log_fails_closed(self) -> None:
        missing = self.tmp / "no-such.jsonl"
        cp = self.raw_cli("verify", "--policy-sha256", hashlib.sha256(self.policy_bytes).hexdigest(), log=missing)
        self.assertEqual(cp.returncode, 2, cp.stderr.decode())
        self.assertEqual(cp.stdout, b"")
        out = json.loads(cp.stderr.decode())
        self.assertEqual((out["ok"], out["code"]), (False, "IO_ERROR"))
        self.assertIn("log file not found", out["message"])
        self.assertFalse(missing.exists())
        # an existing empty log still verifies with zero entries
        empty = self.tmp / "empty.jsonl"
        empty.write_bytes(b"")
        cp = self.raw_cli("verify", "--policy-sha256", hashlib.sha256(self.policy_bytes).hexdigest(), log=empty)
        self.assertEqual((cp.returncode, json.loads(cp.stdout.decode())["entry_count"]), (0, 0))


class TestHygiene(unittest.TestCase):
    def test_09_lf_only_offline_clean_wording(self) -> None:
        graph_dir = _PYTHON_DIR / "qorhub" / "graph"
        banned = re.compile(
            r"\b(proven|proves|anti-cheat|verified skill|attested|attestation|who-held|proof-of-human|provenance|novel|first|sony|ea|activision)\b",
            re.IGNORECASE,
        )
        for p in sorted(graph_dir.rglob("*")):
            if p.is_dir() or "__pycache__" in p.parts:
                continue
            raw = p.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR found in {p}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM found in {p}")
            if p.name == "test_graph.py":
                continue
            text = raw.decode("utf-8")
            self.assertEqual(banned.findall(text), [], f"banned word in {p}")
            self.assertNotIn("import " + "socket", text)
            self.assertNotIn("http" + "://", text)
            self.assertNotIn("https" + "://", text)


if __name__ == "__main__":
    unittest.main()
