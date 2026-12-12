"""Offline unit tests for qorhub_runner (stdlib only, --no-gh, zero mutations)."""

import copy
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

RUNNER_PKG_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REPO_ROOT = os.path.abspath(os.path.join(RUNNER_PKG_ROOT, "..", ".."))
CONTRACT_PKG_ROOT = os.path.abspath(os.path.join(REPO_ROOT, "ideas", "agent-hub-contract"))
if CONTRACT_PKG_ROOT not in sys.path:
    sys.path.insert(0, CONTRACT_PKG_ROOT)

from qorhub_contract.constants import (
    BOM_FORBIDDEN,
    CONTRACT_PIN_SCHEMA,
    CR_FORBIDDEN,
    DUPLICATE_KEY,
    FLOAT_FORBIDDEN,
    HOP_SCHEMA,
    INTERFACE_CONTRACT_PIN_EXPIRED,
    INTERFACE_CONTRACT_PIN_MISSING,
    INTERFACE_CONTRACT_PIN_NOT_SEQ_1,
    INTERFACE_HOP_COMMIT_HEAD_MISMATCH,
    INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE,
    INTERFACE_HOP_UNKNOWN_PACKAGE,
    LOG_SCHEMA_V04,
    LOG_SCHEMA_V05,
    LOG_SCHEMA_V06,
    NON_CANONICAL_BYTES,
)
from qorhub_contract.schema import load_and_validate_contract, map_exit_code
from qorhub_contract.strict_jcs import jcs_bytes, parse_canonical_jcs_bytes, sha256_hex
from qorhub_contract.vectors import run_vectors

KEY_ID_BROKER = "ed25519:" + "1" * 64
KEY_ID_RUNNER = "ed25519:" + "2" * 64
COMMIT_HEAD = "a" * 40
CONTRACT_SHA = "3" * 64
TREE_SHA = "4" * 40
VECTORS_DIGEST = "3b76c4e1647fde36b02d5bcf00af4435a60707ab243a91ff550051c204fc1110"

# PLAN.md Rule 8 banned terms (assembled from parts so this test file stays clean)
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
)


def _run_cli(*args: str, include_contract_env: bool = False) -> subprocess.CompletedProcess:
    pp = RUNNER_PKG_ROOT
    if include_contract_env:
        pp = RUNNER_PKG_ROOT + os.pathsep + CONTRACT_PKG_ROOT
    env = dict(os.environ, PYTHONPATH=pp)
    return subprocess.run([sys.executable, "-m", "qorhub_runner", *args], capture_output=True, text=True, env=env)


def _run_cli_bytes(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONPATH=RUNNER_PKG_ROOT + os.pathsep + CONTRACT_PKG_ROOT)
    return subprocess.run([sys.executable, "-m", "qorhub_runner", *args], capture_output=True, env=env)


def _make_entry(
    *,
    schema_version: str,
    seq: int,
    ts_ms: int,
    entry_type: str,
    task_id: str,
    role: str,
    key_id: str,
    prev_hash: str,
    body: dict,
) -> dict:
    return {
        "schema_version": schema_version,
        "seq": seq,
        "ts_ms": ts_ms,
        "entry_type": entry_type,
        "task_id": task_id,
        "role": role,
        "key_id": key_id,
        "idempotency_key": sha256_hex(f"{seq}:{entry_type}:{task_id}".encode("utf-8")),
        "lease_id": None,
        "prev_hash": prev_hash,
        "body": body,
        "sig": "0" * 128,
    }


def _trust_root_body() -> dict:
    return {
        "rules_version": "roles.v0.4",
        "roles": [
            {"role": "BROKER", "class": "BROKER", "key_id": KEY_ID_BROKER, "vendor": "HUB"},
            {"role": "RUNNER", "class": "RUNNER", "key_id": KEY_ID_RUNNER, "vendor": "HUB"},
        ],
        "owner_rp_id": "desk.example",
        "owner_origin": "https://desk.example",
        "owner_credentials": [
            {"credential_id": "EXAMPLE-CRED-1", "alg": -8, "public_key": "Rr738O2EjLIWKXQ2rOQ7Ab1qXdNGCCE9NruVTYTMCzc"}
        ],
    }


def _build_v06_entries(*, valid_until_ms: int = 1795960000000) -> list[dict]:
    e0 = _make_entry(
        schema_version=LOG_SCHEMA_V06,
        seq=0,
        ts_ms=1795950000000,
        entry_type="trust_root",
        task_id="LOG",
        role="BROKER",
        key_id=KEY_ID_BROKER,
        prev_hash="0" * 64,
        body=_trust_root_body(),
    )
    h0 = sha256_hex(jcs_bytes(e0))

    pin_fields = {
        "schema": CONTRACT_PIN_SCHEMA,
        "trust_root_sha256": h0,
        "commit_head": COMMIT_HEAD,
        "nonce": "a" * 32,
        "valid_until_ms": valid_until_ms,
        "contracts": [
            {
                "package": "qorhub-runner",
                "contract_sha256": CONTRACT_SHA,
                "tree_sha": TREE_SHA,
                "vectors_digest": VECTORS_DIGEST,
                "roles": [{"role": "RUNNER", "class": "RUNNER", "key_id": KEY_ID_RUNNER}],
            }
        ],
    }
    e1 = _make_entry(
        schema_version=LOG_SCHEMA_V06,
        seq=1,
        ts_ms=1795950001000,
        entry_type="contract_pin",
        task_id="LOG",
        role="BROKER",
        key_id=KEY_ID_BROKER,
        prev_hash=h0,
        body={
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
    )
    h1 = sha256_hex(jcs_bytes(e1))

    e2 = _make_entry(
        schema_version=LOG_SCHEMA_V06,
        seq=2,
        ts_ms=1795950002000,
        entry_type="task_open",
        task_id="TASK-U7",
        role="MANAGER",
        key_id=KEY_ID_BROKER,
        prev_hash=h1,
        body={
            "task_kind": "BUGFIX",
            "repo": "org/repo-u7",
            "base_commit": "b" * 40,
            "author_role": "BUILDER",
            "spend_cap_cents": 0,
            "title_sha256": "c" * 64,
            "reviewer_rule": {"differ_role": True, "differ_session": True, "differ_vendor": True},
        },
    )
    h2 = sha256_hex(jcs_bytes(e2))

    out_dig = sha256_hex(b'{"executes":false}')
    e3 = _make_entry(
        schema_version=LOG_SCHEMA_V06,
        seq=3,
        ts_ms=1795950003000,
        entry_type="hop",
        task_id="TASK-U7",
        role="RUNNER",
        key_id=KEY_ID_RUNNER,
        prev_hash=h2,
        body={
            "schema": HOP_SCHEMA,
            "package": "qorhub-runner",
            "contract_sha256": CONTRACT_SHA,
            "input_head": f"2:{h2}",
            "commit_head": COMMIT_HEAD,
            "consumed_schema": "qorhub.log.v0.6",
            "emitted_schema": "qorhub.runner.log_scan.v0",
            "byte_rule": "jcs-strict-v1",
            "key_id_format": "ed25519:<64-hex>",
            "output_digest": out_dig,
            "exit_code": 0,
            "verdict": "ACCEPT",
            "vectors_digest": VECTORS_DIGEST,
        },
    )
    return [e0, e1, e2, e3]


def _write_jsonl(path: Path, entries: list[dict], *, use_jcs: bool = True) -> None:
    if use_jcs:
        payload = b"".join(jcs_bytes(e) + b"\n" for e in entries)
    else:
        payload = "".join(json.dumps(e, indent=None) + "\n" for e in entries).encode("utf-8")
    path.write_bytes(payload)


class TestQorHubRunner(unittest.TestCase):
    def test_synthetic_repo_scan_lowest_open_per_role_and_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "tasks"))
            os.makedirs(os.path.join(tmp, "ops", "evidence", "pr-99"))
            with open(os.path.join(tmp, "tasks", "T-0001-done.md"), "w", encoding="utf-8") as f:
                f.write("# T-0001 Done\n\nStatus: DONE\nFor: AG-MAIN\n")
            with open(os.path.join(tmp, "tasks", "T-0002-open-main.md"), "w", encoding="utf-8") as f:
                f.write("# T-0002 First Open Main\n\nStatus: OPEN\nFor: AG-MAIN\n")
            with open(os.path.join(tmp, "tasks", "T-0003-open-main-second.md"), "w", encoding="utf-8") as f:
                f.write("# T-0003 Second Open Main\n\nStatus: OPEN\nFor: AG-MAIN\n")
            with open(os.path.join(tmp, "tasks", "T-0004-open-scout.md"), "w", encoding="utf-8") as f:
                f.write("# T-0004 Open Scout\n\nStatus: OPEN\nFor: AG-SCOUT\n")
            with open(os.path.join(tmp, "ops", "evidence", "pr-99", "ledger.jsonl"), "w", encoding="utf-8") as f:
                f.write('{"idx":0}\n{"idx":1}\n')
            with open(os.path.join(tmp, "ops", "evidence", "pr-99", "ANCHOR"), "w", encoding="utf-8") as f:
                json.dump({"expected_len": 2, "expected_tip": "a" * 64, "head_sha": "b" * 40}, f)

            proc = _run_cli("scan", "--repo", tmp, "--no-gh", "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertFalse(data["executes"])
            self.assertEqual(data["task_counts"]["OPEN"], 3)
            self.assertEqual(data["task_counts"]["DONE"], 1)
            hops = {(h["role"], h["task_id"]) for h in data["next_hops"] if h["kind"] == "CLAIM_NEXT_TASK"}
            self.assertEqual(hops, {("AG-MAIN", "T-0002"), ("AG-SCOUT", "T-0004")})
            self.assertTrue(all(h["executes"] is False for h in data["next_hops"]))
            self.assertEqual(len(data["evidence_ledgers"]), 1)
            self.assertEqual(data["evidence_ledgers"][0]["ledger_lines"], 2)
            self.assertEqual(data["evidence_ledgers"][0]["expected_len"], 2)

    def test_idle_repo_returns_idle_hop(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "tasks"))
            proc = _run_cli("scan", "--repo", tmp, "--no-gh", "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["next_hops"][0]["kind"], "IDLE")
            self.assertFalse(data["next_hops"][0]["executes"])

    def test_real_qor_loop_repo_scan_offline(self):
        proc = _run_cli("scan", "--repo", REPO_ROOT, "--no-gh")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("QorHub Dry-Run Runner (executes: False)", proc.stdout)
        self.assertIn("Evidence ledgers:", proc.stdout)

    def test_scan_log_v06_lists_tasks_and_heads_canonical_jcs(self):
        entries = _build_v06_entries()
        expected_head_3 = f"3:{sha256_hex(jcs_bytes(entries[3]))}"
        expected_head_1 = f"1:{sha256_hex(jcs_bytes(entries[1]))}"

        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "v06.jsonl"
            _write_jsonl(log_path, entries, use_jcs=True)

            proc = _run_cli_bytes("scan", "--log", str(log_path), "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
            self.assertNotIn(b"\r", proc.stdout)
            data = parse_canonical_jcs_bytes(proc.stdout.rstrip(b"\n"))

            self.assertEqual(data["schema"], "qorhub.runner.log_scan.v0")
            self.assertEqual(data["verdict"], "ACCEPT")
            self.assertIs(data["executes"], False)
            self.assertEqual(data["schema_version"], LOG_SCHEMA_V06)
            self.assertEqual(data["entry_count"], 4)
            self.assertEqual(data["log_head"], expected_head_3)
            self.assertEqual(data["heads"]["log_head"], expected_head_3)
            self.assertEqual(data["heads"]["contract_pin_head"], expected_head_1)
            self.assertEqual(data["heads"]["contract_pin_commit_head"], COMMIT_HEAD)
            self.assertEqual(data["heads"]["latest_hop_head"], expected_head_3)
            self.assertEqual(len(data["tasks"]), 1)
            self.assertEqual(data["tasks"][0]["task_id"], "TASK-U7")
            self.assertEqual(data["tasks"][0]["status"], "OPEN")
            self.assertEqual(data["tasks"][0]["latest_head"], expected_head_3)
            self.assertEqual(data["tasks"][0]["task_kind"], "BUGFIX")
            self.assertEqual(len(data["hop_heads"]), 1)
            self.assertEqual(data["hop_heads"][0]["package"], "qorhub-runner")
            self.assertEqual(data["hop_heads"][0]["verdict"], "ACCEPT")
            self.assertTrue(all(h["executes"] is False for h in data["next_hops"]))

            # Human output smoke check
            proc_h = _run_cli("scan", "--log", str(log_path), include_contract_env=True)
            self.assertEqual(proc_h.returncode, 0, proc_h.stderr)
            self.assertIn("QorHub Dry-Run Runner (executes: False)", proc_h.stdout)
            self.assertIn("TASK-U7", proc_h.stdout)
            self.assertIn(expected_head_3, proc_h.stdout)

    def test_scan_log_v04_and_v05_logs(self):
        # Synthetic v0.4 log with non-canonical spacing/key order (allowed in v0.4 compat)
        v04_e0 = _make_entry(
            schema_version=LOG_SCHEMA_V04,
            seq=0,
            ts_ms=1795950000000,
            entry_type="trust_root",
            task_id="LOG",
            role="BROKER",
            key_id=KEY_ID_BROKER,
            prev_hash="0" * 64,
            body=_trust_root_body(),
        )
        v04_h0 = sha256_hex(jcs_bytes(v04_e0))
        v04_e1 = _make_entry(
            schema_version=LOG_SCHEMA_V04,
            seq=1,
            ts_ms=1795950001000,
            entry_type="task_open",
            task_id="TASK-A",
            role="MANAGER",
            key_id=KEY_ID_BROKER,
            prev_hash=v04_h0,
            body={
                "task_kind": "BUGFIX",
                "repo": "org/repo-a",
                "base_commit": "1" * 40,
                "author_role": "BUILDER",
                "spend_cap_cents": 0,
                "title_sha256": "2" * 64,
                "reviewer_rule": {"differ_role": True, "differ_session": True, "differ_vendor": True},
            },
        )
        v04_h1 = sha256_hex(jcs_bytes(v04_e1))
        v04_e2 = _make_entry(
            schema_version=LOG_SCHEMA_V04,
            seq=2,
            ts_ms=1795950002000,
            entry_type="advance",
            task_id="TASK-A",
            role="BROKER",
            key_id=KEY_ID_BROKER,
            prev_hash=v04_h1,
            body={"action": "MERGE", "commit": "3" * 40},
        )
        expected_v04_head = f"2:{sha256_hex(jcs_bytes(v04_e2))}"

        with tempfile.TemporaryDirectory() as tmp:
            v04_path = Path(tmp) / "v04.jsonl"
            _write_jsonl(v04_path, [v04_e0, v04_e1, v04_e2], use_jcs=False)
            proc_v04 = _run_cli_bytes("scan", "--log", str(v04_path), "--json")
            self.assertEqual(proc_v04.returncode, 0, proc_v04.stderr.decode("utf-8", errors="replace"))
            d04 = parse_canonical_jcs_bytes(proc_v04.stdout.rstrip(b"\n"))
            self.assertEqual(d04["schema_version"], LOG_SCHEMA_V04)
            self.assertIs(d04["executes"], False)
            self.assertEqual(d04["entry_count"], 3)
            self.assertEqual(d04["log_head"], expected_v04_head)
            self.assertEqual([t["task_id"] for t in d04["tasks"]], ["TASK-A"])
            self.assertEqual(d04["tasks"][0]["status"], "ADVANCED")
            self.assertIsNone(d04["contract_pin"])
            self.assertEqual(d04["hop_heads"], [])

        # Synthetic v0.5 log (canonical-only)
        e0 = _make_entry(
            schema_version=LOG_SCHEMA_V05,
            seq=0,
            ts_ms=1795950000000,
            entry_type="trust_root",
            task_id="LOG",
            role="BROKER",
            key_id=KEY_ID_BROKER,
            prev_hash="0" * 64,
            body=_trust_root_body(),
        )
        h0 = sha256_hex(jcs_bytes(e0))
        e1 = _make_entry(
            schema_version=LOG_SCHEMA_V05,
            seq=1,
            ts_ms=1795950001000,
            entry_type="task_open",
            task_id="TASK-V5",
            role="MANAGER",
            key_id=KEY_ID_BROKER,
            prev_hash=h0,
            body={
                "task_kind": "FEATURE",
                "repo": "org/repo-v5",
                "base_commit": "d" * 40,
                "author_role": "BUILDER",
                "spend_cap_cents": 0,
                "title_sha256": "e" * 64,
                "reviewer_rule": {"differ_role": True, "differ_session": True, "differ_vendor": True},
            },
        )
        expected_v05_head = f"1:{sha256_hex(jcs_bytes(e1))}"
        with tempfile.TemporaryDirectory() as tmp:
            v05_path = Path(tmp) / "v05.jsonl"
            _write_jsonl(v05_path, [e0, e1], use_jcs=True)
            proc_v05 = _run_cli_bytes("scan", "--log", str(v05_path), "--json")
            self.assertEqual(proc_v05.returncode, 0)
            d05 = parse_canonical_jcs_bytes(proc_v05.stdout.rstrip(b"\n"))
            self.assertEqual(d05["schema_version"], LOG_SCHEMA_V05)
            self.assertEqual(d05["log_head"], expected_v05_head)
            self.assertEqual(d05["tasks"][0]["task_id"], "TASK-V5")
            self.assertIs(d05["executes"], False)

    def test_scan_log_v06_chained_hop_output_digest_spine(self):
        entries = _build_v06_entries()
        h3 = sha256_hex(jcs_bytes(entries[3]))
        e4 = _make_entry(
            schema_version=LOG_SCHEMA_V06,
            seq=4,
            ts_ms=1795950004000,
            entry_type="hop",
            task_id="TASK-U7",
            role="RUNNER",
            key_id=KEY_ID_RUNNER,
            prev_hash=h3,
            body={
                "schema": HOP_SCHEMA,
                "package": "qorhub-runner",
                "contract_sha256": CONTRACT_SHA,
                "input_head": entries[3]["body"]["output_digest"],
                "commit_head": COMMIT_HEAD,
                "consumed_schema": "qorhub.runner.log_scan.v0",
                "emitted_schema": "qorhub.runner.log_scan.v0",
                "byte_rule": "jcs-strict-v1",
                "key_id_format": "ed25519:<64-hex>",
                "output_digest": sha256_hex(b'{"step":2,"executes":false}'),
                "exit_code": 0,
                "verdict": "ACCEPT",
                "vectors_digest": VECTORS_DIGEST,
            },
        )
        entries.append(e4)
        expected_head_4 = f"4:{sha256_hex(jcs_bytes(e4))}"
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "chained.jsonl"
            _write_jsonl(p, entries, use_jcs=True)
            proc = _run_cli_bytes("scan", "--log", str(p), "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
            data = parse_canonical_jcs_bytes(proc.stdout.rstrip(b"\n"))
            self.assertEqual(data["log_head"], expected_head_4)
            self.assertEqual(len(data["hop_heads"]), 2)
            self.assertEqual(data["heads"]["latest_hop_head"], expected_head_4)
            self.assertEqual(data["heads"]["latest_hop_input_head"], entries[3]["body"]["output_digest"])
            self.assertIs(data["executes"], False)

    def test_scan_log_malformed_and_tampered_fail_closed_exit_20(self):
        base_entries = _build_v06_entries()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # 1. Empty log
            p_empty = tmp_dir / "empty.jsonl"
            p_empty.write_bytes(b"")
            cases: list[tuple[str, Path, str]] = [("empty", p_empty, "EMPTY_LOG")]

            # 2. CR byte in log
            p_cr = tmp_dir / "cr.jsonl"
            p_cr.write_bytes(jcs_bytes(base_entries[0]) + b"\r\n")
            cases.append(("cr", p_cr, CR_FORBIDDEN))

            # 3. BOM in log
            p_bom = tmp_dir / "bom.jsonl"
            p_bom.write_bytes(b"\xef\xbb\xbf" + jcs_bytes(base_entries[0]) + b"\n")
            cases.append(("bom", p_bom, BOM_FORBIDDEN))

            # 4. Float in log
            p_float = tmp_dir / "float.jsonl"
            p_float.write_bytes(b'{"a":1.5}\n')
            cases.append(("float", p_float, FLOAT_FORBIDDEN))

            # 5. Duplicate key in log
            p_dup = tmp_dir / "dup.jsonl"
            p_dup.write_bytes(b'{"a":1,"a":2}\n')
            cases.append(("dup_key", p_dup, DUPLICATE_KEY))

            # 6. Non-canonical spacing in v0.6 log
            p_noncanon = tmp_dir / "noncanon.jsonl"
            _write_jsonl(p_noncanon, base_entries, use_jcs=False)
            cases.append(("non_canonical", p_noncanon, NON_CANONICAL_BYTES))

            # 7. Mixed schema_version
            mixed = copy.deepcopy(base_entries[:2])
            mixed[1]["schema_version"] = LOG_SCHEMA_V05
            p_mixed = tmp_dir / "mixed.jsonl"
            _write_jsonl(p_mixed, mixed, use_jcs=True)
            cases.append(("mixed_schema", p_mixed, "SCHEMA_VERSION_MIXED"))

            # 8. Seq gap
            seq_gap = copy.deepcopy(base_entries[:2])
            seq_gap[1]["seq"] = 2
            p_seq = tmp_dir / "seq_gap.jsonl"
            _write_jsonl(p_seq, seq_gap, use_jcs=True)
            cases.append(("seq_gap", p_seq, "SEQ_GAP"))

            # 9. Prev hash mismatch
            bad_prev = copy.deepcopy(base_entries[:2])
            bad_prev[1]["prev_hash"] = "f" * 64
            p_prev = tmp_dir / "bad_prev.jsonl"
            _write_jsonl(p_prev, bad_prev, use_jcs=True)
            cases.append(("bad_prev", p_prev, "PREV_HASH_MISMATCH"))

            # 10. Non-monotonic ts_ms
            bad_ts = copy.deepcopy(base_entries[:2])
            bad_ts[1]["ts_ms"] = bad_ts[0]["ts_ms"] - 1
            p_ts = tmp_dir / "bad_ts.jsonl"
            _write_jsonl(p_ts, bad_ts, use_jcs=True)
            cases.append(("bad_ts", p_ts, "TS_NOT_MONOTONE"))

            # 11. v0.6 missing contract_pin
            p_nopin = tmp_dir / "nopin.jsonl"
            _write_jsonl(p_nopin, [base_entries[0]], use_jcs=True)
            cases.append(("missing_pin", p_nopin, INTERFACE_CONTRACT_PIN_MISSING))

            # 12. v0.6 contract_pin expired before hop
            exp_entries = _build_v06_entries(valid_until_ms=1795950002000)
            p_exp = tmp_dir / "expired_pin.jsonl"
            _write_jsonl(p_exp, exp_entries, use_jcs=True)
            cases.append(("expired_pin", p_exp, INTERFACE_CONTRACT_PIN_EXPIRED))

            # 13. v0.6 hop input_head not on spine
            bad_spine = copy.deepcopy(base_entries)
            bad_spine[3]["body"]["input_head"] = "9:" + "f" * 64
            p_spine = tmp_dir / "bad_spine.jsonl"
            _write_jsonl(p_spine, bad_spine, use_jcs=True)
            cases.append(("bad_spine", p_spine, INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE))

            # 14. v0.6 hop commit_head mismatch
            bad_commit = copy.deepcopy(base_entries)
            bad_commit[3]["body"]["commit_head"] = "e" * 40
            p_commit = tmp_dir / "bad_commit.jsonl"
            _write_jsonl(p_commit, bad_commit, use_jcs=True)
            cases.append(("bad_commit", p_commit, INTERFACE_HOP_COMMIT_HEAD_MISMATCH))

            # 15. v0.6 hop unknown package
            bad_pkg = copy.deepcopy(base_entries)
            bad_pkg[3]["body"]["package"] = "unknown-pkg"
            p_pkg = tmp_dir / "bad_pkg.jsonl"
            _write_jsonl(p_pkg, bad_pkg, use_jcs=True)
            cases.append(("bad_pkg", p_pkg, INTERFACE_HOP_UNKNOWN_PACKAGE))

            # 16. v0.6 contract_pin at seq 2 (not seq 1)
            pin_seq2 = copy.deepcopy(base_entries[:3])
            pin_seq2[1], pin_seq2[2] = pin_seq2[2], pin_seq2[1]
            pin_seq2[1]["seq"] = 1
            pin_seq2[1]["ts_ms"] = 1795950001000
            pin_seq2[1]["prev_hash"] = sha256_hex(jcs_bytes(pin_seq2[0]))
            pin_seq2[2]["seq"] = 2
            pin_seq2[2]["ts_ms"] = 1795950002000
            pin_seq2[2]["prev_hash"] = sha256_hex(jcs_bytes(pin_seq2[1]))
            p_pin2 = tmp_dir / "pin_seq2.jsonl"
            _write_jsonl(p_pin2, pin_seq2, use_jcs=True)
            cases.append(("pin_seq2", p_pin2, INTERFACE_CONTRACT_PIN_NOT_SEQ_1))

            for label, path, expected_code in cases:
                with self.subTest(case=label):
                    proc = _run_cli_bytes("scan", "--log", str(path), "--json")
                    self.assertEqual(proc.returncode, 20, msg=f"{label}: stdout={proc.stdout!r} stderr={proc.stderr!r}")
                    err = parse_canonical_jcs_bytes(proc.stdout.rstrip(b"\n"))
                    self.assertEqual(err["verdict"], "REJECT")
                    self.assertEqual(err["exit_code"], 20)
                    self.assertIs(err["executes"], False)
                    self.assertEqual(err["code"], expected_code)

    def test_scan_log_missing_file_returns_error_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does_not_exist.jsonl"
            proc = _run_cli_bytes("scan", "--log", str(missing), "--json")
            self.assertEqual(proc.returncode, 2)
            err = parse_canonical_jcs_bytes(proc.stdout.rstrip(b"\n"))
            self.assertEqual(err["verdict"], "ERROR")
            self.assertEqual(err["exit_code"], 2)
            self.assertIs(err["executes"], False)
            self.assertEqual(err["code"], "IO_ERROR")

    def test_contract_json_valid_with_tree_and_vectors(self):
        contract_path = Path(RUNNER_PKG_ROOT) / "contract.json"
        self.assertTrue(contract_path.is_file(), "ideas/agent-hub-runner/contract.json must exist")
        expected_vd = run_vectors()["vectors_digest"]
        contract = load_and_validate_contract(
            contract_path,
            canonical_only=True,
            verify_tree_sha=True,
            expected_vectors_digest=expected_vd,
        )
        self.assertEqual(contract["package"], "qorhub-runner")
        self.assertEqual(map_exit_code(contract, 0), "ACCEPT")
        self.assertEqual(map_exit_code(contract, 20), "REJECT")
        self.assertEqual(map_exit_code(contract, 2), "ERROR")

    def test_lf_only_and_banned_word_hygiene(self):
        pkg_root = Path(RUNNER_PKG_ROOT)
        for path in sorted(pkg_root.rglob("*")):
            if path.is_dir():
                continue
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            raw = path.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR byte found in {path.relative_to(pkg_root)}")
            text = raw.decode("utf-8")
            rel = path.relative_to(pkg_root).as_posix()
            for pat in _BANNED_PATTERNS:
                m = pat.search(text)
                self.assertIsNone(
                    m,
                    f"banned pattern {pat.pattern!r} matched {m.group(0)!r} in {rel}" if m else "",
                )


if __name__ == "__main__":
    unittest.main()
