"""Tests for qorhub.log.v0.6 writer support (contract_pin, hop, NIT-1, CLI, refusals)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from writer_test_support import (
    CANON_CREDENTIAL_ID,
    CHECKER_DIR,
    WRITER_DIR,
    ExampleProvider,
    canonical_body,
    ce,
    read_entries,
)
from qorhub_replay.checker import check_log_bytes
from qorhub_replay.strict_json import jcs_bytes, sha256_hex
from qorhub_write.writer import ConfirmPinError, SelfCheckError, UsageError, append_entry, head_of

_CONTRACT_DIR = Path(__file__).resolve().parents[3] / "ideas" / "agent-hub-contract"
if str(_CONTRACT_DIR) not in sys.path:
    sys.path.insert(0, str(_CONTRACT_DIR))

from qorhub_contract.constants import (  # noqa: E402
    BYTE_RULE_ID,
    CONTRACT_PIN_SCHEMA,
    CONTRACT_SCHEMA,
    HOP_SCHEMA,
    KEY_ID_FORMAT,
    LOG_SCHEMA_V06,
)
from qorhub_contract.vectors import load_pin_digest  # noqa: E402

PINNED_VD = load_pin_digest()
COMMIT_HEAD = "a" * 40


def _v06_contracts() -> dict[str, dict]:
    return {
        "pkg-alpha": {
            "schema": CONTRACT_SCHEMA,
            "package": "pkg-alpha",
            "tree_sha": "1" * 40,
            "consumes": [],
            "emits": ["qorhub.log.v0.6"],
            "byte_rule": BYTE_RULE_ID,
            "key_id_format": KEY_ID_FORMAT,
            "verdict_map": {"0": "ACCEPT", "10": "HOLD", "20": "REJECT"},
            "env_needs": ["clean_tree"],
            "vectors_digest": PINNED_VD,
        },
        "pkg-beta": {
            "schema": CONTRACT_SCHEMA,
            "package": "pkg-beta",
            "tree_sha": "2" * 40,
            "consumes": ["qorhub.log.v0.6"],
            "emits": ["qorhub.replay.report.v0"],
            "byte_rule": BYTE_RULE_ID,
            "key_id_format": KEY_ID_FORMAT,
            "verdict_map": {"0": "ACCEPT", "10": "HOLD", "20": "REJECT"},
            "env_needs": ["clean_tree"],
            "vectors_digest": PINNED_VD,
        },
    }


def _v06_contract_pin_body(
    trust_root_entry: dict,
    contracts: dict[str, dict],
    *,
    valid_until_ms: int = 1795959990000,
    commit_head: str = COMMIT_HEAD,
) -> dict:
    root_sha = sha256_hex(jcs_bytes(trust_root_entry))
    fields = {
        "schema": CONTRACT_PIN_SCHEMA,
        "trust_root_sha256": root_sha,
        "commit_head": commit_head,
        "nonce": "12345678" * 4,
        "valid_until_ms": valid_until_ms,
        "contracts": [
            {
                "package": "pkg-alpha",
                "contract_sha256": sha256_hex(jcs_bytes(contracts["pkg-alpha"])),
                "tree_sha": contracts["pkg-alpha"]["tree_sha"],
                "vectors_digest": contracts["pkg-alpha"]["vectors_digest"],
                "roles": [
                    {"role": "BUILDER-B", "class": "BUILDER", "key_id": ce.key_id("BUILDER-B")},
                    {"role": "SPEC-A", "class": "TEST_AUTHOR", "key_id": ce.key_id("SPEC-A")},
                ],
            },
            {
                "package": "pkg-beta",
                "contract_sha256": sha256_hex(jcs_bytes(contracts["pkg-beta"])),
                "tree_sha": contracts["pkg-beta"]["tree_sha"],
                "vectors_digest": contracts["pkg-beta"]["vectors_digest"],
                "roles": [
                    {"role": "REVIEWER-A", "class": "REVIEWER", "key_id": ce.key_id("REVIEWER-A")},
                ],
            },
        ],
    }
    fields_digest = sha256_hex(jcs_bytes(fields))
    dig_bytes = bytes.fromhex(fields_digest)
    cdj = json.dumps(
        {
            "type": "webauthn.get",
            "challenge": base64.urlsafe_b64encode(dig_bytes).rstrip(b"=").decode("ascii"),
            "origin": ce.ORIGIN,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    ad = hashlib.sha256(ce.RP.encode("utf-8")).digest() + b"\x05" + (1).to_bytes(4, "big")
    sig = ce.ed_sign(ce.OWNER_SEED, ad + hashlib.sha256(cdj).digest())
    return {
        "fields": fields,
        "fields_digest": fields_digest,
        "webauthn": {
            "credential_id": CANON_CREDENTIAL_ID,
            "alg": -8,
            "authenticator_data": base64.urlsafe_b64encode(ad).rstrip(b"=").decode("ascii"),
            "client_data_json": base64.urlsafe_b64encode(cdj).rstrip(b"=").decode("ascii"),
            "signature": base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii"),
        },
    }


def _v06_hop_body(
    package: str,
    contract_obj: dict,
    input_head: str,
    *,
    commit_head: str = COMMIT_HEAD,
    consumed_schema: str | None = None,
    emitted_schema: str | None = None,
    byte_rule: str = BYTE_RULE_ID,
    output_digest: str | None = None,
    exit_code: int = 0,
    verdict: str = "ACCEPT",
) -> dict:
    return {
        "schema": HOP_SCHEMA,
        "package": package,
        "contract_sha256": sha256_hex(jcs_bytes(contract_obj)),
        "input_head": input_head,
        "commit_head": commit_head,
        "consumed_schema": consumed_schema,
        "emitted_schema": emitted_schema,
        "byte_rule": byte_rule,
        "key_id_format": KEY_ID_FORMAT,
        "output_digest": output_digest or sha256_hex(f"hop-out-{package}-{input_head}".encode()),
        "exit_code": exit_code,
        "verdict": verdict,
        "vectors_digest": PINNED_VD,
    }


def _init_v06(path: Path) -> tuple[str, str]:
    tr_body = canonical_body("trust_root", ce.specs()[0][4]([]))
    args = dict(
        role="BROKER",
        entry_type="trust_root",
        task_id=ce.T,
        body=tr_body,
        key_provider=ExampleProvider(),
        ts_ms=ce.specs()[0][3],
        idempotency_key="0" * 64,
        allow_example_keys=True,
        schema_version=LOG_SCHEMA_V06,
    )
    try:
        append_entry(path, **args)
    except ConfirmPinError as exc:
        pin = exc.candidate_pin
    res = append_entry(path, confirm_pin=pin, **args)
    return pin, res["head"]


class V06WriterTests(unittest.TestCase):
    def setUp(self):
        self.contracts = _v06_contracts()
        self.manifests = {k: v["tree_sha"] for k, v in self.contracts.items()}

    def test_v06_contract_pin_and_hops_roundtrip_accepts(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "v06.jsonl"
            pin, head0 = _init_v06(path)
            entries = read_entries(path)
            self.assertEqual(entries[0]["schema_version"], LOG_SCHEMA_V06)

            pin_body = _v06_contract_pin_body(entries[0], self.contracts)
            res_pin = append_entry(
                path,
                role="BROKER",
                entry_type="contract_pin",
                task_id=ce.T,
                body=pin_body,
                key_provider=ExampleProvider(),
                ts_ms=1795950000100,
                idempotency_key="1" * 64,
                require_head=head0,
                allow_example_keys=True,
                contracts=self.contracts,
                tree_manifests=self.manifests,
            )
            self.assertEqual(res_pin["seq"], 1)

            hop1_body = _v06_hop_body(
                "pkg-alpha",
                self.contracts["pkg-alpha"],
                res_pin["head"],
                consumed_schema=None,
                emitted_schema="qorhub.log.v0.6",
            )
            res_h1 = append_entry(
                path,
                role="BUILDER-B",
                entry_type="hop",
                task_id=ce.T,
                body=hop1_body,
                key_provider=ExampleProvider(),
                ts_ms=1795950000200,
                idempotency_key="2" * 64,
                require_head=res_pin["head"],
                allow_example_keys=True,
                contracts=self.contracts,
                tree_manifests=self.manifests,
            )
            self.assertEqual(res_h1["seq"], 2)

            hop2_body = _v06_hop_body(
                "pkg-beta",
                self.contracts["pkg-beta"],
                hop1_body["output_digest"],
                consumed_schema="qorhub.log.v0.6",
                emitted_schema="qorhub.replay.report.v0",
            )
            res_h2 = append_entry(
                path,
                role="REVIEWER-A",
                entry_type="hop",
                task_id=ce.T,
                body=hop2_body,
                key_provider=ExampleProvider(),
                ts_ms=1795950000300,
                idempotency_key="3" * 64,
                require_head=res_h1["head"],
                allow_example_keys=True,
                contracts=self.contracts,
                tree_manifests=self.manifests,
            )
            self.assertEqual(res_h2["seq"], 3)
            self.assertEqual(head_of(path), res_h2["head"])

            raw = path.read_bytes()
            rep, code = check_log_bytes(
                raw,
                trust_root_pin=pin,
                mode="v0.5-canonical",
                optional_checks="none",
                contracts=self.contracts,
                tree_manifests=self.manifests,
            )
            self.assertEqual(code, 0, rep)
            self.assertEqual(rep["verdict"], "ACCEPT")

            # Prefix cuts (seq 0 only, seq 0..1) must return INCOMPLETE (12)
            lines = raw[:-1].split(b"\n")
            for cut in (1, 2):
                p_rep, p_code = check_log_bytes(
                    b"\n".join(lines[:cut]) + b"\n",
                    trust_root_pin=pin,
                    mode="v0.5-canonical",
                    optional_checks="none",
                    contracts=self.contracts,
                    tree_manifests=self.manifests,
                )
                self.assertEqual(p_code, 12, p_rep)

    def test_v06_full_task_lifecycle_plus_hop_accepts(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "v06_full.jsonl"
            pin, head = _init_v06(path)
            entries = read_entries(path)
            pin_body = _v06_contract_pin_body(
                entries[0],
                self.contracts,
                valid_until_ms=1795959990000,
                commit_head=ce.BUILD,
            )
            res_pin = append_entry(
                path,
                role="BROKER",
                entry_type="contract_pin",
                task_id=ce.T,
                body=pin_body,
                key_provider=ExampleProvider(),
                ts_ms=1795949995000,
                idempotency_key="a0" * 32,
                require_head=head,
                allow_example_keys=True,
                contracts=self.contracts,
                tree_manifests=self.manifests,
            )
            head = res_pin["head"]

            attempts = {}
            for entry_type, role, lease, ts_ms, body_fn in ce.specs()[1:]:
                cur_entries = read_entries(path)
                body = canonical_body(entry_type, body_fn(cur_entries))
                key = (entry_type, lease)
                attempts[key] = attempts.get(key, 0) + 1
                idem = ce.idem(ce.T, entry_type, lease, attempts[key])
                res = append_entry(
                    path,
                    role=role,
                    entry_type=entry_type,
                    task_id=ce.T,
                    body=body,
                    key_provider=ExampleProvider(),
                    ts_ms=ts_ms,
                    idempotency_key=idem,
                    lease_id=lease,
                    require_head=head,
                    allow_example_keys=True,
                    contracts=self.contracts,
                    tree_manifests=self.manifests,
                )
                head = res["head"]

            hop_body = _v06_hop_body(
                "pkg-alpha",
                self.contracts["pkg-alpha"],
                head,
                commit_head=ce.BUILD,
                consumed_schema=None,
                emitted_schema="qorhub.log.v0.6",
            )
            append_entry(
                path,
                role="SPEC-A",
                entry_type="hop",
                task_id=ce.T,
                body=hop_body,
                key_provider=ExampleProvider(),
                ts_ms=1795953700000,
                idempotency_key="f1" * 32,
                require_head=head,
                allow_example_keys=True,
                contracts=self.contracts,
                tree_manifests=self.manifests,
            )

            rep, code = check_log_bytes(
                path.read_bytes(),
                trust_root_pin=pin,
                mode="v0.6-canonical",
                optional_checks="none",
                contracts=self.contracts,
                tree_manifests=self.manifests,
            )
            self.assertEqual(code, 0, rep)
            self.assertEqual(rep["verdict"], "ACCEPT")

    def test_v06_writer_refusals_before_sign_and_before_write(self):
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
            # 1) v0.5 log refuses contract_pin
            v05_path = Path(d) / "v05.jsonl"
            tr_body = canonical_body("trust_root", ce.specs()[0][4]([]))
            tr_args = dict(
                role="BROKER",
                entry_type="trust_root",
                task_id=ce.T,
                body=tr_body,
                key_provider=ExampleProvider(),
                ts_ms=ce.specs()[0][3],
                idempotency_key="0" * 64,
                allow_example_keys=True,
            )
            try:
                append_entry(v05_path, **tr_args)
            except ConfirmPinError as exc:
                v05_pin = exc.candidate_pin
            v05_head = append_entry(v05_path, confirm_pin=v05_pin, **tr_args)["head"]
            pin_body_v05 = _v06_contract_pin_body(read_entries(v05_path)[0], self.contracts)
            with self.assertRaises(UsageError):
                append_entry(
                    v05_path,
                    role="BROKER",
                    entry_type="contract_pin",
                    task_id=ce.T,
                    body=pin_body_v05,
                    key_provider=ExampleProvider(),
                    ts_ms=1795950000100,
                    idempotency_key="1" * 64,
                    require_head=v05_head,
                    allow_example_keys=True,
                )

            # 2) v0.6 pre-sign & pre-write refusals
            path = Path(d) / "v06.jsonl"
            _, head0 = _init_v06(path)
            tr_entry = read_entries(path)[0]
            before = path.read_bytes()

            # ES256 contract_pin refused before sign
            pin_es256 = _v06_contract_pin_body(tr_entry, self.contracts)
            pin_es256["webauthn"]["alg"] = -7
            p = CountingProvider()
            with self.assertRaises(UsageError):
                append_entry(
                    path,
                    role="BROKER",
                    entry_type="contract_pin",
                    task_id=ce.T,
                    body=pin_es256,
                    key_provider=p,
                    ts_ms=1795950000100,
                    idempotency_key="2" * 64,
                    require_head=head0,
                    allow_example_keys=True,
                )
            self.assertEqual(p.sign_calls, 0)
            self.assertEqual(path.read_bytes(), before)

            # Expired contract_pin refused before sign
            pin_exp = _v06_contract_pin_body(tr_entry, self.contracts, valid_until_ms=1795950000050)
            p = CountingProvider()
            with self.assertRaises(SelfCheckError) as cm:
                append_entry(
                    path,
                    role="BROKER",
                    entry_type="contract_pin",
                    task_id=ce.T,
                    body=pin_exp,
                    key_provider=p,
                    ts_ms=1795950000100,
                    idempotency_key="3" * 64,
                    require_head=head0,
                    allow_example_keys=True,
                )
            self.assertEqual(cm.exception.exit_code, 20)
            self.assertEqual(p.sign_calls, 0)
            self.assertEqual(path.read_bytes(), before)

            # Valid contract_pin at seq 1 (valid_until_ms = 1795950000500)
            pin_ok = _v06_contract_pin_body(tr_entry, self.contracts, valid_until_ms=1795950000500)
            head1 = append_entry(
                path,
                role="BROKER",
                entry_type="contract_pin",
                task_id=ce.T,
                body=pin_ok,
                key_provider=ExampleProvider(),
                ts_ms=1795950000100,
                idempotency_key="4" * 64,
                require_head=head0,
                allow_example_keys=True,
            )["head"]
            before1 = path.read_bytes()

            # Unmapped role on hop refused before sign
            hop_good = _v06_hop_body("pkg-alpha", self.contracts["pkg-alpha"], head1)
            p = CountingProvider()
            with self.assertRaises(UsageError):
                append_entry(
                    path,
                    role="UNKNOWN-ROLE",
                    entry_type="hop",
                    task_id=ce.T,
                    body=hop_good,
                    key_provider=p,
                    ts_ms=1795950000200,
                    idempotency_key="5" * 64,
                    require_head=head1,
                    allow_example_keys=True,
                )
            self.assertEqual(p.sign_calls, 0)

            # Bad byte_rule on hop refused before sign
            hop_bad_br = _v06_hop_body(
                "pkg-alpha", self.contracts["pkg-alpha"], head1, byte_rule="json-sort-keys"
            )
            p = CountingProvider()
            with self.assertRaises(UsageError):
                append_entry(
                    path,
                    role="BUILDER-B",
                    entry_type="hop",
                    task_id=ce.T,
                    body=hop_bad_br,
                    key_provider=p,
                    ts_ms=1795950000200,
                    idempotency_key="6" * 64,
                    require_head=head1,
                    allow_example_keys=True,
                )
            self.assertEqual(p.sign_calls, 0)

            # Hop after valid_until_ms refused by checker self-check before write
            with self.assertRaises(SelfCheckError) as cm_exp:
                append_entry(
                    path,
                    role="BUILDER-B",
                    entry_type="hop",
                    task_id=ce.T,
                    body=hop_good,
                    key_provider=ExampleProvider(),
                    ts_ms=1795950000501,
                    idempotency_key="7" * 64,
                    require_head=head1,
                    allow_example_keys=True,
                )
            self.assertEqual(cm_exp.exception.exit_code, 20)
            self.assertEqual(path.read_bytes(), before1)

            # Hop with input_head not on spine refused before write
            hop_bad_spine = _v06_hop_body("pkg-alpha", self.contracts["pkg-alpha"], "1:" + "f" * 64)
            with self.assertRaises(SelfCheckError) as cm_sp:
                append_entry(
                    path,
                    role="BUILDER-B",
                    entry_type="hop",
                    task_id=ce.T,
                    body=hop_bad_spine,
                    key_provider=ExampleProvider(),
                    ts_ms=1795950000200,
                    idempotency_key="8" * 64,
                    require_head=head1,
                    allow_example_keys=True,
                )
            self.assertEqual(cm_sp.exception.exit_code, 20)
            self.assertEqual(path.read_bytes(), before1)

            # Explicit v0.5 schema_version mismatch with existing v0.6 log refused
            with self.assertRaises(UsageError):
                append_entry(
                    path,
                    role="BUILDER-B",
                    entry_type="hop",
                    task_id=ce.T,
                    body=hop_good,
                    key_provider=ExampleProvider(),
                    ts_ms=1795950000200,
                    idempotency_key="9" * 64,
                    require_head=head1,
                    allow_example_keys=True,
                    schema_version="qorhub.log.v0.5",
                )

    def test_v06_cli_init_pin_and_hop(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            log = base / "v06_cli.jsonl"
            provider = base / "cli_provider.py"
            provider.write_text(
                "from writer_test_support import ExampleProvider\n"
                "_p=ExampleProvider()\n"
                "def key_id(role): return _p.key_id(role)\n"
                "def sign(role,message): return _p.sign(role,message)\n",
                encoding="utf-8",
            )
            tr_body = canonical_body("trust_root", ce.specs()[0][4]([]))
            tr_file = base / "tr.json"
            tr_file.write_bytes(jcs_bytes(tr_body))
            env = os.environ.copy()
            env["PYTHONPATH"] = os.pathsep.join(
                [str(WRITER_DIR / "tests"), str(WRITER_DIR), str(CHECKER_DIR), str(_CONTRACT_DIR)]
            )
            init_cmd = [
                sys.executable,
                "-m",
                "qorhub_write",
                "init",
                "--log",
                str(log),
                "--body-file",
                str(tr_file),
                "--key-provider",
                "cli_provider",
                "--ts-ms",
                str(ce.specs()[0][3]),
                "--idempotency-key",
                "0" * 64,
                "--task-id",
                ce.T,
                "--schema-version",
                LOG_SCHEMA_V06,
                "--allow-example-keys",
            ]
            p1 = subprocess.run(init_cmd + ["--confirm-pin", "1" * 64], cwd=base, env=env, capture_output=True)
            self.assertEqual(p1.returncode, 20)
            pin = p1.stdout.decode().splitlines()[0]
            p2 = subprocess.run(init_cmd + ["--confirm-pin", pin], cwd=base, env=env, capture_output=True)
            self.assertEqual(p2.returncode, 0, p2.stderr.decode())
            head0 = p2.stdout.decode().splitlines()[1]

            pin_body = _v06_contract_pin_body(read_entries(log)[0], self.contracts)
            pin_file = base / "pin.json"
            pin_file.write_bytes(jcs_bytes(pin_body))
            p3 = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "qorhub_write",
                    "append",
                    "--log",
                    str(log),
                    "--body-file",
                    str(pin_file),
                    "--key-provider",
                    "cli_provider",
                    "--ts-ms",
                    "1795950000100",
                    "--idempotency-key",
                    "1" * 64,
                    "--task-id",
                    ce.T,
                    "--role",
                    "BROKER",
                    "--entry-type",
                    "contract_pin",
                    "--require-head",
                    head0,
                    "--allow-example-keys",
                ],
                cwd=base,
                env=env,
                capture_output=True,
            )
            self.assertEqual(p3.returncode, 0, p3.stderr.decode())
            head1 = p3.stdout.decode().strip()

            hop_body = _v06_hop_body("pkg-alpha", self.contracts["pkg-alpha"], head1)
            hop_file = base / "hop.json"
            hop_file.write_bytes(jcs_bytes(hop_body))
            p4 = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "qorhub_write",
                    "append",
                    "--log",
                    str(log),
                    "--body-file",
                    str(hop_file),
                    "--key-provider",
                    "cli_provider",
                    "--ts-ms",
                    "1795950000200",
                    "--idempotency-key",
                    "2" * 64,
                    "--task-id",
                    ce.T,
                    "--role",
                    "BUILDER-B",
                    "--entry-type",
                    "hop",
                    "--require-head",
                    head1,
                    "--allow-example-keys",
                ],
                cwd=base,
                env=env,
                capture_output=True,
            )
            self.assertEqual(p4.returncode, 0, p4.stderr.decode())
            rep, code = check_log_bytes(
                log.read_bytes(),
                trust_root_pin=pin,
                optional_checks="none",
                contracts=self.contracts,
                tree_manifests=self.manifests,
            )
            self.assertEqual(code, 0, rep)
            self.assertEqual(rep["verdict"], "ACCEPT")


if __name__ == "__main__":
    unittest.main()
