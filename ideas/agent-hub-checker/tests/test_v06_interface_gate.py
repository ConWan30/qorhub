"""Tests and fixture generator/verifier for qorhub.log.v0.6 INTERFACE gate & NIT-1."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_TESTS_DIR = str(Path(__file__).resolve().parent)
_PKG_ROOT = str(Path(__file__).resolve().parents[1])
_CONTRACT_ROOT = str(Path(__file__).resolve().parents[2] / "agent-hub-contract")
for _p in (_PKG_ROOT, _TESTS_DIR, _CONTRACT_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from qorhub_contract.constants import (  # noqa: E402
    BYTE_RULE_ID,
    CONTRACT_PIN_SCHEMA,
    CONTRACT_SCHEMA,
    HOP_SCHEMA,
    INTERFACE_CONTRACT_PIN_BAD_SIG,
    INTERFACE_CONTRACT_PIN_EMPTY_ROLES,
    INTERFACE_CONTRACT_PIN_EXPIRED,
    INTERFACE_CONTRACT_PIN_INVALID,
    INTERFACE_CONTRACT_PIN_MISSING,
    INTERFACE_CONTRACT_PIN_NOT_SEQ_1,
    INTERFACE_CONTRACT_STALE_TREE_SHA,
    INTERFACE_HOP_BYTE_RULE_MISMATCH,
    INTERFACE_HOP_COMMIT_HEAD_MISMATCH,
    INTERFACE_HOP_CONTRACT_MISMATCH,
    INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE,
    INTERFACE_HOP_KEY_ID_FORMAT_MISMATCH,
    INTERFACE_HOP_SCHEMA_UNEMITTED,
    INTERFACE_HOP_UNKNOWN_PACKAGE,
    INTERFACE_HOP_VERDICT_MISMATCH,
    INTERFACE_ROLE_KEY_MISMATCH,
    INTERFACE_SECOND_CONTRACT_PIN,
    INTERFACE_VECTORS_DIGEST_MISMATCH,
    KEY_ID_FORMAT,
    LOG_SCHEMA_V06,
    ContractError,
)
from qorhub_contract.strict_jcs import jcs_bytes, sha256_hex  # noqa: E402
from qorhub_contract.tree import compute_tree_sha  # noqa: E402
from qorhub_contract.vectors import load_pin_digest  # noqa: E402

from qorhub_replay.__main__ import main as cli_main  # noqa: E402
from qorhub_replay.checker import check_log_bytes  # noqa: E402
from qorhub_replay.interface_gate import (  # noqa: E402
    evaluate_interface_gate,
    resolve_role_class,
    validate_v06_entry_syntax,
)
from test_v04_parity import _load_v04_module  # noqa: E402

V06_FIX_DIR = Path(__file__).resolve().parent / "fixtures" / "v06"
PINNED_VD = load_pin_digest()
CANON_CRED_ID = "RXhhbXBsZUNyZWQx"
COMMIT_HEAD = "a" * 40


def _fixture_contracts() -> dict[str, dict]:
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


def _sign_v06(ce, entry_without_sig: dict, role_for_key: str | None = None) -> dict:
    e = dict(entry_without_sig)
    unsigned = b"qorhub.log.v0.6\x00" + jcs_bytes(e)
    seed_role = role_for_key or e["role"]
    e["sig"] = ce.ed_sign(ce.seed(seed_role), unsigned).hex()
    return e


def _webauthn_assertion(ce, fields_obj: dict, *, bad_sig: bool = False) -> tuple[str, dict]:
    fields_digest = sha256_hex(jcs_bytes(fields_obj))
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
    seed = hashlib.sha256(b"not-the-owner").digest() if bad_sig else ce.OWNER_SEED
    sig = ce.ed_sign(seed, ad + hashlib.sha256(cdj).digest())
    return fields_digest, {
        "credential_id": CANON_CRED_ID,
        "alg": -8,
        "authenticator_data": base64.urlsafe_b64encode(ad).rstrip(b"=").decode("ascii"),
        "client_data_json": base64.urlsafe_b64encode(cdj).rstrip(b"=").decode("ascii"),
        "signature": base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii"),
    }


def _trust_root_v06(ce, *, extra_roles: list[dict] | None = None) -> dict:
    body = ce.trust_root_body()
    body["owner_credentials"][0]["credential_id"] = CANON_CRED_ID
    if extra_roles:
        body["roles"] = list(body["roles"]) + list(extra_roles)
    return _sign_v06(
        ce,
        {
            "schema_version": LOG_SCHEMA_V06,
            "seq": 0,
            "ts_ms": 1795950000000,
            "entry_type": "trust_root",
            "task_id": "TASK-V06",
            "role": "BROKER",
            "key_id": ce.key_id("BROKER"),
            "idempotency_key": sha256_hex(b"v06-tr"),
            "lease_id": None,
            "prev_hash": "0" * 64,
            "body": body,
        },
    )


def _contract_pin_v06(
    ce,
    root_entry: dict,
    contracts: dict[str, dict],
    *,
    seq: int = 1,
    ts_ms: int = 1795950001000,
    prev_hash: str | None = None,
    valid_until_ms: int = 1795959990000,
    commit_head: str = COMMIT_HEAD,
    vectors_digest_override: str | None = None,
    empty_roles: bool = False,
    bad_webauthn: bool = False,
    role: str = "BROKER",
    seed_role: str | None = None,
    key_id_override: str | None = None,
    trust_root_sha_override: str | None = None,
    fields_digest_override: str | None = None,
) -> dict:
    root_sha = sha256_hex(jcs_bytes(root_entry))
    c_alpha = contracts["pkg-alpha"]
    c_beta = contracts["pkg-beta"]
    roles_alpha = (
        []
        if empty_roles
        else [
            {"role": "BUILDER-B", "class": "BUILDER", "key_id": ce.key_id("BUILDER-B")},
            {"role": "SPEC-A", "class": "TEST_AUTHOR", "key_id": ce.key_id("SPEC-A")},
        ]
    )
    roles_beta = [
        {"role": "REVIEWER-A", "class": "REVIEWER", "key_id": ce.key_id("REVIEWER-A")},
        {"role": "GATE", "class": "GATE", "key_id": ce.key_id("GATE")},
    ]
    fields = {
        "schema": CONTRACT_PIN_SCHEMA,
        "trust_root_sha256": trust_root_sha_override or root_sha,
        "commit_head": commit_head,
        "nonce": "a1b2c3d4" * 4,
        "valid_until_ms": valid_until_ms,
        "contracts": [
            {
                "package": "pkg-alpha",
                "contract_sha256": sha256_hex(jcs_bytes(c_alpha)),
                "tree_sha": c_alpha["tree_sha"],
                "vectors_digest": vectors_digest_override or c_alpha["vectors_digest"],
                "roles": roles_alpha,
            },
            {
                "package": "pkg-beta",
                "contract_sha256": sha256_hex(jcs_bytes(c_beta)),
                "tree_sha": c_beta["tree_sha"],
                "vectors_digest": vectors_digest_override or c_beta["vectors_digest"],
                "roles": roles_beta,
            },
        ],
    }
    f_dig, wa = _webauthn_assertion(ce, fields, bad_sig=bad_webauthn)
    return _sign_v06(
        ce,
        {
            "schema_version": LOG_SCHEMA_V06,
            "seq": seq,
            "ts_ms": ts_ms,
            "entry_type": "contract_pin",
            "task_id": "TASK-V06",
            "role": role,
            "key_id": key_id_override or ce.key_id(seed_role or role),
            "idempotency_key": sha256_hex(f"v06-pin-{seq}".encode()),
            "lease_id": None,
            "prev_hash": prev_hash or root_sha,
            "body": {
                "fields": fields,
                "fields_digest": fields_digest_override or f_dig,
                "webauthn": wa,
            },
        },
        role_for_key=seed_role or role,
    )


def _hop_v06(
    ce,
    prev_entry: dict,
    *,
    seq: int,
    ts_ms: int,
    role: str,
    package: str,
    contract_obj: dict,
    input_head: str,
    commit_head: str = COMMIT_HEAD,
    consumed_schema: str | None = None,
    emitted_schema: str | None = None,
    byte_rule: str = BYTE_RULE_ID,
    key_id_format: str = KEY_ID_FORMAT,
    output_digest: str | None = None,
    exit_code: int = 0,
    verdict: str = "ACCEPT",
    vectors_digest: str = PINNED_VD,
    contract_sha_override: str | None = None,
    seed_role: str | None = None,
    key_id_override: str | None = None,
    task_id: str = "TASK-V06",
) -> dict:
    return _sign_v06(
        ce,
        {
            "schema_version": LOG_SCHEMA_V06,
            "seq": seq,
            "ts_ms": ts_ms,
            "entry_type": "hop",
            "task_id": task_id,
            "role": role,
            "key_id": key_id_override or ce.key_id(seed_role or role),
            "idempotency_key": sha256_hex(f"v06-hop-{seq}-{package}".encode()),
            "lease_id": None,
            "prev_hash": sha256_hex(jcs_bytes(prev_entry)),
            "body": {
                "schema": HOP_SCHEMA,
                "package": package,
                "contract_sha256": contract_sha_override or sha256_hex(jcs_bytes(contract_obj)),
                "input_head": input_head,
                "commit_head": commit_head,
                "consumed_schema": consumed_schema,
                "emitted_schema": emitted_schema,
                "byte_rule": byte_rule,
                "key_id_format": key_id_format,
                "output_digest": output_digest or sha256_hex(f"out-{seq}".encode()),
                "exit_code": exit_code,
                "verdict": verdict,
                "vectors_digest": vectors_digest,
            },
        },
        role_for_key=seed_role or role,
    )


def _to_log_bytes(entries: list[dict]) -> tuple[bytes, str]:
    raw = b"\n".join(jcs_bytes(e) for e in entries) + b"\n"
    pin = sha256_hex(jcs_bytes(entries[0]))
    return raw, pin


def _build_happy_entries(ce, contracts: dict[str, dict]) -> list[dict]:
    tr = _trust_root_v06(ce)
    pin = _contract_pin_v06(ce, tr, contracts)
    pin_head = f"1:{sha256_hex(jcs_bytes(pin))}"
    hop1 = _hop_v06(
        ce,
        pin,
        seq=2,
        ts_ms=1795950002000,
        role="BUILDER-B",
        package="pkg-alpha",
        contract_obj=contracts["pkg-alpha"],
        input_head=pin_head,
        consumed_schema=None,
        emitted_schema="qorhub.log.v0.6",
    )
    hop2 = _hop_v06(
        ce,
        hop1,
        seq=3,
        ts_ms=1795950003000,
        role="REVIEWER-A",
        package="pkg-beta",
        contract_obj=contracts["pkg-beta"],
        input_head=hop1["body"]["output_digest"],
        consumed_schema="qorhub.log.v0.6",
        emitted_schema="qorhub.replay.report.v0",
    )
    return [tr, pin, hop1, hop2]


def _load_fixture_bytes(name: str) -> tuple[bytes, str]:
    raw = (V06_FIX_DIR / name).read_bytes()
    assert b"\r" not in raw, f"CRLF found in fixture {name}"
    head_line = raw.split(b"\n", 1)[0]
    return raw, sha256_hex(head_line)


_UNSET = object()


class TestV06InterfaceGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ce = _load_v04_module()
        cls.contracts = _fixture_contracts()
        cls.manifests = {k: v["tree_sha"] for k, v in cls.contracts.items()}

    def _check(
        self,
        entries_or_raw,
        *,
        contracts=_UNSET,
        manifests=_UNSET,
        check_tree_sha=None,
        repo_root=None,
        package_paths=None,
    ):
        if isinstance(entries_or_raw, list):
            raw, pin = _to_log_bytes(entries_or_raw)
        else:
            raw, pin = entries_or_raw
        eff_contracts = self.contracts if contracts is _UNSET else contracts
        if manifests is _UNSET:
            eff_manifests = self.manifests if (repo_root is None and package_paths is None) else None
        else:
            eff_manifests = manifests
        return check_log_bytes(
            raw,
            trust_root_pin=pin,
            mode="v0.5-canonical",
            optional_checks="none",
            contracts=eff_contracts,
            tree_manifests=eff_manifests,
            check_tree_sha=check_tree_sha,
            repo_root=repo_root,
            package_paths=package_paths,
        )

    def test_v06_happy_fixture_and_nit1_mapped_roles_accept(self):
        raw, pin = _load_fixture_bytes("happy-v06.jsonl")
        rep, code = self._check((raw, pin))
        self.assertEqual(code, 0, rep)
        self.assertEqual(rep["verdict"], "ACCEPT")
        self.assertEqual(rep["checks_not_run"], [])
        self.assertEqual(len(rep["webauthn_assertions"]), 1)

        # Boundary: hop.ts_ms == valid_until_ms passes cleanly, and default mode (without --optional-checks none) works too.
        tr = _trust_root_v06(self.ce)
        pin_e = _contract_pin_v06(self.ce, tr, self.contracts, valid_until_ms=1795950002000)
        hop_eq = _hop_v06(
            self.ce,
            pin_e,
            seq=2,
            ts_ms=1795950002000,
            role="SPEC-A",
            package="pkg-alpha",
            contract_obj=self.contracts["pkg-alpha"],
            input_head=f"0:{sha256_hex(jcs_bytes(tr))}",
            consumed_schema=None,
            emitted_schema="qorhub.log.v0.6",
        )
        rep_eq, code_eq = self._check([tr, pin_e, hop_eq])
        self.assertEqual(code_eq, 0, rep_eq)
        self.assertEqual(rep_eq["verdict"], "ACCEPT")

        # Default mode (v0.4-compat) also accepts v0.6 canonical logs when optional_checks="none".
        raw_eq, pin_eq = _to_log_bytes([tr, pin_e, hop_eq])
        rep_def, code_def = check_log_bytes(
            raw_eq,
            trust_root_pin=pin_eq,
            optional_checks="none",
            contracts=self.contracts,
            tree_manifests=self.manifests,
        )
        self.assertEqual(code_def, 0, rep_def)

    def test_all_7_negative_fixtures_plus_expiry_empty_roles_and_nit1(self):
        cases = [
            ("neg-1-input-head-not-on-spine.jsonl", INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE),
            ("neg-2-commit-head-mismatch.jsonl", INTERFACE_HOP_COMMIT_HEAD_MISMATCH),
            ("neg-3-schema-unemitted.jsonl", INTERFACE_HOP_SCHEMA_UNEMITTED),
            ("neg-4a-byte-rule-mismatch.jsonl", INTERFACE_HOP_BYTE_RULE_MISMATCH),
            ("neg-4b-key-id-format-mismatch.jsonl", INTERFACE_HOP_KEY_ID_FORMAT_MISMATCH),
            ("neg-5a-verdict-mismatch.jsonl", INTERFACE_HOP_VERDICT_MISMATCH),
            ("neg-5b-unmapped-exit-code.jsonl", INTERFACE_HOP_VERDICT_MISMATCH),
            ("neg-6-stale-tree-sha.jsonl", INTERFACE_CONTRACT_STALE_TREE_SHA),
            ("neg-7-vectors-digest-mismatch.jsonl", INTERFACE_VECTORS_DIGEST_MISMATCH),
            ("neg-pin-expired.jsonl", INTERFACE_CONTRACT_PIN_EXPIRED),
            ("neg-pin-empty-roles.jsonl", INTERFACE_CONTRACT_PIN_EMPTY_ROLES),
            ("nit1-unmapped-role-refuse.jsonl", INTERFACE_ROLE_KEY_MISMATCH),
        ]
        for fname, expected_code in cases:
            with self.subTest(fixture=fname, expected=expected_code):
                raw, pin = _load_fixture_bytes(fname)
                rep, code = self._check((raw, pin))
                self.assertEqual(code, 20, f"{fname}: got {rep}")
                self.assertEqual(rep["verdict"], "REJECT")
                self.assertIsNotNone(rep["reject"])
                self.assertEqual(rep["reject"]["code"], expected_code)

        # Mapped NIT-1 fixture returns ACCEPT (0)
        raw_ok, pin_ok = _load_fixture_bytes("nit1-mapped-role-accept.jsonl")
        rep_ok, code_ok = self._check((raw_ok, pin_ok))
        self.assertEqual(code_ok, 0, rep_ok)
        self.assertEqual(rep_ok["verdict"], "ACCEPT")

    def test_nit1_role_resolution_helper_mapped_accept_and_unmapped_refuse(self):
        tr_body = self.ce.trust_root_body()
        for role_name, expected_cls in (
            ("BUILDER-B", "BUILDER"),
            ("REVIEWER-A", "REVIEWER"),
            ("SPEC-A", "TEST_AUTHOR"),
            ("ARBITER-D", "ARBITER"),
            ("BROKER", "BROKER"),
        ):
            self.assertEqual(
                resolve_role_class(role_name, self.ce.key_id(role_name), tr_body),
                expected_cls,
            )

        for bad_role in ("UNKNOWN-ROLE", "WORKER", "OWNER"):
            with self.assertRaises(ContractError) as ctx:
                resolve_role_class(bad_role, self.ce.key_id("BUILDER-B"), tr_body)
            self.assertEqual(ctx.exception.code, INTERFACE_ROLE_KEY_MISMATCH)

        # Role present in trust_root, but missing from pinned contract's roles[] -> INTERFACE_ROLE_KEY_MISMATCH
        tr = _trust_root_v06(self.ce)
        pin_e = _contract_pin_v06(self.ce, tr, self.contracts)
        hop_unlisted = _hop_v06(
            self.ce,
            pin_e,
            seq=2,
            ts_ms=1795950002000,
            role="GATE",
            package="pkg-alpha",
            contract_obj=self.contracts["pkg-alpha"],
            input_head=f"1:{sha256_hex(jcs_bytes(pin_e))}",
        )
        rep, code = self._check([tr, pin_e, hop_unlisted])
        self.assertEqual(code, 20)
        self.assertEqual(rep["reject"]["code"], INTERFACE_ROLE_KEY_MISMATCH)

        # contract_pin signed by BUILDER-B (not BROKER) -> INTERFACE_ROLE_KEY_MISMATCH
        bad_pin = _contract_pin_v06(self.ce, tr, self.contracts, role="BUILDER-B")
        rep_p, code_p = self._check([tr, bad_pin])
        self.assertEqual(code_p, 20)
        self.assertEqual(rep_p["reject"]["code"], INTERFACE_ROLE_KEY_MISMATCH)

    def test_interface_gate_additional_edge_cases(self):
        tr = _trust_root_v06(self.ce)
        pin_e = _contract_pin_v06(self.ce, tr, self.contracts)
        pin_head = f"1:{sha256_hex(jcs_bytes(pin_e))}"

        # 1) Missing contract_pin in multi-entry v0.6 log -> INTERFACE_CONTRACT_PIN_MISSING
        hop_no_pin = _hop_v06(
            self.ce,
            tr,
            seq=1,
            ts_ms=1795950001000,
            role="BUILDER-B",
            package="pkg-alpha",
            contract_obj=self.contracts["pkg-alpha"],
            input_head=f"0:{sha256_hex(jcs_bytes(tr))}",
        )
        # Note: validate_hop_entry requires seq >= 2, so test with task_open at seq 1 + hop at seq 2
        topen = _sign_v06(
            self.ce,
            {
                "schema_version": LOG_SCHEMA_V06,
                "seq": 1,
                "ts_ms": 1795950001000,
                "entry_type": "task_open",
                "task_id": "TASK-V06",
                "role": "MANAGER",
                "key_id": self.ce.key_id("MANAGER"),
                "idempotency_key": sha256_hex(b"open-nopin"),
                "lease_id": None,
                "prev_hash": sha256_hex(jcs_bytes(tr)),
                "body": {
                    "repo": "org/repo",
                    "base_commit": "1" * 40,
                    "spend_cap_cents": 0,
                    "author_role": "SPEC-A",
                    "task_kind": "BUGFIX",
                    "title_sha256": "a" * 64,
                    "reviewer_rule": {"differ_role": True, "differ_session": True, "differ_vendor": True},
                },
            },
        )
        rep_m, code_m = self._check([tr, topen])
        self.assertEqual(code_m, 20)
        self.assertEqual(rep_m["reject"]["code"], INTERFACE_CONTRACT_PIN_MISSING)

        # 2) contract_pin at seq != 1 -> INTERFACE_CONTRACT_PIN_NOT_SEQ_1
        pin_seq2 = _contract_pin_v06(
            self.ce, tr, self.contracts, seq=2, ts_ms=1795950002000, prev_hash=sha256_hex(jcs_bytes(topen))
        )
        rep_s2, code_s2 = self._check([tr, topen, pin_seq2])
        self.assertEqual(code_s2, 20)
        self.assertEqual(rep_s2["reject"]["code"], INTERFACE_CONTRACT_PIN_NOT_SEQ_1)

        # 3) Second contract_pin -> INTERFACE_SECOND_CONTRACT_PIN
        pin_second = _contract_pin_v06(
            self.ce, tr, self.contracts, seq=2, ts_ms=1795950002000, prev_hash=sha256_hex(jcs_bytes(pin_e))
        )
        rep_2p, code_2p = self._check([tr, pin_e, pin_second])
        self.assertEqual(code_2p, 20)
        self.assertEqual(rep_2p["reject"]["code"], INTERFACE_SECOND_CONTRACT_PIN)

        # 4) Bad owner WebAuthn sig on contract_pin -> INTERFACE_CONTRACT_PIN_BAD_SIG
        pin_badsig = _contract_pin_v06(self.ce, tr, self.contracts, bad_webauthn=True)
        rep_bs, code_bs = self._check([tr, pin_badsig])
        self.assertEqual(code_bs, 20)
        self.assertEqual(rep_bs["reject"]["code"], INTERFACE_CONTRACT_PIN_BAD_SIG)

        # 5) Bad trust_root_sha256 -> INTERFACE_CONTRACT_PIN_INVALID
        pin_badtr = _contract_pin_v06(self.ce, tr, self.contracts, trust_root_sha_override="9" * 64)
        rep_bt, code_bt = self._check([tr, pin_badtr])
        self.assertEqual(code_bt, 20)
        self.assertEqual(rep_bt["reject"]["code"], INTERFACE_CONTRACT_PIN_INVALID)

        # 6) Expired contract_pin at seq 1 -> INTERFACE_CONTRACT_PIN_EXPIRED
        pin_exp1 = _contract_pin_v06(
            self.ce, tr, self.contracts, ts_ms=1795950005000, valid_until_ms=1795950004000
        )
        rep_e1, code_e1 = self._check([tr, pin_exp1])
        self.assertEqual(code_e1, 20)
        self.assertEqual(rep_e1["reject"]["code"], INTERFACE_CONTRACT_PIN_EXPIRED)

        # 7) Unknown package & contract_sha256 mismatch -> named codes
        hop_unk = _hop_v06(
            self.ce,
            pin_e,
            seq=2,
            ts_ms=1795950002000,
            role="BUILDER-B",
            package="pkg-unknown",
            contract_obj=self.contracts["pkg-alpha"],
            input_head=pin_head,
        )
        rep_u, code_u = self._check([tr, pin_e, hop_unk])
        self.assertEqual(code_u, 20)
        self.assertEqual(rep_u["reject"]["code"], INTERFACE_HOP_UNKNOWN_PACKAGE)

        hop_cm = _hop_v06(
            self.ce,
            pin_e,
            seq=2,
            ts_ms=1795950002000,
            role="BUILDER-B",
            package="pkg-alpha",
            contract_obj=self.contracts["pkg-alpha"],
            input_head=pin_head,
            contract_sha_override="f" * 64,
        )
        rep_cm, code_cm = self._check([tr, pin_e, hop_cm])
        self.assertEqual(code_cm, 20)
        self.assertEqual(rep_cm["reject"]["code"], INTERFACE_HOP_CONTRACT_MISMATCH)

        # 8) Non-ACCEPT mapped verdict (HOLD) MUST NOT pass as ACCEPT
        hop_hold = _hop_v06(
            self.ce,
            pin_e,
            seq=2,
            ts_ms=1795950002000,
            role="BUILDER-B",
            package="pkg-alpha",
            contract_obj=self.contracts["pkg-alpha"],
            input_head=pin_head,
            exit_code=10,
            verdict="HOLD",
        )
        rep_h, code_h = self._check([tr, pin_e, hop_hold])
        self.assertNotEqual(code_h, 0)
        self.assertEqual(code_h, 10)
        self.assertEqual(rep_h["verdict"], "HOLD")

        # 9) input_head bad <64-hex> digest -> INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE
        hop_bad_dig = _hop_v06(
            self.ce,
            pin_e,
            seq=2,
            ts_ms=1795950002000,
            role="BUILDER-B",
            package="pkg-alpha",
            contract_obj=self.contracts["pkg-alpha"],
            input_head="c" * 64,
        )
        rep_bd, code_bd = self._check([tr, pin_e, hop_bad_dig])
        self.assertEqual(code_bd, 20)
        self.assertEqual(rep_bd["reject"]["code"], INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE)

        # 10) Missing tree_sha verification when check_tree_sha=True -> fails closed INTERFACE_CONTRACT_STALE_TREE_SHA
        entries_ok = _build_happy_entries(self.ce, self.contracts)
        rep_nt, code_nt = self._check(entries_ok, manifests=None, check_tree_sha=True)
        self.assertEqual(code_nt, 20)
        self.assertEqual(rep_nt["reject"]["code"], INTERFACE_CONTRACT_STALE_TREE_SHA)

        # 11) vectors_digest mismatch at hop level -> INTERFACE_VECTORS_DIGEST_MISMATCH
        hop_bad_vd = _hop_v06(
            self.ce,
            pin_e,
            seq=2,
            ts_ms=1795950002000,
            role="BUILDER-B",
            package="pkg-alpha",
            contract_obj=self.contracts["pkg-alpha"],
            input_head=pin_head,
            vectors_digest="0" * 64,
        )
        rep_vd, code_vd = self._check([tr, pin_e, hop_bad_vd])
        self.assertEqual(code_vd, 20)
        self.assertEqual(rep_vd["reject"]["code"], INTERFACE_VECTORS_DIGEST_MISMATCH)

    def test_route1_git_tree_sha_zero_writes_and_stale_commit_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            pkg_a = repo / "ideas" / "pkg-alpha"
            pkg_b = repo / "ideas" / "pkg-beta"
            pkg_a.mkdir(parents=True)
            pkg_b.mkdir(parents=True)
            (pkg_a / "mod.py").write_bytes(b"X = 1\n")
            (pkg_b / "mod.py").write_bytes(b"Y = 2\n")

            c_a = copy.deepcopy(self.contracts["pkg-alpha"])
            c_a["tree_sha"] = compute_tree_sha(pkg_a)
            c_b = copy.deepcopy(self.contracts["pkg-beta"])
            c_b["tree_sha"] = compute_tree_sha(pkg_b)
            (pkg_a / "contract.json").write_bytes(jcs_bytes(c_a))
            (pkg_b / "contract.json").write_bytes(jcs_bytes(c_b))

            env = os.environ.copy()
            env.update(
                {
                    "GIT_AUTHOR_NAME": "Test",
                    "GIT_AUTHOR_EMAIL": "test@example.com",
                    "GIT_COMMITTER_NAME": "Test",
                    "GIT_COMMITTER_EMAIL": "test@example.com",
                }
            )
            subprocess.run(["git", "init"], cwd=repo, env=env, capture_output=True, check=True)
            subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=repo, env=env, capture_output=True, check=True)
            subprocess.run(["git", "add", "."], cwd=repo, env=env, capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "c1"], cwd=repo, env=env, capture_output=True, check=True)
            c1 = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, env=env, capture_output=True, text=True, check=True).stdout.strip()

            contracts_git = {"pkg-alpha": c_a, "pkg-beta": c_b}
            tr = _trust_root_v06(self.ce)
            pin_e = _contract_pin_v06(self.ce, tr, contracts_git, commit_head=c1)
            hop1 = _hop_v06(
                self.ce,
                pin_e,
                seq=2,
                ts_ms=1795950002000,
                role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=c_a,
                input_head=f"1:{sha256_hex(jcs_bytes(pin_e))}",
                commit_head=c1,
                emitted_schema="qorhub.log.v0.6",
            )
            raw_ok, pin_ok = _to_log_bytes([tr, pin_e, hop1])

            objects_dir = repo / ".git" / "objects"
            before_objs = sorted(p.relative_to(objects_dir).as_posix() for p in objects_dir.rglob("*") if p.is_file())
            log_file = Path(tmp) / "v06.jsonl"
            log_file.write_bytes(raw_ok)

            report_file = Path(tmp) / "report.json"
            rc = cli_main(
                [
                    "--log",
                    str(log_file),
                    "--trust-root-pin",
                    pin_ok,
                    "--optional-checks",
                    "none",
                    "--repo-root",
                    str(repo),
                    "--check-tree-sha",
                    "--report-out",
                    str(report_file),
                ]
            )
            self.assertEqual(rc, 0)
            after_objs = sorted(p.relative_to(objects_dir).as_posix() for p in objects_dir.rglob("*") if p.is_file())
            self.assertEqual(after_objs, before_objs)

            # Mutate pkg_a code at commit c2 without re-pinning contract.json -> stale tree_sha REJECT (20)
            (pkg_a / "mod.py").write_bytes(b"X = 999\n")
            subprocess.run(["git", "add", "."], cwd=repo, env=env, capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "c2"], cwd=repo, env=env, capture_output=True, check=True)
            c2 = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, env=env, capture_output=True, text=True, check=True).stdout.strip()

            pin_c2 = _contract_pin_v06(self.ce, tr, contracts_git, commit_head=c2)
            hop_c2 = _hop_v06(
                self.ce,
                pin_c2,
                seq=2,
                ts_ms=1795950002000,
                role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=c_a,
                input_head=f"1:{sha256_hex(jcs_bytes(pin_c2))}",
                commit_head=c2,
                emitted_schema="qorhub.log.v0.6",
            )
            rep_stale, code_stale = check_log_bytes(
                _to_log_bytes([tr, pin_c2, hop_c2])[0],
                trust_root_pin=pin_ok,
                optional_checks="none",
                repo_root=repo,
                check_tree_sha=True,
            )
            self.assertEqual(code_stale, 20)
            self.assertEqual(rep_stale["reject"]["code"], INTERFACE_CONTRACT_STALE_TREE_SHA)

    def test_v06_rejected_if_entry_types_used_in_v05(self):
        tr = _trust_root_v06(self.ce)
        tr["schema_version"] = "qorhub.log.v0.5"
        tr["sig"] = self.ce.ed_sign(self.ce.seed("BROKER"), b"qorhub.log.v0.5\x00" + jcs_bytes({k: v for k, v in tr.items() if k != "sig"})).hex()
        pin_e = _contract_pin_v06(self.ce, tr, self.contracts)
        pin_e["schema_version"] = "qorhub.log.v0.5"
        pin_e["sig"] = self.ce.ed_sign(self.ce.seed("BROKER"), b"qorhub.log.v0.5\x00" + jcs_bytes({k: v for k, v in pin_e.items() if k != "sig"})).hex()
        raw, pin = _to_log_bytes([tr, pin_e])
        rep, code = check_log_bytes(raw, trust_root_pin=pin, mode="v0.5-canonical", optional_checks="none")
        self.assertEqual(code, 20)
        self.assertEqual(rep["reject"]["code"], "UNKNOWN_ENTRY_TYPE")

    def test_block1_standalone_help_and_v04_v05_without_qorhub_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            isolated = Path(tmp) / "checker_only"
            shutil.copytree(
                Path(_PKG_ROOT) / "qorhub_replay",
                isolated / "qorhub_replay",
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
            env = {
                k: v
                for k, v in os.environ.items()
                if k.upper() in ("SYSTEMROOT", "SYSTEMDRIVE", "APPDATA", "LOCALAPPDATA", "USERPROFILE", "HOME", "TMP", "TEMP", "PATH")
            }

            # 1) Standalone --help succeeds with no sibling agent-hub-contract and clean PYTHONPATH.
            help_proc = subprocess.run(
                [sys.executable, "-E", "-m", "qorhub_replay", "--help"],
                cwd=isolated,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
            self.assertIn("qorhub-replay", help_proc.stdout)

            # 2) Standalone v0.4/v0.5 log check succeeds without qorhub_contract.
            baseline_log = Path(_TESTS_DIR) / "fixtures" / "t0070" / "baseline-single.jsonl"
            log_copy = isolated / "baseline.jsonl"
            log_bytes = baseline_log.read_bytes()
            log_copy.write_bytes(log_bytes)
            pin = sha256_hex(log_bytes.split(b"\n", 1)[0])
            check_proc = subprocess.run(
                [
                    sys.executable,
                    "-E",
                    "-m",
                    "qorhub_replay",
                    "--log",
                    str(log_copy),
                    "--trust-root-pin",
                    pin,
                    "--optional-checks",
                    "none",
                ],
                cwd=isolated,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(check_proc.returncode, 0, check_proc.stderr)
            self.assertEqual(json.loads(check_proc.stdout)["verdict"], "ACCEPT")

            # 3) Importing checker/__main__ and running v0.4/v0.5 never loads qorhub_contract or interface_gate.
            lazy_proc = subprocess.run(
                [
                    sys.executable,
                    "-E",
                    "-c",
                    (
                        "import sys; "
                        "import qorhub_replay.__main__, qorhub_replay.checker as c; "
                        "from pathlib import Path; "
                        "raw = Path('baseline.jsonl').read_bytes(); "
                        "rep, rc = c.check_log_bytes(raw, trust_root_pin=sys.argv[1], optional_checks='none'); "
                        "assert rc == 0 and rep['verdict'] == 'ACCEPT'; "
                        "assert 'qorhub_contract' not in sys.modules; "
                        "assert 'qorhub_replay.interface_gate' not in sys.modules"
                    ),
                    pin,
                ],
                cwd=isolated,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(lazy_proc.returncode, 0, lazy_proc.stderr)

    def test_should2_missing_contract_never_accepts_returns_partial(self):
        tr = _trust_root_v06(self.ce)
        pin_e = _contract_pin_v06(self.ce, tr, self.contracts)
        hop_bad = _hop_v06(
            self.ce,
            pin_e,
            seq=2,
            ts_ms=1795950002000,
            role="BUILDER-B",
            package="pkg-alpha",
            contract_obj=self.contracts["pkg-alpha"],
            input_head=f"1:{sha256_hex(jcs_bytes(pin_e))}",
            exit_code=10,
            verdict="ACCEPT",
        )
        raw, pin = _to_log_bytes([tr, pin_e, hop_bad])

        # Without contract loaded (even with optional_checks="none" and manifests supplied):
        # MUST NOT return ACCEPT (0); must return PARTIAL (11) with INTERFACE_CONTRACT_NOT_LOADED.
        for eff_manifests in (self.manifests, None):
            rep, code = check_log_bytes(
                raw,
                trust_root_pin=pin,
                mode="v0.5-canonical",
                optional_checks="none",
                contracts=None,
                tree_manifests=eff_manifests,
            )
            self.assertEqual(code, 11, rep)
            self.assertEqual(rep["verdict"], "PARTIAL")
            not_run = {item["check"] for item in rep["checks_not_run"]}
            self.assertIn("INTERFACE_CONTRACT_NOT_LOADED", not_run)

        # With contract loaded, the exact same log MUST REJECT (20) with INTERFACE_HOP_VERDICT_MISMATCH.
        rep_loaded, code_loaded = self._check((raw, pin))
        self.assertEqual(code_loaded, 20, rep_loaded)
        self.assertEqual(rep_loaded["reject"]["code"], INTERFACE_HOP_VERDICT_MISMATCH)

    def test_item2b_repo_root_backstop_checks_and_output_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            pkg_a = repo / "ideas" / "pkg-alpha"
            pkg_b = repo / "ideas" / "pkg-beta"
            pkg_a.mkdir(parents=True)
            pkg_b.mkdir(parents=True)
            (pkg_a / "mod.py").write_bytes(b"X = 1\n")
            (pkg_b / "mod.py").write_bytes(b"Y = 2\n")

            c_a = copy.deepcopy(self.contracts["pkg-alpha"])
            c_a["tree_sha"] = compute_tree_sha(pkg_a)
            c_b = copy.deepcopy(self.contracts["pkg-beta"])
            c_b["tree_sha"] = compute_tree_sha(pkg_b)
            (pkg_a / "contract.json").write_bytes(jcs_bytes(c_a))
            (pkg_b / "contract.json").write_bytes(jcs_bytes(c_b))

            env = os.environ.copy()
            env.update(
                {
                    "GIT_AUTHOR_NAME": "Test",
                    "GIT_AUTHOR_EMAIL": "test@example.com",
                    "GIT_COMMITTER_NAME": "Test",
                    "GIT_COMMITTER_EMAIL": "test@example.com",
                }
            )
            subprocess.run(["git", "init"], cwd=repo, env=env, capture_output=True, check=True)
            subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=repo, env=env, capture_output=True, check=True)
            subprocess.run(["git", "add", "."], cwd=repo, env=env, capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "c1"], cwd=repo, env=env, capture_output=True, check=True)
            c1 = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, env=env, capture_output=True, text=True, check=True).stdout.strip()

            contracts_git = {"pkg-alpha": c_a, "pkg-beta": c_b}
            tr = _trust_root_v06(self.ce)
            pin_e = _contract_pin_v06(self.ce, tr, contracts_git, commit_head=c1)
            pin_head = f"1:{sha256_hex(jcs_bytes(pin_e))}"
            out_bytes = b"canonical-hop-output"
            out_dig = sha256_hex(out_bytes)

            # Happy baseline with output_digests matching -> ACCEPT (0).
            hop_ok = _hop_v06(
                self.ce,
                pin_e,
                seq=2,
                ts_ms=1795950002000,
                role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=c_a,
                input_head=pin_head,
                commit_head=c1,
                output_digest=out_dig,
                emitted_schema="qorhub.log.v0.6",
            )
            raw_ok, pin_sha = _to_log_bytes([tr, pin_e, hop_ok])
            rep_ok, code_ok = check_log_bytes(
                raw_ok,
                trust_root_pin=pin_sha,
                optional_checks="none",
                repo_root=repo,
                check_tree_sha=True,
                output_digests={2: out_bytes},
            )
            self.assertEqual(code_ok, 0, rep_ok)

            # 1) output_digests mismatch -> INTERFACE_HOP_CONTRACT_MISMATCH
            for bad_dig in (b"wrong-output", "f" * 64):
                rep_od, code_od = check_log_bytes(
                    raw_ok,
                    trust_root_pin=pin_sha,
                    optional_checks="none",
                    repo_root=repo,
                    check_tree_sha=True,
                    output_digests={"pkg-alpha": bad_dig},
                )
                self.assertEqual(code_od, 20, rep_od)
                self.assertEqual(rep_od["reject"]["code"], INTERFACE_HOP_CONTRACT_MISMATCH)

            # 2) Uncommitted working-tree contract.json modification does NOT override pinned commit c1.
            forged = copy.deepcopy(c_a)
            forged["verdict_map"] = {"0": "ACCEPT", "1": "ACCEPT", "10": "ACCEPT", "20": "REJECT"}
            (pkg_a / "contract.json").write_bytes(jcs_bytes(forged))

            for bad_exit in (1, 10):
                hop_bad_v = _hop_v06(
                    self.ce,
                    pin_e,
                    seq=2,
                    ts_ms=1795950002000,
                    role="BUILDER-B",
                    package="pkg-alpha",
                    contract_obj=c_a,
                    input_head=pin_head,
                    commit_head=c1,
                    exit_code=bad_exit,
                    verdict="ACCEPT",
                )
                rep_v, code_v = check_log_bytes(
                    _to_log_bytes([tr, pin_e, hop_bad_v])[0],
                    trust_root_pin=pin_sha,
                    optional_checks="none",
                    repo_root=repo,
                    check_tree_sha=True,
                )
                self.assertEqual(code_v, 20, rep_v)
                self.assertEqual(rep_v["reject"]["code"], INTERFACE_HOP_VERDICT_MISMATCH)

            # 3) Hop contract_sha256 disagrees with pinned tree contract.json -> INTERFACE_HOP_CONTRACT_MISMATCH
            hop_bad_c = _hop_v06(
                self.ce,
                pin_e,
                seq=2,
                ts_ms=1795950002000,
                role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=forged,
                input_head=pin_head,
                commit_head=c1,
            )
            rep_c, code_c = check_log_bytes(
                _to_log_bytes([tr, pin_e, hop_bad_c])[0],
                trust_root_pin=pin_sha,
                optional_checks="none",
                repo_root=repo,
                check_tree_sha=True,
            )
            self.assertEqual(code_c, 20, rep_c)
            self.assertEqual(rep_c["reject"]["code"], INTERFACE_HOP_CONTRACT_MISMATCH)

            # 4) Pin signed against forged contract while pinned git tree has c_a -> INTERFACE_HOP_CONTRACT_MISMATCH
            pin_forged = _contract_pin_v06(self.ce, tr, {"pkg-alpha": forged, "pkg-beta": c_b}, commit_head=c1)
            hop_forged = _hop_v06(
                self.ce,
                pin_forged,
                seq=2,
                ts_ms=1795950002000,
                role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=forged,
                input_head=f"1:{sha256_hex(jcs_bytes(pin_forged))}",
                commit_head=c1,
            )
            rep_pf, code_pf = check_log_bytes(
                _to_log_bytes([tr, pin_forged, hop_forged])[0],
                trust_root_pin=pin_sha,
                optional_checks="none",
                repo_root=repo,
                check_tree_sha=True,
            )
            self.assertEqual(code_pf, 20, rep_pf)
            self.assertEqual(rep_pf["reject"]["code"], INTERFACE_HOP_CONTRACT_MISMATCH)

            # 5) Hop byte_rule mismatch -> INTERFACE_HOP_BYTE_RULE_MISMATCH
            hop_bad_br = _hop_v06(
                self.ce,
                pin_e,
                seq=2,
                ts_ms=1795950002000,
                role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=c_a,
                input_head=pin_head,
                commit_head=c1,
                byte_rule="json-sort-keys",
            )
            rep_br, code_br = check_log_bytes(
                _to_log_bytes([tr, pin_e, hop_bad_br])[0],
                trust_root_pin=pin_sha,
                optional_checks="none",
                repo_root=repo,
                check_tree_sha=True,
            )
            self.assertEqual(code_br, 20, rep_br)
            self.assertEqual(rep_br["reject"]["code"], INTERFACE_HOP_BYTE_RULE_MISMATCH)

    def test_nit3_kill_m1_m2_m4_m5_mutations(self):
        tr = _trust_root_v06(self.ce)
        tr_body = tr["body"]
        pin_e = _contract_pin_v06(self.ce, tr, self.contracts)
        hop_ok = _hop_v06(
            self.ce,
            pin_e,
            seq=2,
            ts_ms=1795950002000,
            role="BUILDER-B",
            package="pkg-alpha",
            contract_obj=self.contracts["pkg-alpha"],
            input_head=f"1:{sha256_hex(jcs_bytes(pin_e))}",
            emitted_schema="qorhub.log.v0.6",
        )

        # M1: hop class allow-list removed in validate_v06_entry_syntax
        tr_worker = copy.deepcopy(tr_body)
        tr_worker["roles"].append({"role": "WORKER-1", "class": "WORKER", "key_id": self.ce.key_id("BUILDER-B")})
        hop_worker = copy.deepcopy(hop_ok)
        hop_worker["role"] = "WORKER-1"
        hop_worker["body"]["byte_rule"] = "bad-rule"
        self.assertEqual(
            validate_v06_entry_syntax(hop_worker, tr_worker, seen_contract_pin=True),
            (INTERFACE_ROLE_KEY_MISMATCH, "/role"),
        )

        # M2: contract_pin BROKER-only check removed in validate_v06_entry_syntax
        pin_seq2_builder = _contract_pin_v06(
            self.ce, tr, self.contracts, seq=2, ts_ms=1795950002000, role="BUILDER-B"
        )
        self.assertEqual(
            validate_v06_entry_syntax(pin_seq2_builder, tr_body, seen_contract_pin=False),
            (INTERFACE_ROLE_KEY_MISMATCH, "/role"),
        )

        # M4: key_id compare removed in resolve_role_class
        with self.assertRaises(ContractError) as ctx_m4:
            resolve_role_class("BUILDER-B", self.ce.key_id("REVIEWER-A"), tr_body)
        self.assertEqual(ctx_m4.exception.code, INTERFACE_ROLE_KEY_MISMATCH)

        # M5: gate step 4 role_map key_id binding removed in evaluate_interface_gate
        trusted = [tr, pin_e, hop_ok]
        trusted_shas = [sha256_hex(jcs_bytes(e)) for e in trusted]
        mismatched_role_map = {r["role"]: dict(r) for r in tr_body["roles"]}
        mismatched_role_map["BUILDER-B"]["key_id"] = self.ce.key_id("REVIEWER-A")
        rej_m5, _, _ = evaluate_interface_gate(
            trusted,
            trusted_shas,
            root_body=tr_body,
            root_sha=trusted_shas[0],
            role_map=mismatched_role_map,
            optional_checks="none",
            contracts=self.contracts,
            tree_manifests=self.manifests,
        )
        self.assertIsNotNone(rej_m5)
        self.assertEqual(rej_m5["code"], INTERFACE_ROLE_KEY_MISMATCH)


def write_v06_fixtures() -> None:
    """Regenerate deterministic LF-only v0.6 JSONL fixtures under tests/fixtures/v06/."""
    ce = _load_v04_module()
    contracts = _fixture_contracts()
    V06_FIX_DIR.mkdir(parents=True, exist_ok=True)

    def dump(name: str, entries: list[dict]) -> None:
        raw, _ = _to_log_bytes(entries)
        (V06_FIX_DIR / name).write_bytes(raw)

    # Happy & NIT-1 mapped role
    happy = _build_happy_entries(ce, contracts)
    dump("happy-v06.jsonl", happy)
    dump("nit1-mapped-role-accept.jsonl", happy)

    tr = happy[0]
    pin = happy[1]
    pin_head = f"1:{sha256_hex(jcs_bytes(pin))}"

    # 1. input_head not on spine
    dump(
        "neg-1-input-head-not-on-spine.jsonl",
        [
            tr,
            pin,
            _hop_v06(
                ce,
                pin,
                seq=2,
                ts_ms=1795950002000,
                role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=contracts["pkg-alpha"],
                input_head="1:" + "f" * 64,
            ),
        ],
    )

    # 2. commit_head mismatch
    dump(
        "neg-2-commit-head-mismatch.jsonl",
        [
            tr,
            pin,
            _hop_v06(
                ce,
                pin,
                seq=2,
                ts_ms=1795950002000,
                role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=contracts["pkg-alpha"],
                input_head=pin_head,
                commit_head="b" * 40,
            ),
        ],
    )

    # 3. consumed_schema unemitted upstream
    dump(
        "neg-3-schema-unemitted.jsonl",
        [
            tr,
            pin,
            _hop_v06(
                ce,
                pin,
                seq=2,
                ts_ms=1795950002000,
                role="REVIEWER-A",
                package="pkg-beta",
                contract_obj=contracts["pkg-beta"],
                input_head=pin_head,
                consumed_schema="qorhub.log.v0.6",
            ),
        ],
    )

    # 4a. byte_rule mismatch
    dump(
        "neg-4a-byte-rule-mismatch.jsonl",
        [
            tr,
            pin,
            _hop_v06(
                ce,
                pin,
                seq=2,
                ts_ms=1795950002000,
                role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=contracts["pkg-alpha"],
                input_head=pin_head,
                byte_rule="json-sort-keys",
            ),
        ],
    )

    # 4b. key_id_format mismatch
    dump(
        "neg-4b-key-id-format-mismatch.jsonl",
        [
            tr,
            pin,
            _hop_v06(
                ce,
                pin,
                seq=2,
                ts_ms=1795950002000,
                role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=contracts["pkg-alpha"],
                input_head=pin_head,
                key_id_format="raw-base64",
            ),
        ],
    )

    # 5a. verdict mismatch (exit_code 0 -> HOLD instead of ACCEPT)
    dump(
        "neg-5a-verdict-mismatch.jsonl",
        [
            tr,
            pin,
            _hop_v06(
                ce,
                pin,
                seq=2,
                ts_ms=1795950002000,
                role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=contracts["pkg-alpha"],
                input_head=pin_head,
                exit_code=0,
                verdict="HOLD",
            ),
        ],
    )

    # 5b. unmapped exit code
    dump(
        "neg-5b-unmapped-exit-code.jsonl",
        [
            tr,
            pin,
            _hop_v06(
                ce,
                pin,
                seq=2,
                ts_ms=1795950002000,
                role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=contracts["pkg-alpha"],
                input_head=pin_head,
                exit_code=99,
                verdict="ERROR",
            ),
        ],
    )

    # 6. stale tree_sha (contract_pin pins stale tree_sha "9"*40 while live contract/tree is "1"*40)
    pin_stale = _contract_pin_v06(ce, tr, contracts)
    pin_stale_fields = copy.deepcopy(pin_stale["body"]["fields"])
    pin_stale_fields["contracts"][0]["tree_sha"] = "9" * 40
    f_dig_s, wa_s = _webauthn_assertion(ce, pin_stale_fields)
    pin_stale_unsigned = {
        k: v
        for k, v in pin_stale.items()
        if k != "sig"
    }
    pin_stale_unsigned["body"] = {
        "fields": pin_stale_fields,
        "fields_digest": f_dig_s,
        "webauthn": wa_s,
    }
    pin_stale = _sign_v06(ce, pin_stale_unsigned)
    dump(
        "neg-6-stale-tree-sha.jsonl",
        [
            tr,
            pin_stale,
            _hop_v06(
                ce,
                pin_stale,
                seq=2,
                ts_ms=1795950002000,
                role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=contracts["pkg-alpha"],
                input_head=f"1:{sha256_hex(jcs_bytes(pin_stale))}",
            ),
        ],
    )

    # 7. vectors_digest mismatch
    pin_bad_vd = _contract_pin_v06(ce, tr, contracts, vectors_digest_override="0" * 64)
    dump(
        "neg-7-vectors-digest-mismatch.jsonl",
        [
            tr,
            pin_bad_vd,
            _hop_v06(
                ce,
                pin_bad_vd,
                seq=2,
                ts_ms=1795950002000,
                role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=contracts["pkg-alpha"],
                input_head=f"1:{sha256_hex(jcs_bytes(pin_bad_vd))}",
                vectors_digest="0" * 64,
            ),
        ],
    )

    # Expired pin (hop.ts_ms > valid_until_ms)
    pin_short = _contract_pin_v06(ce, tr, contracts, valid_until_ms=1795950002000)
    dump(
        "neg-pin-expired.jsonl",
        [
            tr,
            pin_short,
            _hop_v06(
                ce,
                pin_short,
                seq=2,
                ts_ms=1795950002001,
                role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=contracts["pkg-alpha"],
                input_head=f"1:{sha256_hex(jcs_bytes(pin_short))}",
            ),
        ],
    )

    # Empty roles[]
    pin_empty_roles = _contract_pin_v06(ce, tr, contracts, empty_roles=True)
    dump("neg-pin-empty-roles.jsonl", [tr, pin_empty_roles])

    # NIT-1 unmapped role
    dump(
        "nit1-unmapped-role-refuse.jsonl",
        [
            tr,
            pin,
            _hop_v06(
                ce,
                pin,
                seq=2,
                ts_ms=1795950002000,
                role="UNMAPPED-ROLE",
                seed_role="BUILDER-B",
                package="pkg-alpha",
                contract_obj=contracts["pkg-alpha"],
                input_head=pin_head,
            ),
        ],
    )


if __name__ == "__main__":
    if "--write-fixtures" in sys.argv:
        write_v06_fixtures()
    else:
        unittest.main()
