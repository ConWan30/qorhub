"""Tests for contract.json, contract_pin, hop validation, and exit-code mapping."""

from __future__ import annotations

import copy
import unittest

from qorhub_contract.constants import (
    BAD_KEY_ID,
    BYTE_RULE_ID,
    CONTRACT_BAD_EXIT_CODE,
    CONTRACT_BAD_TREE_SHA,
    CONTRACT_BAD_VECTORS_DIGEST,
    CONTRACT_BAD_VERDICT,
    CONTRACT_PIN_ALLOWED_ROLE_CLASSES,
    CONTRACT_PIN_SCHEMA,
    CONTRACT_SCHEMA,
    CONTRACT_SCHEMA_INVALID,
    FLOAT_FORBIDDEN,
    HOP_ALLOWED_ROLE_CLASSES,
    HOP_SCHEMA,
    INTERFACE_CONTRACT_PIN_EMPTY_ROLES,
    INTERFACE_CONTRACT_PIN_EXPIRED,
    INTERFACE_CONTRACT_PIN_INVALID,
    INTERFACE_CONTRACT_PIN_NOT_SEQ_1,
    INTERFACE_ROLE_KEY_MISMATCH,
    KEY_ID_FORMAT,
    LOG_SCHEMA_V06,
    NON_PASS_VERDICTS,
    PASS_VERDICT,
    SAFE_INT_MAX,
    V04_ROLE_CLASSES,
    VERDICT_UNMAPPED_EXIT,
    ContractError,
)
from qorhub_contract.schema import (
    check_pin_not_expired,
    is_pass_exit_code,
    is_pass_verdict,
    map_exit_code,
    validate_contract,
    validate_contract_bytes,
    validate_contract_pin_body,
    validate_contract_pin_entry,
    validate_hop_entry,
)
from qorhub_contract.strict_jcs import jcs_bytes, sha256_hex


def _sample_contract() -> dict:
    return {
        "schema": CONTRACT_SCHEMA,
        "package": "qorhub-sample",
        "tree_sha": "a" * 40,
        "consumes": ["qorhub.log.v0.6"],
        "emits": ["qorhub.hop.v0"],
        "byte_rule": BYTE_RULE_ID,
        "key_id_format": KEY_ID_FORMAT,
        "verdict_map": {"0": "ACCEPT", "10": "HOLD", "20": "REJECT"},
        "env_needs": ["clean_tree"],
        "vectors_digest": "b" * 64,
    }


def _sample_contract_pin_entry() -> dict:
    fields = {
        "schema": CONTRACT_PIN_SCHEMA,
        "trust_root_sha256": "1" * 64,
        "commit_head": "2" * 40,
        "nonce": "3" * 32,
        "valid_until_ms": 1795959990000,
        "contracts": [
            {
                "package": "qorhub-sample",
                "contract_sha256": "4" * 64,
                "tree_sha": "a" * 40,
                "vectors_digest": "b" * 64,
                "roles": [
                    {
                        "role": "BROKER",
                        "class": "BROKER",
                        "key_id": "ed25519:" + "5" * 64,
                    }
                ],
            }
        ],
    }
    return {
        "schema_version": LOG_SCHEMA_V06,
        "seq": 1,
        "ts_ms": 1795950000000,
        "entry_type": "contract_pin",
        "task_id": "TASK-1",
        "role": "BROKER",
        "key_id": "ed25519:" + "5" * 64,
        "idempotency_key": "6" * 64,
        "lease_id": None,
        "prev_hash": "7" * 64,
        "body": {
            "fields": fields,
            "fields_digest": sha256_hex(jcs_bytes(fields)),
            "webauthn": {
                "credential_id": "RVhBTVBMRQ",
                "alg": -8,
                "authenticator_data": "AAAA",
                "client_data_json": "BBBB",
                "signature": "CCCC",
            },
        },
        "sig": "8" * 128,
    }


def _sample_hop_entry() -> dict:
    return {
        "schema_version": LOG_SCHEMA_V06,
        "seq": 2,
        "ts_ms": 1795950001000,
        "entry_type": "hop",
        "task_id": "TASK-1",
        "role": "BROKER",
        "key_id": "ed25519:" + "5" * 64,
        "idempotency_key": "9" * 64,
        "lease_id": None,
        "prev_hash": "a" * 64,
        "body": {
            "schema": HOP_SCHEMA,
            "package": "qorhub-sample",
            "contract_sha256": "4" * 64,
            "input_head": "1:" + "b" * 64,
            "commit_head": "2" * 40,
            "consumed_schema": "qorhub.log.v0.6",
            "emitted_schema": "qorhub.hop.v0",
            "byte_rule": BYTE_RULE_ID,
            "key_id_format": KEY_ID_FORMAT,
            "output_digest": "c" * 64,
            "exit_code": 0,
            "verdict": "ACCEPT",
            "vectors_digest": "d" * 64,
        },
        "sig": "e" * 128,
    }


class SchemaAndVerdictTests(unittest.TestCase):
    def test_valid_contract_and_verdict_mapping(self) -> None:
        c = _sample_contract()
        raw = jcs_bytes(c)
        validated = validate_contract_bytes(raw)
        self.assertEqual(validated["package"], "qorhub-sample")
        self.assertEqual(map_exit_code(c, 0), "ACCEPT")
        self.assertEqual(map_exit_code(c, 10), "HOLD")
        self.assertEqual(map_exit_code(c, 20), "REJECT")

    def test_unmapped_exit_code_and_bool_refused(self) -> None:
        c = _sample_contract()
        with self.assertRaises(ContractError) as ctx:
            map_exit_code(c, 99)
        self.assertEqual(ctx.exception.code, VERDICT_UNMAPPED_EXIT)

        with self.assertRaises(ContractError) as ctx_bool:
            map_exit_code(c, True)  # type: ignore[arg-type]
        self.assertEqual(ctx_bool.exception.code, CONTRACT_BAD_EXIT_CODE)

    def test_malformed_contract_named_codes(self) -> None:
        base = _sample_contract()

        bad_schema = copy.deepcopy(base)
        bad_schema["schema"] = "qorhub.contract.v99"
        with self.assertRaises(ContractError) as ctx1:
            validate_contract(bad_schema)
        self.assertEqual(ctx1.exception.code, CONTRACT_SCHEMA_INVALID)

        missing = copy.deepcopy(base)
        del missing["env_needs"]
        with self.assertRaises(ContractError) as ctx2:
            validate_contract(missing)
        self.assertEqual(ctx2.exception.code, CONTRACT_SCHEMA_INVALID)

        extra = copy.deepcopy(base)
        extra["extra"] = 1
        with self.assertRaises(ContractError) as ctx3:
            validate_contract(extra)
        self.assertEqual(ctx3.exception.code, CONTRACT_SCHEMA_INVALID)

        bad_tree = copy.deepcopy(base)
        bad_tree["tree_sha"] = "not-a-sha"
        with self.assertRaises(ContractError) as ctx4:
            validate_contract(bad_tree)
        self.assertEqual(ctx4.exception.code, CONTRACT_BAD_TREE_SHA)

        bad_vd = copy.deepcopy(base)
        bad_vd["vectors_digest"] = "1234"
        with self.assertRaises(ContractError) as ctx5:
            validate_contract(bad_vd)
        self.assertEqual(ctx5.exception.code, CONTRACT_BAD_VECTORS_DIGEST)

        bad_exit = copy.deepcopy(base)
        bad_exit["verdict_map"] = {"00": "ACCEPT"}
        with self.assertRaises(ContractError) as ctx6:
            validate_contract(bad_exit)
        self.assertEqual(ctx6.exception.code, CONTRACT_BAD_EXIT_CODE)

        bad_verdict = copy.deepcopy(base)
        bad_verdict["verdict_map"] = {"0": "PASS"}
        with self.assertRaises(ContractError) as ctx7:
            validate_contract(bad_verdict)
        self.assertEqual(ctx7.exception.code, CONTRACT_BAD_VERDICT)

        with_float = copy.deepcopy(base)
        with_float["verdict_map"] = {"0": 1.5}
        with self.assertRaises(ContractError) as ctx8:
            validate_contract(with_float)
        self.assertEqual(ctx8.exception.code, FLOAT_FORBIDDEN)

    def test_contract_pin_entry_validation(self) -> None:
        entry = _sample_contract_pin_entry()
        now_ms = entry["ts_ms"]
        self.assertEqual(validate_contract_pin_entry(entry, now_ms=now_ms)["seq"], 1)

        wrong_seq = copy.deepcopy(entry)
        wrong_seq["seq"] = 2
        with self.assertRaises(ContractError) as ctx_seq:
            validate_contract_pin_entry(wrong_seq, now_ms=now_ms)
        self.assertEqual(ctx_seq.exception.code, INTERFACE_CONTRACT_PIN_NOT_SEQ_1)

        bad_digest = copy.deepcopy(entry)
        bad_digest["body"]["fields_digest"] = "0" * 64
        with self.assertRaises(ContractError) as ctx_dig:
            validate_contract_pin_entry(bad_digest, now_ms=now_ms)
        self.assertEqual(ctx_dig.exception.code, INTERFACE_CONTRACT_PIN_INVALID)

        bad_role_key = copy.deepcopy(entry)
        bad_role_key["body"]["fields"]["contracts"][0]["roles"][0]["key_id"] = "raw-b64"
        with self.assertRaises(ContractError) as ctx_key:
            validate_contract_pin_entry(bad_role_key, now_ms=now_ms)
        self.assertEqual(ctx_key.exception.code, BAD_KEY_ID)

    def test_hop_entry_validation(self) -> None:
        hop = _sample_hop_entry()
        self.assertEqual(validate_hop_entry(hop)["entry_type"], "hop")

        bad_verdict = copy.deepcopy(hop)
        bad_verdict["body"]["verdict"] = "MAYBE"
        with self.assertRaises(ContractError) as ctx_v:
            validate_hop_entry(bad_verdict)
        self.assertEqual(ctx_v.exception.code, CONTRACT_BAD_VERDICT)

        hop_digest_input = copy.deepcopy(hop)
        hop_digest_input["body"]["input_head"] = "f" * 64
        self.assertEqual(validate_hop_entry(hop_digest_input)["seq"], 2)

        for role_cls in V04_ROLE_CLASSES:
            with self.subTest(role_cls=role_cls):
                ok_hop = copy.deepcopy(hop)
                ok_hop["role"] = role_cls
                self.assertEqual(validate_hop_entry(ok_hop)["role"], role_cls)

        for bad_role in ("OWNER", "W" + "ORKER", "ZZZ"):
            with self.subTest(bad_role=bad_role):
                bad_hop = copy.deepcopy(hop)
                bad_hop["role"] = bad_role
                with self.assertRaises(ContractError) as ctx_role:
                    validate_hop_entry(bad_hop)
                self.assertEqual(ctx_role.exception.code, INTERFACE_ROLE_KEY_MISMATCH)

    def test_pin_expiry_rule_and_invalid_clock(self) -> None:
        valid_until = 1795959990000
        # < and == pass
        check_pin_not_expired(valid_until, valid_until - 1)
        check_pin_not_expired(valid_until, valid_until)

        # > fails with INTERFACE_CONTRACT_PIN_EXPIRED
        with self.assertRaises(ContractError) as ctx_exp:
            check_pin_not_expired(valid_until, valid_until + 1)
        self.assertEqual(ctx_exp.exception.code, INTERFACE_CONTRACT_PIN_EXPIRED)

        entry = _sample_contract_pin_entry()

        # Omitting required now_ms raises TypeError
        with self.assertRaises(TypeError):
            validate_contract_pin_entry(entry)  # type: ignore[call-arg]
        with self.assertRaises(TypeError):
            validate_contract_pin_body(entry["body"])  # type: ignore[call-arg]

        # Non-integer / bool / negative / out-of-range clock fails closed with INTERFACE_CONTRACT_PIN_INVALID
        for bad_clock in (None, True, False, -1, "1795959990000", 1.5, SAFE_INT_MAX + 1):
            with self.subTest(bad_clock=bad_clock):
                with self.assertRaises(ContractError) as ctx_bad:
                    check_pin_not_expired(valid_until, bad_clock)  # type: ignore[arg-type]
                self.assertEqual(ctx_bad.exception.code, INTERFACE_CONTRACT_PIN_INVALID)
                self.assertEqual(ctx_bad.exception.field_path, "/now_ms")

                with self.assertRaises(ContractError) as ctx_entry_bad:
                    validate_contract_pin_entry(entry, now_ms=bad_clock)  # type: ignore[arg-type]
                self.assertEqual(ctx_entry_bad.exception.code, INTERFACE_CONTRACT_PIN_INVALID)
                self.assertEqual(ctx_entry_bad.exception.field_path, "/now_ms")

                with self.assertRaises(ContractError) as ctx_body_bad:
                    validate_contract_pin_body(entry["body"], now_ms=bad_clock)  # type: ignore[arg-type]
                self.assertEqual(ctx_body_bad.exception.code, INTERFACE_CONTRACT_PIN_INVALID)
                self.assertEqual(ctx_body_bad.exception.field_path, "/now_ms")

        self.assertEqual(validate_contract_pin_entry(entry, now_ms=valid_until)["seq"], 1)
        self.assertEqual(
            validate_contract_pin_body(entry["body"], now_ms=valid_until - 5)["fields"]["schema"],
            CONTRACT_PIN_SCHEMA,
        )
        with self.assertRaises(ContractError) as ctx_entry_exp:
            validate_contract_pin_entry(entry, now_ms=valid_until + 1)
        self.assertEqual(ctx_entry_exp.exception.code, INTERFACE_CONTRACT_PIN_EXPIRED)

    def test_contract_pin_empty_roles_and_disallowed_role_class(self) -> None:
        expected_v04 = (
            "BROKER",
            "GATE",
            "RUNNER",
            "MANAGER",
            "TEST_AUTHOR",
            "BUILDER",
            "REVIEWER",
            "ARBITER",
        )
        self.assertEqual(V04_ROLE_CLASSES, expected_v04)
        self.assertEqual(CONTRACT_PIN_ALLOWED_ROLE_CLASSES, ("BROKER",))
        self.assertEqual(HOP_ALLOWED_ROLE_CLASSES, V04_ROLE_CLASSES)

        entry = _sample_contract_pin_entry()
        now_ms = entry["ts_ms"]
        empty_roles = copy.deepcopy(entry)
        empty_roles["body"]["fields"]["contracts"][0]["roles"] = []
        empty_roles["body"]["fields_digest"] = sha256_hex(
            jcs_bytes(empty_roles["body"]["fields"])
        )
        with self.assertRaises(ContractError) as ctx_empty:
            validate_contract_pin_entry(empty_roles, now_ms=now_ms)
        self.assertEqual(ctx_empty.exception.code, INTERFACE_CONTRACT_PIN_EMPTY_ROLES)

        for allowed_cls in HOP_ALLOWED_ROLE_CLASSES:
            ok_entry = copy.deepcopy(entry)
            ok_entry["body"]["fields"]["contracts"][0]["roles"][0]["class"] = allowed_cls
            ok_entry["body"]["fields_digest"] = sha256_hex(
                jcs_bytes(ok_entry["body"]["fields"])
            )
            self.assertEqual(validate_contract_pin_entry(ok_entry, now_ms=now_ms)["seq"], 1)

        for bad_cls in ("OWNER", "W" + "ORKER", "ZZZ", "ADMIN", "builder", "", 123):
            with self.subTest(bad_cls=bad_cls):
                bad_entry = copy.deepcopy(entry)
                bad_entry["body"]["fields"]["contracts"][0]["roles"][0]["class"] = bad_cls
                bad_entry["body"]["fields_digest"] = sha256_hex(
                    jcs_bytes(bad_entry["body"]["fields"])
                )
                with self.assertRaises(ContractError) as ctx_cls:
                    validate_contract_pin_entry(bad_entry, now_ms=now_ms)
                self.assertEqual(ctx_cls.exception.code, INTERFACE_CONTRACT_PIN_INVALID)

        for bad_env_role in ("BUILDER", "OWNER", "W" + "ORKER", "ZZZ"):
            with self.subTest(bad_env_role=bad_env_role):
                bad_env = copy.deepcopy(entry)
                bad_env["role"] = bad_env_role
                with self.assertRaises(ContractError) as ctx_env_role:
                    validate_contract_pin_entry(bad_env, now_ms=now_ms)
                self.assertEqual(ctx_env_role.exception.code, INTERFACE_ROLE_KEY_MISMATCH)

    def test_only_accept_counts_as_pass(self) -> None:
        self.assertEqual(PASS_VERDICT, "ACCEPT")
        self.assertTrue(is_pass_verdict("ACCEPT"))

        for non_pass in (*NON_PASS_VERDICTS, None, "", "PASS", "accept", True, 0):
            with self.subTest(non_pass=non_pass):
                self.assertFalse(is_pass_verdict(non_pass))

        contract = _sample_contract()
        contract["verdict_map"] = {
            "0": "ACCEPT",
            "1": "HOLD",
            "2": "REFUSE",
            "3": "REJECT",
            "4": "INCOMPLETE",
            "5": "PARTIAL",
            "6": "ERROR",
        }
        self.assertTrue(is_pass_exit_code(contract, 0))
        for code in (1, 2, 3, 4, 5, 6, 99, -1):
            with self.subTest(code=code):
                self.assertFalse(is_pass_exit_code(contract, code))
        self.assertFalse(is_pass_exit_code(contract, True))  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
