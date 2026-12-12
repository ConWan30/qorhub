"""Tests for algorithm-tagged key ids, fingerprints, sig sets, alg_policy, and readiness."""

from __future__ import annotations

import copy
import json
import subprocess
import unittest
from unittest.mock import patch

from qorhub_pq import crypto_backend
from qorhub_pq.checker import (
    alg_policy_sha256,
    check_alg_policy_floor,
    check_contract_pin_policy,
    check_entry,
    check_entry_against_policy,
    check_sigs_set,
    compute_key_fingerprint,
    evaluate_readiness,
    parse_key_id,
    validate_alg_policy,
    validate_key_binding,
    verify_entry_signatures,
)
from qorhub_pq.constants import (
    ALG_POLICY_SCHEMA,
    BAD_KEY_ID,
    COMPONENT_RAW_PUB_BYTES,
    COMPONENT_RAW_SIG_BYTES,
    PQ_ALG_NOT_ALLOWED,
    PQ_DOWNGRADE,
    PQ_KEY_FINGERPRINT_MISMATCH,
    PQ_OWNER_CLASS_BELOW_POLICY,
    PQ_POLICY_INVALID,
    PQ_POLICY_LOOSENED,
    PQ_POLICY_MISMATCH,
    PQ_SEAL_MISSING,
    PQ_SIG_INVALID,
    PQ_SIG_SET_MISMATCH,
    PQ_SIG_STRIPPED,
    PQ_SUITES,
    PQ_VERIFIER_UNAVAILABLE,
    VERDICT_SET,
    PQError,
    is_pass_verdict,
)


def _sample_policy() -> dict:
    return {
        "schema": ALG_POLICY_SCHEMA,
        "phases": [
            {
                "phase": "classical",
                "effective_seq": 0,
                "allowed_suites": ["ed25519", "ed25519+mldsa65", "mldsa65"],
                "require_seal": False,
                "min_owner_class": "OWNER_CLASSICAL",
            },
            {
                "phase": "hybrid",
                "effective_seq": 10,
                "allowed_suites": ["ed25519+mldsa65", "mldsa87"],
                "require_seal": False,
                "min_owner_class": "OWNER_PQ_VIA_BROKER",
            },
            {
                "phase": "pq-only",
                "effective_seq": 20,
                "allowed_suites": ["mldsa65", "mldsa87", "slhdsa-shake-256s", "mldsa87+slhdsa-shake-256s"],
                "require_seal": True,
                "min_owner_class": "OWNER_PQ_NATIVE",
            },
        ],
    }


class KeyIdAndPolicyTests(unittest.TestCase):
    def test_closed_suite_registry_and_fingerprint_order_independence(self) -> None:
        self.assertEqual(
            set(PQ_SUITES.keys()),
            {
                "ed25519",
                "mldsa65",
                "mldsa87",
                "slhdsa-shake-192s",
                "slhdsa-shake-256s",
                "ed25519+mldsa65",
                "mldsa87+slhdsa-shake-256s",
            },
        )
        p_a = {
            "ed25519": "11" * COMPONENT_RAW_PUB_BYTES["ed25519"],
            "mldsa65": "22" * COMPONENT_RAW_PUB_BYTES["mldsa65"],
        }
        p_b = {
            "mldsa65": "22" * COMPONENT_RAW_PUB_BYTES["mldsa65"],
            "ed25519": "11" * COMPONENT_RAW_PUB_BYTES["ed25519"],
        }
        fp_a = compute_key_fingerprint("ed25519+mldsa65", p_a)
        fp_b = compute_key_fingerprint("ed25519+mldsa65", p_b)
        self.assertEqual(fp_a, fp_b)
        suite, decoded = validate_key_binding(f"ed25519+mldsa65:{fp_a}", p_b)
        self.assertEqual(suite.name, "ed25519+mldsa65")
        self.assertEqual(len(decoded["mldsa65"]), COMPONENT_RAW_PUB_BYTES["mldsa65"])

    def test_bad_key_id_and_fingerprint_mismatch(self) -> None:
        for bad in ("ed25519", "rsa2048:" + "0" * 64, "mldsa65:" + "A" * 64, "mldsa65:" + "0" * 62):
            with self.assertRaises(PQError) as ctx:
                parse_key_id(bad)
            self.assertEqual(ctx.exception.code, BAD_KEY_ID)

        with self.assertRaises(PQError) as ctx:
            validate_key_binding("ed25519:" + "00" * 32, {"ed25519": "11" * 32})
        self.assertEqual(ctx.exception.code, PQ_KEY_FINGERPRINT_MISMATCH)

    def test_sigs_set_stripped_mismatch_and_invalid_len(self) -> None:
        hybrid = PQ_SUITES["ed25519+mldsa65"]
        with self.assertRaises(PQError) as ctx:
            check_sigs_set(hybrid, {"ed25519": "aa" * COMPONENT_RAW_SIG_BYTES["ed25519"]})
        self.assertEqual(ctx.exception.code, PQ_SIG_STRIPPED)

        with self.assertRaises(PQError) as ctx:
            check_sigs_set(
                hybrid,
                {
                    "ed25519": "aa" * COMPONENT_RAW_SIG_BYTES["ed25519"],
                    "mldsa87": "bb" * COMPONENT_RAW_SIG_BYTES["mldsa87"],
                },
            )
        self.assertEqual(ctx.exception.code, PQ_SIG_SET_MISMATCH)

        with self.assertRaises(PQError) as ctx:
            check_sigs_set(
                hybrid,
                {
                    "ed25519": "aa" * COMPONENT_RAW_SIG_BYTES["ed25519"],
                    "mldsa65": "bb" * 10,
                },
            )
        self.assertEqual(ctx.exception.code, PQ_SIG_INVALID)

    def test_verifier_unavailable_fails_closed(self) -> None:
        pub = {"ed25519": "00" * 32}
        entry = {
            "schema_version": "qorhub.log.v0.7",
            "seq": 2,
            "key_id": "ed25519:" + "00" * 32,
            "sigs": {"ed25519": "11" * 64},
        }
        with self.assertRaises(PQError) as ctx:
            verify_entry_signatures(entry, pub, backend="unavailable")
        self.assertEqual(ctx.exception.code, PQ_VERIFIER_UNAVAILABLE)
        self.assertEqual(ctx.exception.verdict, "ERROR")

    def test_alg_policy_validation_pin_floor_and_downgrade(self) -> None:
        pol = _sample_policy()
        validate_alg_policy(pol)
        sha = alg_policy_sha256(pol)
        self.assertEqual(check_contract_pin_policy({"alg_policy_sha256": sha}, pol), sha)

        with self.assertRaises(PQError) as ctx:
            check_contract_pin_policy({"alg_policy_sha256": "0" * 64}, pol)
        self.assertEqual(ctx.exception.code, PQ_POLICY_MISMATCH)

        # Non-increasing effective_seq rejected
        bad_seq = copy.deepcopy(pol)
        bad_seq["phases"][1]["effective_seq"] = 0
        with self.assertRaises(PQError) as ctx:
            validate_alg_policy(bad_seq)
        self.assertEqual(ctx.exception.code, PQ_POLICY_INVALID)

        # Suite weaker than phase rank rejected in policy definition
        bad_suite = copy.deepcopy(pol)
        bad_suite["phases"][1]["allowed_suites"].append("ed25519")
        with self.assertRaises(PQError) as ctx:
            validate_alg_policy(bad_suite)
        self.assertEqual(ctx.exception.code, PQ_POLICY_INVALID)

        # Downgrade at boundary seq == 10
        with self.assertRaises(PQError) as ctx:
            check_entry_against_policy(pol, 10, "ed25519")
        self.assertEqual(ctx.exception.code, PQ_DOWNGRADE)

        # Not allowed in hybrid allowed_suites
        with self.assertRaises(PQError) as ctx:
            check_entry_against_policy(pol, 10, "slhdsa-shake-192s")
        self.assertEqual(ctx.exception.code, PQ_ALG_NOT_ALLOWED)

        # Floor loosening: drop require_seal
        loosened = copy.deepcopy(pol)
        loosened["phases"][2]["require_seal"] = False
        with self.assertRaises(PQError) as ctx:
            check_alg_policy_floor(loosened, pol)
        self.assertEqual(ctx.exception.code, PQ_POLICY_LOOSENED)

    def test_readiness_uses_u0_verdict_enum_only_and_fails_closed(self) -> None:
        pol = _sample_policy()

        ok = evaluate_readiness(
            policy=pol,
            seq=20,
            suite_name="mldsa87",
            owner_class="OWNER_PQ_NATIVE",
            has_valid_seal=True,
            verifier_available=True,
        )
        self.assertIn(ok["verdict"], VERDICT_SET)
        self.assertEqual(ok["verdict"], "ACCEPT")
        self.assertTrue(ok["pass"])
        self.assertTrue(is_pass_verdict(ok["verdict"]))

        missing_seal = evaluate_readiness(
            policy=pol,
            seq=20,
            suite_name="mldsa87",
            owner_class="OWNER_PQ_NATIVE",
            has_valid_seal=False,
            verifier_available=True,
        )
        self.assertEqual(missing_seal["verdict"], "INCOMPLETE")
        self.assertEqual(missing_seal["code"], PQ_SEAL_MISSING)
        self.assertFalse(missing_seal["pass"])
        self.assertFalse(is_pass_verdict(missing_seal["verdict"]))

        low_owner = evaluate_readiness(
            policy=pol,
            seq=10,
            suite_name="ed25519+mldsa65",
            owner_class="OWNER_CLASSICAL",
            has_valid_seal=False,
            verifier_available=True,
        )
        self.assertEqual(low_owner["verdict"], "REJECT")
        self.assertEqual(low_owner["code"], PQ_OWNER_CLASS_BELOW_POLICY)
        self.assertFalse(low_owner["pass"])

        no_backend = evaluate_readiness(
            policy=pol,
            seq=20,
            suite_name="mldsa87",
            owner_class="OWNER_PQ_NATIVE",
            has_valid_seal=True,
            verifier_available=False,
        )
        self.assertEqual(no_backend["verdict"], "ERROR")
        self.assertEqual(no_backend["code"], PQ_VERIFIER_UNAVAILABLE)
        self.assertFalse(no_backend["pass"])

    def test_check_entry_whole_entry_verification_and_roster(self) -> None:
        from qorhub_pq.vectors import DEFAULT_VECTORS_PATH, _parse_vectors_jsonl

        vectors = {v["id"]: v for v in _parse_vectors_jsonl(DEFAULT_VECTORS_PATH.read_bytes())}
        t15 = vectors["t15-verify-hybrid-accept"]
        hybrid_entry = copy.deepcopy(t15["entry"])
        hybrid_entry["seq"] = 10
        # Re-sign? Not needed for negative checks; use seq=4 directly against policy at seq 4,
        # or test t15 seq=4 in phase 0 ("classical" phase allows ed25519+mldsa65 and OWNER_CLASSICAL).
        hybrid_entry_seq4 = copy.deepcopy(t15["entry"])
        pol = _sample_policy()
        pin = {"schema": "qorhub.contract_pin.v0", "alg_policy_sha256": alg_policy_sha256(pol)}
        roster = {hybrid_entry_seq4["key_id"]: copy.deepcopy(t15["pubkeys"])}

        # Happy whole-entry check succeeds with ACCEPT
        ok = check_entry(
            entry=hybrid_entry_seq4,
            key_roster=roster,
            alg_policy=pol,
            contract_pin=pin,
            owner_class="OWNER_CLASSICAL",
            has_valid_seal=False,
            verifier_floor=pol,
        )
        self.assertEqual(ok["verdict"], "ACCEPT")
        self.assertEqual(ok["code"], "OK")
        self.assertTrue(ok["pass"])
        self.assertEqual(ok["suite_class"], "H")

        # Unknown key_id absent from key_roster fails closed
        missing_roster = check_entry(
            entry=hybrid_entry_seq4,
            key_roster={},
            alg_policy=pol,
            contract_pin=pin,
            owner_class="OWNER_CLASSICAL",
            has_valid_seal=False,
        )
        self.assertEqual(missing_roster["verdict"], "REJECT")
        self.assertEqual(missing_roster["code"], PQ_KEY_FINGERPRINT_MISMATCH)
        self.assertFalse(missing_roster["pass"])

        # Pin mismatch fails closed before trusting policy
        bad_pin = {"schema": "qorhub.contract_pin.v0", "alg_policy_sha256": "0" * 64}
        pin_fail = check_entry(
            entry=hybrid_entry_seq4,
            key_roster=roster,
            alg_policy=pol,
            contract_pin=bad_pin,
            owner_class="OWNER_CLASSICAL",
            has_valid_seal=False,
        )
        self.assertEqual(pin_fail["verdict"], "REJECT")
        self.assertEqual(pin_fail["code"], PQ_POLICY_MISMATCH)
        self.assertFalse(pin_fail["pass"])

        # Loosened policy against verifier_floor fails closed
        loosened = copy.deepcopy(pol)
        loosened["phases"][2]["require_seal"] = False
        loosened_pin = {"schema": "qorhub.contract_pin.v0", "alg_policy_sha256": alg_policy_sha256(loosened)}
        floor_fail = check_entry(
            entry=hybrid_entry_seq4,
            key_roster=roster,
            alg_policy=loosened,
            contract_pin=loosened_pin,
            owner_class="OWNER_CLASSICAL",
            has_valid_seal=False,
            verifier_floor=pol,
        )
        self.assertEqual(floor_fail["verdict"], "REJECT")
        self.assertEqual(floor_fail["code"], PQ_POLICY_LOOSENED)
        self.assertFalse(floor_fail["pass"])

        # Tampered Ed25519 signature half in hybrid fails closed with REJECT / PQ_SIG_INVALID
        t29 = vectors["t29-verify-hybrid-ed25519-tamper-refuse"]
        ed_tamper = check_entry(
            entry=copy.deepcopy(t29["entry"]),
            key_roster={t29["entry"]["key_id"]: copy.deepcopy(t29["pubkeys"])},
            alg_policy=pol,
            contract_pin=pin,
            owner_class="OWNER_CLASSICAL",
            has_valid_seal=False,
        )
        self.assertEqual(ed_tamper["verdict"], "REJECT")
        self.assertEqual(ed_tamper["code"], PQ_SIG_INVALID)
        self.assertFalse(ed_tamper["pass"])

        # Backend unavailable yields ERROR / PQ_VERIFIER_UNAVAILABLE
        unavail = check_entry(
            entry=hybrid_entry_seq4,
            key_roster=roster,
            alg_policy=pol,
            contract_pin=pin,
            owner_class="OWNER_CLASSICAL",
            has_valid_seal=False,
            backend="unavailable",
        )
        self.assertEqual(unavail["verdict"], "ERROR")
        self.assertEqual(unavail["code"], PQ_VERIFIER_UNAVAILABLE)
        self.assertFalse(unavail["pass"])
        self.assertFalse(unavail["verifier_available"])

    def test_node_without_mldsa_returns_error_verifier_unavailable(self) -> None:
        from qorhub_pq.vectors import DEFAULT_VECTORS_PATH, _parse_vectors_jsonl

        vectors = {v["id"]: v for v in _parse_vectors_jsonl(DEFAULT_VECTORS_PATH.read_bytes())}
        t13 = vectors["t13-verify-mldsa65-accept"]

        # Case 1: Node probe fails (OpenSSL lacks ML-DSA support) -> _node_supports_pq False -> ERROR
        failed_probe = subprocess.CompletedProcess(
            args=["node"],
            returncode=1,
            stdout="",
            stderr="Error: Unknown key type ml-dsa-65",
        )
        with patch.object(crypto_backend.subprocess, "run", return_value=failed_probe):
            self.assertFalse(crypto_backend._node_supports_pq("node"))

        with (
            patch.object(crypto_backend, "_find_node_binary", return_value="node"),
            patch.object(crypto_backend, "_node_supports_pq", return_value=False),
            patch.object(crypto_backend, "_verify_via_oqs", return_value=None),
        ):
            with self.assertRaises(PQError) as ctx:
                verify_entry_signatures(copy.deepcopy(t13["entry"]), copy.deepcopy(t13["pubkeys"]))
            self.assertEqual(ctx.exception.code, PQ_VERIFIER_UNAVAILABLE)
            self.assertEqual(ctx.exception.verdict, "ERROR")

        # Case 2: _pq_verify.mjs returns unavailable:true -> ERROR PQ_VERIFIER_UNAVAILABLE (not REJECT)
        unavail_proc = subprocess.CompletedProcess(
            args=["node"],
            returncode=0,
            stdout=json.dumps(
                {"ok": True, "results": [{"ok": False, "unavailable": True, "error": "ERR_CRYPTO_UNKNOWN_KEY_TYPE"}]}
            ),
            stderr="",
        )
        with (
            patch.object(crypto_backend, "_find_node_binary", return_value="node"),
            patch.object(crypto_backend, "_node_supports_pq", return_value=True),
            patch.object(crypto_backend.subprocess, "run", return_value=unavail_proc),
        ):
            with self.assertRaises(PQError) as ctx2:
                verify_entry_signatures(copy.deepcopy(t13["entry"]), copy.deepcopy(t13["pubkeys"]))
            self.assertEqual(ctx2.exception.code, PQ_VERIFIER_UNAVAILABLE)
            self.assertEqual(ctx2.exception.verdict, "ERROR")


if __name__ == "__main__":
    unittest.main()
