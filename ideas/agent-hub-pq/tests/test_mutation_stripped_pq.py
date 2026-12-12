"""Mutation test: accepting a stripped PQ signature on a hybrid entry MUST fail tests."""

from __future__ import annotations

import unittest
from unittest.mock import patch

import qorhub_pq.checker as pq_checker
from qorhub_pq.constants import PQ_SIG_INVALID, PQ_SIG_STRIPPED, VECTORS_MISMATCH, PQError
from qorhub_pq.vectors import DEFAULT_VECTORS_PATH, _evaluate_vector, _parse_vectors_jsonl, run_vectors


def _mutated_verify_entry_signatures(entry: dict, pubkeys: dict[str, str], *, backend: str = "auto"):
    """Simulated buggy verifier that accepts hybrid entries with only a valid Ed25519 sig."""
    suite, pub_bytes = pq_checker.validate_key_binding(entry.get("key_id"), pubkeys)
    sigs = entry.get("sigs")
    if suite.name == "ed25519+mldsa65" and isinstance(sigs, dict) and set(sigs.keys()) == {"ed25519"}:
        msg = pq_checker.entry_signing_bytes(entry)
        sig_ed = bytes.fromhex(sigs["ed25519"])
        ok = pq_checker.verify_component_batch([("ed25519", pub_bytes["ed25519"], msg, sig_ed)], backend=backend)
        if ok[0]:
            return suite
    return _ORIG_VERIFY(entry, pubkeys, backend=backend)


def _mutated_verify_entry_signatures_ignore_hybrid_ed25519(
    entry: dict, pubkeys: dict[str, str], *, backend: str = "auto"
):
    """Simulated buggy verifier that ignores the Ed25519 component on ed25519+mldsa65 entries."""
    suite, pub_bytes = pq_checker.validate_key_binding(entry.get("key_id"), pubkeys)
    sig_bytes = pq_checker.check_sigs_set(suite, entry.get("sigs"))
    if suite.name == "ed25519+mldsa65":
        msg = pq_checker.entry_signing_bytes(entry)
        ok = pq_checker.verify_component_batch(
            [("mldsa65", pub_bytes["mldsa65"], msg, sig_bytes["mldsa65"])],
            backend=backend,
        )
        if not ok[0]:
            raise PQError(PQ_SIG_INVALID, "/sigs/mldsa65", "mldsa65 signature verification failed")
        return suite
    return _ORIG_VERIFY(entry, pubkeys, backend=backend)


_ORIG_VERIFY = pq_checker.verify_entry_signatures


class StrippedPqMutationTests(unittest.TestCase):
    def test_mutation_accepting_stripped_pq_signature_causes_runner_failure(self) -> None:
        raw = DEFAULT_VECTORS_PATH.read_bytes()
        vectors = {v["id"]: v for v in _parse_vectors_jsonl(raw)}
        stripped_vec = vectors["t08-sigset-stripped-pq-refuse"]

        # Baseline rejects with PQ_SIG_STRIPPED
        baseline = _evaluate_vector(stripped_vec)
        self.assertEqual(baseline["status"], "REFUSE")
        self.assertEqual(baseline["code"], PQ_SIG_STRIPPED)

        # Under the mutation, both single-vector check and run_vectors() fail closed
        with (
            patch("qorhub_pq.checker.verify_entry_signatures", side_effect=_mutated_verify_entry_signatures),
            patch("qorhub_pq.vectors.verify_entry_signatures", side_effect=_mutated_verify_entry_signatures),
        ):
            mutated_res = _evaluate_vector(stripped_vec)
            self.assertNotEqual(mutated_res["code"], PQ_SIG_STRIPPED)
            self.assertEqual(mutated_res["status"], "ACCEPT")

            with self.assertRaises(PQError) as ctx:
                run_vectors()
            self.assertEqual(ctx.exception.code, VECTORS_MISMATCH)

    def test_mutation_ignoring_hybrid_ed25519_half_causes_runner_failure(self) -> None:
        raw = DEFAULT_VECTORS_PATH.read_bytes()
        vectors = {v["id"]: v for v in _parse_vectors_jsonl(raw)}
        ed_tamper_vec = vectors["t29-verify-hybrid-ed25519-tamper-refuse"]

        baseline = _evaluate_vector(ed_tamper_vec)
        self.assertEqual(baseline["status"], "REFUSE")
        self.assertEqual(baseline["code"], PQ_SIG_INVALID)

        with (
            patch(
                "qorhub_pq.checker.verify_entry_signatures",
                side_effect=_mutated_verify_entry_signatures_ignore_hybrid_ed25519,
            ),
            patch(
                "qorhub_pq.vectors.verify_entry_signatures",
                side_effect=_mutated_verify_entry_signatures_ignore_hybrid_ed25519,
            ),
        ):
            mutated_res = _evaluate_vector(ed_tamper_vec)
            self.assertEqual(mutated_res["status"], "ACCEPT")

            with self.assertRaises(PQError) as ctx:
                run_vectors()
            self.assertEqual(ctx.exception.code, VECTORS_MISMATCH)


if __name__ == "__main__":
    unittest.main()
