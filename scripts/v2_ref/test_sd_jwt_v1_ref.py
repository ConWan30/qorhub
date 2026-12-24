#!/usr/bin/env python3
"""Tests for sd_jwt_v1_ref.py + sd_jwt_v1_vectors.json (T-0283).

Signature mode is structural (see sd_jwt_v1_ref.py): opaque signature bytes
of the exact registered length. Byte-level signature checking is covered by
signed fixtures in the Rust kernel tests.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import sd_jwt_v1_ref as sdjwt

VECTORS = json.loads(
    (Path(__file__).resolve().parents[2]
     / "docs" / "specs" / "v2" / "vectors" / "sd_jwt_v1_vectors.json"
     ).read_text(encoding="utf-8"))


def evaluate(vector):
    try:
        result = sdjwt.check_sd_jwt(
            vector["presentation"],
            vector["issuer_alg_id"],
            vector["issuer_pk_len"],
            vector.get("kb"),
        )
    except sdjwt.SdJwtReject as reject:
        return reject.code, None
    return "PASS", result


def by_name(name):
    for vector in VECTORS["vectors"]:
        if vector["name"] == name:
            return vector
    raise KeyError(name)


class CorpusTest(unittest.TestCase):
    def test_count_matches(self):
        self.assertEqual(VECTORS["count"], len(VECTORS["vectors"]))
        self.assertGreaterEqual(VECTORS["count"], 40)

    def test_every_vector_outcome(self):
        for vector in VECTORS["vectors"]:
            with self.subTest(vector=vector["name"]):
                code, _result = evaluate(copy.deepcopy(vector))
                self.assertEqual(code, vector["expect"])

    def test_pass_claims_exact(self):
        for vector in VECTORS["vectors"]:
            if vector["expect"] != "PASS" or "expect_claims" not in vector:
                continue
            with self.subTest(vector=vector["name"]):
                _code, result = evaluate(copy.deepcopy(vector))
                self.assertEqual(result["claims"], vector["expect_claims"])
                self.assertEqual(result["code"], sdjwt.PASS_CODE)

    def test_undisclosed_claim_never_reconstructed(self):
        _code, result = evaluate(
            copy.deepcopy(by_name("basic_two_disclosed_hidden_and_decoy")))
        self.assertNotIn("argv", result["claims"])
        self.assertNotIn("_sd", result["claims"])
        self.assertEqual(result["disclosed"], 2)


class MutationTest(unittest.TestCase):
    """Each mutation must flip at least one corpus verdict."""

    def test_mutation_alg_none_accepted(self):
        vector = by_name("alg_none")
        original = dict(sdjwt.JWS_ALGS)
        try:
            sdjwt.JWS_ALGS["none"] = (sdjwt.ALG_ML_DSA_65, 1952, 3309)
            code, _ = evaluate(copy.deepcopy(vector))
        finally:
            sdjwt.JWS_ALGS.clear()
            sdjwt.JWS_ALGS.update(original)
        self.assertNotEqual(code, vector["expect"])

    def test_mutation_digest_over_decoded_bytes(self):
        # RFC 9901 digests cover the ASCII disclosure segment, not the
        # decoded JSON bytes. Hashing the wrong input must break a PASS.
        vector = by_name("basic_two_disclosed_hidden_and_decoy")
        original = sdjwt._parse_disclosure

        def mutated(segment):
            import hashlib
            digest, claim = original(segment)
            raw = sdjwt.b64url_decode_strict(segment)
            wrong = sdjwt.b64url_encode(hashlib.sha256(raw).digest())
            return wrong, claim

        try:
            sdjwt._parse_disclosure = mutated
            code, _ = evaluate(copy.deepcopy(vector))
        finally:
            sdjwt._parse_disclosure = original
        self.assertNotEqual(code, vector["expect"])

    def test_mutation_kb_checks_skipped(self):
        vector = by_name("kb_sd_hash_mismatch")
        original = sdjwt._check_kb
        try:
            sdjwt._check_kb = lambda *_args: True
            code, _ = evaluate(copy.deepcopy(vector))
        finally:
            sdjwt._check_kb = original
        self.assertNotEqual(code, vector["expect"])

    def test_mutation_cnf_binding_skipped(self):
        # Skipping cnf validation/binding must flip the null-cnf and
        # mismatched-kid verdicts (CODEX-ASTRA Round 1 BLOCK 2).
        original = sdjwt._check_cnf
        try:
            sdjwt._check_cnf = lambda *_args: None
            for name in ("cnf_null", "cnf_kid_mismatch"):
                vector = by_name(name)
                code, _ = evaluate(copy.deepcopy(vector))
                self.assertNotEqual(code, vector["expect"], name)
        finally:
            sdjwt._check_cnf = original

    def test_mutation_kb_typ_not_required(self):
        # Treating KB typ as optional must flip kb_typ_missing.
        vector = by_name("kb_typ_missing")
        original = sdjwt._check_header

        def mutated(header, pinned_alg_id, expected_typ, typ_required):
            return original(header, pinned_alg_id, expected_typ, False)

        try:
            sdjwt._check_header = mutated
            code, _ = evaluate(copy.deepcopy(vector))
        finally:
            sdjwt._check_header = original
        self.assertNotEqual(code, vector["expect"])

    def test_mutation_lenient_base64url(self):
        vector = by_name("disclosure_invalid_b64url")
        original = sdjwt.b64url_decode_strict

        def lenient(text):
            import base64
            cleaned = text.replace("+", "-").replace("/", "_")
            cleaned = cleaned[: len(cleaned) - (len(cleaned) % 4)]
            return base64.urlsafe_b64decode(cleaned.encode("ascii"))

        try:
            sdjwt.b64url_decode_strict = lenient
            code, _ = evaluate(copy.deepcopy(vector))
        finally:
            sdjwt.b64url_decode_strict = original
        self.assertNotEqual(code, vector["expect"])


if __name__ == "__main__":
    unittest.main()
