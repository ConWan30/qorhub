#!/usr/bin/env python3
"""Unit tests for scripts/v2_ref/qor_v2_ref.py (Python 3 stdlib only)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import sys
import base64
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import qor_v2_ref as ref

FROZEN_PAYLOAD_TYPE = "application/vnd.qorhub.witness.v1+json"
FROZEN_PAYLOAD = b'{"argv":["pytest","-q"],"exit_code":0,"host_seq":42,"schema":"qor.witness.v1"}'
FROZEN_PAE_SHA256 = "ab918864d1cd14cd087066ec6e0c373d62daba392d4a549ccf93d57f1dbf898e"
FROZEN_M_PRIME_SHA256 = "61a8ea5c138095d05b6ea02c695bab5763d6e0331755b203fc8954796da73fc7"


class TestFrozenAnchors(unittest.TestCase):
    def test_payload_is_canonical(self):
        value = {"schema": "qor.witness.v1", "host_seq": 42,
                 "exit_code": 0, "argv": ["pytest", "-q"]}
        self.assertEqual(FROZEN_PAYLOAD, ref.canonicalize(value))

    def test_dsse_pae_anchor_130_bytes(self):
        pae = ref.pae(FROZEN_PAYLOAD_TYPE, FROZEN_PAYLOAD)
        self.assertEqual(130, len(pae))
        self.assertEqual(FROZEN_PAE_SHA256, hashlib.sha256(pae).hexdigest())

    def test_rfc10073_m_prime_anchor_127_bytes(self):
        pae = ref.pae(FROZEN_PAYLOAD_TYPE, FROZEN_PAYLOAD)
        m_prime = ref.rfc10073_m_prime(pae, ctx=b"")
        self.assertEqual(127, len(m_prime))
        self.assertEqual(FROZEN_M_PRIME_SHA256, hashlib.sha256(m_prime).hexdigest())

    def test_m_prime_hashes_every_pae_byte(self):
        pae = bytearray(ref.pae(FROZEN_PAYLOAD_TYPE, FROZEN_PAYLOAD))
        before = ref.rfc10073_m_prime(bytes(pae))
        pae[-1] ^= 0x01
        self.assertNotEqual(before, ref.rfc10073_m_prime(bytes(pae)))


class TestQorJcsV2(unittest.TestCase):
    def test_utf16_code_unit_ordering(self):
        # U+1F600 (UTF-16 D83D DE00) sorts before U+FF5E in code-unit order,
        # the reverse of code-point order.
        value = {"\uff5e": 1, "\U0001F600": 2}
        self.assertEqual(
            '{"\U0001F600":2,"\uff5e":1}'.encode("utf-8"),
            ref.canonicalize(value),
        )

    def test_mutation_codepoint_ordering_would_differ(self):
        # Mutation self-check: sorting by code point flips the frozen order,
        # proving the UTF-16 ordering assertion above is load-bearing.
        value = {"\uff5e": 1, "\U0001F600": 2}
        codepoint = b"{" + b",".join(
            ref._escape_string(k).encode("utf-8") + b":" + ref.canonicalize(v)
            for k, v in sorted(value.items())
        ) + b"}"
        self.assertNotEqual(codepoint, ref.canonicalize(value))

    def test_lone_surrogates_rejected(self):
        for bad in ("\ud800", "\udfff", "ok\udc00x"):
            with self.assertRaises(ref.JcsError):
                ref.canonicalize({"k": bad})
            with self.assertRaises(ref.JcsError):
                ref.canonicalize({bad: 1})

    def test_floats_and_negative_zero_rejected(self):
        for bad in (1.0, -0.0, 0.5, float("nan"), float("inf")):
            with self.assertRaises(ref.JcsError):
                ref.canonicalize({"k": bad})

    def test_integer_bounds(self):
        self.assertEqual(b"9007199254740991", ref.canonicalize(2**53 - 1))
        self.assertEqual(b"-9007199254740991", ref.canonicalize(-(2**53 - 1)))
        for bad in (2**53, -(2**53), 2**64):
            with self.assertRaises(ref.JcsError):
                ref.canonicalize(bad)

    def test_bool_is_not_an_integer(self):
        self.assertEqual(b"true", ref.canonicalize(True))
        self.assertEqual(b'{"k":false}', ref.canonicalize({"k": False}))

    def test_large_counters_are_base10_strings(self):
        self.assertEqual(b'{"host_seq":"18446744073709551615"}',
                         ref.canonicalize({"host_seq": "18446744073709551615"}))

    def test_parse_rejections(self):
        for raw in (b'\xef\xbb\xbf{"a":1}', b'{"a":1}\r', b'{"a":1,"a":2}',
                    b'{"a":1.5}', b'{"a":-0.0}', b'{"a":NaN}'):
            with self.assertRaises(ref.JcsError, msg=repr(raw)):
                ref.parse_and_canonicalize(raw)

    def test_parse_round_trip(self):
        raw = b'{ "b": [1, "x", null], "a": {"n": -42} }'
        self.assertEqual(b'{"a":{"n":-42},"b":[1,"x",null]}',
                         ref.parse_and_canonicalize(raw))

    def test_string_escapes(self):
        self.assertEqual(b'"a\\u0001b\\n\\""', ref.canonicalize('a\x01b\n"'))


class TestMerkleAndSeals(unittest.TestCase):
    def test_leaf_and_node_formulas(self):
        digest = hashlib.sha256(b"payload").digest()
        self.assertEqual(hashlib.sha256(b"\x00" + digest).digest(),
                         ref.merkle_leaf(digest))
        self.assertEqual(
            hashlib.sha256(b"\x01" + digest + digest).digest(),
            ref.merkle_node(digest, digest))

    def test_root_empty_and_single(self):
        self.assertEqual(hashlib.sha256(b"").digest(), ref.merkle_root([]))
        digest = hashlib.sha256(b"x").digest()
        self.assertEqual(ref.merkle_leaf(digest), ref.merkle_root([digest]))

    def test_seal_interval_64(self):
        self.assertFalse(ref.seal_due(63))
        self.assertTrue(ref.seal_due(64))
        self.assertTrue(ref.seal_due(128))
        self.assertTrue(ref.seal_due(7, closing=True))
        self.assertFalse(ref.seal_due(0))


class TestThumbprints(unittest.TestCase):
    def test_round_trip(self):
        pub = bytes(range(32))
        text = ref.key_thumbprint("ed25519-strict", pub)
        self.assertTrue(text.startswith("qorkey:sha256:"))
        self.assertEqual(
            hashlib.sha256(b"\x00\x01" + pub).digest(),
            ref.parse_key_thumbprint(text))

    def test_algorithm_binding_defeats_confusion(self):
        # Standard S2.1: SHA-256(u16_be(alg_id) || pk). Same key bytes under
        # two algorithms must thumbprint differently (T-0256 review finding).
        pub = bytes(range(32))
        self.assertNotEqual(ref.key_thumbprint("ed25519-strict", pub),
                            ref.key_thumbprint("ml-dsa-65", pub))
        self.assertEqual(ref.key_thumbprint(0x0201, pub),
                         ref.key_thumbprint("mldsa65-ed25519-sha512", pub))
        with self.assertRaises(ValueError):
            ref.key_thumbprint("rsa-2048", pub)

    def test_malformed_rejected(self):
        for bad in ("qorkey:sha256:zz", "sha256:" + "0" * 64, "qorkey:sha256:" + "0" * 63):
            with self.assertRaises(ValueError):
                ref.parse_key_thumbprint(bad)


def _kel_event(**overrides):
    event = {
        "schema": "qorhub.kel.v2",
        "event_type": "inception",
        "scid": "zQmExampleScid",
        "seq": 0,
        "prev_event_sha256": "0" * 64,
        "current_threshold": "1",
        "current_keys": [{"alg": "mldsa65-ed25519-sha512",
                         "pub_b64u": base64.urlsafe_b64encode(b"\x11" * 1984).decode("ascii").rstrip("=")}],
        "next_threshold": "1",
        "next_key_digests": ["sha256:" + "9f" * 32],
        "anchor_policy_sha256": "3a" * 32,
    }
    event.update(overrides)
    return event


class TestKel(unittest.TestCase):
    def test_inception_valid(self):
        ref.validate_kel_event(_kel_event())

    def test_structural_rejections(self):
        for overrides in (
            {"event_type": "bogus"},
            {"seq": 1},
            {"prev_event_sha256": "ab" * 32},
            {"current_keys": []},
            {"current_keys": [{"alg": "rsa-2048", "pub_b64u": "AAAA"}]},
            {"current_keys": [{"alg": "mldsa65-ed25519-sha512", "pub_b64u": "AAAA"}]},
            {"next_key_digests": []},
            {"next_key_digests": ["sha256:xyz"]},
            {"current_threshold": "0"},
            {"current_threshold": 1},
        ):
            with self.assertRaises(ref.KelError, msg=str(overrides)):
                ref.validate_kel_event(_kel_event(**overrides))

    def test_duplicity_detection(self):
        first = _kel_event()
        fork = _kel_event(anchor_policy_sha256="4b" * 32)
        self.assertFalse(ref.detect_duplicity([first]))
        self.assertTrue(ref.detect_duplicity([first, fork]))


class TestVerdict(unittest.TestCase):
    def test_unanchored_is_not_anchored(self):
        base = {"schema": "qor.verdict.v2", "honest_limits": "No anchor checked."}
        ref.validate_verdict({**base, "verdict": "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED"})
        ref.validate_verdict({**base, "verdict": "VERIFIED_ANCHORED_PQ"})
        with self.assertRaises(ref.VerdictError):
            ref.validate_verdict({**base, "verdict": "VER" + "IFIED"})

    def test_fail_requires_detail_and_notice_required(self):
        with self.assertRaises(ref.VerdictError):
            ref.validate_verdict({"schema": "qor.verdict.v2",
                                  "verdict": "FAIL_KEL_DUPLICITY",
                                  "honest_limits": "x"})
        with self.assertRaises(ref.VerdictError):
            ref.validate_verdict({"schema": "qor.verdict.v2",
                                  "verdict": "PARTIAL", "detail": "y"})


if __name__ == "__main__":
    unittest.main()
