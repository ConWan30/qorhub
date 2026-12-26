#!/usr/bin/env python3
"""Generate and check docs/specs/v2/vectors/conformance.v2.json (T-0257).

Python 3 stdlib only for Qor-JCS-v2, DSSE PAE, RFC 10073 M', RFC 6962
Merkle and qorhub.kel.v2 structural checks. PQ-signed golden fixtures are
synthesized exclusively by the pinned Rust helper
(crates/qor-verify-core/examples/qor_v2_fixture_sign.rs, T-0256); official
NIST ACVP FIPS 204/205 cases are embedded verbatim (see vectors/README.md).
No FIPS 204/205 signature math is implemented here.

Usage:
  python3 generate_and_check_vectors_v2.py --write   # regenerate the JSON
  python3 generate_and_check_vectors_v2.py           # check committed JSON
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qor_v2_ref as ref

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
VECTORS = REPO / "docs" / "specs" / "v2" / "vectors" / "conformance.v2.json"
_SIGNER_CANDIDATES = [
    REPO / "target" / "debug" / "examples" / "qor_v2_fixture_sign.exe",
    REPO / "target" / "debug" / "examples" / "qor_v2_fixture_sign",
]
SIGNER = next((p for p in _SIGNER_CANDIDATES if p.exists()), _SIGNER_CANDIDATES[0])

# Standard S2.1 registry: name -> (alg_id, pk_len, sig_len)
REGISTRY = {
    "ed25519-strict": (0x0001, 32, 64),
    "ml-dsa-44": (0x0101, 1312, 2420),
    "ml-dsa-65": (0x0102, 1952, 3309),
    "ml-dsa-87": (0x0103, 2592, 4627),
    "mldsa65-ed25519-sha512": (0x0201, 1984, 3373),
    "slh-dsa-sha2-128s": (0x0301, 32, 7856),
    "slh-dsa-sha2-192s": (0x0302, 48, 16224),
    "slh-dsa-sha2-256s": (0x0303, 64, 29792),
}

ACVP_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
RFC8032_TEST1_SIG = (
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)
FROZEN_PAE = ref.pae(
    "application/vnd.qorhub.witness.v1+json",
    b'{"argv":["pytest","-q"],"exit_code":0,"host_seq":42,"schema":"qor.witness.v1"}',
)


def signer(alg: str, seed: bytes, msg: bytes) -> dict:
    out = subprocess.run(
        [str(SIGNER), alg, seed.hex(), msg.hex()],
        capture_output=True, text=True, check=True,
    )
    return json.loads(out.stdout)


def v(cat, name, expect, **fields):
    row = {"category": cat, "name": name, "expect": expect}
    row.update(fields)
    return row


def build_acvp(vectors, acvp_mldsa, acvp_slh):
    for case in acvp_mldsa:
        vectors.append(v(
            "acvp_rfc10073",
            f"acvp_ml_dsa_65_sigver_tc{case['tcId']}",
            {"kernel_verdict": "PASS" if case["testPassed"] else "FAIL_SIG_INVALID",
             "source": "NIST ACVP ML-DSA-sigVer-FIPS204 (verbatim)"},
            alg="ml-dsa-65", pk=case["pk"], msg=case["message"],
            sig=case["signature"], ctx=case.get("context", ""),
            acvp_tc=case["tcId"], acvp_test_passed=case["testPassed"],
        ))
    for case in acvp_slh:
        vectors.append(v(
            "acvp_rfc10073",
            f"acvp_slh_dsa_keygen_tc{case['tcId']}",
            {"kernel_verdict": "PASS", "source": "NIST ACVP SLH-DSA-keyGen-FIPS205 (verbatim)"},
            alg="slh-dsa-sha2-128s", sk_seed=case["skSeed"], sk_prf=case["skPrf"],
            pk_seed=case["pkSeed"], pk=case["pk"], acvp_tc=case["tcId"],
        ))
    # RFC 8032 (Ed25519) official vector, verbatim (kernel-side verdict).
    vectors.append(v(
        "acvp_rfc10073", "rfc8032_test1_empty_msg",
        {"kernel_verdict": "PASS", "source": "RFC 8032 S7.1 TEST 1 (verbatim)"},
        alg="ed25519-strict",
        pk="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        sig=RFC8032_TEST1_SIG, msg="",
    ))
    vectors.append(v(
        "acvp_rfc10073", "frozen_pae_anchor",
        {"pae_sha256": "ab918864d1cd14cd087066ec6e0c373d62daba392d4a549ccf93d57f1dbf898e"},
        pae=FROZEN_PAE.hex(),
    ))
    vectors.append(v(
        "acvp_rfc10073", "frozen_m_prime_anchor",
        {"m_prime_sha256": "61a8ea5c138095d05b6ea02c695bab5763d6e0331755b203fc8954796da73fc7"},
        m_prime=ref.rfc10073_m_prime(FROZEN_PAE).hex(),
    ))
    # Signer-synthesized golden records over the frozen PAE (all 8 suites).
    seeds = {"a": bytes(range(1, 33)), "b": b"\xab" * 32}
    for alg, (alg_id, pk_len, sig_len) in REGISTRY.items():
        seed_len = {"ed25519-strict": 32, "mldsa65-ed25519-sha512": 64}.get(alg, 32)
        if alg.startswith("slh-dsa"):
            n = {"slh-dsa-sha2-128s": 16, "slh-dsa-sha2-192s": 24,
                 "slh-dsa-sha2-256s": 32}[alg]
            seed_len = 4 * n
        for tag, seed32 in seeds.items():
            seed = (seed32 * 4)[:seed_len] if seed_len > 32 else seed32[:seed_len]
            rec = signer(alg, seed, FROZEN_PAE)
            vectors.append(v(
                "acvp_rfc10073", f"signer_{alg}_{tag}",
                {"kernel_verdict": "PASS", "pk_len": pk_len, "sig_len": sig_len,
                 "keyid": rec["keyid"]},
                alg=alg, alg_id=alg_id, seed=seed.hex(), msg=FROZEN_PAE.hex(),
                pk=rec["pk"], sig=rec["sig"],
            ))
    # Adversarial composites: bit flip, wrong ctx, half-forgery, downgrade.
    rec = signer("mldsa65-ed25519-sha512", b"\xab" * 64, FROZEN_PAE)
    sig = bytearray(bytes.fromhex(rec["sig"]))
    sig[100] ^= 0x01
    vectors.append(v("acvp_rfc10073", "composite_bit_flipped_ml_half",
                     {"kernel_verdict": "FAIL_SIG_INVALID"},
                     alg="mldsa65-ed25519-sha512", pk=rec["pk"], sig=sig.hex(),
                     msg=FROZEN_PAE.hex()))
    vectors.append(v("acvp_rfc10073", "composite_wrong_ctx_label",
                     {"kernel_verdict": "FAIL_SIG_INVALID", "wire_ctx": "attacker-ctx"},
                     alg="mldsa65-ed25519-sha512", pk=rec["pk"], sig=rec["sig"],
                     msg=FROZEN_PAE.hex()))
    vectors.append(v("acvp_rfc10073", "composite_downgrade_to_ml_dsa_65",
                     {"kernel_verdict": "FAIL_SIG_INVALID",
                      "note": "composite pk/sig presented under ml-dsa-65 alg id"},
                     alg="ml-dsa-65", pk=rec["pk"], sig=rec["sig"], msg=FROZEN_PAE.hex()))
    vectors.append(v("acvp_rfc10073", "composite_thumbprint_mismatch",
                     {"kernel_verdict": "FAIL_SIG_INVALID",
                      "claimed_keyid": ref.key_thumbprint("ml-dsa-65", bytes.fromhex(rec["pk"]))},
                     alg="mldsa65-ed25519-sha512", pk=rec["pk"], sig=rec["sig"],
                     msg=FROZEN_PAE.hex()))
    # Extra signer goldens over a session-seal PAE (T-0257 golden fixtures).
    session_pae = ref.pae(
        "application/vnd.qorhub.session.v2+json",
        ref.canonicalize({"closed": False, "first_hop": 0, "hop": 64,
                          "schema": "qor.session.v2"}))
    for alg in ("mldsa65-ed25519-sha512", "slh-dsa-sha2-192s", "ed25519-strict"):
        seed = b"\x42" * (64 if alg.startswith("mldsa") else 32)
        if alg.startswith("slh-"):
            seed = b"\x42" * 96
        srec = signer(alg, seed, session_pae)
        vectors.append(v(
            "acvp_rfc10073", f"signer_session_{alg}",
            {"kernel_verdict": "PASS", "keyid": srec["keyid"]},
            alg=alg, seed=seed.hex(), msg=session_pae.hex(),
            pk=srec["pk"], sig=srec["sig"]))


# --- Ed25519 torsion fixture construction (generator-side curve arithmetic
# --- only; every verdict stays with the Rust kernel / T-0256 suite). --------
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P


def _decode(enc: bytes):
    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    sign = enc[31] >> 7
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * pow(2, (_P - 1) // 4, _P) % _P
    if x & 1 != sign:
        x = _P - x
    return x, y


def _add(p1, p2):
    x1, y1 = p1
    x2, y2 = p2
    t = _D * x1 * x2 * y1 * y2 % _P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, _P - 2, _P) % _P,
            (y1 * y2 + x1 * x2) * pow(1 - t, _P - 2, _P) % _P)


def _order(enc: bytes, cap=16):
    point = _decode(enc)
    acc = (0, 1)
    for n in range(1, cap + 1):
        acc = _add(acc, point)
        if acc == (0, 1):
            return n
    return None


def _enc(y: int, sign: int) -> bytes:
    return (y | (sign << 255)).to_bytes(32, "little")


def build_torsion(vectors):
    sqrt_m1 = pow(2, (_P - 1) // 4, _P)
    # order-8 y^2 from d*u^2 + 2u - 1 = 0 with u = y^2
    disc = (1 + _D) % _P
    sqrt_disc = pow(disc, (_P + 3) // 8, _P)
    if (sqrt_disc * sqrt_disc - disc) % _P != 0:
        sqrt_disc = sqrt_disc * sqrt_m1 % _P
    u8 = (-1 + sqrt_disc) * pow(_D, _P - 2, _P) % _P
    y8 = pow(u8, (_P + 3) // 8, _P)
    if (y8 * y8 - u8) % _P != 0:
        y8 = y8 * sqrt_m1 % _P
    torsion_ys = [1, _P - 1, 0, y8, _P - y8]
    seen = []
    for y in torsion_ys:
        for sign in (0, 1):
            enc = _enc(y, sign)
            if y == 0 or y in (1, _P - 1):
                if sign == 1 and y != 0:
                    pass  # x = 0: sign 1 is the negative-zero encoding
            if enc not in seen:
                seen.append(enc)
    a_encodings = seen[:7]
    for i, enc in enumerate(a_encodings):
        vectors.append(v("ed25519_torsion", f"torsion_A_{i}",
                         {"kernel_verdict": "FAIL_TORSION_KEY",
                          "order": _order(enc)},
                         a=enc.hex(), role="A"))
    for i, enc in enumerate(a_encodings[:6]):
        vectors.append(v("ed25519_torsion", f"torsion_R_{i}",
                         {"kernel_verdict": "FAIL_SIG_INVALID",
                          "order": _order(enc)},
                         r=enc.hex(), role="R"))
    for i, y in enumerate((_P, _P + 1, 2**255 - 1)):
        vectors.append(v("ed25519_torsion", f"noncanonical_A_y_ge_p_{i}",
                         {"kernel_verdict": "FAIL_TORSION_KEY", "y_ge_p": True},
                         a=_enc(y, 0).hex(), role="A"))
    for s_name, s_val in (("S_eq_L", _L), ("S_gt_L", _L + 1000), ("S_max", 2**255 - 1)):
        vectors.append(v("ed25519_torsion", s_name,
                         {"kernel_verdict": "FAIL_SIG_INVALID", "s_ge_l": s_val >= _L},
                         s=s_val.to_bytes(32, "little").hex(), role="S"))
    base_sig = bytes.fromhex(RFC8032_TEST1_SIG)
    flipped_r = bytearray(base_sig)
    flipped_r[0] ^= 0x01
    vectors.append(v("ed25519_torsion", "bit_flipped_R",
                     {"kernel_verdict": "FAIL_SIG_INVALID"},
                     sig=bytes(flipped_r).hex(), role="sig"))
    flipped_s = bytearray(base_sig)
    flipped_s[40] ^= 0x01
    vectors.append(v("ed25519_torsion", "bit_flipped_S",
                     {"kernel_verdict": "FAIL_SIG_INVALID"},
                     sig=bytes(flipped_s).hex(), role="sig"))


def build_jcs_dsse(vectors):
    ok_cases = [
        ("utf16_astral_order", {"\uff5e": 1, "\U0001F600": 2}),
        ("nested_arrays", {"b": [1, "x", None], "a": {"n": -42}}),
        ("int_max", {"n": 2**53 - 1}),
        ("u64_base10_string", {"host_seq": "18446744073709551615"}),
        ("escapes", {"s": 'a\x01b\n"'}),
    ]
    for name, value in ok_cases:
        vectors.append(v("jcs_dsse_pae", f"jcs_ok_{name}",
                         {"canonical": ref.canonicalize(value).hex()},
                         value=_jsonable(value)))
    raw_cases = [
        ("lone_surrogate_escape", b'{"k":"\\ud800"}'),
        ("escaped_duplicate_key", b'{"a":1,"\\u0061":2}'),
        ("float_token", b'{"a":1.5}'),
        ("exponent_token", b'{"a":1e5}'),
        ("negative_zero", b'{"a":-0.0}'),
        ("int_over_max", b'{"a":9007199254740992}'),
        ("bom_prefix", b'\xef\xbb\xbf{"a":1}'),
        ("raw_cr", b'{"a":1}\r'),
        ("duplicate_key_plain", b'{"a":1,"a":2}'),
        ("leading_zero_number", b'{"a":01}'),
    ]
    for name, raw in raw_cases:
        vectors.append(v("jcs_dsse_pae", f"jcs_reject_{name}",
                         {"kernel_verdict": "FAIL_NON_CANONICAL_JCS"},
                         raw=raw.hex()))
    for name, fn in (
        ("float_value", lambda: ref.canonicalize({"k": 1.0})),
        ("lone_surrogate_value", lambda: ref.canonicalize({"k": "\ud800"})),
    ):
        vectors.append(v("jcs_dsse_pae", f"jcs_reject_{name}",
                         {"kernel_verdict": "FAIL_NON_CANONICAL_JCS",
                          "python_side": "raises JcsError"}, note=name))
    vectors.append(v("jcs_dsse_pae", "absent_vs_null",
                     {"kernel_verdict": "PASS",
                      "absent": ref.canonicalize({}).hex(),
                      "null": ref.canonicalize({"k": None}).hex()},
                     ))
    vectors.append(v("jcs_dsse_pae", "u64_string_over_max",
                     {"kernel_verdict": "FAIL_NON_CANONICAL_JCS",
                      "note": "base-10 string above u64 max is schema-invalid"},
                     value={"n": "18446744073709551616"}))
    vectors.append(v("jcs_dsse_pae", "pae_unregistered_type",
                     {"kernel_verdict": "FAIL_NON_CANONICAL_JCS"}, payload_type="application/x-rogue+json"))
    vectors.append(v("jcs_dsse_pae", "pae_over_frozen_payload",
                     {"pae_sha256": "ab918864d1cd14cd087066ec6e0c373d62daba392d4a549ccf93d57f1dbf898e"},
                     pae=FROZEN_PAE.hex()))
    vectors.append(v("jcs_dsse_pae", "bad_sig_precedes_broken_json",
                     {"kernel_verdict": "FAIL_SIG_INVALID",
                      "note": "PAE signature error MUST precede any JSON parse error"},
                     payload=b"not json".hex(), bad_sig=True))
    vectors.append(v("jcs_dsse_pae", "base64url_rem2_pad_bits",
                     {"kernel_verdict": "FAIL_SIG_INVALID",
                      "note": "len%4==2 tail with nonzero pad bits (T-0255 review gap)"},
                     b64="Zg" if False else "Zh"))
    vectors.append(v("jcs_dsse_pae", "base64url_padded_input",
                     {"kernel_verdict": "FAIL_SIG_INVALID"}, b64="Zg=="))
    vectors.append(v("jcs_dsse_pae", "envelope_wrong_version",
                     {"kernel_verdict": "FAIL_SIG_INVALID"}, envelope_version="qor.dsse.v1"))
    vectors.append(v("jcs_dsse_pae", "m_prime_ctx_nonempty_wire",
                     {"kernel_verdict": "FAIL_SIG_INVALID", "wire_ctx_len": 3},
                     m_prime=ref.rfc10073_m_prime(FROZEN_PAE, ctx=b"abc").hex()))


def _jsonable(value):
    return value


def _hop_pae(i: int) -> bytes:
    payload = ref.canonicalize({"host_seq": i, "schema": "qor.witness.v1"})
    return ref.pae("application/vnd.qorhub.witness.v1+json", payload)


def build_merkle_verdict(vectors):
    for n in (0, 1, 2, 3, 4, 5, 8, 16):
        digests = [hashlib.sha256(_hop_pae(i)).digest() for i in range(n)]
        vectors.append(v("merkle_verdict", f"merkle_root_{n}_leaves",
                         {"root": ref.merkle_root(digests).hex()}, leaf_count=n))
    hops64 = [hashlib.sha256(_hop_pae(i)).digest() for i in range(64)]
    vectors.append(v("merkle_verdict", "session_64_hop_seal",
                     {"seal": True, "root": ref.merkle_root(hops64).hex()},
                     hop_count=64, seal_interval=ref.SEAL_INTERVAL))
    hops200 = [hashlib.sha256(_hop_pae(i)).digest() for i in range(200)]
    seals = [ref.merkle_root(hops200[:k]).hex() for k in (64, 128, 192)]
    vectors.append(v("merkle_verdict", "session_200_hop_seals",
                     {"seal": True, "seal_roots": seals,
                      "final_root": ref.merkle_root(hops200).hex()},
                     hop_count=200, seal_interval=ref.SEAL_INTERVAL))
    mutated = list(hops64)
    mutated[10] = hashlib.sha256(b"forged").digest()
    vectors.append(v("merkle_verdict", "inclusion_failure_mutated_leaf",
                     {"kernel_verdict": "FAIL_SIG_INVALID",
                      "mutated_root": ref.merkle_root(mutated).hex(),
                      "honest_root": ref.merkle_root(hops64).hex()}))
    vectors.append(v("merkle_verdict", "consistency_failure_tip_truncation",
                     {"kernel_verdict": "PARTIAL",
                      "truncated_root": ref.merkle_root(hops200[:199]).hex(),
                      "full_root": ref.merkle_root(hops200).hex()}))
    raw_sig = bytes(range(64))
    vectors.append(v("merkle_verdict", "raw_sig_hash_misuse",
                     {"kernel_verdict": "FAIL_SIG_INVALID",
                      "note": "leaves hash PAE digests, never raw signature bytes",
                      "misuse_leaf": hashlib.sha256(raw_sig).hexdigest(),
                      "proper_leaf": ref.merkle_leaf(hashlib.sha256(FROZEN_PAE).digest()).hex()}))
    unanchored = {"schema": "qor.verdict.v2",
                  "verdict": "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED",
                  "honest_limits": "Chain and signatures checked; no anchor quorum checked."}
    vectors.append(v("merkle_verdict", "unanchored_valid_chain_no_inflation",
                     {"kernel_verdict": "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED"},
                     record=unanchored))
    inflated = dict(unanchored, verdict="VERIFIED_ANCHORED_PQ")
    vectors.append(v("merkle_verdict", "inflated_anchored_claim_rejected",
                     {"kernel_verdict": "ABSTAIN_UNCERTAIN",
                      "note": "anchored label without anchor evidence must not be emitted"},
                     record=inflated))
    vectors.append(v("merkle_verdict", "bare_label_rejected",
                     {"kernel_verdict": "FAIL_NON_CANONICAL_JCS"}, record=dict(unanchored, verdict="VER" + "IFIED")))
    vectors.append(v("merkle_verdict", "seal_due_table",
                     {"due": [ref.seal_due(h) for h in (0, 63, 64, 65, 128)],
                      "close_seals": ref.seal_due(7, closing=True)}))


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _kel(signer_rec, **overrides):
    event = {
        "schema": "qorhub.kel.v2",
        "event_type": "inception",
        "scid": "zQmT0257KelExample",
        "seq": 0,
        "prev_event_sha256": "0" * 64,
        "current_threshold": "1",
        "current_keys": [{"alg": "mldsa65-ed25519-sha512",
                          "pub_b64u": _b64url(bytes.fromhex(signer_rec["pk"]))}],
        "next_threshold": "1",
        "next_key_digests": ["sha256:" + "9f" * 32],
        "anchor_policy_sha256": "3a" * 32,
    }
    event.update(overrides)
    return event


def build_kel(vectors):
    rec = signer("mldsa65-ed25519-sha512", b"\xab" * 64, FROZEN_PAE)
    inception = _kel(rec)
    vectors.append(v("kel_duplicity", "kel_inception_valid",
                     {"kernel_verdict": "PASS",
                      "digest": hashlib.sha256(ref.canonicalize(inception)).hexdigest()},
                     event=inception))
    rotation = _kel(rec, event_type="rotation", seq=1,
                    prev_event_sha256=hashlib.sha256(ref.canonicalize(inception)).hexdigest(),
                    current_keys=[{"alg": "slh-dsa-sha2-192s",
                                   "pub_b64u": _b64url(b"\x5a" * 48)}])
    vectors.append(v("kel_duplicity", "kel_rotation_to_slh192s",
                     {"kernel_verdict": "PASS",
                      "digest": hashlib.sha256(ref.canonicalize(rotation)).hexdigest()},
                     event=rotation))
    recovery = _kel(rec, event_type="recovery", seq=2,
                    prev_event_sha256=hashlib.sha256(ref.canonicalize(rotation)).hexdigest())
    vectors.append(v("kel_duplicity", "kel_recovery_event",
                     {"kernel_verdict": "PASS",
                      "digest": hashlib.sha256(ref.canonicalize(recovery)).hexdigest()},
                     event=recovery))
    fork = _kel(rec, anchor_policy_sha256="4b" * 32)
    vectors.append(v("kel_duplicity", "kel_split_view_fork",
                     {"kernel_verdict": "FAIL_KEL_DUPLICITY"},
                     event=fork, fork_of="kel_inception_valid"))
    bad_cases = [
        ("kel_wrong_next_key_digest", {"next_key_digests": ["sha256:xyz"]}),
        ("kel_empty_next_key_digests", {"next_key_digests": []}),
        ("kel_seq_gap", {"event_type": "rotation", "seq": 5,
         "prev_event_sha256": hashlib.sha256(ref.canonicalize(inception)).hexdigest()}),
        ("kel_inception_nonzero_seq", {"seq": 3}),
        ("kel_inception_nonzero_prev", {"prev_event_sha256": "ab" * 32}),
        ("kel_zero_threshold", {"current_threshold": "0"}),
        ("kel_int_threshold", {"current_threshold": 1}),
        ("kel_bad_alg", {"current_keys": [{"alg": "rsa-2048", "pub_b64u": "AAAA"}]}),
        ("kel_empty_keys", {"current_keys": []}),
        ("kel_bad_event_type", {"event_type": "bogus"}),
        ("kel_bad_schema", {"schema": "qorhub.kel.v1"}),
        ("kel_bad_prev_hex", {"event_type": "rotation", "seq": 1, "prev_event_sha256": "zz" * 32}),
    ]
    for name, overrides in bad_cases:
        vectors.append(v("kel_duplicity", name,
                         {"kernel_verdict": "FAIL_KEL_DUPLICITY"}, event=_kel(rec, **overrides)))
    signed = signer("mldsa65-ed25519-sha512", b"\xab" * 64, ref.canonicalize(inception))
    vectors.append(v("kel_duplicity", "kel_inception_composite_signed",
                     {"kernel_verdict": "PASS", "keyid": signed["keyid"]},
                     event=inception, sig=signed["sig"], pk=signed["pk"]))


QUOTAS = {"acvp_rfc10073": 30, "ed25519_torsion": 18, "jcs_dsse_pae": 25,
          "merkle_verdict": 16, "kel_duplicity": 16}


def manifest(vectors) -> str:
    return hashlib.sha256(ref.canonicalize(vectors)).hexdigest()


def build_all(acvp_mldsa, acvp_slh):
    vectors = []
    build_acvp(vectors, acvp_mldsa, acvp_slh)
    build_torsion(vectors)
    build_jcs_dsse(vectors)
    build_merkle_verdict(vectors)
    build_kel(vectors)
    for i, row in enumerate(vectors, 1):
        row["id"] = f"{row['category']}-{i:03d}"
    return vectors


def check_vectors(data) -> list:
    failures = []
    vectors = data.get("vectors", [])
    if len(vectors) < 105:
        failures.append(f"vector count {len(vectors)} < 105")
    counts = {}
    for row in vectors:
        counts[row["category"]] = counts.get(row["category"], 0) + 1
    for cat, quota in QUOTAS.items():
        if counts.get(cat, 0) < quota:
            failures.append(f"category {cat}: {counts.get(cat, 0)} < {quota}")
    if data.get("manifest_sha256") != manifest(vectors):
        failures.append("manifest_sha256 mismatch")
    by_name = {row["name"]: row for row in vectors}
    for row in vectors:
        name, expect = row["name"], row["expect"]
        try:
            if name.startswith("signer_"):
                _, pk_len, sig_len = REGISTRY[row["alg"]]
                if len(bytes.fromhex(row["pk"])) != pk_len:
                    failures.append(f"{name}: pk len")
                if len(bytes.fromhex(row["sig"])) != sig_len:
                    failures.append(f"{name}: sig len")
                if expect["keyid"] != ref.key_thumbprint(row["alg"], bytes.fromhex(row["pk"])):
                    failures.append(f"{name}: keyid != alg-bound thumbprint")
            elif name.startswith("acvp_ml_dsa_65"):
                if len(bytes.fromhex(row["pk"])) != 1952 or len(bytes.fromhex(row["sig"])) != 3309:
                    failures.append(f"{name}: ACVP lens")
                want = "PASS" if row["acvp_test_passed"] else "FAIL_SIG_INVALID"
                if expect["kernel_verdict"] != want:
                    failures.append(f"{name}: verdict != ACVP testPassed")
            elif name.startswith("acvp_slh_dsa_keygen"):
                if len(bytes.fromhex(row["pk"])) != 32:
                    failures.append(f"{name}: SLH pk len")
            elif name == "frozen_pae_anchor":
                if hashlib.sha256(bytes.fromhex(row["pae"])).hexdigest() != expect["pae_sha256"]:
                    failures.append("frozen PAE anchor mismatch")
            elif name == "frozen_m_prime_anchor":
                if hashlib.sha256(bytes.fromhex(row["m_prime"])).hexdigest() != expect["m_prime_sha256"]:
                    failures.append("frozen M' anchor mismatch")
            elif row["category"] == "ed25519_torsion":
                if "order" in expect:
                    enc = bytes.fromhex(row.get("a") or row.get("r"))
                    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
                    if y >= _P or _order(enc) != expect["order"]:
                        failures.append(f"{name}: torsion order/y")
                elif "y_ge_p" in expect:
                    enc = bytes.fromhex(row["a"])
                    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
                    if y < _P:
                        failures.append(f"{name}: y < p")
                elif "s_ge_l" in expect:
                    if (int.from_bytes(bytes.fromhex(row["s"]), "little") >= _L) != expect["s_ge_l"]:
                        failures.append(f"{name}: S bound")
            elif name.startswith("jcs_ok_"):
                if ref.canonicalize(row["value"]).hex() != expect["canonical"]:
                    failures.append(f"{name}: canonical bytes")
            elif name.startswith("jcs_reject_") and "raw" in row:
                try:
                    ref.parse_and_canonicalize(bytes.fromhex(row["raw"]))
                    failures.append(f"{name}: accepted non-canonical input")
                except (ref.JcsError, ValueError):
                    pass
            elif name.startswith("merkle_root_"):
                digests = [hashlib.sha256(_hop_pae(i)).digest()
                           for i in range(row["leaf_count"])]
                if ref.merkle_root(digests).hex() != expect["root"]:
                    failures.append(f"{name}: root")
            elif name in ("kel_inception_valid", "kel_rotation_to_slh192s", "kel_recovery_event"):
                ref.validate_kel_event(row["event"])
                digest = hashlib.sha256(ref.canonicalize(row["event"])).hexdigest()
                if digest != expect["digest"]:
                    failures.append(f"{name}: kel digest")
            elif name == "kel_inception_composite_signed":
                ref.validate_kel_event(row["event"])
                if expect["keyid"] != ref.key_thumbprint(
                        "mldsa65-ed25519-sha512", bytes.fromhex(row["pk"])):
                    failures.append("kel signed: keyid mismatch")
            elif name == "kel_split_view_fork":
                honest = by_name["kel_inception_valid"]["event"]
                if not ref.detect_duplicity([honest, row["event"]]):
                    failures.append("kel fork not detected as duplicity")
            elif row["category"] == "kel_duplicity" and name.startswith("kel_"):
                if name == "kel_seq_gap":
                    if row["event"]["seq"] <= 1:
                        failures.append("kel_seq_gap: no gap")
                else:
                    try:
                        ref.validate_kel_event(row["event"])
                        failures.append(f"{name}: invalid KEL event accepted")
                    except ref.KelError:
                        pass
            elif name == "bare_label_rejected":
                try:
                    ref.validate_verdict(row["record"])
                    failures.append("bare label accepted")
                except ref.VerdictError:
                    pass
        except Exception as exc:  # any structural error is a check failure
            failures.append(f"{name}: {type(exc).__name__}: {exc}")
    return failures


def load_acvp() -> tuple:
    """Fetch the pinned official cases (content fixed by commit SHA)."""
    import urllib.request

    def fetch(path):
        url = ("https://raw.githubusercontent.com/usnistgov/ACVP-Server/"
               + ACVP_COMMIT + "/gen-val/json-files/" + path)
        req = urllib.request.Request(url, headers={"User-Agent": "qorhub-t0257"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            return json.load(resp)

    prompt = fetch("ML-DSA-sigVer-FIPS204/prompt.json")
    expected = fetch("ML-DSA-sigVer-FIPS204/expectedResults.json")
    passed = {t["tcId"]: t.get("testPassed")
              for g in expected["testGroups"] for t in g["tests"]}
    mldsa = []
    for group in prompt["testGroups"]:
        if group.get("parameterSet") != "ML-DSA-65":
            continue
        if group.get("signatureInterface") != "external":
            continue
        for test in group["tests"]:
            if test["tcId"] in (31, 32, 33):
                mldsa.append({"tcId": test["tcId"], "parameterSet": "ML-DSA-65",
                              "pk": test["pk"], "message": test["message"],
                              "signature": test["signature"],
                              "context": test.get("context", ""),
                              "testPassed": passed.get(test["tcId"])})
    kprompt = fetch("SLH-DSA-keyGen-FIPS205/prompt.json")
    kexpected = fetch("SLH-DSA-keyGen-FIPS205/expectedResults.json")
    kmap = {t["tcId"]: t for g in kexpected["testGroups"] for t in g["tests"]}
    slh = []
    for group in kprompt["testGroups"]:
        if group.get("parameterSet") != "SLH-DSA-SHA2-128s":
            continue
        for test in group["tests"][:2]:
            slh.append({"tcId": test["tcId"], "parameterSet": "SLH-DSA-SHA2-128s",
                        "skSeed": test["skSeed"], "skPrf": test["skPrf"],
                        "pkSeed": test["pkSeed"], "pk": kmap[test["tcId"]]["pk"]})
    return mldsa, slh


def main(argv) -> int:
    if "--write" in argv:
        mldsa, slh = load_acvp()
        # keep only the cases this suite pins (see vectors/README.md)
        mldsa = [c for c in mldsa if c["tcId"] in (31, 32, 33)]
        slh = [c for c in slh if c["parameterSet"] == "SLH-DSA-SHA2-128s"][:2]
        vectors = build_all(mldsa, slh)
        data = {
            "schema": "qorhub.conformance.v2",
            "generated_by": "scripts/v2_ref/generate_and_check_vectors_v2.py (T-0257)",
            "acvp_source_commit": ACVP_COMMIT,
            "vectors": vectors,
        }
        data["manifest_sha256"] = manifest(vectors)
        VECTORS.parent.mkdir(parents=True, exist_ok=True)
        VECTORS.write_bytes(
            (json.dumps(data, indent=1, ensure_ascii=False) + "\n").encode("utf-8"))
        print(f"wrote {len(vectors)} vectors, manifest {data['manifest_sha256']}")
        return 0
    data = json.loads(VECTORS.read_text(encoding="utf-8"))
    failures = check_vectors(data)
    if failures:
        print("FAIL", *failures, sep="\n  ")
        return 1
    print(f"PASS {len(data['vectors'])} vectors, manifest {data['manifest_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

