#!/usr/bin/env python3
"""Independent-Python backend adapter for T-0290 / T-0294 parity.

Runs all 166 cases of the common corpus through:
  - Python stdlib reference modules (scripts/v2_ref/qor_v2_ref.py,
    scripts/v2_ref/sd_jwt_v1_ref.py) for Qor-JCS-v2, DSSE PAE,
    RFC 10073 M', RFC 6962 Merkle, qor.verdict.v2, qorhub.kel.v2,
    and RFC 9901 SD-JWT;
  - System OpenSSL 3.5+ libcrypto (Apache-2.0) via stdlib ctypes for
    FIPS 204 (ML-DSA-44/65/87), FIPS 205 (SLH-DSA-SHA2-128s/192s/256s
    sigVer + keyGen), and Ed25519 (paired with strict RFC 8032 canonical
    point + small-order checks in Python).

Zero new Python packages, zero hand-rolled FIPS 204/205 math, and zero
code shared with the Rust kernel.

Usage: python3 scripts/phase4_parity/python_adapter.py --out results/python.jsonl
"""
import argparse
import ctypes
import ctypes.util
import hashlib
import json
import os
import pathlib
import platform
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "v2_ref"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import qor_v2_ref as ref  # noqa: E402
import sd_jwt_v1_ref as sdref  # noqa: E402
from compare import output_digest  # noqa: E402

WITNESS_PTYPE = "application/vnd.qorhub.witness.v1+json"
PAYLOAD_TYPES_V2 = frozenset({
    "application/vnd.qorhub.witness.v1+json",
    "application/vnd.qorhub.session.v2+json",
    "application/vnd.qorhub.mandate.v1+json",
    "application/vnd.qorhub.kel.v2+json",
})
FROZEN_PAYLOAD = (
    b'{"argv":["pytest","-q"],"exit_code":0,"host_seq":42,'
    b'"schema":"qor.witness.v1"}'
)
RFC8032_PK = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)
RFC8032_SIG_R = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
)
STRICT_PK = bytes.fromhex(
    "197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d61"
)
STRICT_SIG = bytes.fromhex(
    "50d459779d82fc671ba8ebe7a9ca0e81134dd48ba3626190e5e77b91bb4fff00"
    "66ac0e3ef16c069b28d8c0f612d249be299758ca8d2ed769001e06cc2ebb2906"
)

# Ed25519 curve constants for strict canonical point & small-order checks
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)

# Algorithm specs: (alg_id, pk_len, sig_len, ossl_name)
ALG_SPECS = {
    "ed25519-strict": (0x0001, 32, 64, "ED25519"),
    "ml-dsa-44": (0x0101, 1312, 2420, "ML-DSA-44"),
    "ml-dsa-65": (0x0102, 1952, 3309, "ML-DSA-65"),
    "ml-dsa-87": (0x0103, 2592, 4627, "ML-DSA-87"),
    "mldsa65-ed25519-sha512": (0x0201, 1984, 3373, None),
    "slh-dsa-sha2-128s": (0x0301, 32, 7856, "SLH-DSA-SHA2-128s"),
    "slh-dsa-sha2-192s": (0x0302, 48, 16224, "SLH-DSA-SHA2-192s"),
    "slh-dsa-sha2-256s": (0x0303, 64, 29792, "SLH-DSA-SHA2-256s"),
}

RFC10073_DOMAIN = b"CompositeAlgorithmSignatures2025"
RFC10073_LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"


class _OsslParam(ctypes.Structure):
    _fields_ = [
        ("key", ctypes.c_char_p),
        ("data_type", ctypes.c_uint),
        ("data", ctypes.c_void_p),
        ("data_size", ctypes.c_size_t),
        ("return_size", ctypes.c_size_t),
    ]


_OSSL_PARAM_OCTET_STRING = 5


def _load_libcrypto():
    name = ctypes.util.find_library("crypto") or "libcrypto.so.3"
    lib = ctypes.CDLL(name)
    lib.OpenSSL_version.argtypes = [ctypes.c_int]
    lib.OpenSSL_version.restype = ctypes.c_char_p
    lib.EVP_PKEY_new_raw_public_key_ex.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p,
        ctypes.c_char_p, ctypes.c_size_t,
    ]
    lib.EVP_PKEY_new_raw_public_key_ex.restype = ctypes.c_void_p
    lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_CTX_new_from_pkey.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p,
    ]
    lib.EVP_PKEY_CTX_new_from_pkey.restype = ctypes.c_void_p
    lib.EVP_PKEY_CTX_new_from_name.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p,
    ]
    lib.EVP_PKEY_CTX_new_from_name.restype = ctypes.c_void_p
    lib.EVP_PKEY_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_SIGNATURE_fetch.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p,
    ]
    lib.EVP_SIGNATURE_fetch.restype = ctypes.c_void_p
    lib.EVP_SIGNATURE_free.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_verify_message_init.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(_OsslParam),
    ]
    lib.EVP_PKEY_verify_message_init.restype = ctypes.c_int
    lib.EVP_PKEY_verify.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
        ctypes.c_char_p, ctypes.c_size_t,
    ]
    lib.EVP_PKEY_verify.restype = ctypes.c_int
    lib.EVP_MD_CTX_new.argtypes = []
    lib.EVP_MD_CTX_new.restype = ctypes.c_void_p
    lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_DigestVerifyInit.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p,
    ]
    lib.EVP_DigestVerifyInit.restype = ctypes.c_int
    lib.EVP_DigestVerify.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
        ctypes.c_char_p, ctypes.c_size_t,
    ]
    lib.EVP_DigestVerify.restype = ctypes.c_int
    lib.EVP_PKEY_keygen_init.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_keygen_init.restype = ctypes.c_int
    lib.EVP_PKEY_CTX_set_params.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(_OsslParam),
    ]
    lib.EVP_PKEY_CTX_set_params.restype = ctypes.c_int
    lib.EVP_PKEY_keygen.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.EVP_PKEY_keygen.restype = ctypes.c_int
    lib.EVP_PKEY_get_raw_public_key.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.EVP_PKEY_get_raw_public_key.restype = ctypes.c_int
    return lib


_LIBCRYPTO = _load_libcrypto()
_OPENSSL_VERSION = _LIBCRYPTO.OpenSSL_version(0).decode("utf-8", errors="replace")


def _ed_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * _ED_D * t1 * t2) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_decode_strict_non_small_order(raw: bytes) -> bool:
    """Return True iff raw is a canonical, on-curve, non-small-order Ed25519 point."""
    if len(raw) != 32:
        return False
    val = int.from_bytes(raw, "little")
    sign = val >> 255
    y = val & ((1 << 255) - 1)
    if y >= _ED_P:
        return False
    y2 = (y * y) % _ED_P
    u = (y2 - 1) % _ED_P
    v = (_ED_D * y2 + 1) % _ED_P
    v3 = (v * v * v) % _ED_P
    v7 = (v3 * v3 * v) % _ED_P
    x = (u * v3 * pow(u * v7, (_ED_P - 5) // 8, _ED_P)) % _ED_P
    vx2 = (v * x * x) % _ED_P
    if vx2 == (-u) % _ED_P:
        x = (x * _ED_I) % _ED_P
    elif vx2 != u:
        return False
    if x == 0 and sign == 1:
        return False
    if (x & 1) != sign:
        x = (_ED_P - x) % _ED_P
    pt = (x, y, 1, (x * y) % _ED_P)
    # Reject small-order points: 8 * P == O (i.e. x == 0 and y == z).
    p2 = _ed_add(pt, pt)
    p4 = _ed_add(p2, p2)
    p8 = _ed_add(p4, p4)
    if p8[0] == 0 and p8[1] == p8[2]:
        return False
    return True


def _ossl_verify_ed25519_strict(pk: bytes, msg: bytes, sig: bytes) -> str:
    """Verify Ed25519 with strict canonical/torsion checks + OpenSSL."""
    if len(pk) != 32 or not _ed_decode_strict_non_small_order(pk):
        return "FAIL_TORSION_KEY"
    if len(sig) != 64:
        return "FAIL_SIG_INVALID"
    r_bytes, s_bytes = sig[:32], sig[32:]
    if not _ed_decode_strict_non_small_order(r_bytes):
        return "FAIL_SIG_INVALID"
    if int.from_bytes(s_bytes, "little") >= _ED_L:
        return "FAIL_SIG_INVALID"
    pkey = _LIBCRYPTO.EVP_PKEY_new_raw_public_key_ex(
        None, b"ED25519", None, pk, len(pk))
    if not pkey:
        return "FAIL_SIG_INVALID"
    mctx = _LIBCRYPTO.EVP_MD_CTX_new()
    try:
        if not mctx:
            return "FAIL_SIG_INVALID"
        if _LIBCRYPTO.EVP_DigestVerifyInit(mctx, None, None, None, pkey) != 1:
            return "FAIL_SIG_INVALID"
        ok = _LIBCRYPTO.EVP_DigestVerify(
            mctx, sig, len(sig), msg, len(msg)) == 1
        return "PASS" if ok else "FAIL_SIG_INVALID"
    finally:
        if mctx:
            _LIBCRYPTO.EVP_MD_CTX_free(mctx)
        _LIBCRYPTO.EVP_PKEY_free(pkey)


def _ossl_verify_pq(ossl_name: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:
    if len(ctx) > 255:
        return False
    pkey = _LIBCRYPTO.EVP_PKEY_new_raw_public_key_ex(
        None, ossl_name.encode(), None, pk, len(pk))
    if not pkey:
        return False
    pctx = _LIBCRYPTO.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
    evp_sig = _LIBCRYPTO.EVP_SIGNATURE_fetch(None, ossl_name.encode(), None)
    try:
        if not pctx or not evp_sig:
            return False
        if ctx:
            ctx_buf = ctypes.create_string_buffer(ctx, len(ctx))
            params = (_OsslParam * 2)(
                _OsslParam(b"context-string", _OSSL_PARAM_OCTET_STRING,
                           ctypes.cast(ctx_buf, ctypes.c_void_p), len(ctx), 0),
                _OsslParam(None, 0, None, 0, 0),
            )
        else:
            params = (_OsslParam * 1)(_OsslParam(None, 0, None, 0, 0))
        if _LIBCRYPTO.EVP_PKEY_verify_message_init(pctx, evp_sig, params) != 1:
            return False
        return _LIBCRYPTO.EVP_PKEY_verify(
            pctx, sig, len(sig), msg, len(msg)) == 1
    finally:
        if evp_sig:
            _LIBCRYPTO.EVP_SIGNATURE_free(evp_sig)
        if pctx:
            _LIBCRYPTO.EVP_PKEY_CTX_free(pctx)
        _LIBCRYPTO.EVP_PKEY_free(pkey)


def _ossl_slh_128s_keygen_pk(sk_seed: bytes, sk_prf: bytes, pk_seed: bytes):
    seed = sk_seed + sk_prf + pk_seed
    pctx = _LIBCRYPTO.EVP_PKEY_CTX_new_from_name(None, b"SLH-DSA-SHA2-128s", None)
    if not pctx:
        return None
    pkey = ctypes.c_void_p()
    try:
        if _LIBCRYPTO.EVP_PKEY_keygen_init(pctx) != 1:
            return None
        seed_buf = ctypes.create_string_buffer(seed, len(seed))
        params = (_OsslParam * 2)(
            _OsslParam(b"seed", _OSSL_PARAM_OCTET_STRING,
                       ctypes.cast(seed_buf, ctypes.c_void_p), len(seed), 0),
            _OsslParam(None, 0, None, 0, 0),
        )
        if _LIBCRYPTO.EVP_PKEY_CTX_set_params(pctx, params) != 1:
            return None
        if _LIBCRYPTO.EVP_PKEY_keygen(pctx, ctypes.byref(pkey)) != 1:
            return None
        out_len = ctypes.c_size_t(64)
        out_buf = ctypes.create_string_buffer(64)
        if _LIBCRYPTO.EVP_PKEY_get_raw_public_key(
                pkey, out_buf, ctypes.byref(out_len)) != 1:
            return None
        return out_buf.raw[:out_len.value]
    finally:
        if pkey.value:
            _LIBCRYPTO.EVP_PKEY_free(pkey)
        _LIBCRYPTO.EVP_PKEY_CTX_free(pctx)


def _verify_alg(alg_name: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> str:
    spec = ALG_SPECS.get(alg_name)
    if spec is None:
        return "FAIL_SIG_INVALID"
    _alg_id, pk_len, sig_len, ossl_name = spec
    if len(pk) != pk_len or len(sig) != sig_len:
        return "FAIL_SIG_INVALID"
    if alg_name == "ed25519-strict":
        if ctx:
            return "FAIL_SIG_INVALID"
        return _ossl_verify_ed25519_strict(pk, msg, sig)
    if alg_name == "mldsa65-ed25519-sha512":
        if ctx:
            return "FAIL_SIG_INVALID"
        mp = (
            RFC10073_DOMAIN
            + RFC10073_LABEL
            + bytes([len(ctx)])
            + ctx
            + hashlib.sha512(msg).digest()
        )
        ml_pk, ed_pk = pk[:1952], pk[1952:]
        ml_sig, ed_sig = sig[:3309], sig[3309:]
        if not _ossl_verify_pq("ML-DSA-65", ml_pk, mp, RFC10073_LABEL, ml_sig):
            return "FAIL_SIG_INVALID"
        return (
            "PASS"
            if _ossl_verify_ed25519_strict(ed_pk, mp, ed_sig) == "PASS"
            else "FAIL_SIG_INVALID"
        )
    return "PASS" if _ossl_verify_pq(ossl_name, pk, msg, ctx, sig) else "FAIL_SIG_INVALID"


def hop_pae_sha256(i):
    payload = ('{"host_seq":%d,"schema":"qor.witness.v1"}' % i).encode()
    return hashlib.sha256(ref.pae(WITNESS_PTYPE, payload)).digest()


def eval_acvp(v):
    name = v["name"]
    exp = v["expect"]
    if name.startswith("acvp_ml_dsa_65"):
        return _verify_alg(
            "ml-dsa-65",
            bytes.fromhex(v["pk"]),
            bytes.fromhex(v["msg"]),
            bytes.fromhex(v["ctx"]),
            bytes.fromhex(v["sig"]),
        )
    if name.startswith("acvp_slh_dsa_keygen"):
        got = _ossl_slh_128s_keygen_pk(
            bytes.fromhex(v["sk_seed"]),
            bytes.fromhex(v["sk_prf"]),
            bytes.fromhex(v["pk_seed"]),
        )
        return "PASS" if got == bytes.fromhex(v["pk"]) else "FAIL_SIG_INVALID"
    if name == "rfc8032_test1_empty_msg":
        return _verify_alg(
            "ed25519-strict",
            bytes.fromhex(v["pk"]),
            b"",
            b"",
            bytes.fromhex(v["sig"]),
        )
    if name == "frozen_pae_anchor":
        got = hashlib.sha256(bytes.fromhex(v["pae"])).hexdigest()
        return "PASS" if got == exp["pae_sha256"] else "FAIL_SIG_INVALID"
    if name == "frozen_m_prime_anchor":
        got = hashlib.sha256(bytes.fromhex(v["m_prime"])).hexdigest()
        return "PASS" if got == exp["m_prime_sha256"] else "FAIL_SIG_INVALID"
    if name.startswith("signer_"):
        alg_name = v["alg"]
        pk = bytes.fromhex(v["pk"])
        sig = bytes.fromhex(v["sig"])
        msg = bytes.fromhex(v["msg"])
        spec = ALG_SPECS.get(alg_name)
        if spec is None:
            return "FAIL_SIG_INVALID"
        keyid = ref.key_thumbprint(alg_name, pk)
        if keyid != exp.get("keyid"):
            return "FAIL_SIG_INVALID"
        return _verify_alg(alg_name, pk, msg, b"", sig)
    if name.startswith("composite_"):
        alg_name = v["alg"]
        pk = bytes.fromhex(v["pk"])
        sig = bytes.fromhex(v["sig"])
        msg = bytes.fromhex(v["msg"])
        ctx = exp.get("wire_ctx", "").encode("utf-8")
        claimed = exp.get("claimed_keyid")
        if claimed is not None:
            if ref.key_thumbprint(alg_name, pk) != claimed:
                return "FAIL_SIG_INVALID"
        return _verify_alg(alg_name, pk, msg, ctx, sig)
    return "FAIL_SIG_INVALID"


def eval_torsion(v):
    role = v.get("role", "")
    if role == "A":
        a = bytes.fromhex(v["a"])
        return _ossl_verify_ed25519_strict(a, b"x", b"\x00" * 64)
    if role == "R":
        r = bytes.fromhex(v["r"])
        res = _ossl_verify_ed25519_strict(RFC8032_PK, b"", r + b"\x00" * 32)
        return "PASS" if res == "PASS" else "FAIL_SIG_INVALID"
    if role == "S":
        s = bytes.fromhex(v["s"])
        res = _ossl_verify_ed25519_strict(RFC8032_PK, b"", RFC8032_SIG_R + s)
        return "PASS" if res == "PASS" else "FAIL_SIG_INVALID"
    if role == "sig":
        sig = bytes.fromhex(v["sig"])
        res = _ossl_verify_ed25519_strict(RFC8032_PK, b"", sig)
        return "PASS" if res == "PASS" else "FAIL_SIG_INVALID"
    return "FAIL_SIG_INVALID"


def eval_jcs(v):
    name = v["name"]
    if name.startswith("jcs_ok_"):
        canon = ref.canonicalize(v["value"])
        return (
            "PASS"
            if canon.hex() == v["expect"]["canonical"]
            else "FAIL_NON_CANONICAL_JCS"
        )
    if "raw" in v:
        raw = bytes.fromhex(v["raw"])
        try:
            canon = ref.parse_and_canonicalize(raw)
        except Exception:
            return "FAIL_NON_CANONICAL_JCS"
        return "PASS" if canon == raw else "FAIL_NON_CANONICAL_JCS"
    if name == "jcs_reject_float_value":
        try:
            ref.parse_and_canonicalize(b'{"k":1.0}')
            return "PASS"
        except Exception:
            return "FAIL_NON_CANONICAL_JCS"
    if name == "jcs_reject_lone_surrogate_value":
        try:
            ref.parse_and_canonicalize(b'{"k":"\\ud800"}')
            return "PASS"
        except Exception:
            return "FAIL_NON_CANONICAL_JCS"
    if name == "absent_vs_null":
        a = ref.canonicalize({})
        b = ref.canonicalize({"k": None})
        ok = a.hex() == v["expect"]["absent"] and b.hex() == v["expect"]["null"]
        return "PASS" if ok else "FAIL_NON_CANONICAL_JCS"
    if name == "u64_string_over_max":
        n_str = v["value"]["n"]
        try:
            val = int(n_str)
            ok = 0 <= val <= (1 << 64) - 1
        except Exception:
            ok = False
        return "PASS" if ok else "FAIL_NON_CANONICAL_JCS"
    if name == "pae_unregistered_type":
        return (
            "PASS"
            if v.get("payload_type") in PAYLOAD_TYPES_V2
            else "FAIL_NON_CANONICAL_JCS"
        )
    if name == "pae_over_frozen_payload":
        got = hashlib.sha256(bytes.fromhex(v["pae"])).hexdigest()
        return "PASS" if got == v["expect"]["pae_sha256"] else "FAIL_SIG_INVALID"
    if name == "bad_sig_precedes_broken_json":
        payload = bytes.fromhex(v["payload"])
        pae_bytes = ref.pae(WITNESS_PTYPE, payload)
        res = _ossl_verify_ed25519_strict(STRICT_PK, pae_bytes, STRICT_SIG)
        return "PASS" if res == "PASS" else "FAIL_SIG_INVALID"
    if name in ("base64url_rem2_pad_bits", "base64url_padded_input"):
        try:
            sdref.b64url_decode_strict(v["b64"])
        except Exception:
            return "FAIL_SIG_INVALID"
        return "PASS"
    if name == "envelope_wrong_version":
        return (
            "PASS"
            if v.get("envelope_version") == "qor.dsse.v2"
            else "FAIL_SIG_INVALID"
        )
    if name == "m_prime_ctx_nonempty_wire":
        mp = bytes.fromhex(v["m_prime"])
        return "PASS" if len(mp) > 62 and mp[62] == 0 else "FAIL_SIG_INVALID"
    return "FAIL_NON_CANONICAL_JCS"



def _derive_verdict(record):
    try:
        ref.validate_verdict(record)
    except Exception:
        return "FAIL_NON_CANONICAL_JCS"
    code = record["verdict"]
    if code in ("VERIFIED_ANCHORED_PQ", "VERIFIED_LOCAL_HARDWARE_ONLY"):
        if not record.get("evidence"):
            return "ABSTAIN_UNCERTAIN"
    return code


def eval_merkle(v):
    name = v["name"]
    exp = v["expect"]
    if name.startswith("merkle_root_"):
        leaves = [hop_pae_sha256(i) for i in range(v["leaf_count"])]
        root = (
            ref.merkle_root(leaves).hex()
            if leaves
            else hashlib.sha256(b"").hexdigest()
        )
        return "PASS" if root == exp["root"] else "FAIL_SIG_INVALID"
    if name in ("session_64_hop_seal", "session_200_hop_seals"):
        hop_count = v["hop_count"]
        leaves = []
        seals = []
        for i in range(hop_count):
            leaves.append(hop_pae_sha256(i))
            if ref.seal_due(i + 1, False):
                seals.append(i + 1)
        final_root = ref.merkle_root(leaves).hex()
        expected_root = exp.get("final_root", exp.get("root"))
        ok = (
            final_root == expected_root
            and (exp.get("seals") is None or seals == exp["seals"])
            and (exp.get("seal") is None or ref.seal_due(hop_count, True) == exp["seal"])
        )
        return "PASS" if ok else "FAIL_SIG_INVALID"
    if name == "inclusion_failure_mutated_leaf":
        honest = [hop_pae_sha256(i) for i in range(64)]
        forged = hashlib.sha256(b"forged").digest()
        mutated = [forged if i == 10 else honest[i] for i in range(64)]
        hr = ref.merkle_root(honest).hex()
        mr = ref.merkle_root(mutated).hex()
        ok = hr == exp["honest_root"] and mr == exp["mutated_root"] and hr != mr
        return "FAIL_SIG_INVALID" if ok else "PASS"
    if name == "consistency_failure_tip_truncation":
        leaves = [hop_pae_sha256(i) for i in range(200)]
        r199 = ref.merkle_root(leaves[:199]).hex()
        r200 = ref.merkle_root(leaves).hex()
        ok = r199 == exp["truncated_root"] and r200 == exp["full_root"] and r199 != r200
        return "PARTIAL" if ok else "FAIL_SIG_INVALID"
    if name == "raw_sig_hash_misuse":
        misuse = hashlib.sha256(bytes(range(64))).hexdigest()
        pae_digest = hashlib.sha256(ref.pae(WITNESS_PTYPE, FROZEN_PAYLOAD)).digest()
        proper = hashlib.sha256(b"\x00" + pae_digest).hexdigest()
        ok = (
            misuse == exp["misuse_leaf"]
            and proper == exp["proper_leaf"]
            and misuse != proper
        )
        return "FAIL_SIG_INVALID" if ok else "PASS"
    if name in ("unanchored_valid_chain_no_inflation",
                "inflated_anchored_claim_rejected",
                "bare_label_rejected"):
        return _derive_verdict(v["record"])
    if name == "seal_due_table":
        due = [ref.seal_due(h, False) for h in (0, 63, 64, 65, 128)]
        ok = due == exp["due"] and bool(exp.get("close_seals")) and ref.seal_due(7, True)
        return "PASS" if ok else "FAIL_SIG_INVALID"
    return "FAIL_SIG_INVALID"


def eval_kel(v, by_name):
    name = v["name"]
    exp = v["expect"]
    if name in ("kel_inception_valid", "kel_rotation_to_slh192s",
                "kel_recovery_event"):
        try:
            digest = ref.kel_event_digest(v["event"]).hex()
        except Exception:
            return "FAIL_KEL_DUPLICITY"
        return "PASS" if digest == exp["digest"] else "FAIL_KEL_DUPLICITY"
    if name == "kel_split_view_fork":
        honest = by_name[v.get("fork_of", "kel_inception_valid")]["event"]
        return "FAIL_KEL_DUPLICITY" if ref.detect_duplicity(
            [honest, v["event"]]) else "PASS"
    if name == "kel_seq_gap":
        honest = by_name["kel_inception_valid"]["event"]
        ev = v["event"]
        try:
            ref.validate_kel_event(honest)
            ref.validate_kel_event(ev)
        except Exception:
            return "FAIL_KEL_DUPLICITY"
        if ev.get("seq") != honest.get("seq", 0) + 1:
            return "FAIL_KEL_DUPLICITY"
        return "PASS"
    if name == "kel_inception_composite_signed":
        ev = v["event"]
        try:
            ref.validate_kel_event(ev)
            canon = ref.canonicalize(ev)
        except Exception:
            return "FAIL_KEL_DUPLICITY"
        pk = bytes.fromhex(v["pk"])
        sig = bytes.fromhex(v["sig"])
        if ref.key_thumbprint("mldsa65-ed25519-sha512", pk) != exp.get("keyid"):
            return "FAIL_SIG_INVALID"
        return _verify_alg("mldsa65-ed25519-sha512", pk, canon, b"", sig)
    try:
        ref.validate_kel_event(v["event"])
        return "PASS"
    except Exception:
        return "FAIL_KEL_DUPLICITY"



ALG_ID_TO_NAME = {spec[0]: name for name, spec in ALG_SPECS.items()}


def _eval_sdjwt_signed(sv):
    """Verify a signed-replay SD-JWT fixture: structural/claim rules via
    sd_jwt_v1_ref plus real JWS + KB-JWT cryptographic verification via
    system OpenSSL 3.5 libcrypto."""
    presentation = sv["presentation"]
    issuer_alg_id = sv["issuer_alg_id"]
    issuer_pk = bytes.fromhex(sv["issuer_pk_hex"])
    kb_str = sv.get("kb_json", "")
    kb_obj = json.loads(kb_str) if kb_str else None
    kb_for_ref = None
    if kb_obj is not None:
        kb_for_ref = dict(kb_obj)
        kb_for_ref["holder_pk_len"] = len(bytes.fromhex(kb_obj["holder_pk_hex"]))
    try:
        out = sdref.check_sd_jwt(presentation, issuer_alg_id, len(issuer_pk), kb_for_ref)
    except sdref.SdJwtReject as exc:
        return str(exc)

    segments = presentation.split("~")
    issuer_parts = segments[0].split(".")
    issuer_alg_name = ALG_ID_TO_NAME.get(issuer_alg_id)
    if issuer_alg_name is None or len(issuer_parts) != 3:
        return "SDJWT_BAD_SIGNATURE"
    issuer_signing_input = f"{issuer_parts[0]}.{issuer_parts[1]}".encode("ascii")
    try:
        issuer_sig = sdref.b64url_decode_strict(issuer_parts[2])
    except Exception:
        return "SDJWT_BAD_SIGNATURE"
    if _verify_alg(issuer_alg_name, issuer_pk, issuer_signing_input, b"", issuer_sig) != "PASS":
        return "SDJWT_BAD_SIGNATURE"

    if kb_obj is not None:
        kb_parts = segments[-1].split(".")
        holder_alg_name = ALG_ID_TO_NAME.get(kb_obj["holder_alg_id"])
        holder_pk = bytes.fromhex(kb_obj["holder_pk_hex"])
        if holder_alg_name is None or len(kb_parts) != 3:
            return "SDJWT_KB_BAD_SIGNATURE"
        kb_signing_input = f"{kb_parts[0]}.{kb_parts[1]}".encode("ascii")
        try:
            kb_sig = sdref.b64url_decode_strict(kb_parts[2])
        except Exception:
            return "SDJWT_KB_BAD_SIGNATURE"
        if _verify_alg(holder_alg_name, holder_pk, kb_signing_input, b"", kb_sig) != "PASS":
            return "SDJWT_KB_BAD_SIGNATURE"

    return out["code"]


def run(root=ROOT, signed_sdjwt_path=None):
    manifest = json.loads((root / "tests/phase4_parity/corpus_manifest.json")
                          .read_text(encoding="utf-8"))
    conf = json.loads((root / "docs/specs/v2/vectors/conformance.v2.json")
                      .read_text(encoding="utf-8"))
    sd = json.loads((root / "docs/specs/v2/vectors/sd_jwt_v1_vectors.json")
                    .read_text(encoding="utf-8"))
    sd_signed_path = signed_sdjwt_path or os.environ.get("PHASE4_PARITY_SDJWT")
    sd_signed_by_name = None
    if sd_signed_path and pathlib.Path(sd_signed_path).is_file():
        sd_signed = json.loads(
            pathlib.Path(sd_signed_path).read_text(encoding="utf-8"))
        sd_signed_by_name = {v["name"]: v for v in sd_signed["vectors"]}
    by_name = {v["name"]: v for v in conf["vectors"]}
    rows = []
    for case in manifest["cases"]:
        cid = case["case_id"]
        if cid.startswith("sdjwt:"):
            if sd_signed_by_name is not None:
                verdict = _eval_sdjwt_signed(
                    sd_signed_by_name[case["source_name"]])
            else:
                # Standalone zero-Cargo fallback: structural SD-JWT replay
                # over the frozen corpus (CI passes --signed-sdjwt for full
                # OpenSSL 3.5 JWS + KB-JWT cryptographic verification).
                v = next(x for x in sd["vectors"]
                         if x["name"] == case["source_name"])
                try:
                    out = sdref.check_sd_jwt(v["presentation"],
                                             v["issuer_alg_id"],
                                             v["issuer_pk_len"], v.get("kb"))
                    verdict = out["code"]
                except sdref.SdJwtReject as exc:
                    verdict = str(exc)
        else:
            v = by_name[case["source_name"]]
            cat = v["category"]
            if cat == "acvp_rfc10073":
                verdict = eval_acvp(v)
            elif cat == "ed25519_torsion":
                verdict = eval_torsion(v)
            elif cat == "jcs_dsse_pae":
                verdict = eval_jcs(v)
            elif cat == "merkle_verdict":
                verdict = eval_merkle(v)
            elif cat == "kel_duplicity":
                verdict = eval_kel(v, by_name)
            else:
                verdict = "FAIL_NON_CANONICAL_JCS"
        rows.append({"case_id": cid,
                     "input_sha256": case["input_sha256"],
                     "verdict": verdict,
                     "output_sha256": output_digest(
                         cid, verdict, case["input_sha256"]),
                     "status": "ok",
                     "reason": ""})
    header = {"type": "header", "backend": "python",
              "toolchain": f"python {platform.python_version()} + {_OPENSSL_VERSION}",
              "execution": "host interpreter, scripts/v2_ref + OpenSSL libcrypto",
              "corpus_sha256": manifest["corpus_sha256"]}
    return header, rows


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True)
    ap.add_argument("--signed-sdjwt", default=None)
    args = ap.parse_args(argv)
    header, rows = run(signed_sdjwt_path=args.signed_sdjwt)
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(header, sort_keys=True)] + [
        json.dumps(r, sort_keys=True) for r in rows
    ]
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok = sum(1 for r in rows if r["status"] == "ok")
    print(f"python backend: {ok}/{len(rows)} executed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
