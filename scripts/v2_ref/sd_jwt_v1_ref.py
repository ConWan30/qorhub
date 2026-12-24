#!/usr/bin/env python3
"""RFC 9901 SD-JWT selective-disclosure reference (T-0283, Standard s6.2 Tier 1).

Python 3 stdlib only. This module mirrors the kernel module
``crates/qor-verify-core/src/sd_jwt_v2.rs`` predicate-for-predicate so the
vector corpus can be replayed without a Rust host.

Signature handling is STRUCTURAL in this reference: the issuer / holder
signature segment must be canonical unpadded base64url decoding to the exact
registered signature length for the pinned algorithm. No FIPS 204/205 math
runs here; byte-level signature checking is the Rust kernel's job
(``pq::verify``). A presentation whose signature bytes are wrong but whose
length is right therefore passes this reference and fails the kernel; the
vector corpus is explicit about that split.

Honest limit (Standard s6.2): SD-JWT gives selective disclosure, not
cross-presentation unlinkability. Undisclosed claims stay hidden behind
salted digests and are never reconstructed by this code.

Profile choices, fail closed:
- Issuer ``alg`` header must be ``ML-DSA-65`` (RFC 9964) or
  ``ML-DSA-65-Ed25519`` (RFC 10073 composite) AND equal the caller-pinned
  algorithm. ``none``, classical, unknown, or mismatched values reject.
- Issuer ``typ`` if present must be ``sd+jwt``; key-binding ``typ`` is
  required and must be ``kb+jwt`` (RFC 9901).
- Any ``crit`` header rejects (no critical extensions are understood).
- ``_sd_alg`` if present must be ``sha-256``.
- JSON numbers must be integers in the kernel strict range; floats reject,
  matching the kernel strict parser. Duplicate object keys reject.
- A key-binding JWT present without caller expectations rejects, and
  expectations without a key-binding JWT reject.
- When key binding is required, the issuer ``cnf`` claim must be exactly
  ``{"kid": "<holder identifier>"}`` and the identifier must equal the
  caller-resolved ``holder_kid``. Missing ``cnf`` rejects as
  ``SDJWT_CNF_MISSING``; null, non-object, extra-member, or malformed
  ``kid`` rejects as ``SDJWT_CNF_INVALID``; a well-formed ``kid`` naming
  a different holder rejects as ``SDJWT_CNF_MISMATCH``.
"""

from __future__ import annotations

import base64
import hashlib
import json

# AlgorithmId registry values (kernel alg.rs) accepted for SD-JWT.
ALG_ML_DSA_65 = 0x0102
ALG_ML_DSA_65_ED25519 = 0x0201

# JWS alg header value -> (AlgorithmId, pk_len, sig_len).
JWS_ALGS = {
    "ML-DSA-65": (ALG_ML_DSA_65, 1952, 3309),
    "ML-DSA-65-Ed25519": (ALG_ML_DSA_65_ED25519, 1984, 3373),
}

MAX_PRESENTATION_BYTES = 1_048_576
MAX_DISCLOSURES = 256
KB_IAT_FUTURE_SKEW_SECS = 60

PASS_CODE = "SDJWT_DISCLOSED_CLAIMS_CHECKED"


class SdJwtReject(Exception):
    """Rejection with an exact, stable outcome code."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _reject(code: str):
    raise SdJwtReject(code)


_B64URL_ALPHABET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def b64url_decode_strict(text: str) -> bytes:
    """Canonical unpadded base64url decode; mirrors kernel b64url_decode."""
    if not isinstance(text, str) or any(c not in _B64URL_ALPHABET for c in text):
        _reject("SDJWT_BASE64URL_INVALID")
    if len(text) % 4 == 1:
        _reject("SDJWT_BASE64URL_INVALID")
    padded = text + "=" * (-len(text) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception:
        _reject("SDJWT_BASE64URL_INVALID")
    # Canonical form: re-encoding must reproduce the input exactly
    # (rejects non-zero trailing pad bits).
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != text:
        _reject("SDJWT_BASE64URL_INVALID")
    return raw


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _strict_json(raw: bytes, code: str):
    """Parse JSON with kernel-strict rules: no duplicate keys, integer-only
    numbers in the JS safe range, top value returned as-is."""
    def no_dupes(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                _reject(code)
            obj[key] = value
        return obj

    def no_float(_text):
        _reject(code)

    def bounded_int(text):
        value = int(text)
        if abs(value) > 9_007_199_254_740_991:
            _reject(code)
        return value

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        _reject(code)
    try:
        return json.loads(
            text,
            object_pairs_hook=no_dupes,
            parse_float=no_float,
            parse_constant=no_float,
            parse_int=bounded_int,
        )
    except SdJwtReject:
        raise
    except Exception:
        _reject(code)


def _parse_jwt(segment: str, malformed_code: str):
    parts = segment.split(".")
    if len(parts) != 3 or any(part == "" for part in parts):
        _reject(malformed_code)
    header_raw = b64url_decode_strict(parts[0])
    payload_raw = b64url_decode_strict(parts[1])
    sig_raw = b64url_decode_strict(parts[2])
    header = _strict_json(header_raw, malformed_code)
    payload = _strict_json(payload_raw, "SDJWT_PAYLOAD_INVALID")
    if not isinstance(header, dict):
        _reject(malformed_code)
    if not isinstance(payload, dict):
        _reject("SDJWT_PAYLOAD_INVALID")
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    return header, payload, sig_raw, signing_input


def _check_header(header, pinned_alg_id: int, expected_typ: str,
                  typ_required: bool):
    if "crit" in header:
        _reject("SDJWT_CRIT_UNSUPPORTED")
    alg_name = header.get("alg")
    entry = JWS_ALGS.get(alg_name) if isinstance(alg_name, str) else None
    if entry is None or entry[0] != pinned_alg_id:
        _reject("SDJWT_ALG_REJECTED")
    typ = header.get("typ")
    if typ is None:
        if typ_required:
            _reject("SDJWT_TYP_REJECTED")
    elif typ != expected_typ:
        _reject("SDJWT_TYP_REJECTED")
    return entry  # (alg_id, pk_len, sig_len)


def _check_cnf(payload, holder_kid: str):
    """Validate issuer cnf and bind it to the caller-resolved holder."""
    if "cnf" not in payload:
        _reject("SDJWT_CNF_MISSING")
    cnf = payload["cnf"]
    if not isinstance(cnf, dict) or set(cnf) != {"kid"}:
        _reject("SDJWT_CNF_INVALID")
    kid = cnf["kid"]
    if not isinstance(kid, str) or kid == "":
        _reject("SDJWT_CNF_INVALID")
    if kid != holder_kid:
        _reject("SDJWT_CNF_MISMATCH")


def _check_sig_structural(sig_raw: bytes, entry, code: str):
    if len(sig_raw) != entry[2]:
        _reject(code)


def _parse_disclosure(segment: str):
    raw = b64url_decode_strict(segment)
    value = _strict_json(raw, "SDJWT_DISCLOSURE_INVALID")
    if not isinstance(value, list) or len(value) not in (2, 3):
        _reject("SDJWT_DISCLOSURE_INVALID")
    salt = value[0]
    if not isinstance(salt, str) or salt == "":
        _reject("SDJWT_DISCLOSURE_INVALID")
    if len(value) == 3:
        name = value[1]
        if not isinstance(name, str) or name == "" or name in ("_sd", "..."):
            _reject("SDJWT_DISCLOSURE_INVALID")
        claim = (name, value[2])
    else:
        claim = (None, value[1])
    digest = b64url_encode(hashlib.sha256(segment.encode("ascii")).digest())
    return digest, claim


def _process(node, disclosures, referenced, seen_digests):
    """RFC 9901 disclosure processing. ``disclosures`` maps digest ->
    (name_or_None, value). Returns the processed node."""
    if isinstance(node, dict):
        sd = node.get("_sd")
        if sd is not None:
            if not isinstance(sd, list) or any(
                    not isinstance(d, str) for d in sd):
                _reject("SDJWT_PAYLOAD_INVALID")
        out = {}
        for key, value in node.items():
            if key in ("_sd", "_sd_alg"):
                continue
            out[key] = _process(value, disclosures, referenced, seen_digests)
        if sd is not None:
            for digest in sd:
                if digest in seen_digests:
                    _reject("SDJWT_DUPLICATE_DIGEST")
                seen_digests.add(digest)
                claim = disclosures.get(digest)
                if claim is None:
                    continue  # undisclosed claim or decoy digest
                name, value = claim
                if name is None:
                    _reject("SDJWT_DISCLOSURE_INVALID")
                if name in out:
                    _reject("SDJWT_CLAIM_COLLISION")
                referenced.add(digest)
                out[name] = _process(value, disclosures, referenced,
                                     seen_digests)
        return out
    if isinstance(node, list):
        out = []
        for element in node:
            if (isinstance(element, dict) and len(element) == 1
                    and "..." in element):
                digest = element["..."]
                if not isinstance(digest, str):
                    _reject("SDJWT_PAYLOAD_INVALID")
                if digest in seen_digests:
                    _reject("SDJWT_DUPLICATE_DIGEST")
                seen_digests.add(digest)
                claim = disclosures.get(digest)
                if claim is None:
                    continue  # undisclosed array element: removed
                name, value = claim
                if name is not None:
                    _reject("SDJWT_DISCLOSURE_INVALID")
                referenced.add(digest)
                out.append(_process(value, disclosures, referenced,
                                    seen_digests))
            else:
                out.append(_process(element, disclosures, referenced,
                                    seen_digests))
        return out
    return node


def check_sd_jwt(presentation: str, issuer_alg_id: int,
                 issuer_pk_len: int, kb_expectations=None) -> dict:
    """Check one SD-JWT presentation (structural signature mode).

    ``kb_expectations`` is None or a dict with holder_alg_id,
    holder_pk_len, holder_kid, aud, nonce, now, max_age_secs.
    Returns {code, claims, disclosed, kb_checked} or raises SdJwtReject.
    """
    if (not isinstance(presentation, str)
            or len(presentation.encode("utf-8")) > MAX_PRESENTATION_BYTES
            or presentation == ""):
        _reject("SDJWT_MALFORMED_PRESENTATION")
    segments = presentation.split("~")
    issuer_segment = segments[0]
    rest = segments[1:]
    kb_segment = None
    if rest and "." in rest[-1]:
        kb_segment = rest[-1]
        rest = rest[:-1]
    elif rest and rest[-1] == "":
        rest = rest[:-1]  # trailing separator, no key-binding JWT
    if any(segment == "" for segment in rest):
        _reject("SDJWT_MALFORMED_PRESENTATION")
    if len(rest) > MAX_DISCLOSURES:
        _reject("SDJWT_MALFORMED_PRESENTATION")
    if kb_segment is not None and kb_expectations is None:
        _reject("SDJWT_KB_UNEXPECTED")
    if kb_segment is None and kb_expectations is not None:
        _reject("SDJWT_KB_MISSING")

    header, payload, sig_raw, _signing_input = _parse_jwt(
        issuer_segment, "SDJWT_MALFORMED_PRESENTATION")
    entry = _check_header(header, issuer_alg_id, "sd+jwt", False)
    if issuer_pk_len != entry[1]:
        _reject("SDJWT_ALG_REJECTED")
    _check_sig_structural(sig_raw, entry, "SDJWT_BAD_SIGNATURE")

    sd_alg = payload.get("_sd_alg")
    if sd_alg is not None and sd_alg != "sha-256":
        _reject("SDJWT_SD_ALG_REJECTED")
    if kb_expectations is not None:
        _check_cnf(payload, kb_expectations["holder_kid"])

    disclosures = {}
    for segment in rest:
        digest, claim = _parse_disclosure(segment)
        if digest in disclosures:
            _reject("SDJWT_DUPLICATE_DIGEST")
        disclosures[digest] = claim

    referenced = set()
    claims = _process(payload, disclosures, referenced, set())
    if referenced != set(disclosures):
        _reject("SDJWT_UNREFERENCED_DISCLOSURE")

    kb_checked = False
    if kb_segment is not None:
        kb_checked = _check_kb(
            presentation, kb_segment, kb_expectations)

    return {
        "code": PASS_CODE,
        "claims": claims,
        "disclosed": len(referenced),
        "kb_checked": kb_checked,
    }


def _check_kb(presentation: str, kb_segment: str, expectations) -> bool:
    header, payload, sig_raw, _signing_input = _parse_jwt(
        kb_segment, "SDJWT_MALFORMED_PRESENTATION")
    entry = _check_header(header, expectations["holder_alg_id"],
                          "kb+jwt", True)
    if expectations["holder_pk_len"] != entry[1]:
        _reject("SDJWT_ALG_REJECTED")
    _check_sig_structural(sig_raw, entry, "SDJWT_KB_BAD_SIGNATURE")

    prefix = presentation[: len(presentation) - len(kb_segment)]
    expected_sd_hash = b64url_encode(
        hashlib.sha256(prefix.encode("ascii")).digest())
    if payload.get("sd_hash") != expected_sd_hash:
        _reject("SDJWT_KB_SD_HASH_MISMATCH")
    aud = payload.get("aud")
    aud_ok = aud == expectations["aud"] or (
        isinstance(aud, list) and expectations["aud"] in aud)
    if not aud_ok:
        _reject("SDJWT_KB_AUD_MISMATCH")
    if payload.get("nonce") != expectations["nonce"]:
        _reject("SDJWT_KB_NONCE_MISMATCH")
    iat = payload.get("iat")
    if not isinstance(iat, int) or isinstance(iat, bool):
        _reject("SDJWT_KB_IAT_INVALID")
    now = expectations["now"]
    if iat > now + KB_IAT_FUTURE_SKEW_SECS:
        _reject("SDJWT_KB_IAT_INVALID")
    if now - iat > expectations["max_age_secs"]:
        _reject("SDJWT_KB_IAT_INVALID")
    return True
