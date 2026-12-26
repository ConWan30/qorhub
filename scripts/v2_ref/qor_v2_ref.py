#!/usr/bin/env python3
"""QorHub v2 Layer-1 reference implementation (Python 3 stdlib + hashlib ONLY).

Implements the structural, byte-level primitives of the QorHub v2 Standard
(docs/architecture/QORHUB_V2_STANDARD.md S2.1-S2.4, S6.1):

- Qor-JCS-v2 canonical JSON (hardened RFC 8785 subset)
- qor.dsse.v2 DSSE Pre-Authentication Encoding (PAE)
- RFC 10073 composite M' pre-hash framing (framing only; no FIPS 204/205 math)
- RFC 6962 Merkle hashing over PAE digests (never over raw signature bytes)
- qorkey:sha256: key thumbprints
- qorhub.kel.v2 structural checks and duplicity detection
- qor.verdict.v2 code validation (no verdict inflation)

Signature verification itself lives in the Rust kernel (T-0255/T-0256); this
module never hand-rolls FIPS 204/205 lattice or hash-signature math.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re

MAX_SAFE_INT = 2**53 - 1

SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
QORKEY = re.compile(r"^qorkey:sha256:([0-9a-f]{64})$")
BASE10 = re.compile(r"^(0|[1-9][0-9]*)$")

PAYLOAD_TYPES = (
    "application/vnd.qorhub.witness.v1+json",
    "application/vnd.qorhub.session.v2+json",
    "application/vnd.qorhub.mandate.v1+json",
    "application/vnd.qorhub.kel.v2+json",
)

ALGORITHMS = (
    "mldsa65-ed25519-sha512",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa-sha2-192s",
    "ed25519-strict",
)
KEL_PK_LEN = {
    "mldsa65-ed25519-sha512": 1984,
    "ml-dsa-65": 1952,
    "ml-dsa-87": 2592,
    "slh-dsa-sha2-192s": 48,
    "ed25519-strict": 32,
}


def _b64url_decode(text):
    if not isinstance(text, str) or not text or "=" in text:
        raise KelError("pub_b64u must be unpadded base64url")
    pad = "=" * ((4 - (len(text) % 4)) % 4)
    try:
        return base64.urlsafe_b64decode(text + pad)
    except (ValueError, TypeError) as exc:
        raise KelError("pub_b64u is not decodable base64url") from exc

VERDICT_CODES = (
    "VERIFIED_ANCHORED_PQ",
    "VERIFIED_LOCAL_HARDWARE_ONLY",
    "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED",
    "TAINTED_AUTONOMOUS_ACTION",
    "MANDATE_VIOLATION_ABORTED",
    "PARTIAL",
    "ABSTAIN_UNCERTAIN",
    "FAIL_SIG_INVALID",
    "FAIL_NON_CANONICAL_JCS",
    "FAIL_TORSION_KEY",
    "FAIL_DOWNGRADE_FORBIDDEN",
    "FAIL_ROLLBACK_DETECTED",
    "FAIL_KEL_DUPLICITY",
    "FAIL_MCP_TOOL_RUGPULL",
    "FAIL_SOD_VIOLATION",
    "FAIL_ANCHOR_QUORUM_UNMET",
)

KEL_EVENT_TYPES = ("inception", "rotation", "interaction", "recovery")


class JcsError(ValueError):
    """A Qor-JCS-v2 canonicalization or parsing violation (fail closed)."""


class KelError(ValueError):
    """A qorhub.kel.v2 structural violation (fail closed)."""


class VerdictError(ValueError):
    """A qor.verdict.v2 structural violation (fail closed)."""


def _reject_lone_surrogates(text: str) -> None:
    for char in text:
        if 0xD800 <= ord(char) <= 0xDFFF:
            raise JcsError("lone surrogate in string")


def _utf16_sort_key(key: str) -> bytes:
    _reject_lone_surrogates(key)
    return key.encode("utf-16-be")


def _escape_string(text: str) -> str:
    _reject_lone_surrogates(text)
    out = ['"']
    for char in text:
        code = ord(char)
        if char == '"':
            out.append('\\"')
        elif char == "\\":
            out.append("\\\\")
        elif char == "\b":
            out.append("\\b")
        elif char == "\t":
            out.append("\\t")
        elif char == "\n":
            out.append("\\n")
        elif char == "\f":
            out.append("\\f")
        elif char == "\r":
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def canonicalize(value) -> bytes:
    """Serialize *value* as Qor-JCS-v2 canonical JSON bytes."""
    if value is None:
        return b"null"
    if isinstance(value, bool):
        return b"true" if value else b"false"
    if isinstance(value, int):
        if not -MAX_SAFE_INT <= value <= MAX_SAFE_INT:
            raise JcsError("integer outside +/-(2^53 - 1)")
        return str(value).encode("ascii")
    if isinstance(value, float):
        raise JcsError("FloatForbidden: floats are not permitted in Qor-JCS-v2")
    if isinstance(value, str):
        return _escape_string(value).encode("utf-8")
    if isinstance(value, (list, tuple)):
        return b"[" + b",".join(canonicalize(item) for item in value) + b"]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise JcsError("object keys must be strings")
        parts = [
            _escape_string(key).encode("utf-8") + b":" + canonicalize(value[key])
            for key in sorted(value, key=_utf16_sort_key)
        ]
        return b"{" + b",".join(parts) + b"}"
    raise JcsError(f"unsupported type: {type(value).__name__}")


def _object_no_duplicates(pairs):
    obj = {}
    for key, val in pairs:
        if key in obj:
            raise JcsError(f"duplicate key: {key!r}")
        obj[key] = val
    return obj


def _reject_float(text: str):
    raise JcsError(f"FloatForbidden: {text}")


def _reject_constant(text: str):
    raise JcsError(f"forbidden constant: {text}")


def parse_and_canonicalize(raw: bytes) -> bytes:
    """Parse raw JSON bytes strictly, then return Qor-JCS-v2 canonical bytes."""
    if raw.startswith(b"\xef\xbb\xbf"):
        raise JcsError("UTF-8 BOM forbidden")
    if b"\r" in raw:
        raise JcsError("raw CR forbidden")
    text = raw.decode("utf-8")  # strict: invalid UTF-8 fails closed
    value = json.loads(
        text,
        object_pairs_hook=_object_no_duplicates,
        parse_float=_reject_float,
        parse_constant=_reject_constant,
    )
    return canonicalize(value)


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE Pre-Authentication Encoding for qor.dsse.v2 envelopes."""
    if payload_type not in PAYLOAD_TYPES:
        raise ValueError(f"unregistered payloadType: {payload_type!r}")
    type_bytes = payload_type.encode("ascii")
    return (
        b"DSSEv1 "
        + str(len(type_bytes)).encode("ascii")
        + b" "
        + type_bytes
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


_RFC10073_PREFIX = b"CompositeAlgorithmSignatures2025"  # 32 bytes
_RFC10073_LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"  # 30 bytes


def rfc10073_m_prime(msg: bytes, ctx: bytes = b"") -> bytes:
    """RFC 10073 composite pre-hash representative M' (framing only).

    For QorHub v2 the hashed message is the DSSE PAE byte stream, so
    SHA-512 inside M' consumes every PAE byte (see T-0262 note).
    """
    if len(ctx) > 255:
        raise ValueError("ctx exceeds one length byte")
    return (
        _RFC10073_PREFIX
        + _RFC10073_LABEL
        + bytes([len(ctx)])
        + ctx
        + hashlib.sha512(msg).digest()
    )


def merkle_leaf(pae_sha256: bytes) -> bytes:
    """RFC 6962 leaf hash over a PAE digest (never raw signature bytes)."""
    if len(pae_sha256) != 32:
        raise ValueError("pae_sha256 must be 32 bytes")
    return hashlib.sha256(b"\x00" + pae_sha256).digest()


def merkle_node(left: bytes, right: bytes) -> bytes:
    if len(left) != 32 or len(right) != 32:
        raise ValueError("merkle nodes must be 32 bytes")
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_root(leaf_digests) -> bytes:
    """RFC 6962 Merkle Tree Hash over leaf *digests* (see merkle_leaf)."""
    leaves = [merkle_leaf(d) for d in leaf_digests]
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    split = 1
    while split * 2 < len(leaves):
        split *= 2
    left = _mth(leaves[:split])
    right = _mth(leaves[split:])
    return merkle_node(left, right)


def _mth(leaves) -> bytes:
    if len(leaves) == 1:
        return leaves[0]
    split = 1
    while split * 2 < len(leaves):
        split *= 2
    return merkle_node(_mth(leaves[:split]), _mth(leaves[split:]))


SEAL_INTERVAL = 64


def seal_due(hop_count: int, closing: bool = False) -> bool:
    """A hybrid PQ session seal is due every 64 hops and on session close."""
    if hop_count < 0:
        raise ValueError("hop_count must be non-negative")
    return closing or (hop_count > 0 and hop_count % SEAL_INTERVAL == 0)


ALGORITHM_IDS = {
    "ed25519-strict": 0x0001,
    "ml-dsa-44": 0x0101,
    "ml-dsa-65": 0x0102,
    "ml-dsa-87": 0x0103,
    "mldsa65-ed25519-sha512": 0x0201,
    "slh-dsa-sha2-128s": 0x0301,
    "slh-dsa-sha2-192s": 0x0302,
    "slh-dsa-sha2-256s": 0x0303,
}


def key_thumbprint(alg, public_key: bytes) -> str:
    """qorkey:sha256: thumbprint per Standard S2.1.

    SHA-256(u16_be(alg_id) || pk_bytes): the algorithm binding defeats
    cross-algorithm key confusion (see T-0256 review follow-up).
    *alg* is an AlgorithmId name or its u16 registry id.
    """
    if isinstance(alg, str):
        if alg not in ALGORITHM_IDS:
            raise ValueError(f"unregistered algorithm: {alg!r}")
        alg_id = ALGORITHM_IDS[alg]
    else:
        alg_id = int(alg)
        if alg_id not in ALGORITHM_IDS.values():
            raise ValueError(f"unregistered alg_id: {alg_id!r}")
    if not public_key:
        raise ValueError("public key must be non-empty")
    digest = hashlib.sha256(alg_id.to_bytes(2, "big") + public_key).hexdigest()
    return "qorkey:sha256:" + digest


def parse_key_thumbprint(text: str) -> bytes:
    match = QORKEY.fullmatch(text)
    if not match:
        raise ValueError(f"malformed qorkey thumbprint: {text!r}")
    return bytes.fromhex(match.group(1))


def validate_kel_event(event) -> None:
    """Structural checks for one qorhub.kel.v2 event (no signature math)."""
    if not isinstance(event, dict):
        raise KelError("kel event must be an object")
    if event.get("schema") != "qorhub.kel.v2":
        raise KelError("schema must be qorhub.kel.v2")
    event_type = event.get("event_type")
    if event_type not in KEL_EVENT_TYPES:
        raise KelError(f"unknown event_type: {event_type!r}")
    seq = event.get("seq")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise KelError("seq must be a non-negative integer")
    prev = event.get("prev_event_sha256")
    if not isinstance(prev, str) or not SHA256_HEX.fullmatch(prev):
        raise KelError("prev_event_sha256 must be lowercase sha256 hex")
    if event_type == "inception":
        if seq != 0:
            raise KelError("inception must have seq 0")
        if prev != "0" * 64:
            raise KelError("inception prev_event_sha256 must be zero")
    elif seq == 0:
        raise KelError("only inception may have seq 0")
    if not isinstance(event.get("scid"), str) or not event["scid"]:
        raise KelError("scid must be a non-empty string")
    for field in ("current_threshold", "next_threshold"):
        value = event.get(field)
        if not isinstance(value, str) or not BASE10.fullmatch(value) or value == "0":
            raise KelError(f"{field} must be a positive base-10 string")
    keys = event.get("current_keys")
    if not isinstance(keys, list) or not keys:
        raise KelError("current_keys must be a non-empty array")
    for entry in keys:
        if not isinstance(entry, dict) or entry.get("alg") not in ALGORITHMS:
            raise KelError("current_keys entries need a registered alg")
        if not isinstance(entry.get("pub_b64u"), str) or not entry["pub_b64u"]:
            raise KelError("current_keys entries need pub_b64u")
        decoded = _b64url_decode(entry["pub_b64u"])
        if len(decoded) != KEL_PK_LEN[entry["alg"]]:
            raise KelError("current_keys pub_b64u length does not match alg")
    digests = event.get("next_key_digests")
    if not isinstance(digests, list) or not digests:
        raise KelError("next_key_digests must be a non-empty array (pre-rotation)")
    for digest in digests:
        if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise KelError("next_key_digests entries must be sha256:<hex64>")
    anchor = event.get("anchor_policy_sha256")
    if anchor is not None and (not isinstance(anchor, str) or not SHA256_HEX.fullmatch(anchor)):
        raise KelError("anchor_policy_sha256 must be lowercase sha256 hex")


def kel_event_digest(event) -> bytes:
    """Canonical digest of a KEL event (duplicity = same seq, new digest)."""
    validate_kel_event(event)
    return hashlib.sha256(canonicalize(event)).digest()


def detect_duplicity(events) -> bool:
    """True iff two events share (scid, seq) with distinct canonical digests."""
    seen = {}
    for event in events:
        digest = kel_event_digest(event)
        key = (event["scid"], event["seq"])
        if key in seen and seen[key] != digest:
            return True
        seen[key] = digest
    return False


def validate_verdict(record) -> None:
    """Structural checks for a qor.verdict.v2 record (fail closed)."""
    if not isinstance(record, dict):
        raise VerdictError("verdict record must be an object")
    if record.get("schema") != "qor.verdict.v2":
        raise VerdictError("schema must be qor.verdict.v2")
    code = record.get("verdict")
    if code not in VERDICT_CODES:
        raise VerdictError(f"unknown verdict code: {code!r}")
    notice = record.get("honest_limits")
    if not isinstance(notice, str) or not notice:
        raise VerdictError("honest_limits notice must sit beside every verdict")
    if code.startswith("FAIL_") and not record.get("detail"):
        raise VerdictError("FAIL_* verdicts require a detail field")


__all__ = [
    "ALGORITHM_IDS",
    "ALGORITHMS",
    "KEL_EVENT_TYPES",
    "PAYLOAD_TYPES",
    "SEAL_INTERVAL",
    "VERDICT_CODES",
    "JcsError",
    "KelError",
    "VerdictError",
    "canonicalize",
    "parse_and_canonicalize",
    "pae",
    "rfc10073_m_prime",
    "merkle_leaf",
    "merkle_node",
    "merkle_root",
    "seal_due",
    "key_thumbprint",
    "parse_key_thumbprint",
    "validate_kel_event",
    "kel_event_digest",
    "detect_duplicity",
    "validate_verdict",
]
