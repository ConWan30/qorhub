#!/usr/bin/env python3
"""Layer-3 QorAnchor reference validators (Python 3 stdlib only).

Implements the structural / policy semantics of QorHub v2 Standard
SS4.1-4.2 for T-0272:

- C2SP `tlog-checkpoint` (3-line LF-delimited body) and
  `tlog-cosignature v1.1.0` witness cosignatures (0x06 ML-DSA-44,
  2428 B; 0x04 Ed25519, 72 B) with
  `key_id = SHA-256(name || 0x0A || sig_type || pk)[:4]`.
- RFC 9995 S4 COSE Hash Envelope protected-header validation
  (1=-49, 4, 15, 258=-16, 259, optional 260; label 3 forbidden with
  258..260, labels 258..260 forbidden in unprotected headers).
- RFC 9942 COSE Receipt validation (394 receipts, 395 vds, 396 vdp,
  detached nil payload).
- `anchor-policy` quorum evaluation (RailA / RailB / RailA && RailB)
  with split-view / equivocation rejection.
- x402 v2 mandate-bound spend-ceiling, asset-binding, and
  idempotency-nonce replay evaluation.

Signature *verification* (ML-DSA / Ed25519 / SLH-DSA math) is out of
scope for the stdlib reference: cosignature bodies are checked
structurally (lengths, timestamps, key ids) only. No FIPS 204/205
math is hand-rolled here (qorhub-v2-invariants.md rule 3).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re

__all__ = [
    "AnchorError",
    "SIG_TYPE_ED25519",
    "SIG_TYPE_MLDSA44",
    "COSIG_LEN",
    "PK_LEN",
    "PAYLOAD_HASH_ALG_SHA256",
    "SESSION_CONTENT_TYPE",
    "compute_key_id",
    "parse_checkpoint",
    "check_cosignature",
    "verify_checkpoint_witnesses",
    "check_split_view",
    "validate_hash_envelope",
    "validate_cose_receipt",
    "evaluate_anchor_policy",
    "evaluate_x402_payment",
]


class AnchorError(ValueError):
    """Any anchor / policy / x402 structural or policy failure."""


# --- C2SP tlog-cosignature v1.1.0 -------------------------------------

SIG_TYPE_ED25519 = 0x04
SIG_TYPE_MLDSA44 = 0x06

# Cosignature body: 8-byte big-endian POSIX timestamp || signature.
COSIG_LEN = {SIG_TYPE_ED25519: 72, SIG_TYPE_MLDSA44: 2428}
PK_LEN = {SIG_TYPE_ED25519: 32, SIG_TYPE_MLDSA44: 1312}

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_BASE10 = re.compile(r"^(0|[1-9][0-9]*)$")
_EM_DASH = "\u2014"  # C2SP signed-note signature line prefix


def compute_key_id(key_name: str, sig_type: int, public_key: bytes) -> bytes:
    """C2SP key_id: SHA-256(name || 0x0A || sig_type || pk)[:4]."""
    if sig_type not in COSIG_LEN:
        raise AnchorError(f"unknown cosignature type: {sig_type!r}")
    if len(public_key) != PK_LEN[sig_type]:
        raise AnchorError(
            f"public key for type {sig_type:#x} must be "
            f"{PK_LEN[sig_type]} bytes, got {len(public_key)}"
        )
    h = hashlib.sha256()
    h.update(key_name.encode("utf-8"))
    h.update(b"\x0a")
    h.update(bytes([sig_type]))
    h.update(public_key)
    return h.digest()[:4]


def _b64_strict(text: str, what: str) -> bytes:
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as e:
        raise AnchorError(f"{what}: invalid base64: {e}") from e
    if base64.b64encode(raw).decode("ascii") != text:
        raise AnchorError(f"{what}: non-canonical base64")
    return raw


def parse_checkpoint(text: str) -> dict:
    """Parse a C2SP tlog-checkpoint signed note (3-line body + sigs)."""
    if not isinstance(text, str):
        raise AnchorError("checkpoint must be text")
    if "\r" in text:
        raise AnchorError("checkpoint must be LF-delimited (no CR)")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if len(lines) < 4:
        raise AnchorError("checkpoint needs 3 body lines + >=1 signature line")
    origin, size_s, root_b64 = lines[0], lines[1], lines[2]
    if not origin or " " in origin:
        raise AnchorError("checkpoint origin must be non-empty, spaceless")
    if not _BASE10.fullmatch(size_s):
        raise AnchorError("checkpoint tree_size must be canonical decimal")
    tree_size = int(size_s)
    if tree_size > 2**64 - 1:
        raise AnchorError("checkpoint tree_size exceeds u64")
    root_hash = _b64_strict(root_b64, "checkpoint root_hash")
    if len(root_hash) != 32:
        raise AnchorError("checkpoint root_hash must decode to 32 bytes")
    sigs = []
    seen_names = set()
    for line in lines[3:]:
        parts = line.split(" ")
        if len(parts) != 3 or parts[0] != _EM_DASH or not parts[1]:
            raise AnchorError(f"malformed checkpoint signature line: {line[:32]!r}")
        name = parts[1]
        if name in seen_names:
            raise AnchorError(f"duplicate checkpoint signer: {name}")
        seen_names.add(name)
        blob = _b64_strict(parts[2], f"signature for {name}")
        if len(blob) < 5:
            raise AnchorError(f"signature blob for {name} too short")
        sigs.append({"key_name": name, "key_id_hex": blob[:4].hex(),
                     "signature": blob[4:]})
    return {"origin": origin, "tree_size": tree_size,
            "root_hash": root_hash, "signatures": sigs}


def check_cosignature(sig_type: int, body: bytes) -> int:
    """Validate a cosignature body length; return its timestamp."""
    want = COSIG_LEN.get(sig_type)
    if want is None:
        raise AnchorError(f"unknown cosignature type: {sig_type!r}")
    if len(body) != want:
        raise AnchorError(
            f"cosignature type {sig_type:#x} must be {want} bytes, "
            f"got {len(body)}")
    return int.from_bytes(body[:8], "big")


def verify_checkpoint_witnesses(checkpoint_text: str, witnesses: list) -> dict:
    """Check every checkpoint signature against trusted witnesses."""
    cp = parse_checkpoint(checkpoint_text)
    trusted = {}
    for w in witnesses:
        name = w["key_name"]
        if name in trusted:
            raise AnchorError(f"duplicate trusted witness: {name}")
        trusted[name] = w
    cosigned = []
    for sig in cp["signatures"]:
        w = trusted.get(sig["key_name"])
        if w is None:
            raise AnchorError(f"untrusted checkpoint signer: {sig['key_name']}")
        want_id = compute_key_id(w["key_name"], w["sig_type"], w["public_key"]).hex()
        if sig["key_id_hex"] != want_id:
            raise AnchorError(f"key_id mismatch for {sig['key_name']}")
        check_cosignature(w["sig_type"], sig["signature"])
        cosigned.append(sig["key_name"])
    cp["cosigned_by"] = cosigned
    return cp


def check_split_view(checkpoint_texts: list) -> None:
    """Reject equivocation (same origin+size, two roots) / regression."""
    by_origin: dict = {}
    max_size: dict = {}
    for text in checkpoint_texts:
        cp = parse_checkpoint(text)
        sizes = by_origin.setdefault(cp["origin"], {})
        prev = sizes.get(cp["tree_size"])
        if prev is not None and prev != cp["root_hash"]:
            raise AnchorError(
                f"equivocation: {cp['origin']}@{cp['tree_size']} has two roots")
        sizes[cp["tree_size"]] = cp["root_hash"]
        if cp["tree_size"] < max_size.get(cp["origin"], 0):
            raise AnchorError(f"tree_size regression for {cp['origin']}")
        max_size[cp["origin"]] = max(max_size.get(cp["origin"], 0), cp["tree_size"])
    return None

# --- RFC 9995 COSE Hash Envelope / RFC 9942 COSE Receipt ---------------

PAYLOAD_HASH_ALG_SHA256 = -16
SESSION_CONTENT_TYPE = "application/vnd.qorhub.session.v2+json"
_ENVELOPE_PROTECTED = {1, 4, 15, 258, 259, 260}
_VDS_TYPES = {1, 2, 3}  # RFC9162_SHA256, CCF, proposed MMR


def _norm_headers(headers, what: str) -> dict:
    """Normalize JSON string label keys to ints (CBOR label form)."""
    if not isinstance(headers, dict):
        raise AnchorError(f"{what} headers must be an object")
    out = {}
    for k, v in headers.items():
        try:
            label = int(k)
        except (TypeError, ValueError) as e:
            raise AnchorError(f"{what} header label not an integer: {k!r}") from e
        if label in out:
            raise AnchorError(f"{what} duplicate header label: {label}")
        out[label] = v
    return out


def validate_hash_envelope(envelope: dict) -> dict:
    """Validate an RFC 9995 S4 COSE Hash Envelope (JSON-mapped form)."""
    if not isinstance(envelope, dict):
        raise AnchorError("hash envelope must be an object")
    prot = _norm_headers(envelope.get("protected"), "envelope protected")
    unprot = _norm_headers(envelope.get("unprotected", {}), "envelope unprotected")
    unknown = set(prot) - _ENVELOPE_PROTECTED
    if unknown:
        raise AnchorError(f"unknown envelope protected labels: {sorted(unknown)}")
    if 3 in prot:
        raise AnchorError("label 3 forbidden alongside 258..260 (RFC 9995 S4)")
    for label in (258, 259, 260):
        if label in unprot:
            raise AnchorError(f"label {label} forbidden in unprotected headers")
    if prot.get(1) != -49:
        raise AnchorError("envelope alg (1) must be -49 (ML-DSA-65)")
    kid = prot.get(4)
    if not isinstance(kid, str) or not _HEX64.fullmatch(kid):
        raise AnchorError("envelope kid (4) must be a 32-byte hex thumbprint")
    claims = prot.get(15)
    if not isinstance(claims, dict):
        raise AnchorError("envelope CWT claims (15) must be an object")
    claims = _norm_headers(claims, "CWT claims")
    if set(claims) != {1, 2}:
        raise AnchorError("CWT claims must carry exactly iss (1) and sub (2)")
    for label in (1, 2):
        if not isinstance(claims[label], str) or not claims[label]:
            raise AnchorError(f"CWT claim {label} must be a non-empty string")
    if prot.get(258) != PAYLOAD_HASH_ALG_SHA256:
        raise AnchorError("payload_hash_alg (258) must be -16 (SHA-256)")
    if prot.get(259) != SESSION_CONTENT_TYPE:
        raise AnchorError(f"payload content type (259) must be {SESSION_CONTENT_TYPE}")
    if 260 in prot and (not isinstance(prot[260], str) or not prot[260]):
        raise AnchorError("payload_location (260) must be a non-empty string")
    ph = envelope.get("payload_hash_sha256")
    if not isinstance(ph, str) or not _HEX64.fullmatch(ph):
        raise AnchorError("payload_hash_sha256 must be lowercase sha256 hex")
    if envelope.get("payload") is not None:
        raise AnchorError("hash envelope payload must be detached (null)")
    return {"alg": -49, "kid": kid, "iss": claims[1], "sub": claims[2],
            "payload_hash_sha256": ph}


def validate_cose_receipt(receipt: dict) -> dict:
    """Validate an RFC 9942 COSE Receipt (JSON-mapped form)."""
    if not isinstance(receipt, dict):
        raise AnchorError("COSE receipt must be an object")
    prot = _norm_headers(receipt.get("protected"), "receipt protected")
    unprot = _norm_headers(receipt.get("unprotected"), "receipt unprotected")
    if set(prot) != {395}:
        raise AnchorError("receipt protected headers must be exactly {395: vds}")
    vds = prot[395]
    if not isinstance(vds, dict):
        raise AnchorError("vds (395) must be an object")
    vds = _norm_headers(vds, "vds")
    if not vds or not set(vds) <= _VDS_TYPES:
        raise AnchorError("vds must select RFC9162_SHA256/CCF/MMR (keys 1..3)")
    if set(unprot) != {396}:
        raise AnchorError("receipt unprotected headers must be exactly {396: vdp}")
    vdp = unprot[396]
    if not isinstance(vdp, dict):
        raise AnchorError("vdp (396) must be an object")
    vdp = _norm_headers(vdp, "vdp")
    if set(vdp) != {-1}:
        raise AnchorError("vdp must carry exactly the -1 inclusion proof")
    proof = vdp[-1]
    if not isinstance(proof, list) or len(proof) != 3:
        raise AnchorError("inclusion proof must be [tree_size, leaf_index, path]")
    tree_size, leaf_index, path = proof
    for v, what in ((tree_size, "tree_size"), (leaf_index, "leaf_index")):
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise AnchorError(f"inclusion proof {what} must be a non-negative int")
    if tree_size == 0 or leaf_index >= tree_size:
        raise AnchorError("leaf_index must be < tree_size (and tree non-empty)")
    if not isinstance(path, list) or any(
        not isinstance(p, str) or not _HEX64.fullmatch(p) for p in path
    ):
        raise AnchorError("inclusion path entries must be sha256 hex")
    if receipt.get("payload") is not None:
        raise AnchorError("COSE receipt payload must be detached nil")
    return {"vds": sorted(vds), "tree_size": tree_size,
            "leaf_index": leaf_index, "inclusion_path": path}

# --- anchor-policy quorum ----------------------------------------------

_QUORUMS = ("RailA", "RailB", "RailA && RailB")
_RAIL_B_CHAINS = (4689, 4690, 4691)


def evaluate_anchor_policy(anchor: dict, policy: dict) -> dict:
    """Evaluate a qor.anchor.v2 document against a qor.anchor_policy.v2."""
    if policy.get("schema") != "qor.anchor_policy.v2":
        raise AnchorError("policy schema must be qor.anchor_policy.v2")
    quorum = policy.get("quorum")
    if quorum not in _QUORUMS:
        raise AnchorError(f"unknown anchor quorum: {quorum!r}")
    if anchor.get("schema") != "qor.anchor.v2":
        raise AnchorError("anchor schema must be qor.anchor.v2")

    rail_a_ok = False
    rail_a = anchor.get("rail_a")
    if rail_a is not None:
        texts = rail_a.get("checkpoint_texts")
        if not isinstance(texts, list) or not texts:
            raise AnchorError("rail_a.checkpoint_texts must be a non-empty list")
        check_split_view(texts)
        witnesses = []
        for w in policy.get("trusted_c2sp_witnesses", []):
            try:
                pk = base64.b64decode(w["public_key_b64"], validate=True)
            except (KeyError, binascii.Error, ValueError) as e:
                raise AnchorError(f"trusted witness key undecodable: {e}") from e
            want = compute_key_id(w["key_name"], w["sig_type"], pk).hex()
            if w.get("key_id_hex") != want:
                raise AnchorError(f"policy key_id mismatch for {w['key_name']}")
            witnesses.append({"key_name": w["key_name"],
                              "sig_type": w["sig_type"], "public_key": pk})
        merged = None
        for text in texts:
            cp = verify_checkpoint_witnesses(text, witnesses)
            merged = cp
        cosigned = merged["cosigned_by"] if merged else []
        min_cosig = policy.get("min_c2sp_cosignatures", 1)
        if isinstance(min_cosig, bool) or not isinstance(min_cosig, int) or min_cosig < 1:
            raise AnchorError("min_c2sp_cosignatures must be a positive int")
        receipt = rail_a.get("scitt_receipt")
        if receipt is not None:
            env = rail_a.get("hash_envelope")
            info = validate_hash_envelope(env) if env is not None else None
            validate_cose_receipt(receipt)
            if info is not None:
                trusted_kids = {k["kid"] for k in policy.get("trusted_scitt_keys", [])}
                if info["kid"] not in trusted_kids:
                    raise AnchorError("SCITT envelope kid not trusted")
        rail_a_ok = len(set(cosigned)) >= min_cosig

    rail_b_ok = False
    rail_b = anchor.get("rail_b")
    if rail_b is not None:
        allowed = policy.get("rail_b_chain_ids", list(_RAIL_B_CHAINS))
        if rail_b.get("chain_id") not in allowed:
            raise AnchorError("rail_b chain_id not allowed by policy")
        if rail_b.get("chain_id") not in _RAIL_B_CHAINS:
            raise AnchorError("rail_b chain_id is not an IoTeX PQAI chain")
        for field in ("finality_checkpoint_sha256", "session_root_sha256"):
            v = rail_b.get(field)
            if not isinstance(v, str) or not _HEX64.fullmatch(v):
                raise AnchorError(f"rail_b.{field} must be sha256 hex")
        if rail_b.get("session_root_sha256") != anchor.get("session_root_sha256"):
            raise AnchorError("rail_b session root does not match anchor root")
        rail_b_ok = True

    satisfied = {"RailA": rail_a_ok, "RailB": rail_b_ok,
                 "RailA && RailB": rail_a_ok and rail_b_ok}[quorum]
    if not satisfied:
        raise AnchorError(f"anchor quorum {quorum} not satisfied")
    return {"rail_a": rail_a_ok, "rail_b": rail_b_ok, "quorum": quorum}


# --- x402 v2 settlement --------------------------------------------------

def _atomic(value, what: str) -> int:
    if not isinstance(value, str) or not _BASE10.fullmatch(value):
        raise AnchorError(f"{what} must be a canonical atomic decimal string")
    return int(value)


def evaluate_x402_payment(payment: dict, mandate_limit: dict,
                          session_spent_atomic: str,
                          seen_idempotency_nonces: list) -> dict:
    """Evaluate one qor.x402.v2 payment against its mandate binding."""
    if payment.get("schema") != "qor.x402.v2":
        raise AnchorError("payment schema must be qor.x402.v2")
    if payment.get("x402_version") != 2:
        raise AnchorError("x402_version must be 2")
    accepts = payment.get("accepts")
    if not isinstance(accepts, dict):
        raise AnchorError("x402 accepts must be an object")
    if accepts.get("scheme") != "exact":
        raise AnchorError("x402 scheme must be exact")
    for field in ("network", "asset"):
        if accepts.get(field) != mandate_limit.get(field):
            raise AnchorError(f"x402 {field} does not match mandate binding")
    amount = _atomic(accepts.get("amount_atomic"), "amount_atomic")
    per_call = _atomic(mandate_limit.get("max_per_call_atomic"),
                       "max_per_call_atomic")
    per_session = _atomic(mandate_limit.get("max_session_atomic"),
                          "max_session_atomic")
    spent = _atomic(session_spent_atomic, "session_spent_atomic")
    if amount > per_call:
        raise AnchorError("x402 amount exceeds per-call ceiling")
    if spent + amount > per_session:
        raise AnchorError("x402 amount exceeds per-session ceiling")
    nonce = payment.get("idempotency_nonce")
    if not isinstance(nonce, str) or not nonce:
        raise AnchorError("idempotency_nonce must be a non-empty string")
    if nonce in seen_idempotency_nonces:
        raise AnchorError("idempotency nonce replay")
    resource = payment.get("resource_url")
    expected_resource = mandate_limit.get("resource_url")
    if expected_resource is not None and resource != expected_resource:
        raise AnchorError("x402 resource does not match mandate binding")
    return {"amount_atomic": str(amount),
            "session_spent_after": str(spent + amount)}