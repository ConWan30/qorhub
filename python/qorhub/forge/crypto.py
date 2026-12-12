"""Ed25519 key/signature primitives and Phase 1 path bootstrap."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from .constants import KEY_ID_RE, SIGNATURE_INVALID, SIG_HEX_RE, ForgeError

_PHASE1_LOADED = False


def ensure_phase1_paths() -> Path:
    """Add Phase 1 QorHub contract/writer/checker directories to sys.path if needed."""
    global _PHASE1_LOADED
    repo_root = Path(__file__).resolve().parents[3]
    if not _PHASE1_LOADED:
        for rel in (
            "ideas/agent-hub-contract",
            "ideas/agent-hub-writer",
            "ideas/agent-hub-checker",
        ):
            p = repo_root / rel
            if p.is_dir() and str(p) not in sys.path:
                sys.path.append(str(p))
        _PHASE1_LOADED = True
    return repo_root


def jcs_dumps_bytes(obj: object) -> bytes:
    """Serialize ``obj`` to canonical RFC 8785 JCS UTF-8 bytes via Phase 1 checker."""
    ensure_phase1_paths()
    from qorhub_replay.strict_json import jcs_bytes

    return jcs_bytes(obj)


def parse_strict_json(raw: bytes, *, err_code: str = SIGNATURE_INVALID) -> object:
    """Parse canonical strict JSON bytes via Phase 1 strict_json."""
    ensure_phase1_paths()
    from qorhub_replay.strict_json import StrictJsonError, parse_strict_json_bytes

    try:
        return parse_strict_json_bytes(raw)
    except StrictJsonError as exc:
        raise ForgeError(err_code, f"invalid strict JSON: {exc}", exit_code=1) from None


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def generate_keypair() -> tuple[str, str]:
    """Generate an Ed25519 keypair, returning ``(priv_hex_64, 'ed25519:<pub_hex_64>')``."""
    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv_raw.hex(), f"ed25519:{pub_raw.hex()}"


def key_id_from_priv_hex(priv_hex: str) -> str:
    """Derive ``ed25519:<64-hex>`` public key id from 64 lowercase hex seed."""
    if not isinstance(priv_hex, str) or len(priv_hex) != 64:
        raise ForgeError(SIGNATURE_INVALID, "private key must be 64 hex characters", exit_code=2)
    try:
        raw = bytes.fromhex(priv_hex)
    except ValueError as exc:
        raise ForgeError(SIGNATURE_INVALID, "private key must be hex", exit_code=2) from exc
    priv = Ed25519PrivateKey.from_private_bytes(raw)
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return f"ed25519:{pub_raw.hex()}"


def sign_canonical(priv_hex: str, domain: str, payload: object) -> str:
    """Sign ``domain || 0x00 || jcs_bytes(payload)`` with Ed25519 and return 128-hex sig."""
    try:
        priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    except ValueError as exc:
        raise ForgeError(SIGNATURE_INVALID, "invalid private key bytes", exit_code=2) from exc
    msg = domain.encode("ascii") + b"\x00" + jcs_dumps_bytes(payload)
    return priv.sign(msg).hex()


def verify_canonical(key_id: object, domain: str, payload: object, sig_hex: object) -> None:
    """Verify Ed25519 signature over ``domain || 0x00 || jcs_bytes(payload)`` (fail closed)."""
    if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
        raise ForgeError(SIGNATURE_INVALID, f"malformed key_id {key_id!r}", exit_code=1)
    if not isinstance(sig_hex, str) or not SIG_HEX_RE.fullmatch(sig_hex):
        raise ForgeError(SIGNATURE_INVALID, "malformed 128-hex signature", exit_code=1)
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_id.split(":", 1)[1]))
    msg = domain.encode("ascii") + b"\x00" + jcs_dumps_bytes(payload)
    try:
        pub.verify(bytes.fromhex(sig_hex), msg)
    except InvalidSignature:
        raise ForgeError(SIGNATURE_INVALID, "Ed25519 signature verification failed", exit_code=1) from None
