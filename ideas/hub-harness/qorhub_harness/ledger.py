"""Hash-chained, Ed25519-signed step ledger (qorhub.harness.v0)."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from . import _contract  # noqa: F401
from qorhub_contract.constants import (
    BYTE_RULE_ID,
    KEY_ID_FORMAT,
    SIG_RE,
    ContractError,
)
from qorhub_contract.strict_jcs import (
    jcs_bytes,
    jcs_dumps,
    parse_canonical_jcs_bytes,
    sha256_hex,
    validate_key_id,
)

SCHEMA_VERSION = "qorhub.harness.v0"
VALID_STEP_TYPES = ("think", "command", "file_read", "tool_call")
GENESIS_PREV_HASH = "0" * 64

_LEGACY_BODY_FIELDS = (
    "schema",
    "session_id",
    "seq",
    "ts",
    "step_type",
    "payload",
    "gate",
    "prev_hash",
)
_LEGACY_ENTRY_KEYS = frozenset((*_LEGACY_BODY_FIELDS, "entry_hash", "sig"))

_JCS_BODY_FIELDS = (
    "schema",
    "byte_rule",
    "session_id",
    "seq",
    "ts",
    "step_type",
    "key_id",
    "payload",
    "gate",
    "prev_hash",
)
_JCS_ENTRY_KEYS = frozenset((*_JCS_BODY_FIELDS, "entry_hash", "sig"))


def canonical_json(obj: Any) -> str:
    """Serialize obj to canonical RFC 8785 JCS JSON string (jcs-strict-v1)."""
    return jcs_dumps(obj)


def canonical_jcs_bytes(obj: Any) -> bytes:
    """Serialize obj to canonical RFC 8785 JCS UTF-8 bytes (jcs-strict-v1)."""
    return jcs_bytes(obj)


def _legacy_canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate a fresh Ed25519 keypair."""
    private_key = Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


def private_key_to_b64(private_key: Ed25519PrivateKey) -> str:
    """Encode raw 32-byte Ed25519 private key as base64."""
    raw = private_key.private_bytes(
        encoding=Encoding.Raw,
        format=PrivateFormat.Raw,
        encryption_algorithm=NoEncryption(),
    )
    return base64.b64encode(raw).decode("ascii")


def private_key_from_b64(encoded: str) -> Ed25519PrivateKey:
    """Decode raw 32-byte Ed25519 private key from base64."""
    raw = base64.b64decode(encoded.strip(), validate=True)
    return Ed25519PrivateKey.from_private_bytes(raw)


def public_key_to_b64(public_key: Ed25519PublicKey) -> str:
    """Encode raw 32-byte Ed25519 public key as base64."""
    raw = public_key.public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def public_key_from_b64(encoded: str) -> Ed25519PublicKey:
    """Decode raw 32-byte Ed25519 public key from base64."""
    raw = base64.b64decode(encoded.strip(), validate=True)
    return Ed25519PublicKey.from_public_bytes(raw)


def public_key_to_key_id(public_key: Ed25519PublicKey) -> str:
    """Encode raw 32-byte Ed25519 public key as 'ed25519:<64-hex>'."""
    raw = public_key.public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    return validate_key_id(f"ed25519:{raw.hex()}")


def public_key_from_key_id(key_id: str) -> Ed25519PublicKey:
    """Decode Ed25519 public key from 'ed25519:<64-hex>'."""
    validated = validate_key_id(key_id.strip())
    raw = bytes.fromhex(validated[len("ed25519:") :])
    return Ed25519PublicKey.from_public_bytes(raw)


def parse_public_key(public_key: Ed25519PublicKey | str) -> Ed25519PublicKey:
    """Accept Ed25519PublicKey, 'ed25519:<64-hex>', or legacy base64 public key."""
    if isinstance(public_key, Ed25519PublicKey):
        return public_key
    if not isinstance(public_key, str):
        raise ValueError(f"Expected Ed25519PublicKey or str, got {type(public_key).__name__}")
    text = public_key.strip()
    if text.startswith("ed25519:"):
        return public_key_from_key_id(text)
    return public_key_from_b64(text)


class StepLedger:
    """Append-only, hash-chained, Ed25519-signed NDJSON step ledger (jcs-strict-v1)."""

    def __init__(
        self,
        path: Path | str,
        private_key: Ed25519PrivateKey,
        session_id: str = "session-0",
    ) -> None:
        self.path = Path(path)
        self.private_key = private_key
        self.session_id = session_id
        self.key_id = public_key_to_key_id(private_key.public_key())

    def _read_chain_tip(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS_PREV_HASH
        raw = self.path.read_bytes()
        if not raw.strip():
            return 0, GENESIS_PREV_HASH
        if raw.startswith(b"\xef\xbb\xbf") or b"\r" in raw:
            raise ValueError("Existing ledger violates jcs-strict-v1 (BOM or CR present)")
        lines = [ln for ln in raw.split(b"\n") if ln]
        last = parse_canonical_jcs_bytes(lines[-1])
        if not isinstance(last, dict) or "key_id" not in last or "byte_rule" not in last:
            raise ValueError("Cannot append jcs-strict-v1 entry to legacy raw-base64 ledger")
        return int(last["seq"]) + 1, str(last["entry_hash"])

    def append(
        self,
        step_type: str,
        payload: dict[str, Any],
        gate_decision: dict[str, Any] | None = None,
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        """Append a signed, hash-chained step entry encoded as canonical JCS bytes."""
        if step_type not in VALID_STEP_TYPES:
            raise ValueError(f"Unsupported step_type: {step_type!r}")
        if not isinstance(payload, dict):
            raise ValueError("payload must be a dict")

        seq, prev_hash = self._read_chain_tip()
        ts = timestamp or datetime.now(timezone.utc).isoformat()

        body: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "byte_rule": BYTE_RULE_ID,
            "session_id": self.session_id,
            "seq": seq,
            "ts": ts,
            "step_type": step_type,
            "key_id": self.key_id,
            "payload": payload,
            "gate": gate_decision,
            "prev_hash": prev_hash,
        }
        canonical_body = jcs_bytes(body)
        entry_hash = sha256_hex(canonical_body)
        sig_bytes = self.private_key.sign(canonical_body)
        sig = sig_bytes.hex()

        entry = dict(body)
        entry["entry_hash"] = entry_hash
        entry["sig"] = sig

        line_bytes = jcs_bytes(entry) + b"\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("ab") as handle:
            handle.write(line_bytes)

        return entry


def verify_log(
    path: Path | str,
    public_key: Ed25519PublicKey | str,
) -> tuple[bool, str]:
    """Fail-closed verification of a qorhub.harness.v0 NDJSON ledger.

    Supports both strict RFC 8785 JCS + ``ed25519:<64-hex>`` ledgers and
    legacy raw-base64 ``qorhub.harness.v0`` ledgers (without mixing modes).
    """
    log_path = Path(path)
    if not log_path.exists():
        return False, f"Ledger file not found: {log_path}"

    try:
        key = parse_public_key(public_key)
        expected_key_id = public_key_to_key_id(key)
    except Exception as exc:
        return False, f"Invalid public key: {exc}"

    try:
        raw_bytes = log_path.read_bytes()
    except Exception as exc:
        return False, f"Failed to read ledger: {exc}"

    if not raw_bytes or not raw_bytes.strip():
        return False, "Ledger is empty"

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return False, "UTF-8 BOM is forbidden"

    if raw_bytes.endswith(b"\n"):
        raw_lines = raw_bytes[:-1].split(b"\n")
    else:
        raw_lines = raw_bytes.split(b"\n")

    if any(not ln.strip() for ln in raw_lines):
        # Allow filtering blank lines only if inspecting legacy; inspect line 0 initially
        non_empty = [ln for ln in raw_lines if ln.strip()]
    else:
        non_empty = raw_lines

    if not non_empty:
        return False, "Ledger is empty"

    try:
        first_obj = json.loads(non_empty[0].decode("utf-8"))
    except Exception as exc:
        return False, f"Line 0: invalid JSON ({exc})"

    if not isinstance(first_obj, dict):
        return False, "Line 0: entry is not a JSON object"

    jcs_mode = ("key_id" in first_obj) or ("byte_rule" in first_obj)
    if jcs_mode:
        if b"\r" in raw_bytes:
            return False, "CR byte (0x0D) is forbidden in jcs-strict-v1 ledger"
        if any(not ln for ln in raw_lines):
            return False, "Blank lines are forbidden in jcs-strict-v1 ledger"
        return _verify_jcs_lines(raw_lines, key, expected_key_id)

    return _verify_legacy_lines(non_empty, key)


def _verify_jcs_lines(
    raw_lines: list[bytes],
    key: Ed25519PublicKey,
    expected_key_id: str,
) -> tuple[bool, str]:
    expected_prev_hash = GENESIS_PREV_HASH
    expected_session_id: str | None = None

    for expected_seq, line_bytes in enumerate(raw_lines):
        try:
            entry = parse_canonical_jcs_bytes(line_bytes)
        except ContractError as exc:
            return False, f"Line {expected_seq}: {exc}"

        if not isinstance(entry, dict):
            return False, f"Line {expected_seq}: entry is not a JSON object"

        missing = sorted(_JCS_ENTRY_KEYS - entry.keys())
        if missing:
            return False, f"Line {expected_seq}: missing required field {missing[0]!r}"
        extra = sorted(entry.keys() - _JCS_ENTRY_KEYS)
        if extra:
            return False, f"Line {expected_seq}: unexpected field {extra[0]!r}"

        if entry["schema"] != SCHEMA_VERSION:
            return False, f"Line {expected_seq}: unsupported schema {entry['schema']!r}"

        if entry["byte_rule"] != BYTE_RULE_ID:
            return False, f"Line {expected_seq}: unsupported byte_rule {entry['byte_rule']!r}"

        if isinstance(entry["seq"], bool) or entry["seq"] != expected_seq:
            return False, f"Line {expected_seq}: seq mismatch (got {entry['seq']!r})"

        if entry["step_type"] not in VALID_STEP_TYPES:
            return False, f"Line {expected_seq}: invalid step_type {entry['step_type']!r}"

        if not isinstance(entry["session_id"], str) or not entry["session_id"]:
            return False, f"Line {expected_seq}: invalid session_id"
        if expected_session_id is None:
            expected_session_id = entry["session_id"]
        elif entry["session_id"] != expected_session_id:
            return False, f"Line {expected_seq}: session_id mismatch"

        try:
            validate_key_id(entry["key_id"])
        except ContractError as exc:
            return False, f"Line {expected_seq}: invalid key_id ({exc.code})"

        if entry["key_id"] != expected_key_id:
            return (
                False,
                f"Line {expected_seq}: key_id mismatch (expected {expected_key_id}, got {entry['key_id']})",
            )

        if entry["prev_hash"] != expected_prev_hash:
            return False, f"Line {expected_seq}: prev_hash mismatch"

        body = {field_name: entry[field_name] for field_name in _JCS_BODY_FIELDS}
        try:
            canonical_body = jcs_bytes(body)
        except ContractError as exc:
            return False, f"Line {expected_seq}: {exc}"

        computed_hash = sha256_hex(canonical_body)
        if entry["entry_hash"] != computed_hash:
            return False, f"Line {expected_seq}: entry_hash mismatch"

        sig_str = entry["sig"]
        if not isinstance(sig_str, str) or not SIG_RE.fullmatch(sig_str):
            return False, f"Line {expected_seq}: invalid signature format (expected 128-hex)"

        try:
            key.verify(bytes.fromhex(sig_str), canonical_body)
        except (InvalidSignature, Exception) as exc:
            return False, f"Line {expected_seq}: invalid signature ({exc})"

        expected_prev_hash = computed_hash

    return True, f"OK: {len(raw_lines)} entries verified (jcs-strict-v1, {KEY_ID_FORMAT})"


def _verify_legacy_lines(
    raw_lines: list[bytes],
    key: Ed25519PublicKey,
) -> tuple[bool, str]:
    expected_prev_hash = GENESIS_PREV_HASH
    expected_session_id: str | None = None

    for expected_seq, line_bytes in enumerate(raw_lines):
        try:
            entry = json.loads(line_bytes.decode("utf-8"))
        except Exception as exc:
            return False, f"Line {expected_seq}: invalid JSON ({exc})"

        if not isinstance(entry, dict):
            return False, f"Line {expected_seq}: entry is not a JSON object"

        if "key_id" in entry or "byte_rule" in entry:
            return False, f"Line {expected_seq}: mixed legacy and jcs-strict-v1 entries forbidden"

        missing = sorted(_LEGACY_ENTRY_KEYS - entry.keys())
        if missing:
            return False, f"Line {expected_seq}: missing required field {missing[0]!r}"
        extra = sorted(entry.keys() - _LEGACY_ENTRY_KEYS)
        if extra:
            return False, f"Line {expected_seq}: unexpected field {extra[0]!r}"

        if entry["schema"] != SCHEMA_VERSION:
            return False, f"Line {expected_seq}: unsupported schema {entry['schema']!r}"

        if isinstance(entry["seq"], bool) or entry["seq"] != expected_seq:
            return False, f"Line {expected_seq}: seq mismatch (got {entry['seq']!r})"

        if entry["step_type"] not in VALID_STEP_TYPES:
            return False, f"Line {expected_seq}: invalid step_type {entry['step_type']!r}"

        if expected_session_id is None:
            expected_session_id = entry["session_id"]
        elif entry["session_id"] != expected_session_id:
            return False, f"Line {expected_seq}: session_id mismatch"

        if entry["prev_hash"] != expected_prev_hash:
            return False, f"Line {expected_seq}: prev_hash mismatch"

        body = {field_name: entry[field_name] for field_name in _LEGACY_BODY_FIELDS}
        canonical_body = _legacy_canonical_json(body).encode("utf-8")
        computed_hash = sha256_hex(canonical_body)
        if entry["entry_hash"] != computed_hash:
            return False, f"Line {expected_seq}: entry_hash mismatch"

        try:
            sig_bytes = base64.b64decode(entry["sig"], validate=True)
            if len(sig_bytes) != 64:
                raise ValueError("Ed25519 signature must be 64 bytes")
            key.verify(sig_bytes, canonical_body)
        except (InvalidSignature, Exception) as exc:
            return False, f"Line {expected_seq}: invalid signature ({exc})"

        expected_prev_hash = computed_hash

    return True, f"OK: {len(raw_lines)} entries verified (legacy raw-base64)"
