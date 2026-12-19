"""Canonical bytes, strict parsing and small validators shared by the reel package.

Canonical hashing reuses ``qorhub_replay.strict_json.jcs_bytes`` and
``sha256_hex``; parsing reuses ``parse_strict_json_bytes`` (rejects duplicate
keys, floats, CR, -0, oversize integers).
"""

from __future__ import annotations

import re

from . import _deps  # noqa: F401
from qorhub_replay.strict_json import (  # noqa: F401  (re-exported on purpose)
    StrictJsonError,
    jcs_bytes,
    parse_strict_json_bytes,
    sha256_hex,
)

HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
HEX40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
HEX16_RE = re.compile(r"\A[0-9a-f]{16}\Z")
HEX128_RE = re.compile(r"\A[0-9a-f]{128}\Z")
KEY_ID_RE = re.compile(r"\Aed25519:[0-9a-f]{64}\Z")
ZERO64 = "0" * 64


class SchemaError(ValueError):
    """A document failed a strict schema rule. ``code`` is a stable string."""

    def __init__(self, code: str, path: str, message: str):
        super().__init__(f"{code} at {path or '/'}: {message}")
        self.code = code
        self.path = path
        self.message = message


def strict_load(raw: bytes, code: str = "SCHEMA"):
    """Strict-parse bytes; map parser errors to SchemaError(code)."""
    if not isinstance(raw, (bytes, bytearray)):
        raise SchemaError(code, "", "input must be bytes")
    try:
        return parse_strict_json_bytes(bytes(raw))
    except StrictJsonError as exc:
        raise SchemaError(code, exc.field_path, f"{exc.code}: {exc.message}") from None
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise SchemaError(code, "", f"unparseable: {type(exc).__name__}") from None


def is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def require_exact_keys(obj, required: set, optional: set, path: str, code: str) -> None:
    if not isinstance(obj, dict):
        raise SchemaError(code, path, "expected an object")
    keys = set(obj)
    unknown = keys - required - optional
    if unknown:
        raise SchemaError(code, path, f"unknown field(s): {sorted(unknown)}")
    missing = required - keys
    if missing:
        raise SchemaError(code, path, f"missing field(s): {sorted(missing)}")


# Obvious secret shapes. Best-effort: this catches common token, key and
# password shapes; it cannot catch every secret. Public key ids
# (``ed25519:<hex>``), sha256 hex and signature hex do not match these.
SECRET_PATTERNS = (
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github" r"_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"glpat-[A-Za-z0-9_-]{16,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\s*[=:]\s*\S+"),
)


def find_secret_shape(text: str) -> str | None:
    """Return the name of the first secret-shaped pattern found, else None."""
    for pat in SECRET_PATTERNS:
        if pat.search(text):
            return pat.pattern
    return None


def walk_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from walk_strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from walk_strings(v)
