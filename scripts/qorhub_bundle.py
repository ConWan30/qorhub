#!/usr/bin/env python3
"""Offline stdlib-only packager CLI for qorhub.keys.v1 and qor.bundle.v1.

Pure Python standard library only. Zero network calls, zero telemetry,
fail-closed digest coupling, exclusive O_CREAT|O_EXCL lockfile, atomic os.replace.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time

MANIFEST_SCHEMA_V1 = "qorhub.keys.v1"
HASH_STAMP_SCHEMA_V1 = "qortime.aux.hash_stamp.v1"
BUNDLE_SCHEMA_V1 = "qor.bundle.v1"
RECEIPT_SCHEMA_V0 = "qor-receipt/v0"
SIDECAR_SCHEMA_V1 = "qortrio.sidecar.v1"
LOG_SCHEMA_V06 = "qorhub.log.v0.6"

MAX_JSON_DEPTH = 32
MAX_STRING_BYTES = 65_536
MAX_INT_DIGITS = 20
SAFE_INT_MAX = (1 << 53) - 1
DEFAULT_LOCK_TIMEOUT_SEC = 5.0

HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
HEX128_RE = re.compile(r"\A[0-9a-f]{128}\Z")
COMMIT40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
ROLE_RE = re.compile(r"\A[A-Za-z0-9_-]{1,64}\Z")
KEY_ID_RE = re.compile(r"\Aed25519:[0-9a-f]{64}\Z")

_WHITESPACE = frozenset({0x20, 0x09, 0x0A})
_HEX = frozenset(b"0123456789abcdefABCDEF")
_DIGITS = frozenset(b"0123456789")

FORBIDDEN_KEY_NAMES = frozenset(
    {
        "priv",
        "priv_key",
        "private",
        "private_key",
        "private_hex",
        "seed",
        "secret",
        "secret_key",
        "signing_key",
        "sk",
        "pem",
        "pkcs8",
        "passphrase",
        "mnemonic",
    }
)

REQUIRED_RECEIPT_TOP_KEYS = frozenset(
    {
        "schema",
        "match",
        "result",
        "players",
        "referee",
        "challenges",
        "checkpoints",
        "agreement",
        "signals",
        "trust_tier",
        "signatures",
    }
)
OPTIONAL_RECEIPT_TOP_KEYS = frozenset({"review"})
HASH_STAMP_TOP_KEYS = frozenset({"public_key", "schema", "sig", "stamp_id", "unsigned_payload"})


class BundleError(Exception):
    """Structured fail-closed error with machine-readable code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _jcs_escape_str(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif o == 0x08:
            out.append("\\b")
        elif o == 0x0C:
            out.append("\\f")
        elif o == 0x0A:
            out.append("\\n")
        elif o == 0x0D:
            out.append("\\r")
        elif o == 0x09:
            out.append("\\t")
        elif o < 0x20:
            out.append(f"\\u{o:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs_dumps(value: object) -> str:
    """Serialize float-free JSON using RFC 8785 (UTF-16-BE key order, no spaces)."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > SAFE_INT_MAX:
            raise BundleError("INT_OUT_OF_RANGE", "integer outside safe I-JSON range")
        return str(value)
    if isinstance(value, float):
        raise BundleError("FLOAT_FORBIDDEN", "floating point values are forbidden")
    if isinstance(value, str):
        return _jcs_escape_str(value)
    if isinstance(value, list):
        return "[" + ",".join(jcs_dumps(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(_jcs_escape_str(k) + ":" + jcs_dumps(value[k]) for k in keys) + "}"
    raise BundleError("SCHEMA_ERROR", f"unsupported JSON type: {type(value).__name__}")


def jcs_bytes(value: object) -> bytes:
    """Serialize value to canonical RFC 8785 UTF-8 bytes."""
    return jcs_dumps(value).encode("utf-8")


def sha256_hex(raw: bytes) -> str:
    """Return lowercase 64-char hex SHA-256 digest."""
    return hashlib.sha256(raw).hexdigest()


class _StrictParser:
    def __init__(self, raw: bytes):
        self.raw = raw
        self.n = len(raw)
        self.pos = 0

    def _skip_ws(self) -> None:
        while self.pos < self.n:
            b = self.raw[self.pos]
            if b == 0x0D:
                raise BundleError("CR_FORBIDDEN", "carriage return byte (0x0D) is forbidden")
            if b in _WHITESPACE:
                self.pos += 1
            else:
                break

    def parse(self) -> object:
        if self.raw.startswith(b"\xef\xbb\xbf"):
            raise BundleError("BOM_FORBIDDEN", "UTF-8 BOM is forbidden")
        if b"\r" in self.raw:
            raise BundleError("CR_FORBIDDEN", "carriage return byte (0x0D) is forbidden")
        try:
            self.raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BundleError("JSON_PARSE_ERROR", f"invalid UTF-8: {exc}") from exc

        self._skip_ws()
        if self.pos >= self.n:
            raise BundleError("JSON_PARSE_ERROR", "empty JSON input")
        val = self._parse_value(0)
        self._skip_ws()
        if self.pos != self.n:
            raise BundleError("JSON_PARSE_ERROR", "trailing bytes after JSON value")
        return val

    def _parse_value(self, depth: int) -> object:
        self._skip_ws()
        if self.pos >= self.n:
            raise BundleError("JSON_PARSE_ERROR", "unexpected end of JSON input")
        b = self.raw[self.pos]
        if b == 0x7B:
            return self._parse_object(depth + 1)
        if b == 0x5B:
            return self._parse_array(depth + 1)
        if b == 0x22:
            return self._parse_string()
        if b == 0x74:
            return self._parse_literal(b"true", True)
        if b == 0x66:
            return self._parse_literal(b"false", False)
        if b == 0x6E:
            return self._parse_literal(b"null", None)
        if b == 0x4E or b == 0x49:
            if (
                self.raw[self.pos : self.pos + 3] == b"NaN"
                or self.raw[self.pos : self.pos + 8] == b"Infinity"
            ):
                raise BundleError("NAN_OR_INFINITY_FORBIDDEN", "NaN/Infinity is forbidden")
            raise BundleError("JSON_PARSE_ERROR", "invalid literal")
        if b == 0x2B:
            raise BundleError("JSON_PARSE_ERROR", "leading '+' is forbidden")
        if b == 0x2D or b in _DIGITS:
            return self._parse_number()
        raise BundleError("JSON_PARSE_ERROR", f"unexpected byte 0x{b:02x}")

    def _parse_literal(self, expected: bytes, value: object) -> object:
        end = self.pos + len(expected)
        if self.raw[self.pos : end] != expected:
            raise BundleError("JSON_PARSE_ERROR", "invalid literal")
        self.pos = end
        return value

    def _parse_object(self, depth: int) -> dict[str, object]:
        if depth > MAX_JSON_DEPTH:
            raise BundleError("JSON_PARSE_ERROR", f"JSON nesting depth > {MAX_JSON_DEPTH}")
        self.pos += 1
        self._skip_ws()
        obj: dict[str, object] = {}
        if self.pos < self.n and self.raw[self.pos] == 0x7D:
            self.pos += 1
            return obj
        while True:
            self._skip_ws()
            if self.pos >= self.n or self.raw[self.pos] != 0x22:
                raise BundleError("JSON_PARSE_ERROR", "expected string key in object")
            key = self._parse_string()
            if key in obj:
                raise BundleError("DUPLICATE_KEY", f"duplicate JSON key {key!r}")
            self._skip_ws()
            if self.pos >= self.n or self.raw[self.pos] != 0x3A:
                raise BundleError("JSON_PARSE_ERROR", "expected ':' after key")
            self.pos += 1
            obj[key] = self._parse_value(depth)
            self._skip_ws()
            if self.pos >= self.n:
                raise BundleError("JSON_PARSE_ERROR", "unterminated JSON object")
            sep = self.raw[self.pos]
            if sep == 0x7D:
                self.pos += 1
                return obj
            if sep != 0x2C:
                raise BundleError("JSON_PARSE_ERROR", "expected ',' or '}' in object")
            self.pos += 1

    def _parse_array(self, depth: int) -> list[object]:
        if depth > MAX_JSON_DEPTH:
            raise BundleError("JSON_PARSE_ERROR", f"JSON nesting depth > {MAX_JSON_DEPTH}")
        self.pos += 1
        self._skip_ws()
        arr: list[object] = []
        if self.pos < self.n and self.raw[self.pos] == 0x5D:
            self.pos += 1
            return arr
        while True:
            arr.append(self._parse_value(depth))
            self._skip_ws()
            if self.pos >= self.n:
                raise BundleError("JSON_PARSE_ERROR", "unterminated JSON array")
            sep = self.raw[self.pos]
            if sep == 0x5D:
                self.pos += 1
                return arr
            if sep != 0x2C:
                raise BundleError("JSON_PARSE_ERROR", "expected ',' or ']' in array")
            self.pos += 1

    def _read_hex4(self) -> int:
        if self.pos + 4 > self.n:
            raise BundleError("JSON_PARSE_ERROR", "truncated \\uXXXX escape")
        seg = self.raw[self.pos : self.pos + 4]
        for b in seg:
            if b not in _HEX:
                raise BundleError("JSON_PARSE_ERROR", "invalid hex digit in \\uXXXX")
        self.pos += 4
        return int(seg.decode("ascii"), 16)

    def _parse_string(self) -> str:
        self.pos += 1
        chars: list[str] = []
        out_bytes = 0
        raw = self.raw
        n = self.n
        simple = {
            0x22: '"',
            0x5C: "\\",
            0x2F: "/",
            0x62: "\b",
            0x66: "\f",
            0x6E: "\n",
            0x72: "\r",
            0x74: "\t",
        }
        while self.pos < n:
            b = raw[self.pos]
            if b == 0x22:
                self.pos += 1
                return "".join(chars)
            if b < 0x20:
                raise BundleError("JSON_PARSE_ERROR", f"unescaped control byte 0x{b:02x}")
            if b == 0x5C:
                self.pos += 1
                if self.pos >= n:
                    raise BundleError("JSON_PARSE_ERROR", "unterminated escape")
                esc = raw[self.pos]
                self.pos += 1
                if esc in simple:
                    ch = simple[esc]
                    out_bytes += len(ch.encode("utf-8"))
                    if out_bytes > MAX_STRING_BYTES:
                        raise BundleError("JSON_PARSE_ERROR", "string exceeds maximum length")
                    chars.append(ch)
                elif esc == 0x75:
                    cp = self._read_hex4()
                    if 0xD800 <= cp <= 0xDBFF:
                        if (
                            self.pos + 2 > n
                            or raw[self.pos] != 0x5C
                            or raw[self.pos + 1] != 0x75
                        ):
                            raise BundleError("JSON_PARSE_ERROR", "lone high surrogate")
                        self.pos += 2
                        low = self._read_hex4()
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise BundleError("JSON_PARSE_ERROR", "invalid low surrogate")
                        scalar = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00))
                        ch = chr(scalar)
                    elif 0xDC00 <= cp <= 0xDFFF:
                        raise BundleError("JSON_PARSE_ERROR", "lone low surrogate")
                    else:
                        ch = chr(cp)
                    out_bytes += len(ch.encode("utf-8"))
                    if out_bytes > MAX_STRING_BYTES:
                        raise BundleError("JSON_PARSE_ERROR", "string exceeds maximum length")
                    chars.append(ch)
                else:
                    raise BundleError("JSON_PARSE_ERROR", f"invalid escape 0x{esc:02x}")
            elif b < 0x80:
                self.pos += 1
                out_bytes += 1
                if out_bytes > MAX_STRING_BYTES:
                    raise BundleError("JSON_PARSE_ERROR", "string exceeds maximum length")
                chars.append(chr(b))
            else:
                width = 2 if (b & 0xE0) == 0xC0 else 3 if (b & 0xF0) == 0xE0 else 4
                seg = raw[self.pos : self.pos + width]
                self.pos += width
                out_bytes += width
                if out_bytes > MAX_STRING_BYTES:
                    raise BundleError("JSON_PARSE_ERROR", "string exceeds maximum length")
                chars.append(seg.decode("utf-8"))
        raise BundleError("JSON_PARSE_ERROR", "unterminated JSON string")

    def _parse_number(self) -> int:
        start = self.pos
        raw = self.raw
        n = self.n
        neg = False
        if raw[self.pos] == 0x2D:
            neg = True
            self.pos += 1
            if raw[self.pos : self.pos + 8] == b"Infinity":
                raise BundleError("NAN_OR_INFINITY_FORBIDDEN", "-Infinity is forbidden")
            if self.pos >= n or raw[self.pos] not in _DIGITS:
                raise BundleError("JSON_PARSE_ERROR", "expected digit after '-'")
        digit_start = self.pos
        while self.pos < n and raw[self.pos] in _DIGITS:
            self.pos += 1
            if self.pos - digit_start > MAX_INT_DIGITS:
                raise BundleError("INT_OUT_OF_RANGE", "integer exceeds maximum digit count")
        if self.pos < n and raw[self.pos] in (0x2E, 0x65, 0x45):
            raise BundleError("FLOAT_FORBIDDEN", "floating point values are forbidden")
        digits = raw[digit_start : self.pos]
        if len(digits) > 1 and digits[0] == 0x30:
            raise BundleError("JSON_PARSE_ERROR", "leading zero in integer")
        if neg and digits == b"0":
            raise BundleError("NEGATIVE_ZERO_FORBIDDEN", "-0 is forbidden")
        val = int(raw[start : self.pos].decode("ascii"))
        if abs(val) > SAFE_INT_MAX:
            raise BundleError("INT_OUT_OF_RANGE", "integer outside I-JSON safe range")
        return val


def parse_strict_json_bytes(raw: bytes) -> object:
    """Parse strict float-free JSON bytes."""
    return _StrictParser(raw).parse()


def scan_private_keys(value: object) -> None:
    """Recursively reject forbidden private-key fields and PEM private-key strings."""
    if isinstance(value, dict):
        for k, v in value.items():
            if k.lower() in FORBIDDEN_KEY_NAMES:
                raise BundleError(
                    "PRIVATE_KEY_FORBIDDEN",
                    f"Forbidden private-key field {k!r} is not allowed in public bundles or manifests.",
                )
            scan_private_keys(v)
    elif isinstance(value, list):
        for item in value:
            scan_private_keys(item)
    elif isinstance(value, str):
        if "PRIVATE KEY" in value.upper():
            raise BundleError(
                "PRIVATE_KEY_FORBIDDEN",
                "Private key material ('PRIVATE KEY') is forbidden in public bundles or manifests.",
            )


def _scan_text_for_private_key_material(val: str, flag_name: str) -> None:
    if "PRIVATE KEY" in val.upper():
        raise BundleError(
            "PRIVATE_KEY_FORBIDDEN",
            f"Private key material is forbidden in {flag_name}.",
        )


def _has_ascii_control(s: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s)


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_hex64_pubkey(raw_val: object, field_name: str) -> str:
    if not isinstance(raw_val, str):
        raise BundleError("PINNED_PUBKEY_INVALID", f"{field_name} must be a 64-hex string.")
    _scan_text_for_private_key_material(raw_val, field_name)
    if not HEX64_RE.fullmatch(raw_val):
        raise BundleError("PINNED_PUBKEY_INVALID", f"{field_name} must be 64 lowercase hex chars.")
    return raw_val


def _resolve_lock_timeout_sec() -> float:
    raw = os.environ.get("QORHUB_LOCK_TIMEOUT_SEC", "").strip()
    if not raw:
        return DEFAULT_LOCK_TIMEOUT_SEC
    try:
        val = float(raw)
    except ValueError as exc:
        raise BundleError(
            "INVALID_LOCK_TIMEOUT",
            "QORHUB_LOCK_TIMEOUT_SEC must be a positive number.",
        ) from exc
    if not (val > 0.0) or val != val or val == float("inf"):
        raise BundleError(
            "INVALID_LOCK_TIMEOUT",
            "QORHUB_LOCK_TIMEOUT_SEC must be a finite positive number.",
        )
    return val


@contextmanager
def _acquire_lock(target_path: Path, timeout_sec: float):
    """Acquire an exclusive sibling lock file via O_CREAT|O_EXCL."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = target_path.with_name(f".{target_path.name}.lock")
    deadline = time.monotonic() + timeout_sec
    while True:
        try:
            fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, f"{os.getpid()}\n".encode("ascii"))
            finally:
                os.close(fd)
            break
        except FileExistsError:
            if time.monotonic() >= deadline:
                raise BundleError(
                    "LOG_LOCK_TIMEOUT",
                    f"Timed out waiting for lock on {target_path}.",
                ) from None
            time.sleep(0.01)
    try:
        yield
    finally:
        if os.path.lexists(lock_path):
            os.unlink(lock_path)


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    """Write LF-only canonical bytes with explicit 0644 permissions and atomic os.replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.tmp.", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
        mode = stat.S_IMODE(tmp_path.stat().st_mode)
        if mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise BundleError("OUT_PERMISSIONS_INVALID", "Refusing to publish world/group-writable output.")
        os.replace(tmp_path, target)
    finally:
        if os.path.lexists(tmp_path):
            os.unlink(tmp_path)


def _validate_out_path(out_path: Path, inputs: list[tuple[str, Path]]) -> None:
    if os.path.islink(out_path):
        raise BundleError("OUT_NOT_FILE", f"Output path must not be a symlink: {out_path}")
    if out_path.exists() and not out_path.is_file():
        raise BundleError("OUT_NOT_FILE", f"Output path exists and is not a regular file: {out_path}")
    out_resolved = out_path.resolve()
    out_exists = os.path.lexists(out_path)
    for label, inp_path in inputs:
        if out_resolved == inp_path.resolve():
            raise BundleError("OUT_ALIASES_INPUT", f"--out must not point to --{label}: {out_path}")
        if out_exists and os.path.lexists(inp_path):
            try:
                if os.path.samefile(out_path, inp_path):
                    raise BundleError(
                        "OUT_ALIASES_INPUT",
                        f"--out refers to the same file as --{label}: {out_path}",
                    )
            except OSError:
                pass


def _read_strict_json_object(path: Path, missing_code: str, schema_code: str, label: str) -> dict[str, object]:
    if not path.is_file():
        raise BundleError(missing_code, f"{label} file not found: {path}")
    obj = parse_strict_json_bytes(path.read_bytes())
    scan_private_keys(obj)
    if not isinstance(obj, dict):
        raise BundleError(schema_code, f"{label} must be a JSON object.")
    return obj


def _validate_hash_stamp_and_coupling(stamp_path: Path, expected_digest: str) -> dict[str, object]:
    stamp = _read_strict_json_object(
        stamp_path,
        "HASH_STAMP_MISSING",
        "HASH_STAMP_SCHEMA_INVALID",
        "Hash stamp",
    )
    if set(stamp.keys()) != HASH_STAMP_TOP_KEYS:
        raise BundleError(
            "HASH_STAMP_SCHEMA_INVALID",
            "Hash stamp must have exact top-level keys {public_key, schema, sig, stamp_id, unsigned_payload}.",
        )
    if stamp.get("schema") != HASH_STAMP_SCHEMA_V1:
        raise BundleError("HASH_STAMP_SCHEMA_INVALID", f"Hash stamp schema must be {HASH_STAMP_SCHEMA_V1!r}.")
    if not isinstance(stamp.get("public_key"), str) or not HEX64_RE.fullmatch(stamp["public_key"]):
        raise BundleError("HASH_STAMP_SCHEMA_INVALID", "Hash stamp public_key must be 64 lowercase hex chars.")
    if not isinstance(stamp.get("stamp_id"), str) or not HEX64_RE.fullmatch(stamp["stamp_id"]):
        raise BundleError("HASH_STAMP_SCHEMA_INVALID", "Hash stamp stamp_id must be 64 lowercase hex chars.")
    if not isinstance(stamp.get("sig"), str) or not HEX128_RE.fullmatch(stamp["sig"]):
        raise BundleError("HASH_STAMP_SCHEMA_INVALID", "Hash stamp sig must be 128 lowercase hex chars.")
    payload = stamp.get("unsigned_payload")
    if not isinstance(payload, dict):
        raise BundleError("HASH_STAMP_SCHEMA_INVALID", "Hash stamp unsigned_payload must be an object.")
    digests = payload.get("digests")
    if not isinstance(digests, dict):
        raise BundleError("HASH_STAMP_SCHEMA_INVALID", "Hash stamp unsigned_payload.digests must be an object.")
    stamp_receipt = digests.get("receipt_sha256")
    if not isinstance(stamp_receipt, str) or stamp_receipt != expected_digest:
        raise BundleError(
            "STAMP_DIGEST_MISMATCH",
            "Hash stamp unsigned_payload.digests.receipt_sha256 does not match coupled artifact digest.",
        )
    return stamp


def _validate_receipt_envelope(receipt: dict[str, object]) -> str:
    if receipt.get("schema") != RECEIPT_SCHEMA_V0:
        raise BundleError("RECEIPT_SCHEMA_INVALID", f"Receipt schema must be {RECEIPT_SCHEMA_V0!r}.")
    keys = set(receipt.keys())
    if not REQUIRED_RECEIPT_TOP_KEYS.issubset(keys) or not keys.issubset(
        REQUIRED_RECEIPT_TOP_KEYS | OPTIONAL_RECEIPT_TOP_KEYS
    ):
        raise BundleError("RECEIPT_SCHEMA_INVALID", "Receipt envelope keys do not match qor-receipt/v0.")
    return sha256_hex(jcs_bytes(receipt))


def _validate_sidecar_coupling(sidecar: dict[str, object], expected_receipt_sha256: str) -> None:
    if sidecar.get("schema") != SIDECAR_SCHEMA_V1:
        raise BundleError("SIDECAR_SCHEMA_INVALID", f"Sidecar schema must be {SIDECAR_SCHEMA_V1!r}.")
    parent_sha = sidecar.get("parent_receipt_jcs_sha256")
    if not isinstance(parent_sha, str) or not HEX64_RE.fullmatch(parent_sha):
        raise BundleError("SIDECAR_SCHEMA_INVALID", "Sidecar parent_receipt_jcs_sha256 must be 64 lowercase hex.")
    if parent_sha != expected_receipt_sha256:
        raise BundleError(
            "PARENT_HASH_MISMATCH",
            "Sidecar parent_receipt_jcs_sha256 does not match receipt JCS SHA-256.",
        )


def _parse_agent_log_jsonl(log_path: Path) -> list[dict[str, object]]:
    if not log_path.is_file():
        raise BundleError("LOG_MISSING", f"Log file not found: {log_path}")
    raw = log_path.read_bytes()
    if not raw:
        raise BundleError("NO_TRUST_ROOT", "Agent log file is empty.")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise BundleError("BOM_FORBIDDEN", "UTF-8 BOM is forbidden in agent log.")
    if b"\r" in raw:
        raise BundleError("CR_IN_LOG", "Carriage return (0x0D) is forbidden in agent log.")
    if not raw.endswith(b"\n"):
        raise BundleError("TRUNCATED_LOG", "Agent log must end with LF (0x0A).")

    lines = raw[:-1].split(b"\n")
    if not lines or any(len(line) == 0 for line in lines):
        raise BundleError("TRUNCATED_LOG", "Agent log contains an empty line.")

    entries: list[dict[str, object]] = []
    for idx, line_bytes in enumerate(lines):
        entry = parse_strict_json_bytes(line_bytes)
        scan_private_keys(entry)
        if not isinstance(entry, dict):
            raise BundleError("SCHEMA_ERROR", f"Agent log line {idx} must be a JSON object.")
        if entry.get("schema_version") != LOG_SCHEMA_V06:
            raise BundleError("SCHEMA_ERROR", f"Agent log line {idx} schema_version must be {LOG_SCHEMA_V06!r}.")
        if not _is_strict_int(entry.get("seq")) or entry.get("seq") != idx:
            raise BundleError("SEQ_GAP", f"Agent log line {idx} seq mismatch.")
        entries.append(entry)
    return entries


def _extract_entry_commit(entry: dict[str, object]) -> str | None:
    body = entry.get("body")
    if not isinstance(body, dict):
        return None
    found: list[str] = []
    for candidate in (
        body.get("commit"),
        body.get("commit_head"),
        body.get("fields", {}).get("commit_head") if isinstance(body.get("fields"), dict) else None,
    ):
        if candidate is not None:
            if not isinstance(candidate, str) or not candidate:
                raise BundleError("COMMIT_SHA_MISMATCH", "Log commit reference must be a non-empty string.")
            found.append(candidate)
    if len(set(found)) > 1:
        raise BundleError("COMMIT_SHA_MISMATCH", "Conflicting commit references within the same log entry.")
    return found[0] if found else None


def _validate_player_handle(handle: object) -> str:
    if not isinstance(handle, str) or not handle.strip() or len(handle) > 64 or _has_ascii_control(handle):
        raise BundleError("MANIFEST_SCHEMA_INVALID", f"Invalid player handle: {handle!r}")
    return handle


def cmd_manifest(
    *,
    label: str | None,
    referee: str | None,
    player_specs: list[str],
    sidecar_pubkey: str | None,
    stamp_pubkey: str | None,
    role_specs: list[str],
    in_path_str: str | None,
    out_path_str: str,
) -> int:
    """Build a canonical qorhub.keys.v1 manifest atomically."""
    out_path = Path(out_path_str)
    inputs: list[tuple[str, Path]] = []

    if in_path_str is not None:
        if (
            label is not None
            or referee is not None
            or player_specs
            or sidecar_pubkey is not None
            or stamp_pubkey is not None
            or role_specs
        ):
            raise BundleError(
                "MANIFEST_SCHEMA_INVALID",
                "--in cannot be combined with CLI manifest flags (--label, --referee, --player, --sidecar-pubkey, --stamp-pubkey, --role).",
            )
        in_path = Path(in_path_str)
        inputs.append(("in", in_path))
        _validate_out_path(out_path, inputs)
        manifest_obj = _read_strict_json_object(in_path, "MANIFEST_MISSING", "MANIFEST_SCHEMA_INVALID", "Manifest")
        allowed = {"schema", "label", "referee", "players", "sidecar_pubkey", "stamp_pubkey", "roles"}
        if not set(manifest_obj.keys()).issubset(allowed) or manifest_obj.get("schema") != MANIFEST_SCHEMA_V1:
            raise BundleError("MANIFEST_SCHEMA_INVALID", "Input manifest schema/keys invalid.")
        label_val = manifest_obj.get("label")
        if not isinstance(label_val, str) or not label_val.strip() or _has_ascii_control(label_val):
            raise BundleError("MANIFEST_SCHEMA_INVALID", "Manifest label must be non-empty without control chars.")
        clean_label = label_val.strip()
        if len(clean_label.encode("utf-8")) > 128:
            raise BundleError("MANIFEST_SCHEMA_INVALID", "Manifest label exceeds 128 UTF-8 bytes.")

        referee_val = manifest_obj.get("referee")
        if referee_val is not None:
            referee_val = _validate_hex64_pubkey(referee_val, "referee")
        sidecar_val = manifest_obj.get("sidecar_pubkey")
        if sidecar_val is not None:
            sidecar_val = _validate_hex64_pubkey(sidecar_val, "sidecar_pubkey")
        stamp_val = manifest_obj.get("stamp_pubkey")
        if stamp_val is not None:
            stamp_val = _validate_hex64_pubkey(stamp_val, "stamp_pubkey")

        players_raw = manifest_obj.get("players", [])
        if not isinstance(players_raw, list):
            raise BundleError("MANIFEST_SCHEMA_INVALID", "players must be an array.")
        players: list[dict[str, str]] = []
        seen_handles: set[str] = set()
        for row in players_raw:
            if not isinstance(row, dict) or set(row.keys()) != {"handle", "pubkey"}:
                raise BundleError("MANIFEST_SCHEMA_INVALID", "Each player entry must be {handle, pubkey}.")
            handle = _validate_player_handle(row["handle"])
            if handle in seen_handles:
                raise BundleError("MANIFEST_SCHEMA_INVALID", f"Duplicate player handle: {handle!r}")
            seen_handles.add(handle)
            players.append({"handle": handle, "pubkey": _validate_hex64_pubkey(row["pubkey"], f"player:{handle}")})

        roles_raw = manifest_obj.get("roles", [])
        if not isinstance(roles_raw, list):
            raise BundleError("MANIFEST_SCHEMA_INVALID", "roles must be an array.")
        roles: list[dict[str, str]] = []
        seen_roles: set[tuple[str, str]] = set()
        for row in roles_raw:
            if not isinstance(row, dict) or set(row.keys()) != {"role", "key_id"}:
                raise BundleError("MANIFEST_SCHEMA_INVALID", "Each role entry must be {role, key_id}.")
            r_name, r_kid = row["role"], row["key_id"]
            if not isinstance(r_name, str) or not ROLE_RE.fullmatch(r_name):
                raise BundleError("MANIFEST_SCHEMA_INVALID", f"Invalid role name: {r_name!r}")
            if not isinstance(r_kid, str):
                raise BundleError("BAD_KEY_ID", "role key_id must be a string.")
            _scan_text_for_private_key_material(r_kid, "roles[].key_id")
            if not KEY_ID_RE.fullmatch(r_kid):
                raise BundleError("BAD_KEY_ID", f"Invalid role key_id: {r_kid!r}")
            if (r_name, r_kid) in seen_roles:
                raise BundleError("MANIFEST_SCHEMA_INVALID", f"Duplicate role mapping: {r_name}={r_kid}")
            seen_roles.add((r_name, r_kid))
            roles.append({"role": r_name, "key_id": r_kid})
    else:
        _validate_out_path(out_path, inputs)
        if not isinstance(label, str):
            raise BundleError("MANIFEST_SCHEMA_INVALID", "--label must be a string.")
        _scan_text_for_private_key_material(label, "--label")
        if _has_ascii_control(label) or not label.strip():
            raise BundleError("MANIFEST_SCHEMA_INVALID", "--label must be non-empty without control chars.")
        clean_label = label.strip()
        if len(clean_label.encode("utf-8")) > 128:
            raise BundleError("MANIFEST_SCHEMA_INVALID", "--label exceeds 128 UTF-8 bytes.")

        referee_val = _validate_hex64_pubkey(referee, "--referee") if referee is not None else None
        sidecar_val = _validate_hex64_pubkey(sidecar_pubkey, "--sidecar-pubkey") if sidecar_pubkey is not None else None
        stamp_val = _validate_hex64_pubkey(stamp_pubkey, "--stamp-pubkey") if stamp_pubkey is not None else None

        players = []
        seen_handles = set()
        for spec in player_specs:
            _scan_text_for_private_key_material(spec, "--player")
            if "=" not in spec:
                raise BundleError("MANIFEST_SCHEMA_INVALID", "--player must be handle=pubkey.")
            raw_handle, pubkey = spec.split("=", 1)
            if raw_handle.lower() in FORBIDDEN_KEY_NAMES:
                raise BundleError("PRIVATE_KEY_FORBIDDEN", f"Forbidden private-key name in --player: {raw_handle!r}")
            handle = _validate_player_handle(raw_handle)
            if handle in seen_handles:
                raise BundleError("MANIFEST_SCHEMA_INVALID", f"Duplicate player handle: {handle!r}")
            seen_handles.add(handle)
            players.append({"handle": handle, "pubkey": _validate_hex64_pubkey(pubkey, f"--player {handle}")})

        roles = []
        seen_roles = set()
        for spec in role_specs:
            _scan_text_for_private_key_material(spec, "--role")
            if "=" not in spec:
                raise BundleError("MANIFEST_SCHEMA_INVALID", "--role must be ROLE=ed25519:pubkey.")
            r_name, r_kid = spec.split("=", 1)
            if r_name.lower() in FORBIDDEN_KEY_NAMES:
                raise BundleError("PRIVATE_KEY_FORBIDDEN", f"Forbidden private-key name in --role: {r_name!r}")
            if not ROLE_RE.fullmatch(r_name):
                raise BundleError("MANIFEST_SCHEMA_INVALID", f"Invalid role name: {r_name!r}")
            if not KEY_ID_RE.fullmatch(r_kid):
                raise BundleError("BAD_KEY_ID", f"Invalid role key_id: {r_kid!r}")
            if (r_name, r_kid) in seen_roles:
                raise BundleError("MANIFEST_SCHEMA_INVALID", f"Duplicate role mapping: {r_name}={r_kid}")
            seen_roles.add((r_name, r_kid))
            roles.append({"role": r_name, "key_id": r_kid})

    if referee_val is None and not players and sidecar_val is None and stamp_val is None and not roles:
        raise BundleError("NO_TRUST_ROOT", "Manifest must specify at least one caller-pinned key or role.")

    manifest: dict[str, object] = {
        "schema": MANIFEST_SCHEMA_V1,
        "label": clean_label,
    }
    if referee_val is not None:
        manifest["referee"] = referee_val
    if players:
        manifest["players"] = players
    if sidecar_val is not None:
        manifest["sidecar_pubkey"] = sidecar_val
    if stamp_val is not None:
        manifest["stamp_pubkey"] = stamp_val
    if roles:
        manifest["roles"] = roles

    scan_private_keys(manifest)
    canon = jcs_bytes(manifest)
    manifest_jcs_sha256 = sha256_hex(canon)
    timeout_sec = _resolve_lock_timeout_sec()
    with _acquire_lock(out_path, timeout_sec):
        _atomic_write_bytes(out_path, canon + b"\n")

    print(
        json.dumps(
            {
                "ok": True,
                "out_path": str(out_path),
                "schema": MANIFEST_SCHEMA_V1,
                "manifest_jcs_sha256": manifest_jcs_sha256,
            },
            separators=(",", ":"),
        )
    )
    return 0


def cmd_pack(
    *,
    kind: str,
    receipt_path_str: str | None,
    sidecar_path_str: str | None,
    log_path_str: str | None,
    commit_sha: str | None,
    hash_stamp_path_str: str | None,
    bundle_id: str | None,
    created_ms: int | None,
    out_path_str: str,
) -> int:
    """Package and preflight-couple a qor.bundle.v1 proof bundle atomically."""
    out_path = Path(out_path_str)
    inputs: list[tuple[str, Path]] = []
    for label, p_str in (
        ("receipt", receipt_path_str),
        ("sidecar", sidecar_path_str),
        ("log", log_path_str),
        ("hash-stamp", hash_stamp_path_str),
    ):
        if p_str is not None:
            inputs.append((label, Path(p_str)))
    _validate_out_path(out_path, inputs)

    bundle: dict[str, object] = {
        "schema": BUNDLE_SCHEMA_V1,
        "kind": kind,
    }
    if bundle_id is not None:
        _scan_text_for_private_key_material(bundle_id, "--bundle-id")
        clean_bid = bundle_id.strip()
        if not clean_bid or _has_ascii_control(bundle_id) or len(clean_bid) > 128:
            raise BundleError("BUNDLE_SCHEMA_INVALID", "--bundle-id must be 1..=128 chars without control chars.")
        bundle["bundle_id"] = clean_bid
    if created_ms is not None:
        if not _is_strict_int(created_ms) or not (0 <= created_ms <= SAFE_INT_MAX):
            raise BundleError("BUNDLE_SCHEMA_INVALID", "--created-ms must be an integer in 0..=9007199254740991.")
        bundle["created_ms"] = created_ms

    if kind == "match":
        if log_path_str is not None or commit_sha is not None:
            raise BundleError("BUNDLE_SCHEMA_INVALID", "--log and --commit-sha are forbidden for --kind match.")
        if receipt_path_str is None:
            raise BundleError("BUNDLE_SCHEMA_INVALID", "--receipt is required for --kind match.")

        receipt = _read_strict_json_object(
            Path(receipt_path_str),
            "RECEIPT_MISSING",
            "RECEIPT_SCHEMA_INVALID",
            "Receipt",
        )
        receipt_sha256 = _validate_receipt_envelope(receipt)
        bundle["receipt"] = receipt

        if sidecar_path_str is not None:
            sidecar = _read_strict_json_object(
                Path(sidecar_path_str),
                "SIDECAR_MISSING",
                "SIDECAR_SCHEMA_INVALID",
                "Sidecar",
            )
            _validate_sidecar_coupling(sidecar, receipt_sha256)
            bundle["sidecar"] = sidecar

        if hash_stamp_path_str is not None:
            bundle["hash_stamp"] = _validate_hash_stamp_and_coupling(
                Path(hash_stamp_path_str),
                receipt_sha256,
            )
        coupled_digest = receipt_sha256

    elif kind == "agent_log":
        if receipt_path_str is not None or sidecar_path_str is not None:
            raise BundleError("BUNDLE_SCHEMA_INVALID", "--receipt and --sidecar are forbidden for --kind agent_log.")
        if log_path_str is None:
            raise BundleError("BUNDLE_SCHEMA_INVALID", "--log is required for --kind agent_log.")

        log_entries = _parse_agent_log_jsonl(Path(log_path_str))
        bundle["log_entries"] = log_entries
        log_head_sha256 = sha256_hex(jcs_bytes(log_entries[-1]))

        if commit_sha is not None:
            _scan_text_for_private_key_material(commit_sha, "--commit-sha")
            if not COMMIT40_RE.fullmatch(commit_sha):
                raise BundleError("COMMIT_SHA_MISMATCH", "--commit-sha must be 40 lowercase hex chars.")
            last_commit: str | None = None
            for entry in log_entries:
                found = _extract_entry_commit(entry)
                if found is not None:
                    last_commit = found
            if last_commit != commit_sha:
                raise BundleError(
                    "COMMIT_SHA_MISMATCH",
                    f"Final commit in log ({last_commit!r}) does not match --commit-sha ({commit_sha!r}).",
                )
            bundle["commit_sha"] = commit_sha

        if hash_stamp_path_str is not None:
            bundle["hash_stamp"] = _validate_hash_stamp_and_coupling(
                Path(hash_stamp_path_str),
                log_head_sha256,
            )
        coupled_digest = log_head_sha256

    else:
        raise BundleError("BUNDLE_SCHEMA_INVALID", f"Unsupported bundle kind: {kind!r}")

    scan_private_keys(bundle)
    canon = jcs_bytes(bundle)
    bundle_jcs_sha256 = sha256_hex(canon)
    timeout_sec = _resolve_lock_timeout_sec()
    with _acquire_lock(out_path, timeout_sec):
        _atomic_write_bytes(out_path, canon + b"\n")

    print(
        json.dumps(
            {
                "ok": True,
                "out_path": str(out_path),
                "schema": BUNDLE_SCHEMA_V1,
                "kind": kind,
                "bundle_jcs_sha256": bundle_jcs_sha256,
                "coupled_digest": coupled_digest,
            },
            separators=(",", ":"),
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qorhub_bundle.py",
        description="Offline stdlib packager for qorhub.keys.v1 manifests and qor.bundle.v1 proof bundles.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_m = sub.add_parser("manifest", help="Create a caller-pinned qorhub.keys.v1 manifest.")
    p_m.add_argument("--label", default=None, help="Human label for this key manifest (1..=128 bytes).")
    p_m.add_argument("--referee", default=None, help="64-hex Ed25519 referee pubkey.")
    p_m.add_argument("--player", action="append", default=[], help="Repeatable handle=64-hex player pubkey.")
    p_m.add_argument("--sidecar-pubkey", default=None, help="64-hex Ed25519 sidecar pubkey.")
    p_m.add_argument("--stamp-pubkey", default=None, help="64-hex Ed25519 hash-stamp pubkey.")
    p_m.add_argument("--role", action="append", default=[], help="Repeatable ROLE=ed25519:64-hex mapping.")
    p_m.add_argument("--in", dest="in_path", default=None, help="Optional input manifest JSON to validate/canonicalize.")
    p_m.add_argument("--out", required=True, help="Output manifest JSON path.")
    p_m.add_argument("--json", action="store_true", help="Emit compact JSON (default).")

    p_p = sub.add_parser("pack", help="Pack and preflight-couple a qor.bundle.v1 bundle.")
    p_p.add_argument("--kind", required=True, choices=("match", "agent_log"), help="Bundle kind.")
    p_p.add_argument("--receipt", default=None, help="Path to qor-receipt/v0 JSON (match).")
    p_p.add_argument("--sidecar", default=None, help="Optional path to qortrio.sidecar.v1 JSON (match).")
    p_p.add_argument("--log", default=None, help="Path to raw LF qorhub.log.v0.6 .jsonl (agent_log).")
    p_p.add_argument("--commit-sha", default=None, help="Optional 40-hex commit SHA (agent_log).")
    p_p.add_argument("--hash-stamp", default=None, help="Optional path to qortime.aux.hash_stamp.v1 JSON.")
    p_p.add_argument("--bundle-id", default=None, help="Optional bundle identifier (1..=128 chars).")
    p_p.add_argument("--created-ms", type=int, default=None, help="Optional creation timestamp in ms.")
    p_p.add_argument("--out", required=True, help="Output bundle JSON path.")
    p_p.add_argument("--json", action="store_true", help="Emit compact JSON (default).")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "manifest":
            return cmd_manifest(
                label=args.label,
                referee=args.referee,
                player_specs=args.player,
                sidecar_pubkey=args.sidecar_pubkey,
                stamp_pubkey=args.stamp_pubkey,
                role_specs=args.role,
                in_path_str=args.in_path,
                out_path_str=args.out,
            )
        if args.command == "pack":
            return cmd_pack(
                kind=args.kind,
                receipt_path_str=args.receipt,
                sidecar_path_str=args.sidecar,
                log_path_str=args.log,
                commit_sha=args.commit_sha,
                hash_stamp_path_str=args.hash_stamp,
                bundle_id=args.bundle_id,
                created_ms=args.created_ms,
                out_path_str=args.out,
            )
        raise BundleError("INVALID_COMMAND", f"Unknown command: {args.command}")
    except BundleError as exc:
        print(
            json.dumps(
                {"ok": False, "code": exc.code, "detail": exc.message},
                separators=(",", ":"),
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
