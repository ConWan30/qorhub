#!/usr/bin/env python3
"""Offline Stage 02 log issuer and Ed25519 keygen CLI for QorHub (qorhub.log.v0.6).

Zero network calls, zero telemetry, fail-closed validation.
Compatible with crates/qor-verify-core, web/check/, and actions/qorhub-verify.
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
import subprocess
import sys
import tempfile
import time

try:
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
        load_pem_private_key,
    )

    _CRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover - fail closed at runtime if missing
    _CRYPTO_AVAILABLE = False

SCHEMA_VERSION = "qorhub.log.v0.6"
LOG_DOMAIN = b"qorhub.log.v0.6\x00"
ZERO_HASH = "0" * 64

MAX_JSON_DEPTH = 32
MAX_STRING_BYTES = 1024 * 1024
MAX_INT_DIGITS = 20
SAFE_INT_MAX = (1 << 53) - 1
MAX_SUMMARY_BYTES = 4096

ROLE_RE = re.compile(r"\A[A-Za-z0-9_-]{1,64}\Z")
COMMIT_RE = re.compile(r"\A[0-9a-f]{7,40}\Z")
PR_RE = re.compile(r"\A[1-9][0-9]*\Z")
KEY_ID_RE = re.compile(r"\Aed25519:[0-9a-f]{64}\Z")
SIG_HEX_RE = re.compile(r"\A[0-9a-f]{128}\Z")
HASH_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")

_WHITESPACE = frozenset({0x20, 0x09, 0x0A})
_HEX = frozenset(b"0123456789abcdefABCDEF")
_DIGITS = frozenset(b"0123456789")


class IssueError(Exception):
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
            raise IssueError("INT_OUT_OF_RANGE", "integer outside safe I-JSON range")
        return str(value)
    if isinstance(value, float):
        raise IssueError("FLOAT_FORBIDDEN", "floating point values are forbidden")
    if isinstance(value, str):
        return _jcs_escape_str(value)
    if isinstance(value, list):
        return "[" + ",".join(jcs_dumps(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(_jcs_escape_str(k) + ":" + jcs_dumps(value[k]) for k in keys) + "}"
    raise IssueError("SCHEMA_ERROR", f"unsupported JSON type: {type(value).__name__}")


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
                raise IssueError("CR_IN_LOG", "carriage return byte (0x0D) is forbidden")
            if b in _WHITESPACE:
                self.pos += 1
            else:
                break

    def parse(self) -> object:
        if self.raw.startswith(b"\xef\xbb\xbf"):
            raise IssueError("BOM_FORBIDDEN", "UTF-8 BOM is forbidden")
        if b"\r" in self.raw:
            raise IssueError("CR_IN_LOG", "carriage return byte (0x0D) is forbidden")
        try:
            self.raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise IssueError("PARSE_ERROR", f"invalid UTF-8: {exc}") from exc

        self._skip_ws()
        if self.pos >= self.n:
            raise IssueError("PARSE_ERROR", "empty JSON line")
        val = self._parse_value(0)
        self._skip_ws()
        if self.pos != self.n:
            raise IssueError("PARSE_ERROR", "trailing bytes after JSON value")
        return val

    def _parse_value(self, depth: int) -> object:
        self._skip_ws()
        if self.pos >= self.n:
            raise IssueError("PARSE_ERROR", "unexpected end of JSON input")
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
                raise IssueError("FLOAT_FORBIDDEN", "NaN/Infinity is forbidden")
            raise IssueError("PARSE_ERROR", "invalid literal")
        if b == 0x2B:
            raise IssueError("PARSE_ERROR", "leading '+' is forbidden")
        if b == 0x2D or b in _DIGITS:
            return self._parse_number()
        raise IssueError("PARSE_ERROR", f"unexpected byte 0x{b:02x}")

    def _parse_literal(self, expected: bytes, value: object) -> object:
        end = self.pos + len(expected)
        if self.raw[self.pos : end] != expected:
            raise IssueError("PARSE_ERROR", "invalid literal")
        self.pos = end
        return value

    def _parse_object(self, depth: int) -> dict:
        if depth > MAX_JSON_DEPTH:
            raise IssueError("DEPTH_EXCEEDED", f"JSON nesting depth > {MAX_JSON_DEPTH}")
        self.pos += 1
        self._skip_ws()
        obj: dict = {}
        if self.pos < self.n and self.raw[self.pos] == 0x7D:
            self.pos += 1
            return obj
        while True:
            self._skip_ws()
            if self.pos >= self.n or self.raw[self.pos] != 0x22:
                raise IssueError("PARSE_ERROR", "expected string key in object")
            key = self._parse_string()
            if key in obj:
                raise IssueError("DUPLICATE_KEY", f"duplicate JSON key {key!r}")
            self._skip_ws()
            if self.pos >= self.n or self.raw[self.pos] != 0x3A:
                raise IssueError("PARSE_ERROR", "expected ':' after key")
            self.pos += 1
            obj[key] = self._parse_value(depth)
            self._skip_ws()
            if self.pos >= self.n:
                raise IssueError("PARSE_ERROR", "unterminated JSON object")
            sep = self.raw[self.pos]
            if sep == 0x7D:
                self.pos += 1
                return obj
            if sep != 0x2C:
                raise IssueError("PARSE_ERROR", "expected ',' or '}' in object")
            self.pos += 1

    def _parse_array(self, depth: int) -> list:
        if depth > MAX_JSON_DEPTH:
            raise IssueError("DEPTH_EXCEEDED", f"JSON nesting depth > {MAX_JSON_DEPTH}")
        self.pos += 1
        self._skip_ws()
        arr: list = []
        if self.pos < self.n and self.raw[self.pos] == 0x5D:
            self.pos += 1
            return arr
        while True:
            arr.append(self._parse_value(depth))
            self._skip_ws()
            if self.pos >= self.n:
                raise IssueError("PARSE_ERROR", "unterminated JSON array")
            sep = self.raw[self.pos]
            if sep == 0x5D:
                self.pos += 1
                return arr
            if sep != 0x2C:
                raise IssueError("PARSE_ERROR", "expected ',' or ']' in array")
            self.pos += 1

    def _read_hex4(self) -> int:
        if self.pos + 4 > self.n:
            raise IssueError("PARSE_ERROR", "truncated \\uXXXX escape")
        seg = self.raw[self.pos : self.pos + 4]
        for b in seg:
            if b not in _HEX:
                raise IssueError("PARSE_ERROR", "invalid hex digit in \\uXXXX")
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
                raise IssueError("PARSE_ERROR", f"unescaped control byte 0x{b:02x}")
            if b == 0x5C:
                self.pos += 1
                if self.pos >= n:
                    raise IssueError("PARSE_ERROR", "unterminated escape")
                esc = raw[self.pos]
                self.pos += 1
                if esc in simple:
                    ch = simple[esc]
                    out_bytes += len(ch.encode("utf-8"))
                    if out_bytes > MAX_STRING_BYTES:
                        raise IssueError("PARSE_ERROR", "string exceeds maximum length")
                    chars.append(ch)
                elif esc == 0x75:
                    cp = self._read_hex4()
                    if 0xD800 <= cp <= 0xDBFF:
                        if (
                            self.pos + 2 > n
                            or raw[self.pos] != 0x5C
                            or raw[self.pos + 1] != 0x75
                        ):
                            raise IssueError("PARSE_ERROR", "lone high surrogate")
                        self.pos += 2
                        low = self._read_hex4()
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise IssueError("PARSE_ERROR", "invalid low surrogate")
                        scalar = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00))
                        ch = chr(scalar)
                    elif 0xDC00 <= cp <= 0xDFFF:
                        raise IssueError("PARSE_ERROR", "lone low surrogate")
                    else:
                        ch = chr(cp)
                    out_bytes += len(ch.encode("utf-8"))
                    if out_bytes > MAX_STRING_BYTES:
                        raise IssueError("PARSE_ERROR", "string exceeds maximum length")
                    chars.append(ch)
                else:
                    raise IssueError("PARSE_ERROR", f"invalid escape 0x{esc:02x}")
            elif b < 0x80:
                self.pos += 1
                out_bytes += 1
                if out_bytes > MAX_STRING_BYTES:
                    raise IssueError("PARSE_ERROR", "string exceeds maximum length")
                chars.append(chr(b))
            else:
                width = 2 if (b & 0xE0) == 0xC0 else 3 if (b & 0xF0) == 0xE0 else 4
                seg = raw[self.pos : self.pos + width]
                self.pos += width
                out_bytes += width
                if out_bytes > MAX_STRING_BYTES:
                    raise IssueError("PARSE_ERROR", "string exceeds maximum length")
                chars.append(seg.decode("utf-8"))
        raise IssueError("PARSE_ERROR", "unterminated JSON string")

    def _parse_number(self) -> int:
        start = self.pos
        raw = self.raw
        n = self.n
        neg = False
        if raw[self.pos] == 0x2D:
            neg = True
            self.pos += 1
            if raw[self.pos : self.pos + 8] == b"Infinity":
                raise IssueError("FLOAT_FORBIDDEN", "-Infinity is forbidden")
            if self.pos >= n or raw[self.pos] not in _DIGITS:
                raise IssueError("PARSE_ERROR", "expected digit after '-'")
        digit_start = self.pos
        while self.pos < n and raw[self.pos] in _DIGITS:
            self.pos += 1
            if self.pos - digit_start > MAX_INT_DIGITS:
                raise IssueError("INT_OUT_OF_RANGE", "integer exceeds maximum digit count")
        if self.pos < n and raw[self.pos] in (0x2E, 0x65, 0x45):
            raise IssueError("FLOAT_FORBIDDEN", "floating point values are forbidden")
        digits = raw[digit_start : self.pos]
        if len(digits) > 1 and digits[0] == 0x30:
            raise IssueError("PARSE_ERROR", "leading zero in integer")
        if neg and digits == b"0":
            raise IssueError("FLOAT_FORBIDDEN", "-0 is forbidden")
        val = int(raw[start : self.pos].decode("ascii"))
        if abs(val) > SAFE_INT_MAX:
            raise IssueError("INT_OUT_OF_RANGE", "integer outside I-JSON safe range")
        return val


def parse_strict_json_bytes(raw: bytes) -> object:
    """Parse strict float-free JSON bytes."""
    return _StrictParser(raw).parse()


def _require_crypto() -> None:
    if not _CRYPTO_AVAILABLE:
        raise IssueError(
            "CRYPTO_BACKEND_MISSING",
            "Python 'cryptography' package with Ed25519 support is required.",
        )


def _check_gitignore_warning(key_path: Path) -> bool:
    """Return True if key_path is inside a git repo and NOT ignored by .gitignore."""
    check_dir = key_path.parent
    if not check_dir.is_dir():
        return False
    try:
        inside = subprocess.run(
            ["git", "-C", str(check_dir), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return False
    if inside.returncode != 0 or inside.stdout.strip() != "true":
        return False
    ignored = subprocess.run(
        ["git", "-C", str(check_dir), "check-ignore", "-q", str(key_path.resolve())],
        capture_output=True,
        text=True,
        check=False,
    )
    return ignored.returncode != 0


def _write_key_file(out_path: Path, pem_bytes: bytes, force: bool) -> None:
    if not force:
        if os.path.lexists(out_path):
            raise IssueError(
                "KEY_EXISTS",
                f"Refusing to overwrite existing key at {out_path} without --force.",
            )
    elif out_path.is_dir():
        raise IssueError("INVALID_OUT_KEY", f"Target key path is a directory: {out_path}")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    if not force:
        try:
            fd = os.open(
                out_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
        except FileExistsError as exc:
            raise IssueError(
                "KEY_EXISTS",
                f"Refusing to overwrite existing key at {out_path} without --force.",
            ) from exc
        try:
            os.write(fd, pem_bytes)
        finally:
            os.close(fd)
        os.chmod(out_path, stat.S_IRUSR | stat.S_IWUSR)
        return

    tmp_path = out_path.with_name(f".{out_path.name}.tmp.{os.getpid()}")
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, pem_bytes)
        finally:
            os.close(fd)
        os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(tmp_path, out_path)
        os.chmod(out_path, stat.S_IRUSR | stat.S_IWUSR)
    finally:
        if os.path.lexists(tmp_path):
            os.unlink(tmp_path)


def cmd_keygen(out_key: str, *, force: bool, as_json: bool) -> int:
    """Generate an Ed25519 keypair with 0600 key file permissions and print public key/fingerprint."""
    _require_crypto()
    if not out_key or not out_key.strip():
        raise IssueError("INVALID_OUT_KEY", "--out-key must be a non-empty file path.")
    out_path = Path(out_key)

    priv = Ed25519PrivateKey.generate()
    pem_bytes = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pubkey_hex = pub_raw.hex()
    key_id = f"ed25519:{pubkey_hex}"
    fingerprint = sha256_hex(pub_raw)

    _write_key_file(out_path, pem_bytes, force=force)
    gitignore_warning = _check_gitignore_warning(out_path)
    if gitignore_warning:
        print(
            f"WARNING: Key '{out_path}' is inside a git repository and is NOT gitignored. "
            "Never commit private keys; add it to .gitignore or store it outside the repository.",
            file=sys.stderr,
        )

    payload = {
        "ok": True,
        "out_key": str(out_path),
        "pubkey_hex": pubkey_hex,
        "key_id": key_id,
        "key_fingerprint_sha256": fingerprint,
        "gitignore_warning": gitignore_warning,
    }
    if as_json:
        print(json.dumps(payload, separators=(",", ":")))
    else:
        print(f"Key written (0600): {out_path}")
        print(f"Ed25519 public key (64-hex): {pubkey_hex}")
        print(f"Key ID: {key_id}")
        print(f"SHA-256 fingerprint (raw key bytes): {fingerprint}")
    return 0


def _load_private_key(key_path: Path) -> Ed25519PrivateKey:
    _require_crypto()
    if not key_path.is_file():
        raise IssueError("KEY_MISSING", f"Signing key file not found: {key_path}")
    try:
        raw = key_path.read_bytes()
        loaded = load_pem_private_key(raw, password=None)
    except Exception as exc:
        raise IssueError("KEY_CORRUPT", f"Invalid Ed25519 PEM private key: {exc}") from exc
    if not isinstance(loaded, Ed25519PrivateKey):
        raise IssueError("KEY_CORRUPT", "Private key is not an Ed25519 key")
    return loaded


def verify_existing_chain(
    raw_bytes: bytes, expected_role: str, expected_key_id: str
) -> tuple[int, str]:
    """Single source of truth for validating an existing qorhub.log.v0.6 file fail-closed."""
    _require_crypto()
    if not raw_bytes:
        raise IssueError("NO_TRUST_ROOT", "Existing log is empty.")
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise IssueError("BOM_FORBIDDEN", "UTF-8 BOM is forbidden in log.")
    if b"\r" in raw_bytes:
        raise IssueError("CR_IN_LOG", "Log contains carriage returns; only LF is allowed.")
    if not raw_bytes.endswith(b"\n"):
        raise IssueError("TRUNCATED_LOG", "Existing log does not end with LF.")

    lines = raw_bytes[:-1].split(b"\n")
    if not lines or any(len(line) == 0 for line in lines):
        raise IssueError("TRUNCATED_LOG", "Existing log contains an empty line.")

    previous_hash = ZERO_HASH
    allowed_pairs: set[tuple[str, str]] = set()

    for idx, line_bytes in enumerate(lines):
        entry = parse_strict_json_bytes(line_bytes)
        if not isinstance(entry, dict):
            raise IssueError("SCHEMA_ERROR", f"Log line {idx} is not a JSON object.")
        if jcs_bytes(entry) != line_bytes:
            raise IssueError("NON_CANONICAL_LINE", f"Log line {idx} is not canonical JCS.")
        if entry.get("schema_version") != SCHEMA_VERSION:
            raise IssueError("SCHEMA_ERROR", f"Log line {idx} has unexpected schema_version.")
        if entry.get("seq") != idx:
            raise IssueError("SEQ_GAP", f"Log line {idx} has unexpected seq {entry.get('seq')!r}.")
        if entry.get("prev_hash") != previous_hash:
            raise IssueError("PREV_HASH_MISMATCH", f"Log line {idx} prev_hash mismatch.")

        line_role = entry.get("role")
        line_key_id = entry.get("key_id")
        if not isinstance(line_role, str) or not ROLE_RE.fullmatch(line_role):
            raise IssueError("SCHEMA_ERROR", f"Log line {idx} has invalid role.")
        if not isinstance(line_key_id, str) or not KEY_ID_RE.fullmatch(line_key_id):
            raise IssueError("BAD_KEY_ID", f"Log line {idx} has invalid key_id.")

        if idx == 0:
            if entry.get("entry_type") != "trust_root":
                raise IssueError("NO_TRUST_ROOT", "Line 0 must have entry_type 'trust_root'.")
            body = entry.get("body")
            roles = body.get("roles") if isinstance(body, dict) else None
            if not isinstance(roles, list) or not roles:
                raise IssueError("SCHEMA_ERROR", "trust_root body.roles must be a non-empty array.")
            for row in roles:
                if not isinstance(row, dict):
                    raise IssueError("SCHEMA_ERROR", "Invalid row in trust_root body.roles.")
                r_name = row.get("role")
                r_kid = row.get("key_id")
                if (
                    not isinstance(r_name, str)
                    or not ROLE_RE.fullmatch(r_name)
                    or not isinstance(r_kid, str)
                    or not KEY_ID_RE.fullmatch(r_kid)
                ):
                    raise IssueError("SCHEMA_ERROR", "Malformed role/key_id in trust_root body.roles.")
                allowed_pairs.add((r_name, r_kid))

        if (line_role, line_key_id) not in allowed_pairs:
            raise IssueError(
                "INTERFACE_ROLE_KEY_MISMATCH",
                f"Log line {idx} signer ({line_role}, {line_key_id}) is not authorized in trust_root.",
            )

        sig_hex = entry.get("sig")
        if not isinstance(sig_hex, str) or not SIG_HEX_RE.fullmatch(sig_hex):
            raise IssueError("BAD_SIGNATURE", f"Log line {idx} has malformed sig.")

        unsigned = {k: v for k, v in entry.items() if k != "sig"}
        msg = LOG_DOMAIN + jcs_bytes(unsigned)
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(line_key_id.split(":", 1)[1]))
        try:
            pub.verify(bytes.fromhex(sig_hex), msg)
        except InvalidSignature as exc:
            raise IssueError("BAD_SIGNATURE", f"Log line {idx} signature verification failed.") from exc

        previous_hash = sha256_hex(line_bytes)

    if (expected_role, expected_key_id) not in allowed_pairs:
        raise IssueError(
            "INTERFACE_ROLE_KEY_MISMATCH",
            f"Caller signer ({expected_role}, {expected_key_id}) is not in trust_root body.roles.",
        )

    return len(lines), previous_hash


def _validate_issue_inputs(
    *, role: str, summary: str, commit: str | None, pr: str | None
) -> tuple[str, dict[str, object]]:
    if not isinstance(role, str) or not ROLE_RE.fullmatch(role):
        raise IssueError("INVALID_ROLE", "--role must match ^[A-Za-z0-9_-]{1,64}$.")

    if not isinstance(summary, str) or not summary.strip():
        raise IssueError("INVALID_SUMMARY", "--summary must be non-empty.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in summary):
        raise IssueError(
            "INVALID_SUMMARY",
            "--summary must not contain CR, LF, or ASCII control characters.",
        )
    clean_summary = summary.strip()
    if len(clean_summary.encode("utf-8")) > MAX_SUMMARY_BYTES:
        raise IssueError("INVALID_SUMMARY", f"--summary exceeds {MAX_SUMMARY_BYTES} UTF-8 bytes.")

    body: dict[str, object] = {"summary": clean_summary}
    if commit is not None:
        if not COMMIT_RE.fullmatch(commit):
            raise IssueError(
                "INVALID_COMMIT",
                "--commit must be 7 to 40 lowercase hex characters.",
            )
        body["commit"] = commit

    if pr is not None:
        if not PR_RE.fullmatch(pr):
            raise IssueError("INVALID_PR", "--pr must be a positive integer.")
        body["pr"] = int(pr)

    return role, body


DEFAULT_LOCK_TIMEOUT_SEC = 5.0


def _resolve_lock_timeout_sec() -> float:
    raw = os.environ.get("QORHUB_LOCK_TIMEOUT_SEC", "").strip()
    if not raw:
        return DEFAULT_LOCK_TIMEOUT_SEC
    try:
        val = float(raw)
    except ValueError as exc:
        raise IssueError(
            "INVALID_LOCK_TIMEOUT",
            "QORHUB_LOCK_TIMEOUT_SEC must be a positive number.",
        ) from exc
    if not (val > 0.0) or val != val or val == float("inf"):
        raise IssueError(
            "INVALID_LOCK_TIMEOUT",
            "QORHUB_LOCK_TIMEOUT_SEC must be a finite positive number.",
        )
    return val


@contextmanager
def _acquire_log_lock(log_path: Path, timeout_sec: float):
    """Acquire an exclusive sibling lock file so concurrent writers cannot clobber each other."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = log_path.with_name(f".{log_path.name}.lock")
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
                raise IssueError(
                    "LOG_LOCK_TIMEOUT",
                    f"Timed out waiting for lock on {log_path}.",
                ) from None
            time.sleep(0.01)
    try:
        yield
    finally:
        if os.path.lexists(lock_path):
            os.unlink(lock_path)


def _atomic_write_bytes(
    target: Path, data: bytes, expected_existing: bytes | None = None
) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.tmp.", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        if expected_existing is not None:
            current = target.read_bytes() if target.exists() else b""
            if current != expected_existing:
                raise IssueError(
                    "CONCURRENT_MODIFICATION",
                    f"Log {target} changed concurrently before atomic replace.",
                )
        os.replace(tmp_path, target)
    finally:
        if os.path.lexists(tmp_path):
            os.unlink(tmp_path)


def cmd_issue(
    *,
    key_path_str: str,
    log_path_str: str,
    role: str,
    summary: str,
    commit: str | None,
    pr: str | None,
    as_json: bool,
) -> int:
    """Create or append a signed qorhub.log.v0.6 entry safely and fail-closed."""
    priv = _load_private_key(Path(key_path_str))
    valid_role, body = _validate_issue_inputs(role=role, summary=summary, commit=commit, pr=pr)
    timeout_sec = _resolve_lock_timeout_sec()

    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pubkey_hex = pub_raw.hex()
    key_id = f"ed25519:{pubkey_hex}"
    fingerprint = sha256_hex(pub_raw)

    log_path = Path(log_path_str)
    if log_path.exists() and not log_path.is_file():
        raise IssueError("LOG_NOT_FILE", f"Log path exists and is not a regular file: {log_path}")

    with _acquire_log_lock(log_path, timeout_sec):
        existing_bytes = b""
        if log_path.exists():
            existing_bytes = log_path.read_bytes()
            next_seq, prev_hash = verify_existing_chain(existing_bytes, valid_role, key_id)
            entry_type = "hop"
        else:
            next_seq = 0
            prev_hash = ZERO_HASH
            entry_type = "trust_root"
            body["roles"] = [{"key_id": key_id, "role": valid_role}]

        unsigned: dict[str, object] = {
            "schema_version": SCHEMA_VERSION,
            "seq": next_seq,
            "prev_hash": prev_hash,
            "role": valid_role,
            "key_id": key_id,
            "entry_type": entry_type,
            "body": body,
        }
        msg = LOG_DOMAIN + jcs_bytes(unsigned)
        sig_hex = priv.sign(msg).hex()
        signed_entry = dict(unsigned)
        signed_entry["sig"] = sig_hex

        canon_entry = jcs_bytes(signed_entry)
        entry_hash = sha256_hex(canon_entry)
        new_bytes = existing_bytes + canon_entry + b"\n"
        _atomic_write_bytes(log_path, new_bytes, expected_existing=existing_bytes)

    payload = {
        "ok": True,
        "log_path": str(log_path),
        "seq": next_seq,
        "entry_type": entry_type,
        "entry_hash": entry_hash,
        "prev_hash": prev_hash,
        "role": valid_role,
        "pubkey_hex": pubkey_hex,
        "key_id": key_id,
        "key_fingerprint_sha256": fingerprint,
    }
    if as_json:
        print(json.dumps(payload, separators=(",", ":")))
    else:
        print(f"Issued {entry_type} seq={next_seq} -> {log_path}")
        print(f"Entry SHA-256: {entry_hash}")
        print(f"Caller-pinned key SHA-256: {fingerprint}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qorhub_issue.py",
        description="Offline Stage 02 Ed25519 keygen & qorhub.log.v0.6 log issuer.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_kg = sub.add_parser("keygen", help="Generate an Ed25519 signing keypair (0600).")
    p_kg.add_argument("--out-key", required=True, help="Output path for private key (PEM PKCS8).")
    p_kg.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing private key file.",
    )
    p_kg.add_argument("--json", action="store_true", help="Emit compact JSON output.")

    p_is = sub.add_parser("issue", help="Create or append a signed qorhub.log.v0.6 entry.")
    p_is.add_argument("--key", required=True, help="Path to Ed25519 PEM private key.")
    p_is.add_argument("--log", required=True, help="Path to qorhub.log.v0.6 JSONL log.")
    p_is.add_argument("--role", required=True, help="Signer role (e.g. RUNNER, REVIEWER).")
    p_is.add_argument("--summary", required=True, help="Single-line summary of the recorded hop.")
    p_is.add_argument("--commit", default=None, help="Optional commit SHA (7-40 lowercase hex).")
    p_is.add_argument("--pr", default=None, help="Optional pull request number (>= 1).")
    p_is.add_argument("--json", action="store_true", help="Emit compact JSON output.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    as_json = bool(getattr(args, "json", False))
    try:
        if args.command == "keygen":
            return cmd_keygen(args.out_key, force=args.force, as_json=as_json)
        if args.command == "issue":
            return cmd_issue(
                key_path_str=args.key,
                log_path_str=args.log,
                role=args.role,
                summary=args.summary,
                commit=args.commit,
                pr=args.pr,
                as_json=as_json,
            )
        raise IssueError("INVALID_COMMAND", f"Unknown command: {args.command}")
    except IssueError as exc:
        if as_json:
            print(json.dumps({"ok": False, "error_code": exc.code, "detail": exc.message}, separators=(",", ":")))
        else:
            print(f"ERROR [{exc.code}]: {exc.message}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
