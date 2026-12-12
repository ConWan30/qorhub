"""Strict JSON reader, RFC 8785 JCS serializer, canonical base64url, and RFC 6901 JSON Pointers."""

from __future__ import annotations

import base64
import hashlib
import re

from .registry import (
    MAX_INT_DIGITS,
    MAX_JSON_DEPTH,
    MAX_STRING_BYTES,
    SAFE_INT_MAX,
)

_WHITESPACE = frozenset({0x20, 0x09, 0x0A})  # CR (0x0D) is explicitly rejected
_HEX = frozenset(b"0123456789abcdefABCDEF")
_DIGITS = frozenset(b"0123456789")
_B64U_RE = re.compile(r"\A[A-Za-z0-9_-]+\Z")


class StrictJsonError(Exception):
    """Raised when an input byte sequence violates L1 strict JSON rules."""

    def __init__(self, code: str, field_path: str, message: str):
        super().__init__(message)
        self.code = code
        self.field_path = field_path
        self.message = message


def json_pointer(parts: list[str | int] | tuple[str | int, ...]) -> str:
    """Encode an RFC 6901 JSON Pointer from path segments."""
    if not parts:
        return ""
    out = []
    for p in parts:
        s = str(p).replace("~", "~0").replace("/", "~1")
        out.append("/" + s)
    return "".join(out)


def _jcs_escape_str(s: str) -> str:
    """Serialize a Python str to RFC 8785 / RFC 8259 canonical JSON string."""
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


def jcs_dumps(value) -> str:
    """Serialize the float-free JSON subset using RFC 8785 (JCS) key order and spacing."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > SAFE_INT_MAX:
            raise ValueError("integer outside I-JSON safe range")
        return str(value)
    if isinstance(value, float):
        raise ValueError("float not allowed in JCS subset")
    if isinstance(value, str):
        return _jcs_escape_str(value)
    if isinstance(value, list):
        return "[" + ",".join(jcs_dumps(x) for x in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(_jcs_escape_str(k) + ":" + jcs_dumps(value[k]) for k in keys) + "}"
    raise ValueError(f"unsupported JCS type: {type(value).__name__}")


def jcs_bytes(value) -> bytes:
    """Encode jcs_dumps(value) as UTF-8 bytes."""
    return jcs_dumps(value).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase 64-char hex SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def decode_b64u_strict(s: str) -> bytes:
    """Decode unpadded base64url and enforce canonical round-trip (no unused pad bits or '=')."""
    if not isinstance(s, str) or not s or not _B64U_RE.fullmatch(s):
        raise ValueError("non-base64url characters or empty string")
    if len(s) % 4 == 1:
        raise ValueError("invalid base64url length (mod 4 == 1)")
    padded = s + ("=" * (-len(s) % 4))
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != s:
        raise ValueError("non-canonical trailing bits in base64url")
    return raw


class _Parser:
    def __init__(
        self,
        raw: bytes,
        max_depth: int,
        max_string_bytes: int,
        max_int_digits: int,
    ):
        self.raw = raw
        self.n = len(raw)
        self.pos = 0
        self.max_depth = max_depth
        self.max_string_bytes = max_string_bytes
        self.max_int_digits = max_int_digits

    def _skip_ws(self) -> None:
        raw = self.raw
        n = self.n
        p = self.pos
        while p < n:
            b = raw[p]
            if b == 0x0D:
                self.pos = p
                raise StrictJsonError("CR_IN_LOG", "", "CR byte (0x0D) is forbidden")
            if b in _WHITESPACE:
                p += 1
            else:
                break
        self.pos = p

    def parse(self):
        if self.raw.startswith(b"\xef\xbb\xbf"):
            raise StrictJsonError("PARSE_ERROR", "", "UTF-8 BOM is forbidden")
        if b"\r" in self.raw:
            raise StrictJsonError("CR_IN_LOG", "", "CR byte (0x0D) is forbidden")
        # Validate UTF-8 strictly across the whole line upfront so string slices are valid UTF-8.
        try:
            self.raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StrictJsonError("PARSE_ERROR", "", f"invalid UTF-8: {exc}") from exc

        self._skip_ws()
        if self.pos >= self.n:
            raise StrictJsonError("PARSE_ERROR", "", "empty JSON input")
        val = self._parse_value([], 0)
        self._skip_ws()
        if self.pos != self.n:
            raise StrictJsonError("PARSE_ERROR", "", "trailing data after JSON value")
        return val

    def _parse_value(self, path: list[str | int], depth: int):
        self._skip_ws()
        if self.pos >= self.n:
            raise StrictJsonError("PARSE_ERROR", json_pointer(path), "unexpected end of input")
        b = self.raw[self.pos]
        if b == 0x7B:  # '{'
            return self._parse_object(path, depth + 1)
        if b == 0x5B:  # '['
            return self._parse_array(path, depth + 1)
        if b == 0x22:  # '"'
            return self._parse_string(path)
        if b == 0x74:  # 't'
            return self._parse_literal(b"true", True, path)
        if b == 0x66:  # 'f'
            return self._parse_literal(b"false", False, path)
        if b == 0x6E:  # 'n'
            return self._parse_literal(b"null", None, path)
        if b == 0x4E or b == 0x49:  # NaN / Infinity
            if self.raw[self.pos : self.pos + 3] == b"NaN" or self.raw[self.pos : self.pos + 8] == b"Infinity":
                raise StrictJsonError("NAN_OR_INFINITY", json_pointer(path), "NaN/Infinity is forbidden")
            raise StrictJsonError("PARSE_ERROR", json_pointer(path), "invalid literal")
        if b == 0x2B:  # '+'
            raise StrictJsonError("PARSE_ERROR", json_pointer(path), "leading '+' is forbidden")
        if b == 0x2D or b in _DIGITS:
            return self._parse_number(path)
        raise StrictJsonError("PARSE_ERROR", json_pointer(path), f"unexpected byte 0x{b:02x}")

    def _parse_literal(self, expected: bytes, value, path: list[str | int]):
        end = self.pos + len(expected)
        if self.raw[self.pos : end] != expected:
            raise StrictJsonError("PARSE_ERROR", json_pointer(path), "invalid literal")
        self.pos = end
        return value

    def _parse_object(self, path: list[str | int], depth: int) -> dict:
        if depth > self.max_depth:
            raise StrictJsonError("DEPTH_EXCEEDED", json_pointer(path), f"nesting depth > {self.max_depth}")
        self.pos += 1  # consume '{'
        self._skip_ws()
        obj: dict = {}
        if self.pos < self.n and self.raw[self.pos] == 0x7D:
            self.pos += 1
            return obj
        while True:
            self._skip_ws()
            if self.pos >= self.n or self.raw[self.pos] != 0x22:
                raise StrictJsonError("PARSE_ERROR", json_pointer(path), "expected string key in object")
            key = self._parse_string(path)
            key_path = path + [key]
            if key in obj:
                raise StrictJsonError("DUPLICATE_JSON_KEY", json_pointer(key_path), f"duplicate key {key!r}")
            self._skip_ws()
            if self.pos >= self.n or self.raw[self.pos] != 0x3A:
                raise StrictJsonError("PARSE_ERROR", json_pointer(key_path), "expected ':' after key")
            self.pos += 1
            val = self._parse_value(key_path, depth)
            obj[key] = val
            self._skip_ws()
            if self.pos >= self.n:
                raise StrictJsonError("PARSE_ERROR", json_pointer(path), "unterminated object")
            sep = self.raw[self.pos]
            if sep == 0x7D:
                self.pos += 1
                return obj
            if sep != 0x2C:
                raise StrictJsonError("PARSE_ERROR", json_pointer(path), "expected ',' or '}' in object")
            self.pos += 1

    def _parse_array(self, path: list[str | int], depth: int) -> list:
        if depth > self.max_depth:
            raise StrictJsonError("DEPTH_EXCEEDED", json_pointer(path), f"nesting depth > {self.max_depth}")
        self.pos += 1  # consume '['
        self._skip_ws()
        arr: list = []
        if self.pos < self.n and self.raw[self.pos] == 0x5D:
            self.pos += 1
            return arr
        idx = 0
        while True:
            elem_path = path + [idx]
            arr.append(self._parse_value(elem_path, depth))
            idx += 1
            self._skip_ws()
            if self.pos >= self.n:
                raise StrictJsonError("PARSE_ERROR", json_pointer(path), "unterminated array")
            sep = self.raw[self.pos]
            if sep == 0x5D:
                self.pos += 1
                return arr
            if sep != 0x2C:
                raise StrictJsonError("PARSE_ERROR", json_pointer(path), "expected ',' or ']' in array")
            self.pos += 1

    def _parse_string(self, path: list[str | int]) -> str:
        ptr = json_pointer(path)
        self.pos += 1  # consume opening '"'
        chars: list[str] = []
        raw = self.raw
        n = self.n
        out_bytes = 0

        def _append_char(ch: str) -> None:
            nonlocal out_bytes
            out_bytes += len(ch.encode("utf-8"))
            if out_bytes > self.max_string_bytes:
                raise StrictJsonError(
                    "STRING_TOO_LONG", ptr, f"string exceeds {self.max_string_bytes} bytes"
                )
            chars.append(ch)

        while self.pos < n:
            b = raw[self.pos]
            if b == 0x22:  # closing '"'
                self.pos += 1
                return "".join(chars)
            if b < 0x20:
                raise StrictJsonError("PARSE_ERROR", ptr, f"unescaped control byte 0x{b:02x}")
            if b == 0x5C:  # '\'
                self.pos += 1
                if self.pos >= n:
                    raise StrictJsonError("PARSE_ERROR", ptr, "unterminated escape")
                esc = raw[self.pos]
                self.pos += 1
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
                if esc in simple:
                    _append_char(simple[esc])
                elif esc == 0x75:  # 'u'
                    cp = self._read_hex4(ptr)
                    if 0xD800 <= cp <= 0xDBFF:
                        # Must be followed immediately by \uDC00..\uDFFF low surrogate.
                        if (
                            self.pos + 2 > n
                            or raw[self.pos] != 0x5C
                            or raw[self.pos + 1] != 0x75
                        ):
                            raise StrictJsonError("PARSE_ERROR", ptr, "lone high surrogate")
                        self.pos += 2
                        low = self._read_hex4(ptr)
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise StrictJsonError("PARSE_ERROR", ptr, "invalid low surrogate")
                        scalar = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00))
                        _append_char(chr(scalar))
                    elif 0xDC00 <= cp <= 0xDFFF:
                        raise StrictJsonError("PARSE_ERROR", ptr, "lone low surrogate")
                    else:
                        _append_char(chr(cp))
                else:
                    raise StrictJsonError("PARSE_ERROR", ptr, f"invalid escape \\x{esc:02x}")
            elif b < 0x80:
                self.pos += 1
                _append_char(chr(b))
            else:
                # Multi-byte UTF-8 sequence (already validated valid UTF-8 for whole line)
                if (b & 0xE0) == 0xC0:
                    width = 2
                elif (b & 0xF0) == 0xE0:
                    width = 3
                else:
                    width = 4
                seg = raw[self.pos : self.pos + width]
                self.pos += width
                out_bytes += width
                if out_bytes > self.max_string_bytes:
                    raise StrictJsonError(
                        "STRING_TOO_LONG", ptr, f"string exceeds {self.max_string_bytes} bytes"
                    )
                chars.append(seg.decode("utf-8"))
        raise StrictJsonError("PARSE_ERROR", ptr, "unterminated string")

    def _read_hex4(self, ptr: str) -> int:
        if self.pos + 4 > self.n:
            raise StrictJsonError("PARSE_ERROR", ptr, "truncated \\uXXXX escape")
        seg = self.raw[self.pos : self.pos + 4]
        for b in seg:
            if b not in _HEX:
                raise StrictJsonError("PARSE_ERROR", ptr, "non-hex digit in \\uXXXX")
        self.pos += 4
        return int(seg.decode("ascii"), 16)

    def _parse_number(self, path: list[str | int]) -> int:
        ptr = json_pointer(path)
        start = self.pos
        raw = self.raw
        n = self.n
        neg = False
        if raw[self.pos] == 0x2D:  # '-'
            neg = True
            self.pos += 1
            if raw[self.pos : self.pos + 8] == b"Infinity":
                raise StrictJsonError("NAN_OR_INFINITY", ptr, "-Infinity is forbidden")
            if self.pos >= n or raw[self.pos] not in _DIGITS:
                raise StrictJsonError("PARSE_ERROR", ptr, "expected digit after '-'")
        digit_start = self.pos
        while self.pos < n and raw[self.pos] in _DIGITS:
            self.pos += 1
            if self.pos - digit_start > self.max_int_digits:
                raise StrictJsonError(
                    "INTEGER_TOO_LONG", ptr, f"integer exceeds {self.max_int_digits} digits"
                )
        # Check immediately after integer digits for fraction or exponent.
        if self.pos < n and raw[self.pos] in (0x2E, 0x65, 0x45):  # '.', 'e', 'E'
            raise StrictJsonError("FLOAT_IN_RAW_JSON", ptr, "fraction or exponent in JSON number")
        digits = raw[digit_start : self.pos]
        if len(digits) > 1 and digits[0] == 0x30:
            raise StrictJsonError("PARSE_ERROR", ptr, "leading zero in JSON integer")
        if neg and digits == b"0":
            raise StrictJsonError("NEGATIVE_ZERO", ptr, "-0 is forbidden")
        val = int(raw[start : self.pos].decode("ascii"))
        if abs(val) > SAFE_INT_MAX:
            raise StrictJsonError("INTEGER_TOO_LONG", ptr, "integer outside I-JSON safe range")
        return val


def parse_strict_json_bytes(
    raw: bytes,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_string_bytes: int = MAX_STRING_BYTES,
    max_int_digits: int = MAX_INT_DIGITS,
):
    """Parse one UTF-8 JSON line/document strictly without touching Python json.loads."""
    return _Parser(raw, max_depth, max_string_bytes, max_int_digits).parse()
