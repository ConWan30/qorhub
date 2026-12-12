"""Stdlib-only strict JSON parser, RFC 8785 JCS serializer, and key-id validation."""

from __future__ import annotations

import hashlib

from .constants import (
    BAD_KEY_ID,
    BOM_FORBIDDEN,
    CR_FORBIDDEN,
    DUPLICATE_KEY,
    FLOAT_FORBIDDEN,
    INT_OUT_OF_RANGE,
    JSON_PARSE_ERROR,
    KEY_ID_FORMAT,
    KEY_ID_RE,
    MAX_INT_DIGITS,
    MAX_JSON_DEPTH,
    MAX_STRING_BYTES,
    NAN_OR_INFINITY_FORBIDDEN,
    NEGATIVE_ZERO_FORBIDDEN,
    NON_CANONICAL_BYTES,
    SAFE_INT_MAX,
    ContractError,
)

StrictJcsError = ContractError

_WHITESPACE = frozenset({0x20, 0x09, 0x0A})  # 0x0D (CR) is explicitly forbidden
_HEX = frozenset(b"0123456789abcdefABCDEF")
_DIGITS = frozenset(b"0123456789")
_SIMPLE_ESCAPES = {
    0x22: '"',
    0x5C: "\\",
    0x2F: "/",
    0x62: "\b",
    0x66: "\f",
    0x6E: "\n",
    0x72: "\r",
    0x74: "\t",
}


def json_pointer(parts: list[str | int] | tuple[str | int, ...]) -> str:
    """Encode an RFC 6901 JSON Pointer from path segments."""
    if not parts:
        return ""
    return "".join("/" + str(p).replace("~", "~0").replace("/", "~1") for p in parts)


def _jcs_escape_str(s: str) -> str:
    """Escape a Python str per RFC 8785 (JCS) / RFC 8259."""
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


def jcs_dumps(value: object, *, _path: tuple[str | int, ...] = ()) -> str:
    """Serialize float-free JSON values using RFC 8785 (UTF-16-BE key sort, no spacing)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) > SAFE_INT_MAX:
            raise ContractError(
                INT_OUT_OF_RANGE,
                json_pointer(_path),
                f"integer {value} outside I-JSON safe range +/-{SAFE_INT_MAX}",
            )
        return str(value)
    if isinstance(value, float):
        raise ContractError(FLOAT_FORBIDDEN, json_pointer(_path), "float values are forbidden")
    if isinstance(value, str):
        return _jcs_escape_str(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(jcs_dumps(item, _path=(*_path, i)) for i, item in enumerate(value)) + "]"
    if isinstance(value, dict):
        for k in value:
            if not isinstance(k, str):
                raise ContractError(
                    JSON_PARSE_ERROR,
                    json_pointer(_path),
                    f"object keys must be strings, got {type(k).__name__}",
                )
        keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        return (
            "{"
            + ",".join(
                _jcs_escape_str(k) + ":" + jcs_dumps(value[k], _path=(*_path, k))
                for k in keys
            )
            + "}"
        )
    raise ContractError(
        JSON_PARSE_ERROR,
        json_pointer(_path),
        f"unsupported JSON value type: {type(value).__name__}",
    )


def jcs_bytes(value: object) -> bytes:
    """Encode jcs_dumps(value) as UTF-8 bytes."""
    return jcs_dumps(value).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase 64-char hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def validate_key_id(key_id: object, *, field_path: str = "/key_id") -> str:
    """Validate that key_id matches 'ed25519:<64-hex>'."""
    if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
        raise ContractError(BAD_KEY_ID, field_path, f"key_id must match {KEY_ID_FORMAT}")
    return key_id


class _StrictParser:
    def __init__(
        self,
        raw: bytes,
        max_depth: int,
        max_string_bytes: int,
        max_int_digits: int,
    ) -> None:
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
                raise ContractError(CR_FORBIDDEN, "", "CR byte (0x0D) is forbidden")
            if b in _WHITESPACE:
                p += 1
            else:
                break
        self.pos = p

    def parse(self) -> object:
        if self.raw.startswith(b"\xef\xbb\xbf"):
            raise ContractError(BOM_FORBIDDEN, "", "UTF-8 BOM is forbidden")
        if b"\r" in self.raw:
            raise ContractError(CR_FORBIDDEN, "", "CR byte (0x0D) is forbidden")
        try:
            self.raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ContractError(JSON_PARSE_ERROR, "", f"invalid UTF-8: {exc}") from exc

        self._skip_ws()
        if self.pos >= self.n:
            raise ContractError(JSON_PARSE_ERROR, "", "empty JSON input")
        val = self._parse_value([], 0)
        self._skip_ws()
        if self.pos != self.n:
            raise ContractError(JSON_PARSE_ERROR, "", "trailing data after JSON value")
        return val

    def _parse_value(self, path: list[str | int], depth: int) -> object:
        self._skip_ws()
        if self.pos >= self.n:
            raise ContractError(JSON_PARSE_ERROR, json_pointer(path), "unexpected end of input")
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
        if b in (0x4E, 0x49):  # NaN / Infinity
            if self.raw[self.pos : self.pos + 3] == b"NaN" or self.raw[self.pos : self.pos + 8] == b"Infinity":
                raise ContractError(
                    NAN_OR_INFINITY_FORBIDDEN,
                    json_pointer(path),
                    "NaN and Infinity are forbidden",
                )
            raise ContractError(JSON_PARSE_ERROR, json_pointer(path), "invalid literal")
        if b == 0x2B:  # '+'
            raise ContractError(JSON_PARSE_ERROR, json_pointer(path), "leading '+' is forbidden")
        if b == 0x2D or b in _DIGITS:
            return self._parse_number(path)
        raise ContractError(JSON_PARSE_ERROR, json_pointer(path), f"unexpected byte 0x{b:02x}")

    def _parse_literal(self, expected: bytes, value: object, path: list[str | int]) -> object:
        end = self.pos + len(expected)
        if self.raw[self.pos : end] != expected:
            raise ContractError(JSON_PARSE_ERROR, json_pointer(path), "invalid literal")
        self.pos = end
        return value

    def _parse_object(self, path: list[str | int], depth: int) -> dict[str, object]:
        if depth > self.max_depth:
            raise ContractError(
                JSON_PARSE_ERROR, json_pointer(path), f"nesting depth exceeds {self.max_depth}"
            )
        self.pos += 1  # '{'
        self._skip_ws()
        obj: dict[str, object] = {}
        if self.pos < self.n and self.raw[self.pos] == 0x7D:
            self.pos += 1
            return obj
        while True:
            self._skip_ws()
            if self.pos >= self.n or self.raw[self.pos] != 0x22:
                raise ContractError(JSON_PARSE_ERROR, json_pointer(path), "expected string key in object")
            key = self._parse_string(path)
            key_path = path + [key]
            if key in obj:
                raise ContractError(DUPLICATE_KEY, json_pointer(key_path), f"duplicate key {key!r}")
            self._skip_ws()
            if self.pos >= self.n or self.raw[self.pos] != 0x3A:
                raise ContractError(JSON_PARSE_ERROR, json_pointer(key_path), "expected ':' after key")
            self.pos += 1
            obj[key] = self._parse_value(key_path, depth)
            self._skip_ws()
            if self.pos >= self.n:
                raise ContractError(JSON_PARSE_ERROR, json_pointer(path), "unterminated object")
            sep = self.raw[self.pos]
            if sep == 0x7D:
                self.pos += 1
                return obj
            if sep != 0x2C:
                raise ContractError(JSON_PARSE_ERROR, json_pointer(path), "expected ',' or '}' in object")
            self.pos += 1

    def _parse_array(self, path: list[str | int], depth: int) -> list[object]:
        if depth > self.max_depth:
            raise ContractError(
                JSON_PARSE_ERROR, json_pointer(path), f"nesting depth exceeds {self.max_depth}"
            )
        self.pos += 1  # '['
        self._skip_ws()
        arr: list[object] = []
        if self.pos < self.n and self.raw[self.pos] == 0x5D:
            self.pos += 1
            return arr
        idx = 0
        while True:
            arr.append(self._parse_value(path + [idx], depth))
            idx += 1
            self._skip_ws()
            if self.pos >= self.n:
                raise ContractError(JSON_PARSE_ERROR, json_pointer(path), "unterminated array")
            sep = self.raw[self.pos]
            if sep == 0x5D:
                self.pos += 1
                return arr
            if sep != 0x2C:
                raise ContractError(JSON_PARSE_ERROR, json_pointer(path), "expected ',' or ']' in array")
            self.pos += 1

    def _parse_string(self, path: list[str | int]) -> str:
        ptr = json_pointer(path)
        self.pos += 1  # opening '"'
        chars: list[str] = []
        raw = self.raw
        n = self.n
        out_bytes = 0

        def _append_char(ch: str) -> None:
            nonlocal out_bytes
            out_bytes += len(ch.encode("utf-8"))
            if out_bytes > self.max_string_bytes:
                raise ContractError(
                    JSON_PARSE_ERROR, ptr, f"string exceeds {self.max_string_bytes} bytes"
                )
            chars.append(ch)

        while self.pos < n:
            b = raw[self.pos]
            if b == 0x22:
                self.pos += 1
                return "".join(chars)
            if b < 0x20:
                raise ContractError(JSON_PARSE_ERROR, ptr, f"unescaped control byte 0x{b:02x}")
            if b == 0x5C:  # '\'
                self.pos += 1
                if self.pos >= n:
                    raise ContractError(JSON_PARSE_ERROR, ptr, "unterminated escape")
                esc = raw[self.pos]
                self.pos += 1
                if esc in _SIMPLE_ESCAPES:
                    _append_char(_SIMPLE_ESCAPES[esc])
                elif esc == 0x75:  # 'u'
                    cp = self._read_hex4(ptr)
                    if 0xD800 <= cp <= 0xDBFF:
                        if (
                            self.pos + 2 > n
                            or raw[self.pos] != 0x5C
                            or raw[self.pos + 1] != 0x75
                        ):
                            raise ContractError(JSON_PARSE_ERROR, ptr, "lone high surrogate")
                        self.pos += 2
                        low = self._read_hex4(ptr)
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise ContractError(JSON_PARSE_ERROR, ptr, "invalid low surrogate")
                        scalar = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00))
                        _append_char(chr(scalar))
                    elif 0xDC00 <= cp <= 0xDFFF:
                        raise ContractError(JSON_PARSE_ERROR, ptr, "lone low surrogate")
                    else:
                        _append_char(chr(cp))
                else:
                    raise ContractError(JSON_PARSE_ERROR, ptr, f"invalid escape \\x{esc:02x}")
            elif b < 0x80:
                self.pos += 1
                _append_char(chr(b))
            else:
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
                    raise ContractError(
                        JSON_PARSE_ERROR, ptr, f"string exceeds {self.max_string_bytes} bytes"
                    )
                chars.append(seg.decode("utf-8"))
        raise ContractError(JSON_PARSE_ERROR, ptr, "unterminated string")

    def _read_hex4(self, ptr: str) -> int:
        if self.pos + 4 > self.n:
            raise ContractError(JSON_PARSE_ERROR, ptr, "truncated \\uXXXX escape")
        seg = self.raw[self.pos : self.pos + 4]
        for b in seg:
            if b not in _HEX:
                raise ContractError(JSON_PARSE_ERROR, ptr, "non-hex digit in \\uXXXX")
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
                raise ContractError(
                    NAN_OR_INFINITY_FORBIDDEN, ptr, "-Infinity is forbidden"
                )
            if self.pos >= n or raw[self.pos] not in _DIGITS:
                raise ContractError(JSON_PARSE_ERROR, ptr, "expected digit after '-'")
        digit_start = self.pos
        while self.pos < n and raw[self.pos] in _DIGITS:
            self.pos += 1
            if self.pos - digit_start > self.max_int_digits:
                raise ContractError(
                    INT_OUT_OF_RANGE, ptr, f"integer exceeds {self.max_int_digits} digits"
                )
        if self.pos < n and raw[self.pos] in (0x2E, 0x65, 0x45):  # '.', 'e', 'E'
            raise ContractError(FLOAT_FORBIDDEN, ptr, "floats and exponents are forbidden")
        digits = raw[digit_start : self.pos]
        if len(digits) > 1 and digits[0] == 0x30:
            raise ContractError(JSON_PARSE_ERROR, ptr, "leading zero in JSON integer")
        if neg and digits == b"0":
            raise ContractError(NEGATIVE_ZERO_FORBIDDEN, ptr, "-0 is forbidden")
        val = int(raw[start : self.pos].decode("ascii"))
        if abs(val) > SAFE_INT_MAX:
            raise ContractError(
                INT_OUT_OF_RANGE,
                ptr,
                f"integer {val} outside I-JSON safe range +/-{SAFE_INT_MAX}",
            )
        return val


def parse_strict_json_bytes(
    raw: bytes,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_string_bytes: int = MAX_STRING_BYTES,
    max_int_digits: int = MAX_INT_DIGITS,
) -> object:
    """Parse UTF-8 JSON bytes strictly without json.loads (no BOM, CR, floats, or dup keys)."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ContractError(JSON_PARSE_ERROR, "", "input must be bytes")
    return _StrictParser(bytes(raw), max_depth, max_string_bytes, max_int_digits).parse()


def parse_canonical_jcs_bytes(raw: bytes) -> object:
    """Parse strict JSON bytes and require byte-for-byte equality with RFC 8785 JCS."""
    parsed = parse_strict_json_bytes(raw)
    canonical = jcs_bytes(parsed)
    if bytes(raw) != canonical:
        raise ContractError(
            NON_CANONICAL_BYTES,
            "",
            "input bytes do not match canonical RFC 8785 JCS form",
        )
    return parsed


def is_canonical_jcs(raw: bytes) -> bool:
    """Return True if raw bytes are valid strict-JSON and canonical RFC 8785 JCS."""
    try:
        parse_canonical_jcs_bytes(raw)
        return True
    except ContractError:
        return False
