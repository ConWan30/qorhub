"""Pure-stdlib RFC 8785 JCS serializer, strict JSON parser, verdict map, and vector runner."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

BYTE_RULE_ID = "jcs-strict-v1"
KEY_ID_FORMAT = "ed25519:<64-hex>"

EXIT_ACCEPT = 0
EXIT_REFUSE = 1
EXIT_ERROR = 2

VERDICTS: tuple[str, ...] = (
    "ACCEPT",
    "HOLD",
    "REFUSE",
    "REJECT",
    "INCOMPLETE",
    "PARTIAL",
    "ERROR",
)
VERDICT_SET: frozenset[str] = frozenset(VERDICTS)

VERDICT_MAP: dict[str, str] = {
    "0": "ACCEPT",
    "1": "REFUSE",
    "2": "ERROR",
}

HOP_ALLOWED_ROLE_CLASSES: tuple[str, ...] = (
    "BROKER",
    "GATE",
    "RUNNER",
    "MANAGER",
    "TEST_AUTHOR",
    "BUILDER",
    "REVIEWER",
    "ARBITER",
)

SAFE_INT_MAX = (1 << 53) - 1
MAX_JSON_DEPTH = 32
MAX_STRING_BYTES = 65536
MAX_INT_DIGITS = 16

KEY_ID_RE = re.compile(r"\Aed25519:[0-9a-f]{64}\Z")
SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
GIT_SHA1_RE = re.compile(r"\A[0-9a-f]{40}\Z")
HOP_INPUT_HEAD_RE = re.compile(r"\A(?:(?:0|[1-9][0-9]*):)?[0-9a-f]{64}\Z")
EXIT_CODE_STR_RE = re.compile(r"\A(?:0|-?[1-9][0-9]{0,5})\Z")

FLOAT_FORBIDDEN = "FLOAT_FORBIDDEN"
CR_FORBIDDEN = "CR_FORBIDDEN"
BOM_FORBIDDEN = "BOM_FORBIDDEN"
DUPLICATE_KEY = "DUPLICATE_KEY"
NON_CANONICAL_BYTES = "NON_CANONICAL_BYTES"
BAD_KEY_ID = "BAD_KEY_ID"
JSON_PARSE_ERROR = "JSON_PARSE_ERROR"
INT_OUT_OF_RANGE = "INT_OUT_OF_RANGE"
NEGATIVE_ZERO_FORBIDDEN = "NEGATIVE_ZERO_FORBIDDEN"
NAN_OR_INFINITY_FORBIDDEN = "NAN_OR_INFINITY_FORBIDDEN"
VERDICT_UNMAPPED_EXIT = "VERDICT_UNMAPPED_EXIT"
CONTRACT_BAD_EXIT_CODE = "CONTRACT_BAD_EXIT_CODE"
CONTRACT_BAD_VERDICT = "CONTRACT_BAD_VERDICT"
CONTRACT_SCHEMA_INVALID = "CONTRACT_SCHEMA_INVALID"
INTERFACE_CONTRACT_PIN_INVALID = "INTERFACE_CONTRACT_PIN_INVALID"
INTERFACE_CONTRACT_PIN_EXPIRED = "INTERFACE_CONTRACT_PIN_EXPIRED"
INTERFACE_ROLE_KEY_MISMATCH = "INTERFACE_ROLE_KEY_MISMATCH"
VECTORS_MISMATCH = "VECTORS_MISMATCH"
LOG_INVALID = "LOG_INVALID"

_WHITESPACE = frozenset({0x20, 0x09, 0x0A})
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


class ToolsError(ValueError):
    """Structured fail-closed error for JCS, verdict mapping, and log fingerprinting."""

    def __init__(self, code: str, field_path: str, message: str) -> None:
        super().__init__(f"{code} ({field_path or '/'}): {message}")
        self.code = code
        self.field_path = field_path
        self.message = message


def json_pointer(parts: list[str | int] | tuple[str | int, ...]) -> str:
    """Encode an RFC 6901 JSON Pointer from path segments."""
    if not parts:
        return ""
    return "".join("/" + str(p).replace("~", "~0").replace("/", "~1") for p in parts)


def sha256_hex(data: bytes) -> str:
    """Return lowercase 64-char hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def _jcs_escape_str(value: str) -> str:
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0D:
            out.append("\\r")
        elif code == 0x09:
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs_dumps(
    value: object,
    *,
    indent: int | None = None,
    _level: int = 0,
    _path: tuple[str | int, ...] = (),
) -> str:
    """Serialize float-free JSON values using RFC 8785 (UTF-16-BE key sort)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) > SAFE_INT_MAX:
            raise ToolsError(
                INT_OUT_OF_RANGE,
                json_pointer(_path),
                f"integer {value} outside I-JSON safe range +/-{SAFE_INT_MAX}",
            )
        return str(value)
    if isinstance(value, float):
        raise ToolsError(FLOAT_FORBIDDEN, json_pointer(_path), "float values are forbidden")
    if isinstance(value, str):
        return _jcs_escape_str(value)
    if isinstance(value, (list, tuple)):
        if not value:
            return "[]"
        items = [
            jcs_dumps(item, indent=indent, _level=_level + 1, _path=(*_path, idx))
            for idx, item in enumerate(value)
        ]
        if indent is None:
            return "[" + ",".join(items) + "]"
        pad = " " * (indent * (_level + 1))
        end_pad = " " * (indent * _level)
        return "[\n" + ",\n".join(pad + item for item in items) + "\n" + end_pad + "]"
    if isinstance(value, dict):
        for k in value:
            if not isinstance(k, str):
                raise ToolsError(
                    JSON_PARSE_ERROR,
                    json_pointer(_path),
                    f"object keys must be strings, got {type(k).__name__}",
                )
        if not value:
            return "{}"
        keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        if indent is None:
            return (
                "{"
                + ",".join(
                    _jcs_escape_str(k)
                    + ":"
                    + jcs_dumps(value[k], indent=None, _level=_level + 1, _path=(*_path, k))
                    for k in keys
                )
                + "}"
            )
        pad = " " * (indent * (_level + 1))
        end_pad = " " * (indent * _level)
        lines = [
            pad
            + _jcs_escape_str(k)
            + ": "
            + jcs_dumps(value[k], indent=indent, _level=_level + 1, _path=(*_path, k))
            for k in keys
        ]
        return "{\n" + ",\n".join(lines) + "\n" + end_pad + "}"
    raise ToolsError(
        JSON_PARSE_ERROR,
        json_pointer(_path),
        f"unsupported JSON value type: {type(value).__name__}",
    )


def jcs_bytes(value: object) -> bytes:
    """Encode jcs_dumps(value) as canonical RFC 8785 UTF-8 bytes."""
    return jcs_dumps(value).encode("utf-8")


def validate_key_id(key_id: object, *, field_path: str = "/key_id") -> str:
    """Validate that key_id matches 'ed25519:<64-hex>'."""
    if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
        raise ToolsError(BAD_KEY_ID, field_path, f"key_id must match {KEY_ID_FORMAT}")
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
                raise ToolsError(CR_FORBIDDEN, "", "CR byte (0x0D) is forbidden")
            if b in _WHITESPACE:
                p += 1
            else:
                break
        self.pos = p

    def parse(self) -> object:
        if self.raw.startswith(b"\xef\xbb\xbf"):
            raise ToolsError(BOM_FORBIDDEN, "", "UTF-8 BOM is forbidden")
        if b"\r" in self.raw:
            raise ToolsError(CR_FORBIDDEN, "", "CR byte (0x0D) is forbidden")
        try:
            self.raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ToolsError(JSON_PARSE_ERROR, "", f"invalid UTF-8: {exc}") from exc

        self._skip_ws()
        if self.pos >= self.n:
            raise ToolsError(JSON_PARSE_ERROR, "", "empty JSON input")
        val = self._parse_value([], 0)
        self._skip_ws()
        if self.pos != self.n:
            raise ToolsError(JSON_PARSE_ERROR, "", "trailing data after JSON value")
        return val

    def _parse_value(self, path: list[str | int], depth: int) -> object:
        self._skip_ws()
        if self.pos >= self.n:
            raise ToolsError(JSON_PARSE_ERROR, json_pointer(path), "unexpected end of input")
        b = self.raw[self.pos]
        if b == 0x7B:
            return self._parse_object(path, depth + 1)
        if b == 0x5B:
            return self._parse_array(path, depth + 1)
        if b == 0x22:
            return self._parse_string(path)
        if b == 0x74:
            return self._parse_literal(b"true", True, path)
        if b == 0x66:
            return self._parse_literal(b"false", False, path)
        if b == 0x6E:
            return self._parse_literal(b"null", None, path)
        if b in (0x4E, 0x49):
            if (
                self.raw[self.pos : self.pos + 3] == b"NaN"
                or self.raw[self.pos : self.pos + 8] == b"Infinity"
            ):
                raise ToolsError(
                    NAN_OR_INFINITY_FORBIDDEN,
                    json_pointer(path),
                    "NaN and Infinity are forbidden",
                )
            raise ToolsError(JSON_PARSE_ERROR, json_pointer(path), "invalid literal")
        if b == 0x2B:
            raise ToolsError(JSON_PARSE_ERROR, json_pointer(path), "leading '+' is forbidden")
        if b == 0x2D or b in _DIGITS:
            return self._parse_number(path)
        raise ToolsError(JSON_PARSE_ERROR, json_pointer(path), f"unexpected byte 0x{b:02x}")

    def _parse_literal(self, expected: bytes, value: object, path: list[str | int]) -> object:
        end = self.pos + len(expected)
        if self.raw[self.pos : end] != expected:
            raise ToolsError(JSON_PARSE_ERROR, json_pointer(path), "invalid literal")
        self.pos = end
        return value

    def _parse_object(self, path: list[str | int], depth: int) -> dict[str, object]:
        if depth > self.max_depth:
            raise ToolsError(
                JSON_PARSE_ERROR, json_pointer(path), f"nesting depth exceeds {self.max_depth}"
            )
        self.pos += 1
        self._skip_ws()
        obj: dict[str, object] = {}
        if self.pos < self.n and self.raw[self.pos] == 0x7D:
            self.pos += 1
            return obj
        while True:
            self._skip_ws()
            if self.pos >= self.n or self.raw[self.pos] != 0x22:
                raise ToolsError(JSON_PARSE_ERROR, json_pointer(path), "expected string key in object")
            key = self._parse_string(path)
            key_path = path + [key]
            if key in obj:
                raise ToolsError(DUPLICATE_KEY, json_pointer(key_path), f"duplicate key {key!r}")
            self._skip_ws()
            if self.pos >= self.n or self.raw[self.pos] != 0x3A:
                raise ToolsError(JSON_PARSE_ERROR, json_pointer(key_path), "expected ':' after key")
            self.pos += 1
            obj[key] = self._parse_value(key_path, depth)
            self._skip_ws()
            if self.pos >= self.n:
                raise ToolsError(JSON_PARSE_ERROR, json_pointer(path), "unterminated object")
            sep = self.raw[self.pos]
            if sep == 0x7D:
                self.pos += 1
                return obj
            if sep != 0x2C:
                raise ToolsError(JSON_PARSE_ERROR, json_pointer(path), "expected ',' or '}' in object")
            self.pos += 1

    def _parse_array(self, path: list[str | int], depth: int) -> list[object]:
        if depth > self.max_depth:
            raise ToolsError(
                JSON_PARSE_ERROR, json_pointer(path), f"nesting depth exceeds {self.max_depth}"
            )
        self.pos += 1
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
                raise ToolsError(JSON_PARSE_ERROR, json_pointer(path), "unterminated array")
            sep = self.raw[self.pos]
            if sep == 0x5D:
                self.pos += 1
                return arr
            if sep != 0x2C:
                raise ToolsError(JSON_PARSE_ERROR, json_pointer(path), "expected ',' or ']' in array")
            self.pos += 1

    def _parse_string(self, path: list[str | int]) -> str:
        ptr = json_pointer(path)
        self.pos += 1
        chars: list[str] = []
        raw = self.raw
        n = self.n
        out_bytes = 0

        def _append_char(ch: str) -> None:
            nonlocal out_bytes
            out_bytes += len(ch.encode("utf-8"))
            if out_bytes > self.max_string_bytes:
                raise ToolsError(
                    JSON_PARSE_ERROR, ptr, f"string exceeds {self.max_string_bytes} bytes"
                )
            chars.append(ch)

        while self.pos < n:
            b = raw[self.pos]
            if b == 0x22:
                self.pos += 1
                return "".join(chars)
            if b < 0x20:
                raise ToolsError(JSON_PARSE_ERROR, ptr, f"unescaped control byte 0x{b:02x}")
            if b == 0x5C:
                self.pos += 1
                if self.pos >= n:
                    raise ToolsError(JSON_PARSE_ERROR, ptr, "unterminated escape")
                esc = raw[self.pos]
                self.pos += 1
                if esc in _SIMPLE_ESCAPES:
                    _append_char(_SIMPLE_ESCAPES[esc])
                elif esc == 0x75:
                    cp = self._read_hex4(ptr)
                    if 0xD800 <= cp <= 0xDBFF:
                        if (
                            self.pos + 2 > n
                            or raw[self.pos] != 0x5C
                            or raw[self.pos + 1] != 0x75
                        ):
                            raise ToolsError(JSON_PARSE_ERROR, ptr, "lone high surrogate")
                        self.pos += 2
                        low = self._read_hex4(ptr)
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise ToolsError(JSON_PARSE_ERROR, ptr, "invalid low surrogate")
                        scalar = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00))
                        _append_char(chr(scalar))
                    elif 0xDC00 <= cp <= 0xDFFF:
                        raise ToolsError(JSON_PARSE_ERROR, ptr, "lone low surrogate")
                    else:
                        _append_char(chr(cp))
                else:
                    raise ToolsError(JSON_PARSE_ERROR, ptr, f"invalid escape \\x{esc:02x}")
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
                    raise ToolsError(
                        JSON_PARSE_ERROR, ptr, f"string exceeds {self.max_string_bytes} bytes"
                    )
                chars.append(seg.decode("utf-8"))
        raise ToolsError(JSON_PARSE_ERROR, ptr, "unterminated string")

    def _read_hex4(self, ptr: str) -> int:
        if self.pos + 4 > self.n:
            raise ToolsError(JSON_PARSE_ERROR, ptr, "truncated \\uXXXX escape")
        seg = self.raw[self.pos : self.pos + 4]
        for b in seg:
            if b not in _HEX:
                raise ToolsError(JSON_PARSE_ERROR, ptr, "non-hex digit in \\uXXXX")
        self.pos += 4
        return int(seg.decode("ascii"), 16)

    def _parse_number(self, path: list[str | int]) -> int:
        ptr = json_pointer(path)
        start = self.pos
        raw = self.raw
        n = self.n
        neg = False
        if raw[self.pos] == 0x2D:
            neg = True
            self.pos += 1
            if raw[self.pos : self.pos + 8] == b"Infinity":
                raise ToolsError(NAN_OR_INFINITY_FORBIDDEN, ptr, "-Infinity is forbidden")
            if self.pos >= n or raw[self.pos] not in _DIGITS:
                raise ToolsError(JSON_PARSE_ERROR, ptr, "expected digit after '-'")
        digit_start = self.pos
        while self.pos < n and raw[self.pos] in _DIGITS:
            self.pos += 1
            if self.pos - digit_start > self.max_int_digits:
                raise ToolsError(
                    INT_OUT_OF_RANGE, ptr, f"integer exceeds {self.max_int_digits} digits"
                )
        if self.pos < n and raw[self.pos] in (0x2E, 0x65, 0x45):
            raise ToolsError(FLOAT_FORBIDDEN, ptr, "floats and exponents are forbidden")
        digits = raw[digit_start : self.pos]
        if len(digits) > 1 and digits[0] == 0x30:
            raise ToolsError(JSON_PARSE_ERROR, ptr, "leading zero in JSON integer")
        if neg and digits == b"0":
            raise ToolsError(NEGATIVE_ZERO_FORBIDDEN, ptr, "-0 is forbidden")
        val = int(raw[start : self.pos].decode("ascii"))
        if abs(val) > SAFE_INT_MAX:
            raise ToolsError(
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
        raise ToolsError(JSON_PARSE_ERROR, "", "input must be bytes")
    return _StrictParser(bytes(raw), max_depth, max_string_bytes, max_int_digits).parse()


def parse_canonical_jcs_bytes(raw: bytes) -> object:
    """Parse strict JSON bytes and require byte-for-byte equality with RFC 8785 JCS."""
    parsed = parse_strict_json_bytes(raw)
    canonical = jcs_bytes(parsed)
    if bytes(raw) != canonical:
        raise ToolsError(
            NON_CANONICAL_BYTES,
            "",
            "input bytes do not match canonical RFC 8785 JCS form",
        )
    return parsed


def map_verdict(verdict_map: dict[str, str], exit_code: int) -> str:
    """Map an integer exit code through verdict_map; fail closed on invalid or unmapped codes."""
    if not isinstance(verdict_map, dict) or not verdict_map:
        raise ToolsError(CONTRACT_BAD_EXIT_CODE, "/verdict_map", "verdict_map must be non-empty")
    if isinstance(exit_code, bool) or not isinstance(exit_code, int):
        raise ToolsError(CONTRACT_BAD_EXIT_CODE, "/exit_code", "exit_code must be an integer")
    key = str(exit_code)
    if not EXIT_CODE_STR_RE.fullmatch(key):
        raise ToolsError(CONTRACT_BAD_EXIT_CODE, "/exit_code", f"invalid exit_code {exit_code!r}")
    if key not in verdict_map:
        raise ToolsError(
            VERDICT_UNMAPPED_EXIT,
            f"/verdict_map/{key}",
            f"exit code {exit_code} is not mapped in verdict_map",
        )
    verdict = verdict_map[key]
    if not isinstance(verdict, str) or verdict not in VERDICT_SET:
        raise ToolsError(
            CONTRACT_BAD_VERDICT,
            f"/verdict_map/{key}",
            f"unrecognized verdict {verdict!r}",
        )
    return verdict


def verdict_for_exit_code(exit_code: int) -> str:
    """Map a qorhub_tools exit code via the shared VERDICT_MAP."""
    return map_verdict(VERDICT_MAP, exit_code)


def exit_code_for_verdict(verdict: str) -> int:
    """Return the native qorhub_tools exit code for a mapped shared verdict."""
    if not isinstance(verdict, str) or verdict not in VERDICT_SET:
        raise ToolsError(CONTRACT_BAD_VERDICT, "/verdict", f"unrecognized verdict {verdict!r}")
    for code_str, mapped in VERDICT_MAP.items():
        if mapped == verdict:
            return int(code_str)
    raise ToolsError(
        VERDICT_UNMAPPED_EXIT,
        "/verdict",
        f"verdict {verdict!r} is not mapped in qorhub_tools VERDICT_MAP",
    )


def _check_pin_not_expired(valid_until_ms: object, now_ms: object) -> None:
    if isinstance(valid_until_ms, bool) or not isinstance(valid_until_ms, int) or valid_until_ms < 0 or valid_until_ms > SAFE_INT_MAX:
        raise ToolsError(INTERFACE_CONTRACT_PIN_INVALID, "/valid_until_ms", "expected uint64")
    if isinstance(now_ms, bool) or not isinstance(now_ms, int) or now_ms < 0 or now_ms > SAFE_INT_MAX:
        raise ToolsError(INTERFACE_CONTRACT_PIN_INVALID, "/now_ms", "expected uint64")
    if now_ms > valid_until_ms:
        raise ToolsError(
            INTERFACE_CONTRACT_PIN_EXPIRED,
            "/valid_until_ms",
            f"contract_pin expired: clock {now_ms} > valid_until_ms {valid_until_ms}",
        )


def _evaluate_vector(vec: dict[str, Any]) -> dict[str, Any]:
    vid = vec["id"]
    kind = vec["kind"]

    if kind == "jcs_canon":
        raw = bytes.fromhex(vec["input_hex"])
        try:
            out_bytes = jcs_bytes(parse_strict_json_bytes(raw))
        except ToolsError as exc:
            return {"id": vid, "status": "REFUSE", "code": exc.code, "output_sha256": None, "verdict": None}
        return {"id": vid, "status": "ACCEPT", "code": "OK", "output_sha256": sha256_hex(out_bytes), "verdict": None}

    if kind == "jcs_strict_bytes":
        raw = bytes.fromhex(vec["input_hex"])
        try:
            parse_canonical_jcs_bytes(raw)
        except ToolsError as exc:
            return {"id": vid, "status": "REFUSE", "code": exc.code, "output_sha256": None, "verdict": None}
        return {"id": vid, "status": "ACCEPT", "code": "OK", "output_sha256": sha256_hex(raw), "verdict": None}

    if kind == "key_id_check":
        try:
            validate_key_id(vec["key_id"])
        except ToolsError as exc:
            return {"id": vid, "status": "REFUSE", "code": exc.code, "output_sha256": None, "verdict": None}
        return {
            "id": vid,
            "status": "ACCEPT",
            "code": "OK",
            "output_sha256": sha256_hex(vec["key_id"].encode("utf-8")),
            "verdict": None,
        }

    if kind == "verdict_map_check":
        try:
            verdict = map_verdict(vec["verdict_map"], vec["exit_code"])
        except ToolsError as exc:
            return {"id": vid, "status": "REFUSE", "code": exc.code, "output_sha256": None, "verdict": None}
        return {"id": vid, "status": "ACCEPT", "code": "OK", "output_sha256": None, "verdict": verdict}

    if kind == "pin_expiry_check":
        try:
            if "valid_until_ms" not in vec:
                raise ToolsError(INTERFACE_CONTRACT_PIN_INVALID, "/valid_until_ms", "missing valid_until_ms")
            if "now_ms" not in vec:
                raise ToolsError(INTERFACE_CONTRACT_PIN_INVALID, "/now_ms", "missing now_ms")
            _check_pin_not_expired(vec["valid_until_ms"], vec["now_ms"])
        except ToolsError as exc:
            return {"id": vid, "status": "REFUSE", "code": exc.code, "output_sha256": None, "verdict": None}
        return {"id": vid, "status": "ACCEPT", "code": "OK", "output_sha256": None, "verdict": None}

    if kind == "hop_role_check":
        role = vec.get("role")
        if not isinstance(role, str) or role not in HOP_ALLOWED_ROLE_CLASSES:
            return {
                "id": vid,
                "status": "REFUSE",
                "code": INTERFACE_ROLE_KEY_MISMATCH,
                "output_sha256": None,
                "verdict": None,
            }
        return {"id": vid, "status": "ACCEPT", "code": "OK", "output_sha256": None, "verdict": None}

    raise ToolsError(CONTRACT_SCHEMA_INVALID, f"/vectors/{vid}/kind", f"unknown vector kind {kind!r}")


def run_conformance_vectors(vectors_path: str | Path, pin_path: str | Path) -> dict[str, Any]:
    """Run D3 conformance vectors using qorhub_tools JCS/verdict primitives and verify the pin."""
    if pin_path is None or not str(pin_path).strip() or str(pin_path).strip().lower() == "none":
        raise ToolsError(VECTORS_MISMATCH, "/pin", "pin_path is required")
    raw = Path(vectors_path).read_bytes()
    doc = parse_canonical_jcs_bytes(raw)
    if not isinstance(doc, dict) or doc.get("schema") != "qorhub.vectors.v0":
        raise ToolsError(CONTRACT_SCHEMA_INVALID, "/schema", "vectors schema must be 'qorhub.vectors.v0'")
    vectors = doc.get("vectors")
    if not isinstance(vectors, list) or not vectors:
        raise ToolsError(CONTRACT_SCHEMA_INVALID, "/vectors", "vectors must be non-empty")

    results: list[dict[str, Any]] = []
    passed = 0
    mismatches: list[str] = []
    for vec in vectors:
        actual = _evaluate_vector(vec)
        results.append(actual)
        exp = vec["expected"]
        if (
            actual["status"] == exp["status"]
            and actual["code"] == exp["code"]
            and actual["output_sha256"] == exp["output_sha256"]
            and actual["verdict"] == exp["verdict"]
        ):
            passed += 1
        else:
            mismatches.append(f"{vec['id']}: expected {exp}, got {actual}")
    if mismatches:
        raise ToolsError(VECTORS_MISMATCH, "/results", "; ".join(mismatches))

    result_doc = {
        "schema": "qorhub.vectors.result.v0",
        "vectors_schema": "qorhub.vectors.v0",
        "vectors_sha256": sha256_hex(raw),
        "byte_rule": BYTE_RULE_ID,
        "key_id_format": KEY_ID_FORMAT,
        "results": results,
    }
    result_bytes = jcs_bytes(result_doc)
    vectors_digest = sha256_hex(result_bytes)
    pin_digest = Path(pin_path).read_text(encoding="utf-8").strip()
    if not SHA256_RE.fullmatch(pin_digest):
        raise ToolsError(VECTORS_MISMATCH, "/pin", "pin digest must be 64 lowercase hex chars")
    if vectors_digest != pin_digest:
        raise ToolsError(
            VECTORS_MISMATCH,
            "/vectors_digest",
            f"computed vectors_digest {vectors_digest} != pinned {pin_digest}",
        )
    return {
        "result": result_doc,
        "result_bytes": result_bytes,
        "vectors_digest": vectors_digest,
        "passed": passed,
        "total": len(vectors),
        "pin_digest": pin_digest,
        "pin_match": True,
    }
