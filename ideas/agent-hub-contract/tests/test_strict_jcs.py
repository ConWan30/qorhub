"""Tests for strict JSON parsing, RFC 8785 JCS serialization, and key_id validation."""

from __future__ import annotations

import unittest

from qorhub_contract.constants import (
    BAD_KEY_ID,
    BOM_FORBIDDEN,
    CR_FORBIDDEN,
    DUPLICATE_KEY,
    FLOAT_FORBIDDEN,
    INT_OUT_OF_RANGE,
    JSON_PARSE_ERROR,
    NAN_OR_INFINITY_FORBIDDEN,
    NEGATIVE_ZERO_FORBIDDEN,
    NON_CANONICAL_BYTES,
    SAFE_INT_MAX,
    ContractError,
)
from qorhub_contract.strict_jcs import (
    is_canonical_jcs,
    jcs_bytes,
    jcs_dumps,
    parse_canonical_jcs_bytes,
    parse_strict_json_bytes,
    sha256_hex,
    validate_key_id,
)


class StrictJcsTests(unittest.TestCase):
    def test_utf16be_key_sort_surrogate_before_bmp_ffff(self) -> None:
        # In UTF-16-BE, U+10000 (\ud800\udc00) sorts before U+FFFF (\uffff).
        obj = {"\uffff": 1, "\U00010000": 2, "a": 3, "": 0}
        out = jcs_dumps(obj)
        self.assertEqual(out, '{"":0,"a":3,"\U00010000":2,"\uffff":1}')

    def test_escapes_and_unicode_preserved(self) -> None:
        obj = {"s": "\b\f\n\r\t\x01\"\\", "u": "café 日本語 €"}
        out = jcs_dumps(obj)
        self.assertEqual(out, '{"s":"\\b\\f\\n\\r\\t\\u0001\\"\\\\","u":"café 日本語 €"}')
        parsed = parse_canonical_jcs_bytes(out.encode("utf-8"))
        self.assertEqual(parsed, obj)

    def test_integer_bounds_and_bool_distinction(self) -> None:
        obj = {"max": SAFE_INT_MAX, "min": -SAFE_INT_MAX, "b": [True, False, None, 0, -1]}
        raw = jcs_bytes(obj)
        self.assertTrue(is_canonical_jcs(raw))
        self.assertEqual(parse_canonical_jcs_bytes(raw), obj)

        with self.assertRaises(ContractError) as ctx_hi:
            jcs_dumps({"x": SAFE_INT_MAX + 1})
        self.assertEqual(ctx_hi.exception.code, INT_OUT_OF_RANGE)

        with self.assertRaises(ContractError) as ctx_parse_hi:
            parse_strict_json_bytes(f'{{"x":{SAFE_INT_MAX + 1}}}'.encode("ascii"))
        self.assertEqual(ctx_parse_hi.exception.code, INT_OUT_OF_RANGE)

    def test_refuses_float_exp_nan_neg_zero(self) -> None:
        for payload in (b'{"a":1.5}', b'{"a":1.0}', b'{"a":1e2}', b'{"a":1E-1}'):
            with self.subTest(payload=payload):
                with self.assertRaises(ContractError) as ctx:
                    parse_strict_json_bytes(payload)
                self.assertEqual(ctx.exception.code, FLOAT_FORBIDDEN)

        with self.assertRaises(ContractError) as ctx_f:
            jcs_dumps({"a": 1.0})
        self.assertEqual(ctx_f.exception.code, FLOAT_FORBIDDEN)

        for payload in (b'{"a":NaN}', b'{"a":Infinity}', b'{"a":-Infinity}'):
            with self.subTest(payload=payload):
                with self.assertRaises(ContractError) as ctx:
                    parse_strict_json_bytes(payload)
                self.assertEqual(ctx.exception.code, NAN_OR_INFINITY_FORBIDDEN)

        with self.assertRaises(ContractError) as ctx_nz:
            parse_strict_json_bytes(b'{"a":-0}')
        self.assertEqual(ctx_nz.exception.code, NEGATIVE_ZERO_FORBIDDEN)

    def test_refuses_cr_bom_duplicate_key_and_non_canonical_bytes(self) -> None:
        with self.assertRaises(ContractError) as ctx_cr:
            parse_strict_json_bytes(b'{"a":1}\r\n')
        self.assertEqual(ctx_cr.exception.code, CR_FORBIDDEN)

        with self.assertRaises(ContractError) as ctx_bom:
            parse_strict_json_bytes(b'\xef\xbb\xbf{"a":1}')
        self.assertEqual(ctx_bom.exception.code, BOM_FORBIDDEN)

        with self.assertRaises(ContractError) as ctx_dup:
            parse_strict_json_bytes(b'{"a":1,"a":2}')
        self.assertEqual(ctx_dup.exception.code, DUPLICATE_KEY)

        with self.assertRaises(ContractError) as ctx_order:
            parse_canonical_jcs_bytes(b'{"b":2,"a":1}')
        self.assertEqual(ctx_order.exception.code, NON_CANONICAL_BYTES)

        with self.assertRaises(ContractError) as ctx_ws:
            parse_canonical_jcs_bytes(b'{"a": 1}')
        self.assertEqual(ctx_ws.exception.code, NON_CANONICAL_BYTES)

        with self.assertRaises(ContractError) as ctx_esc:
            parse_canonical_jcs_bytes(b'{"\\u0061":1}')
        self.assertEqual(ctx_esc.exception.code, NON_CANONICAL_BYTES)

        with self.assertRaises(ContractError) as ctx_bad:
            parse_strict_json_bytes(b'{"a":01}')
        self.assertEqual(ctx_bad.exception.code, JSON_PARSE_ERROR)

    def test_key_id_validation_and_sha256(self) -> None:
        good = "ed25519:" + "0123456789abcdef" * 4
        self.assertEqual(validate_key_id(good), good)
        self.assertEqual(len(sha256_hex(b"abc")), 64)

        for bad in (
            "Rr738O2EjLIWKXQ2rOQ7Ab1qXdNGCCE9NruVTYTMCzc",
            "ed25519:" + "0123456789ABCDEF" * 4,
            "ed25519:" + "00" * 31,
            "",
            123,
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ContractError) as ctx:
                    validate_key_id(bad)
                self.assertEqual(ctx.exception.code, BAD_KEY_ID)


if __name__ == "__main__":
    unittest.main()
