"""Pure-Python RFC 8032 Ed25519 verifier (TEST-ONLY per design v1.2 §19 Q7)."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

_PKG_ROOT = str(Path(__file__).resolve().parents[1])
if _PKG_ROOT not in sys.path:
    sys.path.insert(0, _PKG_ROOT)

from qorhub_replay.crypto import _D, _L, _Q, _decode_point_strict, _point_add, ed25519_precheck_sig

_BY = (4 * pow(5, _Q - 2, _Q)) % _Q


def _xr_even(y: int) -> int:
    y2 = (y * y) % _Q
    u = (y2 - 1) % _Q
    v = (_D * y2 + 1) % _Q
    x2 = (u * pow(v, _Q - 2, _Q)) % _Q
    x = pow(x2, (_Q + 3) // 8, _Q)
    if (x * x - x2) % _Q != 0:
        x = (x * pow(2, (_Q - 1) // 4, _Q)) % _Q
    return _Q - x if x % 2 else x


_BX = _xr_even(_BY) % _Q
_BP = (_BX, _BY, 1, (_BX * _BY) % _Q)


def _mul(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    acc = (0, 1, 1, 0)
    cur = pt
    while s:
        if s & 1:
            acc = _point_add(acc, cur)
        cur = _point_add(cur, cur)
        s >>= 1
    return acc


def _enc(pt: tuple[int, int, int, int]) -> bytes:
    zi = pow(pt[2], _Q - 2, _Q)
    x = (pt[0] * zi) % _Q
    y = (pt[1] * zi) % _Q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _h_int(m: bytes) -> int:
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def ed25519_verify_stdlib_strict(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """Verify Ed25519 with mandatory F-06 pre-check + cofactorless RFC 8032 §5.1.7 check."""
    if not ed25519_precheck_sig(pub, sig):
        return False
    a_pt = _decode_point_strict(pub)
    r_pt = _decode_point_strict(sig[:32])
    s_scalar = int.from_bytes(sig[32:], "little")
    k = _h_int(sig[:32] + pub + msg) % _L
    lhs = _mul(s_scalar, _BP)
    rhs = _point_add(r_pt, _mul(k, a_pt))
    return _enc(lhs) == _enc(rhs)
