"""Ed25519 strict pre-check, runtime verification (cryptography), and WebAuthn checks."""

from __future__ import annotations

import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .strict_json import StrictJsonError, decode_b64u_strict, parse_strict_json_bytes

# Ed25519 field prime q and group order L (RFC 8032).
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _recover_x(y: int) -> int:
    """Recover even-parity candidate x for curve coordinate y mod q."""
    y2 = (y * y) % _Q
    u = (y2 - 1) % _Q
    v = (_D * y2 + 1) % _Q
    x2 = (u * pow(v, _Q - 2, _Q)) % _Q
    x = pow(x2, (_Q + 3) // 8, _Q)
    if (x * x - x2) % _Q != 0:
        x = (x * _I) % _Q
    if (x * x - x2) % _Q != 0:
        raise ValueError("point not on Ed25519 curve")
    if x % 2 == 1:
        x = _Q - x
    return x


def _decode_point_strict(b: bytes) -> tuple[int, int, int, int]:
    """Strictly decode a 32-byte Ed25519 point; reject y >= q, off-curve, and x == 0 with sign == 1."""
    if len(b) != 32:
        raise ValueError("point must be 32 bytes")
    raw = int.from_bytes(b, "little")
    sign = raw >> 255
    y = raw & ((1 << 255) - 1)
    if y >= _Q:
        raise ValueError("non-canonical y >= q")
    x = _recover_x(y)
    if x == 0 and sign == 1:
        raise ValueError("non-canonical zero x with sign bit 1")
    if (x & 1) != sign:
        x = _Q - x
    return (x, y, 1, (x * y) % _Q)


def _point_add(p: tuple[int, int, int, int], q_pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    a = ((p[1] - p[0]) * (q_pt[1] - q_pt[0])) % _Q
    b = ((p[1] + p[0]) * (q_pt[1] + q_pt[0])) % _Q
    c = (2 * p[3] * q_pt[3] * _D) % _Q
    d = (2 * p[2] * q_pt[2]) % _Q
    e = (b - a) % _Q
    f = (d - c) % _Q
    g = (d + c) % _Q
    h = (b + a) % _Q
    return ((e * f) % _Q, (g * h) % _Q, (f * g) % _Q, (e * h) % _Q)


def _is_small_order(p: tuple[int, int, int, int]) -> bool:
    """Return True iff 8 * P == identity (covers all 8 Curve25519 torsion points)."""
    p2 = _point_add(p, p)
    p4 = _point_add(p2, p2)
    p8 = _point_add(p4, p4)
    return (p8[0] % _Q == 0) and ((p8[1] - p8[2]) % _Q == 0)


def ed25519_precheck_pub(pub_bytes: bytes) -> bool:
    """Validate 32-byte Ed25519 public key encoding and reject small-order keys."""
    try:
        pt = _decode_point_strict(pub_bytes)
    except ValueError:
        return False
    return not _is_small_order(pt)


def ed25519_precheck_sig(pub_bytes: bytes, sig_bytes: bytes) -> bool:
    """Mandatory F-06 Ed25519 byte/point pre-check run before any verification backend."""
    if not ed25519_precheck_pub(pub_bytes):
        return False
    if len(sig_bytes) != 64:
        return False
    s_scalar = int.from_bytes(sig_bytes[32:], "little")
    if s_scalar >= _L:
        return False
    try:
        r_pt = _decode_point_strict(sig_bytes[:32])
    except ValueError:
        return False
    return not _is_small_order(r_pt)


def ed25519_verify_runtime(pub_bytes: bytes, message: bytes, sig_bytes: bytes) -> tuple[bool, str | None]:
    """Run F-06 pre-check then verify via cryptography (runtime primary path per Q7)."""
    if not ed25519_precheck_sig(pub_bytes, sig_bytes):
        return (False, "ED25519_PRECHECK")
    try:
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, message)
        return (True, None)
    except (InvalidSignature, ValueError):
        return (False, "BAD_SIGNATURE")


def verify_webauthn_assertion(
    approval_body: dict,
    trust_root_body: dict,
    *,
    mode: str,
) -> dict:
    """Verify owner WebAuthn assertion per design v1.1 §4 L2 and §19 Q9.

    Note on credential_id canonical base64url (new question Q13):
      - All decoded fields (client_data_json, authenticator_data, signature, challenge,
        and trust_root owner public_key) enforce canonical unpadded base64url in both modes.
      - credential_id enforces canonical unpadded base64url in v0.5-canonical mode,
        while in v0.4-compat mode it is matched as an opaque b64u identifier because
        ideas/agent-hub-v0.4/examples.jsonl uses placeholder "EXAMPLE-CRED-1".
    """
    w = approval_body["webauthn"]
    findings: list[tuple[str, str]] = []  # (code, rfc6901_field_path)

    # Canonical base64url checks on assertion fields.
    b64_fields = [
        ("client_data_json", "/body/webauthn/client_data_json"),
        ("authenticator_data", "/body/webauthn/authenticator_data"),
        ("signature", "/body/webauthn/signature"),
    ]
    if mode == "v0.5-canonical":
        b64_fields.insert(0, ("credential_id", "/body/webauthn/credential_id"))

    decoded: dict[str, bytes] = {}
    for key, fpath in b64_fields:
        try:
            decoded[key] = decode_b64u_strict(w[key])
        except ValueError:
            findings.append(("WEBAUTHN_B64U_NONCANONICAL", fpath))

    cred = next(
        (c for c in trust_root_body["owner_credentials"] if c["credential_id"] == w["credential_id"]),
        None,
    )
    if cred is None:
        findings.append(("OWNER_CREDENTIAL_UNKNOWN", "/body/webauthn/credential_id"))
        return {"codes": findings, "es256_seen": False, "assertion": None}

    if cred["alg"] != w["alg"]:
        findings.append(("OWNER_ALG_MISMATCH", "/body/webauthn/alg"))

    if findings:
        return {"codes": findings, "es256_seen": False, "assertion": None}

    ad = decoded["authenticator_data"]
    cdj_bytes = decoded["client_data_json"]
    sig_bytes = decoded["signature"]

    if len(ad) != 37:
        findings.append(("WEBAUTHN_AUTHDATA_LENGTH", "/body/webauthn/authenticator_data"))

    # Parse clientDataJSON using the same L1 strict JSON reader (rejects duplicate keys, NaN, CR, etc.).
    try:
        cd = parse_strict_json_bytes(cdj_bytes)
    except StrictJsonError:
        findings.append(("WEBAUTHN_MALFORMED", "/body/webauthn/client_data_json"))
        return {"codes": findings, "es256_seen": False, "assertion": None}

    if not isinstance(cd, dict):
        findings.append(("WEBAUTHN_MALFORMED", "/body/webauthn/client_data_json"))
        return {"codes": findings, "es256_seen": False, "assertion": None}

    if cd.get("type") != "webauthn.get" or cd.get("origin") != trust_root_body["owner_origin"]:
        findings.append(("WEBAUTHN_ORIGIN", "/body/webauthn/client_data_json"))

    cross_origin = cd.get("crossOrigin")
    if (cross_origin is not None and cross_origin is not False) or ("topOrigin" in cd):
        findings.append(("WEBAUTHN_CROSS_ORIGIN", "/body/webauthn/client_data_json"))

    ch_raw = cd.get("challenge")
    if not isinstance(ch_raw, str):
        findings.append(("WEBAUTHN_MALFORMED", "/body/webauthn/client_data_json"))
    else:
        try:
            ch_bytes = decode_b64u_strict(ch_raw)
        except ValueError:
            findings.append(("WEBAUTHN_B64U_NONCANONICAL", "/body/webauthn/client_data_json"))
        else:
            if ch_bytes.hex() != approval_body["fields_digest"]:
                findings.append(("WEBAUTHN_CHALLENGE", "/body/webauthn/client_data_json"))

    assertion_meta = None
    if len(ad) >= 33:
        expected_rpid = hashlib.sha256(trust_root_body["owner_rp_id"].encode("utf-8")).digest()
        if ad[:32] != expected_rpid:
            findings.append(("WEBAUTHN_RPID", "/body/webauthn/authenticator_data"))
        flags = ad[32]
        if (flags & 0x01) == 0 or (flags & 0x04) == 0:
            findings.append(("WEBAUTHN_NO_USER_VERIFICATION", "/body/webauthn/authenticator_data"))
        # Forbid AT (0x40), ED (0x80), and reserved bits 0x20, 0x02; BE (0x08) & BS (0x10) allowed and recorded.
        if flags & (0x40 | 0x80 | 0x20 | 0x02):
            findings.append(("WEBAUTHN_FLAGS", "/body/webauthn/authenticator_data"))
        if len(ad) >= 37:
            assertion_meta = {
                "alg": w["alg"],
                "flags_be": bool(flags & 0x08),
                "flags_bs": bool(flags & 0x10),
                "sign_count": int.from_bytes(ad[33:37], "big"),
            }

    if w["alg"] == -7:
        # Q9: ES256 not built; report HOLD ES256_UNCHECKED + checks_not_run ES256_SIGNATURE.
        findings.append(("ES256_UNCHECKED", "/body/webauthn/alg"))
        return {"codes": findings, "es256_seen": True, "assertion": assertion_meta}

    if w["alg"] != -8:
        findings.append(("OWNER_ALG_MISMATCH", "/body/webauthn/alg"))
        return {"codes": findings, "es256_seen": False, "assertion": assertion_meta}

    try:
        cred_pub = decode_b64u_strict(cred["public_key"])
    except ValueError:
        findings.append(("WEBAUTHN_B64U_NONCANONICAL", "/body/webauthn/credential_id"))
        return {"codes": findings, "es256_seen": False, "assertion": assertion_meta}

    signed_payload = ad + hashlib.sha256(cdj_bytes).digest()
    ok, sig_err = ed25519_verify_runtime(cred_pub, signed_payload, sig_bytes)
    if not ok:
        code = "ED25519_PRECHECK" if sig_err == "ED25519_PRECHECK" else "OWNER_SIGNATURE"
        findings.append((code, "/body/webauthn/signature"))

    return {"codes": findings, "es256_seen": False, "assertion": assertion_meta}
