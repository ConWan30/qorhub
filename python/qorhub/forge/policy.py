"""Owner-signed policy construction and fail-closed verification for refs/qorhub/policy.

Owner key rotation (S3):
- Initial policy commit (`old_oid == ZERO_OID`) must be signed by `roles["owner"]`.
- Subsequent policy commits (`old_oid != ZERO_OID`) must be signed by the *previous*
  active `roles["owner"]` key (passed as `expected_signer_key_id`), which may either
  keep the same owner key or rotate to a new distinct `roles["owner"]` key.
"""

from __future__ import annotations

from pathlib import Path

from .constants import (
    KEY_CLASSES,
    KEY_ID_RE,
    POLICY_DOMAIN,
    POLICY_INVALID,
    POLICY_SCHEMA,
    REF_POLICY,
    ROLE_KEY_MISMATCH,
    ForgeError,
)
from .crypto import jcs_dumps_bytes, key_id_from_priv_hex, parse_strict_json, sign_canonical, verify_canonical
from .git_ops import read_blob_from_commit, resolve_ref


def _validate_roles_map(roles: object) -> dict[str, str]:
    if not isinstance(roles, dict) or set(roles.keys()) != set(KEY_CLASSES):
        raise ForgeError(
            POLICY_INVALID,
            f"policy.roles must contain exact keys {KEY_CLASSES}",
            exit_code=1,
        )
    out: dict[str, str] = {}
    seen_keys: dict[str, str] = {}
    for cls in KEY_CLASSES:
        kid = roles[cls]
        if not isinstance(kid, str) or not KEY_ID_RE.fullmatch(kid):
            raise ForgeError(
                POLICY_INVALID,
                f"invalid ed25519 key_id for role {cls!r}",
                exit_code=1,
            )
        if kid in seen_keys:
            raise ForgeError(
                POLICY_INVALID,
                f"separation of duties requires distinct keys ({cls} reuses {seen_keys[kid]} key)",
                exit_code=1,
            )
        seen_keys[kid] = cls
        out[cls] = kid
    return out


def build_signed_policy(
    roles: dict[str, str],
    owner_priv_hex: str,
    *,
    created_ms: int = 1796980000000,
    allow_owner_rotation: bool = False,
) -> bytes:
    """Create canonical signed ``policy.json`` bytes for ``refs/qorhub/policy``."""
    clean_roles = _validate_roles_map(roles)
    signer_kid = key_id_from_priv_hex(owner_priv_hex)
    if not allow_owner_rotation and signer_kid != clean_roles["owner"]:
        raise ForgeError(
            ROLE_KEY_MISMATCH,
            "policy signer private key does not match roles.owner",
            exit_code=1,
        )
    if not isinstance(created_ms, int) or isinstance(created_ms, bool) or created_ms < 0:
        raise ForgeError(POLICY_INVALID, "created_ms must be non-negative int", exit_code=2)
    payload = {
        "schema": POLICY_SCHEMA,
        "created_ms": created_ms,
        "roles": clean_roles,
    }
    sig = sign_canonical(owner_priv_hex, POLICY_DOMAIN, payload)
    doc = {
        "payload": payload,
        "role": "owner",
        "key_id": signer_kid,
        "sig": sig,
    }
    return jcs_dumps_bytes(doc)


def verify_policy_bytes(
    raw: bytes,
    *,
    expected_signer_key_id: str | None = None,
) -> tuple[dict[str, str], dict]:
    """Parse and verify signed ``policy.json`` bytes (fail closed)."""
    if not raw:
        raise ForgeError(POLICY_INVALID, "empty policy document", exit_code=1)
    doc = parse_strict_json(raw, err_code=POLICY_INVALID)
    if not isinstance(doc, dict):
        raise ForgeError(POLICY_INVALID, "policy root must be a JSON object", exit_code=1)
    if set(doc.keys()) != {"payload", "role", "key_id", "sig"}:
        raise ForgeError(POLICY_INVALID, "policy envelope missing required fields", exit_code=1)

    payload = doc.get("payload")
    if not isinstance(payload, dict) or set(payload.keys()) != {"schema", "created_ms", "roles"}:
        raise ForgeError(POLICY_INVALID, "malformed policy payload", exit_code=1)
    if payload.get("schema") != POLICY_SCHEMA:
        raise ForgeError(POLICY_INVALID, f"policy schema must equal {POLICY_SCHEMA!r}", exit_code=1)
    cms = payload.get("created_ms")
    if not isinstance(cms, int) or isinstance(cms, bool) or cms < 0:
        raise ForgeError(POLICY_INVALID, "policy created_ms must be non-negative integer", exit_code=1)

    clean_roles = _validate_roles_map(payload.get("roles"))
    role = doc.get("role")
    key_id = doc.get("key_id")
    if role != "owner":
        raise ForgeError(
            ROLE_KEY_MISMATCH,
            f"policy must be signed by 'owner' role, got {role!r}",
            exit_code=1,
        )
    expected_kid = expected_signer_key_id if expected_signer_key_id is not None else clean_roles["owner"]
    if key_id != expected_kid:
        raise ForgeError(
            ROLE_KEY_MISMATCH,
            "policy key_id does not match authorized owner key",
            exit_code=1,
        )

    try:
        verify_canonical(key_id, POLICY_DOMAIN, payload, doc.get("sig"))
    except ForgeError as exc:
        raise ForgeError(POLICY_INVALID, f"policy signature invalid: {exc.message}", exit_code=1) from None
    return clean_roles, doc


def load_and_verify_policy(
    repo: str | Path,
    rev: str = REF_POLICY,
    *,
    expected_signer_key_id: str | None = None,
) -> tuple[dict[str, str], dict]:
    """Load and verify ``policy.json`` from ``refs/qorhub/policy`` (or explicit commit)."""
    raw = read_blob_from_commit(repo, rev, "policy.json")
    if raw is None:
        raise ForgeError(POLICY_INVALID, f"missing policy.json at {rev}", exit_code=1)
    signer_kid = expected_signer_key_id
    if signer_kid is None:
        parent_oid = resolve_ref(repo, f"{rev}^")
        if parent_oid is not None:
            parent_raw = read_blob_from_commit(repo, parent_oid, "policy.json")
            if parent_raw is not None:
                parent_doc = parse_strict_json(parent_raw, err_code=POLICY_INVALID)
                if isinstance(parent_doc, dict) and isinstance(parent_doc.get("payload"), dict):
                    parent_roles = parent_doc["payload"].get("roles")
                    if isinstance(parent_roles, dict) and isinstance(parent_roles.get("owner"), str):
                        signer_kid = parent_roles["owner"]
    return verify_policy_bytes(raw, expected_signer_key_id=signer_kid)
