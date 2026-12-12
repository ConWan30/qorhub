"""Contract loading, D3 conformance vector check, and qorhub.hop.v0 emission."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import _contract  # noqa: F401
from .ledger import SCHEMA_VERSION, public_key_to_key_id
from qorhub_contract.constants import (
    CONTRACT_BAD_VECTORS_DIGEST,
    CONTRACT_SCHEMA_INVALID,
    HOP_ALLOWED_ROLE_CLASSES,
    HOP_SCHEMA,
    INTERFACE_ROLE_KEY_MISMATCH,
    LOG_SCHEMA_V06,
    PASS_VERDICT,
    VECTORS_MISMATCH,
    ContractError,
)
from qorhub_contract.schema import (
    is_pass_verdict,
    load_and_validate_contract,
    map_exit_code,
    validate_hop_body,
    validate_hop_entry,
)
from qorhub_contract.strict_jcs import jcs_bytes, sha256_hex
from qorhub_contract.vectors import run_vectors

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONTRACT_PATH = PACKAGE_ROOT / "contract.json"
PINNED_VECTORS_DIGEST = "3b76c4e1647fde36b02d5bcf00af4435a60707ab243a91ff550051c204fc1110"


def load_harness_contract(
    contract_path: str | Path = DEFAULT_CONTRACT_PATH,
    *,
    verify_tree_sha: bool = False,
    expected_vectors_digest: str | None = None,
) -> dict[str, Any]:
    """Load and validate hub-harness contract.json via qorhub_contract."""
    return load_and_validate_contract(
        contract_path,
        canonical_only=True,
        verify_tree_sha=verify_tree_sha,
        expected_vectors_digest=expected_vectors_digest,
    )


def verify_harness_vectors() -> dict[str, Any]:
    """Execute U0's D3 conformance vectors and assert match against PINNED_VECTORS_DIGEST."""
    summary = run_vectors()
    if not summary.get("pin_match") or summary.get("passed") != summary.get("total"):
        raise ContractError(
            VECTORS_MISMATCH,
            "/vectors_digest",
            "D3 conformance vectors failed expected pin check",
        )
    digest = summary["vectors_digest"]
    if digest != PINNED_VECTORS_DIGEST:
        raise ContractError(
            VECTORS_MISMATCH,
            "/vectors_digest",
            f"computed vectors_digest {digest} != pinned {PINNED_VECTORS_DIGEST}",
        )
    return summary


def build_hop_body(
    *,
    input_head: str,
    commit_head: str,
    output_bytes: bytes | None = None,
    output_digest: str | None = None,
    exit_code: int = 0,
    consumed_schema: str | None = None,
    emitted_schema: str | None = SCHEMA_VERSION,
    contract_path: str | Path = DEFAULT_CONTRACT_PATH,
    vectors_digest: str | None = None,
) -> dict[str, Any]:
    """Build and validate a qorhub.hop.v0 body conforming to U0's contract schema."""
    cpath = Path(contract_path)
    contract = load_harness_contract(cpath)
    contract_sha256 = sha256_hex(cpath.read_bytes())

    if output_bytes is not None and output_digest is not None:
        computed = sha256_hex(output_bytes)
        if computed != output_digest:
            raise ContractError(
                CONTRACT_SCHEMA_INVALID,
                "/output_digest",
                f"output_digest {output_digest} != sha256(output_bytes) {computed}",
            )
        resolved_output_digest = computed
    elif output_bytes is not None:
        resolved_output_digest = sha256_hex(output_bytes)
    elif output_digest is not None:
        resolved_output_digest = output_digest
    else:
        raise ContractError(
            CONTRACT_SCHEMA_INVALID,
            "/output_digest",
            "either output_bytes or output_digest is required",
        )

    if vectors_digest is None:
        resolved_vectors_digest = verify_harness_vectors()["vectors_digest"]
    else:
        if vectors_digest != contract["vectors_digest"]:
            raise ContractError(
                CONTRACT_BAD_VECTORS_DIGEST,
                "/vectors_digest",
                f"vectors_digest {vectors_digest} != contract.vectors_digest {contract['vectors_digest']}",
            )
        resolved_vectors_digest = vectors_digest

    verdict = map_exit_code(contract, exit_code)
    body: dict[str, Any] = {
        "schema": HOP_SCHEMA,
        "package": contract["package"],
        "contract_sha256": contract_sha256,
        "input_head": input_head,
        "commit_head": commit_head,
        "consumed_schema": consumed_schema,
        "emitted_schema": emitted_schema,
        "byte_rule": contract["byte_rule"],
        "key_id_format": contract["key_id_format"],
        "output_digest": resolved_output_digest,
        "exit_code": exit_code,
        "verdict": verdict,
        "vectors_digest": resolved_vectors_digest,
    }
    return validate_hop_body(body)


def build_hop_entry(
    *,
    private_key: Ed25519PrivateKey,
    seq: int,
    ts_ms: int,
    task_id: str,
    role: str,
    prev_hash: str,
    body: dict[str, Any],
    idempotency_key: str | None = None,
    lease_id: str | None = None,
) -> dict[str, Any]:
    """Build, sign (v0.6 domain), and validate a complete qorhub.log.v0.6 hop entry."""
    if role not in HOP_ALLOWED_ROLE_CLASSES:
        raise ContractError(
            INTERFACE_ROLE_KEY_MISMATCH,
            "/role",
            f"hop role {role!r} must be one of {', '.join(HOP_ALLOWED_ROLE_CLASSES)}",
        )
    validate_hop_body(body)
    key_id = public_key_to_key_id(private_key.public_key())
    idem = idempotency_key or sha256_hex(
        jcs_bytes({"task_id": task_id, "seq": seq, "body": body})
    )
    unsigned: dict[str, Any] = {
        "schema_version": LOG_SCHEMA_V06,
        "seq": seq,
        "ts_ms": ts_ms,
        "entry_type": "hop",
        "task_id": task_id,
        "role": role,
        "key_id": key_id,
        "idempotency_key": idem,
        "lease_id": lease_id,
        "prev_hash": prev_hash,
        "body": body,
    }
    signing_input = LOG_SCHEMA_V06.encode("ascii") + b"\x00" + jcs_bytes(unsigned)
    sig_hex = private_key.sign(signing_input).hex()
    entry = dict(unsigned)
    entry["sig"] = sig_hex
    return validate_hop_entry(entry)


def emit_hop_record(output_path: str | Path, hop_record: dict[str, Any]) -> bytes:
    """Validate (body or full hop entry) and write canonical LF-terminated JCS bytes."""
    if "entry_type" in hop_record:
        validate_hop_entry(hop_record)
    else:
        validate_hop_body(hop_record)
    payload = jcs_bytes(hop_record) + b"\n"
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(payload)
    return payload


__all__ = [
    "DEFAULT_CONTRACT_PATH",
    "HOP_ALLOWED_ROLE_CLASSES",
    "PASS_VERDICT",
    "PINNED_VECTORS_DIGEST",
    "build_hop_body",
    "build_hop_entry",
    "emit_hop_record",
    "is_pass_verdict",
    "load_harness_contract",
    "verify_harness_vectors",
]
