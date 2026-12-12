"""D3 conformance vector runner and pinned digest verification."""

from __future__ import annotations

from pathlib import Path

from .constants import (
    BYTE_RULE_ID,
    CONTRACT_SCHEMA_INVALID,
    HOP_SCHEMA,
    INTERFACE_CONTRACT_PIN_INVALID,
    INTERFACE_ROLE_KEY_MISMATCH,
    KEY_ID_FORMAT,
    LOG_SCHEMA_V06,
    SHA256_RE,
    VECTORS_MISMATCH,
    VECTORS_RESULT_SCHEMA,
    VECTORS_SCHEMA,
    ContractError,
)
from .schema import check_pin_not_expired, map_exit_code, validate_hop_entry
from .strict_jcs import (
    jcs_bytes,
    parse_canonical_jcs_bytes,
    parse_strict_json_bytes,
    sha256_hex,
    validate_key_id,
)

_PACKAGE_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_VECTORS_PATH = _PACKAGE_ROOT / "vectors" / "conformance.v0.json"
DEFAULT_PIN_PATH = _PACKAGE_ROOT / "vectors" / "conformance.v0.sha256"


def _evaluate_vector(vec: dict) -> dict:
    vid = vec["id"]
    kind = vec["kind"]

    if kind == "jcs_canon":
        raw = bytes.fromhex(vec["input_hex"])
        try:
            parsed = parse_strict_json_bytes(raw)
            out_bytes = jcs_bytes(parsed)
        except ContractError as exc:
            return {
                "id": vid,
                "status": "REFUSE",
                "code": exc.code,
                "output_sha256": None,
                "verdict": None,
            }
        return {
            "id": vid,
            "status": "ACCEPT",
            "code": "OK",
            "output_sha256": sha256_hex(out_bytes),
            "verdict": None,
        }

    if kind == "jcs_strict_bytes":
        raw = bytes.fromhex(vec["input_hex"])
        try:
            parse_canonical_jcs_bytes(raw)
        except ContractError as exc:
            return {
                "id": vid,
                "status": "REFUSE",
                "code": exc.code,
                "output_sha256": None,
                "verdict": None,
            }
        return {
            "id": vid,
            "status": "ACCEPT",
            "code": "OK",
            "output_sha256": sha256_hex(raw),
            "verdict": None,
        }

    if kind == "key_id_check":
        try:
            validate_key_id(vec["key_id"])
        except ContractError as exc:
            return {
                "id": vid,
                "status": "REFUSE",
                "code": exc.code,
                "output_sha256": None,
                "verdict": None,
            }
        return {
            "id": vid,
            "status": "ACCEPT",
            "code": "OK",
            "output_sha256": sha256_hex(vec["key_id"].encode("utf-8")),
            "verdict": None,
        }

    if kind == "verdict_map_check":
        synthetic_contract = {
            "schema": "qorhub.contract.v0",
            "package": "conformance-target",
            "tree_sha": "0" * 40,
            "consumes": [],
            "emits": [],
            "byte_rule": BYTE_RULE_ID,
            "key_id_format": KEY_ID_FORMAT,
            "verdict_map": vec["verdict_map"],
            "env_needs": [],
            "vectors_digest": "0" * 64,
        }
        try:
            verdict = map_exit_code(synthetic_contract, vec["exit_code"])
        except ContractError as exc:
            return {
                "id": vid,
                "status": "REFUSE",
                "code": exc.code,
                "output_sha256": None,
                "verdict": None,
            }
        return {
            "id": vid,
            "status": "ACCEPT",
            "code": "OK",
            "output_sha256": None,
            "verdict": verdict,
        }

    if kind == "pin_expiry_check":
        try:
            if "valid_until_ms" not in vec:
                raise ContractError(
                    INTERFACE_CONTRACT_PIN_INVALID,
                    "/valid_until_ms",
                    "missing valid_until_ms",
                )
            if "now_ms" not in vec:
                raise ContractError(
                    INTERFACE_CONTRACT_PIN_INVALID,
                    "/now_ms",
                    "missing now_ms",
                )
            check_pin_not_expired(vec["valid_until_ms"], vec["now_ms"])
        except ContractError as exc:
            return {
                "id": vid,
                "status": "REFUSE",
                "code": exc.code,
                "output_sha256": None,
                "verdict": None,
            }
        return {
            "id": vid,
            "status": "ACCEPT",
            "code": "OK",
            "output_sha256": None,
            "verdict": None,
        }

    if kind == "hop_role_check":
        if "role" not in vec:
            return {
                "id": vid,
                "status": "REFUSE",
                "code": INTERFACE_ROLE_KEY_MISMATCH,
                "output_sha256": None,
                "verdict": None,
            }
        synthetic_hop = {
            "schema_version": LOG_SCHEMA_V06,
            "seq": 2,
            "ts_ms": 1795950001000,
            "entry_type": "hop",
            "task_id": "TASK-1",
            "role": vec["role"],
            "key_id": "ed25519:" + "0" * 64,
            "idempotency_key": "0" * 64,
            "lease_id": None,
            "prev_hash": "0" * 64,
            "body": {
                "schema": HOP_SCHEMA,
                "package": "conformance-target",
                "contract_sha256": "0" * 64,
                "input_head": "1:" + "0" * 64,
                "commit_head": "0" * 40,
                "consumed_schema": None,
                "emitted_schema": None,
                "byte_rule": BYTE_RULE_ID,
                "key_id_format": KEY_ID_FORMAT,
                "output_digest": "0" * 64,
                "exit_code": 0,
                "verdict": "ACCEPT",
                "vectors_digest": "0" * 64,
            },
            "sig": "0" * 128,
        }
        try:
            validate_hop_entry(synthetic_hop)
        except ContractError as exc:
            return {
                "id": vid,
                "status": "REFUSE",
                "code": exc.code,
                "output_sha256": None,
                "verdict": None,
            }
        return {
            "id": vid,
            "status": "ACCEPT",
            "code": "OK",
            "output_sha256": None,
            "verdict": None,
        }

    raise ContractError(
        CONTRACT_SCHEMA_INVALID, f"/vectors/{vid}/kind", f"unknown vector kind {kind!r}"
    )


def load_pin_digest(pin_path: str | Path = DEFAULT_PIN_PATH) -> str:
    """Read the expected 64-hex conformance vectors digest from disk."""
    text = Path(pin_path).read_text(encoding="utf-8").strip()
    if not SHA256_RE.fullmatch(text):
        raise ContractError(
            VECTORS_MISMATCH, str(pin_path), "pinned digest must be 64 lowercase hex characters"
        )
    return text


def run_vectors(
    vectors_path: str | Path = DEFAULT_VECTORS_PATH,
    *,
    pin_path: str | Path = DEFAULT_PIN_PATH,
    verify_expected: bool = True,
) -> dict:
    """Execute the D3 conformance vectors and return canonical result bytes and digest.

    ``pin_path`` is required (passing ``None``, empty string, or ``"none"`` raises
    ``ContractError(VECTORS_MISMATCH, ...)``).

    Returns a dict with keys:
      - ``result``: canonical result object (``qorhub.vectors.result.v0``)
      - ``result_bytes``: canonical RFC 8785 JCS UTF-8 bytes of ``result``
      - ``vectors_digest``: 64-hex SHA-256 of ``result_bytes``
      - ``passed``: number of vectors matching their expected output
      - ``total``: total vector count
      - ``pin_digest``: pinned digest string
      - ``pin_match``: bool
    """
    if pin_path is None:
        raise ContractError(
            VECTORS_MISMATCH,
            "/pin",
            "pin_path is required; pin verification cannot be skipped",
        )
    pin_str = str(pin_path).strip()
    if not pin_str or pin_str.lower() == "none":
        raise ContractError(
            VECTORS_MISMATCH,
            "/pin",
            "pin_path is required; pin verification cannot be skipped",
        )
    vpath = Path(vectors_path)
    raw = vpath.read_bytes()
    doc = parse_canonical_jcs_bytes(raw)
    if not isinstance(doc, dict) or doc.get("schema") != VECTORS_SCHEMA:
        raise ContractError(
            CONTRACT_SCHEMA_INVALID,
            "/schema",
            f"vectors document schema must equal {VECTORS_SCHEMA!r}",
        )
    vectors = doc.get("vectors")
    if not isinstance(vectors, list) or not vectors:
        raise ContractError(CONTRACT_SCHEMA_INVALID, "/vectors", "vectors must be non-empty")

    results: list[dict] = []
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

    if verify_expected and mismatches:
        raise ContractError(
            VECTORS_MISMATCH,
            "/results",
            "conformance vector output mismatch: " + "; ".join(mismatches),
        )

    result_doc = {
        "schema": VECTORS_RESULT_SCHEMA,
        "vectors_schema": VECTORS_SCHEMA,
        "vectors_sha256": sha256_hex(raw),
        "byte_rule": BYTE_RULE_ID,
        "key_id_format": KEY_ID_FORMAT,
        "results": results,
    }
    result_bytes = jcs_bytes(result_doc)
    vectors_digest = sha256_hex(result_bytes)

    pin_digest = load_pin_digest(pin_str)
    pin_match = vectors_digest == pin_digest
    if verify_expected and not pin_match:
        raise ContractError(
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
        "pin_match": pin_match,
    }
