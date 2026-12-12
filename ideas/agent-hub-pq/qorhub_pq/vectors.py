"""Transition conformance vector runner and pinned digest verification."""

from __future__ import annotations

from pathlib import Path

from .checker import (
    check_alg_policy_floor,
    check_contract_pin_policy,
    check_entry_against_policy,
    evaluate_readiness,
    parse_key_id,
    validate_key_binding,
    verify_entry_signatures,
)
from .constants import (
    BYTE_RULE_ID,
    CONTRACT_SCHEMA_INVALID,
    PASS_VERDICT,
    SHA256_RE,
    VECTORS_MISMATCH,
    VECTORS_RESULT_SCHEMA,
    VECTORS_SCHEMA,
    PQError,
    verdict_for_code,
)
from .strict_jcs import (
    jcs_bytes,
    parse_canonical_jcs_bytes,
    sha256_hex,
)

_PACKAGE_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_VECTORS_PATH = _PACKAGE_ROOT / "vectors" / "transition.v0.jsonl"
DEFAULT_PIN_PATH = _PACKAGE_ROOT / "vectors" / "transition.v0.sha256"


def _fail_result(vid: str, code: str, *, verdict: str | None = None) -> dict:
    return {
        "id": vid,
        "status": "REFUSE",
        "verdict": verdict if verdict is not None else verdict_for_code(code),
        "code": code,
        "output_sha256": None,
    }


def _ok_result(vid: str, output_sha256: str | None) -> dict:
    return {
        "id": vid,
        "status": "ACCEPT",
        "verdict": PASS_VERDICT,
        "code": "OK",
        "output_sha256": output_sha256,
    }


def _evaluate_vector(vec: dict, *, backend: str = "auto") -> dict:
    vid = vec["id"]
    kind = vec["kind"]

    if kind == "key_id_check":
        try:
            parse_key_id(vec["key_id"])
        except PQError as exc:
            return _fail_result(vid, exc.code, verdict=exc.verdict)
        return _ok_result(vid, sha256_hex(vec["key_id"].encode("utf-8")))

    if kind == "fingerprint_check":
        try:
            suite, _ = validate_key_binding(vec["key_id"], vec["pubkeys"])
        except PQError as exc:
            return _fail_result(vid, exc.code, verdict=exc.verdict)
        return _ok_result(vid, sha256_hex(suite.name.encode("utf-8") + b":" + vec["key_id"].encode("utf-8")))

    if kind == "strict_entry_bytes":
        raw = bytes.fromhex(vec["input_hex"])
        try:
            parse_canonical_jcs_bytes(raw)
        except PQError as exc:
            return _fail_result(vid, exc.code, verdict=exc.verdict)
        return _ok_result(vid, sha256_hex(raw))

    if kind == "sig_verify":
        try:
            entry = vec["entry"]
            pubkeys = vec["pubkeys"]
            verify_entry_signatures(entry, pubkeys, backend=backend)
        except PQError as exc:
            return _fail_result(vid, exc.code, verdict=exc.verdict)
        return _ok_result(vid, sha256_hex(jcs_bytes(entry)))

    if kind == "policy_entry_check":
        try:
            phase = check_entry_against_policy(vec["alg_policy"], vec["seq"], vec["suite"])
        except PQError as exc:
            return _fail_result(vid, exc.code, verdict=exc.verdict)
        return _ok_result(vid, sha256_hex(jcs_bytes(phase)))

    if kind == "policy_pin_check":
        try:
            digest = check_contract_pin_policy(vec["contract_pin"], vec["alg_policy"])
        except PQError as exc:
            return _fail_result(vid, exc.code, verdict=exc.verdict)
        return _ok_result(vid, digest)

    if kind == "policy_floor_check":
        try:
            check_alg_policy_floor(vec["alg_policy"], vec["verifier_floor"])
        except PQError as exc:
            return _fail_result(vid, exc.code, verdict=exc.verdict)
        return _ok_result(vid, sha256_hex(jcs_bytes(vec["alg_policy"])))

    if kind == "readiness_check":
        res = evaluate_readiness(
            policy=vec["alg_policy"],
            seq=vec["seq"],
            suite_name=vec["suite"],
            owner_class=vec["owner_class"],
            has_valid_seal=vec["has_valid_seal"],
            verifier_available=vec.get("verifier_available", True),
        )
        if res["verdict"] != PASS_VERDICT:
            return _fail_result(vid, res["code"], verdict=res["verdict"])
        return _ok_result(vid, sha256_hex(jcs_bytes(res)))

    raise PQError(
        CONTRACT_SCHEMA_INVALID,
        f"/vectors/{vid}/kind",
        f"unknown vector kind {kind!r}",
    )


def load_pin_digest(pin_path: str | Path = DEFAULT_PIN_PATH) -> str:
    """Read and validate the expected 64-hex transition vectors digest."""
    path = Path(pin_path)
    if not path.is_file():
        raise PQError(VECTORS_MISMATCH, str(pin_path), "pinned digest file is missing")
    text = path.read_text(encoding="utf-8").strip()
    if not SHA256_RE.fullmatch(text):
        raise PQError(
            VECTORS_MISMATCH,
            str(pin_path),
            "pinned digest must be 64 lowercase hex characters",
        )
    return text


def _parse_vectors_jsonl(raw: bytes) -> list[dict]:
    if not raw or not raw.endswith(b"\n"):
        raise PQError(
            CONTRACT_SCHEMA_INVALID,
            "/vectors",
            "JSONL vectors file must be non-empty and end with LF (0x0A)",
        )
    lines = raw[:-1].split(b"\n")
    vectors: list[dict] = []
    for i, line in enumerate(lines):
        if not line:
            raise PQError(
                CONTRACT_SCHEMA_INVALID,
                f"/vectors/{i}",
                "blank lines are forbidden in canonical JSONL vectors",
            )
        parsed = parse_canonical_jcs_bytes(line)
        if not isinstance(parsed, dict) or parsed.get("schema") != VECTORS_SCHEMA:
            raise PQError(
                CONTRACT_SCHEMA_INVALID,
                f"/vectors/{i}/schema",
                f"every JSONL vector line must be an object with schema {VECTORS_SCHEMA!r}",
            )
        vectors.append(parsed)
    return vectors


def run_vectors(
    vectors_path: str | Path = DEFAULT_VECTORS_PATH,
    *,
    pin_path: str | Path = DEFAULT_PIN_PATH,
    verify_expected: bool = True,
    backend: str = "auto",
) -> dict:
    """Execute JSONL transition vectors and verify canonical result digest against pin_path."""
    if pin_path is None:
        raise PQError(
            VECTORS_MISMATCH,
            "/pin",
            "pin_path is required; pin verification cannot be skipped",
        )
    pin_str = str(pin_path).strip()
    if not pin_str or pin_str.lower() == "none":
        raise PQError(
            VECTORS_MISMATCH,
            "/pin",
            "pin_path is required; pin verification cannot be skipped",
        )

    vpath = Path(vectors_path)
    raw = vpath.read_bytes()
    vectors = _parse_vectors_jsonl(raw)

    results: list[dict] = []
    passed = 0
    mismatches: list[str] = []

    for vec in vectors:
        actual = _evaluate_vector(vec, backend=backend)
        results.append(actual)
        exp = vec["expected"]
        if (
            actual["status"] == exp["status"]
            and actual["verdict"] == exp["verdict"]
            and actual["code"] == exp["code"]
            and actual["output_sha256"] == exp["output_sha256"]
        ):
            passed += 1
        else:
            mismatches.append(f"{vec['id']}: expected {exp}, got {actual}")

    if verify_expected and mismatches:
        raise PQError(
            VECTORS_MISMATCH,
            "/results",
            "transition vector output mismatch: " + "; ".join(mismatches),
        )

    result_doc = {
        "schema": VECTORS_RESULT_SCHEMA,
        "vectors_schema": VECTORS_SCHEMA,
        "vectors_sha256": sha256_hex(raw),
        "byte_rule": BYTE_RULE_ID,
        "results": results,
    }
    result_bytes = jcs_bytes(result_doc)
    vectors_digest = sha256_hex(result_bytes)

    pin_digest = load_pin_digest(pin_str)
    pin_match = vectors_digest == pin_digest
    if verify_expected and not pin_match:
        raise PQError(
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
