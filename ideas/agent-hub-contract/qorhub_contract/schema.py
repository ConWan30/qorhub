"""Strict validation for contract.json, v0.6 contract_pin/hop entries, and verdict mapping."""

from __future__ import annotations

from pathlib import Path

from .constants import (
    B64U_RE,
    BYTE_RULE_ID,
    CONTRACT_BAD_EXIT_CODE,
    CONTRACT_BAD_TREE_SHA,
    CONTRACT_BAD_VECTORS_DIGEST,
    CONTRACT_BAD_VERDICT,
    CONTRACT_PIN_ALLOWED_ROLE_CLASSES,
    CONTRACT_PIN_SCHEMA,
    CONTRACT_SCHEMA,
    CONTRACT_SCHEMA_INVALID,
    ENV_NEED_RE,
    EXIT_CODE_STR_RE,
    GIT_SHA1_RE,
    HOP_ALLOWED_ROLE_CLASSES,
    HOP_INPUT_HEAD_RE,
    HOP_SCHEMA,
    IDEMPOTENCY_KEY_RE,
    INTERFACE_CONTRACT_PIN_EMPTY_ROLES,
    INTERFACE_CONTRACT_PIN_EXPIRED,
    INTERFACE_CONTRACT_PIN_INVALID,
    INTERFACE_ROLE_KEY_MISMATCH,
    KEY_ID_FORMAT,
    LEASE_ID_RE,
    LOG_SCHEMA_V06,
    NONCE_RE,
    PACKAGE_NAME_RE,
    PASS_VERDICT,
    ROLE_RE,
    SAFE_INT_MAX,
    SCHEMA_ID_RE,
    SHA256_RE,
    SIG_RE,
    TASK_ID_RE,
    VERDICT_SET,
    VERDICT_UNMAPPED_EXIT,
    FLOAT_FORBIDDEN,
    INT_OUT_OF_RANGE,
    ContractError,
)
from .strict_jcs import (
    jcs_bytes,
    parse_canonical_jcs_bytes,
    parse_strict_json_bytes,
    sha256_hex,
    validate_key_id,
)
from .tree import compute_tree_sha

_CONTRACT_REQUIRED_KEYS = frozenset(
    {
        "schema",
        "package",
        "tree_sha",
        "consumes",
        "emits",
        "byte_rule",
        "key_id_format",
        "verdict_map",
        "env_needs",
        "vectors_digest",
    }
)

_ENVELOPE_REQUIRED_KEYS = frozenset(
    {
        "schema_version",
        "seq",
        "ts_ms",
        "entry_type",
        "task_id",
        "role",
        "key_id",
        "idempotency_key",
        "lease_id",
        "prev_hash",
        "body",
        "sig",
    }
)

_CONTRACT_PIN_FIELDS_KEYS = frozenset(
    {
        "schema",
        "trust_root_sha256",
        "commit_head",
        "nonce",
        "valid_until_ms",
        "contracts",
    }
)

_CONTRACT_PIN_ITEM_KEYS = frozenset(
    {
        "package",
        "contract_sha256",
        "tree_sha",
        "vectors_digest",
        "roles",
    }
)

_ROLE_BINDING_KEYS = frozenset({"role", "class", "key_id"})

_WEBAUTHN_KEYS = frozenset(
    {"credential_id", "alg", "authenticator_data", "client_data_json", "signature"}
)

_HOP_BODY_KEYS = frozenset(
    {
        "schema",
        "package",
        "contract_sha256",
        "input_head",
        "commit_head",
        "consumed_schema",
        "emitted_schema",
        "byte_rule",
        "key_id_format",
        "output_digest",
        "exit_code",
        "verdict",
        "vectors_digest",
    }
)


def _check_no_floats(value: object, path: str = "") -> None:
    """Recursively reject floats and out-of-range ints in Python objects."""
    if isinstance(value, bool):
        return
    if isinstance(value, float):
        raise ContractError(FLOAT_FORBIDDEN, path, "float values are forbidden")
    if isinstance(value, int):
        if abs(value) > SAFE_INT_MAX:
            raise ContractError(
                INT_OUT_OF_RANGE,
                path,
                f"integer {value} outside I-JSON safe range +/-{SAFE_INT_MAX}",
            )
        return
    if isinstance(value, list):
        for i, item in enumerate(value):
            _check_no_floats(item, f"{path}/{i}")
    elif isinstance(value, dict):
        for k, v in value.items():
            _check_no_floats(v, f"{path}/{k}")


def _require_uint(value: object, field_path: str, code: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > SAFE_INT_MAX:
        raise ContractError(code, field_path, "expected non-negative safe integer")
    return value


def _require_int(value: object, field_path: str, code: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or abs(value) > SAFE_INT_MAX:
        raise ContractError(code, field_path, "expected safe integer")
    return value


def _require_regex_str(value: object, pattern, field_path: str, code: str, desc: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ContractError(code, field_path, f"expected {desc}")
    return value


def _validate_string_list(
    value: object,
    pattern,
    field_path: str,
    code: str,
    desc: str,
) -> list[str]:
    if not isinstance(value, list):
        raise ContractError(code, field_path, f"expected array of {desc}")
    seen: set[str] = set()
    for i, item in enumerate(value):
        s = _require_regex_str(item, pattern, f"{field_path}/{i}", code, desc)
        if s in seen:
            raise ContractError(code, f"{field_path}/{i}", f"duplicate entry {s!r}")
        seen.add(s)
    return value


def validate_contract(obj: object) -> dict:
    """Validate a parsed contract.json dict against qorhub.contract.v0."""
    _check_no_floats(obj)
    if not isinstance(obj, dict):
        raise ContractError(CONTRACT_SCHEMA_INVALID, "", "contract must be a JSON object")

    missing = sorted(_CONTRACT_REQUIRED_KEYS - obj.keys())
    if missing:
        raise ContractError(
            CONTRACT_SCHEMA_INVALID,
            f"/{missing[0]}",
            f"missing required contract fields: {', '.join(missing)}",
        )
    extra = sorted(obj.keys() - _CONTRACT_REQUIRED_KEYS)
    if extra:
        raise ContractError(
            CONTRACT_SCHEMA_INVALID,
            f"/{extra[0]}",
            f"unexpected contract fields: {', '.join(extra)}",
        )

    if obj["schema"] != CONTRACT_SCHEMA:
        raise ContractError(
            CONTRACT_SCHEMA_INVALID,
            "/schema",
            f"schema must equal {CONTRACT_SCHEMA!r}",
        )
    _require_regex_str(
        obj["package"],
        PACKAGE_NAME_RE,
        "/package",
        CONTRACT_SCHEMA_INVALID,
        "valid lowercase package identifier",
    )
    _require_regex_str(
        obj["tree_sha"],
        GIT_SHA1_RE,
        "/tree_sha",
        CONTRACT_BAD_TREE_SHA,
        "40-hex lowercase Git tree SHA-1",
    )
    _validate_string_list(
        obj["consumes"],
        SCHEMA_ID_RE,
        "/consumes",
        CONTRACT_SCHEMA_INVALID,
        "schema identifier",
    )
    _validate_string_list(
        obj["emits"],
        SCHEMA_ID_RE,
        "/emits",
        CONTRACT_SCHEMA_INVALID,
        "schema identifier",
    )
    if obj["byte_rule"] != BYTE_RULE_ID:
        raise ContractError(
            CONTRACT_SCHEMA_INVALID,
            "/byte_rule",
            f"byte_rule must equal {BYTE_RULE_ID!r}",
        )
    if obj["key_id_format"] != KEY_ID_FORMAT:
        raise ContractError(
            CONTRACT_SCHEMA_INVALID,
            "/key_id_format",
            f"key_id_format must equal {KEY_ID_FORMAT!r}",
        )

    verdict_map = obj["verdict_map"]
    if not isinstance(verdict_map, dict):
        raise ContractError(
            CONTRACT_SCHEMA_INVALID,
            "/verdict_map",
            "verdict_map must be an object mapping exit-code strings to verdicts",
        )
    if not verdict_map:
        raise ContractError(
            CONTRACT_BAD_EXIT_CODE,
            "/verdict_map",
            "verdict_map must contain at least one exit-code mapping",
        )
    for k, v in verdict_map.items():
        if not isinstance(k, str) or not EXIT_CODE_STR_RE.fullmatch(k):
            raise ContractError(
                CONTRACT_BAD_EXIT_CODE,
                f"/verdict_map/{k}",
                "verdict_map keys must be canonical base-10 integer strings (e.g. '0', '10', '20')",
            )
        if not isinstance(v, str) or v not in VERDICT_SET:
            raise ContractError(
                CONTRACT_BAD_VERDICT,
                f"/verdict_map/{k}",
                f"verdict {v!r} must be one of {VERDICTS_STR}",
            )

    _validate_string_list(
        obj["env_needs"],
        ENV_NEED_RE,
        "/env_needs",
        CONTRACT_SCHEMA_INVALID,
        "lowercase env_need identifier",
    )
    _require_regex_str(
        obj["vectors_digest"],
        SHA256_RE,
        "/vectors_digest",
        CONTRACT_BAD_VECTORS_DIGEST,
        "64-hex lowercase SHA-256 digest",
    )
    return obj


VERDICTS_STR = ", ".join(
    ("ACCEPT", "HOLD", "REFUSE", "REJECT", "INCOMPLETE", "PARTIAL", "ERROR")
)


def validate_contract_bytes(raw: bytes, *, canonical_only: bool = True) -> dict:
    """Parse raw bytes and validate a qorhub.contract.v0 contract."""
    if canonical_only:
        obj = parse_canonical_jcs_bytes(raw)
    else:
        obj = parse_strict_json_bytes(raw)
    return validate_contract(obj)


def load_and_validate_contract(
    path: str | Path,
    *,
    canonical_only: bool = True,
    verify_tree_sha: bool = False,
    expected_vectors_digest: str | None = None,
) -> dict:
    """Load contract.json from disk, validate schema, and optionally verify tree_sha and vectors."""
    p = Path(path)
    raw = p.read_bytes()
    contract = validate_contract_bytes(raw, canonical_only=canonical_only)
    if verify_tree_sha:
        actual_tree = compute_tree_sha(p.parent)
        if contract["tree_sha"] != actual_tree:
            raise ContractError(
                CONTRACT_BAD_TREE_SHA,
                "/tree_sha",
                f"contract tree_sha {contract['tree_sha']} != live folder tree_sha {actual_tree}",
            )
    if expected_vectors_digest is not None:
        if contract["vectors_digest"] != expected_vectors_digest:
            raise ContractError(
                CONTRACT_BAD_VECTORS_DIGEST,
                "/vectors_digest",
                f"contract vectors_digest {contract['vectors_digest']} != expected {expected_vectors_digest}",
            )
    return contract


def map_exit_code(contract: dict, exit_code: int) -> str:
    """Map a package's native integer exit_code using its contract verdict_map; fail closed."""
    validate_contract(contract)
    if isinstance(exit_code, bool) or not isinstance(exit_code, int):
        raise ContractError(
            CONTRACT_BAD_EXIT_CODE,
            "/exit_code",
            "exit_code must be an integer, not bool or non-int",
        )
    key = str(exit_code)
    verdict_map = contract["verdict_map"]
    if key not in verdict_map:
        raise ContractError(
            VERDICT_UNMAPPED_EXIT,
            f"/verdict_map/{key}",
            f"exit code {exit_code} is not mapped in contract {contract['package']!r}",
        )
    return verdict_map[key]


def is_pass_verdict(verdict: object) -> bool:
    """Return True iff verdict equals ACCEPT (all other enum values and non-strings fail closed)."""
    return type(verdict) is str and verdict == PASS_VERDICT


def is_pass_exit_code(contract: dict, exit_code: int) -> bool:
    """Return True iff exit_code maps to ACCEPT in contract.verdict_map; unmapped/invalid codes return False."""
    validate_contract(contract)
    try:
        verdict = map_exit_code(contract, exit_code)
    except ContractError:
        return False
    return is_pass_verdict(verdict)


def check_pin_not_expired(valid_until_ms: int, now_ms: int) -> None:
    """Fail closed unless now_ms is a valid integer ms clock <= valid_until_ms."""
    vu = _require_uint(valid_until_ms, "/valid_until_ms", INTERFACE_CONTRACT_PIN_INVALID)
    now = _require_uint(now_ms, "/now_ms", INTERFACE_CONTRACT_PIN_INVALID)
    if now > vu:
        raise ContractError(
            INTERFACE_CONTRACT_PIN_EXPIRED,
            "/valid_until_ms",
            f"contract_pin expired: clock {now} > valid_until_ms {vu}",
        )


def _validate_envelope(entry: object, expected_entry_type: str, err_code: str) -> dict:
    _check_no_floats(entry)
    if not isinstance(entry, dict):
        raise ContractError(err_code, "", "log entry must be a JSON object")
    missing = sorted(_ENVELOPE_REQUIRED_KEYS - entry.keys())
    if missing:
        raise ContractError(
            err_code,
            f"/{missing[0]}",
            f"missing envelope fields: {', '.join(missing)}",
        )
    extra = sorted(entry.keys() - _ENVELOPE_REQUIRED_KEYS)
    if extra:
        raise ContractError(
            err_code,
            f"/{extra[0]}",
            f"unexpected envelope fields: {', '.join(extra)}",
        )
    if entry["schema_version"] != LOG_SCHEMA_V06:
        raise ContractError(
            err_code,
            "/schema_version",
            f"schema_version must equal {LOG_SCHEMA_V06!r}",
        )
    _require_uint(entry["seq"], "/seq", err_code)
    _require_uint(entry["ts_ms"], "/ts_ms", err_code)
    if entry["entry_type"] != expected_entry_type:
        raise ContractError(
            err_code,
            "/entry_type",
            f"entry_type must equal {expected_entry_type!r}",
        )
    _require_regex_str(entry["task_id"], TASK_ID_RE, "/task_id", err_code, "task_id")
    _require_regex_str(entry["role"], ROLE_RE, "/role", err_code, "role identifier")
    validate_key_id(entry["key_id"], field_path="/key_id")
    _require_regex_str(
        entry["idempotency_key"], IDEMPOTENCY_KEY_RE, "/idempotency_key", err_code, "64-hex"
    )
    if entry["lease_id"] is not None:
        _require_regex_str(entry["lease_id"], LEASE_ID_RE, "/lease_id", err_code, "lease_id")
    _require_regex_str(entry["prev_hash"], SHA256_RE, "/prev_hash", err_code, "64-hex sha256")
    _require_regex_str(entry["sig"], SIG_RE, "/sig", err_code, "128-hex Ed25519 signature")
    if not isinstance(entry["body"], dict):
        raise ContractError(err_code, "/body", "body must be a JSON object")
    return entry


def validate_contract_pin_body(
    body: object, *, now_ms: int, base_path: str = ""
) -> dict:
    """Validate the body of a qorhub.log.v0.6 contract_pin entry."""
    _check_no_floats(body, base_path)
    code = INTERFACE_CONTRACT_PIN_INVALID
    if not isinstance(body, dict):
        raise ContractError(code, base_path, "contract_pin body must be an object")
    req = frozenset({"fields", "fields_digest", "webauthn"})
    if body.keys() != req:
        raise ContractError(
            code,
            base_path,
            "contract_pin body must contain exactly fields, fields_digest, webauthn",
        )

    fields = body["fields"]
    fpath = f"{base_path}/fields"
    if not isinstance(fields, dict) or fields.keys() != _CONTRACT_PIN_FIELDS_KEYS:
        raise ContractError(
            code,
            fpath,
            f"contract_pin.fields must have keys {sorted(_CONTRACT_PIN_FIELDS_KEYS)}",
        )
    if fields["schema"] != CONTRACT_PIN_SCHEMA:
        raise ContractError(
            code, f"{fpath}/schema", f"schema must equal {CONTRACT_PIN_SCHEMA!r}"
        )
    _require_regex_str(
        fields["trust_root_sha256"], SHA256_RE, f"{fpath}/trust_root_sha256", code, "64-hex sha256"
    )
    _require_regex_str(
        fields["commit_head"], GIT_SHA1_RE, f"{fpath}/commit_head", code, "40-hex commit SHA-1"
    )
    _require_regex_str(fields["nonce"], NONCE_RE, f"{fpath}/nonce", code, "32-hex nonce")
    _require_uint(fields["valid_until_ms"], f"{fpath}/valid_until_ms", code)

    contracts = fields["contracts"]
    if not isinstance(contracts, list) or not contracts:
        raise ContractError(code, f"{fpath}/contracts", "contracts must be a non-empty array")
    seen_pkgs: set[str] = set()
    for idx, item in enumerate(contracts):
        ipath = f"{fpath}/contracts/{idx}"
        if not isinstance(item, dict) or item.keys() != _CONTRACT_PIN_ITEM_KEYS:
            raise ContractError(
                code, ipath, f"contract pin item must have keys {sorted(_CONTRACT_PIN_ITEM_KEYS)}"
            )
        pkg = _require_regex_str(
            item["package"], PACKAGE_NAME_RE, f"{ipath}/package", code, "package identifier"
        )
        if pkg in seen_pkgs:
            raise ContractError(code, f"{ipath}/package", f"duplicate package pin {pkg!r}")
        seen_pkgs.add(pkg)
        _require_regex_str(
            item["contract_sha256"], SHA256_RE, f"{ipath}/contract_sha256", code, "64-hex sha256"
        )
        _require_regex_str(
            item["tree_sha"], GIT_SHA1_RE, f"{ipath}/tree_sha", code, "40-hex tree SHA-1"
        )
        _require_regex_str(
            item["vectors_digest"], SHA256_RE, f"{ipath}/vectors_digest", code, "64-hex sha256"
        )
        roles = item["roles"]
        if not isinstance(roles, list):
            raise ContractError(code, f"{ipath}/roles", "roles must be an array")
        if not roles:
            raise ContractError(
                INTERFACE_CONTRACT_PIN_EMPTY_ROLES,
                f"{ipath}/roles",
                "contracts[].roles[] must be non-empty",
            )
        for r_idx, rb in enumerate(roles):
            rpath = f"{ipath}/roles/{r_idx}"
            if not isinstance(rb, dict) or rb.keys() != _ROLE_BINDING_KEYS:
                raise ContractError(
                    code, rpath, "role binding must have keys role, class, key_id"
                )
            _require_regex_str(rb["role"], ROLE_RE, f"{rpath}/role", code, "role identifier")
            rclass = _require_regex_str(rb["class"], ROLE_RE, f"{rpath}/class", code, "role class")
            if rclass not in HOP_ALLOWED_ROLE_CLASSES:
                raise ContractError(
                    code,
                    f"{rpath}/class",
                    f"role class {rclass!r} must be one of {', '.join(HOP_ALLOWED_ROLE_CLASSES)}",
                )
            validate_key_id(rb["key_id"], field_path=f"{rpath}/key_id")

    expected_digest = sha256_hex(jcs_bytes(fields))
    fields_digest = _require_regex_str(
        body["fields_digest"], SHA256_RE, f"{base_path}/fields_digest", code, "64-hex sha256"
    )
    if fields_digest != expected_digest:
        raise ContractError(
            code,
            f"{base_path}/fields_digest",
            f"fields_digest {fields_digest} != sha256(jcs(fields)) {expected_digest}",
        )

    webauthn = body["webauthn"]
    wpath = f"{base_path}/webauthn"
    if not isinstance(webauthn, dict) or webauthn.keys() != _WEBAUTHN_KEYS:
        raise ContractError(code, wpath, f"webauthn must have keys {sorted(_WEBAUTHN_KEYS)}")
    for k in ("credential_id", "authenticator_data", "client_data_json", "signature"):
        _require_regex_str(webauthn[k], B64U_RE, f"{wpath}/{k}", code, "unpadded base64url")
    if isinstance(webauthn["alg"], bool) or webauthn["alg"] not in (-7, -8):
        raise ContractError(code, f"{wpath}/alg", "webauthn.alg must be -7 or -8")
    check_pin_not_expired(fields["valid_until_ms"], now_ms)
    return body


def validate_contract_pin_entry(entry: object, *, now_ms: int) -> dict:
    """Validate a complete qorhub.log.v0.6 contract_pin log entry."""
    e = _validate_envelope(entry, "contract_pin", INTERFACE_CONTRACT_PIN_INVALID)
    if e["seq"] != 1:
        raise ContractError(
            "INTERFACE_CONTRACT_PIN_NOT_SEQ_1",
            "/seq",
            f"contract_pin must appear at seq 1, got {e['seq']}",
        )
    if e["role"] not in CONTRACT_PIN_ALLOWED_ROLE_CLASSES:
        raise ContractError(
            INTERFACE_ROLE_KEY_MISMATCH,
            "/role",
            f"contract_pin role {e['role']!r} must be one of {', '.join(CONTRACT_PIN_ALLOWED_ROLE_CLASSES)}",
        )
    validate_contract_pin_body(e["body"], now_ms=now_ms, base_path="/body")
    return e


def validate_hop_body(body: object, *, base_path: str = "") -> dict:
    """Validate the body of a qorhub.log.v0.6 hop entry."""
    _check_no_floats(body, base_path)
    code = CONTRACT_SCHEMA_INVALID
    if not isinstance(body, dict) or body.keys() != _HOP_BODY_KEYS:
        raise ContractError(
            code, base_path, f"hop body must have keys {sorted(_HOP_BODY_KEYS)}"
        )
    if body["schema"] != HOP_SCHEMA:
        raise ContractError(code, f"{base_path}/schema", f"schema must equal {HOP_SCHEMA!r}")
    _require_regex_str(
        body["package"], PACKAGE_NAME_RE, f"{base_path}/package", code, "package identifier"
    )
    _require_regex_str(
        body["contract_sha256"], SHA256_RE, f"{base_path}/contract_sha256", code, "64-hex sha256"
    )
    _require_regex_str(
        body["input_head"],
        HOP_INPUT_HEAD_RE,
        f"{base_path}/input_head",
        code,
        "seq:sha256 log head or 64-hex hop output digest",
    )
    _require_regex_str(
        body["commit_head"], GIT_SHA1_RE, f"{base_path}/commit_head", code, "40-hex commit SHA-1"
    )
    if body["consumed_schema"] is not None:
        _require_regex_str(
            body["consumed_schema"],
            SCHEMA_ID_RE,
            f"{base_path}/consumed_schema",
            code,
            "schema identifier or null",
        )
    if body["emitted_schema"] is not None:
        _require_regex_str(
            body["emitted_schema"],
            SCHEMA_ID_RE,
            f"{base_path}/emitted_schema",
            code,
            "schema identifier or null",
        )
    if body["byte_rule"] != BYTE_RULE_ID:
        raise ContractError(
            code, f"{base_path}/byte_rule", f"byte_rule must equal {BYTE_RULE_ID!r}"
        )
    if body["key_id_format"] != KEY_ID_FORMAT:
        raise ContractError(
            code, f"{base_path}/key_id_format", f"key_id_format must equal {KEY_ID_FORMAT!r}"
        )
    _require_regex_str(
        body["output_digest"], SHA256_RE, f"{base_path}/output_digest", code, "64-hex sha256"
    )
    _require_int(body["exit_code"], f"{base_path}/exit_code", CONTRACT_BAD_EXIT_CODE)
    if not isinstance(body["verdict"], str) or body["verdict"] not in VERDICT_SET:
        raise ContractError(
            CONTRACT_BAD_VERDICT,
            f"{base_path}/verdict",
            f"verdict must be one of {VERDICTS_STR}",
        )
    _require_regex_str(
        body["vectors_digest"],
        SHA256_RE,
        f"{base_path}/vectors_digest",
        CONTRACT_BAD_VECTORS_DIGEST,
        "64-hex sha256",
    )
    return body


def validate_hop_entry(entry: object) -> dict:
    """Validate a complete qorhub.log.v0.6 hop log entry."""
    e = _validate_envelope(entry, "hop", CONTRACT_SCHEMA_INVALID)
    if e["seq"] < 2:
        raise ContractError(
            CONTRACT_SCHEMA_INVALID,
            "/seq",
            f"hop entry seq must be >= 2 (after trust_root at 0 and contract_pin at 1), got {e['seq']}",
        )
    if e["role"] not in HOP_ALLOWED_ROLE_CLASSES:
        raise ContractError(
            INTERFACE_ROLE_KEY_MISMATCH,
            "/role",
            f"hop role {e['role']!r} must be one of {', '.join(HOP_ALLOWED_ROLE_CLASSES)}",
        )
    validate_hop_body(e["body"], base_path="/body")
    return e
