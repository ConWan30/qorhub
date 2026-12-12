"""Single shared validation gate for the lessons.jsonl Learning Graph.

Every pass or fail predicate for log lines, lifecycle transitions, two-way
counterfactual evidence, policy loading, and preflight budgets lives here. The
writer (store.py), the brief generator (brief.py), the CLI (__main__.py), and
the tests all call these helpers; none of them re-implement a predicate.
"""

from __future__ import annotations

from qorhub.forge.constants import KEY_CLASSES
from qorhub.forge.crypto import ensure_phase1_paths, jcs_dumps_bytes, sha256_hex, verify_canonical
from qorhub.forge.gate import _is_valid_real_sha
from qorhub.forge.policy import verify_policy_bytes

from .constants import (
    ACTION_PROMOTE,
    ACTION_PROPOSE,
    ACTION_RETIRE,
    ACTION_ROLES,
    ACTIONS,
    BLOCK_VERDICT_REQUIRED,
    CHAIN_BROKEN,
    COUNTERFACTUAL_FAILED,
    COUNTERFACTUAL_INCOMPLETE,
    ENTRY_DOMAIN,
    ENTRY_MALFORMED,
    GENESIS_PREV,
    INVALID_BUDGET,
    INVALID_SIGNATURE,
    INVALID_TRANSITION,
    LESSON_EXISTS,
    LESSON_ID_RE,
    LOG_SCHEMA,
    MAX_LIST_ITEMS,
    MAX_TEXT_BYTES,
    POLICY_INVALID,
    ROLE_KEY_MISMATCH,
    SEQ_GAP,
    SEVERITY_RANK,
    SHA256_RE,
    STATUS_ACTIVE,
    STATUS_CANDIDATE,
    STATUS_RETIRED,
    ForgeError,
)

ENTRY_KEYS = frozenset(
    {"schema", "seq", "prev_sha256", "action", "lesson_id", "role", "signer_key_id", "payload", "entry_sha256", "sig"}
)
BODY_KEYS = ENTRY_KEYS - {"entry_sha256", "sig"}
STEP_KEYS = frozenset({"command", "exit_code", "evidence_sha256"})
CF_KEYS = frozenset(
    {"lesson_id", "main_commit_sha", "baseline_clean_passed", "baseline", "counterfactual_repro_failed", "repro"}
)


def fail(code: str, message: str, *, exit_code: int = 1, detail: dict | None = None) -> ForgeError:
    return ForgeError(code, message, exit_code=exit_code, detail=detail)


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_text(v: object) -> bool:
    return isinstance(v, str) and 0 < len(v.encode("utf-8")) <= MAX_TEXT_BYTES


def _is_text_list(v: object) -> bool:
    return (
        isinstance(v, list)
        and len(v) <= MAX_LIST_ITEMS
        and all(_is_text(x) for x in v)
        and len(set(v)) == len(v)
    )


# ---------------------------------------------------------------- policy

def load_policy_roles(raw: bytes, *, pinned_sha256: str | None = None) -> dict[str, str]:
    """Verify a signed forge ``policy.json`` and return its 4-class role map (fail closed)."""
    if pinned_sha256 is not None and sha256_hex(raw) != pinned_sha256:
        raise fail(POLICY_INVALID, "policy bytes do not match pinned sha256")
    try:
        roles, _doc = verify_policy_bytes(raw)
    except ForgeError as exc:
        raise fail(POLICY_INVALID, f"policy rejected: {exc.code}: {exc.message}") from None
    return roles


def check_policy_roles(policy_roles: object) -> dict[str, str]:
    if not isinstance(policy_roles, dict) or set(policy_roles) != set(KEY_CLASSES):
        raise fail(POLICY_INVALID, f"policy roles must contain exact keys {KEY_CLASSES}")
    return policy_roles


# ---------------------------------------------------------------- entries

def entry_body(entry: dict) -> dict:
    return {k: entry[k] for k in BODY_KEYS}


def entry_digest(body: dict) -> str:
    return sha256_hex(jcs_dumps_bytes(body))


def parse_line(raw: bytes, *, line: int | None = None) -> dict:
    """Parse one log line; it must be strict, canonical RFC 8785 JCS with the exact entry keys."""
    ensure_phase1_paths()
    from qorhub_contract.constants import ContractError
    from qorhub_contract.strict_jcs import parse_canonical_jcs_bytes

    detail = {"line": line} if line is not None else None
    try:
        doc = parse_canonical_jcs_bytes(raw)
    except ContractError as exc:
        raise fail(ENTRY_MALFORMED, f"log line is not canonical JCS: {exc}", detail=detail) from None
    if not isinstance(doc, dict) or set(doc) != ENTRY_KEYS:
        raise fail(ENTRY_MALFORMED, "log line must contain exactly the entry fields", detail=detail)
    return doc


def _check_shape(entry: dict) -> None:
    if entry.get("schema") != LOG_SCHEMA:
        raise fail(ENTRY_MALFORMED, f"entry schema must equal {LOG_SCHEMA!r}")
    if not _is_int(entry.get("seq")) or entry["seq"] < 0:
        raise fail(ENTRY_MALFORMED, "seq must be a non-negative integer")
    for k in ("prev_sha256", "entry_sha256"):
        if not isinstance(entry.get(k), str) or not SHA256_RE.fullmatch(entry[k]):
            raise fail(ENTRY_MALFORMED, f"{k} must be 64 lowercase hex")
    if entry.get("action") not in ACTIONS:
        raise fail(ENTRY_MALFORMED, f"unknown action {entry.get('action')!r}")
    if not isinstance(entry.get("lesson_id"), str) or not LESSON_ID_RE.fullmatch(entry["lesson_id"]):
        raise fail(ENTRY_MALFORMED, "malformed lesson_id")
    if not isinstance(entry.get("payload"), dict):
        raise fail(ENTRY_MALFORMED, "payload must be an object")


def _check_role(entry: dict, policy_roles: dict[str, str]) -> None:
    role = entry.get("role")
    action = entry["action"]
    if role not in KEY_CLASSES:
        raise fail(ROLE_KEY_MISMATCH, f"unknown role {role!r}")
    if role not in ACTION_ROLES[action]:
        raise fail(ROLE_KEY_MISMATCH, f"role {role!r} may not sign {action}")
    if entry.get("signer_key_id") != policy_roles[role]:
        raise fail(ROLE_KEY_MISMATCH, f"signer_key_id is not the pinned {role!r} key")


def _check_signature(entry: dict) -> None:
    try:
        verify_canonical(entry["signer_key_id"], ENTRY_DOMAIN, entry_body(entry), entry.get("sig"))
    except ForgeError as exc:
        raise fail(INVALID_SIGNATURE, exc.message) from None


def check_counterfactual(payload: dict, lesson_id: str) -> None:
    """Two-way counterfactual gate: clean main baseline passes (exit 0) AND repro fails (exit != 0)."""
    main_sha = payload.get("main_commit_sha")
    cf = payload.get("counterfactual")
    if not _is_valid_real_sha(main_sha):
        raise fail(COUNTERFACTUAL_INCOMPLETE, "main_commit_sha must be a real 40-hex commit")
    if not isinstance(cf, dict) or set(cf) != CF_KEYS:
        raise fail(COUNTERFACTUAL_INCOMPLETE, f"counterfactual must contain exactly {sorted(CF_KEYS)}")
    for direction in ("baseline", "repro"):
        step = cf[direction]
        if (
            not isinstance(step, dict)
            or set(step) != STEP_KEYS
            or not _is_text(step["command"])
            or not _is_int(step["exit_code"])
            or not isinstance(step["evidence_sha256"], str)
            or not SHA256_RE.fullmatch(step["evidence_sha256"])
        ):
            raise fail(COUNTERFACTUAL_INCOMPLETE, f"{direction} needs command, int exit_code, evidence_sha256")
    for flag in ("baseline_clean_passed", "counterfactual_repro_failed"):
        if not isinstance(cf[flag], bool):
            raise fail(COUNTERFACTUAL_INCOMPLETE, f"{flag} must be a boolean")
    if cf["lesson_id"] != lesson_id:
        raise fail(COUNTERFACTUAL_FAILED, "counterfactual lesson_id does not match target lesson")
    if cf["main_commit_sha"] != main_sha:
        raise fail(COUNTERFACTUAL_FAILED, "counterfactual main_commit_sha does not match promotion")
    if cf["baseline_clean_passed"] is not True or cf["baseline"]["exit_code"] != 0:
        raise fail(COUNTERFACTUAL_FAILED, "baseline on clean main must pass with exit code 0")
    if cf["counterfactual_repro_failed"] is not True or cf["repro"]["exit_code"] == 0:
        raise fail(COUNTERFACTUAL_FAILED, "re-introduced failure must make the guardrail exit non-zero")
    if cf["baseline"]["evidence_sha256"] == cf["repro"]["evidence_sha256"]:
        raise fail(COUNTERFACTUAL_FAILED, "baseline and repro evidence digests must differ")


def _check_lifecycle(entry: dict, state: dict) -> None:
    action, lesson_id, payload = entry["action"], entry["lesson_id"], entry["payload"]
    current = state.get(lesson_id)
    if action == ACTION_PROPOSE:
        if set(payload) != {"finding", "rule", "severity", "tags", "paths"}:
            raise fail(ENTRY_MALFORMED, "propose payload must be finding, rule, severity, tags, paths")
        finding = payload["finding"]
        if not isinstance(finding, dict) or set(finding) != {"verdict", "finding_id", "commit_sha"}:
            raise fail(ENTRY_MALFORMED, "finding must contain exactly verdict, finding_id, commit_sha")
        if finding["verdict"] != "BLOCK":
            raise fail(BLOCK_VERDICT_REQUIRED, f"only BLOCK findings create lessons, got {finding['verdict']!r}")
        if not _is_text(finding["finding_id"]) or not _is_valid_real_sha(finding["commit_sha"]):
            raise fail(ENTRY_MALFORMED, "finding needs finding_id and a real 40-hex commit_sha")
        if not _is_text(payload["rule"]) or not isinstance(payload["severity"], str) or payload["severity"] not in SEVERITY_RANK:
            raise fail(ENTRY_MALFORMED, "rule text and severity (CRITICAL/HIGH/MEDIUM/LOW) required")
        if not _is_text_list(payload["tags"]) or not _is_text_list(payload["paths"]):
            raise fail(ENTRY_MALFORMED, "tags and paths must be lists of unique non-empty strings")
        if current is not None:
            raise fail(LESSON_EXISTS, f"lesson {lesson_id!r} already exists ({current['status']})")
        return
    if action == ACTION_PROMOTE:
        if set(payload) != {"main_commit_sha", "counterfactual"}:
            raise fail(COUNTERFACTUAL_INCOMPLETE, "promote payload must be main_commit_sha and counterfactual")
        if current is None or current["status"] != STATUS_CANDIDATE:
            got = None if current is None else current["status"]
            raise fail(INVALID_TRANSITION, f"promote needs a CANDIDATE lesson, got {got!r}")
        check_counterfactual(payload, lesson_id)
        return
    if set(payload) != {"reason"} or not _is_text(payload["reason"]):
        raise fail(ENTRY_MALFORMED, "retire payload must be a non-empty reason")
    if current is None or current["status"] not in (STATUS_CANDIDATE, STATUS_ACTIVE):
        got = None if current is None else current["status"]
        raise fail(INVALID_TRANSITION, f"retire needs a CANDIDATE or ACTIVE lesson, got {got!r}")


def check_entry(entry: dict, *, state: dict, policy_roles: dict[str, str], expected_seq: int, expected_prev: str) -> None:
    """The one gate every entry passes: shape, seq, chain link, digest, role key, signature, lifecycle."""
    check_policy_roles(policy_roles)
    if not isinstance(entry, dict) or set(entry) != ENTRY_KEYS:
        raise fail(ENTRY_MALFORMED, "entry must contain exactly the entry fields")
    _check_shape(entry)
    if entry["seq"] != expected_seq:
        raise fail(SEQ_GAP, f"expected seq {expected_seq}, got {entry['seq']}")
    if entry["prev_sha256"] != expected_prev:
        raise fail(CHAIN_BROKEN, f"prev_sha256 does not link to entry {expected_seq - 1}")
    if entry["entry_sha256"] != entry_digest(entry_body(entry)):
        raise fail(CHAIN_BROKEN, "entry_sha256 does not match entry body")
    _check_role(entry, policy_roles)
    _check_signature(entry)
    _check_lifecycle(entry, state)


def apply_entry(state: dict, entry: dict) -> None:
    """Fold an already-checked entry into the lesson state map."""
    lesson_id, payload = entry["lesson_id"], entry["payload"]
    if entry["action"] == ACTION_PROPOSE:
        state[lesson_id] = {
            "status": STATUS_CANDIDATE,
            "rule": payload["rule"],
            "severity": payload["severity"],
            "tags": list(payload["tags"]),
            "paths": list(payload["paths"]),
            "proposed_seq": entry["seq"],
            "promoted_seq": None,
        }
    elif entry["action"] == ACTION_PROMOTE:
        state[lesson_id]["status"] = STATUS_ACTIVE
        state[lesson_id]["promoted_seq"] = entry["seq"]
    elif entry["action"] == ACTION_RETIRE:
        state[lesson_id]["status"] = STATUS_RETIRED


def replay(log_bytes: bytes, policy_roles: dict[str, str]) -> tuple[dict, str, int]:
    """Replay every line from seq 0 to tip; return ``(state, tip_entry_sha256, entry_count)``."""
    check_policy_roles(policy_roles)
    if log_bytes and not log_bytes.endswith(b"\n"):
        raise fail(ENTRY_MALFORMED, "log must end with LF", detail={"line": log_bytes.count(b"\n")})
    lines = log_bytes.split(b"\n")[:-1] if log_bytes else []
    state: dict = {}
    prev = GENESIS_PREV
    for idx, raw in enumerate(lines):
        entry = parse_line(raw, line=idx)
        try:
            check_entry(entry, state=state, policy_roles=policy_roles, expected_seq=idx, expected_prev=prev)
        except ForgeError as exc:
            raise fail(exc.code, exc.message, exit_code=exc.exit_code, detail={"line": idx}) from None
        apply_entry(state, entry)
        prev = entry["entry_sha256"]
    return state, prev, len(lines)


def check_budget(max_rules: object, max_tokens: object) -> None:
    if not _is_int(max_rules) or max_rules <= 0:
        raise fail(INVALID_BUDGET, "max_rules must be a positive integer", exit_code=2)
    if not _is_int(max_tokens) or max_tokens <= 0:
        raise fail(INVALID_BUDGET, "max_tokens must be a positive integer", exit_code=2)
