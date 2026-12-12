"""Single shared gate helper for ref checks, 4-role separation, and atomic promote."""

from __future__ import annotations

import os
import shlex
import sys
from pathlib import Path

from .constants import (
    COMMIT_SHA_MISMATCH,
    GIT_ERROR,
    KEY_CLASSES,
    LESSON_DOMAIN,
    LESSON_SCHEMA,
    LOG_REPLAY_REJECTED,
    OID_RE,
    OWNER_APPROVAL_REQUIRED,
    OWNER_PROMOTE_DOMAIN,
    OWNER_PROMOTE_SCHEMA,
    POLICY_INVALID,
    RECEIPT_DOMAIN,
    RECEIPT_SCHEMA,
    REF_DELETE_FORBIDDEN,
    REF_LEDGER,
    REF_LESSONS,
    REF_NON_FAST_FORWARD,
    REF_POLICY,
    REF_PREFIX,
    REF_TASKS_PREFIX,
    REVIEWER_APPROVAL_REQUIRED,
    REVIEW_DOMAIN,
    REVIEW_SCHEMA,
    ROLE_KEY_MISMATCH,
    SIGNATURE_INVALID,
    TASK_ID_RE,
    TASK_SNAPSHOT_DOMAIN,
    TASK_SNAPSHOT_SCHEMA,
    ZERO_OID,
    ForgeError,
)
from .crypto import (
    ensure_phase1_paths,
    jcs_dumps_bytes,
    key_id_from_priv_hex,
    parse_strict_json,
    sha256_hex,
    sign_canonical,
    verify_canonical,
)
from .git_ops import (
    commit_files_to_ref,
    init_bare_repo,
    is_ancestor,
    list_commit_range,
    list_tree_paths,
    push_ref_to_remote,
    read_blob_from_commit,
    resolve_ref,
    rollback_ref,
    run_git,
)
from .policy import build_signed_policy, load_and_verify_policy, verify_policy_bytes

_PLACEHOLDER_SHAS = frozenset({c * 40 for c in "0123456789abcdef"})


def _is_valid_real_sha(sha: object) -> bool:
    return isinstance(sha, str) and bool(OID_RE.fullmatch(sha)) and sha not in _PLACEHOLDER_SHAS


def sign_role_record(
    payload: dict,
    role: str,
    domain: str,
    priv_hex: str,
) -> bytes:
    """Create canonical signed JSON bytes for reviewer, owner, or task artifacts."""
    if role not in KEY_CLASSES:
        raise ForgeError(ROLE_KEY_MISMATCH, f"unknown role {role!r}", exit_code=2)
    kid = key_id_from_priv_hex(priv_hex)
    sig = sign_canonical(priv_hex, domain, payload)
    return jcs_dumps_bytes({"payload": payload, "role": role, "key_id": kid, "sig": sig})


def verify_role_record(
    raw: bytes,
    *,
    expected_role: str,
    expected_schema: str,
    domain: str,
    policy_roles: dict[str, str],
    err_on_missing: str = SIGNATURE_INVALID,
) -> dict:
    """Single shared predicate verifying strict JSON, disjoint role binding, and Ed25519 sig."""
    if expected_role not in KEY_CLASSES or expected_role not in policy_roles:
        raise ForgeError(ROLE_KEY_MISMATCH, f"unsupported role {expected_role!r}", exit_code=1)
    if not raw:
        raise ForgeError(err_on_missing, f"empty {expected_role} record", exit_code=1)

    doc = parse_strict_json(raw, err_code=err_on_missing)
    if not isinstance(doc, dict) or set(doc.keys()) != {"payload", "role", "key_id", "sig"}:
        raise ForgeError(err_on_missing, f"malformed {expected_role} envelope", exit_code=1)

    role = doc.get("role")
    key_id = doc.get("key_id")
    if role != expected_role:
        raise ForgeError(
            ROLE_KEY_MISMATCH,
            f"expected role {expected_role!r}, got {role!r}",
            exit_code=1,
        )
    if key_id != policy_roles[expected_role]:
        raise ForgeError(
            ROLE_KEY_MISMATCH,
            f"key_id {key_id!r} is not bound to role {expected_role!r}",
            exit_code=1,
        )

    payload = doc.get("payload")
    if not isinstance(payload, dict) or payload.get("schema") != expected_schema:
        raise ForgeError(
            err_on_missing,
            f"{expected_role} payload schema must equal {expected_schema!r}",
            exit_code=1,
        )

    verify_canonical(key_id, domain, payload, doc.get("sig"))
    return doc


_LOG_ROLE_TO_POLICY_ROLE: dict[str, str] = {
    "BUILDER": "builder",
    "RUNNER": "builder",
    "REVIEWER": "reviewer",
    "CHECKER": "reviewer",
    "BROKER": "gatekeeper",
    "GATEKEEPER": "gatekeeper",
    "OWNER": "owner",
    "HUMAN": "owner",
}


def replay_v06_log(
    log_bytes: bytes,
    policy_roles: dict[str, str],
    *,
    target_commit_sha: str | None,
    repo_root: str | Path | None = None,
    contracts: dict[str, dict | str | Path] | None = None,
    expected_trust_root_pin: str | None = None,
    require_commit_pin: bool = True,
) -> dict:
    """Verify a ``qorhub.log.v0.6`` chain via U2 ``qorhub_replay`` and bind exact policy roles & commit."""
    ensure_phase1_paths()
    from qorhub_replay.checker import check_log_bytes
    from qorhub_replay.strict_json import StrictJsonError, parse_strict_json_bytes

    if not log_bytes:
        raise ForgeError(LOG_REPLAY_REJECTED, "empty log bytes", exit_code=1)
    lines = [ln for ln in log_bytes.split(b"\n") if ln]
    if not lines:
        raise ForgeError(LOG_REPLAY_REJECTED, "empty log", exit_code=1)

    try:
        first_entry = parse_strict_json_bytes(lines[0])
    except StrictJsonError as exc:
        raise ForgeError(LOG_REPLAY_REJECTED, f"invalid trust_root line: {exc}", exit_code=1) from None
    if not isinstance(first_entry, dict) or first_entry.get("schema_version") != "qorhub.log.v0.6":
        raise ForgeError(LOG_REPLAY_REJECTED, "log must use qorhub.log.v0.6", exit_code=1)

    actual_pin = sha256_hex(lines[0])
    if expected_trust_root_pin is not None and actual_pin != expected_trust_root_pin:
        raise ForgeError(
            LOG_REPLAY_REJECTED,
            f"trust_root pin mismatch: expected {expected_trust_root_pin!r}, got {actual_pin!r}",
            exit_code=1,
        )

    role_rows = (first_entry.get("body") or {}).get("roles") or []
    role_keys_in_log: dict[str, str] = {}
    for row in role_rows:
        if isinstance(row, dict) and isinstance(row.get("class"), str) and isinstance(row.get("key_id"), str):
            role_keys_in_log[row["class"]] = row["key_id"]

    if not role_keys_in_log:
        raise ForgeError(ROLE_KEY_MISMATCH, "log trust_root declares no role keys", exit_code=1)

    # Exact role-to-key binding against active policy_roles (rejects role swaps & builder-only logs).
    for rcls, rkid in role_keys_in_log.items():
        mapped_policy_role = _LOG_ROLE_TO_POLICY_ROLE.get(rcls)
        if mapped_policy_role is None:
            raise ForgeError(
                ROLE_KEY_MISMATCH,
                f"log trust_root declares unknown role class {rcls!r}",
                exit_code=1,
            )
        expected_kid = policy_roles[mapped_policy_role]
        if rkid != expected_kid:
            raise ForgeError(
                ROLE_KEY_MISMATCH,
                f"log trust_root role {rcls!r} key {rkid!r} != policy {mapped_policy_role!r} key {expected_kid!r}",
                exit_code=1,
            )

    report, exit_code = check_log_bytes(
        log_bytes,
        trust_root_pin=actual_pin,
        mode="v0.5-canonical",
        optional_checks="none",
        repo_root=repo_root,
        contracts=contracts,
    )
    if exit_code != 0 or report.get("verdict") != "ACCEPT":
        rej = report.get("reject") or {}
        raise ForgeError(
            LOG_REPLAY_REJECTED,
            f"qorhub_replay rejected log (verdict={report.get('verdict')}, exit={exit_code}, code={rej.get('code')})",
            exit_code=1,
            detail={"replay_verdict": report.get("verdict"), "replay_exit_code": exit_code, "reject": rej},
        )

    # Scan ALL entries for contract_pin and bind commit_head to target_commit_sha regardless of seq.
    if target_commit_sha is not None:
        found_pin = False
        for idx, raw_ln in enumerate(lines[1:], start=1):
            try:
                entry = parse_strict_json_bytes(raw_ln)
            except StrictJsonError as exc:
                raise ForgeError(LOG_REPLAY_REJECTED, f"invalid seq {idx} entry: {exc}", exit_code=1) from None
            if entry.get("entry_type") == "contract_pin":
                found_pin = True
                pin_commit = (entry.get("body") or {}).get("fields", {}).get("commit_head")
                if pin_commit != target_commit_sha:
                    raise ForgeError(
                        COMMIT_SHA_MISMATCH,
                        f"log contract_pin commit_head {pin_commit!r} != {target_commit_sha!r}",
                        exit_code=1,
                    )
        if require_commit_pin and not found_pin:
            raise ForgeError(
                COMMIT_SHA_MISMATCH,
                "log missing contract_pin entry binding target commit_sha",
                exit_code=1,
            )

    return report


def _check_single_qorhub_commit(
    repo: str | Path,
    ref_name: str,
    commit_oid: str,
    cached_policy_roles: dict[str, str] | None,
    prev_owner_key: str | None,
) -> tuple[dict[str, str] | None, str | None]:
    """Validate tree paths and signed payloads for a single commit on ``refs/qorhub/*``."""
    paths = set(list_tree_paths(repo, commit_oid))

    if ref_name == REF_POLICY:
        if paths != {"policy.json"}:
            raise ForgeError(
                POLICY_INVALID,
                f"refs/qorhub/policy commit must contain only policy.json, got {sorted(paths)!r}",
                exit_code=1,
            )
        new_roles, _ = load_and_verify_policy(
            repo,
            rev=commit_oid,
            expected_signer_key_id=prev_owner_key,
        )
        return new_roles, new_roles["owner"]

    if cached_policy_roles is None:
        cached_policy_roles, _ = load_and_verify_policy(repo, rev=REF_POLICY)

    if ref_name.startswith(REF_TASKS_PREFIX):
        task_id = ref_name[len(REF_TASKS_PREFIX) :]
        if not TASK_ID_RE.fullmatch(task_id):
            raise ForgeError(POLICY_INVALID, f"invalid task ref {ref_name!r}", exit_code=1)
        if paths != {"snapshot.json"}:
            raise ForgeError(
                POLICY_INVALID,
                f"{ref_name} commit must contain only snapshot.json, got {sorted(paths)!r}",
                exit_code=1,
            )
        snap_raw = read_blob_from_commit(repo, commit_oid, "snapshot.json")
        if snap_raw is None:
            raise ForgeError(POLICY_INVALID, f"missing snapshot.json in {ref_name}", exit_code=1)
        verify_role_record(
            snap_raw,
            expected_role="builder",
            expected_schema=TASK_SNAPSHOT_SCHEMA,
            domain=TASK_SNAPSHOT_DOMAIN,
            policy_roles=cached_policy_roles,
        )
        return cached_policy_roles, prev_owner_key

    if ref_name == REF_LEDGER:
        allowed_ledger = {"receipt.json", "review.json", "log.jsonl", "contracts.json"}
        extra = paths - allowed_ledger
        if extra:
            raise ForgeError(
                POLICY_INVALID,
                f"refs/qorhub/ledger commit contains unrecognized files: {sorted(extra)!r}",
                exit_code=1,
            )
        receipt_raw = read_blob_from_commit(repo, commit_oid, "receipt.json") if "receipt.json" in paths else None
        review_raw = read_blob_from_commit(repo, commit_oid, "review.json") if "review.json" in paths else None
        log_raw = read_blob_from_commit(repo, commit_oid, "log.jsonl") if "log.jsonl" in paths else None
        if receipt_raw is None and review_raw is None and log_raw is None:
            raise ForgeError(
                POLICY_INVALID,
                "refs/qorhub/ledger commit must contain receipt.json, review.json, or log.jsonl",
                exit_code=1,
            )
        if receipt_raw is not None:
            verify_role_record(
                receipt_raw,
                expected_role="gatekeeper",
                expected_schema=RECEIPT_SCHEMA,
                domain=RECEIPT_DOMAIN,
                policy_roles=cached_policy_roles,
            )
        if review_raw is not None:
            verify_role_record(
                review_raw,
                expected_role="reviewer",
                expected_schema=REVIEW_SCHEMA,
                domain=REVIEW_DOMAIN,
                policy_roles=cached_policy_roles,
            )
        if log_raw is not None:
            contracts_raw = read_blob_from_commit(repo, commit_oid, "contracts.json") if "contracts.json" in paths else None
            contracts_arg = parse_strict_json(contracts_raw, err_code=LOG_REPLAY_REJECTED) if contracts_raw else None
            replay_v06_log(
                log_raw,
                cached_policy_roles,
                target_commit_sha=None,
                contracts=contracts_arg if isinstance(contracts_arg, dict) else None,
                require_commit_pin=False,
            )
        return cached_policy_roles, prev_owner_key

    if ref_name == REF_LESSONS:
        if paths != {"lesson.json"}:
            raise ForgeError(
                POLICY_INVALID,
                f"refs/qorhub/lessons commit must contain only lesson.json, got {sorted(paths)!r}",
                exit_code=1,
            )
        lesson_raw = read_blob_from_commit(repo, commit_oid, "lesson.json")
        if lesson_raw is None:
            raise ForgeError(POLICY_INVALID, "missing lesson.json in refs/qorhub/lessons", exit_code=1)
        verify_role_record(
            lesson_raw,
            expected_role="reviewer",
            expected_schema=LESSON_SCHEMA,
            domain=LESSON_DOMAIN,
            policy_roles=cached_policy_roles,
        )
        return cached_policy_roles, prev_owner_key

    raise ForgeError(POLICY_INVALID, f"unknown qorhub ref {ref_name!r}", exit_code=1)


def _check_qorhub_ref_content(
    repo: str | Path,
    ref_name: str,
    old_oid: str,
    new_oid: str,
    cached_policy_roles: dict[str, str] | None,
) -> dict[str, str] | None:
    """Validate every commit in ``old_oid..new_oid`` under ``refs/qorhub/*`` (B2)."""
    prev_owner_key: str | None = None
    if ref_name == REF_POLICY and old_oid != ZERO_OID:
        old_roles, _ = load_and_verify_policy(repo, rev=old_oid)
        prev_owner_key = old_roles["owner"]

    commits = list_commit_range(repo, old_oid, new_oid)
    roles = cached_policy_roles
    for commit_oid in commits:
        roles, prev_owner_key = _check_single_qorhub_commit(
            repo,
            ref_name,
            commit_oid,
            roles,
            prev_owner_key,
        )
    return roles


def check_ref_updates(
    repo: str | Path,
    updates: list[tuple[str, str, str]],
) -> dict:
    """Single shared gate helper validating all pre-receive ref updates atomically."""
    if not isinstance(updates, list) or not updates:
        raise ForgeError(GIT_ERROR, "no ref updates supplied", exit_code=2)

    policy_roles: dict[str, str] | None = None
    checked: list[str] = []

    for old_oid, new_oid, ref_name in updates:
        if not OID_RE.fullmatch(old_oid) or not OID_RE.fullmatch(new_oid) or not isinstance(ref_name, str) or not ref_name:
            raise ForgeError(GIT_ERROR, f"malformed ref update line: {(old_oid, new_oid, ref_name)!r}", exit_code=2)

        if ref_name.startswith(REF_PREFIX):
            if new_oid == ZERO_OID:
                raise ForgeError(
                    REF_DELETE_FORBIDDEN,
                    f"deletion of {ref_name!r} is forbidden",
                    exit_code=1,
                    detail={"ref": ref_name},
                )
            if old_oid != ZERO_OID:
                if not is_ancestor(repo, old_oid, new_oid):
                    raise ForgeError(
                        REF_NON_FAST_FORWARD,
                        f"non-fast-forward update to {ref_name!r} is forbidden",
                        exit_code=1,
                        detail={"ref": ref_name, "old_oid": old_oid, "new_oid": new_oid},
                    )
            policy_roles = _check_qorhub_ref_content(repo, ref_name, old_oid, new_oid, policy_roles)
        checked.append(ref_name)

    return {"ok": True, "checked": checked}


def init_bare_gatekeeper(
    repo_path: str | Path,
    *,
    roles: dict[str, str],
    owner_priv_hex: str,
    created_ms: int = 1796980000000,
) -> Path:
    """Initialize a bare gatekeeper repo with pre-receive hook and signed refs/qorhub/policy."""
    repo = init_bare_repo(repo_path)
    policy_bytes = build_signed_policy(roles, owner_priv_hex, created_ms=created_ms)
    commit_files_to_ref(
        repo,
        REF_POLICY,
        {"policy.json": policy_bytes},
        "forge: seed owner-signed refs/qorhub/policy",
        expected_old_oid=ZERO_OID,
    )

    repo_root = ensure_phase1_paths()
    py_dir = (repo_root / "python").as_posix()
    py_exe = Path(sys.executable).as_posix()
    hook_path = repo / "hooks" / "pre-receive"
    hook_path.parent.mkdir(parents=True, exist_ok=True)
    hook_script = (
        "#!/bin/sh\n"
        f"PYTHONPATH={shlex.quote(py_dir)} {shlex.quote(py_exe)} -W error -m qorhub.forge pre-receive --repo \"$(pwd)\"\n"
    )
    hook_path.write_bytes(hook_script.encode("utf-8"))
    if os.name != "nt":
        os.chmod(hook_path, 0o755)
    return repo


def promote(
    *,
    gatekeeper_repo: str | Path,
    upstream_remote: str | Path,
    branch_ref: str,
    target_sha: str,
    log_bytes: bytes,
    reviewer_approval_bytes: bytes,
    owner_approval_bytes: bytes,
    gatekeeper_priv_hex: str,
    ts_ms: int = 1796980001000,
    repo_root: str | Path | None = None,
    contracts: dict[str, dict | str | Path] | None = None,
) -> dict:
    """Atomically verify policy, commit match, v0.6 replay, reviewer+owner approvals, push, and record receipt."""
    if not _is_valid_real_sha(target_sha):
        raise ForgeError(COMMIT_SHA_MISMATCH, f"invalid target_sha {target_sha!r}", exit_code=1)
    if not isinstance(branch_ref, str) or not branch_ref.startswith("refs/heads/"):
        raise ForgeError(GIT_ERROR, f"branch_ref must start with refs/heads/, got {branch_ref!r}", exit_code=2)

    # 1. Policy check (fails closed on missing/malformed/bad-signature policy)
    policy_roles, _ = load_and_verify_policy(gatekeeper_repo, rev=REF_POLICY)

    # 2. Target branch in gatekeeper must sit at exact reviewed target_sha
    branch_oid = resolve_ref(gatekeeper_repo, branch_ref)
    if branch_oid != target_sha:
        raise ForgeError(
            COMMIT_SHA_MISMATCH,
            f"gatekeeper {branch_ref} is at {branch_oid!r}, expected {target_sha!r}",
            exit_code=1,
        )

    # 3. Verify gatekeeper key matches policy
    gatekeeper_kid = key_id_from_priv_hex(gatekeeper_priv_hex)
    if gatekeeper_kid != policy_roles["gatekeeper"]:
        raise ForgeError(
            ROLE_KEY_MISMATCH,
            "gatekeeper signing key does not match policy gatekeeper key",
            exit_code=1,
        )

    log_digest = sha256_hex(log_bytes)

    # 4. Verify reviewer ACCEPT approval for target_sha, branch_ref, and log_sha256 (S1)
    rev_doc = verify_role_record(
        reviewer_approval_bytes,
        expected_role="reviewer",
        expected_schema=REVIEW_SCHEMA,
        domain=REVIEW_DOMAIN,
        policy_roles=policy_roles,
        err_on_missing=REVIEWER_APPROVAL_REQUIRED,
    )
    rev_payload = rev_doc["payload"]
    if rev_payload.get("verdict") != "ACCEPT":
        raise ForgeError(
            REVIEWER_APPROVAL_REQUIRED,
            f"reviewer verdict must be 'ACCEPT', got {rev_payload.get('verdict')!r}",
            exit_code=1,
        )
    if rev_payload.get("commit_sha") != target_sha:
        raise ForgeError(
            COMMIT_SHA_MISMATCH,
            f"reviewer approval commit_sha {rev_payload.get('commit_sha')!r} != {target_sha!r}",
            exit_code=1,
        )
    if rev_payload.get("target_ref") != branch_ref:
        raise ForgeError(
            REVIEWER_APPROVAL_REQUIRED,
            f"reviewer approval target_ref {rev_payload.get('target_ref')!r} != {branch_ref!r}",
            exit_code=1,
        )
    if rev_payload.get("log_sha256") != log_digest:
        raise ForgeError(
            REVIEWER_APPROVAL_REQUIRED,
            f"reviewer approval log_sha256 {rev_payload.get('log_sha256')!r} != {log_digest!r}",
            exit_code=1,
        )

    # 5. Verify owner PROMOTE approval for target_sha, branch_ref, and log_sha256 (S1)
    own_doc = verify_role_record(
        owner_approval_bytes,
        expected_role="owner",
        expected_schema=OWNER_PROMOTE_SCHEMA,
        domain=OWNER_PROMOTE_DOMAIN,
        policy_roles=policy_roles,
        err_on_missing=OWNER_APPROVAL_REQUIRED,
    )
    own_payload = own_doc["payload"]
    if own_payload.get("action") != "PROMOTE":
        raise ForgeError(
            OWNER_APPROVAL_REQUIRED,
            f"owner approval action must be 'PROMOTE', got {own_payload.get('action')!r}",
            exit_code=1,
        )
    if own_payload.get("commit_sha") != target_sha:
        raise ForgeError(
            COMMIT_SHA_MISMATCH,
            f"owner approval commit_sha {own_payload.get('commit_sha')!r} != {target_sha!r}",
            exit_code=1,
        )
    if own_payload.get("target_ref") != branch_ref:
        raise ForgeError(
            OWNER_APPROVAL_REQUIRED,
            f"owner approval target_ref {own_payload.get('target_ref')!r} != {branch_ref!r}",
            exit_code=1,
        )
    if own_payload.get("log_sha256") != log_digest:
        raise ForgeError(
            OWNER_APPROVAL_REQUIRED,
            f"owner approval log_sha256 {own_payload.get('log_sha256')!r} != {log_digest!r}",
            exit_code=1,
        )

    # 6. Verify qorhub.log.v0.6 replay ACCEPT via qorhub_replay
    replay_report = replay_v06_log(
        log_bytes,
        policy_roles,
        target_commit_sha=target_sha,
        repo_root=repo_root,
        contracts=contracts,
    )

    # 7. Atomically record gatekeeper receipt to refs/qorhub/ledger BEFORE pushing upstream (B4).
    #    If ledger write fails, upstream is never touched; if upstream push fails, roll back ledger.
    receipt_payload = {
        "schema": RECEIPT_SCHEMA,
        "branch_ref": branch_ref,
        "commit_sha": target_sha,
        "log_sha256": log_digest,
        "log_head": replay_report.get("log_head"),
        "reviewer_key_id": rev_doc["key_id"],
        "owner_key_id": own_doc["key_id"],
        "gatekeeper_key_id": gatekeeper_kid,
        "ts_ms": int(ts_ms),
    }
    receipt_bytes = sign_role_record(
        receipt_payload,
        role="gatekeeper",
        domain=RECEIPT_DOMAIN,
        priv_hex=gatekeeper_priv_hex,
    )
    old_ledger_oid = resolve_ref(gatekeeper_repo, REF_LEDGER)
    ledger_oid = commit_files_to_ref(
        gatekeeper_repo,
        REF_LEDGER,
        {"receipt.json": receipt_bytes},
        f"forge: promote {branch_ref} @ {target_sha[:12]}",
        expected_old_oid=ZERO_OID if old_ledger_oid is None else old_ledger_oid,
    )
    try:
        push_ref_to_remote(gatekeeper_repo, upstream_remote, target_sha, branch_ref)
    except Exception:
        rollback_ref(gatekeeper_repo, REF_LEDGER, old_ledger_oid, ledger_oid)
        raise
    return {
        "ok": True,
        "branch_ref": branch_ref,
        "commit_sha": target_sha,
        "ledger_oid": ledger_oid,
        "receipt": receipt_payload,
    }
