"""Writer and replay verifier for the append-only, signed ``lessons.jsonl`` store."""

from __future__ import annotations

import os
from pathlib import Path

from qorhub.forge.constants import LESSON_DOMAIN, LESSON_SCHEMA
from qorhub.forge.crypto import jcs_dumps_bytes, key_id_from_priv_hex, sha256_hex, sign_canonical
from qorhub.forge.gate import sign_role_record

from .constants import ACTION_PROMOTE, ACTION_PROPOSE, ACTION_RETIRE, ENTRY_DOMAIN, LOG_SCHEMA
from .gate import apply_entry, check_entry, entry_digest, replay

SNAPSHOT_FILE = "lesson.json"


def build_entry(
    priv_hex: str,
    *,
    role: str,
    action: str,
    lesson_id: str,
    payload: dict,
    seq: int,
    prev_sha256: str,
) -> dict:
    """Build one signed entry: Ed25519 over ``ENTRY_DOMAIN || 0x00 || JCS(body)``."""
    body = {
        "schema": LOG_SCHEMA,
        "seq": seq,
        "prev_sha256": prev_sha256,
        "action": action,
        "lesson_id": lesson_id,
        "role": role,
        "signer_key_id": key_id_from_priv_hex(priv_hex),
        "payload": payload,
    }
    entry = dict(body)
    entry["entry_sha256"] = entry_digest(body)
    entry["sig"] = sign_canonical(priv_hex, ENTRY_DOMAIN, body)
    return entry


def encode_entry(entry: dict) -> bytes:
    return jcs_dumps_bytes(entry) + b"\n"


def _read_log(path: Path) -> bytes:
    return path.read_bytes() if path.exists() else b""


def append_entry(log_path: str | Path, policy_roles: dict[str, str], entry: dict) -> dict:
    """Replay the log, gate ``entry`` as the next line, and append it. The file is untouched on any refusal."""
    path = Path(log_path)
    before = _read_log(path)
    state, tip, count = replay(before, policy_roles)
    check_entry(entry, state=state, policy_roles=policy_roles, expected_seq=count, expected_prev=tip)
    apply_entry(state, entry)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(before + encode_entry(entry))
    os.replace(tmp, path)
    return entry


def append_signed(
    log_path: str | Path,
    policy_roles: dict[str, str],
    priv_hex: str,
    *,
    role: str,
    action: str,
    lesson_id: str,
    payload: dict,
) -> dict:
    """Sign the next entry at the current tip and append it through the shared gate."""
    _state, tip, count = replay(_read_log(Path(log_path)), policy_roles)
    entry = build_entry(
        priv_hex, role=role, action=action, lesson_id=lesson_id, payload=payload, seq=count, prev_sha256=tip
    )
    return append_entry(log_path, policy_roles, entry)


def propose(log_path, policy_roles, priv_hex, *, role, lesson_id, finding, rule, severity, tags=(), paths=()) -> dict:
    payload = {"finding": finding, "rule": rule, "severity": severity, "tags": list(tags), "paths": list(paths)}
    return append_signed(log_path, policy_roles, priv_hex, role=role, action=ACTION_PROPOSE, lesson_id=lesson_id, payload=payload)


def promote(log_path, policy_roles, priv_hex, *, role, lesson_id, main_commit_sha, counterfactual) -> dict:
    payload = {"main_commit_sha": main_commit_sha, "counterfactual": counterfactual}
    return append_signed(log_path, policy_roles, priv_hex, role=role, action=ACTION_PROMOTE, lesson_id=lesson_id, payload=payload)


def retire(log_path, policy_roles, priv_hex, *, role, lesson_id, reason) -> dict:
    return append_signed(
        log_path, policy_roles, priv_hex, role=role, action=ACTION_RETIRE, lesson_id=lesson_id, payload={"reason": reason}
    )


def verify_lessons_log(log_bytes: bytes, policy_roles: dict[str, str]) -> dict:
    """Replay-verify every line from seq 0 to tip against pinned policy keys (raises on any failure)."""
    state, tip, count = replay(log_bytes, policy_roles)
    return {
        "ok": True,
        "entry_count": count,
        "tip_entry_sha256": tip,
        "log_sha256": sha256_hex(log_bytes),
        "lessons": {k: state[k]["status"] for k in sorted(state)},
    }


def build_lessons_snapshot(log_bytes: bytes, policy_roles: dict[str, str], reviewer_priv_hex: str) -> bytes:
    """Reviewer-signed ``lesson.json`` snapshot of a verified log, in the forge refs/qorhub/lessons format."""
    summary = verify_lessons_log(log_bytes, policy_roles)
    payload = {
        "schema": LESSON_SCHEMA,
        "log_schema": LOG_SCHEMA,
        "entry_count": summary["entry_count"],
        "tip_entry_sha256": summary["tip_entry_sha256"],
        "log_sha256": summary["log_sha256"],
        "lessons": summary["lessons"],
    }
    return sign_role_record(payload, "reviewer", LESSON_DOMAIN, reviewer_priv_hex)
