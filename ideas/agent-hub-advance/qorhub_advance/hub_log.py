"""Read and verify QorHub log files (``qorhub.log.v0.4`` / ``v0.5`` / ``v0.6``) offline."""

from __future__ import annotations

import re
from pathlib import Path

from . import _deps  # noqa: F401
from qorhub_contract import (
    CONTRACT_PIN_ALLOWED_ROLE_CLASSES,
    LOG_SCHEMA_V04,
    LOG_SCHEMA_V05,
    LOG_SCHEMA_V06,
    ContractError,
    check_pin_not_expired,
    jcs_bytes,
    parse_canonical_jcs_bytes,
    sha256_hex,
    validate_contract_pin_entry,
    validate_hop_entry,
    validate_key_id,
)
from qorhub_replay.crypto import ed25519_verify_runtime

from .git_read import commit_exists_in_repo, is_placeholder_sha

_SUPPORTED_LOG_SCHEMAS = (LOG_SCHEMA_V04, LOG_SCHEMA_V05, LOG_SCHEMA_V06)
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_HEX128_RE = re.compile(r"\A[0-9a-f]{128}\Z")
_HEX40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_ZERO64 = "0" * 64
_REQUIRED_ENVELOPE = frozenset(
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


class HubLogError(ValueError):
    """Raised when a hub log is malformed, tampered, expired, or cites an invalid commit."""


def _verify_entry_sig(entry: dict, schema_version: str, idx: int) -> None:
    sig = entry.get("sig")
    if not isinstance(sig, str) or not _HEX128_RE.fullmatch(sig):
        raise HubLogError(f"line {idx}: sig must be 128 lowercase hex")
    key_id = entry.get("key_id")
    try:
        validate_key_id(key_id, field_path="/key_id")
    except ContractError as exc:
        raise HubLogError(f"line {idx}: {exc.message}") from None
    pub_bytes = bytes.fromhex(key_id.split(":", 1)[1])
    sig_bytes = bytes.fromhex(sig)
    unsigned = {k: v for k, v in entry.items() if k != "sig"}
    payload = schema_version.encode("ascii") + b"\x00" + jcs_bytes(unsigned)
    ok, reason = ed25519_verify_runtime(pub_bytes, payload, sig_bytes)
    if not ok:
        raise HubLogError(f"line {idx}: signature verification failed ({reason})")


def _extract_trust_roles(entry: dict, idx: int) -> dict[tuple[str, str], str]:
    body = entry.get("body")
    if not isinstance(body, dict) or not isinstance(body.get("roles"), list) or not body["roles"]:
        raise HubLogError(f"line {idx}: trust_root.body.roles must be a non-empty array")
    roles: dict[tuple[str, str], str] = {}
    for r_idx, item in enumerate(body["roles"]):
        if not isinstance(item, dict):
            raise HubLogError(f"line {idx}: trust_root.roles[{r_idx}] must be an object")
        role = item.get("role")
        rclass = item.get("class")
        kid = item.get("key_id")
        if not isinstance(role, str) or not isinstance(rclass, str):
            raise HubLogError(f"line {idx}: trust_root.roles[{r_idx}] missing role or class")
        try:
            validate_key_id(kid, field_path=f"/body/roles/{r_idx}/key_id")
        except ContractError as exc:
            raise HubLogError(f"line {idx}: {exc.message}") from None
        roles[(role, kid)] = rclass
    return roles


def _collect_commit_heads(entry: dict, commit_heads: list[str]) -> None:
    et = entry.get("entry_type")
    body = entry.get("body") or {}
    if et == "contract_pin":
        ch = (body.get("fields") or {}).get("commit_head")
        if ch is not None:
            commit_heads.append(ch)
    elif et == "hop":
        ch = body.get("commit_head")
        if ch is not None:
            commit_heads.append(ch)
    elif et == "build_commit":
        ch = body.get("commit")
        if ch is not None:
            commit_heads.append(ch)
    elif et == "approval":
        ch = (body.get("fields") or {}).get("commit")
        if ch is not None:
            commit_heads.append(ch)
    elif et == "advance":
        ch = body.get("merged_commit")
        if ch is not None:
            commit_heads.append(ch)


def read_hub_log(log_path: str | Path, *, repo_root: str | Path | None = None) -> dict:
    """Strictly parse and verify a QorHub log (v0.4/v0.5/v0.6) and extract its log head and commit head."""
    p = Path(log_path)
    if p.is_symlink() or not p.is_file():
        raise HubLogError(f"hub log is not a regular file: {log_path}")
    raw = p.read_bytes()
    if not raw:
        raise HubLogError("hub log is empty")
    if b"\r" in raw:
        raise HubLogError("hub log contains CR byte (0x0D)")
    raw_lines = raw[:-1].split(b"\n") if raw.endswith(b"\n") else raw.split(b"\n")
    if not raw_lines or any(not ln for ln in raw_lines):
        raise HubLogError("hub log contains empty lines")

    schema_version: str | None = None
    prev_hash = _ZERO64
    prev_ts_ms = -1
    line_shas: list[str] = []
    entries: list[dict] = []
    spine_heads: set[str] = set()
    trust_roles: dict[tuple[str, str], str] = {}
    pinned_commit_head: str | None = None
    pinned_valid_until_ms: int | None = None
    pinned_contracts: dict[str, dict] = {}
    commit_heads: list[str] = []
    task_ids: set[str] = set()
    last_hop: dict | None = None

    for idx, raw_line in enumerate(raw_lines):
        try:
            entry = parse_canonical_jcs_bytes(raw_line)
        except ContractError as exc:
            raise HubLogError(f"line {idx}: {exc.code}: {exc.message}") from None
        if not isinstance(entry, dict) or _REQUIRED_ENVELOPE - entry.keys():
            raise HubLogError(f"line {idx}: missing required envelope keys")
        sv = entry["schema_version"]
        if sv not in _SUPPORTED_LOG_SCHEMAS:
            raise HubLogError(f"line {idx}: unsupported schema_version {sv!r}")
        if schema_version is None:
            schema_version = sv
        elif sv != schema_version:
            raise HubLogError(f"line {idx}: mixed schema_version {sv!r} != {schema_version!r}")
        if isinstance(entry["seq"], bool) or entry["seq"] != idx:
            raise HubLogError(f"line {idx}: seq must equal {idx}")
        if isinstance(entry["ts_ms"], bool) or not isinstance(entry["ts_ms"], int) or entry["ts_ms"] < 0:
            raise HubLogError(f"line {idx}: ts_ms must be a non-negative integer")
        if entry["ts_ms"] < prev_ts_ms:
            raise HubLogError(f"line {idx}: ts_ms must be monotone non-decreasing")
        if entry["prev_hash"] != prev_hash:
            raise HubLogError(f"line {idx}: prev_hash mismatch")
        if not isinstance(entry["body"], dict):
            raise HubLogError(f"line {idx}: body must be an object")

        _verify_entry_sig(entry, schema_version, idx)
        line_sha = sha256_hex(raw_line)

        if idx == 0:
            if entry["entry_type"] != "trust_root":
                raise HubLogError("line 0: first entry must be trust_root")
            trust_roles = _extract_trust_roles(entry, idx)
            pair = (entry["role"], entry["key_id"])
            if pair not in trust_roles:
                raise HubLogError("line 0: trust_root signer key not listed in trust_root.roles")
        else:
            pair = (entry["role"], entry["key_id"])
            if pair not in trust_roles:
                raise HubLogError(f"line {idx}: signer {pair!r} not authorized in trust_root.roles")

        if schema_version == LOG_SCHEMA_V06:
            if idx == 1:
                if entry["entry_type"] != "contract_pin":
                    raise HubLogError("line 1: v0.6 log must place contract_pin at seq 1")
                try:
                    validate_contract_pin_entry(entry, now_ms=entry["ts_ms"])
                except ContractError as exc:
                    raise HubLogError(f"line {idx}: {exc.code}: {exc.message}") from None
                if trust_roles.get((entry["role"], entry["key_id"])) not in CONTRACT_PIN_ALLOWED_ROLE_CLASSES:
                    raise HubLogError("line 1: contract_pin signer class must be BROKER")
                fields = entry["body"]["fields"]
                if fields["trust_root_sha256"] != line_shas[0]:
                    raise HubLogError("line 1: contract_pin trust_root_sha256 mismatch")
                pinned_commit_head = fields["commit_head"]
                pinned_valid_until_ms = fields["valid_until_ms"]
                for item in fields["contracts"]:
                    pinned_contracts[item["package"]] = item
            elif idx >= 2:
                if entry["entry_type"] == "contract_pin":
                    raise HubLogError(f"line {idx}: second contract_pin forbidden")
                if entry["entry_type"] == "hop":
                    try:
                        validate_hop_entry(entry)
                        check_pin_not_expired(pinned_valid_until_ms, entry["ts_ms"])
                    except ContractError as exc:
                        raise HubLogError(f"line {idx}: {exc.code}: {exc.message}") from None
                    hb = entry["body"]
                    pkg_pin = pinned_contracts.get(hb["package"])
                    if pkg_pin is None:
                        raise HubLogError(f"line {idx}: INTERFACE_HOP_UNKNOWN_PACKAGE: {hb['package']}")
                    if hb["contract_sha256"] != pkg_pin["contract_sha256"]:
                        raise HubLogError(f"line {idx}: INTERFACE_HOP_CONTRACT_MISMATCH")
                    if hb["vectors_digest"] != pkg_pin["vectors_digest"]:
                        raise HubLogError(f"line {idx}: INTERFACE_VECTORS_DIGEST_MISMATCH")
                    if hb["commit_head"] != pinned_commit_head:
                        raise HubLogError(f"line {idx}: INTERFACE_HOP_COMMIT_HEAD_MISMATCH")
                    if hb["input_head"] not in spine_heads:
                        raise HubLogError(f"line {idx}: INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE")
                    pin_role_pairs = {(r["role"], r["key_id"]) for r in pkg_pin["roles"]}
                    if (entry["role"], entry["key_id"]) not in pin_role_pairs:
                        raise HubLogError(f"line {idx}: INTERFACE_ROLE_KEY_MISMATCH")
                    spine_heads.add(hb["output_digest"])
                    last_hop = {
                        "seq": idx,
                        "package": hb["package"],
                        "verdict": hb["verdict"],
                        "exit_code": hb["exit_code"],
                        "commit_head": hb["commit_head"],
                        "input_head": hb["input_head"],
                        "output_digest": hb["output_digest"],
                    }

        _collect_commit_heads(entry, commit_heads)
        task_ids.add(entry["task_id"])
        spine_heads.add(f"{idx}:{line_sha}")
        line_shas.append(line_sha)
        entries.append(entry)
        prev_hash = line_sha
        prev_ts_ms = entry["ts_ms"]

    if schema_version == LOG_SCHEMA_V06 and len(entries) < 2:
        raise HubLogError("v0.6 log requires contract_pin at seq 1")

    for ch in commit_heads:
        if not isinstance(ch, str) or not _HEX40_RE.fullmatch(ch) or is_placeholder_sha(ch):
            raise HubLogError(f"hub log cites placeholder or invalid commit head: {ch!r}")
        if repo_root is not None and not commit_exists_in_repo(repo_root, ch):
            raise HubLogError(f"hub log commit head {ch} not found in repo {repo_root}")

    last_seq = entries[-1]["seq"]
    last_sha = line_shas[-1]
    effective_commit_head = pinned_commit_head if pinned_commit_head is not None else (commit_heads[-1] if commit_heads else None)
    return {
        "schema_version": schema_version,
        "log_head": f"{last_seq}:{last_sha}",
        "log_head_obj": {"seq": last_seq, "sha256": last_sha},
        "commit_head": effective_commit_head,
        "commit_heads": commit_heads,
        "task_ids": sorted(task_ids),
        "entry_count": len(entries),
        "last_hop": last_hop,
    }
