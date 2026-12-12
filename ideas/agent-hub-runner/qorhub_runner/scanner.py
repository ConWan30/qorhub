"""Read-only repository and hub-log scanner for qor-loop (executes: false).

Never mutates files, never runs git push/merge/commit, never modifies GitHub state.
Every returned recommendation and report carries ``executes: False``.
"""

from __future__ import annotations

import glob
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import _contract  # noqa: F401
from qorhub_contract.constants import (
    BOM_FORBIDDEN,
    CONTRACT_SCHEMA_INVALID,
    CR_FORBIDDEN,
    INTERFACE_CONTRACT_PIN_INVALID,
    INTERFACE_CONTRACT_PIN_MISSING,
    INTERFACE_CONTRACT_PIN_NOT_SEQ_1,
    INTERFACE_HOP_COMMIT_HEAD_MISMATCH,
    INTERFACE_HOP_CONTRACT_MISMATCH,
    INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE,
    INTERFACE_HOP_UNKNOWN_PACKAGE,
    INTERFACE_SECOND_CONTRACT_PIN,
    INTERFACE_VECTORS_DIGEST_MISMATCH,
    LEASE_ID_RE,
    LOG_SCHEMA_V04,
    LOG_SCHEMA_V05,
    LOG_SCHEMA_V06,
    NON_CANONICAL_BYTES,
    ROLE_RE,
    SAFE_INT_MAX,
    SHA256_RE,
    SIG_RE,
    TASK_ID_RE as CONTRACT_TASK_ID_RE,
    ContractError,
)
from qorhub_contract.schema import (
    check_pin_not_expired,
    validate_contract_pin_entry,
    validate_hop_entry,
)
from qorhub_contract.strict_jcs import (
    jcs_bytes,
    parse_strict_json_bytes,
    sha256_hex,
    validate_key_id,
)

TASK_ID_RE = re.compile(r"(T-\d{4})")
STATUS_RE = re.compile(r"^Status:\s*(.+)$", re.M)
FOR_RE = re.compile(r"^For:\s*(.+)$", re.M)
OWNER_RE = re.compile(r"^Owner:\s*(.+)$", re.M)
TITLE_RE = re.compile(r"^#\s+(.+)$", re.M)

_SUPPORTED_LOG_SCHEMAS = frozenset({LOG_SCHEMA_V04, LOG_SCHEMA_V05, LOG_SCHEMA_V06})
_ZERO_HASH = "0" * 64
_ENVELOPE_KEYS = frozenset({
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
})
_V04_ENTRY_TYPES = frozenset({
    "task_open",
    "lease_grant",
    "check_in",
    "lease_expire",
    "lease_reclaim",
    "submit_result",
    "review_commit",
    "reveal",
    "gate_decision",
    "approval",
    "tripwire",
    "honesty_score",
    "tests_sealed",
    "build_commit",
    "tests_reveal",
    "tests_run",
    "blast_radius",
    "test_contest",
    "failure_disclosure",
    "advance",
    "trust_root",
    "adequacy_review",
    "contest_ruling",
})
_V06_ENTRY_TYPES = _V04_ENTRY_TYPES | frozenset({"contract_pin", "hop"})


class RunnerLogError(ContractError):
    """Structured rejection raised when a scanned hub log fails closed."""

    def __init__(self, code: str, field_path: str, message: str, *, seq: Optional[int] = None):
        super().__init__(code, field_path, message)
        self.seq = seq


def _normalize_role(raw: str) -> str:
    s = raw.strip()
    for role in ("AG-MAIN", "AG-SCOUT", "QorProof", "QorVolution", "QorEng", "DEVIN-SCOUT", "DEVIN-DATA"):
        if s.upper().startswith(role.upper()):
            return role
    return s.split()[0] if s else "AG-MAIN"


def _normalize_status(raw: str) -> str:
    s = raw.strip().upper()
    for st in ("OPEN", "CLAIMED", "DONE", "WAITING", "BLOCKED"):
        if s.startswith(st):
            return st
    return "UNKNOWN"


def scan_tasks(repo_root: str) -> List[Dict[str, Any]]:
    tasks_dir = os.path.join(repo_root, "tasks")
    if not os.path.isdir(tasks_dir):
        return []
    out: List[Dict[str, Any]] = []
    for path in sorted(glob.glob(os.path.join(tasks_dir, "T-*.md"))):
        rel = os.path.relpath(path, repo_root).replace("\\", "/")
        with open(path, encoding="utf-8", errors="replace") as f:
            txt = f.read()
        m_id = TASK_ID_RE.search(os.path.basename(path))
        task_id = m_id.group(1) if m_id else os.path.basename(path)
        m_st = STATUS_RE.search(txt)
        m_fr = FOR_RE.search(txt)
        m_ow = OWNER_RE.search(txt)
        m_ti = TITLE_RE.search(txt)
        raw_status = m_st.group(1).strip() if m_st else "UNKNOWN"
        raw_who = m_fr.group(1).strip() if m_fr else (m_ow.group(1).strip() if m_ow else "AG-MAIN")
        out.append({
            "task_id": task_id,
            "path": rel,
            "title": m_ti.group(1).strip() if m_ti else task_id,
            "status": _normalize_status(raw_status),
            "status_raw": raw_status,
            "role": _normalize_role(raw_who),
            "role_raw": raw_who,
        })
    return out


def scan_evidence(repo_root: str) -> List[Dict[str, Any]]:
    ev_root = os.path.join(repo_root, "ops", "evidence")
    if not os.path.isdir(ev_root):
        return []
    out: List[Dict[str, Any]] = []
    for name in sorted(os.listdir(ev_root)):
        sub = os.path.join(ev_root, name)
        if not os.path.isdir(sub):
            continue
        ledger_p = os.path.join(sub, "ledger.jsonl")
        anchor_p = os.path.join(sub, "ANCHOR")
        line_count: Optional[int] = None
        if os.path.isfile(ledger_p):
            with open(ledger_p, "rb") as f:
                raw = f.read()
            line_count = 0 if not raw else len(raw.rstrip(b"\n").split(b"\n"))
        anchor: Optional[Dict[str, Any]] = None
        if os.path.isfile(anchor_p):
            try:
                with open(anchor_p, encoding="utf-8") as f:
                    anchor = json.load(f)
            except ValueError:
                anchor = {"error": "INVALID_JSON"}
        out.append({
            "id": name,
            "ledger_lines": line_count,
            "has_anchor": anchor is not None,
            "expected_len": anchor.get("expected_len") if isinstance(anchor, dict) else None,
            "expected_tip": anchor.get("expected_tip") if isinstance(anchor, dict) else None,
            "head_sha": anchor.get("head_sha") if isinstance(anchor, dict) else None,
        })
    return out


def scan_open_prs(repo_root: str) -> Dict[str, Any]:
    if not shutil.which("gh"):
        return {"status": "UNMEASURED", "reason": "gh CLI not found", "prs": []}
    proc = subprocess.run(
        ["gh", "pr", "list", "--state", "open", "--json", "number,title,isDraft,headRefName,headRefOid"],
        cwd=repo_root,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return {"status": "UNMEASURED", "reason": proc.stderr.strip() or f"gh exited {proc.returncode}", "prs": []}
    try:
        prs = json.loads(proc.stdout or "[]")
    except ValueError:
        return {"status": "UNMEASURED", "reason": "invalid JSON from gh", "prs": []}
    return {"status": "MEASURED", "reason": "", "prs": prs}


def build_recommendations(tasks: List[Dict[str, Any]], prs_info: Dict[str, Any]) -> List[Dict[str, Any]]:
    recs: List[Dict[str, Any]] = []
    # Lowest-numbered OPEN task per role (matching GEMINI.md rule)
    seen_roles = set()
    for t in tasks:
        if t["status"] == "OPEN" and t["role"] not in seen_roles:
            seen_roles.add(t["role"])
            recs.append({
                "kind": "CLAIM_NEXT_TASK",
                "role": t["role"],
                "task_id": t["task_id"],
                "path": t["path"],
                "executes": False,
                "note": f"Lowest-numbered OPEN task for {t['role']}: claim and build/review per task file.",
            })
    for pr in prs_info.get("prs", []):
        recs.append({
            "kind": "REVIEW_OR_AWAIT_CON",
            "pr_number": pr.get("number"),
            "is_draft": bool(pr.get("isDraft", True)),
            "head_sha": pr.get("headRefOid", "UNKNOWN"),
            "executes": False,
            "note": "Open PR requires non-author review and Con's explicit word before mark-ready or merge.",
        })
    if not recs:
        recs.append({
            "kind": "IDLE",
            "executes": False,
            "note": "No OPEN tasks and no open PRs found.",
        })
    return recs


def scan_repo(repo_root: str, *, use_gh: bool = True) -> Dict[str, Any]:
    root = os.path.abspath(repo_root)
    tasks = scan_tasks(root)
    evidence = scan_evidence(root)
    prs_info = scan_open_prs(root) if use_gh else {"status": "SKIPPED", "reason": "--no-gh", "prs": []}
    counts = {"OPEN": 0, "CLAIMED": 0, "DONE": 0, "WAITING": 0, "BLOCKED": 0, "UNKNOWN": 0}
    for t in tasks:
        counts[t["status"]] = counts.get(t["status"], 0) + 1
    recs = build_recommendations(tasks, prs_info)
    return {
        "schema": "qorhub.runner.scan.v0",
        "executes": False,
        "repo_root": root,
        "task_counts": counts,
        "open_tasks": [t for t in tasks if t["status"] == "OPEN"],
        "claimed_tasks": [t for t in tasks if t["status"] == "CLAIMED"],
        "blocked_tasks": [t for t in tasks if t["status"] == "BLOCKED"],
        "evidence_ledgers": evidence,
        "open_prs": prs_info,
        "next_hops": recs,
    }


def _require_regex(value: Any, pattern: re.Pattern[str], field_path: str, code: str, desc: str, seq: int) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise RunnerLogError(code, field_path, f"expected {desc}", seq=seq)
    return value


def _require_uint(value: Any, field_path: str, code: str, seq: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > SAFE_INT_MAX:
        raise RunnerLogError(code, field_path, "expected non-negative safe integer", seq=seq)
    return value


def _validate_log_envelope(
    entry: Any,
    *,
    seq_idx: int,
    expected_sv: Optional[str],
    prev_sha: Optional[str],
    prev_ts_ms: Optional[int],
) -> tuple[str, int]:
    if not isinstance(entry, dict):
        raise RunnerLogError(CONTRACT_SCHEMA_INVALID, "", "log entry must be a JSON object", seq=seq_idx)
    missing = sorted(_ENVELOPE_KEYS - entry.keys())
    if missing:
        raise RunnerLogError(
            CONTRACT_SCHEMA_INVALID,
            f"/{missing[0]}",
            f"missing envelope fields: {', '.join(missing)}",
            seq=seq_idx,
        )
    extra = sorted(entry.keys() - _ENVELOPE_KEYS)
    if extra:
        raise RunnerLogError(
            CONTRACT_SCHEMA_INVALID,
            f"/{extra[0]}",
            f"unexpected envelope fields: {', '.join(extra)}",
            seq=seq_idx,
        )

    sv = entry["schema_version"]
    if not isinstance(sv, str) or not sv:
        raise RunnerLogError(CONTRACT_SCHEMA_INVALID, "/schema_version", "schema_version must be a string", seq=seq_idx)
    if sv not in _SUPPORTED_LOG_SCHEMAS:
        raise RunnerLogError("UNKNOWN_SCHEMA_VERSION", "/schema_version", f"unsupported schema_version {sv!r}", seq=seq_idx)
    if expected_sv is not None and sv != expected_sv:
        raise RunnerLogError(
            "SCHEMA_VERSION_MIXED",
            "/schema_version",
            f"mixed schema_version {sv!r} != {expected_sv!r}",
            seq=seq_idx,
        )

    seq_val = _require_uint(entry["seq"], "/seq", CONTRACT_SCHEMA_INVALID, seq_idx)
    if seq_val != seq_idx:
        raise RunnerLogError("SEQ_GAP", "/seq", f"expected seq {seq_idx}, got {seq_val}", seq=seq_idx)

    ts_ms = _require_uint(entry["ts_ms"], "/ts_ms", CONTRACT_SCHEMA_INVALID, seq_idx)
    if prev_ts_ms is not None and ts_ms < prev_ts_ms:
        raise RunnerLogError("TS_NOT_MONOTONE", "/ts_ms", f"ts_ms {ts_ms} < previous {prev_ts_ms}", seq=seq_idx)

    et = entry["entry_type"]
    allowed_types = _V06_ENTRY_TYPES if sv == LOG_SCHEMA_V06 else _V04_ENTRY_TYPES
    if not isinstance(et, str) or et not in allowed_types:
        raise RunnerLogError("UNKNOWN_ENTRY_TYPE", "/entry_type", f"unsupported entry_type {et!r} for {sv}", seq=seq_idx)

    _require_regex(entry["task_id"], CONTRACT_TASK_ID_RE, "/task_id", CONTRACT_SCHEMA_INVALID, "task_id", seq_idx)
    _require_regex(entry["role"], ROLE_RE, "/role", CONTRACT_SCHEMA_INVALID, "role", seq_idx)
    try:
        validate_key_id(entry["key_id"], field_path="/key_id")
    except ContractError as exc:
        raise RunnerLogError(exc.code, exc.field_path, exc.message, seq=seq_idx) from exc

    _require_regex(entry["idempotency_key"], SHA256_RE, "/idempotency_key", CONTRACT_SCHEMA_INVALID, "64-hex sha256", seq_idx)
    if entry["lease_id"] is not None:
        _require_regex(entry["lease_id"], LEASE_ID_RE, "/lease_id", CONTRACT_SCHEMA_INVALID, "lease_id", seq_idx)
    prev_hash = _require_regex(entry["prev_hash"], SHA256_RE, "/prev_hash", CONTRACT_SCHEMA_INVALID, "64-hex sha256", seq_idx)
    _require_regex(entry["sig"], SIG_RE, "/sig", CONTRACT_SCHEMA_INVALID, "128-hex signature", seq_idx)
    if not isinstance(entry["body"], dict):
        raise RunnerLogError(CONTRACT_SCHEMA_INVALID, "/body", "body must be a JSON object", seq=seq_idx)

    if seq_idx == 0:
        if et != "trust_root":
            raise RunnerLogError("NO_TRUST_ROOT", "/entry_type", "seq 0 must be trust_root", seq=0)
        if prev_hash != _ZERO_HASH:
            raise RunnerLogError("PREV_HASH_MISMATCH", "/prev_hash", "seq 0 prev_hash must be 64 zeros", seq=0)
    else:
        if et == "trust_root":
            raise RunnerLogError("SECOND_TRUST_ROOT", "/entry_type", "trust_root may only appear at seq 0", seq=seq_idx)
        if prev_hash != prev_sha:
            raise RunnerLogError("PREV_HASH_MISMATCH", "/prev_hash", "prev_hash does not match prior entry sha256", seq=seq_idx)

    return sv, ts_ms


def _update_task_record(tasks_by_id: Dict[str, Dict[str, Any]], entry: Dict[str, Any], entry_head: str) -> None:
    tid = entry["task_id"]
    et = entry["entry_type"]
    seq = entry["seq"]
    body = entry["body"]
    rec = tasks_by_id.get(tid)
    if rec is None:
        rec = {
            "task_id": tid,
            "status": "ACTIVE",
            "opened": False,
            "task_kind": None,
            "repo": None,
            "base_commit": None,
            "first_seq": seq,
            "last_seq": seq,
            "entry_count": 0,
            "last_entry_type": et,
            "latest_head": entry_head,
        }
        tasks_by_id[tid] = rec

    rec["last_seq"] = seq
    rec["entry_count"] += 1
    rec["last_entry_type"] = et
    rec["latest_head"] = entry_head

    if et == "task_open":
        rec["opened"] = True
        if isinstance(body.get("task_kind"), str):
            rec["task_kind"] = body["task_kind"]
        if isinstance(body.get("repo"), str):
            rec["repo"] = body["repo"]
        if isinstance(body.get("base_commit"), str):
            rec["base_commit"] = body["base_commit"]
        if rec["status"] == "ACTIVE":
            rec["status"] = "OPEN"
    elif et == "approval" and rec["status"] != "ADVANCED":
        rec["status"] = "APPROVED"
    elif et == "advance":
        rec["status"] = "ADVANCED"


def scan_log_bytes(raw: bytes, *, log_path: str = "<bytes>") -> Dict[str, Any]:
    """Read and validate a QorHub JSONL log (v0.4/v0.5/v0.6) without mutations."""
    if raw == b"":
        raise RunnerLogError("EMPTY_LOG", "", "hub log file is empty", seq=0)
    if raw.startswith(b"\xef\xbb\xbf"):
        raise RunnerLogError(BOM_FORBIDDEN, "", "UTF-8 BOM is forbidden", seq=0)
    if b"\r" in raw:
        raw_split = raw.split(b"\n")
        cr_seq = next((idx for idx, ln in enumerate(raw_split) if b"\r" in ln), 0)
        raise RunnerLogError(CR_FORBIDDEN, "", "CR byte (0x0D) is forbidden in hub log", seq=cr_seq)

    raw_lines = raw[:-1].split(b"\n") if raw.endswith(b"\n") else raw.split(b"\n")

    expected_sv: Optional[str] = None
    prev_sha: Optional[str] = None
    prev_ts_ms: Optional[int] = None
    trust_root_sha256: Optional[str] = None

    contract_pin_summary: Optional[Dict[str, Any]] = None
    pinned_contracts: Dict[str, Dict[str, Any]] = {}
    pin_valid_until_ms: Optional[int] = None
    pin_commit_head: Optional[str] = None
    hop_heads: List[Dict[str, Any]] = []
    seen_log_heads: set[str] = set()
    seen_output_digests: set[str] = set()

    tasks_by_id: Dict[str, Dict[str, Any]] = {}
    pin_task_candidate: Optional[tuple[Dict[str, Any], str]] = None

    for idx, raw_line in enumerate(raw_lines):
        try:
            entry = parse_strict_json_bytes(raw_line)
        except ContractError as exc:
            raise RunnerLogError(exc.code, exc.field_path, exc.message, seq=idx) from exc

        sv, ts_ms = _validate_log_envelope(
            entry,
            seq_idx=idx,
            expected_sv=expected_sv,
            prev_sha=prev_sha,
            prev_ts_ms=prev_ts_ms,
        )
        expected_sv = sv
        prev_ts_ms = ts_ms

        canon_bytes = jcs_bytes(entry)
        if sv in (LOG_SCHEMA_V05, LOG_SCHEMA_V06) and raw_line != canon_bytes:
            raise RunnerLogError(
                NON_CANONICAL_BYTES,
                "",
                f"{sv} log line must match canonical RFC 8785 JCS bytes",
                seq=idx,
            )

        entry_sha = sha256_hex(canon_bytes)
        entry_head = f"{idx}:{entry_sha}"
        prev_sha = entry_sha

        if idx == 0:
            trust_root_sha256 = entry_sha

        et = entry["entry_type"]
        if sv == LOG_SCHEMA_V06:
            if et == "contract_pin":
                if contract_pin_summary is not None:
                    raise RunnerLogError(
                        INTERFACE_SECOND_CONTRACT_PIN,
                        "/entry_type",
                        "second contract_pin entry is forbidden",
                        seq=idx,
                    )
                if idx != 1:
                    raise RunnerLogError(
                        INTERFACE_CONTRACT_PIN_NOT_SEQ_1,
                        "/seq",
                        f"contract_pin must appear at seq 1, got {idx}",
                        seq=idx,
                    )
                try:
                    validate_contract_pin_entry(entry, now_ms=ts_ms)
                except ContractError as exc:
                    raise RunnerLogError(exc.code, exc.field_path, exc.message, seq=idx) from exc

                fields = entry["body"]["fields"]
                if fields["trust_root_sha256"] != trust_root_sha256:
                    raise RunnerLogError(
                        INTERFACE_CONTRACT_PIN_INVALID,
                        "/body/fields/trust_root_sha256",
                        "contract_pin trust_root_sha256 does not match seq 0 trust_root",
                        seq=idx,
                    )
                pin_valid_until_ms = fields["valid_until_ms"]
                pin_commit_head = fields["commit_head"]
                pinned_contracts = {c["package"]: c for c in fields["contracts"]}
                contract_pin_summary = {
                    "seq": idx,
                    "entry_head": entry_head,
                    "commit_head": pin_commit_head,
                    "trust_root_sha256": fields["trust_root_sha256"],
                    "valid_until_ms": pin_valid_until_ms,
                    "packages": [
                        {
                            "package": c["package"],
                            "contract_sha256": c["contract_sha256"],
                            "tree_sha": c["tree_sha"],
                            "vectors_digest": c["vectors_digest"],
                        }
                        for c in fields["contracts"]
                    ],
                }
            elif et == "hop":
                try:
                    validate_hop_entry(entry)
                except ContractError as exc:
                    raise RunnerLogError(exc.code, exc.field_path, exc.message, seq=idx) from exc
                if contract_pin_summary is None or pin_valid_until_ms is None or pin_commit_head is None:
                    raise RunnerLogError(
                        INTERFACE_CONTRACT_PIN_MISSING,
                        "/entry_type",
                        "hop entry encountered without a seq 1 contract_pin",
                        seq=idx,
                    )
                try:
                    check_pin_not_expired(pin_valid_until_ms, ts_ms)
                except ContractError as exc:
                    raise RunnerLogError(exc.code, exc.field_path, exc.message, seq=idx) from exc

                hbody = entry["body"]
                pkg = hbody["package"]
                if pkg not in pinned_contracts:
                    raise RunnerLogError(
                        INTERFACE_HOP_UNKNOWN_PACKAGE,
                        "/body/package",
                        f"hop package {pkg!r} is not pinned in contract_pin",
                        seq=idx,
                    )
                pinned = pinned_contracts[pkg]
                if hbody["contract_sha256"] != pinned["contract_sha256"]:
                    raise RunnerLogError(
                        INTERFACE_HOP_CONTRACT_MISMATCH,
                        "/body/contract_sha256",
                        f"hop contract_sha256 does not match pinned contract for {pkg!r}",
                        seq=idx,
                    )
                if hbody["input_head"] not in seen_log_heads and hbody["input_head"] not in seen_output_digests:
                    raise RunnerLogError(
                        INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE,
                        "/body/input_head",
                        f"hop input_head {hbody['input_head']!r} is not on this log spine",
                        seq=idx,
                    )
                if hbody["commit_head"] != pin_commit_head:
                    raise RunnerLogError(
                        INTERFACE_HOP_COMMIT_HEAD_MISMATCH,
                        "/body/commit_head",
                        f"hop commit_head {hbody['commit_head']} != pinned {pin_commit_head}",
                        seq=idx,
                    )
                if hbody["vectors_digest"] != pinned["vectors_digest"]:
                    raise RunnerLogError(
                        INTERFACE_VECTORS_DIGEST_MISMATCH,
                        "/body/vectors_digest",
                        f"hop vectors_digest does not match pinned digest for {pkg!r}",
                        seq=idx,
                    )
                seen_output_digests.add(hbody["output_digest"])
                hop_heads.append({
                    "seq": idx,
                    "entry_head": entry_head,
                    "task_id": entry["task_id"],
                    "package": pkg,
                    "contract_sha256": hbody["contract_sha256"],
                    "input_head": hbody["input_head"],
                    "commit_head": hbody["commit_head"],
                    "output_digest": hbody["output_digest"],
                    "consumed_schema": hbody["consumed_schema"],
                    "emitted_schema": hbody["emitted_schema"],
                    "exit_code": hbody["exit_code"],
                    "verdict": hbody["verdict"],
                    "vectors_digest": hbody["vectors_digest"],
                })

        if et == "contract_pin":
            if entry["task_id"] != "LOG":
                pin_task_candidate = (entry, entry_head)
        elif et != "trust_root":
            _update_task_record(tasks_by_id, entry, entry_head)

        seen_log_heads.add(entry_head)

    if expected_sv == LOG_SCHEMA_V06 and contract_pin_summary is None:
        raise RunnerLogError(
            INTERFACE_CONTRACT_PIN_MISSING,
            "",
            "v0.6 log is missing required seq 1 contract_pin entry",
            seq=None,
        )

    if not tasks_by_id and pin_task_candidate is not None:
        _update_task_record(tasks_by_id, pin_task_candidate[0], pin_task_candidate[1])

    task_list = sorted(tasks_by_id.values(), key=lambda t: t["first_seq"])
    log_head = f"{len(raw_lines) - 1}:{prev_sha}"

    next_hops: List[Dict[str, Any]] = []
    for t in task_list:
        if t["status"] != "ADVANCED":
            next_hops.append({
                "kind": "INSPECT_LOG_TASK",
                "task_id": t["task_id"],
                "status": t["status"],
                "latest_head": t["latest_head"],
                "executes": False,
                "note": f"Read-only log scan for {t['task_id']} at {t['latest_head']}; no mutations performed.",
            })
    if not next_hops:
        next_hops.append({
            "kind": "IDLE",
            "executes": False,
            "note": "Log scan complete; no pending log tasks.",
        })

    return {
        "schema": "qorhub.runner.log_scan.v0",
        "verdict": "ACCEPT",
        "executes": False,
        "log_path": log_path,
        "schema_version": expected_sv,
        "entry_count": len(raw_lines),
        "log_head": log_head,
        "trust_root_sha256": trust_root_sha256,
        "heads": {
            "log_head": log_head,
            "trust_root_head": f"0:{trust_root_sha256}",
            "contract_pin_head": contract_pin_summary["entry_head"] if contract_pin_summary else None,
            "contract_pin_commit_head": contract_pin_summary["commit_head"] if contract_pin_summary else None,
            "latest_hop_head": hop_heads[-1]["entry_head"] if hop_heads else None,
            "latest_hop_input_head": hop_heads[-1]["input_head"] if hop_heads else None,
            "latest_hop_commit_head": hop_heads[-1]["commit_head"] if hop_heads else None,
        },
        "tasks": task_list,
        "contract_pin": contract_pin_summary,
        "hop_heads": hop_heads,
        "next_hops": next_hops,
    }


def scan_log(log_path: str) -> Dict[str, Any]:
    """Read a QorHub JSONL log file from disk and return its dry-run scan report."""
    abs_path = os.path.abspath(log_path)
    raw = Path(abs_path).read_bytes()
    return scan_log_bytes(raw, log_path=abs_path)
