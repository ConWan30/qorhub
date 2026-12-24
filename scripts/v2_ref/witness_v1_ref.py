#!/usr/bin/env python3
"""QorWitness v1 Layer-2 reference (Python 3 stdlib only; T-0265).

Structural/policy reference for QorHub v2 Standard S3.1-S3.4:
- qor.mandate.v1 validation and UCAN attenuation down parent_mandate_sha256
  chains (children may only ever attenuate, never escalate)
- mandate expiry / validity-window checks (base-10 string clocks)
- CaMeL five-level taint lattice join: max(level), intersect(allowed_readers)
- Biscuit-style Datalog sink policy evaluation (deterministic subset)
- MCP tools/list SHA-256 pinning (FAIL_MCP_TOOL_RUGPULL, MCP 2026-07-28)
- qor.witness.v1 receipt structural validation

Signature verification stays with the Rust kernel; nothing here signs.
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qor_v2_ref as jcs

LEVELS = (
    "TRUSTED_OPERATOR",
    "USER_DIRECT",
    "ZKTLS_AUTHENTICATED_WEB",
    "UNTRUSTED_EXTERNAL",
    "QUARANTINED_CONFLICT",
)
RANK = {name: i for i, name in enumerate(LEVELS)}

BASE10 = re.compile(r"^(0|[1-9][0-9]*)$")
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
B64U = re.compile(r"^[A-Za-z0-9_-]+$")

MONOTONIC_SOURCES = ("tpm2_nv_epoch", "software_journal_anchor_required", "tee_eat")
WITNESS_OUTCOMES = ("EXECUTED", "MANDATE_VIOLATION_ABORTED", "TAINTED_AUTONOMOUS_ACTION")


class MandateError(ValueError):
    """qor.mandate.v1 violation (fail closed with MANDATE_VIOLATION_ABORTED)."""


class TaintError(ValueError):
    """qor.taint.v1 violation (fail closed)."""


class RugpullError(ValueError):
    """MCP tools/list pin mismatch: FAIL_MCP_TOOL_RUGPULL."""


def _is_base10(value) -> bool:
    return isinstance(value, str) and bool(BASE10.fullmatch(value))


def validate_mandate(m) -> None:
    if not isinstance(m, dict) or m.get("schema") != "qor.mandate.v1":
        raise MandateError("schema must be qor.mandate.v1")
    for field in ("mandate_id", "issuer_did", "audience_agent_did"):
        if not isinstance(m.get(field), str) or not m[field]:
            raise MandateError(f"{field} must be a non-empty string")
    if not _is_base10(m.get("issued_at_unix_s")) or not _is_base10(m.get("expires_at_unix_s")):
        raise MandateError("validity bounds must be base-10 strings")
    if int(m["expires_at_unix_s"]) <= int(m["issued_at_unix_s"]):
        raise MandateError("expires_at_unix_s must exceed issued_at_unix_s")
    if not isinstance(m.get("nonce_b64u"), str) or not B64U.fullmatch(m["nonce_b64u"]):
        raise MandateError("nonce_b64u must be unpadded base64url")
    parent = m.get("parent_mandate_sha256")
    if parent is not None and (not isinstance(parent, str) or not SHA256_HEX.fullmatch(parent)):
        raise MandateError("parent_mandate_sha256 must be null or sha256 hex")
    caps = m.get("capabilities")
    if not isinstance(caps, dict):
        raise MandateError("capabilities object required")
    for field in ("fs_write_globs", "fs_deny_globs"):
        if not isinstance(caps.get(field), list) or not all(
                isinstance(g, str) and g for g in caps[field]):
            raise MandateError(f"{field} must be an array of glob strings")
    argv_list = caps.get("cmd_allow_argv")
    if not isinstance(argv_list, list) or not all(
            isinstance(a, list) and a and all(isinstance(x, str) and x for x in a)
            for a in argv_list):
        raise MandateError("cmd_allow_argv must be an array of argv templates")
    for tool in caps.get("mcp_pinned_tools", []):
        if not isinstance(tool, dict) or not SHA256_HEX.fullmatch(tool.get("tool_def_sha256", "")):
            raise MandateError("mcp_pinned_tools entries need sha256 tool_def_sha256")
    limit = caps.get("x402_spend_limit")
    if limit is not None:
        if not isinstance(limit, dict) or not _is_base10(limit.get("max_per_call_atomic")) \
                or not _is_base10(limit.get("max_session_atomic")):
            raise MandateError("x402 limits must be base-10 atomic strings")
    rules = m.get("taint_sink_policy_datalog")
    if not isinstance(rules, list) or not rules or not all(
            isinstance(r, str) and r for r in rules):
        raise MandateError("taint_sink_policy_datalog must be a non-empty rule array")


def mandate_sha256(m) -> str:
    validate_mandate(m)
    return hashlib.sha256(jcs.canonicalize(m)).hexdigest()


def check_validity(m, now_unix_s: int) -> None:
    validate_mandate(m)
    if now_unix_s < int(m["issued_at_unix_s"]):
        raise MandateError("mandate not yet valid")
    if now_unix_s >= int(m["expires_at_unix_s"]):
        raise MandateError("mandate expired")


def _argv_set(caps) -> set:
    return {tuple(a) for a in caps["cmd_allow_argv"]}


def _tool_map(caps) -> dict:
    return {(t["server_resource_uri"], t["tool_name"]): t["tool_def_sha256"]
            for t in caps.get("mcp_pinned_tools", [])}


def check_attenuation(child, parent, now_unix_s: int) -> None:
    """UCAN chain check: child must be a strict attenuation of parent."""
    validate_mandate(parent)
    validate_mandate(child)
    if child["parent_mandate_sha256"] != mandate_sha256(parent):
        raise MandateError("parent_mandate_sha256 does not bind to parent")
    check_validity(child, now_unix_s)
    if int(child["issued_at_unix_s"]) < int(parent["issued_at_unix_s"]) \
            or int(child["expires_at_unix_s"]) > int(parent["expires_at_unix_s"]):
        raise MandateError("child validity escapes parent window (escalation)")
    cc, pc = child["capabilities"], parent["capabilities"]
    if not set(cc["fs_write_globs"]) <= set(pc["fs_write_globs"]):
        raise MandateError("fs_write_globs escalate beyond parent")
    if not set(pc["fs_deny_globs"]) <= set(cc["fs_deny_globs"]):
        raise MandateError("fs_deny_globs shrink below parent (escalation)")
    if not _argv_set(cc) <= _argv_set(pc):
        raise MandateError("cmd_allow_argv escalates beyond parent")
    parent_tools = _tool_map(pc)
    for key, digest in _tool_map(cc).items():
        if key not in parent_tools or parent_tools[key] != digest:
            raise MandateError("mcp_pinned_tools escalate beyond parent")
    cl, pl = cc.get("x402_spend_limit"), pc.get("x402_spend_limit")
    if pl is None and cl is not None:
        raise MandateError("x402 capability created from nothing (escalation)")
    if cl is not None and pl is not None:
        if cl["network"] != pl["network"] or cl["asset"] != pl["asset"]:
            raise MandateError("x402 network/asset drift (escalation)")
        if int(cl["max_per_call_atomic"]) > int(pl["max_per_call_atomic"]) \
                or int(cl["max_session_atomic"]) > int(pl["max_session_atomic"]):
            raise MandateError("x402 spend limit escalates beyond parent")


def validate_taint(t) -> None:
    if not isinstance(t, dict) or t.get("schema") != "qor.taint.v1":
        raise TaintError("schema must be qor.taint.v1")
    level = t.get("level")
    if isinstance(level, bool) or not isinstance(level, int) or not 0 <= level <= 4:
        raise TaintError("level must be an integer in 0..4")
    if t.get("level_name") != LEVELS[level]:
        raise TaintError("level_name must match level on the CaMeL lattice")
    readers = t.get("allowed_readers")
    if not isinstance(readers, list) or not all(isinstance(r, str) and r for r in readers):
        raise TaintError("allowed_readers must be an array of strings")
    if len(set(readers)) != len(readers):
        raise TaintError("allowed_readers must be unique")
    for field in ("response_sha256", "tool_def_sha256"):
        if not isinstance(t.get(field), str) or not SHA256_HEX.fullmatch(t[field]):
            raise TaintError(f"{field} must be lowercase sha256 hex")


def join_taint(records) -> dict:
    """CaMeL join: level = max(levels); readers = intersection of all sets."""
    if not records:
        raise TaintError("cannot join zero taint records")
    for record in records:
        validate_taint(record)
    level = max(r["level"] for r in records)
    readers = set(records[0]["allowed_readers"])
    for record in records[1:]:
        readers &= set(record["allowed_readers"])
    return {
        "schema": "qor.taint.v1",
        "level": level,
        "level_name": LEVELS[level],
        "allowed_readers": sorted(readers),
        "response_sha256": records[-1]["response_sha256"],
        "tool_def_sha256": records[-1]["tool_def_sha256"],
    }


_RULE_HEAD = re.compile(r"^(deny|allow)\s+if\s+(.+);\s*$")
_TAINT_DECL = re.compile(r"^(?:arg_taint|trigger_taint)\(\$t\)$")
_TAINT_CMP = re.compile(r'^\$t\s*>=\s*"([A-Z_]+)"$')
_SINK = re.compile(r'^sink\("([a-z0-9_]+)"\)$')


def _rule_facts(body: str, facts: dict) -> bool:
    terms = [t.strip() for t in body.split(", ")]
    sink_ok = None
    for term in terms:
        m = _SINK.fullmatch(term)
        if m:
            sink_ok = facts.get("sink") == m.group(1)
            continue
        if _TAINT_DECL.fullmatch(term):
            continue
        m = _TAINT_CMP.fullmatch(term)
        if m:
            if RANK.get(facts.get("taint_level_name", ""), -1) < RANK[m.group(1)]:
                return False
            continue
        if term == "payload_reader_acl($r), target_host($h), !$r.contains($h)" or \
                term.startswith("!$r.contains($h)"):
            if facts.get("target_host") in set(facts.get("allowed_readers", [])):
                return False
            continue
        if term == "mandate_valid(true)":
            if not facts.get("mandate_valid"):
                return False
            continue
        if term == "within_budget(true)":
            if not facts.get("within_budget"):
                return False
            continue
        return False  # unsupported predicate fails closed
    return bool(sink_ok) if sink_ok is not None else True


def evaluate_sink(rules, facts: dict) -> tuple:
    """Evaluate the mandate's Datalog subset deterministically.

    Returns ("DENY", "MANDATE_VIOLATION_ABORTED") or ("ALLOW", None).
    Any matching deny rule wins; no matching allow rule also denies.
    """
    allowed = False
    for rule in rules:
        m = _RULE_HEAD.fullmatch(rule.strip())
        if not m:
            return ("DENY", "MANDATE_VIOLATION_ABORTED")
        verdict, body = m.group(1), m.group(2)
        # reader-ACL rule spans commas inside !$r.contains($h); evaluate as unit
        if "payload_reader_acl" in body:
            clauses = body.split("payload_reader_acl($r), ", 1)
            head_ok = True
            if clauses[0]:
                head_ok = _rule_facts(clauses[0].rstrip(", "), facts)
            acl_denied = facts.get("target_host") not in set(facts.get("allowed_readers", []))
            matched = head_ok and acl_denied
        else:
            matched = _rule_facts(body, facts)
        if matched and verdict == "deny":
            return ("DENY", "MANDATE_VIOLATION_ABORTED")
        if matched and verdict == "allow":
            allowed = True
    return ("ALLOW", None) if allowed else ("DENY", "MANDATE_VIOLATION_ABORTED")


def tool_def_sha256(tool: dict) -> str:
    """SHA-256 over the canonicalized complete tools/list definition."""
    return hashlib.sha256(jcs.canonicalize(tool)).hexdigest()


def check_tool_pin(pinned: dict, tools_list_entry: dict) -> None:
    """Recompute the pinned tool definition hash at call time (no TOCTOU)."""
    if tools_list_entry.get("name") != pinned.get("tool_name"):
        raise RugpullError("FAIL_MCP_TOOL_RUGPULL: pinned tool missing/renamed")
    if tool_def_sha256(tools_list_entry) != pinned.get("tool_def_sha256"):
        raise RugpullError("FAIL_MCP_TOOL_RUGPULL: tool definition mutated")


def validate_witness(r) -> None:
    if not isinstance(r, dict) or r.get("schema") != "qor.witness.v1":
        raise ValueError("schema must be qor.witness.v1")
    for field in ("tree:pre", "tree:post", "tree:products",
                  "stdout_sha256", "stderr_sha256", "mandate_sha256"):
        if not isinstance(r.get(field), str) or not SHA256_HEX.fullmatch(r[field]):
            raise ValueError(f"{field} must be lowercase sha256 hex")
    if not isinstance(r.get("argv"), list) or not all(isinstance(a, str) for a in r["argv"]):
        raise ValueError("argv must be an array of strings")
    code = r.get("exit_code")
    if code is not None and (isinstance(code, bool) or not isinstance(code, int) or code < 0):
        raise ValueError("exit_code must be null or a non-negative integer")
    if not _is_base10(r.get("host_epoch")):
        raise ValueError("host_epoch must be a base-10 string")
    hop = r.get("epoch_hop_seq")
    if isinstance(hop, bool) or not isinstance(hop, int) or hop < 0:
        raise ValueError("epoch_hop_seq must be a non-negative integer")
    if r.get("monotonic_source") not in MONOTONIC_SOURCES:
        raise ValueError("monotonic_source outside the three platform tiers")
    if r.get("outcome") not in WITNESS_OUTCOMES:
        raise ValueError("outcome outside the signed outcome set")
    if not isinstance(r.get("sandbox_profile"), str) or not r["sandbox_profile"]:
        raise ValueError("sandbox_profile must be a non-empty string")
    if r["outcome"] == "MANDATE_VIOLATION_ABORTED" and r.get("exit_code") is not None:
        raise ValueError("aborted receipts never executed: exit_code must be null")


__all__ = [
    "LEVELS", "RANK", "MandateError", "TaintError", "RugpullError",
    "validate_mandate", "mandate_sha256", "check_validity", "check_attenuation",
    "validate_taint", "join_taint", "evaluate_sink",
    "tool_def_sha256", "check_tool_pin", "validate_witness",
]
