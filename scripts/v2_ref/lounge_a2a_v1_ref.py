#!/usr/bin/env python3
"""QorLounge A2A v1.0 governance reference (Python 3 stdlib only; T-0279).

Structural/policy reference for QorHub v2 Standard S5.1-S5.2:
- qor.lounge.v1 governance object validation (one record per seat)
- qor.sod_policy.v1 validation (.qorhub/sod-policy.json model) with
  non-overlapping root controller identities across seats
- A2A extension negotiation: a governed agent advertising the QorLounge
  URI with "required": true fails uncompliant callers cleanly with
  ExtensionSupportRequiredError
- separation-of-duties commit gate on governed transitions into
  TASK_STATE_COMPLETED: BUILDER + WITNESS + REVIEWER seat records bound
  to one identical artifact_sha256, with Sybil key-splitting rejected by
  root controller identity, never by key_id inequality alone
- high-risk actions pause in TASK_STATE_AUTH_REQUIRED until an
  out-of-band human post-quantum approval covers the exact
  domain-separated action_digest bytes
- qor.swarm_taint.v1 signed taint vector: monotonic lattice join
  (max tier, allowed_readers intersection), hop_depth monotonicity, and
  quarantine to tier 3 UNTRUSTED_EXTERNAL for missing, unsigned, or
  unpinned-witness vectors (taint laundering closure)

Signature checking stays with the Rust kernel; nothing here signs and no
FIPS 204/205 mathematics is implemented. Fixtures are structural only.
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qor_v2_ref as jcs

EXTENSION_URI = "https://qorhub.dev/a2a/extensions/qorlounge-governance/v1"

ROLES = ("BUILDER", "WITNESS", "REVIEWER", "MERGE_AUTHORITY")
REQUIRED_COMMIT_ROLES = ("BUILDER", "WITNESS", "REVIEWER")
ROOT_KINDS = ("ioID", "TPM_EK", "TEE_PLATFORM", "SPIFFE_SVID", "KERI_KEL")
ANCHOR_RAILS = ("c2sp-rekor-v2", "iotex-pqai", "rfc3161", "scitt")

TIERS = (
    "TRUSTED_OPERATOR",
    "USER_DIRECT",
    "ZKTLS_AUTHENTICATED_WEB",
    "UNTRUSTED_EXTERNAL",
    "QUARANTINED_CONFLICT",
)
TIER_RANK = {name: i for i, name in enumerate(TIERS)}
QUARANTINE_TIER = "UNTRUSTED_EXTERNAL"

TASK_STATE_COMPLETED = "TASK_STATE_COMPLETED"
TASK_STATE_AUTH_REQUIRED = "TASK_STATE_AUTH_REQUIRED"

# Human approval signature suites accepted at the high-risk gate
# (structural labels only; byte lengths are the FIPS 204 signature sizes).
APPROVAL_SUITES = {
    "ml-dsa-44": 2420,
    "ml-dsa-65": 3309,
    "ml-dsa-87": 4627,
    "ml-dsa-65-ed25519": 3309 + 64,
}

SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
B64U = re.compile(r"^[A-Za-z0-9_-]+$")
BASE10 = re.compile(r"^(0|[1-9][0-9]*)$")

ACTION_DIGEST_DOMAIN = b"qor.lounge.action.v1\x00"


class LoungeError(ValueError):
    """qor.lounge.v1 / qor.sod_policy.v1 violation (fail closed)."""

    code = "REJECT_LOUNGE_INVALID"


class ExtensionSupportRequiredError(LoungeError):
    """A2A v1.0: caller does not support a required extension."""

    code = "ExtensionSupportRequiredError"


class SodError(LoungeError):
    """Separation-of-duties commit gate rejection (fail closed)."""

    code = "REJECT_SOD"


class SwarmTaintError(LoungeError):
    """qor.swarm_taint.v1 violation (fail closed)."""

    code = "REJECT_SWARM_TAINT"


def _fail(exc, code, message):
    err = exc(message)
    err.code = code
    return err


def _is_hex64(value) -> bool:
    return isinstance(value, str) and bool(SHA256_HEX.fullmatch(value))


def _is_b64u(value) -> bool:
    return isinstance(value, str) and bool(B64U.fullmatch(value))


def _check_root_controller(root) -> None:
    if not isinstance(root, dict) or set(root) != {"kind", "id"}:
        raise LoungeError("root controller must be exactly {kind, id}")
    if root["kind"] not in ROOT_KINDS:
        raise LoungeError("root controller kind outside the registered set")
    if not isinstance(root["id"], str) or not root["id"]:
        raise LoungeError("root controller id must be a non-empty string")


def _root_key(root) -> tuple:
    return (root["kind"], root["id"])


# ---------------------------------------------------------------------------
# qor.swarm_taint.v1
# ---------------------------------------------------------------------------

_SWARM_FIELDS = {
    "schema", "max_tier", "taint_merkle_root", "reader_acl_digest",
    "allowed_readers", "hop_depth", "upstream_witness_receipt_sha256",
    "witness_did", "witness_key_id", "witness_sig_dsse",
}


def validate_swarm_taint(t) -> None:
    if not isinstance(t, dict) or set(t) != _SWARM_FIELDS:
        raise SwarmTaintError("swarm taint fields must match qor.swarm_taint.v1 exactly")
    if t["schema"] != "qor.swarm_taint.v1":
        raise SwarmTaintError("schema must be qor.swarm_taint.v1")
    if t["max_tier"] not in TIER_RANK:
        raise SwarmTaintError("max_tier outside the CaMeL five-level lattice")
    for field in ("taint_merkle_root", "reader_acl_digest"):
        if not _is_hex64(t[field]):
            raise SwarmTaintError(f"{field} must be lowercase sha256 hex")
    readers = t["allowed_readers"]
    if not isinstance(readers, list) or not all(
            isinstance(r, str) and r for r in readers):
        raise SwarmTaintError("allowed_readers must be an array of strings")
    if len(set(readers)) != len(readers):
        raise SwarmTaintError("allowed_readers must be unique")
    hop = t["hop_depth"]
    if isinstance(hop, bool) or not isinstance(hop, int) or hop < 0:
        raise SwarmTaintError("hop_depth must be a non-negative integer")
    upstream = t["upstream_witness_receipt_sha256"]
    if upstream is not None and not _is_hex64(upstream):
        raise SwarmTaintError("upstream_witness_receipt_sha256 must be null or sha256 hex")
    for field in ("witness_did", "witness_key_id"):
        if not isinstance(t[field], str) or not t[field]:
            raise SwarmTaintError(f"{field} must be a non-empty string")
    if not _is_b64u(t["witness_sig_dsse"]):
        raise SwarmTaintError("witness_sig_dsse must be unpadded base64url")


def reader_acl_digest(allowed_readers) -> str:
    """Digest binding a reader set; order-independent, domain separated."""
    payload = jcs.canonicalize(sorted(allowed_readers))
    return hashlib.sha256(b"qor.swarm_taint.reader_acl.v1\x00" + payload).hexdigest()


def join_swarm_taint(local, incoming) -> dict:
    """Monotonic lattice join of two independent branches.

    Tier is max(local, incoming) and readers intersect. hop_depth is
    max(local, incoming) + 1: merging an independent branch can never
    lower the depth already reached on either branch. Same-chain
    continuation is a different operation -- see ingest_swarm_taint,
    which requires strict advancement and quarantines regressions.
    The joined reader ACL digest is recomputed over the intersected
    set so a receiver can check it against the sender-signed digest
    of its own record.
    """
    validate_swarm_taint(local)
    validate_swarm_taint(incoming)
    tier = TIERS[max(TIER_RANK[local["max_tier"]], TIER_RANK[incoming["max_tier"]])]
    readers = sorted(set(local["allowed_readers"]) & set(incoming["allowed_readers"]))
    return {
        "schema": "qor.swarm_taint.v1",
        "max_tier": tier,
        "taint_merkle_root": incoming["taint_merkle_root"],
        "reader_acl_digest": reader_acl_digest(readers),
        "allowed_readers": readers,
        "hop_depth": max(local["hop_depth"], incoming["hop_depth"]) + 1,
        "upstream_witness_receipt_sha256": incoming["upstream_witness_receipt_sha256"],
        "witness_did": local["witness_did"],
        "witness_key_id": local["witness_key_id"],
        "witness_sig_dsse": local["witness_sig_dsse"],
    }


def check_hop_depth(previous_hop_depth, incoming) -> None:
    """hop_depth must strictly advance along a delegation chain."""
    validate_swarm_taint(incoming)
    if isinstance(previous_hop_depth, bool) or not isinstance(previous_hop_depth, int) \
            or previous_hop_depth < 0:
        raise SwarmTaintError("previous hop_depth must be a non-negative integer")
    if incoming["hop_depth"] <= previous_hop_depth:
        raise _fail(SwarmTaintError, "REJECT_HOP_DEPTH_REGRESSION",
                    "hop_depth must strictly increase across hops")


def ingest_swarm_taint(local, incoming, pinned_witness_key_ids) -> dict:
    """Ingest an incoming vector under A2A untrusted-metadata rules.

    A missing vector, an unsigned vector, or a vector signed by an
    unpinned witness quarantines the message to tier 3
    UNTRUSTED_EXTERNAL with an empty reader set, so routing through an
    uninstrumented third-party agent cannot scrub taint.

    Ingest is same-chain continuation: the incoming hop_depth must
    strictly advance past the local (previous same-chain) depth. A
    regression or replay quarantines with the local depth retained --
    ingest can never lower hop_depth. Merging an independent branch
    is join_swarm_taint, whose depth is max(local, incoming) + 1.
    A pinned, structurally valid, strictly advancing vector joins
    monotonically with local state.
    """
    validate_swarm_taint(local)
    quarantined = dict(local)
    quarantined["max_tier"] = TIERS[max(
        TIER_RANK[local["max_tier"]], TIER_RANK[QUARANTINE_TIER])]
    quarantined["allowed_readers"] = []
    quarantined["reader_acl_digest"] = reader_acl_digest([])
    if incoming is None:
        return {"disposition": "QUARANTINED", "taint": quarantined}
    try:
        validate_swarm_taint(incoming)
    except SwarmTaintError:
        return {"disposition": "QUARANTINED", "taint": quarantined}
    if incoming["witness_key_id"] not in set(pinned_witness_key_ids):
        return {"disposition": "QUARANTINED", "taint": quarantined}
    try:
        check_hop_depth(local["hop_depth"], incoming)
    except SwarmTaintError:
        return {"disposition": "QUARANTINED", "taint": quarantined}
    return {"disposition": "JOINED", "taint": join_swarm_taint(local, incoming)}


# ---------------------------------------------------------------------------
# qor.lounge.v1
# ---------------------------------------------------------------------------

_LOUNGE_REQUIRED = {"version", "role", "controller_did", "artifact_sha256",
                    "governance_sig_dsse"}
_LOUNGE_OPTIONAL = {"key_id", "root_controller", "builder_session_root",
                    "witness_receipt_digest", "mandate_sha256",
                    "swarm_taint", "anchor_refs"}


def _validate_embedded_taint(t) -> None:
    if not isinstance(t, dict):
        raise LoungeError("swarm_taint must be an object")
    required = {"max_tier", "hop_depth", "taint_merkle_root", "reader_acl_digest"}
    optional = {"allowed_readers", "upstream_witness_receipt_sha256"}
    if not required <= set(t) <= required | optional:
        raise LoungeError("embedded swarm_taint fields outside qor.lounge.v1")
    if t["max_tier"] not in TIER_RANK:
        raise LoungeError("embedded max_tier outside the CaMeL lattice")
    hop = t["hop_depth"]
    if isinstance(hop, bool) or not isinstance(hop, int) or hop < 0:
        raise LoungeError("embedded hop_depth must be a non-negative integer")
    for field in ("taint_merkle_root", "reader_acl_digest"):
        if not _is_hex64(t[field]):
            raise LoungeError(f"embedded {field} must be lowercase sha256 hex")
    if "allowed_readers" in t:
        readers = t["allowed_readers"]
        if not isinstance(readers, list) or not all(
                isinstance(r, str) and r for r in readers):
            raise LoungeError("embedded allowed_readers must be an array of strings")
        if len(set(readers)) != len(readers):
            raise LoungeError("embedded allowed_readers must be unique")
    upstream = t.get("upstream_witness_receipt_sha256")
    if upstream is not None and not _is_hex64(upstream):
        raise LoungeError("embedded upstream digest must be null or sha256 hex")


def _validate_anchor_ref(ref) -> None:
    if not isinstance(ref, dict) or "rail" not in ref:
        raise LoungeError("anchor_refs entries require a rail")
    allowed = {"rail", "origin", "leaf_index", "chain_id", "block", "epoch"}
    if not set(ref) <= allowed:
        raise LoungeError("anchor_ref fields outside qor.lounge.v1")
    if ref["rail"] not in ANCHOR_RAILS:
        raise LoungeError("anchor rail outside the registered set")
    for field in ("leaf_index", "block", "epoch"):
        if field in ref and not (isinstance(ref[field], str)
                                 and BASE10.fullmatch(ref[field])):
            raise LoungeError(f"anchor {field} must be a base-10 string")
    if "chain_id" in ref and ref["chain_id"] not in (4689, 4690, 4691):
        raise LoungeError("anchor chain_id outside the IoTeX set")


def validate_lounge(obj) -> None:
    if not isinstance(obj, dict):
        raise LoungeError("qor.lounge.v1 object required")
    if not _LOUNGE_REQUIRED <= set(obj) <= _LOUNGE_REQUIRED | _LOUNGE_OPTIONAL:
        raise LoungeError("qor.lounge.v1 fields outside the schema")
    if obj["version"] != "1.0":
        raise LoungeError("version must be 1.0")
    if obj["role"] not in ROLES:
        raise LoungeError("role outside the four governance seats")
    if not isinstance(obj["controller_did"], str) or not obj["controller_did"]:
        raise LoungeError("controller_did must be a non-empty string")
    if "key_id" in obj and (not isinstance(obj["key_id"], str) or not obj["key_id"]):
        raise LoungeError("key_id must be a non-empty string")
    if "root_controller" in obj:
        _check_root_controller(obj["root_controller"])
    if not _is_hex64(obj["artifact_sha256"]):
        raise LoungeError("artifact_sha256 must be lowercase sha256 hex")
    for field in ("builder_session_root", "witness_receipt_digest", "mandate_sha256"):
        if field in obj and not _is_hex64(obj[field]):
            raise LoungeError(f"{field} must be lowercase sha256 hex")
    if "swarm_taint" in obj:
        _validate_embedded_taint(obj["swarm_taint"])
    if "anchor_refs" in obj:
        if not isinstance(obj["anchor_refs"], list):
            raise LoungeError("anchor_refs must be an array")
        for ref in obj["anchor_refs"]:
            _validate_anchor_ref(ref)
    if not _is_b64u(obj["governance_sig_dsse"]):
        raise LoungeError("governance_sig_dsse must be unpadded base64url")


# ---------------------------------------------------------------------------
# qor.sod_policy.v1
# ---------------------------------------------------------------------------

_POLICY_FIELDS = {"schema", "version", "extension_uri", "seats",
                  "required_roles", "high_risk_path_globs"}
_POLICY_OPTIONAL = {"x402_autonomous_spend_limit"}


def validate_sod_policy(policy) -> None:
    if not isinstance(policy, dict):
        raise LoungeError("qor.sod_policy.v1 object required")
    if not _POLICY_FIELDS <= set(policy) <= _POLICY_FIELDS | _POLICY_OPTIONAL:
        raise LoungeError("qor.sod_policy.v1 fields outside the schema")
    if policy["schema"] != "qor.sod_policy.v1" or policy["version"] != "1.0":
        raise LoungeError("schema/version must be qor.sod_policy.v1 / 1.0")
    if policy["extension_uri"] != EXTENSION_URI:
        raise LoungeError("extension_uri must be the QorLounge governance URI")
    seats = policy["seats"]
    if not isinstance(seats, list) or not seats:
        raise LoungeError("seats must be a non-empty array")
    seen_roles = set()
    for seat in seats:
        if not isinstance(seat, dict) \
                or not {"role", "controller_did", "root_controllers"} <= set(seat) \
                <= {"role", "controller_did", "key_ids", "root_controllers"}:
            raise LoungeError("seat fields outside qor.sod_policy.v1")
        if seat["role"] not in ROLES:
            raise LoungeError("seat role outside the four governance seats")
        if seat["role"] in seen_roles:
            raise _fail(LoungeError, "REJECT_POLICY_DUPLICATE_SEAT",
                        "each governance seat registers exactly once")
        seen_roles.add(seat["role"])
        if not isinstance(seat["controller_did"], str) or not seat["controller_did"]:
            raise LoungeError("seat controller_did must be a non-empty string")
        roots = seat["root_controllers"]
        if not isinstance(roots, list) or not roots:
            raise LoungeError("seat root_controllers must be a non-empty array")
        for root in roots:
            _check_root_controller(root)
        if len({_root_key(r) for r in roots}) != len(roots):
            raise LoungeError("seat root_controllers must be unique")
        key_ids = seat.get("key_ids", [])
        if not isinstance(key_ids, list) or not all(
                isinstance(k, str) and k for k in key_ids):
            raise LoungeError("seat key_ids must be an array of strings")
    required = policy["required_roles"]
    if not isinstance(required, list) or not required \
            or len(set(required)) != len(required) \
            or any(r not in ROLES for r in required):
        raise LoungeError("required_roles must be unique governance seats")
    # The three-role floor is not policy-optional: a policy may add
    # MERGE_AUTHORITY, but it can never drop BUILDER, WITNESS, or
    # REVIEWER. A single-role policy would let one seat self-approve.
    missing_floor = [r for r in REQUIRED_COMMIT_ROLES if r not in required]
    if missing_floor:
        raise _fail(LoungeError, "REJECT_POLICY_MISSING_REQUIRED_ROLE",
                    "required_roles must include BUILDER, WITNESS and "
                    f"REVIEWER; missing {', '.join(missing_floor)}")
    missing_seats = [r for r in required if r not in seen_roles]
    if missing_seats:
        raise _fail(LoungeError, "REJECT_POLICY_MISSING_REQUIRED_SEAT",
                    "no registered seat for required role(s): "
                    f"{', '.join(missing_seats)}")
    globs = policy["high_risk_path_globs"]
    if not isinstance(globs, list) or not all(isinstance(g, str) and g for g in globs):
        raise LoungeError("high_risk_path_globs must be an array of glob strings")
    limit = policy.get("x402_autonomous_spend_limit")
    if limit is not None:
        if not isinstance(limit, dict) or set(limit) != {
                "network", "asset", "max_per_call_atomic", "max_session_atomic"}:
            raise LoungeError("x402_autonomous_spend_limit fields outside the schema")
        for field in ("max_per_call_atomic", "max_session_atomic"):
            if not (isinstance(limit[field], str) and BASE10.fullmatch(limit[field])):
                raise LoungeError("x402 limits must be base-10 atomic strings")
    check_policy_root_overlap(policy)


def check_policy_root_overlap(policy) -> None:
    """Root controller identities MUST NOT overlap across seats."""
    owner = {}
    for seat in policy["seats"]:
        for root in seat["root_controllers"]:
            key = _root_key(root)
            if key in owner and owner[key] != seat["role"]:
                raise _fail(
                    LoungeError, "REJECT_POLICY_ROOT_OVERLAP",
                    "root controller identity registered to two seats: "
                    f"{owner[key]} and {seat['role']}")
            owner[key] = seat["role"]


def _seat_for(policy, role):
    for seat in policy["seats"]:
        if seat["role"] == role:
            return seat
    return None


# ---------------------------------------------------------------------------
# A2A extension negotiation (S5.1)
# ---------------------------------------------------------------------------

def negotiate_extension(agent_card_extensions, caller_supported_uris,
                        header_uris=None) -> dict:
    """Negotiate AgentCard.capabilities.extensions[] against a caller.

    A governed agent advertising an extension with "required": true
    fails a caller that does not support it with
    ExtensionSupportRequiredError. Negotiation rides the
    A2A-Extensions header; when header_uris is given, every required
    extension must also be present there.
    """
    if not isinstance(agent_card_extensions, list):
        raise LoungeError("capabilities.extensions must be an array")
    supported = set(caller_supported_uris or [])
    negotiated = []
    for ext in agent_card_extensions:
        if not isinstance(ext, dict) or not isinstance(ext.get("uri"), str):
            raise LoungeError("extension entries require a uri")
        required = ext.get("required", False)
        if not isinstance(required, bool):
            raise LoungeError("extension required flag must be boolean")
        if required and ext["uri"] not in supported:
            raise ExtensionSupportRequiredError(
                f"caller does not support required extension {ext['uri']}")
        if ext["uri"] in supported:
            negotiated.append(ext["uri"])
    if header_uris is not None:
        header = set(header_uris)
        for ext in agent_card_extensions:
            if ext.get("required", False) and ext["uri"] not in header:
                raise ExtensionSupportRequiredError(
                    f"required extension {ext['uri']} absent from A2A-Extensions header")
        negotiated = [u for u in negotiated if u in header]
    return {"negotiated": sorted(negotiated)}


# ---------------------------------------------------------------------------
# Separation-of-duties commit gate (S5.2)
# ---------------------------------------------------------------------------

def check_sod_commit(records, policy, artifact_sha256) -> dict:
    """Gate a governed transition into TASK_STATE_COMPLETED.

    Requires one seat record per required role, every record bound to
    the identical artifact_sha256, each record's controller_did and
    root controller matching the registered seat, and pairwise
    non-overlapping root controller identities across the records.
    Distinct key_id values under one root controller (Sybil
    key-splitting) reject exactly like a shared key.
    """
    validate_sod_policy(policy)
    if not _is_hex64(artifact_sha256):
        raise SodError("artifact_sha256 must be lowercase sha256 hex")
    if not isinstance(records, list) or not records:
        raise _fail(SodError, "REJECT_MISSING_ROLE", "no seat records presented")
    by_role = {}
    for record in records:
        validate_lounge(record)
        if record["role"] in by_role:
            raise _fail(SodError, "REJECT_DUPLICATE_ROLE",
                        f"two seat records for {record['role']}")
        by_role[record["role"]] = record
    for role in policy["required_roles"]:
        if role not in by_role:
            raise _fail(SodError, "REJECT_MISSING_ROLE",
                        f"required seat {role} has no record")
    roots_seen = {}
    for role, record in by_role.items():
        if record["artifact_sha256"] != artifact_sha256:
            raise _fail(SodError, "REJECT_ARTIFACT_MISMATCH",
                        f"{role} record bound to a different artifact_sha256")
        seat = _seat_for(policy, role)
        if seat is None:
            raise _fail(SodError, "REJECT_UNREGISTERED_SEAT",
                        f"{role} is not registered in the SoD policy")
        if record["controller_did"] != seat["controller_did"]:
            raise _fail(SodError, "REJECT_SEAT_IDENTITY_MISMATCH",
                        f"{role} controller_did does not match the registered seat")
        registered = {_root_key(r) for r in seat["root_controllers"]}
        presented = record.get("root_controller")
        if presented is None or _root_key(presented) not in registered:
            raise _fail(SodError, "REJECT_UNREGISTERED_ROOT",
                        f"{role} root controller is not registered for the seat")
        key = _root_key(presented)
        if key in roots_seen:
            raise _fail(SodError, "REJECT_SYBIL_ROOT_OVERLAP",
                        f"{roots_seen[key]} and {role} share one root controller "
                        "identity (Sybil key-splitting)")
        roots_seen[key] = role
    return {"state": TASK_STATE_COMPLETED,
            "artifact_sha256": artifact_sha256,
            "roles": sorted(by_role)}


# ---------------------------------------------------------------------------
# High-risk gate (S5.2)
# ---------------------------------------------------------------------------

def action_digest(action) -> str:
    """Domain-separated digest of the exact action bytes under review."""
    if not isinstance(action, dict):
        raise LoungeError("action must be an object")
    return hashlib.sha256(ACTION_DIGEST_DOMAIN + jcs.canonicalize(action)).hexdigest()


def path_glob_match(path, pattern) -> bool:
    """Match a repo-relative POSIX path against a high-risk glob.

    Glob semantics (defined here; mirrored in qor.sod_policy.v1):
    - Paths and patterns use "/" separators, no leading "./" or "/".
    - "*" matches any run of characters within one path segment;
      it never crosses "/".
    - "?" matches one character within a segment.
    - "**" as a whole segment matches zero or more whole segments.
      A leading "**/" therefore also matches at the repository root:
      "**/key-registry.json" matches both "key-registry.json" and
      "config/keys/key-registry.json". A trailing "/**" matches
      everything under the named directory, at any depth.
    - All other characters match literally (including ".").
    - A segment may contain any character except "/", including
      LF and CR; every wildcard above matches those characters too,
      so a newline in a file name cannot evade a protected glob.
    - Matching is case-sensitive and anchored to the whole path.
    """
    if not isinstance(path, str) or not isinstance(pattern, str):
        return False
    path = path[2:] if path.startswith("./") else path
    pattern = pattern[2:] if pattern.startswith("./") else pattern
    parts = pattern.split("/")
    regex = []
    for i, part in enumerate(parts):
        if part == "**":
            if i == len(parts) - 1:
                # Trailing **: the directory itself and all beneath it.
                # [\s\S] not ".": a segment may contain LF/CR (POSIX
                # allows both), and "." without DOTALL would let a
                # newline-bearing name slip past a protected directory.
                regex.append(r"(?:/[\s\S]*)?" if i else r"[\s\S]*")
            else:
                # Leading/middle **: zero or more whole segments.
                regex.append(r"(?:[^/]+/)*" if i == 0 else r"/(?:[^/]+/)*")
            continue
        seg = "".join(
            "[^/]*" if ch == "*" else "[^/]" if ch == "?" else re.escape(ch)
            for ch in part)
        if i and parts[i - 1] != "**":
            regex.append("/")
        regex.append(seg)
    return re.fullmatch("".join(regex), path) is not None


def is_high_risk(action, policy) -> bool:
    validate_sod_policy(policy)
    paths = action.get("paths", []) if isinstance(action, dict) else []
    for path in paths:
        for glob in policy["high_risk_path_globs"]:
            if path_glob_match(path, glob):
                return True
    spend = action.get("x402_spend_atomic") if isinstance(action, dict) else None
    limit = policy.get("x402_autonomous_spend_limit")
    if spend is not None and limit is not None:
        if not (isinstance(spend, str) and BASE10.fullmatch(spend)):
            raise LoungeError("x402_spend_atomic must be a base-10 atomic string")
        if int(spend) > int(limit["max_per_call_atomic"]):
            return True
    return False


def check_high_risk_gate(action, policy, approval=None) -> dict:
    """Pause high-risk actions in TASK_STATE_AUTH_REQUIRED.

    The pause lifts only when an out-of-band human post-quantum
    approval covers the exact domain-separated action_digest. An
    approval over different bytes rejects; it never degrades to a
    warning. Non-high-risk actions pass the gate directly.
    """
    validate_sod_policy(policy)
    digest = action_digest(action)
    if not is_high_risk(action, policy):
        return {"state": TASK_STATE_COMPLETED, "action_digest": digest,
                "high_risk": False}
    if approval is None:
        return {"state": TASK_STATE_AUTH_REQUIRED, "action_digest": digest,
                "high_risk": True}
    if not isinstance(approval, dict) or set(approval) != {
            "action_digest", "approver_did", "suite", "signature_b64u"}:
        raise _fail(LoungeError, "REJECT_APPROVAL_INVALID",
                    "approval fields outside the high-risk gate profile")
    if approval["action_digest"] != digest:
        raise _fail(LoungeError, "REJECT_ACTION_DIGEST_MISMATCH",
                    "human approval covers different bytes than the action")
    suite = approval["suite"]
    if suite not in APPROVAL_SUITES:
        raise _fail(LoungeError, "REJECT_APPROVAL_SUITE",
                    "approval suite outside the post-quantum set")
    if not isinstance(approval["approver_did"], str) or not approval["approver_did"]:
        raise _fail(LoungeError, "REJECT_APPROVAL_INVALID",
                    "approver_did must be a non-empty string")
    sig = approval["signature_b64u"]
    if not _is_b64u(sig):
        raise _fail(LoungeError, "REJECT_APPROVAL_INVALID",
                    "signature_b64u must be unpadded base64url")
    import base64
    raw = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
    if len(raw) != APPROVAL_SUITES[suite]:
        raise _fail(LoungeError, "REJECT_APPROVAL_SIGNATURE_LENGTH",
                    "approval signature length does not match its suite")
    return {"state": TASK_STATE_COMPLETED, "action_digest": digest,
            "high_risk": True}
