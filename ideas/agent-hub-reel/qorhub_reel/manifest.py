"""Reel manifest ``qorhub.reel.manifest.v0`` (design doc section 1.5).

Strict parse: unknown fields, duplicate keys, floats and non-hex hashes are
rejected. Signature: Ed25519 over ``jcs_bytes(manifest without sig)``.

Reel root: ``r_-1 = 32 zero bytes``;
``r_i = sha256(r_{i-1} || step_id || 0x00 || expect || 0x00 || obs)`` where
``r_{i-1}`` and ``obs`` are the raw 32-byte digests and ``step_id`` / ``expect``
are UTF-8. The two NUL separators keep the concatenation unambiguous. Timings
are not part of the root.
"""

from __future__ import annotations

import hashlib
import re

from .canon import (
    HEX16_RE, HEX40_RE, HEX64_RE, HEX128_RE, KEY_ID_RE, SchemaError, find_secret_shape,
    is_int, jcs_bytes, require_exact_keys, strict_load, walk_strings,
)
from .keys import verify_key_id_sig
from .script import ADAPTERS, ADAPTER_VERSION, SCRIPT_ID_RE, STEP_ID_RE, valid_expect

MANIFEST_SCHEMA = "qorhub.reel.manifest.v0"
ROLES = ("AUTHOR", "REPRODUCER")
AGENT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,47}\Z")
OS_CLASSES = ("linux", "windows", "darwin", "UNKNOWN")
NETWORK_VALUES = ("NONE", "SEEN")
NETWORK_CHECKS = ("AUDIT_HOOK", "UNMEASURED")
OUTCOME_RE = re.compile(r"\A(OK|REFUSED|ERROR|EXIT:(0|[1-9][0-9]{0,2}))\Z")
TASK_ID_RE = re.compile(r"\AT-[0-9]{4}\Z")
REPO_RE = re.compile(r"\A[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}\Z")
PY_RE = re.compile(r"\A(3\.[0-9]{1,2}\.[0-9]{1,3}|UNKNOWN)\Z")

C = "REEL_SCHEMA"


def _hex(v, rx, path, allow=()):
    if v in allow:
        return
    if not isinstance(v, str) or not rx.fullmatch(v):
        raise SchemaError(C, path, "expected lowercase hex" + (f" or one of {list(allow)}" if allow else ""))


def reel_root(steps) -> str:
    r = b"\0" * 32
    for st in steps:
        r = hashlib.sha256(r + st["step_id"].encode("utf-8") + b"\0" + st["expect"].encode("utf-8") + b"\0"
                           + bytes.fromhex(st["obs_sha256"])).digest()
    return r.hex()


def coverage_of(steps) -> dict:
    return {
        "ok_steps": sum(1 for s in steps if s["outcome"] == "OK"),
        "refuse_steps": sum(1 for s in steps if s["expect"] == "REFUSE" and s["outcome"] == "REFUSED"),
    }


def outcome_matches(expect: str, outcome: str) -> bool:
    if expect == "REFUSE":
        return outcome == "REFUSED"
    return expect == outcome


def _validate_step(st, i):
    p = f"/steps/{i}"
    require_exact_keys(st, {"seq", "step_id", "expect", "outcome", "obs_sha256", "frame", "duration_ms", "timing"}, set(), p, C)
    if not is_int(st["seq"]) or st["seq"] < 0:
        raise SchemaError(C, p + "/seq", "seq must be a non-negative integer")
    if not isinstance(st["step_id"], str) or not STEP_ID_RE.fullmatch(st["step_id"]):
        raise SchemaError(C, p + "/step_id", "bad step_id")
    if not valid_expect(st["expect"]):
        raise SchemaError(C, p + "/expect", "bad expect")
    if not isinstance(st["outcome"], str) or not OUTCOME_RE.fullmatch(st["outcome"]) or (
            st["outcome"].startswith("EXIT:") and int(st["outcome"][5:]) > 255):
        raise SchemaError(C, p + "/outcome", "bad outcome")
    _hex(st["obs_sha256"], HEX64_RE, p + "/obs_sha256")
    fr = st["frame"]
    require_exact_keys(fr, {"kind", "sha256", "phash64", "bytes"}, set(), p + "/frame", C)
    if fr["kind"] not in ("state", "png"):
        raise SchemaError(C, p + "/frame/kind", "kind must be state or png")
    _hex(fr["sha256"], HEX64_RE, p + "/frame/sha256")
    if fr["kind"] == "state":
        if fr["phash64"] is not None:
            raise SchemaError(C, p + "/frame/phash64", "state frames carry no phash64")
        if fr["sha256"] != st["obs_sha256"]:
            raise SchemaError(C, p + "/frame/sha256", "state frame sha256 must equal obs_sha256")
    elif fr["phash64"] is not None:
        _hex(fr["phash64"], HEX16_RE, p + "/frame/phash64")
    if not is_int(fr["bytes"]) or fr["bytes"] < 0:
        raise SchemaError(C, p + "/frame/bytes", "bytes must be a non-negative integer")
    d, t = st["duration_ms"], st["timing"]
    if t not in ("MEASURED", "UNMEASURED"):
        raise SchemaError(C, p + "/timing", "timing must be MEASURED or UNMEASURED")
    if t == "MEASURED" and not (is_int(d) and d >= 0):
        raise SchemaError(C, p + "/duration_ms", "MEASURED timing needs an integer duration_ms")
    if t == "UNMEASURED" and d is not None:
        raise SchemaError(C, p + "/duration_ms", "UNMEASURED timing needs duration_ms null (never a guessed time)")


def validate_manifest(m) -> dict:
    """Validate a parsed manifest object (including sig shape). Raises SchemaError('REEL_SCHEMA')."""
    require_exact_keys(m, {
        "schema", "task_id", "repo", "pr_number", "head_sha", "tree_sha", "base_sha", "script_id",
        "script_sha256", "script_pinned_in", "adapter", "adapter_version", "runner", "steps", "coverage",
        "reel_root_sha256", "preview_id", "prev_ledger_hash", "sig"}, set(), "", C)
    if m["schema"] != MANIFEST_SCHEMA:
        raise SchemaError(C, "/schema", f"schema must be {MANIFEST_SCHEMA}")
    if not isinstance(m["task_id"], str) or not TASK_ID_RE.fullmatch(m["task_id"]):
        raise SchemaError(C, "/task_id", "task_id must look like T-0000")
    if not isinstance(m["repo"], str) or not REPO_RE.fullmatch(m["repo"]):
        raise SchemaError(C, "/repo", "repo must be owner/name")
    if m["pr_number"] is not None and not (is_int(m["pr_number"]) and m["pr_number"] >= 1):
        raise SchemaError(C, "/pr_number", "pr_number must be a positive integer or null")
    for f in ("head_sha", "tree_sha", "base_sha"):
        _hex(m[f], HEX40_RE, "/" + f, allow=("UNKNOWN",))
    if not isinstance(m["script_id"], str) or not SCRIPT_ID_RE.fullmatch(m["script_id"]):
        raise SchemaError(C, "/script_id", "bad script_id")
    _hex(m["script_sha256"], HEX64_RE, "/script_sha256")
    pin = m["script_pinned_in"]
    if pin is not None:
        require_exact_keys(pin, {"path", "commit"}, set(), "/script_pinned_in", C)
        if not isinstance(pin["path"], str) or not re.fullmatch(r"tasks/T-[0-9]{4}[A-Za-z0-9_.-]*\.md", pin["path"]):
            raise SchemaError(C, "/script_pinned_in/path", "path must be a tasks/T-NNNN-*.md file")
        _hex(pin["commit"], HEX40_RE, "/script_pinned_in/commit")
    if m["adapter"] not in ADAPTERS:
        raise SchemaError(C, "/adapter", "unknown adapter")
    if m["adapter_version"] != ADAPTER_VERSION:
        raise SchemaError(C, "/adapter_version", f"adapter_version must be {ADAPTER_VERSION}")
    r = m["runner"]
    require_exact_keys(r, {"role", "agent", "os_class", "python", "network", "network_check", "tz", "locale",
                           "clean_tree", "porcelain_sha256"}, set(), "/runner", C)
    if r["role"] not in ROLES:
        raise SchemaError(C, "/runner/role", "role must be AUTHOR or REPRODUCER")
    if not isinstance(r["agent"], str) or not AGENT_RE.fullmatch(r["agent"]):
        raise SchemaError(C, "/runner/agent", "bad agent name")
    if r["os_class"] not in OS_CLASSES:
        raise SchemaError(C, "/runner/os_class", "bad os_class")
    if not isinstance(r["python"], str) or not PY_RE.fullmatch(r["python"]):
        raise SchemaError(C, "/runner/python", "python must be 3.x.y or UNKNOWN")
    if r["network"] not in NETWORK_VALUES:
        raise SchemaError(C, "/runner/network", "network must be NONE or SEEN")
    if r["network_check"] not in NETWORK_CHECKS:
        raise SchemaError(C, "/runner/network_check", "network_check must be AUDIT_HOOK or UNMEASURED")
    if r["tz"] != "UTC" or r["locale"] != "C":
        raise SchemaError(C, "/runner", "runner tz must be UTC and locale C")
    if r["clean_tree"] not in (True, False, "UNKNOWN"):
        raise SchemaError(C, "/runner/clean_tree", "clean_tree must be true, false or UNKNOWN")
    _hex(r["porcelain_sha256"], HEX64_RE, "/runner/porcelain_sha256", allow=("UNKNOWN",))
    if (r["clean_tree"] == "UNKNOWN") != (r["porcelain_sha256"] == "UNKNOWN"):
        raise SchemaError(C, "/runner", "clean_tree and porcelain_sha256 must both be UNKNOWN or both known")
    steps = m["steps"]
    if not isinstance(steps, list) or not steps:
        raise SchemaError(C, "/steps", "steps must be a non-empty list")
    for i, st in enumerate(steps):
        _validate_step(st, i)
    cov = m["coverage"]
    require_exact_keys(cov, {"ok_steps", "refuse_steps"}, set(), "/coverage", C)
    if cov != coverage_of(steps):
        raise SchemaError(C, "/coverage", "coverage does not match the steps")
    _hex(m["reel_root_sha256"], HEX64_RE, "/reel_root_sha256")
    if m["reel_root_sha256"] != reel_root(steps):
        raise SchemaError(C, "/reel_root_sha256", "reel_root_sha256 does not match the steps")
    _hex(m["preview_id"], HEX64_RE, "/preview_id", allow=("UNMEASURED",))
    _hex(m["prev_ledger_hash"], HEX64_RE, "/prev_ledger_hash")
    sig = m["sig"]
    require_exact_keys(sig, {"key_id", "alg", "sig"}, set(), "/sig", C)
    if not isinstance(sig["key_id"], str) or not KEY_ID_RE.fullmatch(sig["key_id"]):
        raise SchemaError(C, "/sig/key_id", "key_id must be ed25519:<64 hex>")
    if sig["alg"] != "ed25519":
        raise SchemaError(C, "/sig/alg", "alg must be ed25519")
    _hex(sig["sig"], HEX128_RE, "/sig/sig")
    for s in walk_strings(m):
        if find_secret_shape(s):
            raise SchemaError(C, "", "secret-shaped string in manifest")
    return m


def parse_manifest_bytes(raw: bytes) -> dict:
    return validate_manifest(strict_load(raw, C))


def signing_bytes(m: dict) -> bytes:
    return jcs_bytes({k: v for k, v in m.items() if k != "sig"})


def sign_manifest(unsigned: dict, key_provider, signer: str) -> dict:
    """Return a new manifest with ``sig`` over jcs_bytes(manifest without sig)."""
    body = {k: v for k, v in unsigned.items() if k != "sig"}
    sig = key_provider.sign(signer, jcs_bytes(body)).hex()
    out = dict(body)
    out["sig"] = {"key_id": key_provider.key_id(signer), "alg": "ed25519", "sig": sig}
    validate_manifest(out)
    return out


def verify_manifest_sig(m: dict) -> bool:
    return verify_key_id_sig(m["sig"]["key_id"], signing_bytes(m), m["sig"]["sig"])


def manifest_bytes(m: dict) -> bytes:
    return jcs_bytes(m) + b"\n"
