"""Reel script (``qorhub.reel.script.v0``): parse, validate, pin, normalize.

The script is canonical JSON. ``script_sha256 = sha256(jcs_bytes(script))``.
"""

from __future__ import annotations

import json
import re

from .canon import SchemaError, is_int, jcs_bytes, require_exact_keys, sha256_hex, strict_load, StrictJsonError, parse_strict_json_bytes

SCRIPT_SCHEMA = "qorhub.reel.script.v0"
ADAPTERS = ("cli", "state", "ui_state", "checker")
ADAPTER_VERSION = "reel.adapter.v0"
NORMALIZE_RULES = ("strip_ansi", "lf_only", "sort_keys", "no_timestamps", "path_to_REL")
OBSERVE_FOR_ADAPTER = {
    "cli": "stdout_exit",
    "state": "value",
    "ui_state": "ui_state",
    "checker": "checker_report",
}
STEP_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9_.-]{0,63}\Z")
SCRIPT_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\Z")
EXPECT_RE = re.compile(r"\A(OK|REFUSE|EXIT:(0|[1-9][0-9]{0,2}))\Z")
REL_PATH_RE = re.compile(r"\A(?!/)(?!.*(?:^|/)\.\.(?:/|$))[A-Za-z0-9_./-]{1,255}\Z")


def valid_expect(v) -> bool:
    if not isinstance(v, str) or not EXPECT_RE.fullmatch(v):
        return False
    return not v.startswith("EXIT:") or int(v[5:]) <= 255


def _validate_action(adapter: str, action, path: str) -> None:
    code = "SCRIPT_SCHEMA"
    if adapter == "cli":
        require_exact_keys(action, {"argv"}, {"pythonpath", "timeout_s"}, path, code)
        argv = action["argv"]
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):
            raise SchemaError(code, path + "/argv", "argv must be a non-empty list of non-empty strings")
        for p in action.get("pythonpath", []):
            if not isinstance(p, str) or not REL_PATH_RE.fullmatch(p):
                raise SchemaError(code, path + "/pythonpath", "pythonpath entries must be repo-relative paths")
        if not isinstance(action.get("pythonpath", []), list):
            raise SchemaError(code, path + "/pythonpath", "pythonpath must be a list")
        t = action.get("timeout_s", 120)
        if not is_int(t) or not 1 <= t <= 3600:
            raise SchemaError(code, path + "/timeout_s", "timeout_s must be an integer 1..3600")
    elif adapter == "state":
        require_exact_keys(action, {"fn", "args"}, set(), path, code)
        if not isinstance(action["fn"], str) or not STEP_ID_RE.fullmatch(action["fn"]):
            raise SchemaError(code, path + "/fn", "fn must be a registry name")
        if not isinstance(action["args"], dict):
            raise SchemaError(code, path + "/args", "args must be an object")
    elif adapter == "checker":
        require_exact_keys(action, {"log_path", "trust_root_pin"}, {"mode", "optional_checks", "high_water", "repo_root"}, path, code)
        if not isinstance(action["log_path"], str) or not action["log_path"]:
            raise SchemaError(code, path + "/log_path", "log_path must be a non-empty string")
        if not isinstance(action["trust_root_pin"], str):
            raise SchemaError(code, path + "/trust_root_pin", "trust_root_pin must be a string")
        if "mode" in action and (not isinstance(action["mode"], str) or not action["mode"]):
            raise SchemaError(code, path + "/mode", "mode must be a non-empty string")
        if "optional_checks" in action and (not isinstance(action["optional_checks"], str) or not action["optional_checks"]):
            raise SchemaError(code, path + "/optional_checks", "optional_checks must be a non-empty string")
        if action.get("high_water") is not None and not isinstance(action["high_water"], str):
            raise SchemaError(code, path + "/high_water", "high_water must be a string or null")
        if action.get("repo_root") is not None and (not isinstance(action["repo_root"], str) or not action["repo_root"]):
            raise SchemaError(code, path + "/repo_root", "repo_root must be a non-empty string or null")
    else:  # ui_state
        require_exact_keys(action, {"fixture"}, set(), path, code)
        f = action["fixture"]
        if not isinstance(f, str) or "/" in f or "\\" in f or not re.fullmatch(r"[A-Za-z0-9_.-]{1,96}\.json", f) or f.startswith("."):
            raise SchemaError(code, path + "/fixture", "fixture must be a plain *.json file name")


def validate_script(script) -> dict:
    """Validate a parsed script object. Raises SchemaError('SCRIPT_SCHEMA')."""
    code = "SCRIPT_SCHEMA"
    require_exact_keys(script, {"schema", "script_id", "adapter", "declares_guard", "steps"}, set(), "", code)
    if script["schema"] != SCRIPT_SCHEMA:
        raise SchemaError(code, "/schema", f"schema must be {SCRIPT_SCHEMA}")
    if not isinstance(script["script_id"], str) or not SCRIPT_ID_RE.fullmatch(script["script_id"]):
        raise SchemaError(code, "/script_id", "bad script_id")
    adapter = script["adapter"]
    if adapter not in ADAPTERS:
        raise SchemaError(code, "/adapter", f"adapter must be one of {ADAPTERS}")
    if not isinstance(script["declares_guard"], bool):
        raise SchemaError(code, "/declares_guard", "declares_guard must be true or false")
    steps = script["steps"]
    if not isinstance(steps, list) or not steps:
        raise SchemaError(code, "/steps", "steps must be a non-empty list")
    seen = set()
    for i, st in enumerate(steps):
        p = f"/steps/{i}"
        require_exact_keys(st, {"step_id", "action", "expect", "observe", "normalize"}, set(), p, code)
        sid = st["step_id"]
        if not isinstance(sid, str) or not STEP_ID_RE.fullmatch(sid):
            raise SchemaError(code, p + "/step_id", "bad step_id")
        if sid in seen:
            raise SchemaError(code, p + "/step_id", "duplicate step_id")
        seen.add(sid)
        if not valid_expect(st["expect"]):
            raise SchemaError(code, p + "/expect", "expect must be OK, REFUSE or EXIT:<0..255>")
        if st["observe"] != OBSERVE_FOR_ADAPTER[adapter]:
            raise SchemaError(code, p + "/observe", f"observe must be {OBSERVE_FOR_ADAPTER[adapter]!r} for adapter {adapter}")
        norm = st["normalize"]
        if not isinstance(norm, list):
            raise SchemaError(code, p + "/normalize", "normalize must be a list")
        for r in norm:
            if r not in NORMALIZE_RULES:
                raise SchemaError(code, p + "/normalize", f"unknown normalize rule {r!r}")
        if len(set(norm)) != len(norm):
            raise SchemaError(code, p + "/normalize", "duplicate normalize rule")
        if adapter != "cli" and any(r != "sort_keys" for r in norm):
            raise SchemaError(code, p + "/normalize", "state/ui_state observations are already JCS; only sort_keys (a no-op) is allowed")
        _validate_action(adapter, st["action"], p + "/action")
    return script


def load_script_bytes(raw: bytes) -> dict:
    return validate_script(strict_load(raw, "SCRIPT_SCHEMA"))


def script_sha256(script) -> str:
    """sha256(jcs_bytes(script)) of a validated script object."""
    return sha256_hex(jcs_bytes(validate_script(script)))


# ---------------------------------------------------------------- normalize
_ANSI_RE = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
_TS_RES = (
    re.compile(rb"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?"),
    re.compile(rb"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b"),
    re.compile(rb"\b1[6-9]\d{8}(?:\d{3})?\b"),  # unix seconds or ms in plausible range
)


def _sort_keys(data: bytes) -> bytes:
    try:
        return jcs_bytes(parse_strict_json_bytes(data)) + b"\n"
    except (StrictJsonError, ValueError, UnicodeDecodeError, RecursionError):
        pass
    out = []
    for line in data.split(b"\n"):
        if line.strip():
            try:
                out.append(jcs_bytes(parse_strict_json_bytes(line)))
                continue
            except (StrictJsonError, ValueError, UnicodeDecodeError, RecursionError):
                pass
        out.append(line)
    return b"\n".join(out)


def normalize(data: bytes, rules, *, repo_root: str | None = None) -> bytes:
    """Apply named rules in the fixed order of NORMALIZE_RULES (not script order)."""
    for r in rules:
        if r not in NORMALIZE_RULES:
            raise SchemaError("SCRIPT_SCHEMA", "/normalize", f"unknown normalize rule {r!r}")
    if "strip_ansi" in rules:
        data = _ANSI_RE.sub(b"", data)
    if "lf_only" in rules:
        data = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    if "path_to_REL" in rules and repo_root:
        for form in {repo_root, repo_root.replace("\\", "/"), repo_root.replace("/", "\\"),
                     json.dumps(repo_root)[1:-1]}:
            if form:
                data = data.replace(form.encode("utf-8"), b"REL")
    if "no_timestamps" in rules:
        for rx in _TS_RES:
            data = rx.sub(b"<TS>", data)
    if "sort_keys" in rules:
        data = _sort_keys(data)
    return data
