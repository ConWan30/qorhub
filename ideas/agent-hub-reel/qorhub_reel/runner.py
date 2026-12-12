"""Reel runner: run a validated script at the current checkout and build a manifest.

Adapters (closed set, ``reel.adapter.v0``):

* ``cli``: runs ``argv`` in the repo root with a scrubbed environment
  (no proxy variables, no tokens, ``TZ=UTC``, ``LC_ALL=C``). Observation is
  ``b"exit:<n>\\n" + normalized stdout``. Network detection for child
  processes is **not** implemented; ``network_check`` is ``UNMEASURED``.
* ``state``: calls a pure Python function from a caller-supplied registry.
  Observation is ``jcs_bytes(value)``. Raising ``StateRefusal`` is a refusal.
  A ``sys.addaudithook`` hook watches socket connect / DNS calls in-process
  while the function runs (``network_check: AUDIT_HOOK``).
* ``ui_state``: interface only. Reads a viewer's exported canonical state
  JSON from a fixture directory and checks the ``qorhub.reel.ui_state.v0``
  contract. No browser, and nothing in ``ideas/agent-hub-ui/`` is touched.
"""

from __future__ import annotations

import os
import platform
import subprocess
import sys
import threading
import time
from pathlib import Path

from .canon import ZERO64, SchemaError, is_int, jcs_bytes, require_exact_keys, sha256_hex, strict_load
from .checker_step import (
    EnvNeedError, NATIVE_CHECKER_REGISTRY, SHARED_VERDICT_MAP,
    check_env_needs, refusal_exit_codes, run_checker_step,
)
from .manifest import MANIFEST_SCHEMA, coverage_of, reel_root, sign_manifest
from .script import ADAPTER_VERSION, normalize, script_sha256, validate_script

UI_STATE_SCHEMA = "qorhub.reel.ui_state.v0"
REFUSE_EXIT_CODES = refusal_exit_codes(SHARED_VERDICT_MAP)  # shared verdict_map: 2 REFUSE, 10/20 REJECT


class StateRefusal(Exception):
    """Raised by a state function to signal a fail-closed refusal."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


# ------------------------------------------------------------------ git state
def git_state(repo: str | os.PathLike, git_exe: str = "git") -> dict:
    """Read head/tree and ``git status --porcelain`` at run time. UNKNOWN if git is unavailable."""
    def run(args):
        return subprocess.run([git_exe, "-C", str(repo), *args], capture_output=True, timeout=60,
                              env=_scrubbed_env(), check=False)
    try:
        head = run(["rev-parse", "HEAD"])
        tree = run(["rev-parse", "HEAD^{tree}"])
        st = run(["status", "--porcelain", "--untracked-files=all"])
    except (OSError, subprocess.SubprocessError):
        return {"head_sha": "UNKNOWN", "tree_sha": "UNKNOWN", "clean_tree": "UNKNOWN", "porcelain_sha256": "UNKNOWN"}
    if head.returncode or tree.returncode or st.returncode:
        return {"head_sha": "UNKNOWN", "tree_sha": "UNKNOWN", "clean_tree": "UNKNOWN", "porcelain_sha256": "UNKNOWN"}
    return {
        "head_sha": head.stdout.decode("ascii", "replace").strip(),
        "tree_sha": tree.stdout.decode("ascii", "replace").strip(),
        "clean_tree": st.stdout == b"",
        "porcelain_sha256": sha256_hex(st.stdout),
    }


# ---------------------------------------------------------------- environment
_PASS_THROUGH = ("PATH", "SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "SystemDrive", "SYSTEMDRIVE")


def _scrubbed_env(extra=None) -> dict:
    env = {k: os.environ[k] for k in _PASS_THROUGH if k in os.environ}
    env.update({"TZ": "UTC", "LC_ALL": "C", "LANG": "C", "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1",
                "NO_COLOR": "1", "GIT_TERMINAL_PROMPT": "0"})
    if extra:
        env.update(extra)
    return env


# ---------------------------------------------------------------- network hook
class _NetWatch:
    """Process-wide audit hook, active only while ``armed`` (hooks cannot be removed)."""

    _lock = threading.Lock()
    _installed = False
    armed = False
    seen = False
    EVENTS = ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.sendto", "socket.bind")

    @classmethod
    def install(cls):
        with cls._lock:
            if not cls._installed:
                sys.addaudithook(cls._hook)
                cls._installed = True

    @classmethod
    def _hook(cls, event, args):
        if cls.armed and event in cls.EVENTS:
            cls.seen = True
            raise PermissionError("network is NONE in a reel run")


# ------------------------------------------------------------------- adapters
def _frame_state(obs: bytes) -> dict:
    return {"kind": "state", "sha256": sha256_hex(obs), "phash64": None, "bytes": len(obs)}


def run_cli_step(step, repo_root: Path, *, verdict_map=None):
    action = step["action"]
    argv = [sys.executable if a == "{python}" else a for a in action["argv"]]
    extra = {}
    if action.get("pythonpath"):
        extra["PYTHONPATH"] = os.pathsep.join(str(repo_root / p) for p in action["pythonpath"])
    try:
        cp = subprocess.run(argv, cwd=str(repo_root), capture_output=True, stdin=subprocess.DEVNULL,
                            env=_scrubbed_env(extra), timeout=action.get("timeout_s", 120), check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        obs = jcs_bytes({"error": type(exc).__name__})
        return "ERROR", obs
    out = normalize(cp.stdout, step["normalize"], repo_root=str(repo_root))
    code = cp.returncode
    if code < 0:
        return "ERROR", b"signal:%d\n" % (-code) + out
    obs = b"exit:%d\n" % code + out
    refuse_codes = REFUSE_EXIT_CODES if verdict_map is None else refusal_exit_codes(verdict_map)
    if code == 0:
        outcome = "OK"
    elif step["expect"] == f"EXIT:{code}":
        outcome = f"EXIT:{code}"
    elif code in refuse_codes:
        outcome = "REFUSED"
    else:
        outcome = f"EXIT:{min(code, 255)}"
    return outcome, obs


def run_state_step(step, registry):
    fn_name = step["action"]["fn"]
    fn = registry.get(fn_name) if registry else NATIVE_CHECKER_REGISTRY.get(fn_name)
    if fn is None:
        return "ERROR", jcs_bytes({"error": "UNKNOWN_FN"}), False
    _NetWatch.install()
    _NetWatch.seen = False
    _NetWatch.armed = True
    try:
        value = fn(**step["action"]["args"])
        outcome, obs = "OK", jcs_bytes(value)
    except StateRefusal as r:
        outcome, obs = "REFUSED", jcs_bytes({"refused": str(r.code)})
    except Exception as exc:  # noqa: BLE001 - recorded as ERROR, never hidden
        outcome, obs = "ERROR", jcs_bytes({"error": type(exc).__name__})
    finally:
        _NetWatch.armed = False
    return outcome, obs, _NetWatch.seen


def validate_ui_state(state) -> dict:
    """Contract a viewer must meet when it exports its canonical state for a step."""
    c = "UI_STATE_SCHEMA"
    require_exact_keys(state, {"schema", "scenario", "verdict_pill", "lock", "entries"}, set(), "", c)
    if state["schema"] != UI_STATE_SCHEMA:
        raise SchemaError(c, "/schema", f"schema must be {UI_STATE_SCHEMA}")
    if not isinstance(state["scenario"], str) or not isinstance(state["verdict_pill"], str):
        raise SchemaError(c, "", "scenario and verdict_pill must be strings")
    if state["lock"] not in ("LOCKED", "UNLOCKED"):
        raise SchemaError(c, "/lock", "lock must be LOCKED or UNLOCKED")
    if not isinstance(state["entries"], list):
        raise SchemaError(c, "/entries", "entries must be a list")
    for i, e in enumerate(state["entries"]):
        require_exact_keys(e, {"seq", "shown", "refused", "approved"}, set(), f"/entries/{i}", c)
        if not is_int(e["seq"]) or not all(isinstance(e[k], bool) for k in ("shown", "refused", "approved")):
            raise SchemaError(c, f"/entries/{i}", "bad entry types")
        if e["refused"] and e["approved"]:
            raise SchemaError(c, f"/entries/{i}", "a refused entry must never show as approved")
    return state


def run_ui_state_step(step, fixture_dir):
    """Stub adapter: reads ``<fixture_dir>/<fixture>``. A real viewer export is a later task."""
    if fixture_dir is None:
        return "ERROR", jcs_bytes({"error": "NO_FIXTURE_DIR"})
    p = Path(fixture_dir) / step["action"]["fixture"]
    if p.is_symlink() or not p.is_file():
        return "ERROR", jcs_bytes({"error": "FIXTURE_MISSING"})
    try:
        state = validate_ui_state(strict_load(p.read_bytes(), "UI_STATE_SCHEMA"))
    except SchemaError as exc:
        return "ERROR", jcs_bytes({"error": exc.code})
    obs = jcs_bytes(state)
    refused = any(e["refused"] for e in state["entries"])
    return ("REFUSED" if refused else "OK"), obs


# --------------------------------------------------------------------- record
def _os_class() -> str:
    s = platform.system().lower()
    return s if s in ("linux", "windows", "darwin") else "UNKNOWN"


def _python_version() -> str:
    v = sys.version_info
    return f"{v.major}.{v.minor}.{v.micro}"


def record(script, *, repo_root, task_id, repo, pr_number, base_sha, role, agent, key_provider,
           script_pinned_in=None, preview_id="UNMEASURED", prev_ledger_hash=ZERO64,
           state_registry=None, ui_fixture_dir=None, measure_timing=True, git_exe="git",
           env_needs=None, verdict_map=None) -> dict:
    """Run every step once, in order, and return a signed manifest dict."""
    validate_script(script)
    repo_root = Path(repo_root).resolve()
    before = git_state(repo_root, git_exe)
    if env_needs is not None:
        check_env_needs(env_needs, repo_root=repo_root, git_state_info=before, git_exe=git_exe, git_state_fn=git_state)
    steps = []
    net_seen = False
    for seq, st in enumerate(script["steps"]):
        t0 = time.monotonic_ns()
        if script["adapter"] == "cli":
            outcome, obs = run_cli_step(st, repo_root, verdict_map=verdict_map)
        elif script["adapter"] == "state":
            outcome, obs, seen = run_state_step(st, state_registry)
            net_seen = net_seen or seen
        elif script["adapter"] == "checker":
            outcome, obs = run_checker_step(st, repo_root, verdict_map=verdict_map)
        else:
            outcome, obs = run_ui_state_step(st, ui_fixture_dir)
        dt = (time.monotonic_ns() - t0) // 1_000_000
        steps.append({
            "seq": seq, "step_id": st["step_id"], "expect": st["expect"], "outcome": outcome,
            "obs_sha256": sha256_hex(obs), "frame": _frame_state(obs),
            "duration_ms": int(dt) if measure_timing else None,
            "timing": "MEASURED" if measure_timing else "UNMEASURED",
        })
    after = git_state(repo_root, git_exe)
    if before["clean_tree"] == "UNKNOWN" or after["clean_tree"] == "UNKNOWN":
        clean, porcelain = "UNKNOWN", "UNKNOWN"
    else:
        clean = bool(before["clean_tree"] and after["clean_tree"] and before["head_sha"] == after["head_sha"])
        porcelain = before["porcelain_sha256"]
    if env_needs is not None:
        check_env_needs(env_needs, repo_root=repo_root, git_state_info={"clean_tree": clean}, git_exe=git_exe, git_state_fn=git_state)
    unsigned = {
        "schema": MANIFEST_SCHEMA, "task_id": task_id, "repo": repo, "pr_number": pr_number,
        "head_sha": before["head_sha"], "tree_sha": before["tree_sha"], "base_sha": base_sha,
        "script_id": script["script_id"], "script_sha256": script_sha256(script),
        "script_pinned_in": script_pinned_in, "adapter": script["adapter"], "adapter_version": ADAPTER_VERSION,
        "runner": {
            "role": role, "agent": agent, "os_class": _os_class(), "python": _python_version(),
            "network": "SEEN" if net_seen else "NONE",
            "network_check": "AUDIT_HOOK" if script["adapter"] == "state" else "UNMEASURED",
            "tz": "UTC", "locale": "C", "clean_tree": clean, "porcelain_sha256": porcelain,
        },
        "steps": steps, "coverage": coverage_of(steps), "reel_root_sha256": reel_root(steps),
        "preview_id": preview_id, "prev_ledger_hash": prev_ledger_hash,
    }
    signer = role if getattr(key_provider, "role_scoped", False) else agent
    return sign_manifest(unsigned, key_provider, signer)
