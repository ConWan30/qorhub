"""Native checker step, shared verdict-map refusal resolution, and env_needs preconditions."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from . import _deps  # noqa: F401
from qorhub_replay.checker import check_log_bytes, parse_high_water, parse_trust_root_pin

from .canon import SchemaError, jcs_bytes, strict_load

try:  # pragma: no cover - optional when copied without agent-hub-contract
    from qorhub_contract.constants import ENV_NEED_RE, PASS_VERDICT, VERDICT_SET
except ImportError:  # pragma: no cover
    VERDICT_SET = frozenset({"ACCEPT", "HOLD", "REFUSE", "REJECT", "INCOMPLETE", "PARTIAL", "ERROR"})
    PASS_VERDICT = "ACCEPT"
    ENV_NEED_RE = re.compile(r"\A[a-z][a-z0-9_]{0,63}\Z")

REFUSAL_VERDICTS = frozenset({"REFUSE", "REJECT"})
_EXIT_CODE_STR_RE = re.compile(r"\A(?:0|-?[1-9][0-9]{0,5})\Z")

# Shared exit-code -> verdict mapping combining reel/loop (0, 2, 10) and checker (20 -> REJECT).
SHARED_VERDICT_MAP: dict[str, str] = {
    "0": "ACCEPT",
    "2": "REFUSE",
    "10": "REJECT",
    "20": "REJECT",
}

# Native qorhub_replay exit codes from agent-hub-checker.
CHECKER_VERDICT_MAP: dict[str, str] = {
    "0": "ACCEPT",
    "10": "HOLD",
    "11": "PARTIAL",
    "12": "INCOMPLETE",
    "20": "REJECT",
}

_PACKAGE_CONTRACT_PATH = Path(__file__).resolve().parents[1] / "contract.json"


class CheckerRefusal(Exception):
    """Fail-closed refusal raised inside native checker verification."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.message = message or code


class EnvNeedError(ValueError):
    """Raised when a declared ``env_needs`` precondition is not satisfied (fail closed)."""

    def __init__(self, need: str, code: str, message: str):
        super().__init__(f"{code} ({need}): {message}")
        self.need = need
        self.code = code
        self.message = message


def _extract_verdict_map(source) -> dict[str, str]:
    if source is None:
        return dict(SHARED_VERDICT_MAP)
    if isinstance(source, (str, os.PathLike)):
        p = Path(source)
        if p.is_symlink() or not p.is_file():
            raise SchemaError("VERDICT_MAP", "", f"contract file is not readable: {p}")
        obj = strict_load(p.read_bytes(), "VERDICT_MAP")
        if not isinstance(obj, dict) or "verdict_map" not in obj:
            raise SchemaError("VERDICT_MAP", "/verdict_map", "contract JSON missing verdict_map")
        source = obj["verdict_map"]
    elif isinstance(source, Mapping) and "verdict_map" in source:
        source = source["verdict_map"]
    if not isinstance(source, Mapping) or not source:
        raise SchemaError("VERDICT_MAP", "/verdict_map", "verdict_map must be a non-empty mapping")
    cleaned: dict[str, str] = {}
    for k, v in source.items():
        ks = str(k) if isinstance(k, int) and not isinstance(k, bool) else k
        if not isinstance(ks, str) or not _EXIT_CODE_STR_RE.fullmatch(ks):
            raise SchemaError("VERDICT_MAP", f"/verdict_map/{k}", "exit code key must be canonical integer string")
        if not isinstance(v, str) or v not in VERDICT_SET:
            raise SchemaError("VERDICT_MAP", f"/verdict_map/{ks}", f"unknown verdict {v!r}")
        cleaned[ks] = v
    return cleaned


def refusal_exit_codes(verdict_map=None) -> tuple[int, ...]:
    """Return sorted integer exit codes whose mapped verdict is ``REFUSE`` or ``REJECT``."""
    vmap = _extract_verdict_map(verdict_map)
    return tuple(sorted(int(k) for k, v in vmap.items() if v in REFUSAL_VERDICTS))


def map_exit_verdict(exit_code: int, verdict_map=None) -> str | None:
    """Return shared verdict string for ``exit_code``, or ``None`` if unmapped."""
    vmap = _extract_verdict_map(verdict_map)
    return vmap.get(str(exit_code))


def verify_log_with_checker(
    log_path: str | os.PathLike,
    trust_root_pin: str,
    *,
    mode: str = "v0.5-canonical",
    optional_checks: str = "none",
    high_water: str | None = None,
    repo_root: str | os.PathLike | None = None,
) -> tuple[dict, int]:
    """Run ``qorhub_replay.checker.check_log_bytes`` directly on ``log_path`` (fail closed)."""
    if not isinstance(trust_root_pin, str):
        raise CheckerRefusal("INVALID_TRUST_ROOT_PIN", "trust_root_pin must be a string")
    try:
        pin = parse_trust_root_pin(trust_root_pin)
    except ValueError as exc:
        raise CheckerRefusal("INVALID_TRUST_ROOT_PIN", str(exc)) from None

    try:
        hw = parse_high_water(high_water)
    except ValueError as exc:
        raise CheckerRefusal("INVALID_HIGH_WATER", str(exc)) from None

    if not isinstance(log_path, (str, os.PathLike)) or not os.fspath(log_path):
        raise CheckerRefusal("INVALID_LOG_PATH", "log_path must be non-empty")
    if repo_root is not None and (not isinstance(repo_root, (str, os.PathLike)) or not os.fspath(repo_root)):
        raise CheckerRefusal("INVALID_REPO_ROOT", "repo_root must be non-empty")
    p = Path(log_path)
    if not p.is_absolute() and repo_root is not None:
        candidate = Path(repo_root) / p
        if candidate.exists() or candidate.is_symlink():
            p = candidate
    if os.path.islink(p):
        raise CheckerRefusal("LOG_PATH_SYMLINK", "log_path must not be a symlink")
    if not p.is_file():
        raise FileNotFoundError(f"log file not found: {p}")

    raw = p.read_bytes()
    try:
        report, exit_code = check_log_bytes(
            raw,
            trust_root_pin=pin,
            mode=mode,
            high_water=hw,
            optional_checks=optional_checks,
            repo_root=repo_root,
        )
    except ValueError as exc:
        raise CheckerRefusal("CHECKER_INVALID_ARG", str(exc)) from None
    return report, int(exit_code)


def run_checker_step(step: dict, repo_root: Path | str | None, *, verdict_map=None) -> tuple[str, bytes]:
    """Execute a native ``checker`` adapter step via ``check_log_bytes``."""
    action = step["action"]
    effective_repo_root = action["repo_root"] if "repo_root" in action else repo_root
    try:
        report, exit_code = verify_log_with_checker(
            action["log_path"],
            action["trust_root_pin"],
            mode=action.get("mode", "v0.5-canonical"),
            optional_checks=action.get("optional_checks", "none"),
            high_water=action.get("high_water"),
            repo_root=effective_repo_root,
        )
    except CheckerRefusal as exc:
        return "REFUSED", jcs_bytes({"refused": exc.code})
    except OSError as exc:
        return "ERROR", jcs_bytes({"error": type(exc).__name__})

    obs_obj = {
        "verdict": report["verdict"],
        "exit_code": int(exit_code),
        "first_bad_seq": report["first_bad_seq"],
        "log_head": report["log_head"],
        "reject": report.get("reject"),
    }
    obs = jcs_bytes(obs_obj)

    vmap = dict(CHECKER_VERDICT_MAP)
    if verdict_map is not None:
        vmap.update(_extract_verdict_map(verdict_map))
    verdict = vmap.get(str(exit_code))
    refuse_codes = refusal_exit_codes(vmap)

    if verdict == PASS_VERDICT or exit_code == 0:
        outcome = "OK"
    elif step["expect"] == f"EXIT:{exit_code}":
        outcome = f"EXIT:{exit_code}"
    elif exit_code in refuse_codes:
        outcome = "REFUSED"
    else:
        outcome = f"EXIT:{min(exit_code, 255)}"
    return outcome, obs


def _state_verify_writer_log(
    log_path: str,
    trust_root_pin: str,
    *,
    mode: str = "v0.5-canonical",
    optional_checks: str = "none",
    repo_root: str | os.PathLike | None = None,
) -> dict:
    """Built-in state-adapter function wrapping ``check_log_bytes``; refuses on any non-ACCEPT verdict."""
    from .runner import StateRefusal

    try:
        report, exit_code = verify_log_with_checker(
            log_path,
            trust_root_pin,
            mode=mode,
            optional_checks=optional_checks,
            repo_root=repo_root,
        )
    except CheckerRefusal as exc:
        raise StateRefusal(exc.code) from None
    except OSError as exc:
        raise StateRefusal(type(exc).__name__) from None

    if report.get("verdict") != PASS_VERDICT or int(exit_code) != 0:
        reject_code = (report.get("reject") or {}).get("code") or report.get("verdict") or f"EXIT_{exit_code}"
        raise StateRefusal(str(reject_code))

    return {
        "verdict": report["verdict"],
        "exit_code": int(exit_code),
        "first_bad_seq": report["first_bad_seq"],
        "log_head": report["log_head"],
    }


def _state_check_log(
    log_path: str,
    trust_root_pin: str,
    *,
    mode: str = "v0.5-canonical",
    optional_checks: str = "none",
    repo_root: str | os.PathLike | None = None,
) -> dict:
    """Built-in state-adapter function that raises ``StateRefusal`` on any non-ACCEPT verdict."""
    return _state_verify_writer_log(
        log_path,
        trust_root_pin,
        mode=mode,
        optional_checks=optional_checks,
        repo_root=repo_root,
    )


NATIVE_CHECKER_REGISTRY = {
    "verify_writer_log": _state_verify_writer_log,
    "check_log": _state_check_log,
}


def load_env_needs_from_contract(contract_path: str | os.PathLike | None = None) -> list[str]:
    """Read ``env_needs`` from ``contract_path`` (or package ``contract.json``); fail closed if missing or empty."""
    if contract_path is None:
        p = _PACKAGE_CONTRACT_PATH
    else:
        raw_path = os.fspath(contract_path)
        if not raw_path:
            raise EnvNeedError("contract", "ENV_CONTRACT_MISSING", "contract path must not be empty")
        p = Path(raw_path)
    if p.is_symlink() or not p.is_file():
        raise EnvNeedError("contract", "ENV_CONTRACT_MISSING", f"contract file not found: {p}")
    try:
        obj = strict_load(p.read_bytes(), "CONTRACT_SCHEMA")
    except SchemaError as exc:
        raise EnvNeedError("contract", "ENV_CONTRACT_INVALID", exc.message) from None
    if not isinstance(obj, dict) or not isinstance(obj.get("env_needs"), list):
        raise EnvNeedError("contract", "ENV_CONTRACT_INVALID", "contract missing env_needs list")
    needs: list[str] = []
    for item in obj["env_needs"]:
        if not isinstance(item, str) or not ENV_NEED_RE.fullmatch(item):
            raise EnvNeedError("contract", "ENV_CONTRACT_INVALID", f"invalid env_need entry {item!r}")
        if item not in needs:
            needs.append(item)
    if not needs:
        raise EnvNeedError("env_needs", "ENV_NEEDS_EMPTY", "contract env_needs must be non-empty")
    return needs


def check_env_needs(
    env_needs: Iterable[str],
    *,
    repo_root: Path,
    git_state_info: Mapping | None = None,
    git_exe: str = "git",
    git_state_fn=None,
) -> None:
    """Enforce declared ``env_needs`` preconditions; fail closed on unmet or unknown needs."""
    if isinstance(env_needs, (str, bytes)) or not isinstance(env_needs, Iterable):
        raise EnvNeedError("env_needs", "ENV_NEED_INVALID", "env_needs must be an iterable of strings")
    needs_list = list(env_needs)
    if not needs_list:
        raise EnvNeedError("env_needs", "ENV_NEEDS_EMPTY", "env_needs must be non-empty")
    info = git_state_info
    for need in needs_list:
        if not isinstance(need, str) or not ENV_NEED_RE.fullmatch(need):
            raise EnvNeedError(str(need), "ENV_NEED_INVALID", f"invalid env_need identifier {need!r}")
        if need == "clean_tree":
            if info is None:
                if git_state_fn is None:
                    raise EnvNeedError("clean_tree", "ENV_DIRTY_TREE", "git_state unavailable to check clean_tree")
                info = git_state_fn(repo_root, git_exe)
            if info.get("clean_tree") is not True:
                raise EnvNeedError(
                    "clean_tree",
                    "ENV_DIRTY_TREE",
                    f"env_need 'clean_tree' failed (clean_tree={info.get('clean_tree')!r})",
                )
        else:
            raise EnvNeedError(need, "ENV_NEED_UNSUPPORTED", f"unsupported env_need precondition {need!r}")
