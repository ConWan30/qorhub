"""Immutable snapshot of everything the machine may read.

Built only from: task ``Status:`` / ``For:`` / pinned-script lines, a map of git refs,
the PR's draft flag and head, the evidence ledger bytes (with a committed anchor), and
caller-supplied facts (review verdict facts, fix facts, reel manifests). The clock is
``now_ms`` passed in by the caller. Nothing here runs ``gh``, ``git`` or the network.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType

from . import _deps  # noqa: F401
from qorhub_contract import is_pass_verdict
from qorhub_contract.constants import KEY_ID_RE, LOG_HEAD_RE

from .git_read import commit_exists_in_repo, is_placeholder_sha, read_git_head, read_git_ref
from .hub_log import read_hub_log

STATUSES = ("OPEN", "WAITING", "CLAIMED", "DONE", "BLOCKED")
UNPARSEABLE = "UNPARSEABLE"
STATES = (
    "BUILD_OPEN", "BUILD_CLAIMED", "DRAFT_UP", "SANITY_OK", "SANITY_FAIL", "REVIEW_OPEN",
    "REVIEW_CLAIMED", "REVIEW_DONE", "FIX_OPEN", "MERGE_ELIGIBLE", "AWAITING_CON", "MERGED",
    "CLOSED", "ESCALATED",
)
VERDICTS = ("PASS", "PASS_WITH_NOTES", "FAIL", "BLOCK")
SNAPSHOT_SCHEMA = "qorhub.advance.snapshot.v0"

# Exact line: "Status: WORD" optionally followed by one space and a parenthetical note.
_STATUS_RE = re.compile(r"\AStatus: (OPEN|WAITING|CLAIMED|DONE|BLOCKED)(?: \([^()\r\n]*\))?\Z")
_FOR_RE = re.compile(r"\AFor: ([A-Za-z][A-Za-z0-9_-]*)\b")
# Pin convention (defined by this package): a line "Reel script_sha256: `<64 hex>`".
_PIN_RE = re.compile(r"\AReel script_sha256: `?([0-9a-f]{64})`?\Z")
_HEX40 = re.compile(r"\A[0-9a-f]{40}\Z")
_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")
_TASK_ID_RE = re.compile(r"\A(T-[0-9]{4})")


class SnapshotError(ValueError):
    """Bad snapshot input (CLI exit 2)."""


def _freeze(v):
    if isinstance(v, dict):
        return MappingProxyType({k: _freeze(x) for k, x in v.items()})
    if isinstance(v, list):
        return tuple(_freeze(x) for x in v)
    return v


def thaw(v):
    if isinstance(v, (dict, MappingProxyType)):
        return {k: thaw(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [thaw(x) for x in v]
    return v


def parse_task_text(text: str) -> dict:
    """Strict reader of one task file: Status, For, pinned script. Body text is ignored."""
    lines = text.replace("\r\n", "\n").split("\n")
    status_lines = [ln for ln in lines if ln.startswith("Status:")]
    status = UNPARSEABLE
    if len(status_lines) == 1:
        m = _STATUS_RE.fullmatch(status_lines[0])
        if m:
            status = m.group(1)
    fors = [ln for ln in lines if ln.startswith("For:")]
    who = None
    if len(fors) == 1:
        m = _FOR_RE.match(fors[0])
        who = m.group(1) if m else None
    pins = [m.group(1) for m in (_PIN_RE.fullmatch(ln) for ln in lines) if m]
    return {"status": status, "for": who, "script_sha256": pins[0] if len(pins) == 1 else None}


def pr_from_gh_json(text: str) -> dict:
    """Turn ``gh pr view --json number,isDraft,headRefOid,baseRefOid,state`` output into the ``pr`` part.

    The caller runs ``gh`` (or not) and passes the string in. This function never calls it.
    """
    try:
        d = json.loads(text)
    except (TypeError, ValueError) as exc:
        raise SnapshotError(f"pr json unparseable: {type(exc).__name__}") from None
    if not isinstance(d, dict):
        raise SnapshotError("pr json must be an object")
    for k in ("number", "isDraft", "headRefOid", "baseRefOid", "state"):
        if k not in d:
            raise SnapshotError(f"pr json missing {k}")
    if not isinstance(d["number"], int) or isinstance(d["number"], bool) or d["number"] < 1:
        raise SnapshotError("pr number must be a positive integer")
    if not isinstance(d["isDraft"], bool):
        raise SnapshotError("isDraft must be a boolean")
    for k in ("headRefOid", "baseRefOid"):
        if not isinstance(d[k], str) or not _HEX40.fullmatch(d[k]):
            raise SnapshotError(f"{k} must be 40 lowercase hex")
    if d["state"] not in ("OPEN", "CLOSED", "MERGED"):
        raise SnapshotError("state must be OPEN, CLOSED or MERGED")
    return {"number": d["number"], "is_draft": d["isDraft"], "head_sha": d["headRefOid"],
            "base_sha": d["baseRefOid"], "merged": d["state"] == "MERGED"}


@dataclass(frozen=True)
class Snapshot:
    pipeline: MappingProxyType
    tasks: MappingProxyType
    pr: MappingProxyType | None
    refs: MappingProxyType
    ledger_bytes: bytes
    ledger_anchor: MappingProxyType
    evidence: MappingProxyType
    review: MappingProxyType
    fix: MappingProxyType | None
    consumed_con_word_ids: tuple
    now_ms: int
    round_n: int
    hops_taken: int
    extra: MappingProxyType = field(default_factory=lambda: MappingProxyType({}))
    trusted_key_ids: tuple[str, ...] | None = None
    log_head: str | None = None

    @property
    def state(self) -> str:
        return self.pipeline["state"]

    @property
    def head(self):
        return self.pr["head_sha"] if self.pr else None


def _int(v, name, minimum=0):
    if not isinstance(v, int) or isinstance(v, bool) or v < minimum:
        raise SnapshotError(f"{name} must be an integer >= {minimum}")
    return v


def _hex_or_none(v, rx, name):
    if v is not None and (not isinstance(v, str) or not rx.fullmatch(v)):
        raise SnapshotError(f"{name} must be lowercase hex or null")
    return v


def snapshot_from_dict(d: dict) -> Snapshot:
    """Validate a snapshot JSON object (the CLI's input) and freeze it."""
    if not isinstance(d, dict) or d.get("schema") != SNAPSHOT_SCHEMA:
        raise SnapshotError(f"schema must be {SNAPSHOT_SCHEMA}")
    allowed = {"schema", "pipeline", "tasks", "pr", "refs", "ledger", "evidence", "review", "fix",
               "consumed_con_word_ids", "now_ms", "round_n", "hops_taken", "trusted_key_ids", "log_head"}
    unknown = set(d) - allowed
    if unknown:
        raise SnapshotError(f"unknown snapshot field(s): {sorted(unknown)}")
    p = d.get("pipeline")
    if not isinstance(p, dict):
        raise SnapshotError("pipeline must be an object")
    for k in ("pipeline_id", "state", "entered_at_ms", "build_task"):
        if k not in p:
            raise SnapshotError(f"pipeline.{k} is required")
    if p["state"] not in STATES:
        raise SnapshotError(f"unknown state {p['state']!r}")
    _int(p["entered_at_ms"], "pipeline.entered_at_ms")
    if not isinstance(p["pipeline_id"], str) or not p["pipeline_id"] or "|" in p["pipeline_id"]:
        raise SnapshotError("pipeline_id must be a non-empty string without '|'")
    _hex_or_none(p.get("script_sha256"), _HEX64, "pipeline.script_sha256")
    tasks = d.get("tasks", {})
    if not isinstance(tasks, dict):
        raise SnapshotError("tasks must be an object")
    for tid, t in tasks.items():
        if not isinstance(t, dict) or "status" not in t:
            raise SnapshotError(f"tasks.{tid} needs a status")
    pr = d.get("pr")
    if pr is not None:
        for k in ("number", "is_draft", "head_sha", "base_sha", "merged"):
            if k not in pr:
                raise SnapshotError(f"pr.{k} is required")
        _hex_or_none(pr["head_sha"], _HEX40, "pr.head_sha")
        _hex_or_none(pr["base_sha"], _HEX40, "pr.base_sha")
        if not isinstance(pr["is_draft"], bool) or not isinstance(pr["merged"], bool):
            raise SnapshotError("pr.is_draft and pr.merged must be booleans")
    led = d.get("ledger", {}) or {}
    text = led.get("text", "")
    if not isinstance(text, str):
        raise SnapshotError("ledger.text must be a string")
    anchor = {"expected_len": led.get("expected_len"), "expected_tip": led.get("expected_tip")}
    if anchor["expected_len"] is not None:
        _int(anchor["expected_len"], "ledger.expected_len")
    _hex_or_none(anchor["expected_tip"], _HEX64, "ledger.expected_tip")
    review = d.get("review") or {}
    if review.get("verdict") is not None and review["verdict"] not in VERDICTS:
        raise SnapshotError("review.verdict must be PASS, PASS_WITH_NOTES, FAIL, BLOCK or null")
    _hex_or_none(review.get("verdict_head"), _HEX40, "review.verdict_head")
    raw_tki = d.get("trusted_key_ids")
    trusted_key_ids: tuple[str, ...] | None = None
    if raw_tki is not None:
        if not isinstance(raw_tki, list):
            raise SnapshotError("trusted_key_ids must be a list of ed25519:<64-hex> strings or null")
        cleaned_keys: list[str] = []
        for idx, kid in enumerate(raw_tki):
            if not isinstance(kid, str) or not KEY_ID_RE.fullmatch(kid):
                raise SnapshotError(f"trusted_key_ids[{idx}] must match ed25519:<64-hex>")
            cleaned_keys.append(kid)
        trusted_key_ids = tuple(cleaned_keys)
    raw_lh = d.get("log_head")
    log_head: str | None = None
    if raw_lh is not None:
        if not isinstance(raw_lh, str) or not LOG_HEAD_RE.fullmatch(raw_lh):
            raise SnapshotError("log_head must match '<seq>:<64-hex>' or null")
        log_head = raw_lh
    ev = d.get("evidence") or {}
    for k in ("author_manifest", "reproducer_manifest"):
        if ev.get(k) is not None and not isinstance(ev[k], str):
            raise SnapshotError(f"evidence.{k} must be a string or null")
    return Snapshot(
        pipeline=_freeze(p), tasks=_freeze(tasks), pr=_freeze(pr) if pr is not None else None,
        refs=_freeze(d.get("refs", {}) or {}), ledger_bytes=text.encode("utf-8"),
        ledger_anchor=_freeze(anchor), evidence=_freeze(ev), review=_freeze(review),
        fix=_freeze(d["fix"]) if d.get("fix") is not None else None,
        consumed_con_word_ids=tuple(d.get("consumed_con_word_ids", []) or []),
        now_ms=_int(d.get("now_ms"), "now_ms"), round_n=_int(d.get("round_n", 0), "round_n"),
        hops_taken=_int(d.get("hops_taken", 0), "hops_taken"),
        trusted_key_ids=trusted_key_ids,
        log_head=log_head,
    )


def tasks_from_dir(repo_root) -> dict:
    """Read ``tasks/T-*.md`` (task id from the file name). Unparseable Status lines are kept as UNPARSEABLE."""
    out = {}
    for path in sorted(Path(repo_root, "tasks").glob("T-*.md")):
        m = _TASK_ID_RE.match(path.name)
        if not m:
            continue
        info = parse_task_text(path.read_text(encoding="utf-8", errors="replace"))
        if m.group(1) in out:
            info = {"status": UNPARSEABLE, "for": None, "script_sha256": None}  # two files, one id
        out[m.group(1)] = info
    return out


def snapshot_from_files(repo_root, pr_state_json, *, pipeline: dict, now_ms: int, round_n: int = 0,
                        hops_taken: int = 0, refs=None, ledger_path=None, expected_len=None,
                        expected_tip=None, evidence=None, review=None, fix=None,
                        consumed_con_word_ids=(), trusted_key_ids=None, log_head=None) -> Snapshot:
    """Build a Snapshot from files the caller already has on disk plus a ``gh pr view --json`` string.

    Reads only ``tasks/*.md`` (Status / For / pin lines) and, if given, the ledger file.
    ``pr_state_json`` may be None before a PR exists.
    """
    tasks = tasks_from_dir(repo_root)
    pr = pr_from_gh_json(pr_state_json) if pr_state_json is not None else None
    text = ""
    if ledger_path is not None and Path(ledger_path).is_file():
        text = Path(ledger_path).read_bytes().decode("utf-8")
    p = dict(pipeline)
    bt = tasks.get(p.get("build_task"))
    if "script_sha256" not in p:
        p["script_sha256"] = bt["script_sha256"] if bt else None
    payload = {
        "schema": SNAPSHOT_SCHEMA, "pipeline": p, "tasks": tasks, "pr": pr, "refs": dict(refs or {}),
        "ledger": {"text": text, "expected_len": expected_len, "expected_tip": expected_tip},
        "evidence": dict(evidence or {}), "review": dict(review or {}), "fix": fix,
        "consumed_con_word_ids": list(consumed_con_word_ids), "now_ms": now_ms, "round_n": round_n,
        "hops_taken": hops_taken,
    }
    if trusted_key_ids is not None:
        payload["trusted_key_ids"] = list(trusted_key_ids)
    if log_head is not None:
        payload["log_head"] = log_head
    return snapshot_from_dict(payload)


def bind_snapshot_to_repo_and_log(
    snap: Snapshot,
    *,
    repo_root: str | Path | None = None,
    ref_name: str | None = None,
    log_path: str | Path | None = None,
    trusted_key_ids: tuple[str, ...] | list[str] | None = None,
) -> tuple[Snapshot, dict]:
    """Bind ``snap`` to a real Git repo (``--repo``), hub log (``--log``), and/or ``trusted_key_ids``.

    Enforces fail-closed binding checks:
    - ``--ref`` requires ``--repo``.
    - ``--log`` requires ``--repo`` and a non-null ``snapshot.log_head``.
    - A non-null ``snapshot.log_head`` requires ``--log``.
    - Under ``--repo``, refuses placeholder SHAs, missing commits, and ``pr.head_sha != tip``.
    - Under ``--log``, refuses mismatched ``log_head``, mismatched ``commit_head``, and
      any bound log whose last hop verdict is not ``ACCEPT``.
    """
    meta: dict = {}
    if trusted_key_ids is not None:
        cleaned: list[str] = []
        for idx, kid in enumerate(trusted_key_ids):
            if not isinstance(kid, str) or not KEY_ID_RE.fullmatch(kid):
                raise SnapshotError(f"trusted_key_ids[{idx}] must match ed25519:<64-hex>")
            cleaned.append(kid)
        snap = replace(snap, trusted_key_ids=tuple(cleaned))

    if ref_name is not None and repo_root is None:
        raise SnapshotError("--ref requires --repo")
    if snap.log_head is not None and log_path is None:
        raise SnapshotError("snapshot.log_head is set but --log was omitted")
    if log_path is not None and repo_root is None:
        raise SnapshotError("--log requires --repo")
    if log_path is not None and snap.log_head is None:
        raise SnapshotError("--log requires snapshot.log_head")

    if repo_root is not None:
        git_head = read_git_ref(repo_root, ref_name) if ref_name is not None else read_git_head(repo_root)
        meta["git_head"] = git_head
        if ref_name is not None:
            meta["git_ref"] = ref_name
        if snap.pr is not None:
            head_sha = snap.pr["head_sha"]
            if not head_sha or is_placeholder_sha(head_sha) or not commit_exists_in_repo(repo_root, head_sha):
                raise SnapshotError(f"pr.head_sha {head_sha!r} is missing, placeholder, or not in repo {repo_root}")
            if head_sha != git_head:
                raise SnapshotError(f"pr.head_sha {head_sha} != repo tip {git_head}")
            base_sha = snap.pr["base_sha"]
            if base_sha is not None and (is_placeholder_sha(base_sha) or not commit_exists_in_repo(repo_root, base_sha)):
                raise SnapshotError(f"pr.base_sha {base_sha!r} is placeholder or not in repo {repo_root}")
        verdict_head = snap.review.get("verdict_head")
        if verdict_head is not None and (is_placeholder_sha(verdict_head) or not commit_exists_in_repo(repo_root, verdict_head)):
            raise SnapshotError(f"review.verdict_head {verdict_head!r} is placeholder or not in repo {repo_root}")

    if log_path is not None:
        log_info = read_hub_log(log_path, repo_root=repo_root)
        meta["log_head"] = log_info["log_head"]
        if log_info["commit_head"] is not None:
            meta["commit_head"] = log_info["commit_head"]
        if snap.log_head != log_info["log_head"]:
            raise SnapshotError(f"snapshot log_head {snap.log_head} != hub log head {log_info['log_head']}")
        if log_info["commit_head"] is not None and snap.pr is not None and snap.pr["head_sha"] is not None:
            if log_info["commit_head"] != snap.pr["head_sha"]:
                raise SnapshotError(
                    f"hub log commit_head {log_info['commit_head']} != snapshot pr.head_sha {snap.pr['head_sha']}"
                )
        last_hop = log_info.get("last_hop")
        if last_hop is not None and not is_pass_verdict(last_hop.get("verdict")):
            raise SnapshotError(
                f"bound hub log last hop verdict is {last_hop.get('verdict')!r}, expected ACCEPT"
            )
        snap = replace(snap, log_head=log_info["log_head"])

    return snap, meta
