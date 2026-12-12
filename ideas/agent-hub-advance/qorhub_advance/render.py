"""Render REVIEW, RECHECK and FIX task text from ``templates/``. Deterministic bytes.

Rendering is allowed only when ``next_hop(snapshot)`` names the matching render hop
(QorVolution-owned, non-gated). Output always says ``Status: OPEN``; templates carry no
other status word, no merge step and nothing that reads as Con's consent. A rendered
AG-SCOUT task never carries the author's reel observations (no manifest content is used).
"""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path

from . import _deps  # noqa: F401
from qorhub_reel.ledger import LedgerError, parse_ledger

from . import policy
from .gates import con_words
from .machine import next_hop

TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "templates"
KINDS = ("REVIEW", "RECHECK", "FIX")
_TASK_ID_RE = re.compile(r"\AT-[0-9]{4}\Z")
_PLACEHOLDER_RE = re.compile(r"\{\{([a-z_0-9]+)\}\}")


class RenderError(ValueError):
    pass


def _opened(now_ms: int) -> str:
    return datetime.fromtimestamp(now_ms // 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _con_words_line(snapshot) -> str:
    a = snapshot.ledger_anchor
    try:
        lines = parse_ledger(
            snapshot.ledger_bytes,
            expected_len=a["expected_len"],
            expected_tip=a["expected_tip"],
            trusted_key_ids=snapshot.trusted_key_ids,
        )
    except LedgerError:
        return "none"
    words = [ln for ln in con_words(lines) if ln["head_sha"] == snapshot.head]
    if not words:
        return "none"
    cw = words[-1]["con_word"]
    quote = cw["quote"].replace("\n", " ")
    return (f"\"{quote}\" ({cw['ts']}, message `{cw['message_id']}`, action `{cw['action']}`; "
            f"relayed by QorVolution, it does not widen this task)")


def _ids(v) -> str:
    v = list(v or ())
    return ", ".join(f"`{x}`" for x in v) if v else "none"


def render_task(snapshot, kind: str, task_id: str) -> tuple[str, bytes]:
    """Return (stable file name, task bytes). Raises RenderError unless the hop matches."""
    if kind not in KINDS:
        raise RenderError(f"kind must be one of {KINDS}")
    if not isinstance(task_id, str) or not _TASK_ID_RE.fullmatch(task_id):
        raise RenderError("task_id must look like T-0000")
    hop = next_hop(snapshot)
    want = "RENDER_FIX_TASK" if kind == "FIX" else "RENDER_REVIEW_TASK"
    if hop.get("kind") != "HOP" or hop.get("effect") != want or hop["detail"].get("template") != kind:
        raise RenderError(f"next hop is not a {kind} render: {hop.get('kind')} {hop.get('effect') or hop.get('reason')}")
    pr = snapshot.pr
    head = pr["head_sha"]
    p = snapshot.pipeline
    repo = p.get("repo") or "ConWan30/qor-loop"
    fix = snapshot.fix or {}
    values = {
        "task_id": task_id, "pr_number": str(pr["number"]), "head_sha": head, "head_short": head[:7],
        "base_sha": pr["base_sha"] or "UNKNOWN", "branch": p.get("branch") or "UNKNOWN",
        "pr_link": f"https://github.com/{repo}/pull/{pr['number']}",
        "script_sha256": p.get("script_sha256") or "UNKNOWN (not pinned)",
        "build_task": p["build_task"], "opened": _opened(snapshot.now_ms),
        "idempotency_key": hop["idempotency_key"], "con_words": _con_words_line(snapshot),
        "round_n": str(snapshot.round_n), "round_n_after": str(hop["round_n_after"]),
        "fix_rounds_max": str(policy.FIX_ROUNDS_MAX),
        "failed_items": _ids(hop["detail"].get("failed_items")),
        "blocking_note_ids": _ids(hop["detail"].get("blocking_note_ids") if kind == "FIX"
                                  else fix.get("prev_blocking_note_ids")),
        "reviewed_head": p.get("reviewed_head") or "UNKNOWN",
    }
    tmpl = (TEMPLATE_DIR / f"{kind}.md.tmpl").read_text(encoding="utf-8")

    def sub(m):
        if m.group(1) not in values:
            raise RenderError(f"template placeholder {m.group(1)} has no value")
        return values[m.group(1)]
    text = _PLACEHOLDER_RE.sub(sub, tmpl)
    name = f"{task_id}-{kind.lower()}-pr{pr['number']}-{head[:7]}.md"
    return name, text.encode("utf-8")


def write_task(dest_dir, name: str, data: bytes, *, tasks_dir=None, idempotency_key=None,
               probe_only=False) -> str:
    """Write once. Returns WRITTEN or ALREADY_PRESENT (no write). Refuses symlinks.

    ``probe_only`` checks presence and never writes (returns ABSENT or ALREADY_PRESENT).
    ``tasks_dir`` (optional, read-only) is also searched: a file with the same name, or any
    task file that already carries this idempotency key, counts as present.
    """
    for d in [x for x in (tasks_dir, dest_dir) if x is not None]:
        d = Path(d)
        if (d / name).exists() or os.path.lexists(d / name):
            return "ALREADY_PRESENT"
        if idempotency_key and d.is_dir():
            for f in sorted(d.glob("T-*.md")):
                if idempotency_key in f.read_text(encoding="utf-8", errors="replace"):
                    return "ALREADY_PRESENT"
    if probe_only:
        return "ABSENT"
    target = Path(dest_dir) / name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags, 0o644)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    return "WRITTEN"
