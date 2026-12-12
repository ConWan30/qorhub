"""``python -m qorhub_advance``: offline CLI that prints and exits.

Subcommands: ``next``, ``table``, ``render``, ``check-table``. No ``gh``, no ``git``, no
network, no background process. Exit codes: ``0`` ok (``ACCEPT``), ``2`` bad input / refused head,
``10`` for ``HARD_STOP`` / ``ESCALATE`` (``REFUSE``, and failed ``check-table``),
``11`` for ``WAIT`` (``HOLD``, never a pass).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import _deps  # noqa: F401
from qorhub_reel.canon import jcs_bytes
from qorhub_reel.fsguard import validate_empty_out_dir

from .hub_log import HubLogError
from .machine import KIND_TO_EXIT_CODE, PRECONDITIONS, next_hop, result_bytes
from .render import KINDS, RenderError, render_task, write_task
from .snapshot import SnapshotError, bind_snapshot_to_repo_and_log, snapshot_from_dict
from .table import check_table, table_as_json

EXIT_OK, EXIT_BAD_INPUT, EXIT_STOP, EXIT_WAIT = 0, 2, 10, 11


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        sys.stderr.write(f"error: {message}\n")
        raise SystemExit(EXIT_BAD_INPUT)


def _err(msg) -> int:
    sys.stderr.write(f"error: {msg}\n")
    return EXIT_BAD_INPUT


def _load_snapshot(path):
    p = Path(path)
    if not p.is_file():
        raise SnapshotError(f"snapshot not found: {path}")
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise SnapshotError(f"snapshot is not JSON: {exc}") from None
    return snapshot_from_dict(d)


def _load_trusted_keys_arg(a) -> list[str] | None:
    keys: list[str] = []
    has_flag = False
    if getattr(a, "trusted_keys", None):
        has_flag = True
        p = Path(a.trusted_keys)
        if not p.is_file():
            raise SnapshotError(f"trusted-keys file not found: {a.trusted_keys}")
        text = p.read_text(encoding="utf-8")
        try:
            obj = json.loads(text)
        except ValueError:
            keys.extend(ln.strip() for ln in text.splitlines() if ln.strip())
        else:
            if isinstance(obj, list):
                keys.extend(obj)
            elif isinstance(obj, dict) and isinstance(obj.get("trusted_key_ids"), list):
                keys.extend(obj["trusted_key_ids"])
            else:
                raise SnapshotError("trusted-keys JSON must be a list or {\"trusted_key_ids\": [...]}")
    if getattr(a, "trusted_key", None):
        has_flag = True
        keys.extend(a.trusted_key)
    return keys if has_flag else None


def _load_bound_snapshot(a):
    snap = _load_snapshot(a.snapshot)
    cli_keys = _load_trusted_keys_arg(a)
    return bind_snapshot_to_repo_and_log(
        snap,
        repo_root=getattr(a, "repo", None),
        ref_name=getattr(a, "ref", None),
        log_path=getattr(a, "log", None),
        trusted_key_ids=cli_keys,
    )


def _print(obj):
    sys.stdout.write(jcs_bytes(obj).decode("utf-8") + "\n")


def cmd_next(a) -> int:
    snap, meta = _load_bound_snapshot(a)
    r = next_hop(snap)
    if meta:
        detail = dict(r.get("detail") or {})
        detail.update(meta)
        r = dict(r)
        r["detail"] = detail
    sys.stdout.write(result_bytes(r).decode("utf-8"))
    return KIND_TO_EXIT_CODE.get(r["kind"], EXIT_BAD_INPUT)


def cmd_table(a) -> int:
    _print(table_as_json())
    return EXIT_OK


def cmd_check_table(a) -> int:
    problems = check_table(preconditions=PRECONDITIONS)
    _print({"ok": not problems, "problems": problems})
    return EXIT_OK if not problems else EXIT_STOP


def cmd_render(a) -> int:
    try:
        out = validate_empty_out_dir(a.out, create=False)
    except ValueError as exc:
        return _err(str(exc))
    snap, _ = _load_bound_snapshot(a)
    try:
        name, data = render_task(snap, a.kind, a.task_id)
    except RenderError as exc:
        return _err(str(exc))
    key = next_hop(snap)["idempotency_key"]
    if a.tasks_dir:  # read-only presence check before --out is created
        if write_task(a.tasks_dir, name, b"", idempotency_key=key, probe_only=True) == "ALREADY_PRESENT":
            _print({"result": "ALREADY_PRESENT", "file": name, "idempotency_key": key})
            return EXIT_OK
    validate_empty_out_dir(out, create=True)
    res = write_task(out, name, data, idempotency_key=key)
    _print({"result": res, "file": name, "idempotency_key": key})
    return EXIT_OK


def _add_binding_args(s):
    s.add_argument("--log", help="optional path to hub log (qorhub.log.v0.4/v0.5/v0.6) to bind log_head and commit_head")
    s.add_argument("--repo", help="optional path to git repository root to verify real commits and HEAD")
    s.add_argument("--ref", help="optional git ref (e.g. refs/heads/main) to compare pr.head_sha against under --repo")
    s.add_argument("--trusted-key", action="append", default=None, help="trusted ed25519:<64-hex> key id (repeatable)")
    s.add_argument("--trusted-keys", help="path to JSON list/object or newline-delimited trusted key ids")


def build_parser():
    p = _Parser(prog="qorhub_advance", description="Auto-advance state machine (offline; prints and exits).")
    sub = p.add_subparsers(dest="cmd", required=True, parser_class=_Parser)
    s = sub.add_parser("next", help="print the next hop / WAIT / HARD_STOP / ESCALATE for a snapshot")
    s.add_argument("--snapshot", required=True)
    _add_binding_args(s)
    s.set_defaults(fn=cmd_next)
    s = sub.add_parser("table", help="print the transition table")
    s.set_defaults(fn=cmd_table)
    s = sub.add_parser("check-table", help="run the structural table checks")
    s.set_defaults(fn=cmd_check_table)
    s = sub.add_parser("render", help="render a REVIEW / RECHECK / FIX task into an empty --out dir")
    s.add_argument("--snapshot", required=True)
    s.add_argument("--kind", required=True, choices=KINDS)
    s.add_argument("--task-id", required=True)
    s.add_argument("--tasks-dir", help="read-only: if the task is already there, print ALREADY_PRESENT and write nothing")
    s.add_argument("--out", required=True)
    _add_binding_args(s)
    s.set_defaults(fn=cmd_render)
    return p


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return a.fn(a)
    except SystemExit:
        raise
    except (SnapshotError, HubLogError, RenderError, ValueError, OSError) as exc:
        return _err(f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    raise SystemExit(main())
