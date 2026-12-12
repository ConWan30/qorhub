"""CLI for ``python -m qorhub_runner`` (read-only dry-run Hub runner, executes: false)."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import _contract  # noqa: F401
from qorhub_contract.constants import ContractError
from qorhub_contract.strict_jcs import jcs_bytes, jcs_dumps

from .scanner import scan_log, scan_repo


def _write_bytes_line(data: bytes, *, stream=None) -> None:
    target = stream if stream is not None else sys.stdout.buffer
    target.write(data + b"\n")
    target.flush()


def _format_human(report: dict) -> str:
    lines: List[str] = [
        f"QorHub Dry-Run Runner (executes: {report['executes']})",
        f"Repo: {report['repo_root']}",
        f"Tasks: {jcs_dumps(report['task_counts'])}",
        f"Evidence ledgers: {len(report['evidence_ledgers'])}",
        f"Open PRs ({report['open_prs']['status']}): {len(report['open_prs']['prs'])}",
        "Next hops (read-only, executes: false):",
    ]
    for hop in report["next_hops"]:
        if hop["kind"] == "CLAIM_NEXT_TASK":
            lines.append(f"  - [{hop['role']}] {hop['task_id']} ({hop['path']}) -> {hop['note']}")
        elif hop["kind"] == "REVIEW_OR_AWAIT_CON":
            lines.append(
                f"  - [PR #{hop['pr_number']}] draft={hop['is_draft']} head={str(hop['head_sha'])[:12]} -> {hop['note']}"
            )
        else:
            lines.append(f"  - [{hop['kind']}] {hop['note']}")
    return "\n".join(lines)


def _format_log_human(report: dict) -> str:
    pin = report.get("contract_pin")
    lines: List[str] = [
        f"QorHub Dry-Run Runner (executes: {report['executes']})",
        f"Log: {report['log_path']}",
        f"Schema: {report['schema_version']} (entries={report['entry_count']})",
        f"Log head: {report['log_head']}",
        f"Contract pin: {pin['entry_head']} commit={pin['commit_head']}" if pin else "Contract pin: none",
        f"Tasks ({len(report['tasks'])}):",
    ]
    for task in report["tasks"]:
        lines.append(
            f"  - {task['task_id']} status={task['status']} head={task['latest_head']} entries={task['entry_count']}"
        )
    lines.append(f"Hops ({len(report['hop_heads'])}):")
    for hop in report["hop_heads"]:
        lines.append(
            f"  - seq={hop['seq']} {hop['package']} verdict={hop['verdict']} "
            f"head={hop['entry_head']} input={hop['input_head']} commit={hop['commit_head']}"
        )
    lines.append("Next hops (read-only, executes: false):")
    for rec in report["next_hops"]:
        lines.append(f"  - [{rec['kind']}] {rec['note']}")
    return "\n".join(lines)


def _emit_error(
    *,
    as_json: bool,
    schema: str,
    verdict: str,
    exit_code: int,
    code: str,
    field_path: str,
    seq: Optional[int],
    message: str,
) -> int:
    if as_json:
        err_doc = {
            "schema": schema,
            "verdict": verdict,
            "exit_code": exit_code,
            "executes": False,
            "code": code,
            "field_path": field_path,
            "seq": seq,
            "message": message,
        }
        _write_bytes_line(jcs_bytes(err_doc))
    else:
        sys.stderr.buffer.write(f"{verdict} ({code}): {message}\n".encode("utf-8"))
        sys.stderr.buffer.flush()
    return exit_code


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="qorhub_runner", description="Read-only dry-run Hub runner (executes: false).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_scan = sub.add_parser("scan", help="Scan tasks/, ops/evidence/, open PRs, or a hub log (read-only).")
    target_group = p_scan.add_mutually_exclusive_group()
    target_group.add_argument("--repo", default=None, help="Path to qor-loop clone (default: '.' when --log omitted).")
    target_group.add_argument("--log", default=None, help="Path to QorHub JSONL log file (v0.4/v0.5/v0.6).")
    p_scan.add_argument("--no-gh", action="store_true", help="Skip read-only gh pr list (offline mode).")
    p_scan.add_argument("--json", action="store_true", help="Emit canonical jcs-strict-v1 JSON instead of human summary.")

    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code != 0 else 0

    if args.cmd == "scan":
        err_schema = "qorhub.runner.log_scan.v0" if args.log is not None else "qorhub.runner.scan.v0"
        try:
            if args.log is not None:
                report = scan_log(args.log)
                assert report["executes"] is False
                if args.json:
                    _write_bytes_line(jcs_bytes(report))
                else:
                    _write_bytes_line(_format_log_human(report).encode("utf-8"))
                return 0

            repo_path = args.repo if args.repo is not None else "."
            report = scan_repo(repo_path, use_gh=not args.no_gh)
            assert report["executes"] is False
            if args.json:
                _write_bytes_line(jcs_bytes(report))
            else:
                _write_bytes_line(_format_human(report).encode("utf-8"))
            return 0
        except ContractError as exc:
            return _emit_error(
                as_json=args.json,
                schema=err_schema,
                verdict="REJECT",
                exit_code=20,
                code=exc.code,
                field_path=exc.field_path,
                seq=getattr(exc, "seq", None),
                message=exc.message,
            )
        except OSError as exc:
            return _emit_error(
                as_json=args.json,
                schema=err_schema,
                verdict="ERROR",
                exit_code=2,
                code="IO_ERROR",
                field_path="",
                seq=None,
                message=str(exc),
            )
        except Exception as exc:  # noqa: BLE001 - fail closed
            return _emit_error(
                as_json=args.json,
                schema=err_schema,
                verdict="ERROR",
                exit_code=2,
                code="RUNNER_INTERNAL_ERROR",
                field_path="",
                seq=None,
                message=f"{type(exc).__name__}: {exc}",
            )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
