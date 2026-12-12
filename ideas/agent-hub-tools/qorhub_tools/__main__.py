"""CLI entry point for qorhub_tools (pure stdlib, JCS strict bytes, shared verdict map)."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from .fingerprint import (
    DEFAULT_EXCLUDES,
    fingerprint_log_json,
    fingerprint_tree_json,
)
from .jcs import (
    EXIT_ACCEPT,
    EXIT_ERROR,
    EXIT_REFUSE,
    ToolsError,
    jcs_dumps,
    run_conformance_vectors,
    verdict_for_exit_code,
)
from .stub_lint import lint_stubs


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qorhub_tools",
        description="Offline QorHub verification utilities (pure Python stdlib).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    fp_parser = subparsers.add_parser(
        "fingerprint",
        help="Compute a deterministic JCS SHA-256 fingerprint for a directory tree or hub log.",
    )
    fp_parser.add_argument(
        "root",
        nargs="?",
        default=None,
        help="Directory to fingerprint (omit when using --log).",
    )
    fp_parser.add_argument(
        "--log",
        default=None,
        help="Hub JSONL log file to fingerprint (raw bytes, log head, hop output digests).",
    )
    fp_parser.add_argument(
        "--exclude",
        action="append",
        default=None,
        help="Glob or path component to exclude (repeatable; replaces defaults when provided).",
    )
    fp_parser.add_argument(
        "--pretty",
        action="store_true",
        help="Pretty-print JSON output.",
    )

    log_fp_parser = subparsers.add_parser(
        "log-fingerprint",
        help="Compute a deterministic JCS SHA-256 fingerprint for a hub log.",
    )
    log_fp_parser.add_argument("log_path", help="Hub JSONL log file to fingerprint.")
    log_fp_parser.add_argument(
        "--pretty",
        action="store_true",
        help="Pretty-print JSON output.",
    )

    lint_parser = subparsers.add_parser(
        "stub-lint",
        help="Detect stub functions and methods in Python files.",
    )
    lint_parser.add_argument(
        "paths",
        nargs="+",
        help="Python files or directories to scan.",
    )
    lint_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit findings as canonical JCS JSON.",
    )

    vec_parser = subparsers.add_parser(
        "run-vectors",
        help="Run D3 conformance vectors and verify against the pinned SHA-256 digest.",
    )
    vec_parser.add_argument("--vectors", required=True, help="Path to conformance.v0.json.")
    vec_parser.add_argument("--pin", required=True, help="Path to conformance.v0.sha256.")
    vec_parser.add_argument(
        "--digest-only",
        action="store_true",
        help="Print only the 64-hex vectors_digest.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return EXIT_ACCEPT if exc.code == 0 else EXIT_ERROR

    try:
        if args.command == "fingerprint":
            if args.log is not None and args.root is not None:
                sys.stderr.write("error: pass either <root> or --log <path>, not both\n")
                return EXIT_ERROR
            if args.log is None and args.root is None:
                sys.stderr.write("error: one of <root> or --log <path> is required\n")
                return EXIT_ERROR
            indent = 2 if args.pretty else None
            if args.log is not None:
                print(fingerprint_log_json(args.log, indent=indent))
                return EXIT_ACCEPT
            excludes = DEFAULT_EXCLUDES if args.exclude is None else args.exclude
            print(fingerprint_tree_json(args.root, exclude=excludes, indent=indent))
            return EXIT_ACCEPT

        if args.command == "log-fingerprint":
            indent = 2 if args.pretty else None
            print(fingerprint_log_json(args.log_path, indent=indent))
            return EXIT_ACCEPT

        if args.command == "stub-lint":
            findings = lint_stubs(args.paths)
            if args.as_json:
                print(jcs_dumps([item.to_dict() for item in findings]))
            else:
                for item in findings:
                    print(f"{item.path}:{item.lineno}: {item.qualname} ({item.reason})")
            return EXIT_REFUSE if findings else EXIT_ACCEPT

        if args.command == "run-vectors":
            summary = run_conformance_vectors(args.vectors, args.pin)
            if args.digest_only:
                print(summary["vectors_digest"])
            else:
                print(
                    jcs_dumps(
                        {
                            "vectors_digest": summary["vectors_digest"],
                            "passed": summary["passed"],
                            "total": summary["total"],
                            "pin_match": summary["pin_match"],
                        }
                    )
                )
            return EXIT_ACCEPT

    except ToolsError as exc:
        err_payload = {
            "ok": False,
            "verdict": verdict_for_exit_code(EXIT_REFUSE),
            "code": exc.code,
            "field_path": exc.field_path,
            "message": exc.message,
        }
        sys.stderr.write(jcs_dumps(err_payload) + "\n")
        return EXIT_REFUSE
    except OSError as exc:
        sys.stderr.write(f"io error: {exc}\n")
        return EXIT_ERROR

    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
