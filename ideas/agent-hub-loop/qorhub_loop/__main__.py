"""Command-line entry point for the QorHub one-task shadow loop."""

from __future__ import annotations

import argparse
import sys

from .loop import SCENARIOS, run_log, run_scenario, validate_empty_out_dir


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qorhub_loop",
        description="Standalone print-only one-task shadow loop (EXAMPLE-ONLY test keys).",
    )
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--scenario",
        choices=SCENARIOS,
        help="Synthetic single-task scenario to execute.",
    )
    mode_group.add_argument(
        "--log",
        help="Path to an existing hub JSONL log to replay-check and emit a qorhub.hop.v0 record.",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Path to an empty (or non-existent) output directory (required with --scenario; optional with --log).",
    )
    parser.add_argument(
        "--trust-root-pin",
        default=None,
        help="Optional 64-hex SHA-256 trust-root pin for --log (auto-extracted from seq 0 if omitted).",
    )
    parser.add_argument(
        "--commit-head",
        default=None,
        help="Optional 40-hex Git commit SHA-1 for --log hop metadata.",
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Optional path to Git repository root for v0.6 contract and tree verification.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code != 0 else 0

    if args.scenario is not None:
        if args.out is None:
            sys.stderr.write("usage error: --out is required with --scenario\n")
            return 2
        if args.trust_root_pin is not None or args.commit_head is not None or args.repo_root is not None:
            sys.stderr.write("usage error: --trust-root-pin, --commit-head, and --repo-root require --log\n")
            return 2
        try:
            out_dir = validate_empty_out_dir(args.out, create=False)
        except ValueError as exc:
            sys.stderr.write(f"usage error: {exc}\n")
            return 2

        run_scenario(args.scenario, out_dir, emit_stdout=True)
        return 0

    if args.out is not None:
        try:
            validate_empty_out_dir(args.out, create=False)
        except ValueError as exc:
            sys.stderr.write(f"usage error: {exc}\n")
            return 2

    try:
        summary = run_log(
            args.log,
            args.out,
            trust_root_pin=args.trust_root_pin,
            commit_head=args.commit_head,
            repo_root=args.repo_root,
            emit_stdout=True,
        )
    except ValueError as exc:
        sys.stderr.write(f"usage error: {exc}\n")
        return 2

    return int(summary["checker_exit"])


if __name__ == "__main__":
    sys.exit(main())

