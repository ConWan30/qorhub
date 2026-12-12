"""Command-line entry point for qorhub-replay (§2, §3.2, §3.3, Q6)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .checker import (
    check_log_bytes,
    format_report_jcs,
    parse_high_water,
    parse_trust_root_pin,
)
from .registry import CHECKER_NAME, CHECKER_VERSION, MODES, RULE_SET_VERSION


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=CHECKER_NAME,
        description="Standalone offline replay checker for QorHub v0.4+ logs.",
    )
    p.add_argument(
        "--log",
        required=True,
        help="Path to UTF-8 JSONL log file (or '-' for stdin bytes).",
    )
    p.add_argument(
        "--trust-root-pin",
        required=True,
        help="Pinned 64-hex lowercase sha256 of seq 0 trust_root JCS bytes (obtained out of band).",
    )
    p.add_argument(
        "--high-water-head",
        default=None,
        help="Optional high-water head formatted as '<seq>:<64_hex_sha256>'.",
    )
    p.add_argument(
        "--mode",
        choices=MODES,
        default="v0.4-compat",
        help="Input canonicalization mode: v0.4-compat (default) or v0.5-canonical.",
    )
    p.add_argument(
        "--optional-checks",
        choices=("default", "none"),
        default="default",
        help="Set 'none' only when git/fingerprinter checks are declared inapplicable (tests/fixtures).",
    )
    p.add_argument(
        "--allow-legacy-schema",
        action="store_true",
        help="Accepted per Q6 compatibility contract; v0.1-v0.3 logs still REJECT SCHEMA_BELOW_FLOOR per Q2.",
    )
    p.add_argument(
        "--report-out",
        default="-",
        help="Write RFC 8785 JCS JSON report to path (or '-' for stdout, default).",
    )
    p.add_argument(
        "--repo-root",
        default=None,
        help="Optional Git repository root for v0.6 offline tree_sha verification.",
    )
    p.add_argument(
        "--package-map",
        action="append",
        default=None,
        help="Optional <package>=<path> mapping for v0.6 contract/tree_sha resolution (repeatable).",
    )
    p.add_argument(
        "--check-tree-sha",
        action="store_true",
        help="Require offline tree_sha verification on v0.6 logs (fail closed if unavailable).",
    )
    p.add_argument(
        "--vectors-pin",
        default=None,
        help="Optional path to 64-hex conformance vectors SHA-256 pin file.",
    )
    return p


def _write_report(out_target: str, report_bytes: bytes) -> None:
    payload = report_bytes + b"\n"
    if out_target == "-":
        sys.stdout.buffer.write(payload)
        sys.stdout.buffer.flush()
    else:
        Path(out_target).write_bytes(payload)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code != 0 else 0

    try:
        pin = parse_trust_root_pin(args.trust_root_pin)
        hw = parse_high_water(args.high_water_head if args.high_water_head else None)
        pkg_paths: dict[str, str] | None = None
        if args.package_map:
            pkg_paths = {}
            for item in args.package_map:
                if "=" not in item:
                    raise ValueError(f"package-map must be '<package>=<path>', got {item!r}")
                k, v = item.split("=", 1)
                if not k or not v:
                    raise ValueError(f"package-map must be '<package>=<path>', got {item!r}")
                pkg_paths[k] = v
        expected_vd = None
        if args.vectors_pin:
            from .interface_gate import load_pin_digest

            expected_vd = load_pin_digest(args.vectors_pin)
    except Exception as exc:
        sys.stderr.write(f"usage error: {exc}\n")
        return 2

    try:
        if args.log == "-":
            log_bytes = sys.stdin.buffer.read()
        else:
            log_bytes = Path(args.log).read_bytes()
    except OSError as exc:
        sys.stderr.write(f"usage error reading log: {exc}\n")
        return 2

    try:
        report, exit_code = check_log_bytes(
            log_bytes,
            trust_root_pin=pin,
            mode=args.mode,
            high_water=hw,
            optional_checks=args.optional_checks,
            allow_legacy_schema=args.allow_legacy_schema,
            repo_root=args.repo_root,
            package_paths=pkg_paths,
            expected_vectors_digest=expected_vd,
            check_tree_sha=True if args.check_tree_sha else None,
        )
        _write_report(args.report_out, format_report_jcs(report))
        return exit_code
    except Exception as exc:  # noqa: BLE001 - fail-closed exit 3 per §3.3 / T3
        err_report = {
            "checker": {"name": CHECKER_NAME, "version": CHECKER_VERSION},
            "rule_set_version": RULE_SET_VERSION,
            "verdict": "ERROR",
            "exit_code": 3,
            "error_type": type(exc).__name__,
        }
        try:
            _write_report(args.report_out, format_report_jcs(err_report))
        except Exception:  # noqa: BLE001
            pass
        return 3


if __name__ == "__main__":
    sys.exit(main())
