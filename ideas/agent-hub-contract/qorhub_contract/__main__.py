"""CLI entry point for ``python -m qorhub_contract``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .constants import VECTORS_MISMATCH, ContractError
from .schema import load_and_validate_contract, map_exit_code
from .strict_jcs import jcs_bytes, sha256_hex
from .tree import compute_tree_sha
from .vectors import DEFAULT_PIN_PATH, DEFAULT_VECTORS_PATH, run_vectors


def _write_bytes_line(data: bytes, *, stream=None) -> None:
    target = stream if stream is not None else sys.stdout.buffer
    target.write(data + b"\n")
    target.flush()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qorhub_contract",
        description="QorHub interface contract validator, Git tree-SHA tool, and D3 vector runner.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate a strict-JCS contract.json file.")
    p_val.add_argument("contract_path", help="Path to contract.json")
    p_val.add_argument(
        "--check-tree",
        action="store_true",
        help="Verify contract.tree_sha matches compute_tree_sha(contract_dir).",
    )
    p_val.add_argument(
        "--check-vectors",
        action="store_true",
        help="Verify contract.vectors_digest matches the bundled D3 vector digest.",
    )

    p_tree = sub.add_parser("tree-sha", help="Compute deterministic Git tree SHA-1 for a folder.")
    p_tree.add_argument("folder", help="Path to directory")
    p_tree.add_argument(
        "--no-exclude-contract",
        action="store_true",
        help="Include contract.json in tree hash (matches git rev-parse HEAD^{tree}).",
    )
    p_tree.add_argument(
        "--exclude",
        action="append",
        default=None,
        help="Relative POSIX path to exclude (repeatable).",
    )

    p_map = sub.add_parser("map-verdict", help="Map a native integer exit code via contract.json.")
    p_map.add_argument("contract_path", help="Path to contract.json")
    p_map.add_argument("exit_code", type=int, help="Integer exit code")

    p_vec = sub.add_parser("run-vectors", help="Run D3 conformance vectors and print digest.")
    p_vec.add_argument(
        "--vectors",
        default=str(DEFAULT_VECTORS_PATH),
        help="Path to conformance.v0.json",
    )
    p_vec.add_argument(
        "--pin",
        default=str(DEFAULT_PIN_PATH),
        help="Path to conformance.v0.sha256 pin (required; cannot be skipped).",
    )
    p_vec.add_argument(
        "--json",
        action="store_true",
        help="Emit the full canonical result document instead of summary JSON.",
    )
    p_vec.add_argument(
        "--digest-only",
        action="store_true",
        help="Print only the 64-hex vectors_digest.",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code != 0 else 0

    try:
        if args.command == "validate":
            cpath = Path(args.contract_path)
            expected_vd: str | None = None
            if args.check_vectors:
                expected_vd = run_vectors()["vectors_digest"]
            contract = load_and_validate_contract(
                cpath,
                canonical_only=True,
                verify_tree_sha=args.check_tree,
                expected_vectors_digest=expected_vd,
            )
            checks_ran = ["canonical_jcs", "schema"]
            checks_skipped: list[str] = []
            if args.check_tree:
                checks_ran.append("tree_sha")
            else:
                checks_skipped.append("tree_sha")
            if args.check_vectors:
                checks_ran.append("vectors_digest")
            else:
                checks_skipped.append("vectors_digest")
            out = {
                "ok": True,
                "package": contract["package"],
                "contract_sha256": sha256_hex(cpath.read_bytes()),
                "tree_sha": contract["tree_sha"],
                "vectors_digest": contract["vectors_digest"],
                "checks_ran": sorted(checks_ran),
                "checks_skipped": sorted(checks_skipped),
            }
            _write_bytes_line(jcs_bytes(out))
            return 0

        if args.command == "tree-sha":
            if args.exclude is not None:
                excludes = tuple(args.exclude)
            elif args.no_exclude_contract:
                excludes = ()
            else:
                excludes = ("contract.json",)
            sha = compute_tree_sha(args.folder, exclude=excludes)
            _write_bytes_line(sha.encode("ascii"))
            return 0

        if args.command == "map-verdict":
            contract = load_and_validate_contract(args.contract_path)
            verdict = map_exit_code(contract, args.exit_code)
            _write_bytes_line(verdict.encode("ascii"))
            return 0

        if args.command == "run-vectors":
            raw_pin = str(args.pin).strip()
            if not raw_pin or raw_pin.lower() == "none":
                raise ContractError(
                    VECTORS_MISMATCH,
                    "/pin",
                    "pin verification cannot be skipped via --pin none or empty --pin",
                )
            summary = run_vectors(args.vectors, pin_path=raw_pin)
            if args.digest_only:
                _write_bytes_line(summary["vectors_digest"].encode("ascii"))
            elif args.json:
                _write_bytes_line(summary["result_bytes"])
            else:
                compact = {
                    "vectors_digest": summary["vectors_digest"],
                    "passed": summary["passed"],
                    "total": summary["total"],
                    "pin_match": summary["pin_match"],
                }
                _write_bytes_line(jcs_bytes(compact))
            return 0

    except ContractError as exc:
        err = {
            "ok": False,
            "code": exc.code,
            "field_path": exc.field_path,
            "message": exc.message,
        }
        _write_bytes_line(jcs_bytes(err), stream=sys.stderr.buffer)
        return 1
    except OSError as exc:
        sys.stderr.write(f"io error: {exc}\n")
        return 2

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
