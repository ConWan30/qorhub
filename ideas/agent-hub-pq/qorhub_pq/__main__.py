"""CLI entry point for ``python -m qorhub_pq``."""

from __future__ import annotations

import argparse
import sys

from .constants import VECTORS_MISMATCH, PQError
from .crypto_backend import get_backend_inventory
from .strict_jcs import jcs_bytes
from .vectors import DEFAULT_PIN_PATH, DEFAULT_VECTORS_PATH, run_vectors


def _write_bytes_line(data: bytes, *, stream=None) -> None:
    target = stream if stream is not None else sys.stdout.buffer
    target.write(data + b"\n")
    target.flush()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qorhub_pq",
        description="QorHub v0.7 post-quantum transition checker and conformance vector runner.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_vec = sub.add_parser("run-vectors", help="Run v0.7 transition vectors and verify pin.")
    p_vec.add_argument(
        "--vectors",
        default=str(DEFAULT_VECTORS_PATH),
        help="Path to transition.v0.jsonl",
    )
    p_vec.add_argument(
        "--pin",
        default=str(DEFAULT_PIN_PATH),
        help="Path to transition.v0.sha256 pin (required; cannot be skipped).",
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

    sub.add_parser("backend-info", help="Print installed crypto backend versions and SHA-256 hashes.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code != 0 else 0

    try:
        if args.command == "run-vectors":
            raw_pin = str(args.pin).strip()
            if not raw_pin or raw_pin.lower() == "none":
                raise PQError(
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

        if args.command == "backend-info":
            _write_bytes_line(jcs_bytes(get_backend_inventory()))
            return 0

    except PQError as exc:
        err = {
            "ok": False,
            "verdict": exc.verdict,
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
