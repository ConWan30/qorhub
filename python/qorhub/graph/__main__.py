"""CLI entry point for ``python3 -m qorhub.graph``.

Private key seeds are read from ``env:VAR``, a file path, or ``-`` (stdin), as in qorhub.forge.
Results are one JCS JSON line on stdout; refusals are one JCS JSON line on stderr with the
gate's exit code (1 for a gate refusal, 2 for usage or I/O errors).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from qorhub.forge.__main__ import _read_hex_key_arg
from qorhub.forge.crypto import jcs_dumps_bytes, parse_strict_json

from .brief import preflight_from_log
from .constants import COUNTERFACTUAL_INCOMPLETE, ENTRY_MALFORMED, POLICY_INVALID, ForgeError
from .gate import load_policy_roles
from .store import promote, propose, retire, verify_lessons_log


def _out(obj: dict, stream) -> None:
    stream.write(jcs_dumps_bytes(obj) + b"\n")
    stream.flush()


def _json_file(path: str, code: str) -> object:
    return parse_strict_json(Path(path).read_bytes(), err_code=code)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="qorhub.graph", description="Failure-to-Guardrail Learning Graph.")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p, *, signed: bool) -> None:
        p.add_argument("--log", required=True, help="Path to lessons.jsonl.")
        p.add_argument("--policy", required=True, help="Path to owner-signed forge policy.json.")
        p.add_argument("--policy-sha256", default=None, help="Pinned sha256 of the policy bytes (required for verify).")
        if signed:
            p.add_argument("--key", required=True, help="Signer seed: 'env:VAR', file path, or '-' (stdin).")
            p.add_argument("--role", required=True, help="Policy role of the signer.")
            p.add_argument("--lesson-id", required=True)

    p = sub.add_parser("propose", help="Append a reviewer-signed BLOCK-backed CANDIDATE lesson.")
    common(p, signed=True)
    p.add_argument("--finding", required=True, help="JSON file with verdict, finding_id, commit_sha.")
    p.add_argument("--rule", required=True)
    p.add_argument("--severity", required=True, choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    p.add_argument("--tag", action="append", default=[])
    p.add_argument("--path", action="append", default=[])

    p = sub.add_parser("promote", help="Check two-way counterfactual evidence and append PROMOTE_ACTIVE.")
    common(p, signed=True)
    p.add_argument("--main-commit", required=True)
    p.add_argument("--evidence", required=True, help="JSON file with the counterfactual object.")

    p = sub.add_parser("retire", help="Append RETIRE_LESSON.")
    common(p, signed=True)
    p.add_argument("--reason", required=True)

    p = sub.add_parser("verify", help="Replay and verify lessons.jsonl.")
    common(p, signed=False)

    p = sub.add_parser("preflight", help="Emit a budgeted preflight brief from ACTIVE lessons.")
    common(p, signed=False)
    p.add_argument("--max-rules", type=int, required=True)
    p.add_argument("--max-tokens", type=int, required=True)
    p.add_argument("--tag", action="append", default=[])
    p.add_argument("--path", action="append", default=[])
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "verify":
            if not args.policy_sha256:
                raise ForgeError(POLICY_INVALID, "--policy-sha256 is required for verify", exit_code=2)
            if not Path(args.log).is_file():
                raise ForgeError("IO_ERROR", f"log file not found: {args.log}", exit_code=2)
        roles = load_policy_roles(Path(args.policy).read_bytes(), pinned_sha256=args.policy_sha256)
        if args.command == "verify":
            res = verify_lessons_log(Path(args.log).read_bytes(), roles)
        elif args.command == "preflight":
            res = preflight_from_log(
                Path(args.log).read_bytes() if Path(args.log).exists() else b"",
                roles,
                max_rules=args.max_rules,
                max_tokens=args.max_tokens,
                tags=args.tag,
                paths=args.path,
            )
        else:
            priv = _read_hex_key_arg(args.key)
            if args.command == "propose":
                entry = propose(
                    args.log, roles, priv, role=args.role, lesson_id=args.lesson_id,
                    finding=_json_file(args.finding, ENTRY_MALFORMED), rule=args.rule,
                    severity=args.severity, tags=args.tag, paths=args.path,
                )
            elif args.command == "promote":
                entry = promote(
                    args.log, roles, priv, role=args.role, lesson_id=args.lesson_id,
                    main_commit_sha=args.main_commit,
                    counterfactual=_json_file(args.evidence, COUNTERFACTUAL_INCOMPLETE),
                )
            else:
                entry = retire(args.log, roles, priv, role=args.role, lesson_id=args.lesson_id, reason=args.reason)
            res = {"ok": True, "seq": entry["seq"], "action": entry["action"], "lesson_id": entry["lesson_id"], "entry_sha256": entry["entry_sha256"]}
    except ForgeError as exc:
        _out(exc.to_dict(), sys.stderr.buffer)
        return exc.exit_code
    except OSError as exc:
        _out({"ok": False, "code": "IO_ERROR", "message": str(exc)}, sys.stderr.buffer)
        return 2
    _out(res, sys.stdout.buffer)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
