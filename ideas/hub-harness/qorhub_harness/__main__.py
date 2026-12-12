"""Offline print-only CLI for qorhub_harness."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from . import _contract  # noqa: F401
from qorhub_contract.constants import ContractError
from qorhub_contract.strict_jcs import jcs_bytes, jcs_dumps

from .gates import ActionRequest, ConWordApproval, evaluate_gate
from .hop import (
    DEFAULT_CONTRACT_PATH,
    build_hop_body,
    build_hop_entry,
    emit_hop_record,
    verify_harness_vectors,
)
from .ledger import SCHEMA_VERSION, private_key_from_b64, verify_log


def _write_jcs_line(obj: object, *, stream=None) -> None:
    target = stream if stream is not None else sys.stdout.buffer
    target.write(jcs_bytes(obj) + b"\n")
    target.flush()


def _cmd_check_action(args: argparse.Namespace) -> int:
    metadata = {}
    if args.risk_category:
        metadata["risk_category"] = args.risk_category

    action = ActionRequest(
        kind=args.kind,
        target=args.target,
        metadata=metadata,
        action_version=args.action_version,
    )

    approval = None
    if args.con_word is not None:
        approval = ConWordApproval(
            con_word=args.con_word,
            action_version=args.approval_version or "",
            category=args.approval_category or "",
        )

    decision = evaluate_gate(action, approval=approval)
    print(jcs_dumps(decision.to_dict()))
    return 0 if decision.allowed else 2


def _cmd_verify(args: argparse.Namespace) -> int:
    pubkey_arg: str = args.pubkey
    if pubkey_arg.startswith("@"):
        pubkey_path = Path(pubkey_arg[1:])
        pubkey_str = pubkey_path.read_text(encoding="utf-8").strip()
    else:
        pubkey_str = pubkey_arg.strip()

    ok, message = verify_log(args.log, pubkey_str)
    print(jcs_dumps({"ok": ok, "message": message}))
    return 0 if ok else 1


def _cmd_run_vectors(args: argparse.Namespace) -> int:
    try:
        summary = verify_harness_vectors()
    except ContractError as exc:
        _write_jcs_line(
            {
                "ok": False,
                "code": exc.code,
                "field_path": exc.field_path,
                "message": exc.message,
            },
            stream=sys.stderr.buffer,
        )
        return 1

    if args.digest_only:
        sys.stdout.buffer.write(summary["vectors_digest"].encode("ascii") + b"\n")
        sys.stdout.buffer.flush()
    else:
        _write_jcs_line(
            {
                "vectors_digest": summary["vectors_digest"],
                "passed": summary["passed"],
                "total": summary["total"],
                "pin_match": summary["pin_match"],
            }
        )
    return 0


def _cmd_emit_hop(args: argparse.Namespace) -> int:
    try:
        output_bytes = (
            Path(args.output_file).read_bytes() if args.output_file is not None else None
        )
        body = build_hop_body(
            input_head=args.input_head,
            commit_head=args.commit_head,
            output_bytes=output_bytes,
            output_digest=args.output_digest,
            exit_code=args.exit_code,
            consumed_schema=args.consumed_schema,
            emitted_schema=args.emitted_schema,
            contract_path=args.contract,
        )
        if args.sign_entry:
            if not args.privkey:
                raise ValueError("--privkey is required with --sign-entry")
            priv_arg = args.privkey
            priv_b64 = (
                Path(priv_arg[1:]).read_text(encoding="utf-8").strip()
                if priv_arg.startswith("@")
                else priv_arg.strip()
            )
            record = build_hop_entry(
                private_key=private_key_from_b64(priv_b64),
                seq=args.seq,
                ts_ms=args.ts_ms,
                task_id=args.task_id,
                role=args.role,
                prev_hash=args.prev_hash,
                body=body,
            )
        else:
            record = body

        if args.out is not None:
            emit_hop_record(args.out, record)
        _write_jcs_line(record)
        return 0
    except (ContractError, ValueError, OSError) as exc:
        code = exc.code if isinstance(exc, ContractError) else "HARNESS_HOP_ERROR"
        _write_jcs_line(
            {"ok": False, "code": code, "message": str(exc)},
            stream=sys.stderr.buffer,
        )
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m qorhub_harness",
        description="Offline print-only CLI for Hub-integrated agent harness gates and ledger.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_check = sub.add_parser("check-action", help="Evaluate an action against HARD_STOP gates.")
    p_check.add_argument("--kind", required=True, help="Action kind: think, command, file_read, tool_call")
    p_check.add_argument("--target", required=True, help="Action target (command, path, tool name)")
    p_check.add_argument("--action-version", default=None, help="Explicit version string for the action")
    p_check.add_argument("--risk-category", default=None, help="Optional explicit risk category tag")
    p_check.add_argument("--con-word", default=None, help="Typed approval word")
    p_check.add_argument("--approval-version", default=None, help="Action version bound to con-word")
    p_check.add_argument("--approval-category", default=None, help="Risk category bound to con-word")
    p_check.set_defaults(func=_cmd_check_action)

    p_verify = sub.add_parser("verify", help="Verify a qorhub.harness.v0 signed step ledger.")
    p_verify.add_argument("--log", required=True, help="Path to NDJSON ledger file")
    p_verify.add_argument(
        "--pubkey",
        required=True,
        help="Ed25519 public key (ed25519:<64-hex> or legacy base64), or @path/to/pubkey.txt",
    )
    p_verify.set_defaults(func=_cmd_verify)

    p_vec = sub.add_parser("run-vectors", help="Run U0 D3 conformance vectors and verify pinned digest.")
    p_vec.add_argument(
        "--digest-only",
        action="store_true",
        help="Print only the 64-hex vectors_digest.",
    )
    p_vec.set_defaults(func=_cmd_run_vectors)

    p_hop = sub.add_parser("emit-hop", help="Emit a canonical qorhub.hop.v0 record (body or signed v0.6 entry).")
    p_hop.add_argument("--input-head", required=True, help="Log spine <seq>:<64-hex> or prior <64-hex> output_digest")
    p_hop.add_argument("--commit-head", required=True, help="40-hex Git commit SHA-1")
    p_hop.add_argument("--output-file", default=None, help="File whose bytes determine output_digest")
    p_hop.add_argument("--output-digest", default=None, help="Explicit 64-hex output_digest")
    p_hop.add_argument("--exit-code", type=int, default=0, help="Native package exit code")
    p_hop.add_argument("--consumed-schema", default=None, help="Consumed schema id or omitted for null")
    p_hop.add_argument("--emitted-schema", default=SCHEMA_VERSION, help="Emitted schema id")
    p_hop.add_argument("--contract", default=str(DEFAULT_CONTRACT_PATH), help="Path to contract.json")
    p_hop.add_argument("--out", default=None, help="Optional output file path for canonical JCS line")
    p_hop.add_argument("--sign-entry", action="store_true", help="Emit a signed qorhub.log.v0.6 hop entry")
    p_hop.add_argument("--seq", type=int, default=2, help="Log sequence number (>= 2) when --sign-entry is set")
    p_hop.add_argument("--ts-ms", type=int, default=0, help="Integer ms timestamp when --sign-entry is set")
    p_hop.add_argument("--task-id", default="TASK-0", help="Task identifier when --sign-entry is set")
    p_hop.add_argument("--role", default="RUNNER", help="v0.4 role class when --sign-entry is set")
    p_hop.add_argument("--prev-hash", default="0" * 64, help="64-hex prev_hash when --sign-entry is set")
    p_hop.add_argument("--privkey", default=None, help="Base64 raw Ed25519 private key or @path for --sign-entry")
    p_hop.set_defaults(func=_cmd_emit_hop)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code != 0 else 0
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
