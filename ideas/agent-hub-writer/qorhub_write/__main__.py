from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from qorhub_replay.strict_json import StrictJsonError, parse_strict_json_bytes

from .writer import ConfirmPinError, WriterError, append_entry, head_of, load_provider


def _load_json_file(path) -> dict:
    try:
        value = parse_strict_json_bytes(Path(path).read_bytes())
    except StrictJsonError as exc:
        raise WriterError("input file is not strict JSON", 2) from exc
    if not isinstance(value, dict):
        raise WriterError("input file must be a JSON object", 2)
    return value


_TS_MS_RE = re.compile(r"-?[0-9]+")


def _ts_ms_arg(text: str) -> int:
    """Plain ASCII digits with an optional leading '-' (negatives were already accepted).

    int() alone also accepts underscores, surrounding whitespace, a leading '+', and
    non-ASCII Unicode digits; all of those are refused here.
    """
    if not isinstance(text, str) or _TS_MS_RE.fullmatch(text) is None:
        raise argparse.ArgumentTypeError("must be plain ASCII digits with an optional leading '-'")
    return int(text)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="qorhub-write")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("init", "append"):
        p = sub.add_parser(name)
        p.add_argument("--log", required=True)
        p.add_argument("--body-file", required=True)
        p.add_argument("--key-provider", required=True)
        p.add_argument("--ts-ms", type=_ts_ms_arg, required=True)
        p.add_argument("--idempotency-key", required=True)
        p.add_argument("--confirm-pin")
        p.add_argument("--require-head")
        p.add_argument("--trust-root-pin")
        p.add_argument("--task-id")
        p.add_argument("--lease-id")
        p.add_argument("--role")
        p.add_argument("--entry-type")
        p.add_argument("--assertion-file")
        p.add_argument("--trust-root-body-file")
        p.add_argument("--schema-version", choices=("qorhub.log.v0.5", "qorhub.log.v0.6"), default=None)
        p.add_argument("--test-skip-require-head", action="store_true")
        p.add_argument("--allow-example-keys", action="store_true")
    h = sub.add_parser("head")
    h.add_argument("--log", required=True)
    args = parser.parse_args(argv)
    try:
        if args.cmd == "head":
            print(head_of(args.log))
            return 0
        body_path = args.trust_root_body_file if args.cmd == "init" and args.trust_root_body_file else args.body_file
        body = _load_json_file(body_path)
        if args.cmd == "init":
            entry_type = "trust_root"
            role = "BROKER"
            task_id = args.task_id or "LOG"
        else:
            if not args.role or not args.entry_type or not args.task_id:
                raise WriterError("append requires --role, --entry-type, and --task-id", 2)
            entry_type = args.entry_type
            role = args.role
            task_id = args.task_id
            if args.assertion_file:
                body["webauthn"] = _load_json_file(args.assertion_file)
        result = append_entry(
            args.log,
            role=role,
            entry_type=entry_type,
            task_id=task_id,
            body=body,
            key_provider=load_provider(args.key_provider),
            ts_ms=args.ts_ms,
            idempotency_key=args.idempotency_key,
            lease_id=args.lease_id,
            require_head=args.require_head,
            test_skip_require_head=args.test_skip_require_head,
            confirm_pin=args.confirm_pin,
            trust_root_pin=args.trust_root_pin,
            allow_example_keys=args.allow_example_keys,
            schema_version=args.schema_version,
        )
        if args.cmd == "init":
            print(result["pin"])
        print(result["head"])
        return 0
    except ConfirmPinError as exc:
        print(exc.candidate_pin)
        print(exc.candidate_head)
        sys.stderr.write(str(exc) + "\n")
        return exc.exit_code
    except WriterError as exc:
        sys.stderr.write(str(exc) + "\n")
        return exc.exit_code
    except Exception:
        sys.stderr.write("internal error" + chr(10))
        return 3


if __name__ == "__main__":
    sys.exit(main())
