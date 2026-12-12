"""CLI entry point for ``python3 -m qorhub.forge``."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .constants import GIT_ERROR, POLICY_INVALID, ForgeError
from .crypto import jcs_dumps_bytes, parse_strict_json
from .gate import check_ref_updates, init_bare_gatekeeper, promote


def _write_json_line(obj: dict, *, stream=None) -> None:
    target = stream if stream is not None else sys.stdout.buffer
    target.write(jcs_dumps_bytes(obj) + b"\n")
    target.flush()


def _read_hex_key_arg(spec: str) -> str:
    """Read a 64-hex private key seed from stdin ('-'), 'env:<VAR>', a file path, or literal hex (N2)."""
    if spec == "-":
        return sys.stdin.read().strip()
    if spec.startswith("env:"):
        var_name = spec[4:].strip()
        val = os.environ.get(var_name, "").strip()
        if not val:
            raise ForgeError(POLICY_INVALID, f"environment variable {var_name!r} is unset or empty", exit_code=2)
        return val
    p = Path(spec)
    if p.is_file():
        return p.read_text(encoding="utf-8").strip()
    return spec.strip()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qorhub.forge",
        description="Option A bare-Git gatekeeper overlay for QorHub.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-bare", help="Initialize a bare gatekeeper repository.")
    p_init.add_argument("repo", help="Target directory for bare gatekeeper repo.")
    p_init.add_argument("--builder-pub", required=True, help="ed25519:<64-hex> builder public key.")
    p_init.add_argument("--reviewer-pub", required=True, help="ed25519:<64-hex> reviewer public key.")
    p_init.add_argument("--gatekeeper-pub", required=True, help="ed25519:<64-hex> gatekeeper public key.")
    p_init.add_argument("--owner-pub", required=True, help="ed25519:<64-hex> owner public key.")
    p_init.add_argument("--owner-key", required=True, help="Owner seed: file path, 'env:VAR', '-' (stdin), or 64-hex.")
    p_init.add_argument("--created-ms", type=int, default=1796980000000, help="Policy creation timestamp ms.")

    p_hook = sub.add_parser("pre-receive", help="Validate Git pre-receive ref updates from stdin.")
    p_hook.add_argument("--repo", default=".", help="Path to bare gatekeeper repository.")

    p_prom = sub.add_parser("promote", help="Verify gates and promote reviewed commit upstream.")
    p_prom.add_argument("--repo", required=True, help="Path to bare gatekeeper repository.")
    p_prom.add_argument("--upstream", required=True, help="Upstream remote name or bare repo path.")
    p_prom.add_argument("--branch", default="refs/heads/main", help="Target branch ref (refs/heads/...).")
    p_prom.add_argument("--commit", required=True, help="Exact 40-hex commit SHA to promote.")
    p_prom.add_argument("--log", required=True, help="Path to qorhub.log.v0.6 JSONL log.")
    p_prom.add_argument("--review", required=True, help="Path to signed reviewer approval JSON.")
    p_prom.add_argument("--owner-approval", required=True, help="Path to signed owner PROMOTE JSON.")
    p_prom.add_argument("--gatekeeper-key", required=True, help="Gatekeeper seed: file path, 'env:VAR', '-' (stdin), or 64-hex.")
    p_prom.add_argument("--ts-ms", type=int, default=1796980001000, help="Receipt timestamp ms.")
    p_prom.add_argument("--repo-root", default=None, help="Optional repository root for v0.6 contract checks.")
    p_prom.add_argument("--contracts", default=None, help="Optional JSON mapping of package contracts.")
    return parser


def _parse_pre_receive_stdin(text: str) -> list[tuple[str, str, str]]:
    updates: list[tuple[str, str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 3:
            raise ForgeError(GIT_ERROR, f"malformed pre-receive line: {line!r}", exit_code=2)
        updates.append((parts[0], parts[1], parts[2]))
    return updates


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2

    try:
        if args.command == "init-bare":
            roles = {
                "builder": args.builder_pub,
                "reviewer": args.reviewer_pub,
                "gatekeeper": args.gatekeeper_pub,
                "owner": args.owner_pub,
            }
            repo = init_bare_gatekeeper(
                args.repo,
                roles=roles,
                owner_priv_hex=_read_hex_key_arg(args.owner_key),
                created_ms=args.created_ms,
            )
            _write_json_line({"ok": True, "repo": str(repo)})
            return 0

        if args.command == "pre-receive":
            updates = _parse_pre_receive_stdin(sys.stdin.read())
            res = check_ref_updates(args.repo, updates)
            _write_json_line(res)
            return 0

        if args.command == "promote":
            contracts_obj = None
            if args.contracts is not None:
                parsed = parse_strict_json(Path(args.contracts).read_bytes(), err_code=POLICY_INVALID)
                if not isinstance(parsed, dict):
                    raise ForgeError(POLICY_INVALID, "--contracts must be a JSON object", exit_code=2)
                contracts_obj = parsed
            res = promote(
                gatekeeper_repo=args.repo,
                upstream_remote=args.upstream,
                branch_ref=args.branch,
                target_sha=args.commit,
                log_bytes=Path(args.log).read_bytes(),
                reviewer_approval_bytes=Path(args.review).read_bytes(),
                owner_approval_bytes=Path(args.owner_approval).read_bytes(),
                gatekeeper_priv_hex=_read_hex_key_arg(args.gatekeeper_key),
                ts_ms=args.ts_ms,
                repo_root=args.repo_root,
                contracts=contracts_obj,
            )
            _write_json_line(res)
            return 0

    except ForgeError as exc:
        _write_json_line(exc.to_dict(), stream=sys.stderr.buffer)
        return exc.exit_code
    except OSError as exc:
        _write_json_line({"ok": False, "code": GIT_ERROR, "message": str(exc)}, stream=sys.stderr.buffer)
        return 2

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
