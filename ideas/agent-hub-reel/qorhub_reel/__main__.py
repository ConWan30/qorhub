"""``python -m qorhub_reel``: offline CLI.

Exit codes: 0 success, 2 bad input, 10 rejected reel / invalid ledger / ineligible head.
No subcommand touches the network. ``keygen`` writes only the new key file (never overwrites). ``record`` writes only ``<--out>/reel.manifest.json``
(and refuses a non-empty, symlinked or junction ``--out``); ``ledger-append`` writes only
the ``--ledger`` file it is given; ``compare --out`` writes only ``<--out>/compare.json``.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import sys
from pathlib import Path

from .canon import HEX40_RE, HEX64_RE, ZERO64, SchemaError, jcs_bytes, strict_load
from .checker_step import EnvNeedError, load_env_needs_from_contract
from .compare import reproduces_detail
from .fsguard import validate_empty_out_dir
from .keys import KEY_PATH_ENV, ROLE_KEYS_ENV, generate_key_file, load_trusted_key_ids, provider_for
from .ledger import LedgerError, append_line, merge_eligible, parse_ledger, tip_hash
from .manifest import manifest_bytes
from .preview import collect_tree, preview_id
from .runner import record
from .script import load_script_bytes, script_sha256

EXIT_OK, EXIT_BAD_INPUT, EXIT_REJECTED = 0, 2, 10
_CONFIG_ENV_NEED_CODES = frozenset(
    {"ENV_CONTRACT_MISSING", "ENV_CONTRACT_INVALID", "ENV_NEEDS_EMPTY", "ENV_NEED_INVALID"}
)
KEY_HELP = ("path to a real Ed25519 key file (64 hex seed, mode 0600); or set QORHUB_KEY_PATH. "
            "If a path is given but unusable the command fails closed (exit 2). With no path, the "
            "EXAMPLE-ONLY test key is used and the output says example_only_key: true.")


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # argparse already exits 2; keep it explicit
        self.print_usage(sys.stderr)
        sys.stderr.write(f"error: {message}\n")
        raise SystemExit(EXIT_BAD_INPUT)


def _out(obj) -> None:
    sys.stdout.write(jcs_bytes(obj).decode("utf-8") + "\n")


def _err(msg: str) -> int:
    sys.stderr.write(f"error: {msg}\n")
    return EXIT_BAD_INPUT


def _signer(a):
    """Real key(s) when ``--key-path``, ``--role-keys``, or env is set (fail closed); else EXAMPLE-ONLY."""
    role_keys = getattr(a, "role_keys", None)
    key_path = getattr(a, "key_path", None)
    if role_keys and key_path:
        return provider_for(key_path, role_keys=role_keys)
    if not role_keys and not key_path:
        key_path = os.environ.get(KEY_PATH_ENV) or None
        if not key_path:
            role_keys = os.environ.get(ROLE_KEYS_ENV) or None
    return provider_for(key_path, role_keys=role_keys)


def _trusted(a):
    return load_trusted_key_ids(a.trusted_keys) if a.trusted_keys else None


def _read(path: str) -> bytes:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(path)
    return p.read_bytes()


def _load_registry(spec: str | None):
    if not spec:
        return None
    path_part, sep, attr_part = spec.rpartition(":")
    if sep and path_part and attr_part.isidentifier():
        path, attr = path_part, attr_part
    else:
        path, attr = spec, "REGISTRY"
    mod_spec = importlib.util.spec_from_file_location("qorhub_reel_state_registry", path)
    if mod_spec is None or mod_spec.loader is None:
        raise ValueError(f"cannot load state registry {path}")
    mod = importlib.util.module_from_spec(mod_spec)
    mod_spec.loader.exec_module(mod)
    return getattr(mod, attr)


def cmd_pin(a) -> int:
    script = load_script_bytes(_read(a.script))
    sys.stdout.write(script_sha256(script) + "\n")
    return EXIT_OK


def cmd_record(a) -> int:
    try:
        out = validate_empty_out_dir(a.out, create=False)
    except ValueError as exc:
        return _err(str(exc))
    script = load_script_bytes(_read(a.script))
    for name, val in (("--base-sha", a.base_sha),):
        if val != "UNKNOWN" and not HEX40_RE.fullmatch(val):
            return _err(f"{name} must be 40 lowercase hex or UNKNOWN")
    pinned_in = None
    if a.pinned_in_path or a.pinned_in_commit:
        if not (a.pinned_in_path and a.pinned_in_commit and HEX40_RE.fullmatch(a.pinned_in_commit)):
            return _err("--pinned-in-path and --pinned-in-commit (40 hex) go together")
        pinned_in = {"path": a.pinned_in_path, "commit": a.pinned_in_commit}
    pv = "UNMEASURED"
    if a.preview_root:
        pv = preview_id(collect_tree(a.preview_root, a.preview_file or None))
    prev = a.prev_ledger_hash or ZERO64
    if not HEX64_RE.fullmatch(prev):
        return _err("--prev-ledger-hash must be 64 lowercase hex")
    try:
        env_needs = load_env_needs_from_contract(a.contract)
    except EnvNeedError as exc:
        return _err(f"{exc.code}: {exc.message}")
    if a.env_need:
        env_needs = list(dict.fromkeys([*env_needs, *a.env_need]))
    kp = _signer(a)
    try:
        m = record(script, repo_root=a.repo, task_id=a.task_id, repo=a.repo_name, pr_number=a.pr_number,
                   base_sha=a.base_sha, role=a.role, agent=a.agent, key_provider=kp,
                   script_pinned_in=pinned_in, preview_id=pv, prev_ledger_hash=prev,
                   state_registry=_load_registry(a.state_registry), ui_fixture_dir=a.ui_fixtures,
                   measure_timing=not a.no_timing, env_needs=env_needs)
    except EnvNeedError as exc:
        if exc.code in _CONFIG_ENV_NEED_CODES:
            return _err(f"{exc.code}: {exc.message}")
        _out({"ok": False, "reject_codes": [exc.code], "env_need": exc.need, "detail": exc.message})
        return EXIT_REJECTED
    validate_empty_out_dir(out, create=True)
    (Path(out) / "reel.manifest.json").write_bytes(manifest_bytes(m))
    _out({"head_sha": m["head_sha"], "reel_root_sha256": m["reel_root_sha256"],
          "script_sha256": m["script_sha256"], "clean_tree": m["runner"]["clean_tree"],
          "coverage": m["coverage"], "example_only_key": bool(kp.example_only), "key_id": m["sig"]["key_id"]})
    return EXIT_OK


def cmd_compare(a) -> int:
    if a.out:
        try:
            validate_empty_out_dir(a.out, create=False)
        except ValueError as exc:
            return _err(str(exc))
    pins = strict_load(_read(a.pins), "PINS_SCHEMA")
    if not isinstance(pins, dict):
        return _err("pins must be a JSON object")
    d = reproduces_detail(_read(a.author), _read(a.reproducer), pins)
    from .tier2 import compare_tier2
    try:
        am, bm = strict_load(_read(a.author)), strict_load(_read(a.reproducer))
        t2 = compare_tier2(am.get("steps", []), bm.get("steps", []), a.tier2_calibration)
    except (SchemaError, AttributeError, TypeError, KeyError):
        t2 = {"tier": 2, "decides": False, "tier2_tolerance": "UNMEASURED", "tolerance": 0, "steps": []}
    report = {"ok": d["ok"], "reject_codes": d["reject_codes"], "diverged_seqs": d["diverged_seqs"],
              "notes": d["notes"], "tier2": t2}
    if a.out:
        validate_empty_out_dir(a.out, create=True)
        (Path(a.out) / "compare.json").write_bytes(jcs_bytes(report) + b"\n")
    _out(report)
    return EXIT_OK if d["ok"] else EXIT_REJECTED


def cmd_ledger_append(a) -> int:
    fields = strict_load(_read(a.entry), "LEDGER_SCHEMA")
    if not isinstance(fields, dict):
        return _err("entry must be a JSON object")
    parent = Path(a.ledger).parent
    if not parent.is_dir():
        return _err(f"ledger directory does not exist: {parent}")
    kp = _signer(a)
    try:
        line = append_line(a.ledger, fields, kp)
    except LedgerError as exc:
        _out({"ok": False, "reject_codes": [exc.code], "detail": exc.message})
        return EXIT_REJECTED
    _out({"ok": True, "idx": line["idx"], "item": line["item"], "head_sha": line["head_sha"],
          "example_only_key": bool(kp.example_only), "key_id": line["key_id"]})
    return EXIT_OK


def _ledger_opts(a):
    tip = a.expected_tip
    if tip is not None and not HEX64_RE.fullmatch(tip):
        raise ValueError("--expected-tip must be 64 lowercase hex")
    return {"expected_len": a.expected_len, "expected_tip": tip}


def cmd_ledger_check(a) -> int:
    data = _read(a.ledger)
    try:
        opts = _ledger_opts(a)
    except ValueError as exc:
        return _err(str(exc))
    if opts["expected_len"] is None and opts["expected_tip"] is None:
        _out({"ok": False, "reject_codes": ["LEDGER_ANCHOR_REQUIRED"],
              "detail": "ledger-check requires --expected-len or --expected-tip (a committed anchor, not a hash of the file under check)"})
        return EXIT_REJECTED
    try:
        trusted = _trusted(a)
    except (ValueError, OSError) as exc:
        return _err(f"{type(exc).__name__}: {exc}")
    try:
        lines = parse_ledger(data, **opts, trusted_key_ids=trusted)
    except LedgerError as exc:
        _out({"ok": False, "reject_codes": [exc.code], "line": exc.idx, "detail": exc.message})
        return EXIT_REJECTED
    _out({"ok": True, "lines": len(lines), "tip_sha256": tip_hash(data),
          "truncation_check": "CHECKED", "trusted_keys": "CHECKED" if trusted is not None else "NOT_CHECKED",
          "note": "anchor must be a committed expected-len or expected-tip, not computed from the bytes under check"})
    return EXIT_OK


def cmd_eligible(a) -> int:
    if not HEX40_RE.fullmatch(a.head):
        return _err("--head must be 40 lowercase hex")
    try:
        opts = _ledger_opts(a)
    except ValueError as exc:
        return _err(str(exc))
    extra = {}
    if a.author:
        extra["author"] = _read(a.author)
    if a.reproducer:
        extra["reproducer"] = _read(a.reproducer)
    if a.pins:
        extra["pins"] = strict_load(_read(a.pins), "PINS_SCHEMA")
    try:
        trusted = _trusted(a)
    except (ValueError, OSError) as exc:
        return _err(f"{type(exc).__name__}: {exc}")
    ok, missing, failed = merge_eligible(_read(a.ledger), a.head, **opts, **extra, trusted_key_ids=trusted)
    _out({"head_sha": a.head, "merge_eligible": ok, "missing_items": missing, "failed_items": failed,
          "trusted_keys": "CHECKED" if trusted is not None else "NOT_CHECKED",
          "note": "eligible means a merge may be asked for; it is not an approval"})
    return EXIT_OK if ok else EXIT_REJECTED


def cmd_keygen(a) -> int:
    try:
        key_id = generate_key_file(a.out)
    except FileExistsError:
        return _err("key file already exists; refusing to overwrite")
    _out({"ok": True, "key_id": key_id, "note": "private key written only to the key file; not printed"})
    return EXIT_OK


def cmd_key_id(a) -> int:
    kp = _signer(a)
    if getattr(kp, "role_scoped", False):
        if a.role:
            _out({"key_id": kp.key_id(a.role), "role": a.role, "example_only_key": False})
        else:
            _out({"role_key_ids": {r: kp.key_id(r) for r in kp.roles}, "example_only_key": False})
    else:
        _out({"key_id": kp.key_id("x"), "example_only_key": bool(kp.example_only)})
    return EXIT_OK


def cmd_preview_id(a) -> int:
    pid = preview_id(collect_tree(a.root, a.file or None))
    sys.stdout.write(pid + "\n")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="qorhub_reel", description="Evidence reels and the per-head evidence ledger (offline).")
    sub = p.add_subparsers(dest="cmd", required=True, parser_class=_Parser)

    s = sub.add_parser("pin", help="print script_sha256 of a reel script")
    s.add_argument("--script", required=True)
    s.set_defaults(fn=cmd_pin)

    s = sub.add_parser("record", help="run a script at the current checkout and write a signed manifest")
    s.add_argument("--script", required=True)
    s.add_argument("--repo", default=".")
    s.add_argument("--repo-name", default="ConWan30/qor-loop")
    s.add_argument("--task-id", required=True)
    s.add_argument("--pr-number", type=int, default=None)
    s.add_argument("--base-sha", required=True)
    s.add_argument("--role", required=True, choices=["AUTHOR", "REPRODUCER"])
    s.add_argument("--agent", required=True)
    s.add_argument("--pinned-in-path")
    s.add_argument("--pinned-in-commit")
    s.add_argument("--preview-root")
    s.add_argument("--preview-file", action="append")
    s.add_argument("--prev-ledger-hash")
    s.add_argument("--state-registry", help="path/to/file.py[:NAME] exposing a dict of pure functions")
    s.add_argument("--ui-fixtures")
    s.add_argument("--no-timing", action="store_true")
    s.add_argument("--key-path", help=KEY_HELP)
    s.add_argument("--role-keys", action="append", help="per-role key mapping ROLE=PATH or JSON file (repeatable)")
    s.add_argument("--contract", help="path to contract.json whose env_needs preconditions are enforced")
    s.add_argument("--env-need", action="append", help="env_need precondition to enforce (repeatable, e.g. clean_tree)")
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_record)

    s = sub.add_parser("compare", help="reproduces(author, reproducer, pins)")
    s.add_argument("--author", required=True)
    s.add_argument("--reproducer", required=True)
    s.add_argument("--pins", required=True)
    s.add_argument("--tier2-calibration")
    s.add_argument("--out")
    s.set_defaults(fn=cmd_compare)

    s = sub.add_parser("ledger-append", help="append one signed line (real key via --key-path / env; else EXAMPLE-ONLY)")
    s.add_argument("--ledger", required=True)
    s.add_argument("--entry", required=True)
    s.add_argument("--key-path", help=KEY_HELP)
    s.add_argument("--role-keys", action="append", help="per-role key mapping ROLE=PATH or JSON file (repeatable)")
    s.set_defaults(fn=cmd_ledger_append)

    for name, fn in (("ledger-check", cmd_ledger_check), ("eligible", cmd_eligible)):
        s = sub.add_parser(name)
        s.add_argument("--ledger", required=True)
        s.add_argument("--expected-len", type=int)
        s.add_argument("--expected-tip",
                       help="committed sha256 of the last line (required unless --expected-len is set)")
        s.add_argument("--trusted-keys", help="file of trusted key_ids (one ed25519:<64 hex> per line); "
                       "a line signed by any other key is LEDGER_BAD_SIG")
        if name == "eligible":
            s.add_argument("--head", required=True)
            s.add_argument("--author", help="author reel manifest (required to trust a PASS REEL_REPRODUCED)")
            s.add_argument("--reproducer", help="reproducer reel manifest")
            s.add_argument("--pins", help="pins JSON for reproduces()")
        s.set_defaults(fn=fn)

    s = sub.add_parser("keygen", help="create a new real Ed25519 key file (dir 0700, file 0600, never overwrites); prints only the key_id")
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_keygen)

    s = sub.add_parser("key-id", help="print the public key_id of the key at --key-path / --role-keys / env (never the private key)")
    s.add_argument("--key-path", help=KEY_HELP)
    s.add_argument("--role-keys", action="append", help="per-role key mapping ROLE=PATH or JSON file (repeatable)")
    s.add_argument("--role", help="role name to inspect when --role-keys is set")
    s.set_defaults(fn=cmd_key_id)

    s = sub.add_parser("preview-id", help="preview identity of a file set")
    s.add_argument("--root", required=True)
    s.add_argument("--file", action="append")
    s.set_defaults(fn=cmd_preview_id)
    return p


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return a.fn(a)
    except SystemExit:
        raise
    except (SchemaError, LedgerError, ValueError, OSError) as exc:
        return _err(f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    raise SystemExit(main())
