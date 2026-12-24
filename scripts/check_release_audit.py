#!/usr/bin/env python3
"""Release-gate dependency audit for the workspace Cargo.lock.

Runs ``cargo audit`` (with ``--no-fetch`` by default) against a lockfile
and exits non-zero when any vulnerability is reported. The advisory
database revision is captured (and can be pinned with --db-rev) so the
result is reproducible. Standard library only.

Exit codes: 0 PASS, 1 vulnerabilities found, 2 setup/tool error.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_VERSION = "qorhub-release-audit/v1"
# Lowercase-only: git object names are printed in lowercase hex, and a
# --db-rev pin must be given in the same canonical form (no case folding).
HEX40 = re.compile(r"^[0-9a-f]{40}$")

EXIT_PASS = 0
EXIT_VULNERABILITIES = 1
EXIT_SETUP_ERROR = 2


class SetupError(Exception):
    """A tool or repository setup problem that makes the check indeterminate."""


def _run(cmd: List[str], cwd: Path) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            cmd, cwd=str(cwd), capture_output=True, text=True, timeout=300
        )
    except FileNotFoundError as exc:
        raise SetupError(f"{cmd[0]} executable not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise SetupError(f"{' '.join(cmd)} timed out") from exc


def advisory_db_rev(db: Path) -> str:
    if not (db / ".git").exists():
        raise SetupError(f"advisory database {db} is not a git checkout")
    status = _run(
        ["git", "-C", str(db), "status", "--porcelain", "--untracked-files=all"],
        cwd=db,
    )
    if status.returncode != 0:
        raise SetupError(f"git status on advisory db failed: {status.stderr.strip()}")
    if status.stdout.strip():
        raise SetupError(
            f"advisory database {db} has uncommitted or untracked changes; "
            "its HEAD revision would not describe its contents"
        )
    proc = _run(["git", "-C", str(db), "rev-parse", "HEAD"], cwd=db)
    if proc.returncode != 0:
        raise SetupError(f"git rev-parse on advisory db failed: {proc.stderr.strip()}")
    rev = proc.stdout.strip()
    if not HEX40.match(rev):
        raise SetupError(f"advisory db HEAD is not a full revision: {rev!r}")
    return rev


def _is_int(value: Any) -> bool:
    """True for a real JSON integer (bool is a subclass of int and is rejected)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _opt_dict(item: Dict[str, Any], key: str) -> Dict[str, Any]:
    value = item.get(key)
    return value if isinstance(value, dict) else {}


def validate_report(report: Any, returncode: int) -> Dict[str, Any]:
    """Fail closed unless cargo audit's exit code and JSON agree exactly.

    Returns the validated ``vulnerabilities`` object. Raises SetupError on
    any malformed structure/type or any contradiction between the exit
    code, ``found``, ``list`` and ``count``.
    """
    if returncode not in (EXIT_PASS, EXIT_VULNERABILITIES):
        raise SetupError(
            f"cargo audit exited with unexpected code {returncode} (expected 0 or 1)"
        )
    if not isinstance(report, dict):
        raise SetupError("cargo audit JSON is not an object")
    vulns = report.get("vulnerabilities")
    if not isinstance(vulns, dict):
        raise SetupError("cargo audit JSON has no vulnerabilities object")
    found_flag = vulns.get("found")
    if not isinstance(found_flag, bool):
        raise SetupError("cargo audit JSON vulnerabilities.found is not a boolean")
    items = vulns.get("list")
    if not isinstance(items, list):
        raise SetupError("cargo audit JSON vulnerabilities.list is not an array")
    if "count" not in vulns:
        raise SetupError("cargo audit JSON vulnerabilities.count is missing")
    count = vulns["count"]
    if not _is_int(count) or count < 0:
        raise SetupError(
            "cargo audit JSON vulnerabilities.count is not a non-negative integer"
        )
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise SetupError(
                f"cargo audit JSON vulnerabilities.list[{idx}] is not an object"
            )
    if count != len(items):
        raise SetupError(
            f"cargo audit JSON is contradictory: count {count} != len(list) {len(items)}"
        )
    if found_flag != (len(items) > 0):
        raise SetupError(
            f"cargo audit JSON is contradictory: found={found_flag} with "
            f"{len(items)} listed vulnerabilities"
        )
    if (returncode == EXIT_VULNERABILITIES) != found_flag:
        raise SetupError(
            f"cargo audit exit code {returncode} contradicts "
            f"vulnerabilities.found={found_flag}"
        )
    return vulns


def is_pass(returncode: int, vulns: Dict[str, Any]) -> bool:
    """PASS only when the exit code, found flag, list and count all say clean."""
    return (
        returncode == EXIT_PASS
        and vulns["found"] is False
        and len(vulns["list"]) == 0
        and vulns["count"] == 0
    )


def run_cargo_audit(
    lockfile: Path, db: Path, fetch: bool, cargo: str
) -> Tuple[Dict[str, Any], int]:
    cmd = [
        cargo,
        "audit",
        "--db",
        str(db),
        "--file",
        str(lockfile),
        "--format",
        "json",
    ]
    if not fetch:
        cmd.append("--no-fetch")
    proc = _run(cmd, cwd=lockfile.parent)
    if proc.returncode not in (EXIT_PASS, EXIT_VULNERABILITIES):
        raise SetupError(
            f"cargo audit exited with unexpected code {proc.returncode} "
            f"(expected 0 or 1): {proc.stderr.strip()}"
        )
    raw = proc.stdout.strip()
    if not raw:
        raise SetupError(
            f"cargo audit produced no output (exit {proc.returncode}): "
            f"{proc.stderr.strip()}"
        )
    try:
        report = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SetupError(f"cargo audit output is not valid JSON: {exc}") from exc
    validate_report(report, proc.returncode)
    return report, proc.returncode


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--lockfile",
        default="Cargo.lock",
        help="Cargo.lock to scan (default: %(default)s)",
    )
    ap.add_argument(
        "--db",
        default=str(Path.home() / ".cargo" / "advisory-db"),
        help="advisory database git checkout (default: %(default)s)",
    )
    ap.add_argument(
        "--db-rev",
        default=None,
        help=(
            "require the advisory database HEAD to be this full 40-hex "
            "lowercase revision (cannot be combined with --fetch)"
        ),
    )
    ap.add_argument(
        "--fetch",
        action="store_true",
        help="allow cargo audit to git-fetch the advisory DB (default: --no-fetch)",
    )
    ap.add_argument(
        "--cargo", default="cargo", help="cargo executable (default: %(default)s)"
    )
    ap.add_argument(
        "--json", action="store_true", help="emit the report as JSON on stdout"
    )
    args = ap.parse_args(argv)

    lockfile = Path(args.lockfile).resolve()
    db = Path(args.db).resolve()
    result: Dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "lockfile": str(lockfile),
        "advisory_db": str(db),
    }
    try:
        if args.fetch and args.db_rev is not None:
            raise SetupError(
                "--fetch cannot be combined with --db-rev: fetching may move the "
                "advisory database away from the pinned revision"
            )
        if not lockfile.is_file():
            raise SetupError(f"lockfile {lockfile} does not exist")
        if args.db_rev is not None and not HEX40.match(args.db_rev):
            raise SetupError(
                f"--db-rev is not a full 40-hex lowercase revision: {args.db_rev!r}"
            )
        if not args.fetch:
            rev = advisory_db_rev(db)
            result["advisory_db_rev"] = rev
            if args.db_rev is not None and rev != args.db_rev:
                raise SetupError(
                    f"advisory db at {rev} does not match pinned {args.db_rev}"
                )
        report, returncode = run_cargo_audit(lockfile, db, args.fetch, args.cargo)
        if args.fetch:
            # cargo audit may have moved the advisory DB; report the revision
            # that was actually used for the scan.
            result["advisory_db_rev"] = advisory_db_rev(db)
    except SetupError as exc:
        result.update({"verdict": "SETUP_ERROR", "error": str(exc)})
        print(json.dumps(result, indent=2) if args.json else
              f"release-audit: SETUP_ERROR - {exc}", file=sys.stderr)
        return EXIT_SETUP_ERROR

    vulns = report["vulnerabilities"]
    found = [
        {
            "id": _opt_dict(item, "advisory").get("id"),
            "package": _opt_dict(item, "package").get("name"),
            "version": _opt_dict(item, "package").get("version"),
            "title": _opt_dict(item, "advisory").get("title"),
        }
        for item in vulns["list"]
    ]
    warnings = report.get("warnings")
    warning_count = (
        sum(len(v) for v in warnings.values() if isinstance(v, list))
        if isinstance(warnings, dict)
        else 0
    )
    verdict = "PASS" if is_pass(returncode, vulns) else "FAIL"
    result.update(
        {
            "verdict": verdict,
            "vulnerability_count": vulns["count"],
            "vulnerabilities": found,
            "warning_count": warning_count,
        }
    )
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"release-audit: {verdict}")
        print(f"  lockfile: {result['lockfile']}")
        print(f"  advisory-db: {result['advisory_db']} @ {result['advisory_db_rev']}")
        print(f"  vulnerabilities: {result['vulnerability_count']}")
        for item in found:
            print(f"    {item['id']} {item['package']} {item['version']} - {item['title']}")
        print(f"  warnings: {warning_count}")
    return EXIT_PASS if verdict == "PASS" else EXIT_VULNERABILITIES


if __name__ == "__main__":
    sys.exit(main())
