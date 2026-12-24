#!/usr/bin/env python3
"""Offline pre-flight audit for QorHub pull-request branches.

The audit is intentionally small and standard-library only.  Its machine-readable
report is stable enough for other tools, while the plain-text output is meant to
be useful in a local terminal before opening or reviewing a Draft PR.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

SCHEMA_VERSION = "qorhub-preflight-audit/v1"

EXIT_PASS = 0
EXIT_VIOLATIONS = 1
EXIT_SETUP_ERROR = 2

CHECK_NAMES = ("lf_bom", "wording", "frozen_surfaces", "licenses", "checker_digest")

BINARY_EXTENSIONS = frozenset(
    {
        ".7z",
        ".avi",
        ".bin",
        ".bmp",
        ".bz2",
        ".class",
        ".dat",
        ".db",
        ".dll",
        ".dylib",
        ".eot",
        ".exe",
        ".gif",
        ".gz",
        ".ico",
        ".idx",
        ".jar",
        ".jpeg",
        ".jpg",
        ".mov",
        ".mp3",
        ".mp4",
        ".ogg",
        ".otf",
        ".pack",
        ".parquet",
        ".pdf",
        ".png",
        ".pyc",
        ".pyo",
        ".rar",
        ".rev",
        ".so",
        ".sqlite",
        ".sqlite3",
        ".tar",
        ".tgz",
        ".ttf",
        ".wasm",
        ".wav",
        ".webm",
        ".webp",
        ".woff",
        ".woff2",
        ".xz",
        ".zip",
    }
)

# Hard-banned gaming anti-cheat and certainty overclaims (T-0253): these fail
# in every path, including the v2 technical scopes below.
HARD_BANNED_TERMS = (
    "shut out cheat",
    "anti-cheat",
    "detects cheating",
    "proof-of-human",
    "who-held",
    "verified skill",
    "tamper-proof",
    "tamperproof",
    "unhackable",
    "guaranteed",
    "self-proving",
    # T-0295: the remaining `guarantee` stems are hard bans too. The
    # longest-first ordering of BANNED_TERMS keeps `guaranteed` reported
    # under its own term.
    "guarantee",
    "guarantees",
    "guaranteeing",
)

# Technical terms that stay banned in general prose/UI but are allowed as
# RFC/EAT technical vocabulary inside the v2 technical scopes below.
TECHNICAL_TERMS = (
    "attested",
    "attestation",
    "verified",
    "tamper",
    "proves",
    "prove",
    "fair-proof",
    "skill-proof",
    "integrates with",
)

# Keep the most specific phrases before their shorter overlapping terms.
BANNED_TERMS = tuple(
    sorted(HARD_BANNED_TERMS + TECHNICAL_TERMS, key=len, reverse=True)
)

# Paths where RFC/EAT technical terms and the exact v2 verdict enum tokens are
# normative vocabulary rather than prose overclaims (QorHub v2 Standard).
V2_TECHNICAL_PREFIXES = ("docs/architecture/", "docs/specs/v2/", "crates/")

V2_VERDICT_TOKENS = (
    "VERIFIED_ANCHORED_PQ",
    "VERIFIED_LOCAL_HARDWARE_ONLY",
    "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED",
)
V2_VERDICT_PATTERN = re.compile("|".join(map(re.escape, V2_VERDICT_TOKENS)))

INVISIBLE = r"\u00ad\u200b-\u200f\u2060\ufeff"


def term_pattern(term: str) -> str:
    # Match the original text so the column still refers to the source file.
    joiner = f"[{INVISIBLE}]*"
    separator = rf"[\s{INVISIBLE}-]+" if "-" in term else rf"[\s{INVISIBLE}]+"
    return separator.join(joiner.join(map(re.escape, word)) for word in re.split("[ -]", term))


BANNED_PATTERN = re.compile(
    r"(?<![A-Za-z0-9])(?:" + "|".join(f"({term_pattern(t)})" for t in BANNED_TERMS)
    + r")(?![A-Za-z0-9])", re.IGNORECASE,
)

# These two files necessarily contain the prohibited strings as data for the
# scanner and tests.  No other file is exempted by this audit.
WORDING_SELF_ALLOWLIST = frozenset(
    {
        "scripts/preflight_audit.py",
        "scripts/test_preflight_audit.py",
    }
)

ALLOWED_LICENSES = frozenset(
    {
        "MIT",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "Unicode-3.0",
        "Apache-2.0 WITH LLVM-exception",
    }
)

SQLITE_PACKAGE_NAMES = frozenset({"libsqlite3-sys", "rusqlite"})
SQLITE_EXTRA_LICENSES = frozenset({"Public Domain", "LicenseRef-SQLite"})


class AuditSetupError(Exception):
    """A repository or tool setup problem that makes a check indeterminate."""


class SPDXParseError(ValueError):
    """A license expression could not be parsed as a supported SPDX form."""


def normalize_repo_path(path: str) -> str:
    """Return a stable POSIX relative path representation."""
    normalized = path.replace("\\", "/")
    if normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized.lstrip("/")


def is_binary_path(relative_path: str) -> bool:
    suffix = PurePosixPath(relative_path).suffix.lower()
    return suffix in BINARY_EXTENSIONS


def git_environment() -> Dict[str, str]:
    # Missing objects must fail locally, including in partial clones.
    return dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="", GIT_NO_REPLACE_OBJECTS="1")


def run_git(repo_root: Path, args: Sequence[str]) -> str:
    cmd = ["git", "-C", str(repo_root), *args]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            env=git_environment(),
            timeout=30,
        )
    except FileNotFoundError as exc:
        raise AuditSetupError("git executable not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise AuditSetupError(f"git {' '.join(args)} timed out") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip().splitlines()
        suffix = f": {detail[-1]}" if detail else ""
        raise AuditSetupError(f"git {' '.join(args)} failed with exit {proc.returncode}{suffix}")
    try:
        return proc.stdout.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AuditSetupError("git output contains a non-UTF-8 path") from exc


def comparable_path(path: Path) -> str:
    return os.path.normcase(os.path.normpath(str(path))).replace("\\", "/")


def validate_git_repository(repo_root: Path) -> None:
    if not repo_root.exists():
        raise AuditSetupError(f"repo root does not exist: {repo_root}")
    if not repo_root.is_dir():
        raise AuditSetupError(f"repo root is not a directory: {repo_root}")
    top_level = run_git(repo_root, ["rev-parse", "--show-toplevel"]).strip()
    if not top_level:
        raise AuditSetupError("git rev-parse returned an empty repository top-level")
    if comparable_path(Path(top_level).resolve()) != comparable_path(repo_root.resolve()):
        raise AuditSetupError(f"repo root must be the git top-level directory: {top_level}")


def require_clean_checkout(repo_root: Path) -> None:
    # Override user settings that can hide untracked files or collapse renames.
    dirty = run_git(repo_root, [
        "status", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=all",
        "--ignore-submodules=none",
    ])
    if dirty:
        first = dirty.split("\0", 1)[0]
        raise AuditSetupError(f"dirty checkout ({first!r}). Audit a clean committed revision.")


def resolve_base(explicit_base: Optional[str]) -> Tuple[str, str]:
    if explicit_base is None:
        return "origin/main", "auto"
    if not explicit_base.strip() or explicit_base.startswith("-"):
        raise AuditSetupError("invalid --base: supply a non-option Git revision")
    return explicit_base, "explicit"


def git_changes(repo_root: Path, base: str) -> Dict[str, Optional[str]]:
    """Map both sides of moves to immutable blob IDs. Only D has no content."""
    commit = run_git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}"]).strip()
    raw = run_git(repo_root, [
        "diff", "--raw", "--no-renames", "--no-abbrev", "--no-ext-diff", "--no-textconv",
        "-z", "--end-of-options", f"{commit}...HEAD", "--",
    ])
    # Each full raw record has five fields followed by a NUL-delimited path.
    parts = raw.split("\0")
    if parts.pop() or len(parts) % 2:
        raise AuditSetupError("incomplete Git diff")
    changes = {}
    for header, path in zip(parts[::2], parts[1::2]):
        fields = header.split()
        if len(fields) != 5 or not path or "\\" in path:
            raise AuditSetupError("invalid Git change record or ambiguous path")
        _, mode, _, oid, status = fields
        if status == "D":
            changes[path] = None
        elif status in ("A", "M", "T") and mode in ("100644", "100755"):
            if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", oid):
                raise AuditSetupError(f"invalid Git blob ID for {path!r}")
            changes[path] = oid
        else:
            raise AuditSetupError(f"unexpected change or non-regular file {path!r}")
    return changes


@contextmanager
def open_content(root: Path, rel: str, oid: Optional[str]):
    """The CLI reads Git objects. Direct scanner calls accept regular files."""
    try:
        if oid is None:
            path = root / rel
            if not stat.S_ISREG(path.lstat().st_mode):
                raise AuditSetupError(f"refusing to scan non-regular file {path}")
            with path.open("rb") as stream:
                yield stream
            return
        with subprocess.Popen(
            ["git", "-C", str(root), "cat-file", "blob", oid],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=git_environment(),
        ) as proc:
            yield proc.stdout
            if proc.wait(timeout=30):
                raise AuditSetupError(f"cannot read committed blob for {rel!r}")
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AuditSetupError(f"cannot read {rel!r}: {exc}") from exc


def line_issues(rel: str, number: int, line: bytes) -> Iterable[Dict[str, Any]]:
    if number == 1 and line.startswith(b"\xef\xbb\xbf"):
        yield {"check": "lf_bom", "kind": "utf8_bom", "path": rel, "line": 1, "column": 1,
               "message": "leading UTF-8 byte-order mark"}
    column = line.find(b"\r") + 1
    if column:
        yield {"check": "lf_bom", "kind": "carriage_return", "path": rel, "line": number,
               "column": column, "message": "carriage return byte is forbidden"}


def is_v2_technical_path(rel: str) -> bool:
    return normalize_repo_path(rel).startswith(V2_TECHNICAL_PREFIXES)


def wording_issues(rel: str, number: int, text: str, offset: int = 0, crossing: int = 0):
    technical = is_v2_technical_path(rel)
    verdict_spans = [m.span() for m in V2_VERDICT_PATTERN.finditer(text)]
    for match in BANNED_PATTERN.finditer(text):
        if crossing and not match.start() < crossing < match.end():
            continue
        term = BANNED_TERMS[match.lastindex - 1]
        if technical and term in TECHNICAL_TERMS:
            continue
        if any(start <= match.start() and match.end() <= end for start, end in verdict_spans):
            continue
        yield {"check": "wording", "kind": "banned_wording", "path": rel, "line": number,
               "column": offset + match.start() + 1, "matched_term": term,
               "match": match.group(), "message": f"banned wording: {term}"}


# Automated QorHub v2 static bans (T-0253). Each violation kind is an exact,
# fail-closed code asserted by the mutation tests.
#
# T-0295: the banned-primitive scans are no longer limited to web/,
# contracts/, and Cargo.lock. `?k=`, `ecrecover`, and the BN254/BLS12-381
# pairing-curve identifiers are scanned in every non-prose file. Prose and
# data documents (Markdown, text, JSON, JSONL, YAML, CSV) are exempt from the
# widened scan because ban-list docs, specs, and negative conformance vectors
# necessarily name the banned primitives; the original path-scoped checks
# still apply there unchanged.
PRIMITIVE_PROSE_EXTENSIONS = frozenset(
    {".md", ".markdown", ".txt", ".json", ".jsonl", ".yaml", ".yml", ".csv", ".rst"}
)
QUERY_KEY_PIN_PATTERN = re.compile(r"\?k=")
ERECOVER_PATTERN = re.compile(r"ecrecover", re.IGNORECASE)
PAIRING_CURVE_PATTERN = re.compile(
    r"bn254|bn-254|ark-bn254|bls12[_-]?381", re.IGNORECASE
)


def is_primitive_prose_path(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    suffix = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    return suffix in PRIMITIVE_PROSE_EXTENSIONS


def v2_static_issues(rel: str, text: str):
    rel = normalize_repo_path(rel)
    lines = text.splitlines()
    prose = is_primitive_prose_path(rel)
    in_web = rel.startswith("web/")
    in_contracts = rel == "contracts" or rel.startswith("contracts/")
    is_lock = rel.rsplit("/", 1)[-1] == "Cargo.lock"
    if in_web or not prose:
        for number, line in enumerate(lines, 1):
            # Report every occurrence on the line, not only the first.
            for match in QUERY_KEY_PIN_PATTERN.finditer(line):
                scope = "in web/" if in_web else "outside prose docs"
                yield {"check": "wording", "kind": "v2_query_key_pin", "path": rel,
                       "line": number, "column": match.start() + 1, "matched_term": "?k=",
                       "match": "?k=", "message": f"v2 static ban: ?k= query-string key pin {scope}"}
    if in_contracts or not prose:
        for number, line in enumerate(lines, 1):
            for match in ERECOVER_PATTERN.finditer(line):
                scope = "in contracts/" if in_contracts else "outside prose docs"
                yield {"check": "wording", "kind": "v2_ecrecover", "path": rel,
                       "line": number, "column": match.start() + 1, "matched_term": "ecrecover",
                       "match": match.group(), "message": f"v2 static ban: ecrecover {scope}"}
    if is_lock or not prose:
        for number, line in enumerate(lines, 1):
            for match in PAIRING_CURVE_PATTERN.finditer(line):
                scope = "in Cargo.lock" if is_lock else "outside prose docs"
                yield {"check": "wording", "kind": "v2_pairing_curve", "path": rel,
                       "line": number, "column": match.start() + 1, "matched_term": match.group().lower(),
                       "match": match.group(), "message": f"v2 static ban: BN254/BLS12-381 pairing curve {scope}"}
    if "tlsn_insecure" in text and "compile_error!" not in text:
        for number, line in enumerate(lines, 1):
            column = line.find("tlsn_insecure")
            if column >= 0:
                yield {"check": "wording", "kind": "v2_tlsn_insecure_unguarded", "path": rel,
                       "line": number, "column": column + 1, "matched_term": "tlsn_insecure",
                       "match": "tlsn_insecure",
                       "message": "v2 static ban: tlsn_insecure without compile_error! guard"}
                break


def scan_content(stream, rel: str, names: Sequence[str]):
    issues = {name: [] for name in names}
    previous = None
    for number, line in enumerate(stream, 1):
        if b"\0" in line:
            # Drain the pipe before waiting for Git, even on an early NUL.
            for _ in iter(lambda: stream.read(65536), b""):
                pass
            return None
        if "lf_bom" in issues:
            issues["lf_bom"].extend(line_issues(rel, number, line))
        if "wording" in issues:
            text = line.decode("utf-8", "replace")
            words = text.split()
            if not words:
                continue
            # Every multi-word term has two parts. Keep only the previous tail
            # across blank lines and report a wrapped phrase at its start.
            if previous:
                start, column, tail = previous
                issues["wording"].extend(wording_issues(
                    rel, start, tail + " " + words[0], column, crossing=len(tail)))
            issues["wording"].extend(wording_issues(rel, number, text))
            previous = (number, text.rfind(words[-1]), words[-1])
    return issues


def make_check(name: str, status: str, detail: str, violations: Optional[List[Dict[str, Any]]] = None, error: Optional[str] = None) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "name": name,
        "status": status,
        "detail": detail,
        "violations": violations or [],
    }
    if error is not None:
        result["error"] = error
    return result


def audit_content(root: Path, files: Dict[str, Optional[str]], names=("lf_bom", "wording")):
    findings = {name: [] for name in names}
    skipped = {name: [] for name in names}
    scanned = {name: 0 for name in names}
    for path, oid in sorted(files.items()):
        rel = normalize_repo_path(path)
        if is_binary_path(rel):
            continue
        active = [n for n in names if n != "wording" or rel not in WORDING_SELF_ALLOWLIST]
        if not active:
            continue
        with open_content(root, rel, oid) as stream:
            issues = scan_content(stream, rel, active)
        if issues is not None and "wording" in active:
            with open_content(root, rel, oid) as stream:
                raw = stream.read()
            issues["wording"].extend(v2_static_issues(rel, raw.decode("utf-8", "replace")))
        for name in active:
            if issues is None:
                skipped[name].append({"path": rel, "reason": "nul_byte"})
            else:
                scanned[name] += 1
                findings[name].extend(issues[name])

    checks = {}
    for name in names:
        label = "LF/BOM" if name == "lf_bom" else "wording"
        detail = f"{scanned[name]} text files scanned; {len(findings[name])} {label} violations"
        status = "fail" if findings[name] else "pass"
        error = None
        if skipped[name]:
            status = "error"
            error = "NUL byte in unexpected binary input: " + ", ".join(repr(f["path"]) for f in skipped[name])
            detail += f"; {error}"
        checks[name] = make_check(name, status, detail, findings[name], error)
        checks[name]["skipped_files"] = skipped[name]
    return checks


def audit_lf_bom(repo_root: Path, files: Iterable[str]) -> Dict[str, Any]:
    return audit_content(repo_root, dict.fromkeys(files), ("lf_bom",))["lf_bom"]


def audit_wording(repo_root: Path, files: Iterable[str]) -> Dict[str, Any]:
    return audit_content(repo_root, dict.fromkeys(files), ("wording",))["wording"]


def is_receipt_v0_schema_path(relative_path: str) -> bool:
    rel = normalize_repo_path(relative_path).lower()
    parts = [part for part in rel.split("/") if part]
    basename = parts[-1] if parts else ""

    for index, part in enumerate(parts[:-1]):
        if part == "qor-receipt" and index + 1 < len(parts) and parts[index + 1] == "v0":
            return True

    schema_dir = any(part in {"schema", "schemas"} for part in parts[:-1])
    return schema_dir and basename.startswith("receipt.v0")


def is_frozen_surface_path(relative_path: str) -> bool:
    rel = normalize_repo_path(relative_path).lower()
    basename = rel.rsplit("/", 1)[-1]
    if rel == "contracts" or rel.startswith("contracts/"):
        return True
    if basename == "seal.rs":
        return True
    if basename == "hand_timeline.v0.jsonl":
        return True
    return is_receipt_v0_schema_path(rel)


def frozen_violations_for_files(files: Iterable[str]) -> List[Dict[str, Any]]:
    violations = []
    for rel in sorted(files):
        if is_frozen_surface_path(rel):
            violations.append(
                {
                    "check": "frozen_surfaces",
                    "kind": "frozen_surface",
                    "path": normalize_repo_path(rel),
                    "message": "changed file touches a frozen surface",
                }
            )
    return violations


def audit_frozen_surfaces(files: Dict[str, Optional[str]], base: str, allow_frozen: bool = False) -> Dict[str, Any]:
    if allow_frozen:
        check = make_check("frozen_surfaces", "skipped", "explicitly acknowledged with --allow-frozen")
        check["acknowledged"] = True
        return check
    violations = frozen_violations_for_files(files)
    status = "fail" if violations else "pass"
    noun = "file" if len(files) == 1 else "files"
    detail = f"{len(files)} changed {noun} inspected against {base}; {len(violations)} frozen-surface violations"
    return make_check("frozen_surfaces", status, detail, violations)


def preprocess_spdx_expression(expression: str) -> str:
    # Cargo still emits the pre-SPDX slash form for a small number of crates.
    # In license expressions that slash is a disjunction, so normalize it before parsing.
    normalized = re.sub(r"(?<=[A-Za-z0-9])/(?=[A-Za-z0-9])", " OR ", expression.strip())
    normalized = re.sub(r"\bPublic\s+Domain\b", "Public-Domain", normalized)
    return normalized


def tokenize_spdx(expression: str) -> List[Tuple[str, str]]:
    tokens: List[Tuple[str, str]] = []
    pos = 0
    text = preprocess_spdx_expression(expression)
    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break
        char = text[pos]
        if char == "(":
            tokens.append(("LPAREN", char))
            pos += 1
            continue
        if char == ")":
            tokens.append(("RPAREN", char))
            pos += 1
            continue
        match = re.match(r"[A-Za-z0-9_.:+-]+", text[pos:])
        if not match:
            raise SPDXParseError(f"unexpected character at byte {pos}")
        value = match.group(0)
        upper = value.upper()
        if upper in {"AND", "OR", "WITH"}:
            tokens.append((upper, value))
        else:
            tokens.append(("ID", value))
        pos += len(value)
    return tokens


class SPDXParser:
    def __init__(self, expression: str):
        self.tokens = tokenize_spdx(expression)
        self.pos = 0

    def peek(self) -> Optional[Tuple[str, str]]:
        if self.pos >= len(self.tokens):
            return None
        return self.tokens[self.pos]

    def accept(self, kind: str) -> Optional[Tuple[str, str]]:
        token = self.peek()
        if token and token[0] == kind:
            self.pos += 1
            return token
        return None

    def expect(self, kind: str) -> Tuple[str, str]:
        token = self.accept(kind)
        if token is None:
            found = self.peek()
            found_text = found[1] if found else "end of expression"
            raise SPDXParseError(f"expected {kind}, found {found_text}")
        return token

    def parse(self) -> Any:
        if not self.tokens:
            raise SPDXParseError("empty license expression")
        node = self.parse_or()
        if self.peek() is not None:
            raise SPDXParseError(f"unexpected trailing token {self.peek()[1]}")
        return node

    def parse_or(self) -> Any:
        node = self.parse_and()
        while self.accept("OR"):
            right = self.parse_and()
            node = ("or", node, right)
        return node

    def parse_and(self) -> Any:
        node = self.parse_primary()
        while self.accept("AND"):
            right = self.parse_primary()
            node = ("and", node, right)
        return node

    def parse_primary(self) -> Any:
        if self.accept("LPAREN"):
            node = self.parse_or()
            self.expect("RPAREN")
            return node
        token = self.expect("ID")
        license_text = token[1]
        if license_text == "Public-Domain":
            license_text = "Public Domain"
        if self.accept("WITH"):
            exception = self.expect("ID")[1]
            license_text = f"{license_text} WITH {exception}"
        return ("license", license_text)


def license_leaf_allowed(license_text: str, package_name: str = "") -> bool:
    if license_text in ALLOWED_LICENSES:
        return True
    return package_name in SQLITE_PACKAGE_NAMES and license_text in SQLITE_EXTRA_LICENSES


def evaluate_spdx_node(node: Any, package_name: str = "") -> bool:
    kind = node[0]
    if kind == "license":
        return license_leaf_allowed(node[1], package_name)
    if kind == "or":
        return evaluate_spdx_node(node[1], package_name) or evaluate_spdx_node(node[2], package_name)
    if kind == "and":
        return evaluate_spdx_node(node[1], package_name) and evaluate_spdx_node(node[2], package_name)
    raise SPDXParseError(f"unknown SPDX node kind: {kind}")


def evaluate_license_expression(expression: Optional[str], package_name: str = "") -> bool:
    """Evaluate one license expression against the approved allowlist.

    OR passes when any disjunct is allowed.  AND passes only when every conjunct
    is allowed.  Parse failures, missing expressions, unknown licenses, and
    copyleft licenses fail closed by returning False.
    """
    if expression is None or not str(expression).strip():
        return False
    try:
        tree = SPDXParser(str(expression)).parse()
        return evaluate_spdx_node(tree, package_name)
    except SPDXParseError:
        return False


def load_cargo_metadata(repo_root: Path) -> Dict[str, Any]:
    cmd = ["cargo", "metadata", "--locked", "--format-version", "1"]
    env = os.environ.copy()
    # Keep the audit offline even on a machine whose crate cache is incomplete.
    env["CARGO_NET_OFFLINE"] = "true"
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            env=env,
        )
    except FileNotFoundError as exc:
        raise AuditSetupError("cargo executable not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise AuditSetupError("cargo metadata timed out") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        suffix = f": {detail[-1]}" if detail else ""
        raise AuditSetupError(f"cargo metadata failed with exit {proc.returncode}{suffix}")
    try:
        value = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AuditSetupError(f"cargo metadata returned invalid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise AuditSetupError("cargo metadata returned a non-object JSON value")
    return value


def audit_licenses(repo_root: Path, metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    if metadata is None:
        manifest = repo_root / "Cargo.toml"
        if not manifest.is_file() or manifest.is_symlink():
            raise AuditSetupError("missing or non-regular root Cargo.toml")
        metadata = load_cargo_metadata(repo_root)

    packages = metadata.get("packages")
    if not isinstance(packages, list) or not packages:
        raise AuditSetupError("cargo metadata requires a non-empty packages array")

    violations: List[Dict[str, Any]] = []
    normalized_packages: List[Tuple[str, str, Optional[str]]] = []
    for package in packages:
        if not isinstance(package, dict):
            raise AuditSetupError("cargo metadata packages array contains a non-object entry")
        name = str(package.get("name") or "UNKNOWN")
        version = str(package.get("version") or "UNKNOWN")
        license_expression = package.get("license")
        if license_expression is not None:
            license_expression = str(license_expression)
        normalized_packages.append((name, version, license_expression))

    for name, version, license_expression in sorted(normalized_packages):
        if not evaluate_license_expression(license_expression, name):
            shown_license = license_expression if license_expression and license_expression.strip() else "None"
            violations.append(
                {
                    "check": "licenses",
                    "kind": "license_not_allowed",
                    "package": f"{name}@{version}",
                    "license": shown_license,
                    "message": f"{name}@{version}: {shown_license}",
                }
            )

    status = "fail" if violations else "pass"
    detail = f"{len(normalized_packages)} resolved Cargo packages checked; {len(violations)} license violations"
    return make_check("licenses", status, detail, violations)



def run_git_bytes(repo_root: Path, args: Sequence[str]) -> bytes:
    cmd = ["git", "-C", str(repo_root), *args]
    try:
        proc = subprocess.run(cmd, capture_output=True, env=git_environment(), timeout=30)
    except FileNotFoundError as exc:
        raise AuditSetupError("git executable not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise AuditSetupError(f"git {' '.join(args)} timed out") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip().splitlines()
        suffix = f": {detail[-1]}" if detail else ""
        raise AuditSetupError(f"git {' '.join(args)} failed with exit {proc.returncode}{suffix}")
    return proc.stdout


def committed_blob(repo_root: Path, revision: str, rel: str) -> Optional[bytes]:
    """Raw committed bytes for rel at revision, or None when the blob is absent."""
    spec = f"{revision}:{rel}"
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "cat-file", "blob", spec],
        capture_output=True, env=git_environment(), timeout=30,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout


def tree_has_path(repo_root: Path, revision: str, rel: str) -> bool:
    listing = run_git_bytes(repo_root, ["ls-tree", revision, "--", rel])
    return bool(listing.strip())


CHECKER_PATH = "web/check/check-core.js"
APP_REPORT_PATH = "web/app/shared/report.js"
APP_README_PATH = "web/app/trial/README.md"
CORE_SHA_RE = re.compile(r'coreSha256\s*:\s*"([^"]*)"')
README_SHA_LINE_RE = re.compile(r"^\s*-\s*JS SHA-256\b", re.MULTILINE)
README_SHA_VALUE_RE = re.compile(r"`([0-9a-f]{64})`")
HEX64_RE = re.compile(r"[0-9a-f]{64}")


def digest_violation(kind: str, path: str, message: str) -> Dict[str, Any]:
    return {"check": "checker_digest", "kind": kind, "path": path, "message": message}


def declared_digest(violations: List[Dict[str, Any]], path: str, raw: Optional[bytes], source: str) -> Optional[str]:
    if raw is None:
        violations.append(digest_violation(
            "missing_declaration_file", path,
            f"{path} is missing while web/app is present; declare the checker digest there or restore the file"))
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        violations.append(digest_violation(
            "malformed_declaration", path,
            f"{path} is not valid UTF-8; declare exactly one lowercase SHA-256 digest"))
        return None
    if source == "report":
        values = CORE_SHA_RE.findall(text)
        label = "release.coreSha256"
    else:
        lines = [line for line in text.splitlines() if README_SHA_LINE_RE.match(line)]
        values = []
        for line in lines:
            match = README_SHA_VALUE_RE.search(line)
            values.append(match.group(1) if match else "")
        label = "the JS SHA-256 line"
    if not values:
        violations.append(digest_violation(
            "missing_declaration", path,
            f"no {label} declaration found in {path}; add the committed checker SHA-256"))
        return None
    if len(values) > 1:
        violations.append(digest_violation(
            "duplicate_declaration", path,
            f"{len(values)} {label} declarations found in {path}; keep exactly one"))
        return None
    value = values[0]
    if not HEX64_RE.fullmatch(value):
        violations.append(digest_violation(
            "malformed_declaration", path,
            f"{label} in {path} is not one lowercase 64-hex SHA-256 digest"))
        return None
    return value


def audit_checker_digest(repo_root: Path, base: str) -> Dict[str, Any]:
    """Fail when committed checker pins drift from the committed checker bytes."""
    import hashlib

    base_commit = run_git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}"]).strip()
    head_has_app = tree_has_path(repo_root, "HEAD", "web/app")
    base_has_app = tree_has_path(repo_root, base_commit, "web/app")
    if not head_has_app and not base_has_app:
        check = make_check("checker_digest", "skipped",
                           "app-free tree (no web/app at HEAD or base); checker digest check skipped")
        check["acknowledged"] = True
        return check
    violations: List[Dict[str, Any]] = []
    if not head_has_app and base_has_app:
        violations.append(digest_violation(
            "app_removed", "web/app",
            "web/app exists at the base revision but is missing at HEAD; an app-bearing tree must not pass as an app-free export"))
        return make_check("checker_digest", "fail",
                          "checker digest check failed: web/app removed relative to base", violations)
    checker = committed_blob(repo_root, "HEAD", CHECKER_PATH)
    if checker is None:
        violations.append(digest_violation(
            "missing_checker", CHECKER_PATH,
            f"{CHECKER_PATH} is missing at HEAD while web/app is present; restore the checker or remove the app declarations"))
        return make_check("checker_digest", "fail",
                          "checker digest check failed: checker missing with the app present", violations)
    actual = hashlib.sha256(checker).hexdigest()
    declared_report = declared_digest(violations, APP_REPORT_PATH,
                                      committed_blob(repo_root, "HEAD", APP_REPORT_PATH), "report")
    declared_readme = declared_digest(violations, APP_README_PATH,
                                      committed_blob(repo_root, "HEAD", APP_README_PATH), "readme")
    for path, declared in ((APP_REPORT_PATH, declared_report), (APP_README_PATH, declared_readme)):
        if declared is not None and declared != actual:
            violations.append(digest_violation(
                "digest_mismatch", path,
                f"declared checker SHA-256 {declared} in {path} does not match committed "
                f"{CHECKER_PATH} SHA-256 {actual}; sync the declaration to the checker bytes"))
    if violations:
        return make_check("checker_digest", "fail",
                          f"checker digest check failed: committed {CHECKER_PATH} SHA-256 is {actual}", violations)
    return make_check("checker_digest", "pass",
                      f"committed {CHECKER_PATH} SHA-256 {actual} matches release.coreSha256 and the trial README declaration")


def error_check(name: str, error: Exception) -> Dict[str, Any]:
    return make_check(name, "error", str(error), error=str(error))


def compute_exit_code(checks: Dict[str, Dict[str, Any]]) -> int:
    """Single source of truth for process status: errors win, then violations."""
    for name in CHECK_NAMES:
        check = checks.get(name, {})
        if check.get("status") in ("pass", "fail"):
            continue
        if name == "frozen_surfaces" and check.get("status") == "skipped" and check.get("acknowledged") is True:
            continue
        if name == "checker_digest" and check.get("status") == "skipped" and check.get("acknowledged") is True:
            continue
        return EXIT_SETUP_ERROR
    if any(check["status"] == "fail" for check in checks.values()):
        return EXIT_VIOLATIONS
    return EXIT_PASS


def finalize_report(report: Dict[str, Any]) -> Dict[str, Any]:
    checks = report["checks"]
    exit_code = compute_exit_code(checks)
    report["exit_code"] = exit_code
    report["ok"] = exit_code == EXIT_PASS
    report["summary"] = {
        "pass": sum(1 for check in checks.values() if check["status"] == "pass"),
        "fail": sum(1 for check in checks.values() if check["status"] == "fail"),
        "skipped": sum(1 for check in checks.values() if check["status"] == "skipped"),
        "error": sum(1 for check in checks.values() if check["status"] == "error"),
        "violations": sum(len(check["violations"]) for check in checks.values()),
    }
    return report


def run_audit(repo_root: str, base: Optional[str] = None, allow_frozen: bool = False) -> Dict[str, Any]:
    root = Path(repo_root).expanduser().resolve()
    checks: Dict[str, Dict[str, Any]] = {}
    report: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "repo_root": str(root),
        "base": base,
        "base_source": "explicit" if base else "none",
        "scan_scope": "unknown",
        "checks": checks,
    }

    try:
        validate_git_repository(root)
        resolved_base, base_source = resolve_base(base)
        report.update(base=resolved_base, base_source=base_source)
        require_clean_checkout(root)
        changes = git_changes(root, resolved_base)
        report["scan_scope"] = f"diff:{resolved_base}"
    except AuditSetupError as exc:
        for name in CHECK_NAMES:
            checks[name] = error_check(name, exc)
        return finalize_report(report)

    try:
        blobs = {path: oid for path, oid in changes.items() if oid is not None}
        checks.update(audit_content(root, blobs))
    except AuditSetupError as exc:
        checks["lf_bom"] = error_check("lf_bom", exc)
        checks["wording"] = error_check("wording", exc)

    checks["frozen_surfaces"] = audit_frozen_surfaces(changes, resolved_base, allow_frozen)

    try:
        checks["licenses"] = audit_licenses(root)
    except AuditSetupError as exc:
        checks["licenses"] = error_check("licenses", exc)

    try:
        checks["checker_digest"] = audit_checker_digest(root, resolved_base)
    except AuditSetupError as exc:
        checks["checker_digest"] = error_check("checker_digest", exc)

    return finalize_report(report)


def format_violation(violation: Dict[str, Any]) -> str:
    if "package" in violation:
        return f"{violation['package']}: {violation.get('license', 'None')}"
    path = violation.get("path", "UNKNOWN")
    line = violation.get("line")
    column = violation.get("column")
    location = path
    if line is not None:
        location += f":{line}"
        if column is not None:
            location += f":{column}"
    if violation.get("matched_term"):
        return f"{location}: {violation['matched_term']}"
    return f"{location}: {violation.get('message', violation.get('kind', 'violation'))}"


def render_text(report: Dict[str, Any]) -> str:
    exit_code = report["exit_code"]
    if exit_code == EXIT_PASS:
        outcome = "WAIVER" if report["summary"]["skipped"] else "PASS"
    elif exit_code == EXIT_VIOLATIONS:
        outcome = "FAIL"
    else:
        outcome = "ERROR"
    lines = [f"preflight-audit: {outcome} (exit {exit_code})"]
    lines.append(f"repo: {report['repo_root']}")
    lines.append(f"base: {report.get('base') or 'NONE'} ({report.get('base_source', 'none')}); scan scope: {report.get('scan_scope', 'unknown')}")
    for name in CHECK_NAMES:
        check = report["checks"][name]
        lines.append(f"{name}: {check['status'].upper()} - {check['detail']}")
        violations = check.get("violations", [])
        for violation in violations[:20]:
            lines.append(f"  {format_violation(violation)}")
        if len(violations) > 20:
            lines.append(f"  ... {len(violations) - 20} more violations; use --json for the complete report")
    summary = report["summary"]
    lines.append(
        "summary: "
        f"{summary['pass']} pass, {summary['fail']} fail, "
        f"{summary['skipped']} skipped, {summary['error']} error, "
        f"{summary['violations']} violations"
    )
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the offline QorHub pre-flight audit.",
    )
    parser.add_argument("--repo-root", default=".", help="repository root to audit (default: current directory)")
    parser.add_argument("--base", help="base revision for a clean checkout (default: origin/main)")
    parser.add_argument("--allow-frozen", action="store_true", help="acknowledge and skip the frozen-surface diff guard")
    parser.add_argument("--json", action="store_true", help="emit a machine-readable JSON report")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    report = run_audit(args.repo_root, base=args.base, allow_frozen=args.allow_frozen)
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    else:
        sys.stdout.write(render_text(report))
    return int(report["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
