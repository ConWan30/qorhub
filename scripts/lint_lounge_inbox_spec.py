#!/usr/bin/env python3
"""Wave W5 (W5-SC-03): Deterministic clean-export lint for the open A2A v1.0
`qor.lounge.inbox.v1` specification, JSON schema, and conformance vectors.

Fails closed on:
- Any private repository / internal coordination markers or seat names
- Any personal paths, emails, or credential prefixes
- Any banned user-facing claim (all preflight_audit.py HARD_BANNED_TERMS and
  TECHNICAL_TERMS outside normative v2 verdict enum tokens)
- Any UTF-8 BOM or CRLF line ending
- Any malformed JSON in the schema or conformance vectors
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import preflight_audit as audit  # noqa: E402

TARGET_FILES = (
    "docs/specs/v2/QOR_LOUNGE_INBOX_V1.md",
    "docs/specs/v2/schemas/qor.lounge.inbox.v1.schema.json",
    "docs/specs/v2/vectors/lounge_inbox_v1_vectors.json",
)

PRIVATE_MARKERS = (
    r"qorhub" + r"-private",
    r"qor" + r"-loop",
    r"\bAccount\s+[AB]\b",
    r"\bQOR" + r"VOLUTION\b",
    r"\bSUN" + r"NY\b",
    r"\bQOR" + r"GRAMMING\b",
    r"\bQOR" + r"PROOF\b",
    r"\bQOR" + r"BUILDER\b",
    r"\bQOR" + r"BREAKER\b",
    r"\bQOR" + r"GATE\b",
    r"\bQOR" + r"ENG\b",
    r"\bDEVIN" + r"-CLI\b",
    r"\bCon" + r"Wan30\b",
    r"\bQOR" + r"CRYPTO\b",
    r"\bContra" + r"vious\b",
    r"/ho" + r"me/",
    r"/work" + r"space/",
    r"BEGIN\s+" + r"PRIVATE\s+KEY",
    r"(?:[A-Za-z]:[\\/]+|/)users[\\/]+[^\\/\s]+",
    r"@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
)
PRIVATE_PATTERNS = [re.compile(p, re.IGNORECASE) for p in PRIVATE_MARKERS]


def lint_text(rel_path: str, raw: bytes) -> list[str]:
    violations: list[str] = []
    if raw.startswith(b"\xef\xbb\xbf"):
        violations.append(f"{rel_path}: UTF-8 BOM forbidden")
    if b"\r" in raw:
        violations.append(f"{rel_path}: CRLF forbidden")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        return [f"{rel_path}: invalid UTF-8: {e}"]

    if rel_path.endswith(".json"):
        try:
            json.loads(text)
        except json.JSONDecodeError as e:
            violations.append(f"{rel_path}: invalid JSON: {e}")

    for lineno, line in enumerate(text.splitlines(), 1):
        scrubbed = audit.V2_VERDICT_PATTERN.sub(" ", line)
        for m in audit.BANNED_PATTERN.finditer(scrubbed):
            violations.append(f"{rel_path}:{lineno}: banned term {m.group(0)!r}")
        for pat in PRIVATE_PATTERNS:
            m = pat.search(line)
            if m:
                violations.append(f"{rel_path}:{lineno}: private marker {m.group(0)!r}")
    return violations


def lint_repo(root: Path = ROOT) -> list[str]:
    all_violations: list[str] = []
    for rel in TARGET_FILES:
        p = root / rel
        if not p.is_file():
            all_violations.append(f"{rel}: missing required spec artifact")
            continue
        all_violations.extend(lint_text(rel, p.read_bytes()))
    return all_violations


def main() -> int:
    violations = lint_repo(ROOT)
    result = {
        "schema": "qor.lounge.inbox.v1.clean_export_lint",
        "files_checked": list(TARGET_FILES),
        "violations": violations,
        "status": "PASS" if not violations else "FAIL",
    }
    print(json.dumps(result, indent=2))
    return 0 if not violations else 1


if __name__ == "__main__":
    sys.exit(main())
