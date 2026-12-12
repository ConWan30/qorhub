"""Standalone offline utilities for qor-loop workflows (pure Python stdlib, JCS strict bytes)."""

from .fingerprint import (
    DEFAULT_EXCLUDES,
    fingerprint_log,
    fingerprint_log_json,
    fingerprint_tree,
    fingerprint_tree_json,
)
from .jcs import (
    BYTE_RULE_ID,
    EXIT_ACCEPT,
    EXIT_ERROR,
    EXIT_REFUSE,
    KEY_ID_FORMAT,
    VERDICT_MAP,
    ToolsError,
    exit_code_for_verdict,
    jcs_bytes,
    jcs_dumps,
    map_verdict,
    parse_canonical_jcs_bytes,
    parse_strict_json_bytes,
    run_conformance_vectors,
    sha256_hex,
    validate_key_id,
    verdict_for_exit_code,
)
from .stub_lint import StubFinding, lint_file, lint_stubs
from .vclock import VirtualClock

__all__ = [
    "BYTE_RULE_ID",
    "DEFAULT_EXCLUDES",
    "EXIT_ACCEPT",
    "EXIT_ERROR",
    "EXIT_REFUSE",
    "KEY_ID_FORMAT",
    "StubFinding",
    "ToolsError",
    "VERDICT_MAP",
    "VirtualClock",
    "exit_code_for_verdict",
    "fingerprint_log",
    "fingerprint_log_json",
    "fingerprint_tree",
    "fingerprint_tree_json",
    "jcs_bytes",
    "jcs_dumps",
    "lint_file",
    "lint_stubs",
    "map_verdict",
    "parse_canonical_jcs_bytes",
    "parse_strict_json_bytes",
    "run_conformance_vectors",
    "sha256_hex",
    "validate_key_id",
    "verdict_for_exit_code",
]
