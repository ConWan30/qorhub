"""Shared constants, suite registry, verdict enum, and refusal codes for qorhub_pq."""

from __future__ import annotations

import re
from dataclasses import dataclass

LOG_SCHEMA_V07 = "qorhub.log.v0.7"
LOG_SIGN_DOMAIN = b"qorhub.log.v0.7\x00"
KEYID_DOMAIN = "qorhub.keyid.v1"
ALG_POLICY_SCHEMA = "qorhub.alg_policy.v0"
VECTORS_SCHEMA = "qorhub.pq_vectors.v0"
VECTORS_RESULT_SCHEMA = "qorhub.pq_vectors.result.v0"
BYTE_RULE_ID = "jcs-strict-v1"

# U0 7-value verdict enum (no new verdict values permitted)
VERDICTS: tuple[str, ...] = (
    "ACCEPT",
    "HOLD",
    "REFUSE",
    "REJECT",
    "INCOMPLETE",
    "PARTIAL",
    "ERROR",
)
VERDICT_SET: frozenset[str] = frozenset(VERDICTS)
PASS_VERDICT = "ACCEPT"


def is_pass_verdict(verdict: object) -> bool:
    """Return True strictly when verdict equals ACCEPT."""
    return isinstance(verdict, str) and verdict == PASS_VERDICT


SAFE_INT_MAX = (1 << 53) - 1
MAX_JSON_DEPTH = 32
MAX_STRING_BYTES = 131072
MAX_INT_DIGITS = 16

SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
LOWER_HEX_RE = re.compile(r"\A[0-9a-f]+\Z")

# Component primitive byte sizes (measured against RFC 8032, FIPS 204, FIPS 205)
COMPONENT_RAW_PUB_BYTES: dict[str, int] = {
    "ed25519": 32,
    "mldsa65": 1952,
    "mldsa87": 2592,
    "slhdsa-shake-192s": 48,
    "slhdsa-shake-256s": 64,
}

COMPONENT_RAW_SIG_BYTES: dict[str, int] = {
    "ed25519": 64,
    "mldsa65": 3309,
    "mldsa87": 4627,
    "slhdsa-shake-192s": 16224,
    "slhdsa-shake-256s": 29792,
}

PQ_COMPONENT_ALGS: frozenset[str] = frozenset(
    {"mldsa65", "mldsa87", "slhdsa-shake-192s", "slhdsa-shake-256s"}
)


@dataclass(frozen=True)
class SuiteSpec:
    name: str
    components: tuple[str, ...]
    suite_class: str  # "C" (classical), "H" (hybrid), "P" (pq-only)
    rank: int  # 0=C, 1=H, 2=P
    fingerprint_based: bool


PQ_SUITES: dict[str, SuiteSpec] = {
    "ed25519": SuiteSpec("ed25519", ("ed25519",), "C", 0, False),
    "mldsa65": SuiteSpec("mldsa65", ("mldsa65",), "P", 2, True),
    "mldsa87": SuiteSpec("mldsa87", ("mldsa87",), "P", 2, True),
    "slhdsa-shake-192s": SuiteSpec("slhdsa-shake-192s", ("slhdsa-shake-192s",), "P", 2, True),
    "slhdsa-shake-256s": SuiteSpec("slhdsa-shake-256s", ("slhdsa-shake-256s",), "P", 2, True),
    "ed25519+mldsa65": SuiteSpec("ed25519+mldsa65", ("ed25519", "mldsa65"), "H", 1, True),
    "mldsa87+slhdsa-shake-256s": SuiteSpec(
        "mldsa87+slhdsa-shake-256s", ("mldsa87", "slhdsa-shake-256s"), "P", 2, True
    ),
}

PQ_PHASES: dict[str, int] = {
    "classical": 0,
    "hybrid": 1,
    "pq-only": 2,
}

OWNER_CLASSES: dict[str, int] = {
    "OWNER_CLASSICAL": 0,
    "OWNER_PQ_VIA_BROKER": 1,
    "OWNER_PQ_NATIVE": 2,
}

# U0 shared strict-JCS and vector codes
FLOAT_FORBIDDEN = "FLOAT_FORBIDDEN"
CR_FORBIDDEN = "CR_FORBIDDEN"
BOM_FORBIDDEN = "BOM_FORBIDDEN"
DUPLICATE_KEY = "DUPLICATE_KEY"
NON_CANONICAL_BYTES = "NON_CANONICAL_BYTES"
BAD_KEY_ID = "BAD_KEY_ID"
JSON_PARSE_ERROR = "JSON_PARSE_ERROR"
INT_OUT_OF_RANGE = "INT_OUT_OF_RANGE"
NEGATIVE_ZERO_FORBIDDEN = "NEGATIVE_ZERO_FORBIDDEN"
NAN_OR_INFINITY_FORBIDDEN = "NAN_OR_INFINITY_FORBIDDEN"
VECTORS_MISMATCH = "VECTORS_MISMATCH"
CONTRACT_SCHEMA_INVALID = "CONTRACT_SCHEMA_INVALID"

# v0.7 PQ transition refusal codes
PQ_DOWNGRADE = "PQ_DOWNGRADE"
PQ_SIG_STRIPPED = "PQ_SIG_STRIPPED"
PQ_SIG_SET_MISMATCH = "PQ_SIG_SET_MISMATCH"
PQ_SIG_INVALID = "PQ_SIG_INVALID"
PQ_POLICY_MISMATCH = "PQ_POLICY_MISMATCH"
PQ_POLICY_INVALID = "PQ_POLICY_INVALID"
PQ_POLICY_LOOSENED = "PQ_POLICY_LOOSENED"
PQ_ALG_NOT_ALLOWED = "PQ_ALG_NOT_ALLOWED"
PQ_KEY_FINGERPRINT_MISMATCH = "PQ_KEY_FINGERPRINT_MISMATCH"
PQ_OWNER_CLASS_BELOW_POLICY = "PQ_OWNER_CLASS_BELOW_POLICY"
PQ_SEAL_MISSING = "PQ_SEAL_MISSING"
PQ_VERIFIER_UNAVAILABLE = "PQ_VERIFIER_UNAVAILABLE"

CODE_TO_VERDICT: dict[str, str] = {
    "OK": "ACCEPT",
    FLOAT_FORBIDDEN: "REFUSE",
    CR_FORBIDDEN: "REFUSE",
    BOM_FORBIDDEN: "REFUSE",
    DUPLICATE_KEY: "REFUSE",
    NON_CANONICAL_BYTES: "REFUSE",
    BAD_KEY_ID: "REFUSE",
    JSON_PARSE_ERROR: "REFUSE",
    INT_OUT_OF_RANGE: "REFUSE",
    NEGATIVE_ZERO_FORBIDDEN: "REFUSE",
    NAN_OR_INFINITY_FORBIDDEN: "REFUSE",
    CONTRACT_SCHEMA_INVALID: "REFUSE",
    VECTORS_MISMATCH: "REJECT",
    PQ_DOWNGRADE: "REJECT",
    PQ_SIG_STRIPPED: "REJECT",
    PQ_SIG_SET_MISMATCH: "REJECT",
    PQ_SIG_INVALID: "REJECT",
    PQ_POLICY_MISMATCH: "REJECT",
    PQ_POLICY_INVALID: "REJECT",
    PQ_POLICY_LOOSENED: "REJECT",
    PQ_ALG_NOT_ALLOWED: "REJECT",
    PQ_KEY_FINGERPRINT_MISMATCH: "REJECT",
    PQ_OWNER_CLASS_BELOW_POLICY: "REJECT",
    PQ_SEAL_MISSING: "INCOMPLETE",
    PQ_VERIFIER_UNAVAILABLE: "ERROR",
}

ALL_PQ_ERROR_CODES: frozenset[str] = frozenset(k for k in CODE_TO_VERDICT if k != "OK")


def verdict_for_code(code: str) -> str:
    """Map a named refusal code to the U0 7-value verdict enum (fail closed to ERROR)."""
    return CODE_TO_VERDICT.get(code, "ERROR")


class PQError(ValueError):
    """Structured fail-closed error for v0.7 PQ checks."""

    def __init__(self, code: str, field_path: str, message: str):
        super().__init__(f"{code} ({field_path or '/'}): {message}")
        self.code = code
        self.field_path = field_path
        self.message = message
        self.verdict = verdict_for_code(code)
