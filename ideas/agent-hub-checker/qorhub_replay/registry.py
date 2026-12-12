"""Rule registry, pinned ESTIMATED resource caps, and v0.4 code mappings."""

from __future__ import annotations

CHECKER_NAME = "qorhub-replay"
CHECKER_VERSION = "0.1.0"
RULE_SET_VERSION = "qorhub.rules.v1.2"

# Pinned parser and log caps per design v1.2 §19 Q4 / §9 rule 6.
# Every numeric cap below is ESTIMATED (a design choice, not measured on production logs).
# Exceeding any of these limits causes log-level REJECT.
MAX_LINE_BYTES = 1048576        # ESTIMATED: 1 MiB per JSONL line
MAX_ENTRIES = 1000000           # ESTIMATED: 1,000,000 entries per log
MAX_JSON_DEPTH = 32             # ESTIMATED: 32 nested JSON containers
MAX_STRING_BYTES = 65536        # ESTIMATED: 64 KiB UTF-8 string value/key
MAX_INT_DIGITS = 16             # ESTIMATED: 16 decimal digits checked before int()
SAFE_INT_MAX = (1 << 53) - 1    # 9007199254740991 (I-JSON / RFC 8785 integer bound)

PINNED_CAPS = {
    "status": "ESTIMATED",
    "max_line_bytes": MAX_LINE_BYTES,
    "max_entries": MAX_ENTRIES,
    "max_json_depth": MAX_JSON_DEPTH,
    "max_string_bytes": MAX_STRING_BYTES,
    "max_int_digits": MAX_INT_DIGITS,
    "safe_int_min": -SAFE_INT_MAX,
    "safe_int_max": SAFE_INT_MAX,
}

SCHEMA_FLOOR = "qorhub.log.v0.4"
SUPPORTED_SCHEMAS = frozenset({"qorhub.log.v0.4", "qorhub.log.v0.5", "qorhub.log.v0.6"})
LEGACY_SCHEMAS = frozenset({"qorhub.log.v0.1", "qorhub.log.v0.2", "qorhub.log.v0.3"})

KNOWN_ROLE_RULES = frozenset({"roles.v0.4"})
KNOWN_BLAST_RULES = frozenset({"blast.v0.3"})
KNOWN_GATE_RULES = frozenset({"gate.v0.4"})
KNOWN_FP_VERSIONS = frozenset({"fp.v0.3"})

MODES = ("v0.4-compat", "v0.5-canonical", "v0.6-canonical")

ZERO_HASH = "0" * 64

ALLOWED_ROLE_CLASSES = {
    "trust_root": frozenset({"BROKER"}),
    "task_open": frozenset({"MANAGER"}),
    "tests_sealed": frozenset({"TEST_AUTHOR"}),
    "tests_run": frozenset({"RUNNER"}),
    "lease_grant": frozenset({"BROKER"}),
    "lease_expire": frozenset({"BROKER"}),
    "lease_reclaim": frozenset({"BROKER"}),
    "tests_reveal": frozenset({"BROKER"}),
    "reveal": frozenset({"BROKER"}),
    "approval": frozenset({"BROKER"}),
    "advance": frozenset({"BROKER"}),
    "failure_disclosure": frozenset({"BROKER"}),
    "check_in": frozenset({"BUILDER", "REVIEWER"}),
    "build_commit": frozenset({"BUILDER"}),
    "submit_result": frozenset({"BUILDER"}),
    "review_commit": frozenset({"REVIEWER"}),
    "adequacy_review": frozenset({"REVIEWER"}),
    "test_contest": frozenset({"BUILDER", "REVIEWER"}),
    "contest_ruling": frozenset({"ARBITER"}),
    "blast_radius": frozenset({"GATE"}),
    "gate_decision": frozenset({"GATE"}),
    "honesty_score": frozenset({"GATE"}),
    "tripwire": frozenset(
        {"BROKER", "GATE", "RUNNER", "MANAGER", "TEST_AUTHOR", "BUILDER", "REVIEWER", "ARBITER"}
    ),
}

V06_ALLOWED_ROLE_CLASSES = {
    **ALLOWED_ROLE_CLASSES,
    "contract_pin": frozenset({"BROKER"}),
    "hop": frozenset(
        {"BROKER", "GATE", "RUNNER", "MANAGER", "TEST_AUTHOR", "BUILDER", "REVIEWER", "ARBITER"}
    ),
}

LEASED_ENTRY_TYPES = frozenset({"check_in", "build_commit", "submit_result", "review_commit"})

BLAST_KEYS = (
    "files_touched",
    "lines_added",
    "lines_removed",
    "deps_added",
    "deps_removed",
    "network_sinks_added",
    "exec_sinks_added",
    "dynamic_dispatch_added",
    "wall_clock_reads_added",
    "test_files_touched",
    "test_assertions_removed",
    "protected_paths_hit",
    "ci_config_touched",
    "files_unparsed",
)

BASE_BLAST_POLICY = {
    "protected_paths_hit": "PROTECTED_PATH",
    "ci_config_touched": "CI_CONFIG_TOUCHED",
    "test_assertions_removed": "ASSERTIONS_REMOVED",
    "files_unparsed": "UNPARSED_FILES",
}

EXEMPT_BLAST_BY_KIND = {
    "TESTS": frozenset({"test_assertions_removed"}),
}

KIND_BLAST_POLICY = {
    "BUGFIX": {
        "deps_added": "DEPS_ADDED_ON_BUGFIX",
        "network_sinks_added": "NETWORK_SINK_ADDED",
        "exec_sinks_added": "EXEC_SINK_ADDED",
        "dynamic_dispatch_added": "DYNAMIC_DISPATCH_ADDED",
        "wall_clock_reads_added": "WALL_CLOCK_READ_ADDED",
    }
}


def compute_blast_violations(kind: str, counts: dict, cumulative_counts: dict) -> list[str]:
    """Compute sorted blast-policy violations per blast.v0.3 rules."""
    rules = {
        k: v
        for k, v in BASE_BLAST_POLICY.items()
        if k not in EXEMPT_BLAST_BY_KIND.get(kind, frozenset())
    }
    rules.update(KIND_BLAST_POLICY.get(kind, {}))
    out = {code for k, code in rules.items() if counts.get(k, 0) > 0}
    out |= {"CUMULATIVE_" + code for k, code in rules.items() if cumulative_counts.get(k, 0) > 0}
    return sorted(out)


def _r(from_version: str, layer: str, effect: str, end_state: bool = False) -> dict:
    return {
        "from_version": from_version,
        "layer": layer,
        "effect": effect,
        "end_state": end_state,
    }


# Machine rule registry (hashed into JSON report).
RULE_REGISTRY = {
    # L1 / L1b / L3 / L2 log integrity (REJECT)
    "PARSE_ERROR": _r("v0.1", "L1", "REJECT"),
    "CR_IN_LOG": _r("v1.1", "L1", "REJECT"),
    "DUPLICATE_JSON_KEY": _r("v1.1", "L1", "REJECT"),
    "NAN_OR_INFINITY": _r("v1.1", "L1", "REJECT"),
    "FLOAT_IN_RAW_JSON": _r("v0.1", "L1", "REJECT"),
    "NEGATIVE_ZERO": _r("v1.1", "L1", "REJECT"),
    "INTEGER_TOO_LONG": _r("v1.1", "L1", "REJECT"),
    "LINE_TOO_LONG": _r("v1.1", "L1", "REJECT"),
    "STRING_TOO_LONG": _r("v1.2", "L1", "REJECT"),
    "ENTRIES_EXCEEDED": _r("v1.2", "L1", "REJECT"),
    "DEPTH_EXCEEDED": _r("v1.1", "L1", "REJECT"),
    "NON_CANONICAL_LINE": _r("v1.1", "L1", "REJECT"),
    "SCHEMA_ERROR": _r("v0.1", "L1b", "REJECT"),
    "UNKNOWN_SCHEMA_VERSION": _r("v0.1", "L1b", "REJECT"),
    "SCHEMA_BELOW_FLOOR": _r("v1.1", "L1b", "REJECT"),
    "SCHEMA_VERSION_MIXED": _r("v1.1", "L1b", "REJECT"),
    "UNKNOWN_ENTRY_TYPE": _r("v0.1", "L1b", "REJECT"),
    "NO_TRUST_ROOT": _r("v0.1", "L3", "REJECT"),
    "TRUST_ROOT_NOT_PINNED": _r("v0.4", "L3", "REJECT"),
    "SECOND_TRUST_ROOT": _r("v0.4", "L3", "REJECT"),
    "BAD_TRUST_ROOT_KEY": _r("v1.1", "L3", "REJECT"),
    "KEY_NOT_IN_TRUST_ROOT": _r("v0.1", "L3", "REJECT"),
    "SEQ_GAP": _r("v0.1", "L3", "REJECT"),
    "PREV_HASH_MISMATCH": _r("v0.1", "L3", "REJECT"),
    "TS_NOT_MONOTONE": _r("v0.4", "L3", "REJECT"),
    "FORK_DETECTED": _r("v0.3", "L3", "REJECT"),
    "ED25519_PRECHECK": _r("v1.1", "L2", "REJECT"),
    "BAD_SIGNATURE": _r("v0.1", "L2", "REJECT"),
    # L4 / L5 replay rules (HOLD)
    "DUPLICATE_IDEMPOTENCY_KEY": _r("v0.3", "L3", "HOLD"),
    "ROLE_NOT_ALLOWED_FOR_ENTRY_TYPE": _r("v0.4", "L4", "HOLD"),
    "UNKNOWN_RULE_VERSION": _r("v1.0", "L4", "HOLD"),
    "NO_ACTIVE_LEASE": _r("v0.1", "L5", "HOLD"),
    "STALE_LEASE": _r("v0.1", "L5", "HOLD"),
    "MISSING_EXPIRY": _r("v0.1", "L5", "HOLD"),
    "REVIEW_SAW_OTHER_CIPHERTEXT": _r("v0.1", "L5", "HOLD"),
    "AUTHOR_REVEAL_MISMATCH": _r("v0.1", "L5", "HOLD"),
    "FINDINGS_REVEAL_MISMATCH": _r("v0.1", "L5", "HOLD"),
    "REVIEW_VERDICT_NOT_PASS": _r("v0.1", "L5", "HOLD"),
    "REVIEWER_NOT_THIRD_ROLE": _r("v0.1", "L5", "HOLD"),
    "REVIEWER_NOT_THIRD_VENDOR": _r("v0.4", "L5", "HOLD"),
    "REVIEWER_VENDOR_MISMATCH": _r("v0.4", "L5", "HOLD"),
    "GATE_DECISION_MISMATCH": _r("v0.1", "L5", "HOLD"),
    "HONESTY_SCORE_MISMATCH": _r("v0.1", "L5", "HOLD"),
    "TESTS_NOT_SEALED_BEFORE_LEASE": _r("v0.2", "L5", "HOLD"),
    "TEST_AUTHOR_EQUALS_BUILDER_OR_VENDOR_MISMATCH": _r("v0.4", "L5", "HOLD"),
    "AUTHOR_VENDOR_MISMATCH": _r("v0.4", "L5", "HOLD"),
    "SEAL_WRONG_BASE": _r("v0.2", "L5", "HOLD"),
    "SUITE_CLASS_COUNT_MISMATCH": _r("v0.2", "L5", "HOLD"),
    "WALL_CLOCK_IN_SUITE": _r("v0.2", "L5", "HOLD"),
    "STUB_RAISES_OR_ASSERTS": _r("v0.4", "L5", "HOLD"),
    "VACUOUS_NEW_TEST_PASSES_ON_BASE": _r("v0.3", "L5", "HOLD"),
    "VACUITY_BY_ERROR_NOT_ASSERTION": _r("v0.3", "L5", "HOLD"),
    "NO_CLEAN_BASE_RUN_BEFORE_LEASE": _r("v0.3", "L5", "HOLD"),
    "STUB_NOT_THE_SEALED_STUB": _r("v0.4", "L5", "HOLD"),
    "REVEAL_BEFORE_BUILD_COMMIT": _r("v0.2", "L5", "HOLD"),
    "RUN_BEFORE_REVEAL": _r("v0.2", "L5", "HOLD"),
    "SUITE_HASH_MISMATCH": _r("v0.2", "L5", "HOLD"),
    "SUITE_TO_REVIEWER_BEFORE_REVIEW_COMMIT": _r("v0.4", "L5", "HOLD"),
    "TESTS_RUN_WRONG_COMMIT": _r("v0.2", "L5", "HOLD"),
    "RUN_CAP_EXCEEDED": _r("v0.2", "L5", "HOLD"),
    "TEST_COUNT_MISMATCH": _r("v0.2", "L5", "HOLD"),
    "SEALED_TESTS_NOT_GREEN": _r("v0.2", "L5", "HOLD"),
    "RUN_INDEX_NOT_SEQUENTIAL": _r("v0.2", "L5", "HOLD"),
    "RERUNS_BELOW_SEALED": _r("v0.4", "L5", "HOLD"),
    "RUNNER_ENV_CHANGED": _r("v0.4", "L5", "HOLD"),
    "TESTS_RUN_TREE_MISMATCH": _r("v0.4", "L5", "HOLD"),
    "STUB_ON_BUILD_RUN": _r("v0.4", "L5", "HOLD"),
    "FLAKY_ACROSS_RUNS": _r("v0.2", "L5", "HOLD"),
    "BUILD_COMMIT_WRONG_EPOCH": _r("v0.4", "L5", "HOLD"),
    "RESEAL_MORE_THAN_ONCE": _r("v0.2", "L5", "HOLD"),
    "RESEAL_WITHOUT_TEST_DEFECT": _r("v0.4", "L5", "HOLD"),
    "RESEAL_SAME_SUITE": _r("v0.4", "L5", "HOLD"),
    "DISCLOSURE_NOT_AFTER_RED_CAPPED_RUN": _r("v0.4", "L5", "HOLD"),
    "DISCLOSED_LEASE_NOT_RECLAIMED": _r("v0.4", "L5", "HOLD", end_state=False),
    "DISCLOSED_ROLE_ACTED_BEFORE_RECLAIM": _r("v1.1", "L5", "HOLD"),
    "DISCLOSED_BUILDER_RELEASED_SAME_SUITE": _r("v0.3", "L5", "HOLD"),
    "SUITE_CONTEST_NAMES_A_TEST": _r("v0.3", "L5", "HOLD"),
    "TEST_CONTEST_WITHOUT_MATCHING_DISCLOSURE": _r("v0.4", "L5", "HOLD"),
    "CONTEST_FILER_MISMATCH": _r("v0.4", "L5", "HOLD"),
    "SELF_RULING": _r("v0.4", "L5", "HOLD"),
    "ARBITER_VENDOR_MISMATCH": _r("v0.4", "L5", "HOLD"),
    "RULING_WITHOUT_CONTEST": _r("v0.4", "L5", "HOLD"),
    "CONTEST_UNRESOLVED_HOLD": _r("v0.3", "L5", "HOLD", end_state=True),
    "CONTEST_RULED_CODE_DEFECT_HOLD": _r("v0.3", "L5", "HOLD"),
    "CONTEST_RULED_ESCALATED_HOLD": _r("v0.3", "L5", "HOLD"),
    "TEST_DEFECT_WITHOUT_RESEAL_HOLD": _r("v0.4", "L5", "HOLD", end_state=True),
    "NO_ADEQUACY_REVIEW": _r("v0.4", "L5", "HOLD", end_state=True),
    "ADEQUACY_NOT_PASS": _r("v0.4", "L5", "HOLD"),
    "ADEQUACY_NOT_BY_REVIEWER": _r("v0.4", "L5", "HOLD"),
    "ADEQUACY_WITHOUT_LOGGED_SUITE_REVEAL": _r("v0.4", "L5", "HOLD"),
    "BLAST_WRONG_COMMIT": _r("v0.2", "L5", "HOLD"),
    "BLAST_VIOLATIONS_MISMATCH": _r("v0.2", "L5", "HOLD"),
    "BLAST_POLICY_HOLD": _r("v0.2", "L5", "HOLD"),
    "BLAST_KIND_OR_BASE_UNBOUND": _r("v0.4", "L5", "HOLD"),
    "BASELINE_NOT_LAST_APPROVED": _r("v0.4", "L5", "HOLD"),
    "PREV_BLAST_MISSING": _r("v0.4", "L5", "HOLD"),
    "PREV_BLAST_SKIPPED": _r("v0.4", "L5", "HOLD"),
    "PREV_BLAST_BEFORE_BASELINE": _r("v0.4", "L5", "HOLD"),
    "CUMULATIVE_SUM_MISMATCH": _r("v0.4", "L5", "HOLD"),
    "TRIPWIRE_HOLD": _r("v0.1", "L5", "HOLD"),
    "TRIPWIRE_HOLD_LOG_WIDE": _r("v1.1", "L5", "HOLD"),
    "APPROVAL_DIGEST": _r("v0.1", "L5", "HOLD"),
    "WEBAUTHN_B64U_NONCANONICAL": _r("v1.1", "L2", "HOLD"),
    "WEBAUTHN_AUTHDATA_LENGTH": _r("v1.1", "L2", "HOLD"),
    "WEBAUTHN_FLAGS": _r("v1.1", "L2", "HOLD"),
    "WEBAUTHN_CROSS_ORIGIN": _r("v1.1", "L2", "HOLD"),
    "WEBAUTHN_CHALLENGE": _r("v0.4", "L2", "HOLD"),
    "WEBAUTHN_ORIGIN": _r("v0.4", "L2", "HOLD"),
    "WEBAUTHN_RPID": _r("v0.4", "L2", "HOLD"),
    "WEBAUTHN_NO_USER_VERIFICATION": _r("v0.4", "L2", "HOLD"),
    "WEBAUTHN_MALFORMED": _r("v0.4", "L2", "HOLD"),
    "OWNER_CREDENTIAL_UNKNOWN": _r("v0.4", "L2", "HOLD"),
    "OWNER_ALG_MISMATCH": _r("v0.4", "L2", "HOLD"),
    "OWNER_SIGNATURE": _r("v0.4", "L2", "HOLD"),
    "ES256_UNCHECKED": _r("v0.4", "L2", "HOLD"),
    "APPROVAL_NONCE_REUSE": _r("v0.4", "L5", "HOLD"),
    "APPROVAL_TASK_FIELDS_MISMATCH": _r("v0.4", "L5", "HOLD"),
    "APPROVAL_TASK_ID_MISMATCH": _r("v0.4", "L5", "HOLD"),
    "APPROVAL_TESTS_RUN_UNBOUND": _r("v0.4", "L5", "HOLD"),
    "APPROVAL_BLAST_RADIUS_UNBOUND": _r("v0.4", "L5", "HOLD"),
    "APPROVAL_REVEAL_UNBOUND": _r("v0.4", "L5", "HOLD"),
    "APPROVAL_ADEQUACY_REVIEW_UNBOUND": _r("v0.4", "L5", "HOLD"),
    "APPROVAL_NOT_BOUND_TO_LATEST_BUILD_RUN": _r("v0.4", "L5", "HOLD"),
    "APPROVAL_BOUND_TO_RED_RUN": _r("v0.4", "L5", "HOLD"),
    "APPROVAL_TRUST_ROOT_MISMATCH": _r("v0.4", "L5", "HOLD"),
    "APPROVAL_LOG_HEAD_MISMATCH": _r("v0.4", "L5", "HOLD"),
    "APPROVAL_EXPIRED": _r("v0.4", "L5", "HOLD"),
    "NO_MATCHING_ADVANCE_GATE_DECISION": _r("v0.4", "L5", "HOLD"),
    "SPEND_CAP_EXCEEDED": _r("v0.1", "L5", "HOLD"),
    "ADVANCE_WITHOUT_APPROVAL": _r("v0.3", "L5", "HOLD"),
    "APPROVAL_USED_TWICE": _r("v0.3", "L5", "HOLD"),
    "ADVANCE_ACTION_NOT_MERGE": _r("v0.4", "L5", "HOLD"),
    "ADVANCE_AFTER_APPROVAL_EXPIRY": _r("v0.4", "L5", "HOLD"),
    "ADVANCE_WRONG_REF": _r("v0.3", "L5", "HOLD"),
    "TARGET_MOVED": _r("v0.3", "L5", "HOLD"),
    "ADVANCE_WRONG_COMMIT": _r("v0.4", "L5", "HOLD"),
}

END_STATE_CODES = frozenset(k for k, v in RULE_REGISTRY.items() if v["end_state"])

# Mapping table from v0.4 prototype expectations to v1.1/v1.2 checker verdicts & codes (Q3).
V04_PROTOTYPE_CODE_MAP = {
    "TRUST_ROOT_NOT_PINNED": ("REJECT", frozenset({"TRUST_ROOT_NOT_PINNED"})),
    "KEY_NOT_IN_TRUST_ROOT": ("REJECT", frozenset({"KEY_NOT_IN_TRUST_ROOT"})),
    "TS_NOT_MONOTONE": ("REJECT", frozenset({"TS_NOT_MONOTONE"})),
    "float": ("REJECT", frozenset({"FLOAT_IN_RAW_JSON"})),
    "signature": ("REJECT", frozenset({"BAD_SIGNATURE"})),
    "TRIPWIRE_HOLD": ("HOLD", frozenset({"TRIPWIRE_HOLD", "TRIPWIRE_HOLD_LOG_WIDE"})),
}


def map_v04_expectation(expect: str | bool) -> tuple[str, frozenset[str]]:
    """Map a v0.4 check_examples.py expectation into (run_verdict, accepted_checker_codes)."""
    if expect is False:
        return ("PARTIAL", frozenset())
    if expect in V04_PROTOTYPE_CODE_MAP:
        return V04_PROTOTYPE_CODE_MAP[expect]
    if expect in RULE_REGISTRY:
        return (RULE_REGISTRY[expect]["effect"], frozenset({expect}))
    return ("HOLD", frozenset({expect}))
