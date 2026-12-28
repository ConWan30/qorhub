"""Single source of truth for Phase 4 Gate 4 job matrix and fail-closed validation.

Standard library only. Enforces strict schema, type, exit-code, digest,
and replay-vs-continuous-fuzz separation so missing, malformed, or
contradictory artifacts always fail closed with a nonzero exit code.
"""

from __future__ import annotations

import hashlib
import math
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCHEMA_VERSION = "qorhub-phase4-safety/v1"
JOB_SCHEMA_VERSION = "qorhub-phase4-safety-job/v1"

PINNED_NIGHTLY_TOOLCHAIN = "nightly-2026-11-25"
PINNED_STABLE_TOOLCHAIN = "stable"
DEFAULT_FUZZ_SEED = 1364152882  # 0x514F5232 ("QOR2")
DEFAULT_FUZZ_MAX_TOTAL_TIME_SECS = 60
CI_FUZZ_MAX_TOTAL_TIME_SECS = 300

EXIT_PASS = 0
EXIT_GATE_FAIL = 1
EXIT_ARTIFACT_ERROR = 2

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
PINNED_NIGHTLY_RE = re.compile(r"^nightly-\d{4}-\d{2}-\d{2}$")

VALID_STATUSES = frozenset({"PASS", "FAIL", "UNMEASURED"})
VALID_CATEGORIES = frozenset(
    {
        "deterministic_replay",
        "continuous_fuzz",
        "miri",
        "sanitizer",
        "wasm_zeroization",
    }
)

SUPPORTED_MIRI_CRATES: Tuple[str, ...] = (
    "qor-verify-core",
    "qor-lounge-a2a",
)

UNSUPPORTED_MIRI_PATHS: Dict[str, str] = {
    "qor-verify-c": "UNMEASURED under Miri: C99 FFI cdylib boundary uses extern C symbols",
    "qor-verify-py": "UNMEASURED under Miri: PyO3 cdylib links CPython C API",
    "qor-verify-wasm": "UNMEASURED under Miri: wasm-bindgen targets wasm32-unknown-unknown host imports",
    "qor-witnessd": "UNMEASURED under Miri: Linux/Windows OS sandbox syscalls and hardware TPM/CNG FFI",
    "qorlounge-d": "UNMEASURED under Miri: links C libsqlite3 via rusqlite FFI",
    "qorlounge-mcp": "UNMEASURED under Miri: depends on qorlounge-d C libsqlite3 FFI",
    "qor-mcp-proxy": "UNMEASURED under Miri: spawns subprocesses and uses OS IPC sockets",
}

ASAN_LSAN_CRATES: Tuple[str, ...] = (
    "qor-verify-core",
    "qor_core",
    "qor-lounge-a2a",
    "qorlounge-d",
)

JOB_SPECS: Dict[str, Dict[str, Any]] = {
    "deterministic_replay_10k": {
        "category": "deterministic_replay",
        "satisfies_continuous_fuzz": False,
        "description": "Deterministic 10,000-input corpus replay (distinct from continuous fuzzing)",
        "crate": "qor-verify-core",
    },
    "continuous_fuzz_jcs_v2": {
        "category": "continuous_fuzz",
        "satisfies_continuous_fuzz": True,
        "target": "fuzz_jcs_v2",
        "fuzz_dir": "crates/qor-verify-core/fuzz",
        "corpus_dir": "crates/qor-verify-core/fuzz/corpus/fuzz_jcs_v2",
        "description": "Continuous bounded libFuzzer target for Qor-JCS-v2 parser/canonicalizer",
    },
    "continuous_fuzz_dsse_v2": {
        "category": "continuous_fuzz",
        "satisfies_continuous_fuzz": True,
        "target": "fuzz_dsse_v2",
        "fuzz_dir": "crates/qor-verify-core/fuzz",
        "corpus_dir": "crates/qor-verify-core/fuzz/corpus/fuzz_dsse_v2",
        "description": "Continuous bounded libFuzzer target for DSSE-v2 PAE/envelope parser",
    },
    "continuous_fuzz_kel_v2": {
        "category": "continuous_fuzz",
        "satisfies_continuous_fuzz": True,
        "target": "fuzz_kel_v2",
        "fuzz_dir": "crates/qor-verify-core/fuzz",
        "corpus_dir": "crates/qor-verify-core/fuzz/corpus/fuzz_kel_v2",
        "description": "Continuous bounded libFuzzer target for KERI KEL v2 parser",
    },
    "continuous_fuzz_session_v2": {
        "category": "continuous_fuzz",
        "satisfies_continuous_fuzz": True,
        "target": "fuzz_session_v2",
        "fuzz_dir": "crates/qor-verify-core/fuzz",
        "corpus_dir": "crates/qor-verify-core/fuzz/corpus/fuzz_session_v2",
        "description": "Continuous bounded libFuzzer target for session v2 parser",
    },
    "continuous_fuzz_cbor_cose_v2": {
        "category": "continuous_fuzz",
        "satisfies_continuous_fuzz": True,
        "target": "fuzz_cbor_cose_v2",
        "fuzz_dir": "crates/qor-verify-core/fuzz",
        "corpus_dir": "crates/qor-verify-core/fuzz/corpus/fuzz_cbor_cose_v2",
        "description": "Continuous bounded libFuzzer target for CBOR/COSE (RFC 9942/9995) parsers",
    },
    "continuous_fuzz_c2sp_v2": {
        "category": "continuous_fuzz",
        "satisfies_continuous_fuzz": True,
        "target": "fuzz_c2sp_v2",
        "fuzz_dir": "crates/qor-verify-core/fuzz",
        "corpus_dir": "crates/qor-verify-core/fuzz/corpus/fuzz_c2sp_v2",
        "description": "Continuous bounded libFuzzer target for C2SP tlog-checkpoint/cosignature v1.1.0",
    },
    "continuous_fuzz_a2a_v1": {
        "category": "continuous_fuzz",
        "satisfies_continuous_fuzz": True,
        "target": "fuzz_a2a_v1",
        "fuzz_dir": "crates/qor-lounge-a2a/fuzz",
        "corpus_dir": "crates/qor-lounge-a2a/fuzz/corpus/fuzz_a2a_v1",
        "description": "Continuous bounded libFuzzer target for QorLounge A2A v1.0 governance parsers",
    },
    "miri_core_lib": {
        "category": "miri",
        "satisfies_continuous_fuzz": False,
        "crate": "qor-verify-core",
        "cargo_args": ("--lib",),
        "description": "Miri undefined-behavior check on qor-verify-core unit tests (--lib)",
    },
    "miri_core_parsers": {
        "category": "miri",
        "satisfies_continuous_fuzz": False,
        "crate": "qor-verify-core",
        "cargo_args": (
            "--test", "jcs",
            "--test", "jcs_dsse_v2",
            "--test", "conformance",
            "--test", "vectors",
            "--test", "fuzz_corpus_replay",
            "--test", "hash_stamp_v1",
            "--test", "adversarial_v1",
        ),
        "description": "Miri undefined-behavior check on qor-verify-core parser, corpus replay, and adversarial v1 tests",
    },
    "miri_core_v1_artifacts": {
        "category": "miri",
        "satisfies_continuous_fuzz": False,
        "crate": "qor-verify-core",
        "cargo_args": (
            "--test", "chain",
            "--test", "witness_v0",
            "--test", "sidecar_v1",
            "--test", "bundle_v1",
            "--test", "bundle_v2",
        ),
        "description": "Miri undefined-behavior check on qor-verify-core chain, witness, sidecar, and bundle tests",
    },
    "miri_core_v2_crypto": {
        "category": "miri",
        "satisfies_continuous_fuzz": False,
        "crate": "qor-verify-core",
        "cargo_args": (
            "--test", "pq_crypto_v2",
            "--test", "anchor_v2_tests",
        ),
        "description": "Miri undefined-behavior check on qor-verify-core v2 PQ crypto and anchor tests",
    },
    "miri_core_conformance": {
        "category": "miri",
        "satisfies_continuous_fuzz": False,
        "crate": "qor-verify-core",
        "cargo_args": (
            "--test", "conformance_v2",
            "--test", "phase4_parity",
        ),
        "description": "Miri undefined-behavior check on qor-verify-core v2 conformance and parity tests",
    },
    "miri_core_stark": {
        "category": "miri",
        "satisfies_continuous_fuzz": False,
        "crate": "qor-verify-core",
        "cargo_args": ("--test", "stark_policy_v2_tests",),
        "description": "Miri undefined-behavior check on qor-verify-core STARK policy v2 tests",
    },
    "miri_core_sd_jwt": {
        "category": "miri",
        "satisfies_continuous_fuzz": False,
        "crate": "qor-verify-core",
        "cargo_args": (
            "--test", "sd_jwt_v2",
            "--test", "wave_w1_outbox_spine",
        ),
        "description": "Miri undefined-behavior check on qor-verify-core SD-JWT v2 and outbox spine tests",
    },
    "miri_a2a_ext": {
        "category": "miri",
        "satisfies_continuous_fuzz": False,
        "crate": "qor-lounge-a2a",
        "cargo_args": (
            "--lib",
            "--test", "extension_tests",
            "--test", "outbox_tests",
        ),
        "description": "Miri undefined-behavior check on qor-lounge-a2a unit, extension, and outbox tests",
    },
    "miri_a2a_taint": {
        "category": "miri",
        "satisfies_continuous_fuzz": False,
        "crate": "qor-lounge-a2a",
        "cargo_args": (
            "--test", "swarm_taint_tests",
            "--test", "w4_sc01_02_03_dual_plane_taint",
        ),
        "description": "Miri undefined-behavior check on qor-lounge-a2a swarm and dual-plane taint tests",
    },
    "miri_a2a_sod_gate": {
        "category": "miri",
        "satisfies_continuous_fuzz": False,
        "crate": "qor-lounge-a2a",
        "cargo_args": (
            "--test", "sod_gate_tests",
            "--test", "w3_sc03_sod_mandate_chain",
        ),
        "description": "Miri undefined-behavior check on qor-lounge-a2a SoD gate and mandate chain tests",
    },
    "asan_lsan_native_ffi": {
        "category": "sanitizer",
        "satisfies_continuous_fuzz": False,
        "description": "AddressSanitizer + LeakSanitizer on native and FFI test suites",
    },
    "wasm_zeroization_scan": {
        "category": "wasm_zeroization",
        "satisfies_continuous_fuzz": False,
        "description": "Wasm linear-memory zeroization scan confirming zero residual canary bytes",
    },
}

REQUIRED_JOB_IDS: Tuple[str, ...] = tuple(JOB_SPECS.keys())
CONTINUOUS_FUZZ_JOB_IDS: Tuple[str, ...] = tuple(
    job_id
    for job_id, spec in JOB_SPECS.items()
    if spec["category"] == "continuous_fuzz"
)
MIRI_JOB_IDS: Tuple[str, ...] = tuple(
    job_id
    for job_id, spec in JOB_SPECS.items()
    if spec["category"] == "miri"
)


class Phase4SafetyError(Exception):
    """Base typed exception with explicit machine-readable error and exit codes."""

    def __init__(self, error_code: str, message: str, exit_code: int = EXIT_ARTIFACT_ERROR):
        super().__init__(message)
        self.error_code = error_code
        self.exit_code = exit_code


class ArtifactValidationError(Phase4SafetyError):
    """Raised when a job artifact is malformed or violates type/schema rules."""


class MissingRequiredJobError(ArtifactValidationError):
    """Raised when one or more required Gate 4 jobs are absent from aggregation."""

    def __init__(self, missing_jobs: Sequence[str]):
        self.missing_jobs = tuple(sorted(missing_jobs))
        super().__init__(
            "MISSING_REQUIRED_JOB",
            f"missing required Gate 4 job(s): {', '.join(self.missing_jobs)}",
            EXIT_ARTIFACT_ERROR,
        )


class ContradictoryArtifactError(ArtifactValidationError):
    """Raised when an artifact's fields contradict its claimed status or category."""


class DigestMismatchError(ArtifactValidationError):
    """Raised when a log file's recomputed SHA-256 differs from its declared digest."""

    def __init__(self, job_id: str, expected: str, actual: str):
        self.job_id = job_id
        self.expected = expected
        self.actual = actual
        super().__init__(
            "DIGEST_MISMATCH",
            f"job {job_id}: log SHA-256 mismatch (declared {expected}, actual {actual})",
            EXIT_ARTIFACT_ERROR,
        )


class SetupError(Phase4SafetyError):
    """Raised on invalid CLI arguments or unreadable artifact directories."""

    def __init__(self, message: str):
        super().__init__("SETUP_ERROR", message, EXIT_ARTIFACT_ERROR)


def is_strict_int(value: Any) -> bool:
    """True only for an int that is not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_strict_number(value: Any) -> bool:
    """True only for a finite int or float that is not a bool."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    return False


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _validate_safe_relpath(relpath: Any, job_id: str) -> Path:
    if not isinstance(relpath, str) or not relpath.strip():
        raise ArtifactValidationError(
            "INVALID_FIELD_TYPE",
            f"job {job_id}: log_file must be a non-empty relative path string",
        )
    if relpath.startswith("/") or "\\" in relpath:
        raise ArtifactValidationError(
            "UNSAFE_LOG_PATH",
            f"job {job_id}: log_file must be a relative POSIX path: {relpath!r}",
        )
    candidate = Path(relpath)
    if ".." in candidate.parts or candidate.is_absolute():
        raise ArtifactValidationError(
            "UNSAFE_LOG_PATH",
            f"job {job_id}: log_file must not traverse parent directories: {relpath!r}",
        )
    return candidate


def validate_job_artifact(
    artifact: Any,
    artifact_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Validate a single job artifact fail-closed.

    Checks exact types, status/exit-code/counter consistency, replay vs
    continuous-fuzz separation, pinned toolchains, and (when artifact_dir
    is supplied) on-disk SHA-256 integrity of the job log file.
    """
    if not isinstance(artifact, dict):
        raise ArtifactValidationError(
            "INVALID_ARTIFACT_ROOT",
            f"job artifact must be a JSON object, got {type(artifact).__name__}",
        )

    if artifact.get("schema_version") != JOB_SCHEMA_VERSION:
        raise ArtifactValidationError(
            "INVALID_SCHEMA_VERSION",
            f"expected schema_version {JOB_SCHEMA_VERSION!r}, got {artifact.get('schema_version')!r}",
        )

    job_id = artifact.get("job_id")
    if not isinstance(job_id, str) or not job_id:
        raise ArtifactValidationError(
            "INVALID_FIELD_TYPE", "job_id must be a non-empty string"
        )
    if job_id not in JOB_SPECS:
        raise ArtifactValidationError(
            "UNKNOWN_JOB_ID", f"unknown Gate 4 job_id: {job_id!r}"
        )
    spec = JOB_SPECS[job_id]

    category = artifact.get("category")
    if category not in VALID_CATEGORIES:
        raise ArtifactValidationError(
            "INVALID_CATEGORY", f"job {job_id}: invalid category {category!r}"
        )
    if category != spec["category"]:
        raise ContradictoryArtifactError(
            "CATEGORY_MISMATCH",
            f"job {job_id}: category {category!r} contradicts expected {spec['category']!r}",
        )

    satisfies_cf = artifact.get("satisfies_continuous_fuzz")
    if not isinstance(satisfies_cf, bool):
        raise ArtifactValidationError(
            "INVALID_FIELD_TYPE",
            f"job {job_id}: satisfies_continuous_fuzz must be a bool",
        )
    if satisfies_cf is not spec["satisfies_continuous_fuzz"]:
        raise ContradictoryArtifactError(
            "REPLAY_CONTINUOUS_CONFLATION",
            f"job {job_id}: satisfies_continuous_fuzz={satisfies_cf} contradicts "
            f"expected {spec['satisfies_continuous_fuzz']} for category {category!r}",
        )

    status = artifact.get("status")
    if status not in VALID_STATUSES:
        raise ArtifactValidationError(
            "INVALID_STATUS",
            f"job {job_id}: status must be one of {sorted(VALID_STATUSES)}, got {status!r}",
        )

    command = artifact.get("command")
    if (
        not isinstance(command, list)
        or not command
        or not all(isinstance(part, str) and part != "" for part in command)
    ):
        raise ArtifactValidationError(
            "INVALID_FIELD_TYPE",
            f"job {job_id}: command must be a non-empty list of non-empty strings",
        )

    duration_secs = artifact.get("duration_secs")
    if not is_strict_number(duration_secs) or duration_secs < 0:
        raise ArtifactValidationError(
            "INVALID_FIELD_TYPE",
            f"job {job_id}: duration_secs must be a non-negative finite number",
        )

    tool_versions = artifact.get("tool_versions")
    if not isinstance(tool_versions, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in tool_versions.items()
    ):
        raise ArtifactValidationError(
            "INVALID_FIELD_TYPE",
            f"job {job_id}: tool_versions must be a string-to-string object",
        )

    toolchain = artifact.get("toolchain")
    if not isinstance(toolchain, str) or not toolchain.strip():
        raise ArtifactValidationError(
            "INVALID_FIELD_TYPE",
            f"job {job_id}: toolchain must be a non-empty string",
        )
    if category in {"continuous_fuzz", "miri", "sanitizer"}:
        if not PINNED_NIGHTLY_RE.match(toolchain):
            raise ArtifactValidationError(
                "UNPINNED_TOOLCHAIN",
                f"job {job_id}: toolchain {toolchain!r} must be a pinned nightly date "
                "(nightly-YYYY-MM-DD)",
            )

    if category == "continuous_fuzz":
        if artifact.get("target") != spec["target"]:
            raise ContradictoryArtifactError(
                "TARGET_MISMATCH",
                f"job {job_id}: target {artifact.get('target')!r} != {spec['target']!r}",
            )
        seed = artifact.get("seed")
        if not is_strict_int(seed) or seed < 0:
            raise ArtifactValidationError(
                "INVALID_FIELD_TYPE",
                f"job {job_id}: continuous_fuzz seed must be a non-negative integer",
            )
        max_time = artifact.get("max_total_time_secs")
        if not is_strict_int(max_time) or max_time < 1:
            raise ArtifactValidationError(
                "INVALID_FIELD_TYPE",
                f"job {job_id}: max_total_time_secs must be an integer >= 1",
            )

    counters: Dict[str, int] = {}
    for field in ("crashes", "sanitizer_errors", "leaks", "residual_secret_bytes"):
        val = artifact.get(field)
        if not is_strict_int(val) or val < 0:
            raise ArtifactValidationError(
                "INVALID_FIELD_TYPE",
                f"job {job_id}: {field} must be a non-negative integer",
            )
        counters[field] = val

    exit_code = artifact.get("exit_code")
    blocker = artifact.get("blocker")

    if status == "PASS":
        if not is_strict_int(exit_code) or exit_code != 0:
            raise ContradictoryArtifactError(
                "CONTRADICTORY_PASS_EXIT_CODE",
                f"job {job_id}: status PASS requires exit_code == 0, got {exit_code!r}",
            )
        for field, count in counters.items():
            if count != 0:
                raise ContradictoryArtifactError(
                    "CONTRADICTORY_PASS_COUNTER",
                    f"job {job_id}: status PASS requires {field} == 0, got {count}",
                )
        if blocker is not None:
            raise ContradictoryArtifactError(
                "CONTRADICTORY_PASS_BLOCKER",
                f"job {job_id}: status PASS must not set a blocker ({blocker!r})",
            )
    elif status == "FAIL":
        if not is_strict_int(exit_code):
            raise ArtifactValidationError(
                "INVALID_FIELD_TYPE",
                f"job {job_id}: status FAIL requires an integer exit_code, got {exit_code!r}",
            )
        has_nonzero_signal = exit_code != 0 or any(v > 0 for v in counters.values())
        if not has_nonzero_signal:
            raise ContradictoryArtifactError(
                "CONTRADICTORY_FAIL_CLEAN",
                f"job {job_id}: status FAIL with exit_code=0 and all error counters=0",
            )
    elif status == "UNMEASURED":
        if not isinstance(blocker, str) or not blocker.strip():
            raise ContradictoryArtifactError(
                "UNMEASURED_MISSING_BLOCKER",
                f"job {job_id}: status UNMEASURED requires a non-empty blocker string",
            )
        if exit_code is not None:
            raise ContradictoryArtifactError(
                "UNMEASURED_WITH_EXIT_CODE",
                f"job {job_id}: status UNMEASURED must have exit_code=null, got {exit_code!r}",
            )

    log_rel = _validate_safe_relpath(artifact.get("log_file"), job_id)
    log_sha256 = artifact.get("log_sha256")
    if not isinstance(log_sha256, str) or not HEX64_RE.match(log_sha256):
        raise ArtifactValidationError(
            "INVALID_DIGEST_FORMAT",
            f"job {job_id}: log_sha256 must be 64 lowercase hex characters",
        )

    if artifact_dir is not None:
        base_resolved = artifact_dir.resolve()
        log_path = (base_resolved / log_rel).resolve()
        try:
            log_path.relative_to(base_resolved)
        except ValueError as exc:
            raise ArtifactValidationError(
                "UNSAFE_LOG_PATH",
                f"job {job_id}: log_file escapes artifact directory",
            ) from exc
        if not log_path.is_file():
            raise ArtifactValidationError(
                "MISSING_LOG_FILE",
                f"job {job_id}: declared log_file does not exist: {log_rel}",
            )
        actual_digest = sha256_file(log_path)
        if actual_digest != log_sha256:
            raise DigestMismatchError(job_id, log_sha256, actual_digest)

    return artifact


def aggregate_results(
    job_artifacts: Sequence[Any],
    artifact_dir: Optional[Path] = None,
) -> Tuple[Dict[str, Any], int]:
    """Validate and aggregate all Gate 4 job artifacts fail-closed.

    Returns (summary, exit_code) where exit_code == 0 only when every
    required job is present, valid, and PASS. Missing, malformed,
    contradictory, or digest-mismatched artifacts raise a typed
    ArtifactValidationError (exit code 2). Valid FAIL or UNMEASURED
    jobs return exit_code == 1.
    """
    by_id: Dict[str, Dict[str, Any]] = {}
    for raw in job_artifacts:
        validated = validate_job_artifact(raw, artifact_dir=artifact_dir)
        job_id = validated["job_id"]
        if job_id in by_id:
            raise ArtifactValidationError(
                "DUPLICATE_JOB_ID", f"duplicate job artifact for {job_id!r}"
            )
        by_id[job_id] = validated

    missing = [jid for jid in REQUIRED_JOB_IDS if jid not in by_id]
    if missing:
        raise MissingRequiredJobError(missing)

    replay_job = by_id["deterministic_replay_10k"]
    continuous_jobs = [by_id[jid] for jid in CONTINUOUS_FUZZ_JOB_IDS]

    failed_jobs = [jid for jid in REQUIRED_JOB_IDS if by_id[jid]["status"] == "FAIL"]
    unmeasured_jobs = [
        jid for jid in REQUIRED_JOB_IDS if by_id[jid]["status"] == "UNMEASURED"
    ]
    passed_jobs = [jid for jid in REQUIRED_JOB_IDS if by_id[jid]["status"] == "PASS"]

    if failed_jobs:
        overall_status = "FAIL"
        exit_code = EXIT_GATE_FAIL
    elif unmeasured_jobs:
        overall_status = "UNMEASURED"
        exit_code = EXIT_GATE_FAIL
    else:
        overall_status = "PASS"
        exit_code = EXIT_PASS

    summary: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "pinned_nightly_toolchain": PINNED_NIGHTLY_TOOLCHAIN,
        "default_fuzz_seed": DEFAULT_FUZZ_SEED,
        "overall_status": overall_status,
        "exit_code": exit_code,
        "required_job_count": len(REQUIRED_JOB_IDS),
        "passed_jobs": passed_jobs,
        "failed_jobs": failed_jobs,
        "unmeasured_jobs": unmeasured_jobs,
        "deterministic_replay": {
            "job_id": replay_job["job_id"],
            "status": replay_job["status"],
            "satisfies_continuous_fuzz": False,
        },
        "continuous_fuzz": {
            "required_targets": [JOB_SPECS[j]["target"] for j in CONTINUOUS_FUZZ_JOB_IDS],
            "passed_count": sum(1 for j in continuous_jobs if j["status"] == "PASS"),
            "failed_count": sum(1 for j in continuous_jobs if j["status"] == "FAIL"),
            "unmeasured_count": sum(
                1 for j in continuous_jobs if j["status"] == "UNMEASURED"
            ),
        },
        "unsupported_miri_paths": UNSUPPORTED_MIRI_PATHS,
        "jobs": [by_id[jid] for jid in REQUIRED_JOB_IDS],
    }
    return summary, exit_code
