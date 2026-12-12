"""QorHub Phase 2 Option A Git gatekeeper overlay (T-0008)."""

from __future__ import annotations

from .constants import (
    COMMIT_SHA_MISMATCH,
    GIT_ERROR,
    KEY_CLASSES,
    LOG_REPLAY_REJECTED,
    OWNER_APPROVAL_REQUIRED,
    POLICY_INVALID,
    REF_DELETE_FORBIDDEN,
    REF_LEDGER,
    REF_LESSONS,
    REF_NON_FAST_FORWARD,
    REF_POLICY,
    REF_PREFIX,
    REF_TASKS_PREFIX,
    REVIEWER_APPROVAL_REQUIRED,
    ROLE_KEY_MISMATCH,
    SIGNATURE_INVALID,
    UPSTREAM_PUSH_FAILED,
    ZERO_OID,
    ForgeError,
)
from .gate import check_ref_updates, init_bare_gatekeeper, promote, verify_role_record
from .policy import build_signed_policy, load_and_verify_policy

__all__ = [
    "COMMIT_SHA_MISMATCH",
    "ForgeError",
    "GIT_ERROR",
    "KEY_CLASSES",
    "LOG_REPLAY_REJECTED",
    "OWNER_APPROVAL_REQUIRED",
    "POLICY_INVALID",
    "REF_DELETE_FORBIDDEN",
    "REF_LEDGER",
    "REF_LESSONS",
    "REF_NON_FAST_FORWARD",
    "REF_POLICY",
    "REF_PREFIX",
    "REF_TASKS_PREFIX",
    "REVIEWER_APPROVAL_REQUIRED",
    "ROLE_KEY_MISMATCH",
    "SIGNATURE_INVALID",
    "UPSTREAM_PUSH_FAILED",
    "ZERO_OID",
    "build_signed_policy",
    "check_ref_updates",
    "init_bare_gatekeeper",
    "load_and_verify_policy",
    "promote",
    "verify_role_record",
]
