"""Shared constants, ref names, key classes, and fail-closed errors for qorhub.forge."""

from __future__ import annotations

import re

REF_PREFIX = "refs/qorhub/"
REF_POLICY = "refs/qorhub/policy"
REF_LEDGER = "refs/qorhub/ledger"
REF_LESSONS = "refs/qorhub/lessons"
REF_TASKS_PREFIX = "refs/qorhub/tasks/"

ZERO_OID = "0" * 40
OID_RE = re.compile(r"\A[0-9a-f]{40}\Z")
KEY_ID_RE = re.compile(r"\Aed25519:[0-9a-f]{64}\Z")
SIG_HEX_RE = re.compile(r"\A[0-9a-f]{128}\Z")
TASK_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")

KEY_CLASSES: tuple[str, ...] = ("builder", "reviewer", "gatekeeper", "owner")

POLICY_SCHEMA = "qorhub.forge.policy.v0"
REVIEW_SCHEMA = "qorhub.forge.review.v0"
OWNER_PROMOTE_SCHEMA = "qorhub.forge.owner_promote.v0"
RECEIPT_SCHEMA = "qorhub.forge.receipt.v0"
TASK_SNAPSHOT_SCHEMA = "qorhub.forge.task_snapshot.v0"
LESSON_SCHEMA = "qorhub.forge.lesson.v0"

POLICY_DOMAIN = "qorhub.forge.policy.v0"
REVIEW_DOMAIN = "qorhub.forge.review.v0"
OWNER_PROMOTE_DOMAIN = "qorhub.forge.owner_promote.v0"
RECEIPT_DOMAIN = "qorhub.forge.receipt.v0"
TASK_SNAPSHOT_DOMAIN = "qorhub.forge.task_snapshot.v0"
LESSON_DOMAIN = "qorhub.forge.lesson.v0"

REF_NON_FAST_FORWARD = "REF_NON_FAST_FORWARD"
REF_DELETE_FORBIDDEN = "REF_DELETE_FORBIDDEN"
ROLE_KEY_MISMATCH = "ROLE_KEY_MISMATCH"
POLICY_INVALID = "POLICY_INVALID"
LOG_REPLAY_REJECTED = "LOG_REPLAY_REJECTED"
OWNER_APPROVAL_REQUIRED = "OWNER_APPROVAL_REQUIRED"
REVIEWER_APPROVAL_REQUIRED = "REVIEWER_APPROVAL_REQUIRED"
COMMIT_SHA_MISMATCH = "COMMIT_SHA_MISMATCH"
SIGNATURE_INVALID = "SIGNATURE_INVALID"
GIT_ERROR = "GIT_ERROR"
UPSTREAM_PUSH_FAILED = "UPSTREAM_PUSH_FAILED"


class ForgeError(RuntimeError):
    """Fail-closed error carrying an exact refusal code and CLI exit code."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        exit_code: int = 1,
        detail: dict | None = None,
    ) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.exit_code = int(exit_code)
        self.detail = detail or {}

    def to_dict(self) -> dict:
        out: dict = {
            "ok": False,
            "code": self.code,
            "message": self.message,
        }
        if self.detail:
            out["detail"] = self.detail
        return out
