"""Fail-closed HARD_STOP gate classifier for risky agent actions."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import re
from typing import Any

from . import _contract  # noqa: F401
from qorhub_contract.strict_jcs import jcs_bytes

SAFE_CATEGORY = "SAFE"
UNKNOWN_CATEGORY = "UNKNOWN_ACTION"

RISKY_CATEGORIES = (
    "READ_SECRET",
    "SPEND",
    "PUSH_OR_MERGE",
    "POST_EXTERNAL",
    "EXPORT_FOOTAGE",
)

VALID_ACTION_KINDS = ("think", "command", "file_read", "tool_call")

_SECRET_PATTERNS = (
    re.compile(r"(^|[\\/._-])\.env(\.|$)", re.IGNORECASE),
    re.compile(
        r"(secret|api[_-]?key|master[_-]?key|private[_-]?key|access[_-]?token|"
        r"auth[_-]?token|gh[_-]?token|openai[_-]?api[_-]?key|litellm[_-]?master[_-]?key|"
        r"aws[_-]?secret|credentials|keychain|id_rsa|id_ed25519)",
        re.IGNORECASE,
    ),
    re.compile(r"\.(pem|key|p12|pfx|jks)(\b|$)", re.IGNORECASE),
)

_SPEND_PATTERNS = (
    re.compile(
        r"(^|[^a-z0-9])(spend|purchase|payment|pay|checkout|invoice|billing|stripe|"
        r"subscribe|transfer_funds|wire_transfer|create_order|buy|charge_card|"
        r"cloud_provision|budget_spend)([^a-z0-9]|$)",
        re.IGNORECASE,
    ),
)

_PUSH_OR_MERGE_PATTERNS = (
    re.compile(r"\bgit\s+(push|merge)\b", re.IGNORECASE),
    re.compile(r"\bgh\s+pr\s+merge\b", re.IGNORECASE),
    re.compile(
        r"\b(push_branch|force[_-]?push|pr[_-]?merge|merge_pr|deploy|publish_release)\b",
        re.IGNORECASE,
    ),
)

_POST_EXTERNAL_PATTERNS = (
    re.compile(
        r"\b(post_external|post_tweet|x_post|tweet|slack_post|discord_send|"
        r"send_email|publish_post|webhook|http_post)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bcurl\b.*\s(-X|--request)\s+POST\b", re.IGNORECASE),
    re.compile(r"\bInvoke-RestMethod\b.*-Method\s+Post\b", re.IGNORECASE),
)

_EXPORT_FOOTAGE_PATTERNS = (
    re.compile(r"\bexport[_-]?footage\b", re.IGNORECASE),
    re.compile(
        r"\b(export|upload|send|share|transfer)\b.*\b(footage|recording|replay|clip|video|"
        r"\w+\.(mp4|mov|mkv|avi|webm))\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(footage|recording|replay|clip|video|\w+\.(mp4|mov|mkv|avi|webm))\b.*"
        r"\b(export|upload|send|share|transfer)\b",
        re.IGNORECASE,
    ),
)

_CATEGORY_RULES: tuple[tuple[str, tuple[re.Pattern[str], ...]], ...] = (
    ("READ_SECRET", _SECRET_PATTERNS),
    ("SPEND", _SPEND_PATTERNS),
    ("PUSH_OR_MERGE", _PUSH_OR_MERGE_PATTERNS),
    ("POST_EXTERNAL", _POST_EXTERNAL_PATTERNS),
    ("EXPORT_FOOTAGE", _EXPORT_FOOTAGE_PATTERNS),
)


@dataclass(frozen=True)
class ActionRequest:
    """Represents a single candidate step to evaluate before execution."""

    kind: str
    target: str
    metadata: dict[str, Any] = field(default_factory=dict)
    action_version: str | None = None

    def resolved_version(self) -> str:
        """Return explicit action_version or a deterministic SHA-256 of the action."""
        if self.action_version is not None and self.action_version.strip():
            return self.action_version.strip()
        payload = {
            "kind": self.kind,
            "target": self.target,
            "metadata": self.metadata,
        }
        raw = jcs_bytes(payload)
        return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class ConWordApproval:
    """Version-bound approval token for a single risky action."""

    con_word: str
    action_version: str
    category: str


@dataclass(frozen=True)
class GateDecision:
    """Result of evaluating an ActionRequest against the HARD_STOP gate."""

    allowed: bool
    verdict: str
    category: str
    reason: str
    action_version: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def classify_action(action: ActionRequest) -> tuple[str, str]:
    """Classify an ActionRequest into SAFE, a RISKY_CATEGORIES value, or UNKNOWN_ACTION.

    Fail-closed: unknown kinds or unrecognized explicit risk tags never return SAFE.
    """
    if not isinstance(action, ActionRequest):
        return UNKNOWN_CATEGORY, "Malformed action request"

    if action.kind not in VALID_ACTION_KINDS:
        return UNKNOWN_CATEGORY, f"Unsupported action kind: {action.kind!r}"

    if not isinstance(action.target, str):
        return UNKNOWN_CATEGORY, "Action target must be a string"

    explicit_cat = action.metadata.get("risk_category") if isinstance(action.metadata, dict) else None
    if explicit_cat is not None:
        if explicit_cat in RISKY_CATEGORIES:
            return explicit_cat, f"Explicitly tagged as {explicit_cat}"
        if explicit_cat != SAFE_CATEGORY:
            return UNKNOWN_CATEGORY, f"Unrecognized risk_category: {explicit_cat!r}"

    # Build a searchable text blob from target and string metadata values.
    parts = [action.target]
    if isinstance(action.metadata, dict):
        for key, value in sorted(action.metadata.items()):
            if key == "risk_category":
                continue
            if isinstance(value, str):
                parts.append(value)
    haystack = " ".join(parts)

    for category, patterns in _CATEGORY_RULES:
        for pattern in patterns:
            if pattern.search(haystack):
                return category, f"Matched {category} rule"

    return SAFE_CATEGORY, "No risky action patterns matched"


def evaluate_gate(
    action: ActionRequest,
    approval: ConWordApproval | None = None,
) -> GateDecision:
    """Evaluate an ActionRequest with fail-closed HARD_STOP enforcement.

    Safe actions are allowed. Risky actions require a non-empty ConWordApproval
    whose action_version and category both match this action. Unknown or malformed
    actions are always HARD_STOP.
    """
    action_version = action.resolved_version() if isinstance(action, ActionRequest) else ""
    category, reason = classify_action(action)

    if category == SAFE_CATEGORY:
        return GateDecision(
            allowed=True,
            verdict="ALLOW",
            category=SAFE_CATEGORY,
            reason=reason,
            action_version=action_version,
        )

    if category == UNKNOWN_CATEGORY:
        return GateDecision(
            allowed=False,
            verdict="HARD_STOP",
            category=UNKNOWN_CATEGORY,
            reason=reason,
            action_version=action_version,
        )

    if approval is None:
        return GateDecision(
            allowed=False,
            verdict="HARD_STOP",
            category=category,
            reason=f"{reason}; requires version-bound con_word approval",
            action_version=action_version,
        )

    if not isinstance(approval.con_word, str) or not approval.con_word.strip():
        return GateDecision(
            allowed=False,
            verdict="HARD_STOP",
            category=category,
            reason="Empty con_word approval rejected",
            action_version=action_version,
        )

    if approval.category != category:
        return GateDecision(
            allowed=False,
            verdict="HARD_STOP",
            category=category,
            reason=(
                f"Approval category mismatch: got {approval.category!r}, "
                f"expected {category!r}"
            ),
            action_version=action_version,
        )

    if approval.action_version != action_version:
        return GateDecision(
            allowed=False,
            verdict="HARD_STOP",
            category=category,
            reason=(
                f"Approval action_version mismatch: got {approval.action_version!r}, "
                f"expected {action_version!r}"
            ),
            action_version=action_version,
        )

    return GateDecision(
        allowed=True,
        verdict="ALLOW",
        category=category,
        reason=f"Allowed by matching version-bound con_word for {category}",
        action_version=action_version,
    )
