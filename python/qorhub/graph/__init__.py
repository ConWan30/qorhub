"""QorHub Phase 2 Failure-to-Guardrail Learning Graph (T-0010).

Offline, append-only, Ed25519-signed ``lessons.jsonl``: only reviewer-signed BLOCK findings
create CANDIDATE lessons, a lesson becomes ACTIVE only after a two-way counterfactual check
on clean main, and preflight briefs stay within explicit rule and token budgets.
"""

from __future__ import annotations

from .brief import estimate_tokens, generate_preflight_brief, preflight_from_log
from .constants import *  # noqa: F401,F403
from .constants import __all__ as _const_all
from .gate import check_budget, check_counterfactual, check_entry, load_policy_roles, replay
from .store import (
    append_entry,
    append_signed,
    build_entry,
    build_lessons_snapshot,
    encode_entry,
    promote,
    propose,
    retire,
    verify_lessons_log,
)

__all__ = list(_const_all) + [
    "append_entry",
    "append_signed",
    "build_entry",
    "build_lessons_snapshot",
    "check_budget",
    "check_counterfactual",
    "check_entry",
    "encode_entry",
    "estimate_tokens",
    "generate_preflight_brief",
    "load_policy_roles",
    "preflight_from_log",
    "promote",
    "propose",
    "replay",
    "retire",
    "verify_lessons_log",
]
