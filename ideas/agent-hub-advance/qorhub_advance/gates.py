"""Gated actions and ``CON_WORD`` reading. The engine reads ``CON_WORD`` lines; it never writes one.

Honest limit: today a ``CON_WORD`` line is signed by QorVolution's key as a relay of
Con's typed message. It is not signed by a key Con holds.
"""

from __future__ import annotations

GATED_ACTIONS = (
    "MERGE",  # includes `gh pr ready`
    "DEPLOY", "SPEND", "INSTALL", "DELETE", "GO_LIVE", "POSTING", "TUNNEL_CHANGE",
    "KEY_ROTATION", "FROZEN_OR_SCHEMA_CHANGE", "CLOUD_AGENT", "COLAB_PURCHASE",
)
NEEDS = "Con's own typed word"


def con_words(lines) -> list:
    """All CON_WORD lines from an already parsed (and anchored) ledger."""
    return [ln for ln in lines if ln.get("item") == "CON_WORD" and isinstance(ln.get("con_word"), dict)]


def find_con_word(lines, action: str, head_sha: str, consumed_ids=()) -> tuple:
    """Return (line or None, reason). reason is None, 'NO_CON_WORD' or 'APPROVAL_REUSE'.

    Only a CON_WORD with exactly this action and exactly this head counts. A word
    whose message id was already consumed (by any earlier action) is APPROVAL_REUSE.
    """
    if action not in GATED_ACTIONS:
        raise ValueError(f"not a gated action: {action!r}")
    reuse = False
    for ln in con_words(lines):
        cw = ln["con_word"]
        if cw.get("action") != action or ln.get("head_sha") != head_sha:
            continue
        if cw.get("message_id") in set(consumed_ids):
            reuse = True
            continue
        return ln, None
    return None, ("APPROVAL_REUSE" if reuse else "NO_CON_WORD")
