"""Bounded retries and the no-progress tripwire. Inputs come from the snapshot; no git here."""

from __future__ import annotations

import hashlib

from . import policy


def fingerprint(tree_sha: str, note_ids) -> str:
    """fp = sha256(tree_sha | sorted blocking-note ids), '|' joined, UTF-8."""
    parts = [str(tree_sha)] + sorted(str(n) for n in note_ids)
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def budget_spent(round_n: int) -> bool:
    """At a failure: True when another fix round would exceed policy.FIX_ROUNDS_MAX."""
    return round_n >= policy.FIX_ROUNDS_MAX


def hop_cap_reached(hops_taken: int) -> bool:
    return hops_taken >= policy.HOP_CAP


def stalled(now_ms: int, entered_at_ms: int) -> bool:
    return now_ms - entered_at_ms > policy.STALE_AFTER_MS


def no_progress(fix) -> str | None:
    """Return a trigger name or None. ``fix`` is the snapshot's fix part (may be None).

    Triggers (any one):
      SAME_TREE           the new tree equals an earlier tree;
      NOTES_NOT_SHRINKING the blocking-note set after the fix is not a strict subset of the
                          set before it AND the fix touched none of the files the notes cite;
      FORCE_PUSH          the new head is not a fast-forward of the reviewed head.
    The notes trigger is evaluated only when ``new_blocking_note_ids`` is supplied.
    """
    if not fix:
        return None
    if fix.get("is_fast_forward") is False:
        return "FORCE_PUSH"
    tree = fix.get("new_tree_sha")
    if tree is not None and tree in set(fix.get("earlier_tree_shas") or ()):
        return "SAME_TREE"
    new_notes = fix.get("new_blocking_note_ids")
    if new_notes is not None:
        prev = set(fix.get("prev_blocking_note_ids") or ())
        new = set(new_notes)
        strict_subset = new < prev
        cited = set(fix.get("note_cited_files") or ())
        touched = set(fix.get("fix_changed_files") or ())
        if not strict_subset and not (cited & touched):
            return "NOTES_NOT_SHRINKING"
    return None
