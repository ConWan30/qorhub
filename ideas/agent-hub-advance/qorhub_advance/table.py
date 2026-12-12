"""The transition table, as data (design doc section 2.2).

Each row: ``(row_id, from_state, owner, precondition_id, effect_id, to_state, gated)``.
Rows are tried in order for the current state; the first whose precondition holds fires.
If none fires, the machine returns ``WAIT`` for the owner of the current state
(or ``HARD_STOP`` / ``ESCALATE`` for Con-owned states). Never a guess, never a silent skip.
"""

from __future__ import annotations

from collections import namedtuple

from .snapshot import STATES

Row = namedtuple("Row", "row_id from_state owner precondition_id effect_id to_state gated")

QV, AGM, AGS, CON = "QorVolution", "AG-MAIN", "AG-SCOUT", "CON"
OWNERS = (QV, AGM, AGS, CON)

# Effects the engine may *name*. It executes none of them.
QV_EFFECTS = ("RUN_SANITY", "RENDER_REVIEW_TASK", "RENDER_FIX_TASK", "WRITE_LEDGER_ITEM",
              "REPORT_ELIGIBLE", "BOOKKEEPING", "RECORD_TRANSITION", "ESCALATE")
CON_EFFECTS = ("MERGE", "CON_DECIDES")

TABLE = (
    # 1  AG-MAIN claims the build task (observed from its Status line).
    Row("1", "BUILD_OPEN", AGM, "P_BUILD_CLAIMED", "RECORD_TRANSITION", "BUILD_CLAIMED", False),
    # 2  AG-MAIN has a draft PR at head h, task finished, author reel manifest present.
    Row("2", "BUILD_CLAIMED", AGM, "P_DRAFT_PR_UP", "RECORD_TRANSITION", "DRAFT_UP", False),
    # 3  QV sanity: classify by ledger items at h, or name the sanity run.
    Row("3f", "DRAFT_UP", QV, "P_SANITY_ANY_FAIL", "RECORD_TRANSITION", "SANITY_FAIL", False),
    Row("3p", "DRAFT_UP", QV, "P_SANITY_ALL_PASS", "RECORD_TRANSITION", "SANITY_OK", False),
    Row("3r", "DRAFT_UP", QV, "P_SANITY_PENDING", "RUN_SANITY", "DRAFT_UP", False),
    # 4 / 4b  fix round or escalate.
    Row("4b", "SANITY_FAIL", QV, "P_BUDGET_SPENT", "ESCALATE", "ESCALATED", False),
    Row("4", "SANITY_FAIL", QV, "P_BUDGET_LEFT", "RENDER_FIX_TASK", "FIX_OPEN", False),
    # 5  render REVIEW (round 0) or RECHECK (round > 0).
    Row("5", "SANITY_OK", QV, "P_SANITY_ALL_PASS", "RENDER_REVIEW_TASK", "REVIEW_OPEN", False),
    Row("5v", "SANITY_OK", QV, "P_HEAD_MOVED", "RUN_SANITY", "DRAFT_UP", False),
    # 6 / 7  AG-SCOUT claims and finishes (observed).
    Row("6", "REVIEW_OPEN", AGS, "P_REVIEW_CLAIMED", "RECORD_TRANSITION", "REVIEW_CLAIMED", False),
    Row("7", "REVIEW_CLAIMED", AGS, "P_REVIEW_FINISHED", "RECORD_TRANSITION", "REVIEW_DONE", False),
    # 8c first: a verdict at any other head (or BLOCK) voids everything; re-sanity at the new head.
    Row("8c", "REVIEW_DONE", QV, "P_VERDICT_OTHER_HEAD", "RUN_SANITY", "DRAFT_UP", False),
    Row("8n", "REVIEW_DONE", QV, "P_REVIEW_NO_PROGRESS", "ESCALATE", "ESCALATED", False),
    Row("8e", "REVIEW_DONE", QV, "P_REVIEW_FAILED_BUDGET_SPENT", "ESCALATE", "ESCALATED", False),
    Row("8b", "REVIEW_DONE", QV, "P_REVIEW_FAILED_BUDGET_LEFT", "RENDER_FIX_TASK", "FIX_OPEN", False),
    Row("8a", "REVIEW_DONE", QV, "P_VERDICT_CLEAN_ELIGIBLE", "RECORD_TRANSITION", "MERGE_ELIGIBLE", False),
    Row("8w", "REVIEW_DONE", QV, "P_VERDICT_CLEAN_ITEMS_UNWRITTEN", "WRITE_LEDGER_ITEM", "REVIEW_DONE", False),
    # 9  AG-MAIN pushes a fast-forward fix (observed); no-progress tripwire first.
    Row("9n", "FIX_OPEN", QV, "P_FIX_NO_PROGRESS", "ESCALATE", "ESCALATED", False),
    Row("9", "FIX_OPEN", AGM, "P_FIX_PUSHED", "RECORD_TRANSITION", "DRAFT_UP", False),
    # 10  tell Con the head is eligible (still eligible at the current head), or re-sanity.
    Row("10v", "MERGE_ELIGIBLE", QV, "P_HEAD_MOVED", "RUN_SANITY", "DRAFT_UP", False),
    Row("10", "MERGE_ELIGIBLE", QV, "P_STILL_ELIGIBLE", "REPORT_ELIGIBLE", "AWAITING_CON", False),
    # 11  GATED: Con's own typed word, recorded as CON_WORD(MERGE, h), unused, while eligible.
    Row("11", "AWAITING_CON", CON, "P_CON_WORD_MERGE", "MERGE", "MERGED", True),
    # 12  bookkeeping after the merge commit exists.
    Row("12", "MERGED", QV, "P_MERGED_ON_MAIN", "BOOKKEEPING", "CLOSED", False),
    # 13  GATED: Con decides after an escalation. The engine never crosses these.
    Row("13f", "ESCALATED", CON, "P_CON_DECIDES", "CON_DECIDES", "FIX_OPEN", True),
    Row("13c", "ESCALATED", CON, "P_CON_DECIDES", "CON_DECIDES", "CLOSED", True),
)

STATE_OWNER = {
    "BUILD_OPEN": AGM, "BUILD_CLAIMED": AGM, "DRAFT_UP": QV, "SANITY_OK": QV, "SANITY_FAIL": QV,
    "REVIEW_OPEN": AGS, "REVIEW_CLAIMED": AGS, "REVIEW_DONE": QV, "FIX_OPEN": AGM,
    "MERGE_ELIGIBLE": QV, "AWAITING_CON": CON, "MERGED": QV, "CLOSED": None, "ESCALATED": CON,
}


def rows_from(state: str) -> tuple:
    return tuple(r for r in TABLE if r.from_state == state)


def table_as_json() -> list:
    return [dict(r._asdict()) for r in TABLE]


def check_table(table=TABLE, preconditions=None) -> list:
    """Structural checks. Returns a list of problems (empty means OK)."""
    problems = []
    states = set(STATES)
    ids = [r.row_id for r in table]
    if len(ids) != len(set(ids)):
        problems.append("duplicate row_id")
    for r in table:
        if r.from_state not in states:
            problems.append(f"row {r.row_id}: unknown from_state {r.from_state}")
        if r.to_state not in states:
            problems.append(f"row {r.row_id}: unknown to_state {r.to_state}")
        if r.owner not in OWNERS:
            problems.append(f"row {r.row_id}: unknown owner {r.owner}")
        if r.gated and r.owner != CON:
            problems.append(f"row {r.row_id}: gated row not owned by CON")
        if r.effect_id in CON_EFFECTS and not r.gated:
            problems.append(f"row {r.row_id}: Con effect {r.effect_id} on a non-gated row")
        if r.owner == QV and r.effect_id not in QV_EFFECTS:
            problems.append(f"row {r.row_id}: QorVolution row has unknown effect {r.effect_id}")
        if preconditions is not None and r.precondition_id not in preconditions:
            problems.append(f"row {r.row_id}: precondition {r.precondition_id} not implemented")
    for s in STATES:
        if s != "CLOSED" and not any(r.from_state == s for r in table):
            problems.append(f"state {s} has no outgoing row (dead end)")
    if any(r.from_state == "CLOSED" for r in table):
        problems.append("CLOSED must be terminal")
    seen, todo = {"BUILD_OPEN"}, ["BUILD_OPEN"]
    while todo:
        s = todo.pop()
        for r in table:
            if r.from_state == s and r.to_state not in seen:
                seen.add(r.to_state)
                todo.append(r.to_state)
    for s in STATES:
        if s not in seen:
            problems.append(f"state {s} unreachable from BUILD_OPEN")
    for s in STATES:
        if s not in STATE_OWNER:
            problems.append(f"state {s} has no owner")
    return problems
