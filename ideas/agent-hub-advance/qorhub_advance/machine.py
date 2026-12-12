"""``next_hop(snapshot) -> Hop | WAIT(owner, exact_prompt) | HARD_STOP(gate) | ESCALATE(reason)``.

Pure and deterministic: same snapshot, same answer (and the same JCS bytes from
``result_bytes``). No clock except ``snapshot.now_ms``; no ``gh``, ``git``, network,
process or file access. The engine names effects; it executes none of them, and it
never claims it ran an AG-MAIN / AG-SCOUT hop.
"""

from __future__ import annotations

import hashlib

from . import _deps  # noqa: F401
from qorhub_contract import PASS_VERDICT, is_pass_verdict
from qorhub_reel.canon import jcs_bytes
from qorhub_reel.ledger import REQUIRED_ITEMS, LedgerError, merge_eligible, parse_ledger

from . import budget
from .gates import NEEDS, find_con_word
from .snapshot import UNPARSEABLE, Snapshot, thaw
from .table import AGM, AGS, CON, QV, STATE_OWNER, rows_from

SANITY_ITEMS = ("SCOPE_OK", "FROZEN_CLEAN", "WORDING_CLEAN", "AUTHOR_EMAIL_OK", "DRAFT_STATE_OK",
                "SUITES_GREEN", "REEL_AUTHOR")
REVIEW_ITEMS = ("REEL_REPRODUCED", "REVIEW_VERDICT")
assert set(SANITY_ITEMS) | set(REVIEW_ITEMS) == set(REQUIRED_ITEMS)
CLAIMABLE = "OPEN"


def agent_prompt(owner: str) -> str:
    """Exact prompt for an Antigravity hop: `check the loop` plus the window line."""
    return f"check the loop\nOpen the {owner} window."


def idempotency_key(pipeline_id: str, from_state: str, head_sha, n: int) -> str:
    return hashlib.sha256(f"{pipeline_id}|{from_state}|{head_sha or 'NONE'}|{n}".encode("utf-8")).hexdigest()


KIND_TO_VERDICT = {
    "HOP": PASS_VERDICT,
    "WAIT": "HOLD",
    "HARD_STOP": "REFUSE",
    "ESCALATE": "REFUSE",
}
KIND_TO_EXIT_CODE = {
    "HOP": 0,
    "WAIT": 11,
    "HARD_STOP": 10,
    "ESCALATE": 10,
}


def result_verdict(result: dict) -> str:
    """Map a machine result dict to the shared qorhub_contract verdict enum (fail closed)."""
    kind = result.get("kind") if isinstance(result, dict) else None
    return KIND_TO_VERDICT.get(kind, "ERROR")


def is_pass_result(result: dict) -> bool:
    """Return True iff the machine result maps to ACCEPT (WAIT/HOLD is never a pass)."""
    return is_pass_verdict(result_verdict(result))


# ------------------------------------------------------------------ results
def _wait(owner, prompt, reason, stalled=False, **detail):
    return {"kind": "WAIT", "verdict": KIND_TO_VERDICT["WAIT"], "owner": owner, "prompt": prompt,
            "reason": reason, "stalled": stalled, "detail": detail}


def _hard_stop(gate, head, reason=None, stalled=False, **detail):
    return {"kind": "HARD_STOP", "verdict": KIND_TO_VERDICT["HARD_STOP"], "gate": gate, "head_sha": head,
            "needs": NEEDS, "reason": reason, "stalled": stalled, "detail": detail}


def _escalate(reason, head, **detail):
    return {"kind": "ESCALATE", "verdict": KIND_TO_VERDICT["ESCALATE"], "reason": reason, "head_sha": head,
            "owner": CON, "detail": detail}


def result_bytes(result: dict) -> bytes:
    return jcs_bytes(result) + b"\n"


# ------------------------------------------------------------------ context
class _Ctx:
    """Derived, read-only facts for one evaluation. Built fresh each call; no hidden state."""

    def __init__(self, s: Snapshot):
        self.s = s
        self.head = s.head
        self._ledger = None
        self._ledger_err = None
        self._eligible = None

    def task(self, role):
        tid = self.s.pipeline.get(role)
        if tid is None:
            return None
        return self.s.tasks.get(tid)

    def status(self, role):
        t = self.task(role)
        return t["status"] if t else None

    # ledger
    def ledger(self):
        if self._ledger is None and self._ledger_err is None:
            a = self.s.ledger_anchor
            if a["expected_len"] is None and a["expected_tip"] is None:
                self._ledger_err = "LEDGER_ANCHOR_REQUIRED"
            else:
                try:
                    self._ledger = parse_ledger(
                        self.s.ledger_bytes,
                        expected_len=a["expected_len"],
                        expected_tip=a["expected_tip"],
                        trusted_key_ids=self.s.trusted_key_ids,
                    )
                except LedgerError as exc:
                    self._ledger_err = exc.code
        return self._ledger

    def ledger_error(self):
        self.ledger()
        return self._ledger_err

    def item_status(self, item, head=None):
        head = head or self.head
        for ln in self.ledger() or ():
            if ln["head_sha"] == head and ln["item"] == item:
                return ln["status"]
        return None

    def tripwire(self):
        return any(ln["head_sha"] == self.head and ln["item"] == "TRIPWIRE" for ln in self.ledger() or ())

    def eligible(self):
        if self._eligible is None:
            if not self.head:
                self._eligible = (False, list(REQUIRED_ITEMS), ["NO_HEAD"])
            else:
                a, ev = self.s.ledger_anchor, self.s.evidence

                def enc(v):
                    return v.encode("utf-8") if isinstance(v, str) else None
                pins = thaw(ev.get("pins")) if ev.get("pins") is not None else None
                self._eligible = merge_eligible(
                    self.s.ledger_bytes, self.head, expected_len=a["expected_len"],
                    expected_tip=a["expected_tip"], trusted_key_ids=self.s.trusted_key_ids,
                    author=enc(ev.get("author_manifest")),
                    reproducer=enc(ev.get("reproducer_manifest")), pins=pins)
        return self._eligible

    # review facts
    def verdict(self):
        return self.s.review.get("verdict")

    def verdict_head(self):
        return self.s.review.get("verdict_head")

    def blocking(self):
        return tuple(self.s.review.get("blocking_note_ids") or ())

    def review_failed(self):
        v = self.verdict()
        if v is None or self.verdict_head() != self.head or v == "BLOCK":
            return False
        if v == "FAIL" or (v == "PASS_WITH_NOTES" and self.blocking()) or self.s.review.get("reel_diverged"):
            return True
        if self.item_status("REEL_REPRODUCED") == "FAIL" or self.item_status("REVIEW_VERDICT") == "FAIL":
            return True
        return False

    def verdict_clean(self):
        v = self.verdict()
        return (self.verdict_head() == self.head and not self.review_failed()
                and (v == "PASS" or (v == "PASS_WITH_NOTES" and not self.blocking())))


# ------------------------------------------------------------------ preconditions
def _p_build_claimed(c):
    return c.status("build_task") == "CLAIMED"


def _p_draft_pr_up(c):
    pr = c.s.pr
    return (pr is not None and pr["is_draft"] is True and pr["merged"] is False and bool(pr["head_sha"])
            and c.status("build_task") == "DONE" and c.s.evidence.get("author_manifest") is not None)


def _sanity_statuses(c):
    return [c.item_status(i) for i in SANITY_ITEMS]


def _p_sanity_any_fail(c):
    return "FAIL" in _sanity_statuses(c)


def _p_sanity_all_pass(c):
    st = _sanity_statuses(c)
    ok = all(x == "PASS" or (x == "NA" and i == "REEL_AUTHOR") for x, i in zip(st, SANITY_ITEMS))
    return ok and c.s.pr is not None and c.s.pr["is_draft"] is True


def _p_sanity_pending(c):
    return c.s.pr is not None and c.s.pr["is_draft"] is True and not _p_sanity_any_fail(c) \
        and not _p_sanity_all_pass(c)


def _p_budget_spent(c):
    return budget.budget_spent(c.s.round_n)


def _p_budget_left(c):
    return not budget.budget_spent(c.s.round_n)


def _p_head_moved(c):
    reviewed = c.s.pipeline.get("reviewed_head")
    return reviewed is not None and c.head is not None and reviewed != c.head


def _p_review_claimed(c):
    return c.status("review_task") == "CLAIMED"


def _p_review_finished(c):
    return (c.status("review_task") == "DONE" and c.verdict() is not None and c.verdict_head() is not None
            and c.s.evidence.get("reproducer_manifest") is not None)


def _p_verdict_other_head(c):
    return c.verdict() == "BLOCK" or (c.verdict_head() is not None and c.verdict_head() != c.head)


def _p_review_no_progress(c):
    return c.review_failed() and c.s.round_n > 0 and budget.no_progress(c.s.fix) is not None


def _p_review_failed_budget_spent(c):
    return c.review_failed() and budget.budget_spent(c.s.round_n)


def _p_review_failed_budget_left(c):
    return c.review_failed() and not budget.budget_spent(c.s.round_n)


def _p_verdict_clean_eligible(c):
    return c.verdict_clean() and c.eligible()[0]


def _p_verdict_clean_items_unwritten(c):
    return c.verdict_clean() and any(c.item_status(i) is None for i in REVIEW_ITEMS)


def _p_fix_no_progress(c):
    return c.status("fix_task") == "DONE" and budget.no_progress(c.s.fix) is not None


def _p_fix_pushed(c):
    reviewed = c.s.pipeline.get("reviewed_head")
    pr = c.s.pr
    return (c.status("fix_task") == "DONE" and pr is not None and pr["is_draft"] is True
            and reviewed is not None and pr["head_sha"] != reviewed
            and (c.s.fix or {}).get("is_fast_forward") is True)


def _p_still_eligible(c):
    return c.eligible()[0]


def _con_word_merge(c):
    lines = c.ledger() or ()
    return find_con_word(lines, "MERGE", c.head, c.s.consumed_con_word_ids)


def _p_con_word_merge(c):
    line, reason = _con_word_merge(c)
    return line is not None and reason is None and c.eligible()[0] and c.s.pr is not None \
        and c.s.pr["merged"] is False


def _p_merged_on_main(c):
    pr = c.s.pr
    merge_commit = c.s.pipeline.get("merge_commit")
    return (pr is not None and pr["merged"] is True and merge_commit is not None
            and c.s.refs.get("refs/heads/main") == merge_commit)


def _p_con_decides(c):
    return False  # Con's decision after an escalation is applied outside the engine, never by it.


PRECONDITIONS = {
    "P_BUILD_CLAIMED": _p_build_claimed, "P_DRAFT_PR_UP": _p_draft_pr_up,
    "P_SANITY_ANY_FAIL": _p_sanity_any_fail, "P_SANITY_ALL_PASS": _p_sanity_all_pass,
    "P_SANITY_PENDING": _p_sanity_pending, "P_BUDGET_SPENT": _p_budget_spent,
    "P_BUDGET_LEFT": _p_budget_left, "P_HEAD_MOVED": _p_head_moved,
    "P_REVIEW_CLAIMED": _p_review_claimed, "P_REVIEW_FINISHED": _p_review_finished,
    "P_VERDICT_OTHER_HEAD": _p_verdict_other_head, "P_REVIEW_NO_PROGRESS": _p_review_no_progress,
    "P_REVIEW_FAILED_BUDGET_SPENT": _p_review_failed_budget_spent,
    "P_REVIEW_FAILED_BUDGET_LEFT": _p_review_failed_budget_left,
    "P_VERDICT_CLEAN_ELIGIBLE": _p_verdict_clean_eligible,
    "P_VERDICT_CLEAN_ITEMS_UNWRITTEN": _p_verdict_clean_items_unwritten,
    "P_FIX_NO_PROGRESS": _p_fix_no_progress, "P_FIX_PUSHED": _p_fix_pushed,
    "P_STILL_ELIGIBLE": _p_still_eligible, "P_CON_WORD_MERGE": _p_con_word_merge,
    "P_MERGED_ON_MAIN": _p_merged_on_main, "P_CON_DECIDES": _p_con_decides,
}

_LEDGER_STATES = ("DRAFT_UP", "SANITY_OK", "SANITY_FAIL", "REVIEW_OPEN", "REVIEW_CLAIMED", "REVIEW_DONE",
                  "FIX_OPEN", "MERGE_ELIGIBLE", "AWAITING_CON", "MERGED")
_ROLE_FOR_STATE = {"BUILD_OPEN": "build_task", "BUILD_CLAIMED": "build_task", "REVIEW_OPEN": "review_task",
                   "REVIEW_CLAIMED": "review_task", "FIX_OPEN": "fix_task"}


def _hop(c, row, **detail):
    s = c.s
    n_after = s.round_n + 1 if row.effect_id == "RENDER_FIX_TASK" else s.round_n
    out = {
        "kind": "HOP", "verdict": KIND_TO_VERDICT["HOP"], "row_id": row.row_id, "effect": row.effect_id,
        "from_state": row.from_state, "to_state": row.to_state,
        "owner": QV if row.owner in (AGM, AGS) else row.owner,
        "observed_owner": row.owner if row.owner in (AGM, AGS) else None,
        "gated": row.gated, "head_sha": c.head, "round_n": s.round_n, "round_n_after": n_after,
        "idempotency_key": idempotency_key(s.pipeline["pipeline_id"], row.from_state, c.head, s.round_n),
        "executes": False, "detail": detail,
    }
    if row.owner in (AGM, AGS):
        out["detail"]["note"] = f"{row.owner}'s step is visible in the task Status line; the engine did not run it"
    return out


def next_hop(s: Snapshot) -> dict:
    c = _Ctx(s)
    state = s.state
    owner = STATE_OWNER[state]
    stale = budget.stalled(s.now_ms, s.pipeline["entered_at_ms"])

    # 0. Terminal.
    if state == "CLOSED":
        return _wait(None, None, "CLOSED")
    # 1. Unparseable Status line on any pipeline task.
    for role in ("build_task", "review_task", "fix_task"):
        if c.status(role) == UNPARSEABLE:
            return _escalate("STATUS_UNPARSEABLE", c.head, task=s.pipeline.get(role))
        tid = s.pipeline.get(role)
        if tid is not None and tid not in s.tasks:
            return _escalate("STATUS_UNPARSEABLE", c.head, task=tid, note="task file not found")
    # 2. Con-owned states: the gate. Nothing (time, budget, score) crosses it.
    if state == "ESCALATED":
        return _escalate(s.pipeline.get("escalation_reason") or "ESCALATED", c.head,
                         note="only Con's own typed word moves an escalated pipeline", stalled=stale)
    # 3. Ledger must verify (with a committed anchor) once a PR exists.
    if state in _LEDGER_STATES:
        err = c.ledger_error()
        if err == "APPROVAL_REUSE" and state == "AWAITING_CON":
            return _hard_stop("MERGE", c.head, reason="APPROVAL_REUSE", stalled=stale)
        if err is not None:
            if state == "AWAITING_CON":
                return _hard_stop("MERGE", c.head, reason=f"LEDGER_INVALID:{err}", stalled=stale)
            return _escalate(f"LEDGER_INVALID:{err}" if err != "LEDGER_ANCHOR_REQUIRED" else err, c.head)
        if c.tripwire():
            if state == "AWAITING_CON":
                return _hard_stop("MERGE", c.head, reason="TRIPWIRE", stalled=stale)
            return _escalate("TRIPWIRE", c.head)
    if state == "AWAITING_CON":
        row = rows_from(state)[0]
        line, why = _con_word_merge(c)
        if PRECONDITIONS[row.precondition_id](c):
            return _hop(c, row, con_word_message_id=line["con_word"]["message_id"],
                        note="gated: QorVolution may now run the merge at exactly this head; the engine does not")
        reason = why or ("NOT_ELIGIBLE" if not c.eligible()[0] else "NOT_MERGEABLE")
        return _hard_stop("MERGE", c.head, reason=reason, stalled=stale,
                          missing_items=c.eligible()[1], failed_items=c.eligible()[2])
    # 4. Hop budget.
    if budget.hop_cap_reached(s.hops_taken) and state != "MERGED":
        return _escalate("HOP_CAP", c.head, hops_taken=s.hops_taken)
    # 5. A WAITING task is never offered to an agent.
    role = _ROLE_FOR_STATE.get(state)
    if role and c.status(role) == "WAITING":
        return _wait(QV, None, "TASK_WAITING", stalled=stale, task=s.pipeline.get(role))
    if state == "BUILD_OPEN" and not s.pipeline.get("script_sha256"):
        return _wait(QV, None, "SCRIPT_UNPINNED", stalled=stale)
    # 6. Table rows, in order.
    for row in rows_from(state):
        if PRECONDITIONS[row.precondition_id](c):
            # Re-check the fix budget on every path that would name RENDER_FIX_TASK,
            # including a caller-set SANITY_FAIL with an empty or short ledger.
            if row.effect_id == "RENDER_FIX_TASK" and budget.budget_spent(s.round_n):
                fp = None
                if s.fix and s.fix.get("new_tree_sha"):
                    fp = budget.fingerprint(s.fix["new_tree_sha"], c.blocking())
                return _escalate("BUDGET", c.head, row_id=row.row_id, trigger=None, fingerprint=fp,
                                 round_n=s.round_n)
            if row.effect_id == "ESCALATE":
                reason = "BUDGET"
                trig = None
                if row.precondition_id in ("P_FIX_NO_PROGRESS", "P_REVIEW_NO_PROGRESS"):
                    reason, trig = "NO_PROGRESS", budget.no_progress(s.fix)
                fp = None
                if s.fix and s.fix.get("new_tree_sha"):
                    fp = budget.fingerprint(s.fix["new_tree_sha"], c.blocking())
                return _escalate(reason, c.head, row_id=row.row_id, trigger=trig, fingerprint=fp,
                                 round_n=s.round_n)
            detail = {}
            if row.effect_id == "RENDER_REVIEW_TASK":
                detail["template"] = "REVIEW" if s.round_n == 0 else "RECHECK"
            elif row.effect_id == "RENDER_FIX_TASK":
                detail["template"] = "FIX"
                detail["failed_items"] = [i for i in SANITY_ITEMS + REVIEW_ITEMS if c.item_status(i) == "FAIL"]
                detail["blocking_note_ids"] = list(c.blocking())
            elif row.effect_id == "WRITE_LEDGER_ITEM":
                detail["items"] = [i for i in REVIEW_ITEMS if c.item_status(i) is None]
            elif row.effect_id == "RUN_SANITY":
                detail["items"] = list(SANITY_ITEMS)
                if row.precondition_id in ("P_VERDICT_OTHER_HEAD", "P_HEAD_MOVED"):
                    detail["voided"] = True
                    detail["tripwire_kind_hint"] = "HASH_MISMATCH"
            elif row.effect_id == "REPORT_ELIGIBLE":
                detail["note"] = "eligible means a merge may be asked for; it is not an approval"
            return _hop(c, row, **detail)
    # 7. No row fired: WAIT for the owner of the current state. Never a guess.
    if owner in (AGM, AGS):
        return _wait(owner, agent_prompt(owner), "AGENT_TURN", stalled=stale, task=s.pipeline.get(role) if role else None)
    detail = {}
    if state in ("REVIEW_DONE", "MERGE_ELIGIBLE"):
        ok, missing, failed = c.eligible()
        detail = {"merge_eligible": ok, "missing_items": missing, "failed_items": failed}
    return _wait(QV, None, "PRECONDITION_NOT_MET", stalled=stale, state=state, **detail)
