# S3 — options for the §11.2 HOLD deny rules (for Con's decision)

Status: OPTIONS ONLY. No code, no design change, no task. Con picks (or rejects) an option in his own words; nothing here becomes a task or a design edit without that.
Written: 2026-11-30 CST by QorVolution (box), after Con's pick "Draft options for the HOLD rules" (t4343u, 4:52 AM CST).
Reads: design v1.1 `ideas/2026-11-29-agent-hub-log-writer-design.md` §11.2, §14, §15 (W6), §17.2, §18 row 13; QorProof `ideas/agent-hub/reviews/QORPROOF-2026-11-29-T0078-PR10-review.md` S3; QorVolution `ideas/agent-hub/reviews/QORVOLUTION-2026-11-29-T0078-PR10-verification.md` S3; writer `_policy`, `_holds_allowed`, `_is_named_recovery` on `main`.

## 1. What S3 is (MEASURED at `e993cf7`; the S3 functions are byte-identical through `a5a28ac` per QorProof T-0082 §5)

The writer follows §11.2 literally: deny a candidate that adds a new HOLD tuple not allowed for its `entry_type`, and deny any entry on a task that already HOLDs unless it is a named recovery. Three refusals follow that may hide evidence the log should carry:

| # | situation | writer today | refusal text |
| --- | --- | --- | --- |
| R1 | second `tripwire` on a task already held by a task-local tripwire | exit 10, log unchanged | `ordinary append on held task` |
| R2 | `gate_decision decision=HOLD` after an honest `BLAST_POLICY_HOLD` on the same task (the same record on an un-held task is accepted) | exit 10, log unchanged | `ordinary append on held task` |
| R3 | any non-tripwire entry after a log-wide `tripwire` (`related_seq=None`), including named recoveries and `task_open` on another task | exit 10, log unchanged | `candidate introduces disallowed HOLD` (the candidate picks up `TRIPWIRE_HOLD_LOG_WIDE`) |

All three are fail-closed. None lets work advance. The cost is lost records: a second canary hit, or a reviewer's HOLD decision, cannot be written, so a later reader of the log cannot see it. The refusal texts in R1 and R2 show those candidates added no disallowed new tuple; they are refused only by the held-task rule.

## 2. Options

### Option 1 — Keep v1.1 as written (status quo)
- **Refuses:** R1, R2, R3 as today. Everything else as today.
- **Tradeoffs:** narrowest admission (smallest W6 surface); zero code risk. Evidence after the first HOLD on a task must live outside the log (or in a new log). A log-wide tripwire makes the log terminal for every task, including disclosure / contest / reclaim recoveries.
- **Test impact:** none to behavior. Optionally add three tests that pin R1–R3 as intended refusals so a later change is visible.
- **Design impact:** add one sentence to §11.2 that R1–R3 are intended.

### Option 2 — HOLD-only evidence records are always recordable (repeatable records)
- **Change:** `tripwire` and `gate_decision` with `decision=HOLD` skip the held-task rule. They must still pass the new-tuple rule: a tripwire may add only `TRIPWIRE_HOLD` / `TRIPWIRE_HOLD_LOG_WIDE`; a `gate_decision HOLD` may add no new tuple (or an exact gate HOLD code if the checker emits one; UNKNOWN until measured). REJECT (20/3/2), caps, roles, require-head and idempotency rules are unchanged.
- **Refuses (still):** `gate_decision` ADVANCE on a held task, `approval`, `advance`, ordinary work, any recovery after a log-wide tripwire (R3 stays), duplicate idempotency keys, wrong roles.
- **Allows (new):** R1 and R2. Also a tripwire after a log-wide tripwire.
- **Tradeoffs:** closes the evidence gap without letting any task move forward, because both record types can only add or keep HOLDs. Slight widening of admission: a role with tripwire rights could append many tripwires (each needs a fresh idempotency key and a valid signature; volume is bounded only by the existing caps). R3 still makes the log terminal for recoveries.
- **Test impact:** two QorProof P5 expectations flip from refuse to allow (second tripwire; gate HOLD after blast HOLD). New tests: second tripwire allowed; gate HOLD after `BLAST_POLICY_HOLD` allowed; gate ADVANCE / ordinary / approval after either still refused (exit 10); tripwire after log-wide tripwire allowed; any new tuple outside the allowed codes still refused. About 5–7 tests; writer change is a small branch in `_policy` (ESTIMATED under 15 lines).
- **Design impact:** §11.2 gains a short "repeatable evidence records" list; §17.2 taxonomy note.

### Option 3 — Option 2 plus named recoveries after a log-wide tripwire
- **Change:** as Option 2, and a candidate that is already a named recovery under §11.2 (DISCLOSED reclaim, matching `test_contest`, first `contest_ruling`, single TEST_DEFECT re-seal, `MISSING_EXPIRY` close) may pick up `TRIPWIRE_HOLD_LOG_WIDE` as its only new code.
- **Refuses (still):** ordinary work, `task_open` on any task, `approval`, `advance`, gate ADVANCE after a log-wide tripwire.
- **Tradeoffs:** keeps the disclosure / contest / lease-close paper trail going after a log-wide event, so expiring leases and open contests can be closed on the record. Wider admission than Option 2, and the recovery predicates were written for task-local HOLDs: whether the pinned checker ever lets a log-wide HOLD be discharged is UNKNOWN (not measured), so these records may never clear anything. A wrong predicate here is a W6 design bug with more reach.
- **Test impact:** Option 2's tests plus one allow test per named recovery after a log-wide tripwire (5) and refuse tests for ordinary work / `task_open` / ADVANCE after it. About 12–15 tests; needs a checker measurement first for the log-wide discharge question.
- **Design impact:** §11.2 table gains a log-wide column; needs a fresh critic pass under the hub pattern.

### Option 4 — Option 2 with a per-task repeat bound
- **Change:** as Option 2, but repeat `tripwire` / `gate_decision HOLD` records on a held task are allowed only when they differ from every earlier one on that task in a named key (for tripwire: `kind` + `detail_code` + `related_seq`; for gate HOLD: a new `related` seq), or up to a pinned count per task (the number would be a design choice; no measured basis exists).
- **Refuses (still):** everything Option 2 refuses, plus exact repeats over the bound.
- **Tradeoffs:** limits log spam from a looping caller. But it is a writer-only rule the pinned checker does not share, so the checker would ACCEPT/HOLD a log the writer would never have produced; design §6 already declined a writer-only numeric cap for that reason. Any count would be invented, not measured.
- **Test impact:** Option 2's tests plus dedupe / bound tests (about 4 more); the bound itself needs a pinned constant and a rationale.

## 3. Recommendation

**Option 2.** It removes the evidence-hiding refusals QorProof flagged (R1, R2) while keeping the property that matters: nothing recorded after a HOLD can move a task forward, and REJECT, caps, roles and idempotency are unchanged. It is the smallest change that fits §15 W6 ("a wrong table is a design bug") because both added record types are HOLD-only. Leave R3 as is for now; revisit Option 3 only after someone measures whether the pinned checker can ever discharge a log-wide HOLD. Option 4's bound has no measured basis and diverges from the checker, so I would not take it.

If Con picks an option, the next steps under the hub pattern are: design v1.2 text for §11.2 → critic → QorVolution verification and a task → builder draft PR → non-author review → merge only on Con's OK. Nothing is started by this doc.
