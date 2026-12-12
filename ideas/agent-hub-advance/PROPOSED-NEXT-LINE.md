# PROPOSED (draft only, not applied): a one-line `NEXT:` printout

Status of this file: **proposal only.** It does not edit `GEMINI.md` or `agents/ANTIGRAVITY.md`.
Changing either of those needs Con's own word.

## The line

After each hop it finishes, an Antigravity agent could print exactly one line, taken from
`python -m qorhub_advance next --snapshot <file>`:

```
NEXT: <owner> - <exact prompt>
```

Examples (fixture values):

```
NEXT: AG-SCOUT - check the loop / Open the AG-SCOUT window.
NEXT: AG-MAIN - check the loop / Open the AG-MAIN window.
NEXT: QorVolution - none (QorVolution's hop: RENDER_REVIEW_TASK)
NEXT: CON - Con's own typed word (HARD_STOP MERGE at <40-hex head>)
NEXT: CON - escalated (BUDGET); Con decides
```

The two-line agent prompt (`check the loop` plus `Open the <window> window.`) is joined with
` / ` so it fits on one line. The line names whose turn it is; it never says a gate is open.

## Draft wording that could go into the agent rules later (do not apply)

> When you stop at your task's stopping point, print one line `NEXT: <owner> - <exact prompt>`
> from `python -m qorhub_advance next`. If the result is HARD_STOP or ESCALATE, print the gate or
> reason and stop. Do not act on it.

Nothing here starts a routine, a watcher, a schedule or any trigger.
