# MyTurn follow-up run 20261202-172534

Tree: git archive of `a2e48da2b1e3ea606c3de6a273388e9103490529` (no `.git` in the extract, so `git rev-parse HEAD` is UNKNOWN).

Source was extracted into a new folder `C:\Users\<user>\qor-loop-wintest-src-2\qor-loop`. The earlier `C:\Users\<user>\qor-loop-wintest-src` tree was left in place. No packages were installed. Nothing was deleted. No GitHub token was placed on MyTurn.

From that repo root the official launcher was:

```
powershell -NoProfile -ExecutionPolicy Bypass -File .\ideas\agent-hub-writer\windows-harness\run.ps1 -OutRoot C:\Users\<user>\qor-loop-wintest
```

Results directory: `C:\Users\<user>\qor-loop-wintest\20261202-172534`

Started: 2026-12-02T17:25:34.992111-06:00 (America/Chicago)
Finished: 2026-12-02T17:28:00.786585-06:00 (America/Chicago)
Harness exit: 0
Counts: PASS 38, FAIL 0, UNKNOWN 4

Writer suite: Ran 58 tests in 33.852s, OK
Checker suite: Ran 38 tests in 97.615s, OK
Repros: t0075 3 PASS, t0077 5, t0079 7, t0081 2, t0083 5, t0085 8, t0087 9; all exit 0

The launcher wrote `os-info.json` with a UTF-8 BOM. `run.py` decoded it as UTF-8 and recorded a parse_error; the file itself is valid UTF-8 with BOM and is kept here as measured.
