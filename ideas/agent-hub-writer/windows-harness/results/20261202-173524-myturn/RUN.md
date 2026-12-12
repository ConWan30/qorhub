# MyTurn follow-up run 20261202-173524

Tree: git archive of `ee40ac4df2f51195136b4daf33b8877cac61c6c9` (no `.git` in the extract, so `git rev-parse HEAD` is UNKNOWN). This tree is the os-info UTF-8 BOM fix on top of `b2d7b9b`.

Source was extracted into a new folder `C:\Users\<user>\qor-loop-wintest-src-3\qor-loop`. Earlier `qor-loop-wintest-src` and `qor-loop-wintest-src-2` trees were left in place. No packages were installed. Nothing was deleted. No GitHub token was placed on MyTurn.

From that repo root the official launcher was:

```
powershell -NoProfile -ExecutionPolicy Bypass -File .\ideas\agent-hub-writer\windows-harness\run.ps1 -OutRoot C:\Users\<user>\qor-loop-wintest
```

Results directory: `C:\Users\<user>\qor-loop-wintest\20261202-173524`

Started: 2026-12-02T17:35:24.549086-06:00 (America/Chicago)
Finished: 2026-12-02T17:37:36.930964-06:00 (America/Chicago)
Harness exit: 0
Counts: PASS 38, FAIL 0, UNKNOWN 4

Writer suite: Ran 58 tests in 27.006s, OK
Checker suite: Ran 38 tests in 90.762s, OK
Repros: t0075 3 PASS, t0077 5, t0079 7, t0081 2, t0083 5, t0085 8, t0087 9; all exit 0

`os-info.json` starts with `{` (no UTF-8 BOM). `run.py` parsed it with no `parse_error`. Launcher OS info: ProductName=Windows 10 Home, DisplayVersion=26H2, CurrentBuild=26300, UBR=9974.
