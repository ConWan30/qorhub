# QorHub writer Windows harness (T-0089)

Self-running checks for the WINDOWS.md rows, plus the existing writer suite, checker suite, and t0075–t0087 repros. It does not claim the writer works on Windows. Each row is recorded as PASS, FAIL, or UNKNOWN, with the measured output. Rows that cannot be forced safely (a real-disk short write or fsync failure, crash durability, stable storage, antivirus interference) stay UNKNOWN with a reason. No values are invented. No packages are installed.

## One-line command (MyTurn)

From the repo root of a checkout of this branch (or of `main` once this lands), on the Windows machine:

```
powershell -NoProfile -ExecutionPolicy Bypass -File .\ideas\agent-hub-writer\windows-harness\run.ps1
```

Results go to `D:\qor-loop-wintest\<yyyyMMdd-HHmmss>\` by default (that default stays confined; it is not a drive root). If `D:` is missing, the launcher exits 2 with a clear message and writes nothing. To write under another existing drive, pass `-OutRoot` at a subdirectory, for example:

```
powershell -NoProfile -ExecutionPolicy Bypass -File .\ideas\agent-hub-writer\windows-harness\run.ps1 -OutRoot $env:USERPROFILE\qor-loop-wintest
```

The launcher **refuses** `-OutRoot` (exit 2, no writes) when the lexically normalized path or resolved junction/symlink target is a drive root (`C:\`, `D:\`, …), the Windows directory or anything under it, Program Files or anything under it, the `Users` directory root or any user profile root (`C:\Users\Alice`, `C:\Users\Bob` — even when `USERPROFILE` is unset), an exact `QorCap` path segment (`C:\QorCap`, `D:\QorCap`, `C:\safe\..\QorCap\bin`), or an unmappable/remote UNC share. Local loopback administrative UNC shares (`\\localhost\C$\Windows`, `\\127.0.0.1\ADMIN$`, …) are mapped onto the local filesystem and checked by the same rules; remote/unmappable UNC paths are refused fail-closed. Subdirectories under a user profile (such as `$env:USERPROFILE\qor-loop-wintest`) and distinct non-`QorCap` segments (such as `D:\QorCap Practice` or `D:\qorcap-data`) stay allowed. Both `run.ps1` and `run.py` enforce these guards.

If a results directory for the same second already exists, the launcher adds `-2`, `-3`, and so on. No further input is needed. If Python 3 is not already on the machine (`py -3`, `python`, or `python3`), the launcher writes `results.json` and `summary.md` saying so and stops. If `cryptography` is not already importable, the suites, repros, and signed-log exit-code rows are UNKNOWN; OS-level rows still run. Nothing is installed.

## Deletes and scratch files

The official launcher does not delete the results directory itself.

The harness (`run.py`) may `unlink` its own ready/stop flag files under that directory's `work\` folder if they already exist (`lock-ready.flag`, `lock-stop.flag`, `lock-crash-ready.flag`, `lock-crash-stop.flag`, `hold-open-ready.flag`, `hold-open-stop.flag`). The path-swap probe may also rename or remove `work\path-swap.jsonl` (a file the harness just created). Those are automatic deletes of scratch the harness created under the results tree, not of a pre-existing user path.

Existing writer and checker suites, and the t0075–t0087 repros, create and then remove their own `tempfile.TemporaryDirectory` / `mkdtemp` trees when a test ends, typically under `%TEMP%` on Windows (or `/tmp` on Linux). That cleanup is outside the results directory, but only of directories those tests created. Importing and running those suites may also write `__pycache__` under the `--repo` checkout (the qor-loop tree that `run.ps1` passes as `--repo`). The launcher does not otherwise delete outside the results directory, and it does not touch QorCap / REAL MATCH / PRACTICE trees.

Do not start this on MyTurn until Con has turned the machine on and asked for the run.

## Linux dry run

```
python3 ideas/agent-hub-writer/windows-harness/run.py --repo <root> --out <dir>
```

The summary is titled as a Linux dry-run and is not a Windows measurement. Windows-only observations are UNKNOWN.
