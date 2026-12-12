# MyTurn run of the T-0089 Windows harness

Date: 2026-12-02, 5:12–5:14 PM CST
Host: MyTurn
Tree: tarball of `630b65c84092393e7acff6210ab6ef8117c6556a` (no `.git`; `git rev-parse` was exit 128). The GitHub token was not copied to MyTurn. `D:` was unplugged, so the source was extracted to `C:\Users\<user>\qor-loop-wintest-src\qor-loop` and `run.py --out` wrote results to `C:\Users\<user>\qor-loop-wintest\20261202-171213\`. The committed `run.ps1` was not modified.

Python: 3.13.3 (tags/v3.13.3:6280bb5, Apr 8 2025, 14:47:33) [MSC v.1943 64 bit (AMD64)]
Executable: `C:\Users\<user>\AppData\Local\Programs\Python\Python313\python.exe`
cryptography: already present, 49.0.0 (nothing was installed)

OS (measured):
- `platform.platform()`: Windows-11-10.0.26300-SP0
- `sys.getwindowsversion()`: major=10, minor=0, build=26300
- Registry (from the launcher Write-Host; `--os-info` JSON was stripped of quotes by PowerShell when passed as an argument, so `results.json` has a parse_error for that blob): ProductName=Windows 10 Home, DisplayVersion=26H2, CurrentBuild=26300, UBR=9974, BuildLabEx=26100.1.amd64fre.ge_release.240331-1435, EditionID=Core

Official harness counts in `results.json`: PASS 36, FAIL 2, UNKNOWN 4, exit 1.

FAIL S-writer: Ran 58, FAILED (failures=2, errors=3). See `logs/S-writer.txt`.
- 2 FAILs and 2 of the ERRORs are `\n` → `\r\n` translation on a fd opened without `O_BINARY` (`b'abc\nnext\r\n' != b'abc\nnext\n'`, and size mismatch after write).
- 1 ERROR (`test_replace_after_check_refuses_swapped_path`): `os.replace` of an open log raised `[WinError 5] Access is denied` during sign.

FAIL R-t0087 in `results.json` is a harness capture problem, not a repro failure: `subprocess` used the default Windows text encoding (cp1252), which could not decode the fullwidth digits in the TS-nonascii line (byte 0x90). The official log is empty. The process exit code was 0. A follow-up recapture of the same tree with `PYTHONIOENCODING=utf-8` (see `logs/R-t0087-utf8.txt`) was 9 PASS, exit 0. That recapture is not a second official harness run.

UNKNOWN (cannot be forced safely): W-partial-real-disk, W-fsync-stable-storage, W-dir-fsync-durability, W-lock-av-indexer.

Checker suite: Ran 38, OK. Repros t0075–t0085: all exit 0 with the expected PASS counts.
