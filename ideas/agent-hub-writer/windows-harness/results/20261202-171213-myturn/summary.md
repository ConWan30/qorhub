# QorHub writer Windows harness — summary

Each row is PASS, FAIL, or UNKNOWN from this run only. This file does not claim the writer works on Windows. UNKNOWN rows name a reason and do not invent a value.

- Run kind: windows
- Python: 3.13.3 (tags/v3.13.3:6280bb5, Apr  8 2025, 14:47:33) [MSC v.1943 64 bit (AMD64)]
- Executable: C:\Users\<user>\AppData\Local\Programs\Python\Python313\python.exe
- OS: Windows-11-10.0.26300-SP0
- sys.getwindowsversion: {'major': 10, 'minor': 0, 'build': 26300, 'platform': 2, 'service_pack': ''}
- Launcher OS info: {'parse_error': 'Expecting property name enclosed in double quotes: line 1 column 2 (char 1)', 'raw': '{VersionString:Microsoft Windows NT 10.0.26300.0,Version:10.0.26300.0,ProductName:Windows 10 Home,DisplayVersion:26H2,CurrentBuild:26300,CurrentBuildNumber:26300,UBR:9974,BuildLabEx:26100.1.amd64fre.ge_release.240331-1435,EditionID:Core}'}
- Measured HEAD: UNKNOWN (CalledProcessError: Command '['git', 'rev-parse', 'HEAD']' returned non-zero exit status 128.)
- cryptography: import ok, version=49.0.0
- Started: 2026-12-02T17:12:13.455000-06:00
- Finished: 2026-12-02T17:14:18.989415-06:00
- Counts: PASS 36, FAIL 2, UNKNOWN 4

| id | area | status | detail |
| --- | --- | --- | --- |
| ENV-python-os | Environment | PASS | python=3.13.3 (tags/v3.13.3:6280bb5, Apr  8 2025, 14:47:33) [MSC v.1943 64 bit (AMD64)]; executable=C:\Users\<user>\AppData\Local\Programs\Python\Python313\python.exe; platform=Windows-11-10.0.26300-SP0; os.name=nt; head=UNKNOWN (CalledProcessError: Command '['git', 'rev-parse', 'HEAD']' returned non-zero exit status 128.); cryptography=import ok, version=49.0.0; os_info={'parse_error': 'Expecti... |
| W-append-mode | Append mode | PASS | flags include O_APPEND=True, O_BINARY_available=True, used_O_BINARY=True; two writes produced b'AAAABBBB'; size=8 |
| W-append-atomicity | Append mode | PASS | two processes, 200 writes of 1024 bytes each, no FileLock; rc=(0,0); total_bytes=409600; aligned_chunks=400; clean_X=200; clean_Y=200; mixed_or_torn_chunks=0; trailing_remainder=0. This is a measurement of C-runtime O_APPEND races, not a claim of atomicity. |
| W-partial-real-disk | Short / partial writes | UNKNOWN | No real-disk short write was attempted. Reason: A real short write or fsync failure on NTFS, SMB, or a synced folder cannot be forced safely from this harness (it does not fill the volume, inject a fault driver, or pull power). Simulated OSError paths are reported in other rows. |
| W-partial-simulated | Short / partial writes | PASS | kind=AppendIOError exit=3 msg='log write failed after the append started (OSError, errno 5); the line may already be on disk, in part or in full, and the log may now hold a partial or full extra line; check the log before any retry' on_disk=b'abc\nnext-' |
| W-fsync-call | os.fsync | PASS | os.fsync did not raise; size_after=12; CPython maps os.fsync to _commit on Windows |
| W-fsync-stable-storage | os.fsync | UNKNOWN | No power-loss or controller-cache test was run. Reason: Whether os.fsync/_commit reached stable storage on the target disk is UNMEASURED; this harness does not pull power or flush the disk controller cache. |
| W-fsync-simulated | os.fsync | PASS | exit=3 msg='log fsync failed after the append started (OSError, errno 5); the line may already be on disk, in part or in full, and the log may now hold a partial or full extra line; check the log before any retry' on_disk=b'abc\nnext\n' |
| W-dir-fsync-code | Directory fsync | PASS | writer.py still contains 'if not existed and os.name != "nt":' around the post-write directory fsync |
| W-dir-fsync-durability | Directory fsync | UNKNOWN | No crash test was run. Reason: Durability of a new log file or the sidecar rename across a crash is UNMEASURED; this harness does not force a machine crash. |
| W-dir-fsync-runtime | Directory fsync | PASS | os.name='nt'; parent-dir os.open during/after init count=0 paths=[]; expected skip on Windows, attempt on POSIX |
| W-same-file-stat | Same-file check | PASS | same_path=True different_file=False stat={'path_st_dev': 7086057146289963545, 'path_st_ino': 1125899908623991, 'fd_st_dev': 7086057146289963545, 'fd_st_ino': 1125899908623991, 'path_st_size': 6, 'path_st_mtime_ns': 1796253134311666500, 'ino_zero': False} |
| W-stat-ino | Same-file check | PASS | measured st_dev=7086057146289963545 st_ino=1125899908623991 (zero=False); fallback to (dev,mtime_ns,size) is used only when st_ino is 0 |
| W-rehash-fd | Re-hash through the fd | PASS | full digest=4fdbc441ea7b546100e086ac1e4fc5ae6749b7314311c99db05be450eca12996 expected=4fdbc441ea7b546100e086ac1e4fc5ae6749b7314311c99db05be450eca12996 seen=17; prefix digest=f3220283d05d1ff2ae350cfe9e0e367cb5aef46e10efb203c8a53c678e2218c8 expected=f3220283d05d1ff2ae350cfe9e0e367cb5aef46e10efb203c8a53c678e2218c8 seen=17 (seen includes the +1 extra byte when the file is longer) |
| W-lock-second-process | Lock | PASS | os.name='nt'; second acquire while child held the lock: acquired=False exc=LockError exit=4 msg='lock not acquired' |
| W-lock-after-crash | Lock | PASS | child killed rc=1; subsequent FileLock acquired=True exc=None msg='None'. This is a killed-process measurement, not a machine crash. |
| W-lock-av-indexer | Lock | UNKNOWN | No unexpected lock or sharing violation was observed during the lock checks. Reason: No sharing-violation or foreign lock was required to complete this check, and this harness has no handle-listing tool. Antivirus or indexer interference is not otherwise detectable here. |
| W-sidecar-replace-open | Sidecar replace | PASS | os.replace while this process had the sidecar open: {'raised': True, 'exc': "PermissionError: errno=13 [WinError 5] Access is denied: 'C:\\\\Users\\\\<user>\\\\qor-loop-wintest\\\\20261202-171213\\\\work\\\\log.jsonl.head.tmp' -> 'C:\\\\Users\\\\<user>\\\\qor-loop-wintest\\\\20261202-171213\\\\work\\\\log.jsonl.head'"}, bytes=b'old-head\n'; os.replace while a second process had it open: {'raised'... |
| W-sidecar-writer-message | Sidecar replace | PASS | simulated os.replace OSError: exit=3 msg='directory fsync or head sidecar update failed after the append started (PermissionError, errno 13); the line may already be on disk, in part or in full, and the log may now hold a partial or full extra line; check the log before any retry'; real open-file replace raised earlier=True |
| W-path-swap | Path swap during lock | PASS | os.name='nt'; open fd then replace/remove the path: {'replace': "PermissionError: errno=13 [WinError 32] The process cannot access the file because it is being used by another process: 'C:\\\\Users\\\\<user>\\\\qor-loop-wintest\\\\20261202-171213\\\\work\\\\path-swap.jsonl' -> 'C:\\\\Users\\\\<user>\\\\qor-loop-wintest\\\\20261202-171213\\\\work\\\\path-swap-alt.jsonl'", 'remove': "PermissionErro... |
| W-crlf-parse | Newlines | PASS | CRLF log refused as expected: exit=20 msg='torn or empty log tail' |
| W-newline-stable-digest | Newlines | PASS | LF/CRLF/CR normalize to 3ef30b67e7b9fd6b53b65079bcd18f76f6bf6cbe23d36ef862ea82b0f96f7264 |
| W-binary-open | Newlines | PASS | O_BINARY available=True; writer adds it when present=True; os.name='nt' |
| W-head-crlf-file | Newlines | PASS | head_of refused CRLF file: exit=20 msg='torn or empty log tail' |
| W-long-path | Path handling | PASS | stopped while creating the long directory tree: FileNotFoundError: errno=2 [WinError 3] The system cannot find the path specified: 'C:\\Users\\<user>\\qor-loop-wintest\\20261202-171213\\work\\long\\dir-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\dir-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\dir-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\dir-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\dir-aaaaaaaaaaaa... |
| W-path-forms | Path handling | PASS | results={'native': True, 'forward_slash': True} |
| E-0 | Exit codes | PASS | head on a 3-entry chain: rc=0 stdout='2:083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0\n' stderr='' expected_head=2:083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0 |
| E-2 | Exit codes | PASS | underscore --ts-ms: rc=2 stderr="TRUST_ROOT_BODY_FILE]\n                           [--test-skip-require-head] [--allow-example-keys]\nqorhub-write append: error: argument --ts-ms: must be plain ASCII digits with an optional leading '-'" |
| E-3 | Exit codes | PASS | CLI fsync failure: rc=3 stderr='log fsync failed after the append started (OSError, errno 5); the line may already be on disk, in part or in full, and the log may now hold a partial or full extra line; check the log before any retry' |
| E-10 | Exit codes | PASS | exit=10 msg='ordinary append on held task' |
| E-11 | Exit codes | PASS | full examples chain, optional_checks=default: code=11 verdict=PARTIAL checks_not_run=2 |
| E-12 | Exit codes | PASS | 3-entry chain, optional_checks=none: code=12 verdict=INCOMPLETE |
| E-20 | Exit codes | PASS | empty head: rc=20 stdout='' stderr='empty log; there is no head yet\n' |
| S-writer | Existing suites | FAIL | rc=1 ran=58 expected=58 OK=False FAILED=True log=C:\Users\<user>\qor-loop-wintest\20261202-171213\logs\S-writer.txt     self.assertEqual(path.read_bytes(), b"abc\nnext\n")     ~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ AssertionError: b'abc\nnext\r\n' != b'abc\nnext\n'  ---------------------------------------------------------------------- Ran 58 tests in 28.568s  FAILED (failures=2, er... |
| S-checker | Existing suites | PASS | rc=0 ran=38 expected=38 OK=True FAILED=False log=C:\Users\<user>\qor-loop-wintest\20261202-171213\logs\S-checker.txt |
| R-t0075 | Existing repros | PASS | rc=0 PASS=3 FAIL=0 log=C:\Users\<user>\qor-loop-wintest\20261202-171213\logs\R-t0075.txt |
| R-t0077 | Existing repros | PASS | rc=0 PASS=5 FAIL=0 log=C:\Users\<user>\qor-loop-wintest\20261202-171213\logs\R-t0077.txt |
| R-t0079 | Existing repros | PASS | rc=0 PASS=7 FAIL=0 log=C:\Users\<user>\qor-loop-wintest\20261202-171213\logs\R-t0079.txt |
| R-t0081 | Existing repros | PASS | rc=0 PASS=2 FAIL=0 log=C:\Users\<user>\qor-loop-wintest\20261202-171213\logs\R-t0081.txt |
| R-t0083 | Existing repros | PASS | rc=0 PASS=5 FAIL=0 log=C:\Users\<user>\qor-loop-wintest\20261202-171213\logs\R-t0083.txt |
| R-t0085 | Existing repros | PASS | rc=0 PASS=8 FAIL=0 log=C:\Users\<user>\qor-loop-wintest\20261202-171213\logs\R-t0085.txt |
| R-t0087 | Existing repros | FAIL | rc=0 PASS=0 FAIL=0 log=C:\Users\<user>\qor-loop-wintest\20261202-171213\logs\R-t0087.txt  |

## UNKNOWN rows

- **W-partial-real-disk** (Short / partial writes): A real short write or fsync failure on NTFS, SMB, or a synced folder cannot be forced safely from this harness (it does not fill the volume, inject a fault driver, or pull power). Simulated OSError paths are reported in other rows.
- **W-fsync-stable-storage** (os.fsync): Whether os.fsync/_commit reached stable storage on the target disk is UNMEASURED; this harness does not pull power or flush the disk controller cache.
- **W-dir-fsync-durability** (Directory fsync): Durability of a new log file or the sidecar rename across a crash is UNMEASURED; this harness does not force a machine crash.
- **W-lock-av-indexer** (Lock): No sharing-violation or foreign lock was required to complete this check, and this harness has no handle-listing tool. Antivirus or indexer interference is not otherwise detectable here.

## FAIL rows

- **S-writer** (Existing suites): rc=1 ran=58 expected=58 OK=False FAILED=True log=C:\Users\<user>\qor-loop-wintest\20261202-171213\logs\S-writer.txt
    self.assertEqual(path.read_bytes(), b"abc\nnext\n")
    ~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
AssertionError: b'abc\nnext\r\n' != b'abc\nnext\n'

----------------------------------------------------------------------
Ran 58 tests in 28.568s

FAILED (failures=2, errors=3)
- **R-t0087** (Existing repros): rc=0 PASS=0 FAIL=0 log=C:\Users\<user>\qor-loop-wintest\20261202-171213\logs\R-t0087.txt


Nothing outside the results directory was deleted. No packages were installed.

